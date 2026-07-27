"""Explicit, authenticated Flence control channel for a Python process.

Calling :func:`install` opts the current process into local Flence discovery.
The agent does not modify or attach to any other process.
"""

from __future__ import annotations

import atexit
import contextlib
import io
import json
import os
import platform
import secrets
import socket
import stat
import struct
import sys
import threading
import time
import traceback
from pathlib import Path
from typing import Any, Optional

REGISTRATION_SCHEMA = "flence.python-agent.registration.v1"
REQUEST_SCHEMA = "flence.python-agent.request.v1"
RESPONSE_SCHEMA = "flence.python-agent.response.v1"
AGENT_DIRECTORY_ENV = "FLENCE_PYTHON_AGENT_DIR"
MAX_CODE_BYTES = 64 * 1024
MAX_REQUEST_BYTES = 80 * 1024
MAX_STREAM_BYTES = 96 * 1024
MAX_RESPONSE_BYTES = 256 * 1024

_agent: Optional["Agent"] = None
_agent_lock = threading.Lock()


class AgentError(RuntimeError):
    """The current process could not install its cooperative agent."""


class _BoundedWriter(io.TextIOBase):
    def __init__(self, limit: int) -> None:
        super().__init__()
        self._limit = limit
        self._parts: list[str] = []
        self._size = 0
        self.truncated = False

    @property
    def encoding(self) -> str:
        return "utf-8"

    def writable(self) -> bool:
        return True

    def write(self, value: str) -> int:
        text = str(value)
        encoded = text.encode("utf-8", errors="replace")
        remaining = self._limit - self._size
        if remaining <= 0:
            self.truncated = self.truncated or bool(encoded)
            return len(text)
        accepted = encoded[:remaining]
        decoded = accepted.decode("utf-8", errors="ignore")
        stored = decoded.encode("utf-8")
        if stored:
            self._parts.append(decoded)
            self._size += len(stored)
        if len(encoded) > len(stored):
            self.truncated = True
        return len(text)

    def getvalue(self) -> str:
        return "".join(self._parts)


class Agent:
    """Handle for the agent installed in the current Python process."""

    def __init__(self, registry_directory: Optional[os.PathLike[str] | str] = None) -> None:
        self._registry_directory = _registry_directory(registry_directory)
        _prepare_registry_directory(self._registry_directory)
        self._token = secrets.token_hex(32)
        self._stop = threading.Event()
        self._execution_lock = threading.Lock()
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(4)
        self._listener.settimeout(0.25)
        self._port = int(self._listener.getsockname()[1])
        nonce = secrets.token_hex(8)
        self._registration_path = self._registry_directory / f"{os.getpid()}-{nonce}.json"
        self._thread = threading.Thread(
            target=self._serve,
            name="flence-python-agent",
            daemon=True,
        )
        self._thread.start()
        try:
            self._publish_registration()
        except BaseException:
            self._stop.set()
            self._listener.close()
            self._thread.join(timeout=1.0)
            raise

    @property
    def pid(self) -> int:
        return os.getpid()

    @property
    def registry_directory(self) -> Path:
        return self._registry_directory

    def close(self) -> None:
        global _agent
        if self._stop.is_set():
            return
        self._stop.set()
        try:
            self._listener.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)
        try:
            self._registration_path.unlink(missing_ok=True)
        except OSError:
            pass
        with _agent_lock:
            if _agent is self:
                _agent = None

    def _publish_registration(self) -> None:
        registration = {
            "schema": REGISTRATION_SCHEMA,
            "pid": os.getpid(),
            "port": self._port,
            "token": self._token,
            "executable": sys.executable,
            "python_version": platform.python_version(),
            "created_at_unix_ms": int(time.time() * 1000),
        }
        temporary = self._registration_path.with_suffix(".tmp")
        payload = json.dumps(registration, separators=(",", ":"), ensure_ascii=False)
        with temporary.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if os.name != "nt":
            temporary.chmod(0o600)
        os.replace(temporary, self._registration_path)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                connection, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with connection:
                connection.settimeout(2.0)
                try:
                    request = _read_frame(connection, MAX_REQUEST_BYTES)
                    response = self._handle_request(request)
                    _write_frame(connection, response)
                except (OSError, ValueError, json.JSONDecodeError):
                    continue

    def _handle_request(self, request: dict[str, Any]) -> dict[str, Any]:
        response: dict[str, Any] = {
            "schema": RESPONSE_SCHEMA,
            "pid": os.getpid(),
            "ok": False,
            "stdout": "",
            "stderr": "",
            "stdout_truncated": False,
            "stderr_truncated": False,
            "error": None,
        }
        token = request.get("token")
        if (
            request.get("schema") != REQUEST_SCHEMA
            or not isinstance(token, str)
            or not secrets.compare_digest(token, self._token)
        ):
            response["error"] = "authentication failed"
            return response

        action = request.get("action")
        if action == "ping":
            response["ok"] = True
            return response
        if action != "exec":
            response["error"] = "unknown action"
            return response

        code = request.get("code")
        if not isinstance(code, str):
            response["error"] = "exec requires string code"
            return response
        code_size = len(code.encode("utf-8"))
        if code_size > MAX_CODE_BYTES:
            response["error"] = f"code is {code_size} bytes; maximum is {MAX_CODE_BYTES}"
            return response
        return self._execute(code, response)

    def _execute(self, code: str, response: dict[str, Any]) -> dict[str, Any]:
        stdout = _BoundedWriter(MAX_STREAM_BYTES)
        stderr = _BoundedWriter(MAX_STREAM_BYTES)
        with self._execution_lock:
            try:
                main_namespace = sys.modules["__main__"].__dict__
                compiled = compile(code, "<flence>", "exec")
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    exec(compiled, main_namespace, main_namespace)
                response["ok"] = True
            except BaseException as error:
                response["error"] = f"{type(error).__name__}: {error}"
                traceback.print_exc(file=stderr)
        response["stdout"] = stdout.getvalue()
        response["stderr"] = stderr.getvalue()
        response["stdout_truncated"] = stdout.truncated
        response["stderr_truncated"] = stderr.truncated
        return response


def install(registry_directory: Optional[os.PathLike[str] | str] = None) -> Agent:
    """Opt the current process into authenticated local Flence execution.

    The returned handle must remain alive. The module also retains it until
    :meth:`Agent.close` or normal interpreter shutdown.
    """

    global _agent
    with _agent_lock:
        if _agent is not None:
            return _agent
        _agent = Agent(registry_directory)
        return _agent


def _registry_directory(value: Optional[os.PathLike[str] | str]) -> Path:
    if value is not None:
        path = Path(value)
    else:
        override = os.environ.get(AGENT_DIRECTORY_ENV)
        if override:
            path = Path(override)
        elif os.name == "nt":
            base = Path(os.environ.get("LOCALAPPDATA", os.environ.get("TEMP", ".")))
            path = base / "Flence" / "python-agents"
        else:
            runtime = os.environ.get("XDG_RUNTIME_DIR")
            path = (
                Path(runtime) / "flence" / "python-agents"
                if runtime
                else Path(os.environ.get("TMPDIR", "/tmp")) / "flence-python-agents"
            )
    path = path.expanduser()
    if not path.is_absolute():
        raise AgentError(f"{AGENT_DIRECTORY_ENV} and explicit registry paths must be absolute")
    return path


def _prepare_registry_directory(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir():
        raise AgentError(f"agent registry is not a real directory: {path}")
    if os.name != "nt":
        metadata = path.stat()
        if metadata.st_uid != os.getuid():
            raise AgentError(f"agent registry is not owned by the current user: {path}")
        mode = stat.S_IMODE(metadata.st_mode)
        if mode & 0o077:
            raise AgentError(f"agent registry permissions must be 0700 or stricter: {path}")


def _read_exact(connection: socket.socket, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        chunk = connection.recv(size - len(result))
        if not chunk:
            raise OSError("connection closed before the frame was complete")
        result.extend(chunk)
    return bytes(result)


def _read_frame(connection: socket.socket, maximum: int) -> dict[str, Any]:
    (length,) = struct.unpack(">I", _read_exact(connection, 4))
    if length > maximum:
        raise ValueError(f"request frame exceeds {maximum} bytes")
    payload = _read_exact(connection, length)
    value = json.loads(payload.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("request frame must contain a JSON object")
    return value


def _write_frame(connection: socket.socket, response: dict[str, Any]) -> None:
    payload = json.dumps(response, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(payload) > MAX_RESPONSE_BYTES:
        raise ValueError(f"response frame exceeds {MAX_RESPONSE_BYTES} bytes")
    connection.sendall(struct.pack(">I", len(payload)) + payload)


def _close_at_exit() -> None:
    if _agent is not None:
        _agent.close()


atexit.register(_close_at_exit)

__all__ = ["Agent", "AgentError", "install"]
