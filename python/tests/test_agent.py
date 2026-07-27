from __future__ import annotations

import json
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path

from flence_agent import REQUEST_SCHEMA, Agent


class AgentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.registry = Path(self.temporary.name) / "agents"
        self.agent = Agent(self.registry)
        registrations = list(self.registry.glob("*.json"))
        self.assertEqual(len(registrations), 1)
        self.registration = json.loads(registrations[0].read_text(encoding="utf-8"))

    def tearDown(self) -> None:
        self.agent.close()
        self.temporary.cleanup()
        sys.modules["__main__"].__dict__.pop("flence_test_value", None)

    def request(self, action: str, *, token: str | None = None, code: str | None = None):
        request = {
            "schema": REQUEST_SCHEMA,
            "token": token if token is not None else self.registration["token"],
            "action": action,
        }
        if code is not None:
            request["code"] = code
        payload = json.dumps(request, separators=(",", ":")).encode("utf-8")
        with socket.create_connection(("127.0.0.1", self.registration["port"]), timeout=2) as stream:
            stream.sendall(struct.pack(">I", len(payload)) + payload)
            (length,) = struct.unpack(">I", self.read_exact(stream, 4))
            return json.loads(self.read_exact(stream, length).decode("utf-8"))

    @staticmethod
    def read_exact(stream: socket.socket, size: int) -> bytes:
        result = bytearray()
        while len(result) < size:
            chunk = stream.recv(size - len(result))
            if not chunk:
                raise AssertionError("agent closed the test connection")
            result.extend(chunk)
        return bytes(result)

    def test_executes_in_the_target_main_namespace(self) -> None:
        response = self.request(
            "exec",
            code="flence_test_value = 41\nprint(flence_test_value + 1)",
        )
        self.assertTrue(response["ok"])
        self.assertEqual(response["stdout"], "42\n")
        self.assertEqual(sys.modules["__main__"].flence_test_value, 41)

    def test_rejects_a_request_without_the_capability_token(self) -> None:
        response = self.request("exec", token="0" * 64, code="raise SystemExit()")
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"], "authentication failed")

    def test_reports_exceptions_without_stopping_the_agent(self) -> None:
        response = self.request("exec", code="raise ValueError('nope')")
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"], "ValueError: nope")
        self.assertIn("Traceback", response["stderr"])
        self.assertTrue(self.request("ping")["ok"])


if __name__ == "__main__":
    unittest.main()
