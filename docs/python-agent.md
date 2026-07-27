# Cooperative Python process execution

Flence can execute Python code inside a running Python interpreter when that
interpreter explicitly installs the Flence agent. This is a cooperative local
control channel, not arbitrary process injection: Flence does not call
`OpenProcess`, `ptrace`, inject a DLL, create a remote thread, or attach a
debugger to an unmodified process.

## Enable a process

Install the package from this checkout, or put `python` on `PYTHONPATH`, then
opt in from the application itself:

```powershell
python -m pip install -e .\python
```

```python
from flence_agent import install

flence_agent = install()
```

The module retains the handle until interpreter shutdown. Calling
`flence_agent.close()` removes the registration and stops accepting requests.
Only processes that call `install()` appear in Flence:

```powershell
cargo run -p flence-cli -- python list
cargo run -p flence-cli -- python exec 1234 --code "print('hello from', __name__)"
cargo run -p flence-cli -- python exec 1234 --file .\inspection.py
```

Injected code is compiled as `<flence>` and executes against the target's
`__main__` globals on the agent thread. This makes existing application globals
available, but APIs that require the Python main thread may not work.

Rust callers can use the same bounded API:

```rust
let processes = flence_python_agent::discover_python_processes()?;
let output = flence_python_agent::execute_in_python_process(pid, "print(state)")?;
```

## Security and operational limits

- The agent binds only to IPv4 loopback and writes a random 256-bit capability
  token to its per-user registration file. Every request must present it.
- On Unix, the agent requires its registry directory to be owned by the current
  user and mode `0700` or stricter. Registration files are mode `0600`.
- Requests are capped at 64 KiB of UTF-8 code. Captured stdout and stderr are
  bounded, and the Rust client rejects responses above 256 KiB.
- Code has all permissions and access of the target process. Enable the agent
  only in processes you own and only while local execution is intended.
- The client stops waiting after ten seconds, but Python cannot safely kill a
  running thread. Code that outlives that timeout may continue in the target.
- Redirecting stdout/stderr is process-global in CPython, so output from another
  target thread may be captured while an execution request is active.

The default registry is `%LOCALAPPDATA%\Flence\python-agents` on Windows,
`$XDG_RUNTIME_DIR/flence/python-agents` when available on Unix, and otherwise a
`flence-python-agents` directory below the platform temporary directory. Set
`FLENCE_PYTHON_AGENT_DIR` to the same absolute path in Flence and the Python
target to override it.
