# Flence

[![CI](https://github.com/OndrasDEV/flence/actions/workflows/ci.yml/badge.svg)](https://github.com/OndrasDEV/flence/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust 1.94+](https://img.shields.io/badge/rust-1.94%2B-orange.svg)](https://www.rust-lang.org)

Flence is a CLI-first reverse-engineering suite built around a local analysis
service and isolated workers. The terminal UI and future desktop clients are
frontends over the same project model and protocol.

The artifact/import job pipeline, bounded static analysis, immutable patching,
and an opt-in OCI runtime-analysis backend are implemented.

> **Status:** pre-1.0. The architecture is settling but interfaces still change
> without deprecation periods. Flence executes untrusted binaries — read
> [SECURITY.md](SECURITY.md) for what the isolation does and does not promise
> before pointing it at anything hostile. This code was written primarily by AI
> models and has not been independently audited; see
> [how this code was written](#how-this-code-was-written). It comes with no
> warranty and you use it at your own risk — see [Disclaimer](#disclaimer).

## Design

- [System architecture](docs/architecture.md)
- [Artifacts and jobs implementation plan](docs/artifacts-and-jobs-plan.md)

## Workspace

- `flence-model`: shared domain concepts and validated identifiers
- `flence-python-agent`: opt-in control channel for cooperating Python processes
- `flence-protocol`: versioned client/service and service/worker messages
- `flence-sandbox`: policy-locked OCI launcher for dynamic-analysis jobs
- `flence-store`: durable local project storage
- `flence-engine`: application workflows independent of presentation
- `flence-service`: project authority and protocol dispatcher (`flenced`)
- `flence-cli`: scriptable command-line client
- `flence-tui`: interactive terminal client
- `flence-worker`: isolated analysis process entry point

## Try it

```text
cargo build --workspace
docker build --tag flence-runtime:1 containers/runtime
cargo run -p flence-cli -- runtime backends
cargo run -p flence-cli -- python list
cargo run -p flence-cli -- python exec <PID> --code "print('hello from Flence')"
cargo run -p flence-cli -- project create demo-project
cargo run -p flence-cli -- artifact import demo-project path/to/binary
cargo run -p flence-cli -- artifact list demo-project
cargo run -p flence-cli -- analyze demo-project <ARTIFACT_ID> --analyzer inspect-header
cargo run -p flence-cli -- analyze demo-project <ARTIFACT_ID> --analyzer runtime-trace
cargo run -p flence-cli -- analyze demo-project <ARTIFACT_ID> --analyzer runtime-windows
cargo run -p flence-cli -- dump demo-project <ARTIFACT_ID>
cargo run -p flence-cli -- jobs list demo-project
cargo run -p flence-cli -- jobs result demo-project <JOB_ID>
cargo run -p flence-cli -- jobs result demo-project <JOB_ID> --kind functions
cargo run -p flence-cli -- jobs result demo-project <JOB_ID> --kind strings --offset 0 --limit 100
cargo run -p flence-cli -- project info demo-project
cargo run -p flence-cli -- project list .
cargo run -p flence-service -- probe
cargo run -p flence-tui
cargo run -p flence-tui -- demo-project
cargo run -p flence-tui -- --read-only demo-project
cargo run -p flence-worker -- probe
```

Run `flence-tui` without a path to create, open, or discover projects in the
launcher. Inside a project: arrow keys or `hjkl` navigate, and the mouse works
throughout (click tabs/rows/headers, double-click to open, wheel to scroll).
Every table supports `/` incremental filtering with highlighting and `s` (or a
header click) for sorting. `i` imports a binary through a file browser
(`Ctrl+O` switches to typed-path entry), `a` analyzes the selected artifact
with a choice of analyzer (`inspect-header`, `metadata-dump`, `runtime-trace`,
or `runtime-windows`) and priority.
Jobs: `f` cycles the state filter, `c` cancels after confirmation, and `Enter`
on a completed job opens Results. Result views are selected with `0`-`6`
(summary, sections, strings, functions, symbols, signatures, runtime); `Enter` on a row
shows every field untruncated. In the Strings view, `e` edits the selected
value; the replacement must have the same encoded byte length, and Flence
creates a new patched artifact without modifying the original. `r` refreshes,
`?` shows help generated from the live keymap, `q` or `Ctrl+C` quits.

Project metadata is stored in `.flence/project.db`; imported bytes are immutable
SHA-256 blobs below `.flence/blobs/sha256`. The static analyzers run in the
separate `flence-worker` process without executing imported code.
`inspect-header` is the fast format probe. `metadata-dump` reads PE, ELF, and
Mach-O metadata and reports
sections, named symbols/functions, absolute file offsets, virtual addresses,
printable ASCII/UTF-8/UTF-16 strings, and exact function-prefix byte signatures.
Malformed or unsupported inputs still get a bounded raw-string pass. The dump is
limited to 256 MiB of input, 256 sections, 1,024 strings, and 1,024 symbols.

## Cooperative Python execution

A Python application can explicitly install the bundled `flence_agent`, after
which `flence python list` discovers it and `flence python exec` runs bounded
UTF-8 code against its `__main__` globals. The channel is loopback-only and
authenticated with a per-process capability token. Flence does not attach to or
modify unregistered Python processes. See the [Python agent guide](docs/python-agent.md)
for setup, API usage, and the execution/threading limits.

## Dynamic runtime analysis

`runtime-trace@1` executes the staged artifact only inside the locally built
`flence-runtime:1` OCI image. Flence probes Docker and the image before creating
a job; an unavailable backend returns a clear error and never falls back to
executing the artifact on the host. Each job gets a disposable container with
networking denied, a read-only root filesystem and input mount, all Linux
capabilities dropped, `no-new-privileges`, an unprivileged UID, and fixed CPU,
memory, PID, output, scratch-space, and wall-clock limits. Cancellation and
timeouts force-remove the named container. Runtime results record the resolved
image digest, backend version, policy, exit status, duration, and bounded
stdout/stderr.

Start Docker Desktop before building the image. Flence uses Docker Desktop's
absolute installed executable path on Windows; on other installations, set
`FLENCE_OCI_RUNTIME` to an absolute Docker-compatible CLI path. The backend
catalog reports whether the daemon and the required Linux/amd64 image are ready.
Runtime jobs accept only x86/x86-64 ELF and PE artifacts.

`runtime-windows@1` is the native-Windows backend. It creates a fresh
Generation 2 Hyper-V VM and differencing VHDX for each x86/x86-64 PE job,
removes every virtual NIC, uses PowerShell Direct instead of a network or host
share, and uses a trusted SYSTEM guest broker to launch the sample suspended as
the standard `FlenceRunner` account. The broker assigns the target to its Job
Object before resume and keeps request/result files inaccessible to the sample.
Flence reconciles exact owned leftovers before admission and verifies VM/disk
removal before completing or cancelling a job. The sealed parent VHDX is
checked against its SHA-256 image manifest again immediately before attachment.
Provisioning is intentionally separate because Flence cannot distribute a
licensed Windows image; follow [the Hyper-V runtime guide](docs/hyperv-runtime.md).

The OCI image runs x86/x86-64 ELF files directly and PE files through Wine,
with `strace` written to the captured stderr stream. Wine remains compatibility
analysis rather than a real Windows kernel; use `runtime-windows@1` when native
Windows user-mode behavior is required. Neither backend promises safe execution
of kernel drivers, hypervisor exploits, or firmware attacks. Use a dedicated,
fully patched analysis host for genuinely hostile samples.

## Intended use

Flence is for analyzing software you are authorized to analyze: your own
binaries, samples you have permission to examine, malware in a research or
incident-response capacity, and CTF or training material. Whether a particular
act of reverse engineering is lawful depends on the software, its license, and
your jurisdiction, and that determination is yours to make.

## How this code was written

Flence was written primarily by AI models — chiefly Claude (Anthropic) and
GPT 5.6 (OpenAI), among others — under the maintainer's direction. Most of the
Rust, the PowerShell guest broker, and the documentation in this repository is
AI-generated rather than hand-written.

This is stated plainly rather than buried, because Flence executes untrusted
binaries and its usefulness depends on its isolation being correct. The sandbox
policies are covered by tests and the limitations in [SECURITY.md](SECURITY.md)
are described honestly, but the code has had no third-party security audit, and
AI-generated code can carry subtle errors that a passing test suite does not
reveal. Read the policy in [`flence-sandbox`](crates/flence-sandbox/) and judge
it for yourself before trusting it with a sample whose containment matters to
you.

Bug reports are especially welcome for this reason. Contributions are reviewed
on their merits regardless of whether a human or a model wrote them.

## Disclaimer

Flence is provided "as is", without warranty of any kind, as set out in the
[MIT](LICENSE-MIT) and [Apache-2.0](LICENSE-APACHE) license texts. **You use it
entirely at your own risk.** The author and contributors accept no
responsibility or liability for any harm, damage, data loss, system compromise,
or other consequence arising from the use of this software.

Being specific about the two risks that actually matter here:

- **Executing samples.** Flence runs untrusted binaries, and its isolation can
  fail. A sample may escape the container or the virtual machine, damage or
  destroy the host and its data, establish persistence, or reach your network.
  You accept that risk when you run it. Analyze hostile samples only on a
  dedicated host you are prepared to lose, on a network segment you are prepared
  to lose.
- **Reverse engineering.** Establishing that you are permitted to analyze a
  given binary is entirely your responsibility. Whether a particular act of
  reverse engineering is lawful depends on the software, its license or terms of
  use, and your jurisdiction. The author and contributors accept no
  responsibility for any legal, contractual, or other consequence of what you
  choose to analyze with this tool.

Nothing in this repository is legal advice. If your intended use carries real
legal or operational risk, seek advice that applies to your own situation and
jurisdiction.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers
the build, the test commands CI enforces, and the one-way dependency direction
between crates. Security issues go through the Security tab rather than the
public tracker — see [SECURITY.md](SECURITY.md).

## License

Dual-licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or
  <http://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you, as defined in the Apache-2.0 license,
shall be dual-licensed as above, without any additional terms or conditions.
