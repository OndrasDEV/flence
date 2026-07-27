# Flence Architecture

## Purpose

Flence is a local-first reverse-engineering suite. It combines a scriptable command-line interface, a terminal user interface, and isolated analysis workers behind one project and query service. The same service contract must be usable by a future desktop client without moving analysis logic into a frontend.

The architecture optimizes for:

- safe inspection of untrusted artifacts;
- repeatable, provenance-rich analysis;
- useful headless workflows before a graphical client exists;
- frontend independence; and
- incremental growth from one local process to persistent and remote workers.

## System context

```text
                    local IPC
  +-------------+  commands, queries, events  +------------------+
  | CLI / TUI / | <--------------------------> | project service  |
  | future GUI  |                              | (`flenced`)      |
  +-------------+                              +---------+--------+
                                                        |
                                scheduled jobs + result |
                                envelopes               |
                                                        v
                                              +---------+--------+
                                              | isolated workers |
                                              +---------+--------+
                                                        |
                                                        v
                                              parsers, analyzers,
                                              and plugins
```

All product clients use the same versioned protocol. A frontend may cache view state, but project truth lives in the service. Workers receive bounded inputs and produce candidate facts; they never write project state directly.

## Component boundaries

The names below are proposed Rust crate or binary boundaries. They are dependency boundaries, not a requirement that every crate exist on day one.

| Component | Responsibility | Must not do |
| --- | --- | --- |
| `flence-model` | Stable identifiers and domain types for artifacts, address spaces, functions, symbols, references, types, annotations, findings, and provenance | Perform I/O or depend on UI/runtime crates |
| `flence-protocol` | Versioned request, response, event, job, and worker-result envelopes | Contain analysis algorithms or storage details |
| `flence-project` | Project transactions, schema migrations, blob references, indexes, and validated result commits | Parse untrusted formats or expose raw database handles to clients |
| `flence-analysis` | Analysis pass contracts, dependency declarations, cancellation, budgets, and result builders | Assume a particular frontend or mutate project storage |
| `flenced` | Project lifecycle, query API, job scheduling, worker supervision, authorization, and event publication | Execute untrusted parser/plugin code in-process |
| `flence-worker` | Run one or more analysis passes in an isolated process and return bounded result envelopes | Open the project database or choose which results become authoritative |
| `flence-cli` | Scriptable commands and stable machine-readable output | Bypass the service contract or contain analysis logic |
| `flence-tui` | Interactive terminal views, navigation state, and command dispatch | Own project truth or call analyzer internals |

Dependency direction should be inward toward model and protocol types:

```text
CLI ----+
TUI ----+--> protocol --> service --> project
GUI ----+                    |
                            +--> analysis contracts --> worker

model is shared by protocol, project, and analysis contracts
```

Concrete persistence records should not leak into `flence-model`. Likewise, protocol types should use stable IDs rather than Rust memory layouts or database row IDs.

## Project and analysis model

### Identity and addressing

- An imported artifact receives a stable project-scoped ID and a content digest.
- Original bytes are immutable. Re-importing identical bytes may reuse the same blob.
- Locations are represented as `(address_space_id, offset)`, not as an unqualified integer. File offsets, virtual addresses, runtime addresses, and processor-specific spaces remain distinguishable.
- Functions, symbols, and findings have stable IDs so renames and re-analysis do not break references from comments or clients.
- User assertions and tool-derived facts are stored separately. A user rename must not be silently overwritten by a new analyzer result.

### Provenance

Every derived fact records at least:

- the input artifact digest;
- producer and version;
- analysis pass and configuration digest;
- creation time;
- confidence when applicable; and
- parent finding IDs or source ranges when applicable.

This makes results explainable, cacheable, and invalidatable. Analysis output is a proposed change set; the service validates IDs, ranges, sizes, and quotas before committing it in one transaction.

### Storage

The initial local project format should use:

- a content-addressed blob directory for original and large derived artifacts;
- SQLite for structured metadata, annotations, job state, and indexes; and
- a small manifest containing the project format version and migration state.

The service is the only database writer. Clients access data through queries, and workers access only job-specific read-only material staged by the service. A project must remain inspectable when optional analyzer output is missing or stale.

## Service contract

The protocol has three surfaces:

1. **Commands** request state changes, such as importing an artifact, renaming a function, or scheduling analysis. Successful commands return stable IDs and a revision.
2. **Queries** read a consistent project revision, with pagination and explicit address-space semantics.
3. **Events** report committed project changes, job progress, diagnostics, and invalidation. Events are hints; a reconnecting client can always recover by querying from a known revision.

Rules for the first protocol:

- requests and responses carry a protocol version;
- errors use stable codes plus human-readable context;
- long-running work returns a job ID instead of holding a request open;
- commands accept an idempotency key where retries could duplicate work;
- list queries are bounded and paginated;
- cancellation is cooperative and has a deadline; and
- CLI `--json` output is derived from protocol response types, not terminal text.

Use a local named pipe on Windows and a Unix-domain socket on Unix. Do not listen on a network interface by default. The wire encoding can begin as length-delimited JSON for observability; it is replaceable as long as semantic protocol types remain independent of the encoding.

## Primary data flows

### Import

1. A client asks the service to import a path or byte stream.
2. The service reads with size limits, hashes the bytes while copying, and stores an immutable blob.
3. The service records the artifact and project revision transactionally.
4. Lightweight format detection is scheduled as a worker job; it is not trusted during import.
5. The service publishes the committed artifact and job events.

Passing a path means “copy these bytes into this project,” not “retain ambient access to this path.” This avoids later analysis observing changed files.

### Analysis

1. A client schedules a named analysis profile for an artifact.
2. The service expands it into a dependency-aware job graph and reuses valid cached results.
3. The supervisor starts an isolated worker with an explicit pass configuration, staged read-only inputs, time and memory budgets, and a cancellation channel.
4. The worker runs parser/analyzer/plugin code and streams bounded diagnostics or progress.
5. The worker returns a result envelope containing facts and provenance.
6. The service validates the envelope and commits it atomically, or rejects it without partially changing the project.
7. Clients receive an event and refresh affected queries.

Passes must declare their required inputs and outputs. Scheduling depends on those declarations, not hard-coded frontend sequences.

### Interactive query and edit

1. The TUI queries a window of functions, instructions, references, or strings at project revision `N`.
2. Navigation and selection remain local to the TUI.
3. A user edit is sent as a command with its expected base revision.
4. The service either commits it and returns revision `N+1`, or reports a conflict with enough information to refresh.

The TUI must tolerate job events arriving between queries. It does not hold locks while the user reads a view.

### Dynamic runtime analysis

Dynamic execution is an explicit analyzer profile, never an import side effect.
The service resolves a configured virtualization backend before enqueueing and
must not fall back to host execution when that backend or its image is missing.
The first backend is a policy-locked OCI/Docker launcher for `runtime-trace@1`:

1. The service verifies the immutable artifact and creates the ordinary
   job-scoped staging directory.
2. The launcher resolves the locally built runtime image to its SHA-256 image
   ID, then invokes the container CLI with a shell-free argument vector.
3. The staged directory is bind-mounted read-only into a disposable container.
   The guest has no network, a read-only root, no Linux capabilities,
   `no-new-privileges`, a non-root identity, bounded tmpfs scratch, and fixed
   memory, CPU, PID, output, and wall-time limits.
4. Cancellation or timeout terminates the CLI process and force-removes the
   deterministic, job-owned container name.
5. The entrypoint emits a final trusted completion record. The service requires
   it to match the container exit status, validates the bounded runtime report,
   and commits it through the same atomic job-result path as static analysis.

The provided Linux guest runs ELF targets directly and PE targets under Wine.
This is useful compatibility analysis, not a substitute for a Windows kernel.
Containers also share the Docker VM kernel; native Windows behavior uses the
separate disposable Hyper-V profile described below.
Backend identity, resolved image digest, guest OS, isolation policy, exit state,
duration, truncation, and captured output are result provenance.

The explicit `runtime-windows@1` profile uses a separate Hyper-V backend for
native Windows semantics. Its sealed Generation 2 parent VHDX is SHA-256
verified, while every job writes only to a fresh bounded differencing VHDX. The
VM has no network adapter or host share. A DPAPI-protected controller credential
opens a PowerShell Direct session over VMbus. A preinstalled SYSTEM broker owns
the request and completion record, while the artifact runs as a distinct
standard guest account. The broker creates the target suspended, assigns it to
a kill-on-close Windows Job Object before resume, and incrementally drains
bounded output. Protected host ownership manifests support exact startup and
pre-job reconciliation; a cleanup or reconciliation failure keeps the backend
unavailable. Success, cancellation, and target timeout all require verified VM
registration and job-directory removal.

## Security and trust boundaries

Artifacts, debug information, symbol files, analysis output, imported projects, and third-party plugins are untrusted inputs. The service and project store form the trusted computing base; clients are locally authorized but still send validated input.

### Worker boundary

Workers are separate OS processes. The supervisor should apply, as platform support permits:

- a dedicated temporary working directory;
- read-only, job-scoped input handles or staged files;
- no project database access;
- no inherited credentials or unnecessary environment variables;
- network denial by default;
- CPU time, memory, output-size, file-count, and wall-clock limits;
- process-tree termination on timeout or cancellation; and
- structured result validation before commit.

A process boundary alone is not a complete sandbox. Platform sandboxing belongs behind a worker-launch abstraction so Windows AppContainer/job-object, Linux namespace/seccomp, and macOS sandbox implementations can evolve independently.

### Plugin boundary

The initial plugin contract is an analysis-pass interface executed by workers. Plugins declare capabilities such as network access, external tool execution, or additional file access. Undeclared capabilities are denied; elevated capabilities require explicit project/user approval and are recorded with the job provenance.

Do not load native third-party plugins into `flenced`. A later WebAssembly plugin runtime may provide a portable restricted tier, but it is not required for the first milestone.

### Service and local IPC

- Bind IPC to the current user and verify peer identity where the platform supports it.
- Generate per-service-session credentials when peer identity is insufficient.
- Reject protocol and project-format versions that cannot be handled safely.
- Treat filenames and analyzer messages as display data; never interpolate them into shell commands.
- Store project secrets separately from ordinary analysis metadata, if secrets are introduced at all.

Remote clients and workers require transport authentication, encryption, authorization, audit, and artifact-transfer policy. They are a later trust model, not a flag on the local socket.

## Failure and concurrency model

- A worker crash fails its job, not the service or project.
- Project mutations are atomic and increment a monotonically increasing project revision.
- Jobs have explicit states: queued, running, cancelling, succeeded, failed, and cancelled.
- Recoverable jobs may be retried from immutable inputs. A result commit is idempotent by `(job_id, attempt, result_digest)`.
- On startup, the service marks abandoned running attempts as interrupted and either reschedules or leaves them for user action.
- Database migration creates a backup or checkpoint before changing the project format and never runs inside a worker.
- Partial progress is diagnostic unless a pass explicitly defines independently valid batches. Diagnostic progress never becomes project truth.

## Evolutionary stages

### Stage 0: vertical slice

- Establish `model`, `protocol`, project storage, CLI, service facade, and worker protocol.
- The CLI may start an ephemeral service process automatically.
- Support import, artifact inspection, one bounded analysis pass, job status, query, and JSON output.
- Use one local worker at a time while preserving the scheduler contract.

Exit criterion: a test fixture can be imported, analyzed in a worker, queried through the CLI, and reopened without changing results.

### Stage 1: terminal product

- Add a persistent on-demand `flenced`, concurrent local jobs, cancellation, event subscriptions, and the TUI.
- Add symbols, functions, strings, cross-references, annotations, and provenance views.
- Harden worker resource controls and project recovery.

Exit criterion: CLI and TUI can attach simultaneously and converge after edits and completed jobs.

### Stage 2: extensibility

- Stabilize a versioned plugin SDK and compatibility policy.
- Add declarative analysis profiles, pass caching/invalidation, capability prompts, and optional external-tool adapters.
- Introduce a restricted portable plugin tier if demand justifies WebAssembly.

Exit criterion: an independently built plugin can fail or time out without corrupting the project or taking down the service.

### Stage 3: richer clients and distribution

- Add a desktop client against the existing protocol.
- Consider remote workers or collaborative projects only after introducing a separate authenticated network protocol and authorization model.

Exit criterion: no analysis or storage behavior is duplicated in the desktop client, and remote execution cannot broaden local worker permissions implicitly.

## Explicit non-goals for the initial product

- Feature parity with IDA, Ghidra, or Binary Ninja.
- A full decompiler, debugger, emulator, or live process instrumentation system.
- Multi-user cloud collaboration or a public network daemon.
- Executing imported binaries by default or outside an explicitly configured
  disposable runtime backend; patching never mutates the original artifact.
- In-process native third-party plugins in the service or clients.
- Supporting every executable format and architecture before the end-to-end contracts are stable.
- Making the TUI reproduce graph-heavy desktop interactions.
- Treating analyzer guesses as authoritative user annotations.
- A permanently running system-wide service; early versions may be launched on demand per user.

## Architectural fitness checks

The implementation should continuously test these properties:

- No client crate depends on project database internals or analyzer implementations.
- No worker can open the project database in integration tests.
- Killing a worker during every analysis phase leaves a readable project at the previous revision.
- Re-running a pass with identical immutable inputs and configuration produces the same semantic result digest, or documents why it cannot.
- CLI JSON is schema-tested and contains no presentation-only terminal formatting.
- A mock client can reconnect from an old revision and reconstruct current state using queries plus events.
- Fuzz tests cover protocol decoding, project manifest loading, and worker result validation before format-specific parsers are trusted.

## Related decisions

- [ADR-0001: Hybrid local service and isolated worker architecture](adr/0001-hybrid-local-service.md)
- [ADR-0002: CLI-first product with the TUI as a client](adr/0002-cli-first-tui-client.md)
