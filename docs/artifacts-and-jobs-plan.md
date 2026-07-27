# Artifacts and Jobs Implementation Plan

## Goal

Turn the existing Artifacts and Jobs protocol/TUI placeholders into one complete
reverse-engineering workflow:

```text
import file -> store immutable bytes -> inspect artifact -> queue analysis
-> run isolated worker -> validate result -> persist result -> show job/artifact state
```

The service remains the only project writer. Clients send protocol requests,
and workers receive immutable, job-scoped inputs without access to project
metadata or the project database.

## Target user flow

The first finished slice should support this CLI workflow:

```text
flence artifact import <PROJECT> <FILE>
flence artifact list <PROJECT>
flence artifact info <PROJECT> <ARTIFACT_ID>
flence analyze <PROJECT> <ARTIFACT_ID> --analyzer inspect-header
flence jobs list <PROJECT>
flence jobs show <PROJECT> <JOB_ID>
flence jobs cancel <PROJECT> <JOB_ID>
```

The TUI should provide the same capabilities through the service protocol:

- Artifacts lists imported files and shows identity, digest, size, detected
  format, architecture, and import time.
- `i` opens an import-path prompt.
- `a` schedules the default analysis profile for the selected artifact.
- Jobs lists queued, running, completed, failed, and cancelled jobs.
- `c` cancels the selected queued or running job.
- Progress and completion update without reopening the project.
- `--read-only` disables import, analysis, and cancellation actions.

## Decisions to make before implementation

These decisions are narrow enough to make in the first implementation change:

1. Use SHA-256 as the initial content identity. Store digests in the explicit
   form `sha256:<hex>` so another algorithm can be introduced later.
2. Store immutable bytes below `.flence/blobs/sha256/<prefix>/<digest>`.
   Artifact records refer to blobs; they never retain ambient access to the
   original source path.
3. Introduce SQLite at `.flence/project.db` for artifact, job, event, and
   analysis-result metadata. Keep `project.meta` as the small format/version
   bootstrap file.
4. Use a migration table from the first database schema. Schema updates are
   forward-only and transactional.
5. Keep one in-process scheduler and one worker at a time initially. The queue
   contract must support concurrency later without changing client semantics.
6. Use length-delimited JSON for the first service/worker wire encoding. The
   Rust protocol enums remain independent from that encoding.
7. Implement `inspect-header` as the first real analyzer. It identifies a
   bounded set of PE, ELF, Mach-O, and raw-file properties without executing
   imported code.

## Data model

### Artifact record

An artifact record needs at least:

| Field | Purpose |
| --- | --- |
| `id` | Stable `ArtifactId`, independent of filename and digest |
| `project_id` | Owning project |
| `blob_digest` | SHA-256 content identity |
| `size` | Imported byte length |
| `display_name` | User-facing name |
| `source_name` | Original filename only, not an access path |
| `kind` | Binary, memory dump, debug symbols, archive, or raw data |
| `format` | Unknown, PE, ELF, Mach-O, archive, or other detected format |
| `architecture` | Unknown or detected processor architecture |
| `imported_at` | UTC import time |

Multiple artifact records may refer to the same blob. Re-importing identical
bytes therefore avoids another byte copy without silently replacing the
existing artifact record.

### Job record

| Field | Purpose |
| --- | --- |
| `id` | Stable `JobId` |
| `artifact_id` | Immutable input artifact |
| `analyzer` / `analyzer_version` | Reproducible producer identity |
| `config_digest` | Identity of analyzer options/profile |
| `priority` | Background, normal, or interactive |
| `state` | Current persisted lifecycle state |
| `progress` | Basis points from 0 through 10,000 |
| `attempt` | Worker attempt number |
| timestamps | Created, started, and finished times |
| `error_code` / `error_message` | Stable failure details when applicable |
| `result_digest` | Identity of the validated output envelope |

Use one lifecycle everywhere in model, protocol, storage, and UI:

```text
queued -> running -> completed
                 -> failed
                 -> cancelling -> cancelled
queued -----------------------> cancelled
```

Terminal states are immutable. Retrying creates a new attempt or a new job;
it does not move a completed record back to running.

### Job event record

Persist state transitions, progress, and diagnostics as append-only events with
a monotonically increasing sequence. The current job row is the query-friendly
snapshot; events support TUI refresh, CLI follow mode, debugging, and later IPC
reconnection.

## Implementation milestones

### Milestone 1: align shared contracts

Update `flence-model` and `flence-protocol` before adding persistence:

- add content digest and artifact provenance types to the model;
- use one artifact representation instead of duplicating model and protocol
  concepts;
- align `JobState` names and transitions across both crates;
- add timestamps/configuration identity needed for stable summaries;
- add pagination to artifact and job list requests before their output grows;
- return `Option` for artifact lookup, matching job lookup semantics;
- add stable protocol errors for no open project, read-only project, invalid
  state transition, missing blob, and unknown analyzer.

Exit criterion: model and protocol tests prove valid/invalid job transitions,
digest validation, bounded pagination, and backward-compatible v1 negotiation.

### Milestone 2: content-addressed artifact storage

Add storage primitives in `flence-store`:

1. Stream the source file into a temporary file while hashing and counting
   bytes. Never load the entire artifact into memory.
2. Enforce a configurable maximum import size and reject non-regular files.
3. Flush the temporary file, verify its digest, then atomically rename it into
   the blob directory. If the blob already exists, verify its size and discard
   the temporary copy.
4. Insert the artifact record in one SQLite transaction only after the blob is
   durable.
5. Implement artifact get/list queries and blob opening by digest.
6. On failure, leave no artifact row pointing at a missing or partial blob.

Exit criterion: importing the same fixture twice produces two stable artifact
records referencing one blob; interruption before commit leaves a readable
project with no partial record.

### Milestone 3: artifact service, CLI, and TUI

Implement `ArtifactRequest::{Import, List, Get}` in `LocalService` and the
engine. The service must require an open project, reject imports when opened
read-only, and map storage errors to stable protocol errors.

Add CLI commands with human-readable output. Add `--json` only after response
schemas are covered by golden tests. Populate the TUI Artifacts tab from
`ArtifactResponse`; keep selection and filter text inside the TUI.

Exit criterion: a file imported by the CLI appears immediately in a refreshed
TUI and remains after closing/reopening the project.

### Milestone 4: persisted job queue and scheduler

Implement job storage and a small service-owned scheduler:

- enqueue validates the artifact and analyzer before committing `queued`;
- scheduling is priority first and FIFO within a priority;
- claim and `queued -> running` happen transactionally;
- progress updates are monotonic and rate-limited before persistence/events;
- cancellation is idempotent for queued, cancelling, and terminal jobs;
- startup marks abandoned running attempts as interrupted/failed until an
  explicit retry policy is added;
- only the scheduler changes job lifecycle state.

Start with one running job. Hide concurrency behind a scheduler configuration
so increasing the limit later does not change the storage or protocol model.

Exit criterion: queue order, restart recovery, monotonic progress, invalid
transitions, and cancellation are integration-tested without a real analyzer.

### Milestone 5: isolated worker transport and first analyzer

Turn `flence-worker` into a supervised child process:

1. Negotiate protocol version and analyzer capabilities.
2. Send a bounded `AnalysisTask` referencing a staged read-only blob.
3. Run `inspect-header` with time, memory, diagnostic, and output limits.
4. Stream progress/diagnostics and accept exactly one terminal worker event.
5. Treat EOF, malformed frames, timeout, or process failure as a failed attempt.
6. Validate every returned product, digest, range, and metadata field in the
   service before an atomic result commit.
7. Ensure killing the worker never makes the project unreadable.

The first analyzer should report format, architecture, endianness, image base,
and basic header diagnostics. It must not execute the artifact or invoke a shell.

Exit criterion: a PE/ELF fixture is imported, inspected out-of-process, updated
with detected metadata, and queryable after restart. A crashing fixture fails
only its job.

### Milestone 6: jobs in CLI and TUI

Implement analysis and job requests in the service, then add:

- CLI: analyze, list, show, cancel, and follow;
- TUI: job table, state colors, progress, diagnostics summary, and selected-job
  detail;
- event-driven updates when local IPC/event subscriptions arrive;
- bounded polling as the temporary in-process TUI mechanism.

When mutation controls land, make the TUI read/write by default and add an
explicit `--read-only` mode. All TUI actions still go through protocol requests.

Exit criterion: schedule from the TUI, observe queued/running/completed state,
cancel a job, and see identical state from the CLI.

## Suggested delivery order

Keep changes reviewable and always leave the workspace runnable:

1. Contract alignment and schema design.
2. SQLite bootstrap/migrations and blob store.
3. Artifact service plus CLI.
4. Artifact TUI.
5. Job persistence plus deterministic mock scheduler.
6. Worker framing/supervision plus `inspect-header`.
7. Job CLI/TUI and cancellation.
8. Crash, restart, fuzz, and large-file hardening.

## Verification matrix

| Layer | Required checks |
| --- | --- |
| Model | Digest parsing, ID validation, job state-transition tests |
| Store | Migration, transaction rollback, deduplication, missing/corrupt blob tests |
| Service | Open/read-only rules, request mapping, stable error codes, idempotent cancellation |
| Scheduler | Priority/FIFO order, restart recovery, progress monotonicity, concurrency limit |
| Worker | Protocol negotiation, malformed frames, timeout, crash, oversized output |
| CLI | Exit codes, human output, later JSON golden schemas |
| TUI | State/reducer tests, narrow rendering, import prompt, selection, job updates |
| End to end | Import fixture, analyze in child process, reopen, query identical persisted result |

Security-focused fuzz targets should cover the project database migration
boundary, manifest loading, worker frame decoding, and worker result validation.

## Deferred until this slice is stable

- Disassembly, decompilation, debugging, emulation, and binary execution.
- Multiple concurrent workers and remote workers.
- Third-party plugin loading or a plugin SDK.
- Automatic recursive archive extraction.
- Public network IPC or multi-user collaboration.
- Garbage-collecting unreferenced blobs; retain them initially and add audited
  garbage collection after project transactions are mature.

## Definition of done

Artifacts and jobs are complete for the first product slice when:

- imported bytes are immutable, content-addressed, deduplicated, and reopenable;
- CLI and TUI show the same artifact and job state through the protocol;
- one real analysis pass runs in a separate supervised process;
- cancellation, failure, restart, and malformed worker output cannot corrupt the
  project;
- every derived result has input, producer, version, configuration, and result
  provenance; and
- the full import/analyze/reopen workflow is covered by an automated end-to-end
  test.
