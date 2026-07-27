# ADR-0001: Hybrid local service and isolated worker architecture

- Status: Accepted
- Date: 2026-07-15

## Context

Flence must inspect hostile binaries and metadata, preserve project state across sessions, expose the same analysis to multiple frontends, and eventually support richer clients. A monolithic CLI is easy to start but couples parsing, persistence, and presentation. A remote-first service adds deployment and authentication work before it provides user value.

## Decision

Use a local, per-user project service as the authority for project state, queries, job scheduling, and events. CLI, TUI, and future graphical clients communicate with it through a versioned local-IPC protocol.

Run format parsers, analyzers, external-tool adapters, and third-party plugins in separately supervised worker processes. Workers receive only job-scoped immutable inputs and return bounded result envelopes. They cannot open or write the project database. The service validates and atomically commits accepted results.

The service may be started on demand and exit when idle in early releases. Persistence of the process is an operational choice, not a different architecture.

## Consequences

### Benefits

- A parser or plugin crash does not take down the project authority.
- Every frontend observes one project model and one job lifecycle.
- Persistent jobs and a later desktop client do not require moving core logic.
- Immutable inputs and provenance make analysis reproducible and cacheable.

### Costs

- IPC, protocol compatibility, worker supervision, and result validation are required from the first vertical slice.
- Debugging crosses process boundaries.
- Effective sandboxing needs platform-specific implementations in addition to process isolation.

## Alternatives considered

- **Single-process library and clients:** lower initial overhead, but unsafe parser/plugin failures share the client process and project writes become difficult to coordinate.
- **Remote-first server:** supports collaboration sooner, but requires network authentication, authorization, artifact-transfer policy, and deployment before local workflows are proven.
- **Each client owns storage and workers:** avoids a service process, but duplicates orchestration and permits clients to disagree about project truth.

## Guardrails

- Only the service writes project metadata.
- Workers do not inherit ambient network, credential, or filesystem access.
- The local service does not listen on TCP by default.
- A future remote protocol is a separate security decision, not merely an exposed local endpoint.
- Protocol and worker-result decoders are versioned, bounded, and fuzz-tested.
