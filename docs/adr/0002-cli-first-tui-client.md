# ADR-0002: CLI-first product with the TUI as a client

- Status: Accepted
- Date: 2026-07-15

## Context

Reverse-engineering work mixes repeatable batch analysis with interactive exploration. Flence needs automation-friendly behavior early, while a terminal interface can provide a productive local workflow before a graph-heavy desktop client exists. If either frontend embeds analysis or storage behavior, the other becomes inconsistent and a future GUI must reimplement the product.

## Decision

Make `flence` a first-class, stable CLI and expose the TUI as `flence tui` (or an equivalent thin binary). Both are clients of the same versioned service protocol and contain no analysis or persistence logic.

CLI commands use stable exit codes and provide human-readable output plus schema-tested `--json`; streaming commands may additionally provide NDJSON. Long operations return or follow job IDs and support non-interactive cancellation.

The TUI owns only presentation and session state: panes, selection, navigation history, key bindings, and command-palette state. Project edits are service commands, and views refresh through bounded queries plus events. Terminal limitations are accepted; complex graph layout and visual debugging are reserved for a future desktop client.

## Consequences

### Benefits

- Automation, CI, research scripts, and reproducible reports are supported from the first release.
- CLI, TUI, and future GUI exercise the same project semantics.
- The TUI can evolve quickly without becoming a second core implementation.
- An ephemeral service can preserve a simple command experience while retaining architectural boundaries.

### Costs

- Even simple CLI commands pay process/IPC startup overhead.
- The protocol must support pagination, events, conflicts, and cancellation early enough for an interactive client.
- Machine-readable output becomes a compatibility surface requiring tests and versioning discipline.

## Alternatives considered

- **TUI-first monolith:** provides visible progress quickly, but encourages analysis and project state to leak into widgets and is difficult to automate.
- **Library-first with separate frontend integrations:** keeps reusable code, but allows each frontend to invent different job, concurrency, and persistence semantics.
- **Desktop-first:** better for graph-heavy workflows, but delays headless use and increases UI investment before the core model is validated.

## Guardrails

- A CLI or TUI feature is incomplete if it cannot be expressed through the service protocol.
- Human-readable terminal text is not a machine interface; `--json` schemas and exit codes are tested.
- TUI view state is disposable and never required to recover a project.
- The first TUI prioritizes lists, disassembly/pseudocode text, references, strings, annotations, and job status; it does not imitate every desktop visualization.
- A future desktop client must reuse the same command, query, and event semantics.
