# Contributing to Flence

Thanks for your interest. Flence is pre-1.0 and the architecture is still
moving, so opening an issue before a large change will save you work.

Worth knowing up front: most of this codebase was written by AI models — chiefly
Claude (Anthropic) and GPT 5.6 (OpenAI), among others — under the maintainer's
direction. Two practical consequences. First,
if something looks structurally odd rather than deliberately designed, it may
well be — say so in an issue instead of assuming there is a hidden reason.
Second, you are welcome to use AI assistance in your own contributions; disclose
it in the pull request, and hold it to the same standard as anything else, which
means you have read it, you understand it, and you can defend it in review.

## Getting set up

Flence needs a Rust toolchain matching the `rust-version` in the workspace
manifest (currently 1.94) and uses edition 2024.

```bash
cargo build --workspace
cargo test --workspace
```

That is enough for everything except the dynamic-analysis backends. Those are
optional and are not exercised by the test suite:

- `runtime-trace@1` needs Docker and the locally built image:
  `docker build --tag flence-runtime:1 containers/runtime`
- `runtime-windows@1` needs Windows with Hyper-V and a provisioned template.
  See [the Hyper-V runtime guide](docs/hyperv-runtime.md). Flence cannot
  distribute a licensed Windows image, so provisioning is a manual step.

The Python agent has its own suite, using only the standard library:

```bash
cd python && python -m unittest discover -s tests -v
```

## Before you open a pull request

CI runs these on Linux and Windows, so run them locally first:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The workspace forbids `unsafe_code` in Rust crates and treats all Clippy lints
as warnings, which CI escalates to errors. The Hyper-V guest broker
(`virtualization/hyperv/guest-runner.ps1`) is PowerShell with embedded C# and is
outside that rule by necessity.

## What makes a change easy to review

- One logical change per pull request.
- Tests for new behavior. Most crates keep unit tests inline in the module
  under test; follow the pattern in the crate you are touching.
- Note in the PR description whether you exercised the runtime backends, since
  CI cannot.
- If your change alters what the sandbox enforces or what it protects against,
  update [SECURITY.md](SECURITY.md) in the same PR. The accuracy of that
  document matters more than its brevity.

## Architecture

Read [docs/architecture.md](docs/architecture.md) first, then the ADRs in
[docs/adr/](docs/adr/) for the reasoning behind the local-service split and the
CLI-first client model.

The dependency direction is one-way: `flence-model` sits at the bottom, then
`flence-store` and `flence-protocol`, then `flence-engine`, then `flence-service`,
with `flence-cli` and `flence-tui` as clients and `flence-worker` as an isolated
analysis process. Presentation code does not reach into storage, and the engine
does not know what a terminal is. Please keep it that way.

## Reporting security issues

Do not use the public issue tracker. Follow [SECURITY.md](SECURITY.md).

## Licensing of contributions

Contributions are dual-licensed under Apache-2.0 and MIT, matching the project.
By submitting a pull request you agree that your contribution may be licensed
under both, as described in the Apache-2.0 license section 5. There is no
separate CLA.

## Code of conduct

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
