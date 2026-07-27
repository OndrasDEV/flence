## What this changes

<!-- A sentence or two. Link the issue if there is one. -->

## Why

<!-- The problem being solved, if it isn't obvious from the above. -->

## Verification

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] Added or updated tests covering the change

Runtime backends CI cannot exercise — note what you actually ran:

- [ ] `runtime-trace@1` (Docker) exercised
- [ ] `runtime-windows@1` (Hyper-V) exercised
- [ ] Not applicable to this change

## Security-relevant?

- [ ] This changes what the sandbox enforces or what it protects against, and
      I updated [SECURITY.md](../blob/main/SECURITY.md) accordingly
- [ ] No effect on the isolation boundary
