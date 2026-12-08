## What changed

<!-- One paragraph. Explain why, not only what. -->

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `cargo test --doc --workspace`
- [ ] `cargo build --release --workspace`

If tracing behaviour changed, state the fixture and the observed report/exit
code. If benchmarks changed, include the host and raw commands, not only the
median.

## Risk and scope

- Does this touch redaction, storage schema, the exit/stdio contract or
  `unsafe`? If yes, link the issue/ADR.
- Anything not verified, skipped or still a hypothesis?
- No raw traces, secrets or absolute host paths are included in this PR.
