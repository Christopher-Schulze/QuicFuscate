## What changes

<!-- The behavior that is different after this pull request, in one or two sentences. -->

## Why

<!-- The problem, issue number or measurement that motivates it. -->

## How it was verified

<!-- Exact commands and their results. Name anything that was not run. -->

## Checklist

- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] `cargo test --features rust-tests` passes
- [ ] Frontend changes: `bun scripts/qf.js test interface` and `bun scripts/qf.js test frontend` pass
- [ ] No `unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!`, `dbg!` or `println!` in runtime code
- [ ] `docs/DOCUMENTATION.md` matches changed flags, environment variables, config or behavior
- [ ] `docs/MAP.md` matches changed architecture or wiring
- [ ] `config/quicfuscate.toml` matches changed configuration
- [ ] No secrets, QKeys or private keys in code, logs or fixtures

See [CONTRIBUTING.md](../docs/CONTRIBUTING.md) for the full quality gates.
