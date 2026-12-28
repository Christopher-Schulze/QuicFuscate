# Contributing to QuicFuscate

Thank you for your interest in contributing! This document explains how to set up your environment, the development workflow, coding standards, and how to submit high-quality pull requests that fit the project's architecture and quality bar.

QuicFuscate is a Cargo workspace. The product runtime stays in the root `quicfuscate` package. Leaf crates live under `crates/`. Documentation is centralized in `docs/DOCUMENTATION.md`.


## Table of Contents
- Project Architecture
- Getting Started
- Local Build & Tests
- Quality Gates (must pass)
- Coding Standards
- Module Boundaries & Layout
- Stealth Profiles & Fingerprints
- Configuration & Docs
- Commit Messages & Branches
- Pull Request Checklist
- Issue Reporting & Repro Steps
- Security & Responsible Disclosure


## Project Architecture
- Workspace root under `src/`, with leaf crates under `crates/`
  - `src/core.rs` - QUIC session and I/O core
  - `crates/qf-crypto/` - packet protection. rustls AES-128-GCM is the handshake and stealth payload. `off` and `performance` use libaegis AEGIS-128L after authentication
  - `crates/qf-fec/` - FEC backend. The root `src/fec/` module is the compatibility projection
  - `src/stealth/` - DoH, HTTP/3 masquerading, TLS Cover, fingerprinting, Reality cover targets, QPACK helpers
  - TLS fingerprints: rustls builds the ClientHello, shaped by the persona catalog (no on-disk profiles required). Optional external base64 dumps under top-level `browser_profiles/` are used by the TLS utility scripts for auditing only.
- Script workflow
  - Consolidated build/test/audit/bench scripts under `scripts/{build,benchmarks,tests,utils}/`
  - New portable tooling goes into `scripts/tooling/` as plain JavaScript and is run with `bun scripts/qf.js <command>`
- Documentation (English only)
  - `docs/DOCUMENTATION.md` - single file of truth
  - `docs/todo.md` and `docs/todo/*.md` - local task and readiness truth, excluded from the public Git tree
  - `docs/MAP.md` - repository map and wiring index

The design favors consolidation into well-organized module directories (`src/fec/`, `src/crypto/`, `src/stealth/`, `src/optimize/`, `src/transport/`). Each directory has a `mod.rs` root with focused sub-modules. Do not duplicate logic across modules or introduce parallel implementations.


## Getting Started
Prerequisites:
- Rust stable, selected by `rust-toolchain.toml` (`channel = "stable"`). No MSRV is promised. The version contract in `config/tool-versions.env` is `RUST_TOOLCHAIN="stable"`
- Git
- Bun, version `BUN_VERSION` in `config/tool-versions.env`. It runs the developer tooling and builds the frontends. It is not needed to run the product
- Some Linux network-namespace, installer and platform tests are still shell scripts and need Bash and root

## Build, Test and Check
One command line covers all platforms, including Windows without a Unix shell:
```bash
bun scripts/qf.js help          # list all commands
bun scripts/qf.js test          # Rust tests of the packages you changed
bun scripts/qf.js test qf-fec   # one package, optionally with a test name filter
bun scripts/qf.js test all      # every test exactly once
bun scripts/qf.js lint          # formatting and strict Clippy
```
Build with `cargo build`. Use `--release` only for benchmarks and releases.

On a developer machine the tooling runs one heavy job at a time, at low priority and with two compiler jobs, so other work stays responsive. The lock file `~/.cache/heavy-build.lock` is shared by all projects that use it. CI runs without these limits.

New tooling is plain JavaScript in `scripts/tooling/` with JSDoc types, checked by `bun scripts/qf.js check types`. It needs no install step and no `node_modules`.

## Quality Gates (must pass)
Before opening a PR, all of the following must be true:
- No panics or stubs in runtime code: no `unwrap/expect/panic!/todo!/unimplemented!`
- No debug prints in runtime code: no `dbg!/println!/eprintln!`
- Proper error handling and logging (`log` macros) with actionable messages
- `bun scripts/qf.js test all` and `bun scripts/qf.js lint` are clean
- The CI jobs pass


## Coding Standards
- Rust 2021 edition
- Prefer explicit error types or `anyhow` at boundaries; avoid silent failures
- Never `unwrap/expect` in runtime paths; use `?` and map errors with context
- Panics allowed only in tests and clearly unreachable code paths
- Logging: use `trace/debug/info/warn/error` consistently; no ad-hoc prints
- Public APIs must be documented; keep examples minimal and correct
- Performance-sensitive code paths should include rationale in comments


## Module Boundaries & Layout
- Keep the FEC logic consolidated in `src/fec/`. New submodules only when extracting large inline blocks
- Stealth functionality belongs in `src/stealth/` (DoH, TLS Cover, HTTP/3 masquerading, Reality cover targets, QPACK)
- QUIC stream/session internals stay in `src/core.rs`
- TLS fingerprint handling belongs to `src/stealth/` (in-memory generation + caching)

When adding new functionality, integrate with the closest primary module. Avoid duplicative helpers; prefer cohesive, well-named internal functions.


## Frontend Development

The Svelte 5 frontends and shared packages use Bun as package manager and runtime:

- **Web Admin**: `cd apps/svelte-admin && bun install && bun run dev --port 1430`
- **Desktop**: `cd apps/svelte-desktop && bun install && bun run dev`
- **Shared UI**: `packages/ui` (Svelte 5 components), `packages/theme` (CSS tokens)

Quality gates (run before PRs):
- `bun run check` - Svelte/TS type checking per app
- `bun run test:unit` - the canonical single-worker Vitest gate per app. It streams live output, reports a heartbeat every 60 seconds, enforces a 600-second process deadline, and verifies the full test inventory. `QF_FRONTEND_UNIT_TIMEOUT_MS` may lower the deadline for diagnostics or raise it to at most 3,600,000 ms.
- E2E: `bunx playwright test` via configs in `apps/svelte-admin/playwright.config.ts` and `apps/svelte-desktop/playwright.config.ts`

Component conventions:
- One component per `.svelte` file, PascalCase naming
- Shared presentational components go in `packages/ui/`
- App-specific components in `apps/<app>/src/lib/components/`
- Tests mirror source structure under `scripts/tests/frontend/<app>/unit/`


## Stealth Profiles & Fingerprints
- rustls builds the real ClientHello. The persona catalog only shapes it, no on-disk profiles are required.
- Server raw-IP fingerprint normalization is connection-frozen with the TLS/H3 persona and runs only after decoded TUN/MASQUE uplink. Preserve disabled byte identity, SYN-only TCP policy, fragments, PMTUD messages, and checksums.
- Changes to network-stack profiles require exact packet vectors, `rt-core-connection-basics`, `rt-stealth-config-toml`, and the `fingerprint_normalizer` allocation/throughput benchmark.
- If you maintain external base64 dumps (`.chlo`/`.chlo.b64`) for auditing, place them under top-level `browser_profiles/` and use the TLS utility scripts to decode/verify and generate sidecars.
- Use the CLI to list available fingerprints and verify selection
- Ensure TLS Cover and real TLS fingerprint modes remain consistent with the profile set

### Fingerprint refresh policy (persona catalog)
The persona catalog lives in code (`crates/qf-stealth/src/fingerprint_profile.rs`
UA constants + `tls_profile.rs` descriptors). rustls owns the ClientHello.
`PROFILE_CATALOG_SNAPSHOT` marks the capture date; the
`fingerprint_freshness` audit gate fails the audit suite once the snapshot is
older than 6 months.

Refresh procedure, per release cadence (or whenever the gate fires):
1. Check the current stable channel versions of Chrome/Edge, Firefox,
   Safari/iOS, Opera, Brave and update the UA constants + snapshot date.
2. Verify the wire shape, not just strings: `cargo test --offline --lib every_supported_persona_controls_the_real_rustls_client_hello_order`. Compare that rustls hello with current browser captures. Do not mint a synthetic hello for the comparison.
3. Keep the mandatory-for-QUIC fields honest: `quic_transport_params`
   (0x0039) must always ride h3-first hellos, and TLS 1.2 cipher suites must never appear in an
   h3-first hello - both are regression-tested in `tls_cover.rs`.


## Configuration & Docs
- `docs/DOCUMENTATION.md` is the single source of truth. Update it for any user-facing change:
  - CLI flags, environment variables (`QUICFUSCATE_*`), configuration keys
  - Stealth behavior, profile storage paths, defaults
- Keep `docs/todo.md`, relevant TODO detail files, and `docs/MAP.md` aligned when task status, release gates, architecture, or wiring truth changes
- Keep `README.md` concise; link to `DOCUMENTATION.md` for deep detail
- Always update `config/quicfuscate.toml` when adding/removing config keys


## Commit Messages & Branches
- Branch naming: `feature/<short>`, `fix/<short>`, `docs/<short>`, `refactor/<short>`
- Conventional style is appreciated: `feat: ...`, `fix: ...`, `docs: ...`, `refactor: ...`, `perf: ...`, `test: ...`, `ci: ...`
- Make logical, small commits; keep messages imperative and focused


## Pull Request Checklist
Please verify before opening a PR:
- [ ] Code compiles on all targets supported by CI
- [ ] `cargo test --features rust-tests` passes locally
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes locally
- [ ] `bun scripts/qf.js check source`, `check docs`, `check deps` and `check versions` pass
  - [ ] `docs/DOCUMENTATION.md` updated (flags, env, config, behavior)
  - [ ] `docs/todo.md`, relevant TODO detail files, and `docs/MAP.md` updated when task status, release gates, architecture, or wiring truth changed
  - [ ] `config/quicfuscate.toml` updated if config changed
  - [ ] `README.md` updated where user entry points changed
  - [ ] Added clear rationale in code comments for complex/critical sections

PRs that break the consolidation principles (e.g., re-adding `src/fec/*` trees) will be asked to rework.


### Issue Reporting & Repro Steps
- Use descriptive titles, include platform, CPU arch, and relevant features/modes (e.g., FEC mode, MASQUE, or `io_uring`)
- Provide exact commands and configs used (`config/quicfuscate.toml` snippet or flags)
- Attach logs if possible (sanitize secrets)
- For performance regressions, include throughput/latency numbers and hardware


## Security & Responsible Disclosure
If you believe you've found a security issue, please report it privately to the maintainers. Do not open a public issue until coordinated disclosure is agreed.

By submitting a contribution you agree to license your work under the project's license.

## Questions & Contact
For inquiries, open a GitHub issue or write to the public email listed on the repository owner's GitHub profile (christopher.schulze.github@proton.me).

## License

This project is licensed under the MIT License. See [LICENSE](../LICENSE) for details.
