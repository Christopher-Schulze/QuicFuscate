**Quick Links:** [Documentation](./docs/DOCUMENTATION.md) | [Contributing](./docs/CONTRIBUTING.md) | [Security](./SECURITY.md) | [Scripts Reference](./docs/DOCUMENTATION.md#scripts-reference) | [Configuration](./config/quicfuscate.toml) | [License](./LICENSE)

<br><br>

<div align="center">
  <img src="assets/logo/QuicFuscate.png" alt="QuicFuscate Logo" width="300">

  [![CI](https://img.shields.io/github/actions/workflow/status/Christopher-Schulze/QuicFuscate/ci.yml?branch=main&style=for-the-badge&logo=github&label=CI)](https://github.com/Christopher-Schulze/QuicFuscate/actions/workflows/ci.yml)
  [![Release](https://img.shields.io/github/v/release/Christopher-Schulze/QuicFuscate?style=for-the-badge&label=Release)](https://github.com/Christopher-Schulze/QuicFuscate/releases/latest)
  [![Downloads](https://img.shields.io/github/downloads/Christopher-Schulze/QuicFuscate/total?style=for-the-badge&label=Downloads)](https://github.com/Christopher-Schulze/QuicFuscate/releases)
  [![License](https://img.shields.io/github/license/Christopher-Schulze/QuicFuscate?style=for-the-badge&label=License)](./LICENSE)
  [![Rust](https://img.shields.io/badge/Rust-stable-000000?style=for-the-badge&logo=rust)](https://www.rust-lang.org/)
  [![QUIC](https://img.shields.io/badge/QUIC-Protocol-009DFF?style=for-the-badge&logo=internet-explorer)](https://datatracker.ietf.org/doc/html/rfc9000)
  [![HTTP/3](https://img.shields.io/badge/HTTP-3-FF6B6B?style=for-the-badge&logo=internet-explorer)](https://en.wikipedia.org/wiki/HTTP/3)
  [![Obfuscation](https://img.shields.io/badge/Obfuscation-Enabled-6A5ACD?style=for-the-badge)](#stealth-techniques)
  [![DPI-Resistant](https://img.shields.io/badge/DPI-Resistant-FF8C00?style=for-the-badge)](#stealth-techniques)
  [![FEC](https://img.shields.io/badge/FEC-RLNC%2BTetrys-9F7AEA?style=for-the-badge)](https://en.wikipedia.org/wiki/Forward_error_correction)
  [![AES-GCM](https://img.shields.io/badge/Encryption-AES--128--GCM-2B6CB0?style=for-the-badge)](https://datatracker.ietf.org/doc/html/rfc9001)
  [![AEGIS-128L](https://img.shields.io/badge/Performance-AEGIS--128L-2F855A?style=for-the-badge)](https://www.rfc-editor.org/rfc/rfc10032)
  [![SIMD](https://img.shields.io/badge/SIMD-Optimized-FFA500?style=for-the-badge&logo=cpu)](https://en.wikipedia.org/wiki/SIMD)
</div>

---

## Table of Contents

- [Introduction](#introduction)
- [Highlights](#highlights)
- [Runtime Layer Model](#runtime-layer-model)
- [Core Features](#core-features)
  - [Stealth Techniques](#stealth-techniques)
  - [Packet Protection](#packet-protection)
  - [Adaptive FEC](#adaptive-fec--recovery)
  - [StealthBrain](#adaptive-runtime-intelligence-stealthbrain)
  - [Control Plane](#server-authoritative-control-plane-qkey--admin-web)
  - [Performance Optimizations](#performance-optimizations)
- [Architecture Overview](#architecture-overview)
- [Project Status](#project-status)
  - [Surface Maturity](#surface-maturity)
  - [Feature Status Highlights](#feature-status-highlights)
  - [Development and Review Transparency](#development-and-review-transparency)
  - [Reviewer Truth Snapshot](#reviewer-truth-snapshot)
  - [Security Review Fast Path](#security-review-fast-path)
  - [Quality Evidence Snapshot](#quality-evidence-snapshot)
  - [Code Layout](#code-layout)
- [Technical Specifications](#technical-specifications)
- [Build Instructions](#build-instructions)
  - [Rust Core](#rust-core)
  - [Web Admin UI](#web-admin-ui)
  - [Desktop App](#desktop-app)
  - [Running the Tests](#running-the-tests)
- [Command-Line Usage](#command-line-usage)
  - [Configuration](#configuration)
- [Continuous Integration](#continuous-integration)
- [Releases](#releases)
  - [Downloads](#downloads)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)
- [Important Notice](#important-notice)

---

## Introduction
QuicFuscate is a stealth transport and VPN runtime built on a custom QUIC-based protocol with adaptive forward error correction and a multi-layered stealth stack. Designed for high-throughput, censorship-resistant operation with its own data-plane crypto, transport control, and stealth shaping - QuicFuscate is not a drop-in QUIC library or a standards-only optimization layer.

## Highlights
- Censorship-resistant runtime with browser-grade traffic observables
  (rustls-backed RealTLS, optional TLS Cover, HTTP/3/QPACK shaping, Reality cover targets, DoH, profile-coherent timing/padding; Core H3/MASQUE is the production TUN carrier and no standalone XOR obfuscation layer exists)
- Adaptive SIMD dispatch (AVX2/AVX-512/NEON) with runtime CPU feature detection for optimal performance paths
- Handshake and stealth modes use rustls AES-128-GCM. `off` and `performance` pin libaegis AEGIS-128L for the post-auth payload. `manual` can choose either.
  PFS by default via ephemeral X25519 key exchange
- Hybrid FEC (Adaptive RLNC + Tetrys-like Streaming) with ownership-preserving zero-overhead receive at 0% loss; escalates seamlessly under loss up to Wiedemann (GF(2^8), bitsliced, multi-U/block-BM with Rayon parallelization) and streaming burst (1 repair per N sources, partial-recovery toggle, SIMD-optimized GF(2^16) nibble paths)
- Zero-copy I/O with tunable memory pool and optional io_uring UDP fast path (Linux)
- Optional NAT traversal path discovery is default-off and reason-gated for connectivity fallback, roaming, or explicit mesh experiments; it is not a baseline stealth layer
- Active-probe mitigation with detector-driven escalation and Reality fallback proxying to avoid protocol disclosure under active scans
- Adaptive StealthBrain control loop for ACK policy, timing/padding shaping, MASQUE preference hints, and FEC interval/redundancy hints
- HTTP/3 Server Push cover traffic with profile-coherent bursts and runtime intensity control during stealth escalation
- Adaptive payload compression (zstd policy engine) with optional dictionary paths and telemetry-backed decisioning
- Server-authoritative control plane: Admin Web/API issues and revokes QKeys; server-side enforcement applies embedded stealth/FEC policy at runtime
- Modular script suite: build/utils, test runners (incl. fuzz), benchmarks (Criterion, FEC CSV),
  TLS fingerprint verification, and in-tree tooling (no external quiche dependency)
- Desktop client policy is server-authoritative by design: Stealth/FEC policy comes from issued QKeys and is displayed in the client without local override drift

## Runtime Layer Model

QuicFuscate organizes its runtime into four explicit layers. This layering defines how the codebase is structured and read.

### 1. Canonical Runtime/Product Path
- real user-facing runtime behavior
- production contract: transport, stealth, FEC, and data-plane crypto
- examples:
  - `src/core.rs`
  - `src/transport/connection/`
  - `crates/qf-crypto/` packet protection (rustls AES-128-GCM; libaegis AEGIS-128L for `off` and `performance`)
  - `src/fec/` public API (`auto` / `off` modes)

### 2. Adaptive Policy/Control
- runtime control loops that decide how capability is applied
- examples:
  - `src/brain.rs`
  - `src/stealth/`
  - `src/fec/` continuous auto-controller and target/family logic

### 3. Platform Acceleration
- hardware detection, SIMD dispatch, Linux fast paths, and owner-local hot-path helpers
- examples:
  - `src/optimize/`
  - `src/simd/`
  - `src/optimize/udp.rs`
  - `src/optimize/uring_batch.rs`

### 4. Compat/Test/Experimental
- compatibility surfaces, test parity checks, and explicitly feature-gated experimental code
- examples:
  - archived legacy MASQUE sources under `archive/`
  - `rust-tests` / `benches` hooks

Rule of thumb:
- visible product/runtime behavior belongs to layer 1
- adaptive decisions belong to layer 2
- hardware and kernel specialization belong to layer 3
- compatibility and validation machinery belong to layer 4

## Core Features

### Stealth Techniques
- **Curated Browser Fingerprints**: Curated browser/OS persona metadata (Chrome, Firefox, Safari, Edge) drives the real rustls ClientHello; deterministic in-memory metadata remains available for compatibility and audit inspection without an on-disk profile requirement<br>
- **Native TLS handshake profile selection + TLS Cover**: Applies native fingerprint-aligned TLS profiles and can emit a lightweight synthetic TLS Cover exchange for stealth traffic shaping<br>
- **Reality Cover Targets**: Probe traffic without a valid tunnel secret is relayed byte-transparent to configured cover hosts whose certificate the hop legitimately presents or relays
  - The client SNI always equals the certificate name of the hop - the removed domain-fronting path decoupled them and is gone (TODO-1048)<br>
  - Risk/Tradeoff: a target the hop cannot serve or relay produces relay failures, not a certificate mismatch<br>
- **HTTP/3 Masquerading**: Disguises traffic as standard HTTP/3 web traffic
  - Aligns ALPN, header sets, and framing to common web patterns<br>
- **MASQUE Tunneling**: Core HTTP/3 CONNECT-UDP/capsule carrier for authenticated TUN traffic
  - Selected by an active TUN bridge or `dynamic` escalation; the retired standalone manager is not part of the runtime<br>
- **Outer-Hop Fallback**: When the direct UDP dial is unreachable, stealth-family modes retry the connection exactly once through a configured MASQUE relay hop - never a per-packet transport flap<br>
- **TLS Profile Metadata**: Deterministic compatibility ClientHello metadata remains available in memory for audit and compatibility inspection; rustls owns the wire handshake<br>
- **DNS-over-HTTPS (DoH)**: Resolves DNS via HTTPS to hide queries from on-path resolvers<br>
- **Encrypted Client Hello (ECH)**: On the shared outer hop, the client reads the ECHConfigList from the hop's DNS HTTPS record over the same DoH path and lets rustls encrypt the inner ClientHello; absent a record, nothing is emitted (HPKE via `qf-hpke`, pure-Rust `hpke-rs` backend - no C toolchain)<br>
- **QPACK Header Shaping**: Encodes realistic HTTP/3 headers with QPACK for indistinguishable request patterns<br>
- **Active Probe Detection + Reality Fallback**: Detects probe-like traffic patterns and relays suspicious flows through a legitimate upstream path to preserve realistic network behavior under active scanning<br>
- **Server Push Cover Traffic**: Emits realistic HTTP/3 PUSH_PROMISE/DATA cover bursts with configurable intensity, base path, and burst interval for traffic-shaping realism<br>
- **Profile Cycling**: Optional rotation across browser/OS profiles on an interval to diversify observable fingerprints<br>
- **Cross-Layer Profile Coherence**: One active browser/OS profile coordinates TLS handshake selection, HTTP/3/QPACK shaping, MASQUE behavior, and cover-target selection for a homogeneous observable fingerprint<br>
- **Spin Bit Controls**: Configuration-level controls exist; runtime wiring is currently partial and intentionally gated

Native TLS handshake profile selection (RealTLS) is the primary handshake path and provides the cryptographic security layer.
TLS Cover is an optional lightweight synthetic exchange for stealth shaping and traffic realism - it does not replace native TLS security.
When TLS Cover is disabled, the stack uses native TLS handshake profile selection only.
Risk/Tradeoff: enabling TLS Cover adds cover-byte volume and processing overhead.

### Packet Protection
- **rustls AES-128-GCM**: Handshake, Initial, header protection, and the payload for `stealth`, `Stealth MAX`, and `dynamic`<br>
- **libaegis AEGIS-128L**: Post-auth 1-RTT payload for `off` and `performance`. `manual` selects either cipher. Both peers must agree. 128X2 and 128X4 are measurement owners, not a runtime switch<br>
- **Perfect Forward Secrecy**: ephemeral key exchange; past sessions remain safe if long-term keys leak<br>
- **Nonce Discipline**: Per-packet nonce handling stays on the QUIC packet-number construction<br>
AEGIS is not a QUIC or TLS cipher suite. The shipped config is `mode = "dynamic"`, so the default payload cipher is AES-128-GCM. See "Cryptography Design" in ./docs/DOCUMENTATION.md.<br>

### Adaptive FEC & Recovery
- **Hybrid RLNC + Streaming (Tetrys-like)**: Systematic sliding-window coding keeps source packets intact and emits repairs when the active window reaches the configured threshold<br>
- **SIMD GF Arithmetic**: Bit-sliced GF(2^8)/GF(2^16) cores with consistent byte widths across encoder/decoder and optional GF(2^16) nibble paths for high-throughput recovery<br>
- **Advanced Decoder Paths**: Sparse elimination (minimal-NNZ pivot), early repair recovery, and optional Wiedemann/block-BM acceleration for difficult loss patterns<br>
- **Adaptive Mode Switching**: Auto-Mode balances overhead versus delivery probability, keeps a zero-mode fast path at 0% loss, and enables burst-capable streaming under sustained loss/jitter<br>
- **Operational Controls**: Repair cadence (1 repair per N sources), partial recovery, and parallel repair generation are configurable; defaults and tuning are documented in the [FEC Operations Guide](./docs/DOCUMENTATION.md#fec-operations-guide)<br>
- **Outcome**: High stability on lossy/high-jitter paths with minimal overhead under clean network conditions

### Adaptive Runtime Intelligence (StealthBrain)
- **Telemetry-Driven Policy Engine**: Consumes ACK delay windows, ECN, delivery/loss dynamics, IAT/size divergence, and reorder signals to adapt transport and stealth behavior in real time<br>
- **ACK Policy Optimization**: Uses epsilon-greedy threshold selection with cooldowns and step limits to stabilize responsiveness without oscillation<br>
- **Cross-Layer Hints**: Emits timing, padding granularity, MASQUE preference, and FEC interval/redundancy hints for coordinated runtime adaptation<br>
- **Escalation Coordination**: Integrates probe-pressure signals with stealth escalation gates and cover-traffic behavior to keep observables coherent under stress

### Server-Authoritative Control Plane (QKey + Admin Web)
- **QKey Issuance & Revocation**: Admin Web/API manages server-issued QKeys with stable identifiers, token verification, and persistence controls<br>
- **Embedded Policy Enforcement**: Stealth/FEC policy from issued QKeys is enforced server-side at runtime (no client-side drift from authoritative policy)<br>
- **Operational Surface**: Admin endpoints expose status, configuration, and QKey operations while desktop clients consume issued keys for controlled connect/disconnect workflows

### Performance Optimizations
- **Runtime CPU Dispatch**: Feature detection selects SIMD paths per host (x86/ARM), with a scalar fallback where required. It does not choose the payload cipher<br>
- **SIMD Acceleration**: ARM NEON and x86 AVX2/AVX-512 optimizations
  - Hot loops (FEC arithmetic, crypto glue) vectorized where safe for multi-Gbps throughput<br>
- **Bit-Sliced GF Multiplication**: Faster FEC arithmetic via dedicated AVX2/AVX512/NEON kernels
  - Field ops implemented with bit-slicing and tableless strategies to minimize cache pressure<br>
- **Batched Processing**: QUIC I/O and FEC arithmetic are processed in cache-hot batches to maximize throughput<br>
- **Adaptive Compression (zstd Policy)**: Runtime compression decisions use payload size and link signals (RTT/loss/bandwidth), with optional dictionary-based paths and telemetry counters<br>
- **Zero-Copy Architecture**: Minimizes memory allocations for maximum throughput
  - Lock-free buffer pool with tunables `--pool-capacity` and `--pool-block`<br>
- **UDP Fast Path**: Portable batching (sendmmsg/recvmmsg), GSO/GRO (Linux), and optional io_uring path for reduced syscall overhead<br>
- **Tunable Memory Pool**: Pre-allocated buffers for zero-copy I/O; adjust capacity/block size per workload<br>
- **Connection Multiplexing**: Multiple streams over a single connection<br>
- **0-RTT**: Opt-in and default-off. Rustls standard keys protect only explicitly marked replay-safe one-shot messages; H3/MASQUE/TUN remains post-handshake<br>
- **Telemetry Hooks**: Throughput, latency, and repair-efficiency counters expose operational tuning signals
- **Pluggable Congestion Control**: BBR3 (default), BBR2 (IETF draft-ietf-ccwg-bbr), and Reno with zero-vtable enum dispatch via `cc_dispatch!` macro. StealthShaper wraps any CC algorithm at runtime to apply browser-realistic gain patterns and pacing jitter during stealth mode

For a full technical deep dive (architecture, cryptography internals, FEC operations, telemetry, and deployment guidance), see [docs/DOCUMENTATION.md](./docs/DOCUMENTATION.md).

## Architecture Overview

```mermaid
flowchart LR
  apps["Applications\nDesktop | Web Admin | CLI | Embedded Engine API"]
  core["core.rs\nSession orchestration"]
  transport["transport/\nconnection, packet, recovery, cc/, udpfast, batch, xdp, h3, anti_replay"]
  stealth["stealth/ + qftls.rs\nStealth, Native TLS profile injection, TLS Cover"]
  data["crypto/ + fec/\nAEAD, key exchange, adaptive RLNC + streaming"]
  control["brain.rs + reality.rs + engine/\nPolicy loop, probe fallback, control-plane API"]
  runtime["implementations/ + optimize/\nRuntime wiring, SIMD, memory, telemetry"]

  apps --> core
  core --> transport
  core --> stealth
  core --> data
  core --> control
  core --> runtime
  runtime --> transport
```

## Project Status

The protocol core is entirely written in Rust, with companion desktop and web-admin applications under `apps/`.
Development focuses on hardening and operational validation across all runtime surfaces.

### Surface Maturity
- **Protocol core (`src/`)**: production runtime under active hardening and validation.
- **Desktop app (`apps/svelte-desktop` + `apps/tauri/src-tauri`)**: Svelte 5 desktop UI with native Tauri runtime bridge. Under active development with test-driven validation.
- **Web admin (`apps/svelte-admin`)**: Svelte 5 admin and control panel with unit and end-to-end test coverage. Under active development with test-driven validation.
- **Shared packages (`packages/ui`, `packages/theme`)**: reusable Svelte 5 components and CSS tokens shared between desktop and admin UIs.

### Feature Status Highlights
- **UDP/io_uring fast path**: active
- **Server egress network-stack normalization**: active, connection-frozen, explicit disabled passthrough

### Development and Review Transparency
- Security-sensitive changes land with explicit runtime validation or fail-closed behavior, with matching documentation updates in `docs/DOCUMENTATION.md`.
- Public feature claims use these states:
  - `active`: part of the production runtime
  - `compat-only`: available for compatibility but not the primary runtime
  - `experimental/internal`: present behind explicit internal feature gates or test-only boundaries
  - `deprecated`: kept only for migration away from an older contract
- 248 of the 281 merged pull requests were developed on OpenAI Codex task branches (`codex/*`) and merged by the maintainer.

### Reviewer Truth Snapshot
- Runtime correctness is defined by checked-in code, targeted tests, and audit scripts.
- AI-assisted development is part of the repository workflow; code truth is defined by checked-in code and gates, not by assistant claims.
- Packet protection:
  - `stealth`, `Stealth MAX`, `dynamic`: rustls AES-128-GCM for the whole connection
  - `off` and `performance`: libaegis AEGIS-128L for the post-auth payload
  - `manual`: operator selects AES-128-GCM or AEGIS-128L
- The Linux high-performance send path is `io_uring` (SQPOLL auto-probed; outbound defaults to batched `SendMsg`; inbound via `RecvMsg` + eventfd bridge).
- Experimental zero-copy send uses `io_uring SendMsgZc` (not `MSG_ZEROCOPY`/`SO_ZEROCOPY`) and is disabled unless `QUICFUSCATE_IO_URING_ZC=1` is set.
- MSG_ZEROCOPY is not part of the final runtime story.
- busy-poll socket tuning is not used.
- busy-poll socket tuning is not part of the final runtime story.
- The repository is not reducible to `quinn-udp` plus trivial glue.

### Security Review Fast Path
- Suggested skeptical review order:
  1. `Reviewer Truth Snapshot`
  2. `docs/DOCUMENTATION.md` -> `Security Review Boundary Map`
  3. `docs/DOCUMENTATION.md` -> `Runtime Complexity Layer Model`
  4. Proof surfaces listed below
- Review-oriented boundary map: `docs/DOCUMENTATION.md` -> `Security Review Boundary Map`
- Runtime layer map: `docs/DOCUMENTATION.md` -> `Runtime Complexity Layer Model`
- Data-plane AEAD proof surfaces:
  - `scripts/tests/rust/rt-security-suite.rs`
  - `scripts/tests/rust/rt-property-suite.rs`
  - `scripts/tests/fuzz/src/targets/crypto_operations.rs`
- Retained backend evidence:
  - `scripts/benchmarks/suites/bench-retained-crypto-backends.sh`
- Runtime/FEC evidence:
  - `scripts/tests/suites/test-runtime-soak-chaos.sh`
  - `scripts/tests/suites/test-fec-auto-controller-proof.sh`
- Runtime/docs contract drift gate:
  - `scripts/tests/audits/audit-runtime-guardrails.sh`
- Transport overlap/divergence note: `docs/DOCUMENTATION.md` -> `Transport Overlap and Divergence vs quinn-udp`

### Quality Evidence Snapshot
- Tested:
  - targeted rust-tests in `scripts/tests/rust/`
  - property checks in `scripts/tests/rust/rt-property-suite.rs`
- Fuzzed:
  - crypto/runtime fuzz targets in `scripts/tests/fuzz/src/targets/`
- Audited:
  - `scripts/tests/audits/audit-runtime-guardrails.sh`
- Soak- and chaos-checked:
  - `scripts/tests/suites/test-runtime-soak-chaos.sh`
  - `scripts/tests/suites/test-fec-auto-controller-proof.sh`
- Native end-to-end proven:
  - `scripts/tests/tun-multihop-e2e-netns.sh` (privileged Linux namespaces, one/two/three hops)
  - `scripts/tests/macos-utun-omega-e2e.sh` (macOS utun client -> Linux exit, authenticated CONNECT-IP)
  - `scripts/tests/wintun-omega-e2e.ps1` (Windows Wintun client -> Linux exit via GitHub runner)
- Bench-evidenced:
  - `scripts/benchmarks/suites/bench-retained-crypto-backends.sh`
- Limits:
  - this evidence demonstrates regression resistance and contract consistency
  - it does not substitute formal verification or external security review

### Code Layout
QuicFuscate uses a modular, consolidated layout:
- `src/core.rs` (QUIC session and I/O), `src/crypto/` (AEAD and handshake glue),
- `src/fec/` (encoder/decoder/adaptive/GF tables),
- `src/stealth/` (DoH, HTTP/3 masquerading, TLS Cover, fingerprinting, Reality cover-target rotation, QPACK helpers, active-probe detection, server-push cover runtime controls).
- `src/reality.rs` (probe-time fallback proxying that preserves realistic upstream responses under active scanning).
- `src/qftls.rs` (unified RealTLS rustls provider + optional TLS Cover orchestration).
- `src/engine/` (embedded control plane API: lifecycle, commands/events, stats, runtime orchestration).
- `src/implementations/` (client/server runtime wiring, admin HTTP, QKey registry, platform integration).
- `src/optimize/` (CPU/SIMD dispatch, memory/telemetry/perf-focused acceleration modules).
The product binary is the root `quicfuscate` package in a Cargo workspace. Leaf crates live under `crates/`. The CLI has `client` and `server` subcommands.
The transport subsystem uses `src/transport.rs` as the module root and focused submodules under `src/transport/` (`connection/`, `packet.rs`, `frames.rs`, `recovery.rs`, `udpfast.rs`, `batch.rs`, `config.rs`, `pn.rs`, `h3.rs`, `anti_replay.rs`, `cc/`). The `cc/` directory contains the pluggable congestion control trait and implementations (`reno.rs`, `bbr2.rs`, `bbr3.rs`, `stealth_shaper.rs`). The io_uring batch sender lives in `src/optimize/uring_batch.rs` (feature-gated, Linux-only); UDP/GSO compatibility helpers are test-only.

## Technical Specifications

| Component           | Technology                                                                 |
|---------------------|----------------------------------------------------------------------------|
| Transport Protocol  | Forked QUIC-like transport with HTTP/3/TLS cover surfaces                  |
| Encryption          | rustls AES-128-GCM. `off` and `performance` use libaegis AEGIS-128L for the post-auth payload. `manual` can select either |
| Key Exchange        | X25519 (ephemeral); Perfect Forward Secrecy by default                      |
| Error Correction    | Hybrid Adaptive FEC (RLNC + Streaming)                                     |
| Stealth/Obfuscation | rustls-backed RealTLS, optional TLS Cover, HTTP/3/QPACK shaping, Reality cover targets, DoH, adaptive padding/timing/protocol mimicry, active-probe detection + Reality fallback, server-push cover traffic; Core H3/MASQUE is the production TUN carrier and no standalone XOR obfuscation layer exists |
| Adaptive Intelligence | StealthBrain policy engine (ACK/timing/padding/FEC coordination plus Core H3/MASQUE preference hinting) |
| Control Plane       | Server-authoritative QKey lifecycle (issue/revoke/persist), Admin Web/API policy enforcement |
| Compression         | Adaptive zstd policy (signal-aware compression decisions, optional dictionary path) |
| NAT Traversal       | Optional STUN/TURN/ICE path discovery, default-off and policy-gated                 |
| Platforms           | Linux, macOS, Windows                                                      |
| Architecture        | x86_64, ARM64                                                              |
| Performance         | High-throughput, hardware-adaptive fast paths (SIMD + batching + zero-copy) |

## Build Instructions

The Rust protocol core builds with pure Cargo. No external C toolchains, vendored libraries or `QUICHE_PATH` are required for the core build.
For local validation builds, run the Rust core workflow and both app workflows.

### Rust core

Build the crate using Cargo:

```bash
# Debug build
cargo build

# Optimized release build
cargo build --release
```

### Web Admin UI

```bash
cd apps/svelte-admin
bun install
bun run check
bun run build
```

### Desktop App

```bash
cd apps/svelte-desktop
bun install
bun run check
bun run build

# Optional native bundle/signing pipeline step via the Tauri host wrapper
cd ../tauri
bun run tauri build
```

QuicFuscate works out of the box with curated browser/OS TLS profiles. The active wire ClientHello is constructed by rustls; deterministic in-memory templates are retained for compatibility and audit/regression workflows. External `.chlo`/`.chlo.b64` dumps under `browser_profiles/` are optional.

### Running the tests

Execute the test suite with Cargo:

```bash
# Library suite
cargo test

# Extended suite with additional integration test paths
cargo test --features rust-tests
```

Troubleshooting:
- If a build fails, detailed logs (from build script hooks) can be found under `scripts/out/<category>/`.
- All scripts in `scripts/*` provide a unified minimal help handler via `-h`, `--help`, or `help`. It prints `Usage: <script>` and the first `# Description:` line, then exits with code `0` without side effects.

## Command-Line Usage

The single binary `quicfuscate` provides two user-facing subcommands: `client` and `server`.

Show help:

```bash
quicfuscate --help
quicfuscate client --help
quicfuscate server --help
```

Global flags:

```
  -v, --verbose          Enable verbose logging
      --telemetry        Enable telemetry snapshot on 127.0.0.1:9898 by default (GET /telemetry)
```
Runtime behavior can be tuned via CLI flags and `QUICFUSCATE_*` environment variables.

Top runtime environment variables (quick reference):

```
  QUICFUSCATE_METRICS_ADDR         Telemetry bind address (default 127.0.0.1:9898)
  QUICFUSCATE_STEALTH_MODE         off | performance | stealth | Stealth MAX | dynamic | manual
  QUICFUSCATE_TLS_COVER            TLS Cover provider gate (0|1)
  QUICFUSCATE_USE_TLS_COVER_EXTRAS TLS Cover extras gate in StealthManager (0|1)
  QUICFUSCATE_NETWORK_FINGERPRINT_NORMALIZATION Decoded server-uplink IP/TCP normalization (0|1)
  QUICFUSCATE_SUPPRESS_ICMP_UNREACHABLE Drop non-PMTUD destination-unreachable traffic (0|1)
  QUICFUSCATE_FEC_STREAM_EVERY     Streaming FEC cadence override
  QUICFUSCATE_FASTPATH             Transport fast path policy (auto|off)
  QUICFUSCATE_RAYON_THREADS        Parallel worker cap for FEC paths
  QUICFUSCATE_DESKTOP_UPDATER_ACTIVE Desktop updater runtime activation gate
```

Full environment-variable reference: [docs/DOCUMENTATION.md - Configuration Reference (Full)](./docs/DOCUMENTATION.md#configuration-reference-full).

#### Configuration

Full, commented configuration: see `./config/quicfuscate.toml`.

Typical client example:

```bash
quicfuscate client \
  --remote 203.0.113.1:4433 \
  --local 127.0.0.1:1080 \
  --profile chrome \
  --cc-algorithm bbr3 \
  --cover-target cdn.example.com \
  --verify-peer \
  --config ./config/quicfuscate.toml
```
Enable `--telemetry` to expose a telemetry snapshot on 127.0.0.1:9898 by default (GET /telemetry).
Override bind address via `QUICFUSCATE_METRICS_ADDR`.

Typical server example:

```bash
quicfuscate server \
  --listen 0.0.0.0:4433 \
  --cert ./server.crt \
  --key ./server.key \
  --profile firefox \
  --os linux \
  --cc-algorithm bbr3 \
  --config ./config/quicfuscate.toml
```

Important flags (selection):

```
  --no-utls               Disable uTLS and use regular TLS
  --verify-peer           Compatibility flag; certificate validation is already enabled
  --ca-file <path>        CA file for verification (client only)
  --debug-tls             Enable TLS trace diagnostics (via QUICFUSCATE_TRACE_TLS; keylog export is not available)
  --list-fingerprints     List built-in browser/OS fingerprint profiles (runtime-ready, no external dump required)
  --fec-mode <mode>       FEC mode (auto|off)
  --fec-config <path>     Load Adaptive FEC settings from TOML
  --doh-provider <url>    Custom DNS-over-HTTPS resolver
  --cover-target <t>      Reality cover target, host or host:port (repeatable or comma-separated; --front-domain is a deprecated alias)
  --disable-doh           Disable DNS over HTTPS
  --disable-cover         Disable cover targets (--disable-fronting is a deprecated alias)
  --disable-http3         Disable HTTP/3 masquerading
  --profile-seq <list>    Comma-separated browser@os to cycle (e.g., chrome@windows,firefox@linux)
  --profile-interval <s>  Interval in seconds for profile switching
  --cc-algorithm <alg>    Congestion control: reno|bbr2|bbr3 (default: bbr3)
```

FEC mode mapping note:
- CLI `--fec-mode` accepts canonical values (`auto|off`).
- In config/admin/QKey policy surfaces, canonical values are `auto` and `off`; legacy aliases normalize to `auto` during migration.

## Continuous Integration

GitHub Actions run on every push and pull request to `main`, on macOS and Linux runners. The required set in `.github/workflows/ci.yml`:
- Rust core (macOS): `cargo clippy --workspace --all-targets --locked --features rust-tests -- -D warnings`, `cargo test --workspace --lib --features rust-tests --locked`, plus the privilege, memory-lock, and TLS negative-proof suite
- Linux transport: `io_uring` transport suites with `--features "rust-tests io_uring"`
- Linux end-to-end: release binaries exercised through a privileged network-namespace TUN tunnel (`scripts/tests/tun-e2e-netns.sh`), including a fail-closed proof against a standard peer
- Frontend dependency security: `scripts/audits/verify-frontend-dependencies.sh`
- Svelte apps: `bun run check` and `bun run test:unit` for `apps/svelte-admin` and `apps/svelte-desktop`, shared UI unit tests, production bundles with a size budget
- Browser end-to-end: Playwright `bun run test:e2e` for both apps
- Desktop native backend: `cargo clippy` and `cargo test` in `apps/tauri/src-tauri`

The Clippy feature matrix (`.github/workflows/clippy-matrix.yml`), extended fuzzing (`.github/workflows/fuzz-scheduled.yml`), and the Windows Wintun end-to-end run (`.github/workflows/windows-omega-e2e.yml`) are manual-dispatch workflows and are not part of the required push set. To reproduce the CI lint step locally run:

```bash
cargo clippy --workspace --all-targets --locked --features rust-tests -- -D warnings
```

Release artifacts are built only for `v*` tags or an explicit manual workflow dispatch, not for ordinary `main` pushes.

## Releases

This project is published as open source plus CI-built GitHub Release artifacts. The current public release is [`v0.6.1`](https://github.com/Christopher-Schulze/QuicFuscate/releases/tag/v0.6.1). The root package version is `0.6.1`.

Tagged releases build native x86_64 and ARM64 Linux server bundles and signed Tauri desktop artifacts. All three desktop platforms (macOS, Windows, Linux) are required: a tag publishes only when every signed updater artifact is present.

### Downloads

Each release on the [Releases page](https://github.com/Christopher-Schulze/QuicFuscate/releases/latest) carries:

| Target | Asset |
|--------|-------|
| Linux server, x86_64 and ARM64 | `quicfuscate-server-bundle-*.tar.gz` |
| macOS desktop (Apple Silicon) | `QuicFuscate_<version>_aarch64.dmg` |
| Windows desktop (x64) | `QuicFuscate_<version>_x64_en-US.msi` |
| Linux desktop (x86_64) | `QuicFuscate_<version>_amd64.AppImage`, `QuicFuscate_<version>_amd64.deb` |
| Integrity | `checksums-sha256.txt` with detached signature `checksums-sha256.txt.sig` |

Desktop updater behavior in this release:
- Integrated but disabled by default.
- Runtime activation gate: `QUICFUSCATE_DESKTOP_UPDATER_ACTIVE=true`.
- Enable only when the running platform has an entry in the signed `latest.json` manifest.

Binary distribution requirements:
- Updater activation in shipped builds requires end-to-end verified signature validation.
- Signed release assets and update metadata are published through GitHub Releases.

Security and hardening references for this release:
- Release security audit snapshot, threat model, and deployment hardening guide: `docs/DOCUMENTATION.md`
- Release scope and distribution policy: [Release Scope](./docs/DOCUMENTATION.md#release-scope)
- Architecture and release wiring map: `docs/MAP.md`

Known release limitations:
- Desktop updater activation remains an explicit runtime decision even when a signed artifact exists.

Release packaging helper:
```bash
./scripts/utils/util-release-source-package.sh
```
This creates a clean source archive under `scripts/out/releases/source/` and excludes transient artifacts.

## Roadmap

Planned work after `v0.6.1`, including the mobile clients for iOS and Android, is tracked in the pinned [roadmap issue](https://github.com/Christopher-Schulze/QuicFuscate/issues/308).

## Contributing

We welcome contributions from the community. Please read our guidelines before opening an issue or pull request:

- Start here: [CONTRIBUTING.md](./docs/CONTRIBUTING.md)
- Follow the consolidated module layout (`src/core.rs`, `src/crypto/`, `src/fec/`, `src/stealth/`) and keep documentation changes in `docs/DOCUMENTATION.md`
- Ensure CI, linters, and the static hardening audit pass locally before proposing changes
- Update `config/quicfuscate.toml` and user-facing docs when behavior or flags change

## License

This project is licensed under the MIT License. You are free to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, subject to the terms of the MIT License.

See [LICENSE](./LICENSE) for details.

## Important Notice

This software is provided "as is" without any warranties. The developers assume no responsibility for any damage caused by the use of this software. Use at your own risk.
