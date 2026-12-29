# QuicFuscate Map

Where things live and how they connect. Behavior, limits, flags and configuration are described in [DOCUMENTATION.md](DOCUMENTATION.md).

Current task status and evidence ownership are canonical only in `docs/todo.md`, a private register that is not part of a public clone. Older audit logs and test evidence are historical snapshots and live in the Git history of this file.

- [System Overview](#system-overview)
- [Data Flow](#data-flow)
- [Critical Wiring](#critical-wiring)
- [Root Package Modules](#root-package-modules)
- [Workspace Crates](#workspace-crates)
- [Binaries, Benchmarks and Examples](#binaries-benchmarks-and-examples)
- [Applications and Shared Frontend Packages](#applications-and-shared-frontend-packages)
- [Directory Tree](#directory-tree)

## System Overview

QuicFuscate is a Cargo workspace with one product package, 34 leaf crates, two Svelte applications and a Tauri host.

```text
 quicfuscate CLI      desktop app (Tauri)      embedded engine user
        |                     |                         |
        +----------+----------+-----------+-------------+
                   |                      |
          src/main/runtime/*      src/engine/ (QuicFuscateEngine)
                   |                      |
                   +----------+-----------+
                              |
          src/implementations/client        src/implementations/server
                              |                        |
                              +------ src/core/ -------+
                                         |
        +------------+-----------+-------+-----+--------------+
        |            |           |             |              |
 src/transport/  src/qftls/  src/stealth/  src/fec/   src/transport/h3/
        |            |           |             |              |
        +------------+---- crates/qf-* --------+--------------+
```

Layering rules:

- A leaf crate never depends on the root package. The root package keeps the established `crate::` paths by re-exporting the crates.
- `src/core/` is the only place that joins transport, stealth, FEC and TLS for one connection.
- Platform work (TUN, routes, resolver, firewall) belongs to `src/interface*`, `src/implementations/client/platform/` and `src/implementations/server/routing*`. Transport code never changes host state.
- The frontends talk to the runtime only through Tauri commands (desktop) or the admin HTTP API (web admin).

## Data Flow

FEC runs in one of two framings, chosen by stealth mode in `src/engine/config.rs`:

| Stealth mode | Framing | Meaning |
|---|---|---|
| `off`, `performance` | `FecFraming::Wrapper` | FEC envelope around the sealed QUIC packet |
| `stealth`, `Stealth MAX`, `manual`, `dynamic` | `FecFraming::QuicFrame` | source tags and repairs travel in private frames inside encrypted QUIC packets, negotiated through the MASQUE request |

Initial and Handshake packets are never FEC framed.

### Outbound

```text
TUN packet
  -> QuicFuscateConnection::send_tunnel_packet      src/core/connection/h3_runtime.rs
  -> MASQUE CONNECT-IP datagram, or framed H3 stream data if the packet is too large
  -> QUIC packet assembly, PADDING frames           src/transport/connection/send.rs
  -> AEAD seal, then header protection              src/transport/packet.rs
  -> FEC source and repair handling, pacing, hold   src/core/connection/send.rs
  -> io_uring, sendmmsg, GSO or plain UDP send      src/implementations/, crates/qf-transport-udp
```

`send_with_info` handles recovery timers and path validation first, then queued probe-fallback responses, then stealth timing and pacing. Handshake packets skip stealth timing.

### Inbound

```text
UDP datagram
  -> pooled receive buffer                          src/implementations/client/io_driver*, server/dns_signals.rs
  -> FEC wrapper parse and recovery (Wrapper mode)  src/fec/wire.rs
  -> deliver_wire_payload                           src/core/connection.rs
  -> header protection removal, AEAD open, frames   src/transport/connection/recv.rs
  -> FEC source tags and repairs (QuicFrame mode)   src/core/connection.rs
  -> H3 / MASQUE events                             src/core/connection/h3_runtime.rs
  -> TUN write, client fan-out or relay target
```

A datagram that fails before AEAD opening can go to the probe fallback (`StealthManager::handle_fallback`). A failure after opening never does.

## Critical Wiring

| # | Path | Route through the code |
|---|---|---|
| 1 | CLI client | `src/main.rs` -> `src/main/runtime.rs` -> `src/main/runtime/client.rs`. A configured circuit or outer hop uses `run_circuit_client` and the engine instead |
| 2 | CLI server | `src/main/server.rs`: audit log, memory lock, TLS identity, listeners and TUN, then privilege drop -> `ServerRuntime` in `src/implementations/server/runtime_impl.rs` -> `runtime_impl/runtime_loop.rs` |
| 3 | Embedded engine | `src/engine/engine.rs` -> `engine/config_projection.rs` and `engine/transport_config.rs` -> client or server runtime. `engine/observability.rs` owns state, statistics and events |
| 4 | Configuration | TOML -> `EngineConfig` in `crates/qf-engine-types` with unknown keys rejected -> `validate()` -> `src/engine/app_config.rs` and the projections. Invalid values fail before a runtime or an admin write starts. `StealthSection::to_runtime_config` alone merges mode preset, written keys and CLI flags (`StealthFlags`) |
| 5 | TLS | `src/qftls.rs` -> `qftls/rustls_provider.rs` (real handshake and keys) plus `qftls/tls_cover_provider.rs` (cover records, which do not reach the wire today) -> key installation in `src/transport/packet/context.rs` |
| 6 | Private payload cipher | `src/qftls/private_protocol.rs` and `src/core/connection/private_packet_protection.rs` agree on AEGIS after QKey authentication. Header protection stays on the rustls keys |
| 7 | QUIC version | ordered v2/v1 policy -> `crates/qf-transport-version` -> `src/transport/packet/version_negotiation.rs` -> authenticated check in `src/transport/connection/lifecycle/tls_and_crypto.rs` |
| 8 | Recovery and congestion | `src/transport/connection/` -> `crates/qf-transport-recovery` -> `crates/qf-transport-cc`. `OutboundPacer` in `src/core/connection/types.rs` gates emission |
| 9 | FEC control | ACK and loss feedback from transport -> `src/core/` -> `AdaptiveFec` in `crates/qf-fec`. Mode changes on a live connection go through `QuicFuscateEngine::set_fec_mode` |
| 10 | Brain | observer callbacks -> `StealthBrain` in `src/brain.rs` -> `derive_intelligent_actuators` in `crates/qf-stealth`. Output is limited to the ACK threshold, FEC hints and the MASQUE/REALITY preference |
| 11 | Stealth profile | `StealthConfig` -> `StealthManager` in `src/stealth/manager.rs`, frozen per connection. `StealthRuntimeOwner` in `src/stealth/runtime.rs` owns the shared background workers |
| 12 | Probe fallback | receive failure before AEAD opening -> `StealthManager::handle_fallback` -> cached cover flight or `RealityProxy` in `crates/qf-reality` -> `poll_fallback` in the send path |
| 13 | 0-RTT replay | single-use rustls tickets plus the shared `StrikeRegister` in `crates/qf-transport-anti-replay`, checked in `src/transport/connection/recv.rs` before the packet number is accepted |
| 14 | Client assignment | `crates/qf-control-plane` capsule -> `IoDriver::negotiate_assignment` -> TUN opens with the assigned addresses and MTU |
| 15 | Circuits | `CircuitConfig` in `crates/qf-engine-types/src/circuit.rs` -> `src/implementations/client/circuit_runtime.rs`, one QUIC session per hop. The relay side is `src/implementations/server/masque_relay.rs` |
| 16 | Outer-hop fallback | `outer_hop_fallback_config` builds the two-hop plan before the direct dial -> `Engine::connect` uses it once if `dial_failure_is_reachability` |
| 17 | ECH | CLI circuit client only: `resolve_outer_hop_ech` in `src/implementations/client/ech.rs` -> HTTPS record in `crates/qf-dns` -> rustls ECH with `crates/qf-hpke` |
| 18 | Client DNS | `src/implementations/client/dns_runtime.rs` binds the local resolver, forwards over DoH and restores the system resolver before teardown |
| 19 | Server DNS | port 53 packets from tunnel clients are intercepted in `src/implementations/server/dns_signals.rs` before generic TUN egress |
| 20 | Kill switch | `src/implementations/client/killswitch.rs` with nftables, iptables and PF backends; `killswitch/windows.rs` for WFP. Rules stay active on a crash until explicit cleanup |
| 21 | Server routing | `src/implementations/server/routing.rs` records ownership on disk before it changes addresses, forwarding or NAT, and recovers stale records at the next start |
| 22 | Server admission | per-source limits, DDoS policy, GeoIP and blacklist in `src/implementations/server/limits/` -> QUIC Retry -> QKey lookup |
| 23 | QKey authentication | public key ID in the Initial selects the record, the secret arrives only in the encrypted `x-qf-auth` header -> `live_state/qkey_auth.rs`. Storage is `qkey_registry_storage.rs` |
| 24 | Server downlink | TUN reader or client fan-out -> bounded queues in `src/implementations/server/live_auth/fanout.rs` and `live_state.rs` -> per-session bandwidth policy -> `send_masque_downlink` |
| 25 | Receive sharding | `ShardRouter` in `src/implementations/server/sharding.rs` keeps each connection on one worker (Linux `SO_REUSEPORT`) |
| 26 | Data-plane faults | the first `DataPlaneFault` stops the I/O driver, updates engine statistics and server readiness, and triggers bounded cleanup |
| 27 | Admin | web admin and `quicfuscate-ctl` -> `admin_http/` or the Unix socket -> `ServerAdminCore` in `src/implementations/server/admin.rs` |
| 28 | Reload | SIGHUP or admin reload -> `RuntimePolicySnapshot` in `bootstrap.rs`. New connections use the new policy, existing sessions keep theirs |
| 29 | Audit and logs | `crates/qf-audit` and `crates/qf-logging`: bounded queue, one writer thread each, flush at shutdown |
| 30 | Telemetry | counters in `crates/qf-telemetry` and `crates/qf-instrumentation` -> `src/implementations/server/metrics/` or `crates/qf-metrics` over HTTP |
| 31 | Desktop state | Svelte stores -> `persistence-queue.ts` -> Tauri command -> `apps/tauri/src-tauri/src/state_store.rs` |
| 32 | Admin assets | `apps/svelte-admin` build -> `bun scripts/qf.js package admin` -> ignored `assets/web-admin/` -> `--admin-web-root` |

## Root Package Modules

| Path | Role |
|---|---|
| `src/main.rs`, `src/main/` | CLI definition, client and server start, runtime reload |
| `src/lib.rs` | public library surface and re-exports of the leaf crates |
| `src/core.rs`, `src/core/` | one connection: joins transport, stealth, FEC, H3 and private packet protection |
| `src/transport.rs`, `src/transport/` | QUIC connection state machine, packets, configuration and HTTP/3; the rest projects transport crates |
| `src/transport/connection/` | lifecycle, receive, send, PMTU and public connection API |
| `src/transport/packet/` | headers, connection setup, key context, Retry, version negotiation, Initial secrets |
| `src/transport/h3/` | H3 connection, QPACK, MASQUE and WebTransport |
| `src/qftls.rs`, `src/qftls/` | rustls provider, cover provider, packet-owner snapshots, private cipher negotiation |
| `src/stealth/` | stealth manager, shared runtime workers, outer IP/UDP header options |
| `src/fec/` | product FEC adapter, wire receiver and pool-backed codecs over `qf-fec` |
| `src/brain.rs`, `src/brain/` | adaptive policy |
| `src/engine/` | embedded control plane and configuration projections |
| `src/implementations/client/` | client runtime, I/O driver, circuits, DNS, kill switch, platform backends |
| `src/implementations/server/` | server runtime, sessions, admission, routing, admin, metrics, QKey registry |
| `src/interface.rs`, `src/interface/` | TUN contract, Linux, macOS and Windows devices |
| `src/optimize/` | io_uring, optimization manager, Brain histogram kernels, telemetry projection |
| `src/compress.rs`, `crypto/`, `env_utils.rs`, `logging.rs`, `memory_lock.rs`, `metrics.rs`, `rng.rs`, `secret.rs`, `simd.rs`, `time_source.rs` | thin projections of leaf crates that keep old import paths valid |

## Workspace Crates

| Crate | Role |
|---|---|
| `qf-audit` | hash-chained audit log with rotation, checkpoints and verification |
| `qf-common` | environment snapshot, protocol time, secure randomness, zeroizing secrets |
| `qf-compress` | zstd compression policy, dictionaries, body pool |
| `qf-control-plane` | versioned control capsules, such as the client assignment |
| `qf-cpu` | CPU feature detection, dispatch policy, byte and packet-number helpers |
| `qf-crypto` | payload AEAD, QUIC key derivation, header protection, HKDF |
| `qf-dns` | DNS parser, DoH client, UDP forwarding, admission limits, HTTPS records |
| `qf-engine-types` | configuration schema, circuits, QKey codec, engine states, commands and errors |
| `qf-error` | shared connection and transport errors |
| `qf-fec` | adaptive FEC controller, codecs, GF tables, wire header |
| `qf-firewall` | firewall backend selection and owned-resource cleanup |
| `qf-hpke` | pure-Rust HPKE provider for rustls ECH |
| `qf-instrumentation` | process-wide runtime metrics registry |
| `qf-logging` | structured logging, rotation, syslog |
| `qf-memory-lock` | process and pool memory-lock policy |
| `qf-memory-pool` | pooled blocks, ownership ledger, NUMA policy, zero-copy buffers |
| `qf-metrics` | bounded HTTP server for telemetry text |
| `qf-pki` | CA hierarchy, server certificate creation and reuse; library only, the server does not call it |
| `qf-privilege` | privilege drop and verification |
| `qf-reality` | probe relay and cached cover handshake |
| `qf-simd` | architecture-specific SIMD kernels |
| `qf-stealth` | personas, stealth configuration, wire budget, cover traffic, probe detection |
| `qf-telemetry` | counters, gauges and text export |
| `qf-transport-anti-replay` | 0-RTT strike register |
| `qf-transport-cc` | Reno, CUBIC, BBR2, BBR3 and the stealth shaper |
| `qf-transport-crypto-stream` | CRYPTO frame buffering and retransmission |
| `qf-transport-frames` | QUIC frame encoding and parsing |
| `qf-transport-nat` | STUN, TURN and ICE helpers; the runtime stores the policy but does not start discovery |
| `qf-transport-path` | multipath path state and schedulers; no runtime consumer |
| `qf-transport-pn` | packet-number spaces, connection IDs, ACK ranges, varints |
| `qf-transport-recovery` | loss recovery, PTO and path MTU discovery |
| `qf-transport-types` | shared transport values and contracts without behavior |
| `qf-transport-udp` | Linux GSO, GRO, sendmmsg and recvmmsg |
| `qf-transport-version` | QUIC v1/v2 negotiation and Version Information |

## Binaries, Benchmarks and Examples

| Target | Build | Purpose |
|---|---|---|
| `quicfuscate` | default | client and server |
| `quicfuscate-ctl` | default | admin CLI over the Unix socket |
| `qf-audit-probe`, `qf-ddos-policy-probe`, `qf-e2e-client`, `qf-e2e-desktop` | feature `process-probes` | process tests |
| `qf-logging-probe`, `qf-privilege-probe` | feature `rust-tests` | process tests |
| `qf-aead-wire-proof` | feature `wire-proof` | packet-capture proof that can export keys; never packaged |
| `benches/`, `scripts/benchmarks/` | feature `benches` | Criterion benchmarks, run with `bun scripts/qf.js bench` |
| `examples/` | see `Cargo.toml` | engine embedding, TUN factory and the compression benchmark |

## Applications and Shared Frontend Packages

| Path | Role |
|---|---|
| `apps/svelte-desktop/` | desktop UI (SvelteKit, static build) |
| `apps/tauri/src-tauri/` | native host: commands, state, secrets, engine ownership; its own Cargo workspace and lockfile |
| `apps/svelte-admin/` | web admin UI (SvelteKit, static build) |
| `packages/ui/`, `packages/theme/` | shared components and CSS |
| `packages/types/`, `packages/i18n/`, `packages/time/`, `packages/error-reporting/` | shared types, locale, clock and error helpers |

## Directory Tree

```text
.
|-- .cargo/              Cargo configuration
|-- .github/             workflows and issue templates
|-- apps/
|   |-- svelte-admin/    web admin UI
|   |-- svelte-desktop/  desktop UI
|   `-- tauri/           desktop host
|-- assets/              logo; web-admin/ is generated and ignored
|-- benches/             Criterion benchmarks
|-- config/              sample and default configuration, pinned tool versions
|-- crates/              34 leaf crates
|-- docs/                DOCUMENTATION.md, MAP.md, CONTRIBUTING.md
|-- examples/            Rust examples
|-- packages/            shared frontend packages
|-- scripts/
|   |-- qf.js            entry point of all developer tooling
|   |-- tooling/         its modules and their tests
|   |-- benchmarks/      Criterion sources
|   |-- install/         Linux installer, systemd unit, macOS PF anchor
|   |-- tests/           Rust integration, fuzz, frontend, product and network tests
|   `-- out/             generated output, ignored
`-- src/                 product package
```
