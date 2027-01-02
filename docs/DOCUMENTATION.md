# QuicFuscate Technical Documentation

Technical reference for operators, integrators and contributors: behavior, limits, configuration and design decisions. [MAP.md](MAP.md) shows where the code lives and how it is wired.

Current task status and evidence ownership are canonical only in `docs/todo.md`, a private register that is not part of a public clone. Older audit logs, reconciliation notes and test evidence are historical snapshots and live in the Git history of this file.

## Contents

- Start here
  - [Introduction & Purpose](#introduction--purpose)
  - [Documentation Rules and Feature States](#documentation-rules-and-feature-states)
  - [Runtime Complexity Layer Model](#runtime-complexity-layer-model)
  - [Security Review Boundary Map](#security-review-boundary-map)
- Operate
  - [Deployment](#deployment)
  - [Usage](#usage)
  - [Command Line Interface](#command-line-interface)
  - [Configuration](#configuration)
  - [Telemetry](#telemetry)
  - [Logging and Audit](#logging-and-audit)
  - [Applications](#applications)
  - [Troubleshooting](#troubleshooting)
- Stealth and protocol
  - [Stealth](#stealth)
  - [TLS, Personas and ECH](#tls-personas-and-ech)
  - [Probe Relay](#probe-relay)
  - [HTTP/3 and MASQUE Reference](#http3-and-masque-reference)
  - [Bounded N-Hop MASQUE Circuits](#bounded-n-hop-masque-circuits)
  - [Cryptography Design](#cryptography-design)
- Transport and tunnel
  - [Transport](#transport)
  - [TUN Data Path](#tun-data-path)
  - [FEC Operations Guide](#fec-operations-guide)
  - [TUN Interfaces](#tun-interfaces)
  - [IPv6 Dual-Stack Support](#ipv6-dual-stack-support)
  - [DNS, Kill Switch and Firewall](#dns-kill-switch-and-firewall)
- Performance
  - [Performance Architecture](#performance-architecture)
  - [Memory Management](#memory-management)
  - [Performance Tuning](#performance-tuning)
  - [Transport Overlap and Divergence vs quinn-udp](#transport-overlap-and-divergence-vs-quinn-udp)
- Integrate, build and maintain
  - [Engine API](#engine-api)
  - [Release and Security Baseline](#release-and-security-baseline)
  - [Build and Toolchain](#build-and-toolchain)
  - [Developer Tooling](#developer-tooling)
  - [Governance](#governance)

## Introduction & Purpose

QuicFuscate is a VPN that carries IP traffic inside QUIC and HTTP/3. It is a fork-specific runtime, not a drop-in QUIC library: it combines its own QUIC transport, adaptive forward error correction (FEC) and traffic shaping that follows browser behavior.

One binary, `quicfuscate`, runs as client or server. The same runtime is available as an embedded Rust engine and drives the desktop app. The server has an optional web admin and the `quicfuscate-ctl` command line tool.

A connection works like this:

1. The operator issues a QKey. It contains the server address, SNI, policy hints and a secret. Treat it like a password.
2. The client opens a QUIC connection with a real rustls TLS 1.3 handshake. The public key ID in the first packet selects the server record.
3. After the handshake, the client sends the secret in an encrypted HTTP/3 header. The server assigns tunnel addresses and MTU.
4. IP packets travel as MASQUE CONNECT-IP datagrams. Packets that do not fit use a framed HTTP/3 stream.

## Documentation Rules and Feature States

Source code decides. If this document and the code disagree, the document is wrong and must be fixed in the same change.

| State | Meaning |
|---|---|
| `active` | production runtime path |
| `compat-only` | kept so that existing callers and parity tests work; not the main runtime path |
| `experimental` | behind a feature or explicit setting, or without complete proof |
| `not wired` | code or configuration exists, but no runtime path uses it |
| `removed` | no longer exists; old settings are rejected, warned about or ignored as stated |

| Feature | State | Notes |
|---|---|---|
| TUN over MASQUE CONNECT-IP | `active` | only tunnel carrier |
| UDP batching and io_uring | `active` | Linux io_uring with runtime fallback |
| Adaptive FEC | `active` | `auto` or `off`; needs support on both ends in the stealth modes, see "FEC Operations Guide" |
| Server-side IP header normalization | `active` | decoded client traffic only |
| Multi-hop MASQUE circuits | `experimental` | one to three hops |
| ECH on the outer hop | `experimental` | circuits and outer hop, CLI, engine and desktop |
| Domain fronting, HTTP/3 Server Push cover, ECH GREASE, AF_XDP, standalone XOR layer | `removed` | |

## Runtime Complexity Layer Model

Every part of the code belongs to exactly one layer.

| Layer | Purpose | Examples |
|---|---|---|
| Product path | behavior a user relies on | `src/core/`, `src/transport/connection/`, `src/implementations/` |
| Adaptive policy | loops that tune the product path inside fixed limits | `src/adaptive_controller.rs`, `src/stealth/`, the controller in `crates/qf-fec/` |
| Platform acceleration | hardware detection, SIMD and kernel fast paths | `crates/qf-cpu/`, `crates/qf-simd/`, `crates/qf-transport-udp/`, `src/optimize/uring_batch/` |
| Compatibility, test and experiment | old import paths, parity hooks, gated features | `src/simd.rs`, `rust-tests`, `benches` |

- Acceleration may change speed, never results. SIMD paths are tested against the scalar version.
- Compatibility and test surfaces are not product features and must not be described as such.

## Security Review Boundary Map

Start here for a security review. Read the row for your subsystem, then the named source, then its tests.

| Boundary | Owner | Rule |
|---|---|---|
| TLS handshake | `src/qftls.rs`, `src/qftls/` | rustls owns the handshake, certificate checks and key schedule. |
| Packet protection | `src/transport/packet.rs`, `src/transport/packet/` | keys and ranges are checked before a packet buffer changes. Missing keys fail closed |
| Payload cipher | `crates/qf-crypto/`, `src/core/connection/private_packet_protection.rs` | AES-128-GCM from rustls, or AEGIS-128L after authentication; see "Cryptography Design" |
| Authentication | `src/implementations/server/live_state/qkey_auth.rs`, `qkey_registry.rs` | the QKey secret is sent only in encrypted HTTP/3. No tunnel data is accepted before it is verified |
| Admission | `src/implementations/server/limits/`, `ddos.rs` | rate limits, Retry and blocklists run before expensive work |
| Probe relay | `src/implementations/server/probe_relay.rs` | only senders without a client connection and without a valid QKey reach the cover host |
| Inner IP traffic | `src/stealth/fingerprint.rs`, `src/implementations/server/` | source addresses must match the assignment. Header normalization runs once and never touches sealed QUIC |
| Host state | `src/implementations/client/killswitch.rs`, `src/implementations/server/routing.rs` | only resources owned by QuicFuscate are changed or removed |
| Privileges | `crates/qf-privilege/` | a server started as root drops privileges after setup and verifies the result, unless `--no-drop-privileges` is set |
| Unsafe code | `crates/qf-simd/`, `crates/qf-crypto/`, `crates/qf-memory-pool/`, `crates/qf-transport-udp/`, `src/optimize/` | sizes, alignment and CPU features are checked by the safe caller before the unsafe call |
| Admin API | `src/implementations/server/admin_http/` | session, CSRF and login limits; bind it to loopback or put it behind TLS |

## Deployment

The supported server platform is Linux with systemd. The server needs a TUN device to forward VPN traffic. Without `--tun` the process answers handshakes and serves the admin panel, but it assigns no tunnel address and forwards nothing. On other platforms the server rejects TUN mode at startup, because no native routing owner exists there.

### Server Requirements

| Item | Requirement |
|------|-------------|
| OS | Linux with systemd (`Type=notify` unit). Prebuilt bundles exist for x86_64 and ARM64 |
| Device | `/dev/net/tun` |
| Privileges | Root at start. The process drops to an unprivileged account after setup |
| Capabilities for setup | `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_SETGID`, `CAP_SETUID`; also `CAP_NET_BIND_SERVICE` for a port below 1024, `CAP_CHOWN` with `--audit-log`, `CAP_IPC_LOCK` for memory locking |
| Tools | `ip` (iproute2) and nftables or the complete iptables toolchain (`iptables`, `ip6tables`, `iptables-restore`, `ip6tables-restore`). The installer always requires `iptables` |
| Memory lock limit | `LimitMEMLOCK=infinity` for the shipped `fail-closed` policy |
| Certificate | A PEM certificate chain and private key for a name or address that clients verify |
| Network | One UDP port, default 4433 |
| Source build only | Stable Rust toolchain (`rust-toolchain.toml`), a C compiler and linker |

Check a host before the first start:

```bash
sudo quicfuscate capabilities --json --tun --listen-port 4433 \
  --user quicfuscate --group quicfuscate
```

The report contains real, effective and saved IDs, groups, all capability sets, `no_new_privileges`, target account resolution and `ready_for_requested_operations`. Saved IDs are `null` on platforms that cannot report them.

### Server Bundle and Source Build

A release bundle contains `bin/quicfuscate`, `share/admin-web/`, and `ops/` with the installer, the systemd unit and the default configuration. A bundle host needs neither Rust nor Bun.

To build the same parts from a checkout:

```bash
cargo build --release --bin quicfuscate
bun scripts/qf.js package admin                 # writes assets/web-admin/
```

`assets/web-admin/` is generated and ignored by Git. A fresh checkout must build it before the installer runs or before `--admin-web` is used. The installer stops if `index.html` is missing.

### Linux Installer

`scripts/install/install-server-linux.sh` (in a bundle: `ops/install-server-linux.sh`) installs the binary, admin assets, configuration, secrets and the systemd unit.

```bash
sudo ./ops/install-server-linux.sh \
  --binary ./bin/quicfuscate \
  --assets ./share/admin-web \
  --cert /etc/letsencrypt/live/vpn.example.com/fullchain.pem \
  --key  /etc/letsencrypt/live/vpn.example.com/privkey.pem \
  --public-address vpn.example.com
```

| Option | Default | Meaning |
|--------|---------|---------|
| `--cert PATH`, `--key PATH` | required | PEM certificate and private key |
| `--binary PATH` or `--build` | bundle binary, then `target/release/quicfuscate` | Binary to install, or build it with Cargo |
| `--assets PATH` | bundle assets, then `./assets/web-admin` | Admin web files |
| `--config PATH` | `/etc/quicfuscate/quicfuscate.toml` | Configuration destination |
| `--listen ADDR` | `0.0.0.0:4433` | QUIC listen address |
| `--public-address ADDR` | none | Address clients dial, written into every QKey. Needed for the default listen address. Later change: `QUICFUSCATE_PUBLIC_ADDRESS` in the environment file |
| `--admin-web ADDR` | `127.0.0.1:9000` | Admin web bind address |
| `--admin-user`, `--admin-password` | `admin`, random 24 characters | Initial admin credentials |
| `--qkey-ttl SECS` | `0` | Default QKey lifetime, 0 means no expiry |
| `--no-start` | off | Install without enabling or starting the service |

Installed files:

| Path | Owner and mode | Content |
|------|----------------|---------|
| `/usr/local/bin/quicfuscate` | root, `0755` | Server binary |
| `/usr/share/quicfuscate/admin-web` | copied from source | Admin web assets |
| `/etc/quicfuscate/` | `root:quicfuscate`, `0770` | Configuration directory |
| `/etc/quicfuscate/quicfuscate.toml` | `root:quicfuscate`, `0640` | Server configuration |
| `/etc/quicfuscate/quicfuscate.env` | `root:quicfuscate`, `0640` | Addresses, paths, admin credentials |
| `/etc/quicfuscate/qkey-registry.key` | `root:quicfuscate`, `0640` | 32-byte registry encryption key |
| `/etc/quicfuscate/admin-credentials` | root only, `0600` | Initial credentials. Read once, then delete |
| `/etc/quicfuscate/admin-auth.json` | written by the daemon, `0600` | Current admin login (Argon2 hash) |
| `/var/lib/quicfuscate/qkeys.json` | `root:quicfuscate`, `0640` | QKey registry |
| `/var/log/quicfuscate/` | `quicfuscate:quicfuscate`, `0750` | Optional log and audit files |
| `/etc/systemd/system/quicfuscate.service` | root, `0644` | Unit |

Installer rules:

- All prerequisites, the TUN device, the CPU of the binary, accounts, sources and key-source conflicts are checked before the first persistent change. A host without a usable `/dev/net/tun`, for example a container or a small virtual server, cannot run the VPN server: ask the provider to enable TUN/TAP. An existing `quicfuscate` user with another primary group stops the run.
- A rerun is an update. It restarts the service with the new version, and brings the previous one back if the new one does not start. It keeps the configuration, environment file, admin login, registry and registry key. Binary, assets and unit are replaced, and `systemctl daemon-reload` runs every time. A missing registry key source is appended to an existing environment file.
- New values for `--listen`, `--cert`, `--key`, `--admin-*` and `--qkey-ttl` do not change an existing environment file. Edit `quicfuscate.env` instead.
- The admin password is never printed. After the first start `admin-auth.json` is authoritative, so later password changes in the environment file have no effect.
- A failed service start prints the service status and the last 50 journal lines and returns an error.

#### Remove the Server

This stops the service, which also removes the TUN device, routes and firewall rules, and then deletes the program, all settings, the QKey registry and the logs. Copy `/etc/quicfuscate` and `/var/lib/quicfuscate` first if you want to come back later: together they hold every key and QKey.

```bash
sudo systemctl disable --now quicfuscate.service
sudo rm -rf /etc/systemd/system/quicfuscate.service /usr/local/bin/quicfuscate /usr/share/quicfuscate
sudo rm -rf /etc/quicfuscate /var/lib/quicfuscate /var/log/quicfuscate
sudo systemctl daemon-reload
sudo userdel quicfuscate
```

### Systemd Service Contract

The unit is `scripts/install/quicfuscate-server.service`. It starts as root with primary group `quicfuscate` and passes `--tun`, the listen address, certificate, configuration, admin web and QKey options from `quicfuscate.env`.

- `CapabilityBoundingSet` holds only the seven capabilities listed above. Do not add `AmbientCapabilities`: it would also fill the inheritable set of every thread.
- `ProtectSystem=full`, `ProtectHome=true`, `PrivateTmp=true` and `NoNewPrivileges=true` are set. Writable paths are `/etc/quicfuscate`, `/var/lib/quicfuscate` and `/var/log/quicfuscate`. A certificate below `/home` is not readable.
- The server reports `READY=1`, `RELOADING=1`, `STOPPING=1` and a status text to systemd. It also sends watchdog pings if the unit sets `WatchdogSec`; the shipped unit does not.
- `systemctl reload` sends SIGHUP. See [Server Reload and Shutdown](#server-reload-and-shutdown).
- `TimeoutStopSec` is 10 seconds. The default drain time is `engine.shutdown_timeout_ms = 5000`. Raise both together.

The unit does not enable the audit log or metrics. Add them with a drop-in that clears and repeats `ExecStart`:

```bash
sudo systemctl edit quicfuscate
```

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/quicfuscate server --tun \
  --listen "${QUICFUSCATE_LISTEN}" \
  --public-address "${QUICFUSCATE_PUBLIC_ADDRESS}" \
  --cert "${QUICFUSCATE_CERT}" \
  --key "${QUICFUSCATE_KEY}" \
  --config "${QUICFUSCATE_CONFIG}" \
  --admin-web "${QUICFUSCATE_ADMIN_WEB}" \
  --admin-web-root "${QUICFUSCATE_ADMIN_WEB_ROOT}" \
  --qkey-store "${QUICFUSCATE_QKEY_STORE}" \
  --qkey-ttl-secs "${QUICFUSCATE_QKEY_TTL_SECS}" \
  --audit-log /var/log/quicfuscate/audit.ndjson
```

### Server TLS Certificates

The client always verifies the server certificate. The certificate must be an end-entity certificate, not a CA certificate, and must contain the name or IP address the client uses as SNI.

- The CLI client takes the server name from the QKey. `--url` overrides it, and `--remote` never sets it. Without a QKey and without `--url` the client expects a certificate for `cloudflare-dns.com`.
- Trust roots are the operating system store, or the bundled web roots if that store is empty. New connections share one read of the store for up to ten minutes, so a changed store takes effect without a restart. `--ca-file` adds a private CA for this client.
- The server reads and validates certificate and key before the privilege drop and keeps them in memory. A reload does not read them again. After a renewal, restart the service.

```bash
sudo certbot certonly --standalone -d vpn.example.com
printf '#!/bin/sh\nsystemctl restart quicfuscate\n' | \
  sudo tee /etc/letsencrypt/renewal-hooks/deploy/quicfuscate.sh
sudo chmod +x /etc/letsencrypt/renewal-hooks/deploy/quicfuscate.sh
```

For a private test setup create a CA and a leaf certificate. A plain `openssl req -x509` certificate is marked as a CA and fails verification.

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
  -keyout ca.key -out ca.crt -subj "/CN=QuicFuscate Test CA"
printf '%s\n' 'basicConstraints=critical,CA:FALSE' \
  'extendedKeyUsage=serverAuth' \
  'subjectAltName=DNS:vpn.example.com,IP:203.0.113.1' > leaf.cnf
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=vpn.example.com"
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 30 -extfile leaf.cnf -out leaf.crt
cat leaf.crt ca.crt > server.crt        # client: --ca-file ca.crt
```

### Host Firewall Openings

Open only the QUIC port. The server itself installs NAT and forwarding rules for the tunnel.

```bash
sudo ufw allow 4433/udp
# or
sudo nft add rule inet filter input udp dport 4433 accept
```

Keep these ports closed to the outside:

| Port | Reason |
|------|--------|
| Admin web, installer default `127.0.0.1:9000` | Plain HTTP. Expose it only through a TLS reverse proxy |
| `--metrics-port` | Unauthenticated and bound to `0.0.0.0`. Restrict it with the firewall |
| `127.0.0.1:9898` (`--telemetry`) | Unauthenticated local snapshot |

### QKey Lifecycle

A QKey authenticates one client. The server creates it, and there is no supported way to register a self-made token. The ID is the first 12 hex characters of the SHA-256 hash over the complete QKey string, so changing any field invalidates it.

- Issue: admin web panel, `POST /api/qkey`, or `quicfuscate-ctl qkey`. The QKey string is shown once. It contains a random 32-byte token, the server endpoint, the SNI, the stealth and FEC preset and a checksum.
- Presets: stealth `dynamic` (default), `Stealth MAX`, `manual` or `off`; FEC `auto` (default) or `off`.
- Storage: the server keeps the ID, name, policies, timestamps and the SHA-256 hash of the token. It never stores or returns the token again.
- Lifetime: `ttl_seconds` in the request, else `--qkey-ttl-secs`, else `QUICFUSCATE_QKEY_TTL_SECS`. The API maximum is 10 years. Expired entries are removed.
- Capacity: 200 entries. Issuing more removes the oldest entry without a warning.
- Revocation closes active sessions of that QKey. Revoked IDs are remembered for `QUICFUSCATE_REVOCATION_RETENTION_SECS`, default 90 days.
- Order: the client names its QKey in the QUIC Initial token, see [QKey ID in the First Packet](#qkey-id-in-the-first-packet), and sends the secret token later in the encrypted HTTP/3 request. The token must arrive within 5 seconds after the handshake.

Endpoint: every QKey contains the address that clients dial. The server takes it from `--public-address`, else from `[connection] public_address`, else from the listen address. A missing port means the listen port. A server that listens on a wildcard or loopback address refuses to issue a QKey until a public address is set. Clients reject QKeys with the endpoint `0.0.0.0` or `[::]` before they dial.

Server name: a QKey contains only a TLS name that the server certificate covers. `auto_rotating`, the default, takes the first covered name among the configured cover targets, the public address and the names in the certificate. `fixed` takes `sni_domain`, `off` the public address. If the certificate covers none of them, the server refuses to issue and lists the names it covers.

#### Encrypted QKey Registry

The key is configured only through environment variables, so it never appears in process arguments.

| Variable | Meaning |
|----------|---------|
| `QUICFUSCATE_QKEY_ENC_KEY_FILE` | File with 32 raw bytes or 64 hex characters. Mode `0600` or `0640`; symlinks and wider modes are rejected |
| `QUICFUSCATE_QKEY_ENC_KEY` | 64 hex characters. Do not set together with the file |
| `QUICFUSCATE_QKEY_ENC_PREVIOUS_KEY_FILE`, `QUICFUSCATE_QKEY_ENC_PREVIOUS_KEY` | Old key for one rotation |

With a key, the registry uses an authenticated ChaCha20-Poly1305 envelope. A plaintext or older encrypted registry is migrated at startup. A wrong key, corrupt file, unsafe mode or I/O error stops startup or the change; there is no plaintext fallback. Without any key source the registry stays plaintext.

Rotation: set the new key as current and the old key as previous, then restart. Startup rewrites the registry with the new key. Remove the previous key only after that restart and one successful registry change, then restart again.

### QKey ID in the First Packet

The server must know the QKey before the TLS handshake, and anyone on the path can read that first packet.

- QKeys issued after 0.6.1 use a hidden ID: 64 bytes, of which 54 are random and 10 prove the QKey. It differs in every connection. Only the server can link it to a key.
- Older QKeys, and clients up to 0.6.1, send the plain 12-character ID. It is the same in every connection, so an observer can link them. Issue a new QKey to change that.
- The server accepts both. It checks a hidden ID against every key that is not expired, one hash each.

A browser that never talked to a server sends no token at all. So the presence of a token remains visible, its content no longer says anything.

### Server Log File Setup

The default is text at level `info` on stderr, which systemd stores in the journal. To write a JSON file as well:

```toml
[logging]
level = "info"
log_to_file = true
log_file_path = "/var/log/quicfuscate/server.log"
format = "json"
max_file_size_bytes = 104857600
max_files = 5
```

All keys are listed in [Operational Logging](#operational-logging).

### Admin Reverse Proxy

The admin server speaks plain HTTP. Keep it on localhost and terminate TLS in front of it.

```nginx
server {
    listen 443 ssl http2;
    server_name admin.example.com;
    ssl_certificate     /etc/letsencrypt/live/admin.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/admin.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:9000;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

Add these variables to `quicfuscate.env`:

```bash
QUICFUSCATE_TRUST_PROXY=1
QUICFUSCATE_TRUSTED_PROXY_IPS=127.0.0.1
```

- Without them every request counts as coming from the proxy address, so all users share one login limit, and the session cookie has no `Secure` flag.
- The first address in `X-Forwarded-For` is used, then `X-Real-IP`. The proxy must overwrite client-supplied values, as above.
- One malformed entry in the trusted list disables the whole list.
- `Host` must match the browser origin including a non-default port, or every POST fails with `Invalid Origin`.

### Deployment Health Checks

```bash
systemctl is-active quicfuscate
sudo journalctl -u quicfuscate -n 100 --no-pager
ss -lunp | grep 4433
curl -s http://127.0.0.1:9000/api/health
```

`/api/health` needs no login. It always answers HTTP 200, so a probe must read `data.status`:

| Status | Meaning |
|--------|---------|
| `ok` | Ready |
| `degraded` | Running, but memory locking failed under `best-effort` |
| `not_ready` | TUN data plane, GeoIP or required memory locking is not ready, or the server is starting or stopping |

The answer also contains memory-lock, GeoIP, blacklist and admin-server details. Do not publish the path if these details are sensitive. `--metrics-port` serves `/metrics` in Prometheus format and `/health` as JSON.

A healthy endpoint does not prove a working tunnel. Test a real client after changes.

### Server Update Procedure

Rerun the installer with the new binary and assets. It keeps configuration and state. Then restart, because the installer does not restart a running service:

```bash
sudo systemctl restart quicfuscate
```

## Usage

### Client Quick Start

```bash
sudo quicfuscate client \
  --remote 203.0.113.1:4433 \
  --qkey "QKey-..." \
  --tun
```

`--remote` is the UDP destination. The QKey contains the name that is checked in the server certificate. The server rejects clients without a valid QKey. Add `--ca-file ca.crt` for a private CA and `--kill-switch` to block other traffic; read [Client DNS Proxy](#client-dns-proxy) first for the DoH address it needs.

**Routes:** `--tun` sends all IPv4 and IPv6 traffic and DNS through the tunnel. The CLI, the engine and the desktop app behave the same.

- The client adds a host route for each server address over the current gateway, then `0.0.0.0/1`, `128.0.0.0/1`, `::/1` and `8000::/1` over the tunnel. The default route itself is never changed.
- An address family without a tunnel address is rejected locally. IPv6 traffic therefore fails at once on an IPv4-only tunnel instead of leaving outside.
- The local network stays directly reachable, because its routes are more specific.
- "Connected" is reported only after all routes exist. If one fails, for example because another VPN owns `0.0.0.0/1`, everything is rolled back and the connect fails.
- Host routes follow gateway changes and standby circuits. On Linux the kernel swaps the route in one step. A datagram that the socket refuses during a network change counts as lost and does not end the session. A lost tunnel route is restored. If that is not possible, the session ends.
- Changes are recorded before they are made. After a crash the next start, the desktop launch or `--cleanup-firewall` undoes them.
- Only one full-tunnel client can run per host or network namespace.
- To route only the tunnel subnet, use `--split-tunnel` or `[interface] split_tunnel = true`. Routes and DNS of the host then stay unchanged.

### Client Runtime Behavior

- The client accepts IPv4 and IPv6 address, prefix, MTU and DNS servers only from the authenticated server assignment. `--tun-ip`, `--tun-netmask`, `--tun-ip6`, `--tun-prefix6` and `--tun-mtu` are rejected with `client --tun`.
- Configuration, URL, CA file and QKey errors stop the client before a tunnel opens. The first datagram must be built and accepted by the socket within 10 seconds, otherwise startup fails and is cleaned up.
- The tunnel counts as connected only when QUIC is established, the TUN device is open and the server has accepted the tunnel request. Routes, DNS and the connected firewall policy are activated then.
- SIGINT and SIGTERM close the connection, restore routes and DNS, stop the workers and remove the kill switch. This also holds while the client still connects. Any other end is an error exit. If the kill switch is active, it then stays in block mode.
- With `connection.outer_hop = "masque"` or a `[circuit]` section in `--config`, the CLI hands over to the engine runtime. That path takes its connection from the file and ignores flags such as `--remote` and `--qkey`. The stealth flags, `--kill-switch` and `--heartbeat-timeout-ms` apply there too.

The engine runtime (`QuicFuscateEngine`) is also used by the desktop app and by embedding programs. It owns memory pool, stealth manager, FEC, I/O driver, TUN and optional kill switch as one unit. `connect()` blocks its caller, `dial_stop()` gives a handle that ends it from another thread. A failed step rolls back everything opened before. Failed cleanup keeps ownership for a retry, and the engine does not report `Stopped` in between.

### Server Quick Start

```bash
sudo quicfuscate server --tun \
  --listen 203.0.113.1:4433 \
  --cert server.crt --key server.key \
  --config /etc/quicfuscate/quicfuscate.toml \
  --qkey-store /var/lib/quicfuscate/qkeys.json \
  --admin-socket /run/quicfuscate-admin/ctl.sock
```

This needs the account `quicfuscate`, or another one set with `--drop-user` and `--drop-group`. The parent directory of the admin socket must be writable for that account, because the socket is created after the privilege drop.

Default tunnel network:

| Setting | Default | Change with |
|---------|---------|-------------|
| Server IPv4 | `10.8.0.1/24`, clients `.2` to `.254` | `--tun-ip`, `--tun-netmask`. The client pool is derived from them |
| Server IPv6 | `fd00::1/64`, clients `fd00::2` to `fd00::fe` | `--tun-ip6`, `--tun-prefix6` |
| DNS pushed to clients | `1.1.1.1`, `8.8.8.8`, `2606:4700:4700::1111`, `2001:4860:4860::8888` | `--vpn-dns` replaces the whole list |
| Clients | 100 | fixed in the CLI server |
| Session lifetime | until the QKey expires or is revoked | `--qkey-ttl-secs`, or `ttl_seconds` when issuing |
| Tunnel MTU | 1500, reduced to the size that fits into the QUIC path | `--tun-mtu` |
| WAN interface | `eth0` if it exists, else the default-route interface | `--wan-interface` |
| Client-to-client traffic | blocked | `--allow-client-to-client` |

A session has no fixed maximum age. It ends when its QKey expires or is revoked. The CLI client does not reconnect; it exits with an error and must be started again. The desktop app connects again, see [Desktop Connection Loss](#desktop-connection-loss).

### Server Runtime Behavior

`ServerRuntime` is used by the CLI server and by `EngineMode::Server` in embedding programs. The embedded form runs the same listener loop but does not start admin or metrics services. Its statistics report traffic and client counts; RTT and loss stay 0.

Every incoming datagram passes these checks in order:

1. Global packet limit, 50,000 packets per second.
2. GeoIP policy, if configured. A lookup error drops the packet.
3. External blacklist.
4. Packet and byte limit per source address. Default 10,000 packets per second with double burst and no byte limit; change with `QUICFUSCATE_RATE_LIMIT_PPS`, `QUICFUSCATE_RATE_LIMIT_BPS` and `QUICFUSCATE_RATE_LIMIT_REFILL_MS`. The budget refills evenly, up to 100 times per interval. It also counts the packets of connected clients, so the default limits one address to about 100 Mbit/s of upload.
5. During a detected flood, a stateless QUIC Retry for new connections. Established connections keep the normal cost, and clients that are already accepted finish their handshake. The detection counts only packets of clients that are not established, so a download neither raises the alarm nor hides a flood.

GeoIP is active when `QUICFUSCATE_GEOIP_DB_PATH` and `QUICFUSCATE_GEOIP_BLOCKED_COUNTRIES` are set. A missing, empty or invalid database stops startup. The external blacklist accepts only HTTPS feeds, is bounded in size and entries, and keeps the last good list if an update fails.

Failed QKey logins are limited per source address:

After 3 failures the address waits 250 ms, doubling up to 8 seconds. After 10 failures it is blocked for 300 seconds. At most 4 attempts run in parallel. The `QUICFUSCATE_AUTH_*` variables change these values.

Invalid environment values stop the server instead of falling back to a weaker policy. The three `QUICFUSCATE_RATE_LIMIT_*` variables are an exception: invalid values use the default.

There are three different timeouts. The QUIC idle timeout (`transport.max_idle_timeout`, 30 seconds) ends silent connections without a close frame. The QKey lifetime ends the session with the reason `qkey_expired`, even while it carries traffic. The 5-second QKey timeout covers only the time between handshake and authentication.

### Server Reload and Shutdown

`systemctl reload`, SIGHUP, `POST /api/reload`, `quicfuscate-ctl reload` and saving the configuration in the admin panel trigger the same reload.

- It reads the file from `--config`. Without `--config` a reload fails.
- The whole file is validated first. An error keeps the old policy and is logged and audited.
- FEC, stealth and transport settings are published together under a generation counter. They apply to new connections only. The shutdown grace time also changes.
- Not reloaded: certificate, listen address, TUN, admin, logging, audit and firewall settings. A change of `security.lock_memory`, `lock_blocks`, `memory_lock_failure_policy` or of the pool size in `[optimization]` is refused; restart instead.
- SIGHUP also reopens the log file for external log rotation.

SIGTERM and SIGINT start a drain: no new clients, close frames to active clients, then exit when all are gone or after `engine.shutdown_timeout_ms`.

### Per-Session Bandwidth and Quota

Each session has one policy. Rate and burst apply per direction. Quotas count both directions together.

| Field | Default variable | Meaning |
|-------|------------------|---------|
| `rate_bytes_per_second` | `QUICFUSCATE_CLIENT_RATE_BYTES_PER_SECOND` | Sustained rate, 0 is unlimited |
| `burst_bytes` | `QUICFUSCATE_CLIENT_BURST_BYTES` | Burst size. Both must be zero or both nonzero |
| `daily_quota_bytes` | `QUICFUSCATE_CLIENT_DAILY_QUOTA_BYTES` | Per UTC day, 0 is unlimited |
| `monthly_quota_bytes` | `QUICFUSCATE_CLIENT_MONTHLY_QUOTA_BYTES` | Per UTC calendar month, 0 is unlimited |
| `weight` | `QUICFUSCATE_CLIENT_BANDWIDTH_WEIGHT` | Fair-queue weight 1 to 1000, default 1 |

- Precedence: environment defaults, then the policy stored with the QKey after authentication, then a live admin change. A live change is lost when the session ends.
- Changing a policy keeps the used quota. Only the quota reset route clears it.
- Quota counters live in memory per session. A reconnect or a server restart starts them again, so they are no billing limit.
- If the system clock is invalid, quota checks deny traffic.

Delayed downlink packets share one queue: 256 packets, 384 KiB, 32 packets per session, at most 5 seconds old. A weighted deficit round robin shares it. Proportional shares need a common limit, set with `QUICFUSCATE_SERVER_DOWNLINK_RATE_BYTES_PER_SECOND` and `QUICFUSCATE_SERVER_DOWNLINK_BURST_BYTES` (both zero or both nonzero, default off). Quota denials drop the packet; rate limits delay downlink packets.

Admin routes: `GET` and `POST /api/clients/{id}/bandwidth`, `POST /api/clients/{id}/quota/reset`. The ID can be a session ID, a remote socket address or an assigned tunnel address. Metrics: `quicfuscate_bandwidth_allowed_bytes_total`, `quicfuscate_bandwidth_denials_total` and `quicfuscate_bandwidth_scheduler_*`.

### CLI Precedence over TOML

`--config` loads and validates the full file. For stealth, kill switch and heartbeat one rule applies: a flag you give wins over the key in the file, and a written key wins over the preset of the stealth mode. A flag you do not give changes nothing. The same flags apply again after every configuration reload.

| Setting | Flag | Key |
|---------|------|-----|
| Browser and OS persona | `--profile`, `--os` | `stealth.initial_browser`, `stealth.initial_os` |
| DoH switch and provider | `--disable-doh`, `--doh-provider` | `stealth.enable_doh`, `stealth.doh_provider` |
| Cover targets | `--cover-target`, `--disable-cover` | `stealth.reality_cover_targets` |
| HTTP/3 masquerading | `--disable-http3`. No effect in `dynamic` mode | `stealth.enable_http3_masquerading` |
| Persona ClientHello (client) | `--no-utls` | `stealth.use_utls` |
| Persona rotation | `--profile-seq`, `--profile-interval` | `[fingerprint_rotation]` |
| Kill switch, heartbeat (client) | `--kill-switch`, `--kill-switch=false`, `--heartbeat-timeout-ms` | `security.kill_switch`, `security.heartbeat_timeout_ms` |

Three settings do not follow this rule yet:

| Setting | Effective source in `client` and `server` |
|---------|-------------------------------------------|
| Certificate, listen address | `--cert`, `--key`, `--listen`. `connection.*` is validated but not used by the CLI server |
| Pool size | TOML `[optimization]` when `--config` is given, else `--pool-capacity` and `--pool-block` |
| Congestion control | `--cc-algorithm`, unless `[transport] cc_algorithm` is in the file |

## Command Line Interface

### Installed Programs

| Program | Purpose |
|---------|---------|
| `quicfuscate` | Client, server and maintenance commands |
| `quicfuscate-ctl` | Admin commands over a local Unix socket. Unix only |

Other binaries in `Cargo.toml` are test probes behind the features `process-probes`, `rust-tests`, `wire-proof` or similar. They are not part of a release.

### quicfuscate Commands

| Command | Purpose |
|---------|---------|
| `client` | Run the client |
| `server` | Run the server |
| `verify-audit-log <PATH>` | Verify an audit log chain. Exit code 0 means intact |
| `capabilities` | Report identity, capabilities and startup readiness |

Hidden command: `optimize-probe`. With the build feature `benches` also `pool-bench`, `crypto-bench` and `net-bench`.

Global options: `-v`, `--verbose` asks for level `debug` (see [Server Runtime Logging Modes](#server-runtime-logging-modes) for the server limit). `--telemetry` enables counters and serves them at `http://127.0.0.1:9898/telemetry`; the address comes from `QUICFUSCATE_METRICS_ADDR`.

### Shared Client and Server Flags

| Flag | Default | Meaning |
|------|---------|---------|
| `--config PATH` | none | Full TOML configuration. Cannot be combined with `--fec-config` |
| `--fec-config PATH` | none | FEC settings only |
| `--fec-mode auto\|off` | from file, else product default | FEC switch. Other values are errors |
| `--profile` | from file, else `chrome` | `chrome`, `firefox`, `safari`, `edge` |
| `--os` | from file, else `windows` | `windows`, `mac-os`, `linux`, `ios`, `android`. Note the hyphen in `mac-os` |
| `--profile-seq LIST` | none | Rotation list such as `chrome@windows,firefox@linux`. Here macOS is written `macos` |
| `--profile-interval SECS` | from file, with `--profile-seq` 0 | Rotation interval, 0 disables it. Only new connections use the next persona |
| `--cc-algorithm` | `bbr3` | `reno`, `cubic`, `bbr2`, `bbr3` |
| `--doh-provider URL` | from file, else `https://cloudflare-dns.com/dns-query` | DoH endpoint |
| `--disable-doh` | from file, else the mode | No client DNS proxy |
| `--cover-target HOST[:PORT]` | from file, else the mode | Cover target, repeatable or comma-separated. `--front-domain` is a deprecated alias |
| `--disable-cover` | off | No cover targets. `--disable-fronting` is a deprecated alias |
| `--disable-http3` | off | No HTTP/3 masquerading |
| `--pool-capacity`, `--pool-block` | `1024`, `4096` | Memory pool blocks and block size in bytes |
| `--tun` | off | Carry VPN traffic through a TUN device |
| `--tun-name NAME` | system choice, `tun0` on a free Linux host | Interface name |
| `--tun-mtu`, `--tun-ip`, `--tun-netmask`, `--tun-ip6`, `--tun-prefix6` | see server defaults | Server only. The client rejects them with `--tun` |
| `--vpn-dns LIST` | server defaults | Server: DNS servers pushed to clients. The client uses the assigned servers when connected |
| `--split-tunnel` | off | Client only. Route only the tunnel subnet and leave the host's DNS unchanged |
| `--public-address ADDR` | none | Server only. Address written into issued QKeys, `host` or `host:port`, IPv6 in brackets |
| `--kill-switch[=BOOL]` | from file, else off | Client only. Block traffic outside the tunnel. `--kill-switch=false` overrides an enabled key |
| `--heartbeat-timeout-ms MS` | from file, else `30000` | Client only. Inbound silence limit, 0 disables it |
| `--cleanup-firewall` | off | Restore routes and DNS of a crashed session, remove stale QuicFuscate firewall state, then exit |

Persona combinations that do not exist, such as Safari on Windows, are rejected. `client --list-fingerprints` prints the valid ones to the log.

### Client-Only Flags

| Flag | Default | Meaning |
|------|---------|---------|
| `--remote HOST:PORT` | required | Server UDP address |
| `--local ADDR` | `0.0.0.0:0` | Local UDP address |
| `-u`, `--url URL` | server name of the QKey, else `https://cloudflare-dns.com/` | HTTPS URL that defines SNI, HTTP/3 authority and path |
| `--qkey QKEY` | none | QKey string |
| `--ca-file PATH` | none | Additional trust root (PEM) |
| `--no-utls` | off | Plain TLS client without the browser persona |
| `--list-fingerprints` | off | List personas and exit |
| `--verify-peer` | on | Kept for compatibility. Verification is always on |
| `--debug-tls` | no effect | Prints a warning only. TLS key logging does not exist |

URL rules: scheme `https`, a host, no user name or password, no fragment, port 1 to 65535. IPv6 hosts need brackets. An invalid URL is an error and never falls back to the default.

### Server-Only Flags

| Flag | Default | Meaning |
|------|---------|---------|
| `-l`, `--listen ADDR` | `127.0.0.1:4433` | UDP listen address |
| `-c`, `--cert`, `-k`, `--key` | required | PEM files. Not needed with `--cleanup-firewall` |
| `--admin-web ADDR` | off | Admin web server |
| `--admin-web-root DIR` | `assets/web-admin` | Static files |
| `--admin-web-user`, `--admin-web-password` | from environment | Initial login. Prefer `QUICFUSCATE_ADMIN_USER` and `QUICFUSCATE_ADMIN_PASSWORD`, because arguments are visible in the process list |
| `--admin-web-max-connections N` | `16` | 1 to 1024 |
| `--admin-web-operation-timeout-ms MS` | `30000` | 50 to 120000 |
| `--admin-socket PATH` | off | Unix socket for `quicfuscate-ctl` |
| `--metrics-port PORT` | off | Prometheus endpoint on all interfaces |
| `--qkey-store PATH` | `<config>.qkeys.json`, else `config/local/qkeys.json` | QKey registry |
| `--qkey-ttl-secs SECS` | environment, else no expiry | Default QKey lifetime, 0 disables expiry |
| `--audit-log PATH` | off | Tamper-evident audit log |
| `--wan-interface IFACE` | autodetect | Uplink for NAT. A name that does not exist is an error in TUN mode |
| `--allow-client-to-client` | off | Allow direct traffic between VPN clients |
| `--drop-user`, `--drop-group` | `quicfuscate` | Account after setup, name or number. Digits are always read as an ID |
| `--no-drop-privileges` | off | Debugging only |

### Admin CLI quicfuscate-ctl

The server must run with `--admin-socket`. The CLI connects to `/var/run/quicfuscate/ctl.sock` or to the path in `QUICFUSCATE_CTL_SOCKET`. The socket has mode `0600` and belongs to the service account, so run the CLI as root or as that account.

| Command | Effect |
|---------|--------|
| `status` | Version, uptime, clients, traffic and GeoIP state |
| `clients` | List sessions with address, time and traffic |
| `kick <id>` | Disconnect a session ID or remote address |
| `block <ip>`, `unblock <ip>` | Change the live block list. Not written to disk, unlike the web panel |
| `reload` | Reload the configuration |
| `qkey` | Issue a QKey with preset `dynamic` and default lifetime |
| `shutdown` | Drain and stop |

The protocol is one JSON line per direction. Requests are limited to 8 KiB, values to 256 bytes, and a client has 5 seconds to send. Responses are limited to 1 MiB. Unknown commands, unknown request fields and malformed responses are errors with a nonzero exit code. The CLI ignores response fields it does not know.

## Configuration

One TOML file configures client and server. `config/quicfuscate.toml` is the commented reference with all sections, `config/server-linux.default.toml` is the server sample and `config/circuit-client.example.toml` a multi-hop client. Pass the file with `--config`.

Order of precedence: built-in default or mode preset, TOML file, environment variable, and for some keys a command-line flag, see [CLI Precedence over TOML](#cli-precedence-over-toml). Without `--config` the CLI uses the `stealth` preset, and a client with `--qkey` the mode of the QKey. A config file without a `[stealth]` section uses `dynamic`.

### Quick Start Configurations

The mode name alone gives the full mode. A key you write in `[stealth]` or `[fingerprint_rotation]` changes exactly this one value, see [Effective Stealth Values](#effective-stealth-values).

#### Minimal Overhead Example

```toml
[stealth]
mode = "off"

[fec]
mode = "off"
```

#### Browser Baseline Example

```toml
[stealth]
mode = "performance"

[fec]
mode = "auto"
```

#### Balanced Example (Default Mode)

```toml
[stealth]
mode = "dynamic"

[fec]
mode = "auto"
```

#### Maximum Stealth Example

```toml
[stealth]
mode = "Stealth MAX"
# Replaces the built-in cover targets by hosts whose certificate this hop really
# presents or relays.
# reality_cover_targets = ["cover.example.com:443"]

[fec]
mode = "auto"
```

### Preset Guidance

| Need | Choose |
|---|---|
| Trusted network, lowest overhead | Minimal overhead |
| Speed with an ordinary browser look | Browser baseline |
| Mixed or unknown networks | Balanced |
| Strong filtering, bandwidth and latency cost accepted | Maximum stealth |

- Fingerprint rotation selects the persona of the next connection. A live connection never changes its persona.
- There is no `[preset]` table. The parser rejects it. Set the keys in the real sections.
- Mode meaning and wire behavior are described in the stealth part of this document.

### Configuration Reference (Full)

#### TOML Sections Overview

All keys, defaults and comments are in `config/quicfuscate.toml`. This table lists purpose and the rules that are easy to miss.

| Section | Purpose | Rules |
|---|---|---|
| `[engine]` | `mode`, `log_level`, `auto_start`, `shutdown_timeout_ms` (5000) | `log_level` wins over `[logging].level` when it is not `info`. The timeout must be above 0. |
| `[connection]` | Endpoint, `public_address`, TLS files, ALPN, SNI, QKey, idle timeout, streams, migration, outer hop | `idle_timeout_ms = 0` is rejected. `cert_file` and `key_file` belong together. `qkey_id` has 12 hex characters. |
| `[connection.outer_hop_relay]` | Relay for `outer_hop = "masque"` | `role = "relay"` is required, and so is `connection.qkey_token`. `tls_http` is reserved and rejected. |
| `[circuit]`, `[alternate_circuit]` | Ordered hops, diversity labels, standby circuit | At most 8 hops. Hops need distinct endpoints, QKey IDs and token references. An alternate needs a primary and `max_parallel_circuits = 2` on both. |
| `[transport]` | QUIC versions, congestion control, MTU, flow control, DATAGRAM queues, PMTU discovery | Default order is v2, then v1. `mtu` and `max_udp_payload` are at least 1200. DATAGRAM queue lengths are both 0 or both above 0. |
| `[transport.traffic_analysis]` | Constant-rate or full-padding defense | `off`, `full-padding`, `constant-rate`. Costs bandwidth. |
| `[transport.qkey_traffic_analysis_ceiling]` | Highest policy an authenticated QKey may request | Same keys |
| `[transport.intelligent_traffic_analysis_ceiling]` | Highest policy of automatic escalation | Default `off` |
| `[crypto]` | Payload protection policy | `packet_protection_mode`, `aead_preference`, `force_aead` (`auto`, `aegis`), `private_shape_seed` (64 hex characters) |
| `[stealth]` | Mode, persona, cover, DNS over HTTPS, wire budget | See the examples above. `enable_domain_fronting = true` is rejected. `normalize_target_size` (1200 to 65527) is needed for, and only valid with, `padding_strategy = "fixed-cell"`. |
| `[fingerprint_rotation]` | Next-connection persona rotation | `fixed`, `slots`, `all`. Slots are `browser@os`, at most 64. |
| `[fec]` | `auto` or `off`, slowest repair cadence | A separate FEC file with `[adaptive_fec]` is used by `--fec-config` and cannot be combined with `--config`. |
| `[interface]` | TUN name, MTU, addresses, DNS, `split_tunnel` | Only `type = "tun"`. IPv6 needs an MTU of at least 1280. Address and mask or prefix belong together. |
| `[optimization]` | Pool size, alignment, worker threads | `memory_pool_size = 0` uses 5 percent of RAM, between 16 and 64 MiB. `num_worker_threads = 0` uses the CPU count, maximum 256. The standalone client without a circuit then runs on one event loop, which saves two thread switches per event. |
| `[anti_replay]` | 0-RTT strike register | Must stay enabled on a server with 0-RTT |
| `[telemetry]` | Counters and export categories | Read by the standalone server only, see [Telemetry](#telemetry) |
| `[logging]` | Level, sinks, format, rotation | `mode` is `verbose`, `normal`, `minimal` or `no-log` |
| `[audit]` | Queue, segments, flush timeout | Active with `--audit-log` |
| `[security]` | Kill switch, heartbeat, memory lock, firewall backend | `heartbeat_timeout_ms = 0` disables the watchdog |

Removed keys: `enable_server_push_cover` and the other `server_push_*` keys are unknown and rejected. `fronting_domains` still works as an old name for `reality_cover_targets`.

#### Environment Parsing Rules

- Values are captured when their owner is built: a connection, a pool, the admin server or the server configuration. Later changes have no effect. Restart or reconnect.
- General switches accept `1`, `true`, `yes`, `on`, `0`, `false`, `no` and `off`, without case. An invalid value logs a warning and keeps the default.
- General numbers are trimmed. Invalid values log a warning and are ignored. Limits are applied by clamping where a range is given.
- Server policy variables (auth, load admission, bandwidth, DNS, blacklist, relay limits, retention, shards) are strict. An invalid value stops startup. Their switches accept only `1`, `true`, `0` and `false`.
- Empty strings count as unset for text and list values.

#### Stealth and Persona Variables

| Variable | Default | Effect |
|---|---|---|
| `QUICFUSCATE_STEALTH_JITTER_US` | mode value: 750, or 3000 with rotation | Maximum per-packet jitter in microseconds, 0 turns it off. Also delays cover records. |
| `QUICFUSCATE_ACK_THRESHOLD` | transport value | Fixed ACK threshold. Locks the controller out of ACK control. |
| `QUICFUSCATE_ACK_MAX_DELAY_MS` | transport value | Fixed maximum ACK delay. Locks the controller out of ACK control. |
| `QUICFUSCATE_EXTERNAL_PACING` | on in `Stealth MAX`, else off | On turns the transport jitter gate off |
| `QUICFUSCATE_STEALTH_ESCALATION_PROBE_THRESHOLD_L1` | 3 | Probe count for escalation level 1, minimum 1 |
| `QUICFUSCATE_STEALTH_ESCALATION_PROBE_THRESHOLD_L2` | 8 | Probe count for level 2, at least the level 1 value |
| `QUICFUSCATE_STEALTH_DEESCALATION_QUIET_PERIOD_SEC` | 300 | Quiet seconds before the level drops |
| `QUICFUSCATE_MASQUE_PROXY` | first cover target, else the connection host | Authority of the CONNECT-IP request |
| `QUICFUSCATE_MASQUE_DATAGRAM` | off | Drains MASQUE datagrams without an active TUN sink |

#### Controller Variables

| Variable | Default | Effect |
|---|---|---|
| `QUICFUSCATE_CONTROLLER` | on | Attaches the controller to a connection |
| `QUICFUSCATE_CONTROLLER_ACK_MAX` | 12 | Highest ACK threshold the controller may set |
| `QUICFUSCATE_CONTROLLER_JITTER_MAX_US` | 5000 | Scale for the measured jitter signal. It adds no delay. |
| `QUICFUSCATE_CONTROLLER_SIZE_BINS` | 16 | Packet-size histogram bins, 8 to 64 |
| `QUICFUSCATE_CONTROLLER_IAT_BINS` | 16 | Arrival-time histogram bins, 8 to 64 |
| `QUICFUSCATE_CONTROLLER_POLICY_COOLDOWN_MS` | 300 | Minimum time between policy changes |
| `QUICFUSCATE_CONTROLLER_HIST_DECAY` | 0.98 | Histogram decay, 0.80 to 0.999 |

#### FEC Variables

| Variable | Default | Effect |
| --- | --- | --- |
| `QUICFUSCATE_FEC_STREAM_EVERY` | unset | 1 to 32. See "Repair Cadence" |
| `QUICFUSCATE_FEC_SWITCH_THRESH` | from configuration | 0 to 1. Rise of the loss that starts repairs at once |
| `QUICFUSCATE_FEC_SWITCH_MIN_DOWN_MS` | 450 | Repairs run at least this long, at most 3,600,000 |
| `QUICFUSCATE_KALMAN_Q`, `QUICFUSCATE_KALMAN_R` | from configuration | Positive numbers. Used only with Kalman on |

#### Transport and I/O Variables

| Variable | Default | Effect |
|---|---|---|
| `QUICFUSCATE_BBR_MIN_RTT_WINDOW_MS` | 10000 | Minimum-RTT window of BBR2 and BBR3 |
| `QUICFUSCATE_IO_URING` | on | `0` prevents any ring setup on Linux |
| `QUICFUSCATE_IO_URING_SQPOLL` | off | Kernel polling thread, falls back when not permitted |
| `QUICFUSCATE_IO_URING_ZC` | off | No effect at runtime, see "io_uring Behavior and Switches" |
| `QUICFUSCATE_IO_URING_RECV_MULTISHOT` | on | Client multishot receive. Turn off on same-host or VM links that profit from GRO. |
| `QUICFUSCATE_MTU_HINT` | 1500 | Path MTU hint for the pool block size |
| `QUICFUSCATE_CTL_SOCKET` | `/var/run/quicfuscate/ctl.sock` | Socket used by `quicfuscate-ctl` |

#### Memory Pool Variables

Each pool reads these values once, when it is created. In these names `TLS` means thread-local storage, not the TLS protocol. See "Memory Management".

| Variable | Default | Effect |
| --- | --- | --- |
| `QUICFUSCATE_MEMORY_POOL_MB` | 5 percent of RAM, 16 to 64 | Pool size in MiB when `memory_pool_size` is 0 or not set |
| `QUICFUSCATE_POOL_CAPACITY` | `512` | Initial blocks of the global pool |
| `QUICFUSCATE_POOL_BLOCK_SIZE` | `65536` | Requested block size of the global pool. Used only when adaptive sizing is off. |
| `QUICFUSCATE_POOL_ADAPTIVE_BLOCK` | `true` | Choose the block size from the MTU hint |
| `QUICFUSCATE_MTU_HINT` | `1500` | Link MTU for adaptive sizing |
| `QUICFUSCATE_POOL_HARD_MAX_CAP` | 64 MiB worth of blocks | Upper limit in blocks. It cannot go below the initial capacity. |
| `QUICFUSCATE_POOL_AUTO_TUNE` | `true` | Run the auto-tuner |
| `QUICFUSCATE_POOL_MIN_CAP` | `64` | Lowest auto-tuner capacity |
| `QUICFUSCATE_POOL_MAX_CAP` | `1024` | Highest auto-tuner capacity. The hard limit still applies. |
| `QUICFUSCATE_POOL_TICK_MS` | `1000` | Auto-tuner interval |
| `QUICFUSCATE_POOL_UTIL_HIGH` | `80` | Use in percent that triggers growth, 5 to 95 |
| `QUICFUSCATE_POOL_UTIL_LOW` | `30` | Use in percent that triggers shrinking, 1 to 89 |
| `QUICFUSCATE_TLS_CACHE` | Value of `QUICFUSCATE_TLS_HIGH` | Blocks cached per thread. `0` disables the cache. |
| `QUICFUSCATE_TLS_HIGH` / `QUICFUSCATE_TLS_LOW` | `48` / `24` | Cache limit under high and low use |
| `QUICFUSCATE_POOL_ZEROIZE_ON_FREE` | `true` | Erase what was written to a block when it returns. Turn it off only for benchmarks. |
| `QUICFUSCATE_MADVISE_HUGEPAGE` | `true` | Huge page hint on Linux |
| `QUICFUSCATE_NUMA_POLICY` | `local` | No effect today |
| `QUICFUSCATE_POOL_DEBUG_SLACK` / `_GRACE` | `256` / `64` | Tolerance of a warning in debug builds |

#### Server Admission Variables

The rate, load, GeoIP and blacklist rows need the `rate_limiter` feature, which is on by default.

| Variable | Default | Effect |
|---|---|---|
| `QUICFUSCATE_RATE_LIMIT_PPS` | 10000 | Packets per second and source. 0 is ignored. |
| `QUICFUSCATE_RATE_LIMIT_BPS` | 0 | Bytes per second and source, 0 is unlimited |
| `QUICFUSCATE_RATE_LIMIT_BURST` | 0 | Packet burst, 0 means twice the packet rate |
| `QUICFUSCATE_RATE_LIMIT_REFILL_MS` | 1000 | Token refill interval |
| `QUICFUSCATE_AUTH_POLICY_ENABLED` | on | Backoff and block per source IP |
| `QUICFUSCATE_AUTH_BACKOFF_AFTER_FAILURES` | 3 | Failures before backoff starts |
| `QUICFUSCATE_AUTH_BACKOFF_BASE_MS` | 250 | First delay, then doubled |
| `QUICFUSCATE_AUTH_BACKOFF_MAX_MS` | 8000 | Longest delay |
| `QUICFUSCATE_AUTH_BLOCK_AFTER_FAILURES` | 10 | Failures before a block. Must be above the backoff value. |
| `QUICFUSCATE_AUTH_BLOCK_DURATION_SECS` | 300 | Block time |
| `QUICFUSCATE_AUTH_IDLE_TIMEOUT_SECS` | 900 | Retention of idle state |
| `QUICFUSCATE_AUTH_PRUNE_INTERVAL_SECS` | 30 | Cleanup interval |
| `QUICFUSCATE_AUTH_MAX_TRACKED_IPS` | 65536 | Maximum tracked sources |
| `QUICFUSCATE_AUTH_MAX_PENDING_PER_IP` | 4 | Parallel unauthenticated attempts per source |
| `QUICFUSCATE_DDOS_ENABLED` | on | Enhanced admission under sustained load |
| `QUICFUSCATE_DDOS_RETRY_ENABLED` | on | Stateless QUIC Retry in that state |
| `QUICFUSCATE_DDOS_SAMPLE_INTERVAL_MS` | 1000 | Sampling interval |
| `QUICFUSCATE_DDOS_ACTIVATION_WINDOW_MS` | 5000 | Load time before activation |
| `QUICFUSCATE_DDOS_CLEAR_WINDOW_MS` | 15000 | Calm time before it clears |
| `QUICFUSCATE_DDOS_HARMLESS_PPS` | 100 | Packets per second of new clients that never raise the alarm |
| `QUICFUSCATE_DDOS_EWMA_ALPHA` | 0.1 | Smoothing of the packet rate |
| `QUICFUSCATE_DDOS_SPIKE_MULTIPLIER` | 3.0 | Activation factor over the baseline |
| `QUICFUSCATE_DDOS_CLEAR_FACTOR` | 1.5 | Clear factor over the baseline |
| `QUICFUSCATE_DDOS_ENHANCED_PACKET_COST` | 2 | Token cost of new traffic while active |
| `QUICFUSCATE_DDOS_RETRY_TOKEN_LIFETIME_SECS` | 10 | Retry token validity |
| `QUICFUSCATE_GEOIP_DB_PATH` | none | MaxMind country database. Needs the country list too. |
| `QUICFUSCATE_GEOIP_BLOCKED_COUNTRIES` | none | ISO codes, comma-separated. A failed activation stops startup, a failed lookup drops the packet. |
| `QUICFUSCATE_BLACKLIST_SYNC_URL` | none | HTTPS feed with one IP per line |
| `QUICFUSCATE_BLACKLIST_CA_PATH` | platform roots | PEM bundle for a private feed. Needs the URL. |
| `QUICFUSCATE_BLACKLIST_TTL_SECS` | 3600 | Entry lifetime, maximum 604800 |
| `QUICFUSCATE_BLACKLIST_SYNC_INTERVAL_SECS` | 3600 | Refresh interval, maximum 604800 |
| `QUICFUSCATE_BLACKLIST_REQUEST_TIMEOUT_SECS` | 30 | Request timeout, maximum 300 |
| `QUICFUSCATE_BLACKLIST_MAX_BODY_BYTES` | 16777216 | Feed size limit, also the maximum |
| `QUICFUSCATE_BLACKLIST_MAX_ENTRIES` | 250000 | Entry limit, also the maximum |
| `QUICFUSCATE_BLACKLIST_CACHE_PATH` | `config/local/blacklist-cache.json` | Last good list, or `disabled` |

#### Server Session and Relay Variables

| Variable | Default | Effect |
|---|---|---|
| `QUICFUSCATE_RX_SHARDS` | 0 | Receive shards on Linux. 0 uses up to 4 CPUs, 1 disables sharding. |
| `QUICFUSCATE_CLIENT_RATE_BYTES_PER_SECOND` | 0 | Per-session rate and direction. Set it together with the burst. |
| `QUICFUSCATE_CLIENT_BURST_BYTES` | 0 | Per-session burst |
| `QUICFUSCATE_CLIENT_DAILY_QUOTA_BYTES` | 0 | Up plus down per UTC day, 0 is unlimited |
| `QUICFUSCATE_CLIENT_MONTHLY_QUOTA_BYTES` | 0 | Up plus down per UTC month, 0 is unlimited |
| `QUICFUSCATE_CLIENT_BANDWIDTH_WEIGHT` | 1 | Share in the downlink scheduler, 1 to 1000 |
| `QUICFUSCATE_SERVER_DOWNLINK_RATE_BYTES_PER_SECOND` | 0 | Shared downlink rate. Set it together with the burst. |
| `QUICFUSCATE_SERVER_DOWNLINK_BURST_BYTES` | 0 | Shared downlink burst |
| `QUICFUSCATE_DNS_MAX_IN_FLIGHT` | 128 | Parallel intercepted DNS queries |
| `QUICFUSCATE_DNS_GLOBAL_PPS` | 2000 | DNS queries per second, all clients |
| `QUICFUSCATE_DNS_GLOBAL_BURST` | 4000 | Burst of the row above |
| `QUICFUSCATE_DNS_PER_CLIENT_PPS` | 100 | DNS queries per second and client |
| `QUICFUSCATE_DNS_PER_CLIENT_BURST` | 200 | Burst of the row above |
| `QUICFUSCATE_DNS_MAX_IDENTITIES` | 1024 | Tracked DNS clients |
| `QUICFUSCATE_DNS_BUCKET_IDLE_SECS` | 60 | Retention of idle DNS state |
| `QUICFUSCATE_MASQUE_RELAY_ENABLED` | off | Lets this server relay CONNECT-UDP for circuits. All three allowlists are then required. |
| `QUICFUSCATE_MASQUE_RELAY_ALLOWED_HOSTS` | empty | Allowed hostnames |
| `QUICFUSCATE_MASQUE_RELAY_ALLOWED_CIDRS` | empty | Allowed resolved addresses |
| `QUICFUSCATE_MASQUE_RELAY_ALLOWED_PORTS` | empty | Allowed ports |
| `QUICFUSCATE_MASQUE_RELAY_ALLOW_NON_GLOBAL_TARGETS` | off | Allows private and local addresses |
| `QUICFUSCATE_MASQUE_RELAY_MAX_ASSOCIATIONS` | 256 | Relay flows in total |
| `QUICFUSCATE_MASQUE_RELAY_MAX_ASSOCIATIONS_PER_SESSION` | 7 | Relay flows per session, also the maximum |
| `QUICFUSCATE_MASQUE_RELAY_MAX_DATAGRAM_BYTES` | 65535 | Largest datagram |
| `QUICFUSCATE_MASQUE_RELAY_MAX_DNS_RESOLUTIONS_PER_MINUTE` | 60 | Name lookups |
| `QUICFUSCATE_MASQUE_RELAY_MAX_PACKETS_PER_SECOND` | 10000 | Packet rate |
| `QUICFUSCATE_MASQUE_RELAY_MAX_BYTES_PER_SECOND` | 67108864 | Byte rate |
| `QUICFUSCATE_MASQUE_RELAY_IDLE_SECS` | 120 | Idle timeout |

#### Admin and QKey Variables

| Variable | Default | Effect |
|---|---|---|
| `QUICFUSCATE_ADMIN_USER` | none | Admin login when `--admin-web-user` is not given |
| `QUICFUSCATE_ADMIN_PASSWORD` | none | Admin password when `--admin-web-password` is not given |
| `QUICFUSCATE_ALLOW_WEAK_ADMIN_DEFAULTS` | off | Allows `admin`/`123`. Tests only. |
| `QUICFUSCATE_ENABLE_ADMIN_SHUTDOWN` | off | Exposes drain and shutdown in the admin web API |
| `QUICFUSCATE_TRUST_PROXY` | off | Uses forwarded headers from trusted proxies |
| `QUICFUSCATE_TRUSTED_PROXY_IPS` | empty | Trusted proxy IPs. One bad entry clears the list. |
| `QUICFUSCATE_QKEY_TTL_SECS` | no expiry | Default QKey lifetime when `--qkey-ttl-secs` is not given. An invalid value logs a warning and means no expiry. |
| `QUICFUSCATE_REVOCATION_RETENTION_SECS` | 7776000 | How long revoked records are kept. 0 is rejected. |
| `QUICFUSCATE_QKEY_ENC_KEY` | none | Registry key as 64 hex characters |
| `QUICFUSCATE_QKEY_ENC_KEY_FILE` | none | Registry key file, 32 raw bytes or 64 hex characters. Use the value or the file, not both. |
| `QUICFUSCATE_QKEY_ENC_PREVIOUS_KEY` | none | Old key during rotation |
| `QUICFUSCATE_QKEY_ENC_PREVIOUS_KEY_FILE` | none | Old key file during rotation |

The systemd unit reads `/etc/quicfuscate/quicfuscate.env`. Some names there only fill command-line arguments of the unit and are not read by the program. QKey token references in a circuit use the form `env:NAME` with a name of your choice, `file:PATH` or `keychain:SERVICE/ACCOUNT` (macOS).

#### Diagnostic and Build Variables

| Variable | Default | Effect |
|---|---|---|
| `QUICFUSCATE_METRICS_ADDR` | `127.0.0.1:9898` | Address of the `--telemetry` endpoint |
| `QUICFUSCATE_MASQUE_TRACE` | unset | Any value, also `0`, enables verbose MASQUE logs |
| `QUICFUSCATE_CLIENT_RECV_DIAGNOSTICS` | off | Logs one send and receive summary at a client heartbeat timeout |
| `QUICFUSCATE_ALLOW_INVALID_CERTS` | off | Debug builds only: accepts any server certificate |
| `QUICFUSCATE_PRIVATE_KEY_DUMP` | unset | `wire-proof` builds only: base path for payload key export |
| `SSLKEYLOGFILE` | unset | `wire-proof` builds only: TLS key log |
| `QUICFUSCATE_DESKTOP_UPDATER_ACTIVE` | unset | Desktop. Release: read at compile time. Debug: read at run time. |
| `RUST_LOG` | `info` | Desktop log level only. The CLI uses `[logging]` and `--verbose`. |
| `QUICFUSCATE_GIT_REV` | `n/a` | Compile time: revision in benchmark output |
| `QUICFUSCATE_CPU_MODEL` | `n/a` | Compile time: CPU name in benchmark output |
| `QUICFUSCATE_RUSTC_VERSION` | `n/a` | Compile time: compiler in benchmark output |
| `NOTIFY_SOCKET`, `WATCHDOG_USEC`, `WATCHDOG_PID` | set by systemd | Service readiness and watchdog |
| `HOSTNAME`, `COMPUTERNAME` | set by the system | Host field of syslog records |

#### Variables Without Product Effect

These names are in the source, but setting them changes nothing in a product build. Use the TOML keys.

| Variable | State |
|---|---|
| `QUICFUSCATE_TLS_CH_OVERRIDE_TEMPLATE` | No TLS provider supports the override |

## Telemetry

### Metrics Endpoints

| Endpoint | How to enable | Bind | Content |
|---|---|---|---|
| `GET /telemetry` | `--telemetry` on client or server | `QUICFUSCATE_METRICS_ADDR`, default loopback port 9898 | Plain text process counters |
| `GET /metrics` | `--metrics-port <port>` on the server | All interfaces | Prometheus text of the server |
| `GET /health` | same port as `/metrics` | All interfaces | JSON health |

The admin web API and the control socket expose a JSON subset of the server metrics after authentication.

Programs that embed the library can call `telemetry::export_telemetry_text()`. Call `telemetry::flush()` first for fresh memory and pool gauges. The in-process registry `quicfuscate::instrumentation` also counts client connection attempts, sessions and traffic. No product endpoint serves it.

### Metrics Access Rules

- `/telemetry`, `/metrics` and `/health` have no authentication and no TLS. Keep them on loopback or behind a firewall. `/metrics` cannot be bound to one address.
- All three limit a request to a five-second read and 32 parallel connections. The server endpoints also reject headers above 8 KiB with status 413.
- The metrics contain counts and states. They contain no tokens, keys or client addresses.

### Telemetry Configuration Behavior

- `[telemetry]` is read by the standalone server only. The client and the embedded engine ignore it.
- `telemetry.enabled` (default on) turns counters on. It does not open an endpoint. The `/telemetry` endpoint needs `--telemetry`.
- `collect_packet_stats`, `collect_congestion_stats`, `collect_fec_stats` and `collect_stealth_stats` hide or show their group in the text output.
- `collect_stream_stats` gates nothing now. `export_interval` must be above 0 but starts no push exporter.
- Memory and pool gauges refresh at most once per second, and only for the own process.

### Process Metric Families

Served by `/telemetry`.

| Family | Names | Gate |
|---|---|---|
| Memory pool | `quicfuscate_mem_pool_capacity`, `_in_use`, `_usage_bytes`, `_utilization_percent`, `_block_size_bytes`, `quicfuscate_mem_pool_allocations_total{source}` | always |
| CPU dispatch | `quicfuscate_cpu_feature_mask`, `quicfuscate_congestion_*_batches` | always |
| TLS and keys | `quicfuscate_quic_packet_key_installs_total{level,owner,suite}`, `quicfuscate_quic_key_updates_started_total`, `quicfuscate_quic_key_limit_exceeded_total`, `quicfuscate_aegis_plan` (1 after an AEGIS payload key is installed) | always |
| MASQUE | `quicfuscate_masque_active`, `quicfuscate_masque_hint` | always |
| Rejects | `quicfuscate_admin_csrf_reject_total`, `quicfuscate_admin_origin_reject_total`, `quicfuscate_qkey_path_rebind_total`, `quicfuscate_engine_handshake_timeout_total` | always |
| FEC state | `quicfuscate_fec_active_connections{mode,mode_id}`, `quicfuscate_fec_active_connections_total`, `quicfuscate_fec_effective_window_source_packets_sum`, `quicfuscate_fec_mode_switches_total`, `quicfuscate_fec_switch_reason_*_total`, `quicfuscate_fec_policy_transitions_total`, `quicfuscate_fec_clean_ack_streak` | FEC |
| FEC loss | `quicfuscate_fec_observed_packets_total`, `quicfuscate_fec_observed_lost_packets_total`, `quicfuscate_fec_observed_loss_ppm`, `quicfuscate_fec_estimated_loss_ppm` | FEC |
| FEC traffic | `quicfuscate_fec_source_*`, `quicfuscate_fec_repair_*`, `quicfuscate_fec_wire_overhead_sent_ppm`, `quicfuscate_fec_wire_overhead_received_ppm`, `quicfuscate_fec_decoded_packets_total`, `quicfuscate_fec_recovered_packets_total`, `quicfuscate_fec_recovered_payload_bytes_total` | FEC |
| FEC decoder | `quicfuscate_fec_decoder_*`, `quicfuscate_fec_symbol_*_total`, `quicfuscate_fec_coding_failures_total`, `quicfuscate_datagram_path_mtu_drops_total` | FEC |
| Wire budget | `quicfuscate_fec_repairs_budget_dropped_total`, `quicfuscate_cover_ping_budget_skipped_total`, `quicfuscate_cover_ping_idle_keepalive_total`, `quicfuscate_maybenot_padding_budget_dropped_total` | FEC |
| Data AEAD | `quicfuscate_data_aead_backend_aegis_l_total` | congestion |
| HTTP/3 and TUN | `quicfuscate_h3_*`, `quicfuscate_ip_*`, `quicfuscate_tun_*_rejects_total` | packets |
| I/O | `quicfuscate_io_driver_*`, `quicfuscate_io_uring_*` | packets |
| Stealth signals | `quicfuscate_stealth_signal_*_total`, `quicfuscate_stealth_probe_detected_total`, `_switch_total`, `_fake_total`, `_block_total`, `quicfuscate_stealth_mode_escalated_total`, `quicfuscate_stealth_intelligent_*`, `quicfuscate_stealth_ascii_*` | stealth |

FEC mode IDs: 0 zero, 1 streaming.

### Server Metric Families

Served by `/metrics` on the server.

| Family | Names |
|---|---|
| Lifecycle | `quicfuscate_up`, `quicfuscate_lifecycle_phase{phase}`, `quicfuscate_uptime_seconds` |
| Clients | `quicfuscate_clients_active`, `quicfuscate_clients_total`, `quicfuscate_connections_accepted`, `quicfuscate_connections_rejected`, `quicfuscate_connection_failures_total`, `quicfuscate_datagram_send_failures_total`, `quicfuscate_private_upgrade_activated_total` |
| Traffic | `quicfuscate_bytes_in_total`, `quicfuscate_bytes_out_total`, `quicfuscate_packets_in_total`, `quicfuscate_packets_out_total`, `quicfuscate_routing_packets_total{outcome}` |
| TUN | `quicfuscate_tun_data_plane_ready`, `quicfuscate_tun_data_plane_faults_total`, `quicfuscate_tun_downlink_backpressure_*`, `quicfuscate_tun_write_backpressure_absorbed_total` |
| Queues | `quicfuscate_client_fanout_dropped_total`, `quicfuscate_shard_forward_dropped_total`, `quicfuscate_masque_downlink_response_events_total{event}` |
| Bandwidth | `quicfuscate_bandwidth_allowed_bytes_total{direction}`, `quicfuscate_bandwidth_denials_total{direction,outcome}`, `quicfuscate_bandwidth_scheduler_*` |
| DNS | `quicfuscate_dns_intercept_dropped_total`, `quicfuscate_dns_intercept_admission_events_total{event}`, `quicfuscate_dns_intercept_worker_events_total{event}` |
| Authentication | `quicfuscate_auth_attempts_total`, `_succeeded_total`, `_failed_total`, `_backoff_rejected_total`, `_blocked_rejected_total`, `_capacity_rejected_total`, `_abandoned_total`, `quicfuscate_auth_state_tracked_ips`, `quicfuscate_auth_state_pruned_total`, `quicfuscate_revocation_pruned_total` |
| Admission | `quicfuscate_rate_limited_total`, `quicfuscate_ddos_active`, `quicfuscate_ddos_current_pps`, `quicfuscate_ddos_transitions_total{transition}`, `quicfuscate_ddos_retry_total{outcome}`, `quicfuscate_ddos_drops_total{reason}` |
| GeoIP and blacklist | `quicfuscate_geoip_activation{state}`, `quicfuscate_geoip_lookups_total`, `quicfuscate_geoip_blocked_total`, `quicfuscate_geoip_lookup_errors_total`, `quicfuscate_blacklist_sync_*` |
| Audit | `quicfuscate_audit_dropped_events_total`, `quicfuscate_audit_persistence_errors_total`, `quicfuscate_audit_slow_flushes_total` and related failure counters |
| FEC and memory | `quicfuscate_fec_packets_encoded`, `quicfuscate_fec_packets_decoded`, `quicfuscate_fec_packets_recovered`, `quicfuscate_mem_pool_*` |

Health status: `ok`, `degraded` (memory lock incomplete), `not_ready` (GeoIP failed, TUN not available or a required memory lock missing), otherwise the phase `starting`, `draining`, `stopping` or `stopped`. `failed` means a stop that left cleanup work behind. `quicfuscate_up` is 1 only while the server is running.

### Metrics Not Wired

These names are exported, but no product code writes them. They are always 0 and must not be used for alerts.

- Server: `quicfuscate_stealth_http3_active`, `quicfuscate_stealth_tls13_active`.
- Process: `quicfuscate_xdp_active`, `quicfuscate_h3_errors_total`, `quicfuscate_io_driver_copy_ops_total`, `quicfuscate_io_driver_copy_bytes_total`, `quicfuscate_tun_fastpath_attempts_total`, `quicfuscate_tun_fastpath_direct_writes_total`.
- In-process registry: padding bytes, RTT, packet loss, FEC and stealth values.

There are no metrics for ACK delay, pacing sleep, choked bytes or single MASQUE capsule types.

### Metrics Interpretation

- FEC values are process totals over all connections. For one connection use the connection telemetry snapshot in the API.
- FEC send counters rise when a datagram enters the connection output buffer. They do not prove a completed UDP send.
- `quicfuscate_fec_observed_loss_ppm` is a ratio over the whole process lifetime. Use rates of the two packet counters for current loss.
- Every authentication attempt ends exactly once: success, failure, rejection or abandoned. A rising `quicfuscate_auth_blocked_rejected_total` with a flat failure count means the block works.
- `quicfuscate_rate_limited_total` above zero with known clients means that the per-source packet limit is too low. This looks like loss and lowers throughput.
- Look at repeated growth of `quicfuscate_stealth_mode_escalated_total`, and at `quicfuscate_stealth_probe_detected_total` that rises without network trouble.
- Alert on `quicfuscate_up == 0`, a health status other than `ok`, `quicfuscate_tun_data_plane_faults_total`, `quicfuscate_audit_persistence_errors_total` and `quicfuscate_geoip_lookup_errors_total`.

### Telemetry Environment Controls

`QUICFUSCATE_METRICS_ADDR` sets the `/telemetry` address. There is no variable that enables telemetry. The ACK and pacing variables belong to the transport behavior and are listed in the [configuration reference](#configuration-reference-full).

## Logging and Audit

There are two separate systems. The operational log helps to run the server and may drop records under load. The audit log records security events in a hash chain. QKey tokens and passwords are not logged; client addresses do appear.

### Operational Logging

All keys belong to `[logging]`. They are read once at startup. A reload does not change them. Unknown keys and invalid values stop startup before any network or privileged setup.

| Key | Default | Meaning |
|-----|---------|---------|
| `mode` | `normal` | `verbose` sets level debug, `minimal` sets level warn, `no-log` turns off all outputs |
| `level` | `info` | `off`, `error`, `warn`, `info`, `debug`, `trace` |
| `log_to_stdout` | `true` | Write to stderr despite the name; systemd collects it |
| `log_to_file` | `false` | Write to `log_file_path` |
| `log_file_path` | `/var/log/quicfuscate.log` | File for `log_to_file` |
| `file_path` | none | Newer key. If set, it enables file logging and wins over `log_file_path` |
| `format` | `text` | `text`, `json` or `syslog` for stderr and file |
| `max_file_size_bytes` | 100 MiB | Rotation threshold |
| `max_files` | `5` | Rotated files to keep, at most 1024. With 0 the file is truncated instead |
| `syslog_addr` | none | Additional RFC 5424 messages over UDP |
| `module_levels` | empty | Level per module path. The longest matching prefix wins |
| `ring_buffer_capacity` | `512` | Lines in memory for the admin log view |
| `strip_metadata` | `false` | Accepted, but currently without effect |

`engine.log_level` replaces `logging.level` when it is not `info`. On a CLI server the admin logging mode adds a second limit, see [Server Runtime Logging Modes](#server-runtime-logging-modes).

JSON output is one object per line with `ts` (RFC 3339 UTC), `level`, `target` and `msg`, and optional `file` and `line`.

#### Log Writer Limits

- One worker thread writes all outputs. Its queue holds 8192 records. If it is full, the newest record is dropped and counted. An output error is counted and never stops the server.
- Log files have mode `0640`, independent of the umask.
- Rotation runs at the size limit or through `POST /api/logs/rotate`. Earlier records are written first. Without a file output the request fails.
- For external rotation rename or truncate the file, then send SIGHUP. The worker opens the path again.
- A normal exit waits up to 5 seconds for queued records.

### Audit Log

Start the server with `--audit-log <PATH>` to enable it. The systemd unit does not do this by default.

| Key in `[audit]` | Default | Range |
|------------------|---------|-------|
| `queue_capacity` | 16384 events | 1 to 65536 |
| `max_segment_bytes` | 64 MiB | 1 to 128 MiB |
| `max_segments` | 8, including the active file | 1 to 64 |
| `flush_timeout_ms` | 5000 | 1 to 60000 |

The defaults keep about 512 MiB. The oldest segment is deleted when the limit is reached. Export the files if you must keep them longer.

#### Audit Events

| Event | When |
|-------|------|
| `server_started`, `server_stopped` | Server start and end, with failure reason |
| `privileges_dropped`, `privilege_drop_failed` | Result of the account change |
| `client_authenticated`, `auth_failed`, `auth_timeout` | QKey authentication |
| `connection_established`, `connection_closed`, `connection_rejected` | Session life cycle |
| `qkey_issued`, `qkey_revoked` | QKey changes |
| `admin_action` | Admin operations such as kick, bandwidth change, log rotation and failed reload |
| `config_reloaded` | Successful reload |
| `firewall_rule_added`, `firewall_rule_removed` | Setup and removal of server routing |
| `ddos_anomaly` | Start and end of flood detection |

The names `qkey_rotated`, `ip_blacklisted`, `ip_unblacklisted`, `kill_switch_activated` and `kill_switch_deactivated` exist in the format, but nothing emits them.

#### Audit Record Format

The file is NDJSON. Schema version 2 contains version, sequence number, Unix time in seconds, event type, severity, source IP, client ID, actor, target, outcome, optional reason, message, previous hash and hash. The hash is SHA-256 over all other fields including the previous hash. Version 1 files are still readable.

Text is limited by its JSON size: source IP 128 bytes, client ID 512, reason 512, message 8192, and 8192 for all together. An event over a limit is rejected and counted, not shortened.

#### Audit Files and Rotation

- A full active file is renamed to `<base>.<start>-<end>.segment`. A checkpoint file stores the kept segments and the last sequence and hash.
- All files have mode `0600`. When the server starts as root, they are handed to the service account. A parent directory changes its owner only if the server created it.
- Symlinks and special files are refused. If permissions or ownership cannot be set, the server does not start.
- After a restart the chain is verified and continued. An interrupted rotation is repaired if its records are valid. Startup reads line by line and refuses a file over 128 MiB or an entry over 64 KiB.

#### Audit Chain Verification

```bash
quicfuscate verify-audit-log /var/log/quicfuscate/audit.ndjson
```

The command checks all kept segments, their order, the hashes and the checkpoint. It detects changed, removed, reordered and cut records.

Limit: the hashes use no secret key. Someone who can write all files can build a new valid chain. Send the records to another system if you need protection against an attacker with root rights.

#### Audit Failure Behavior

- Events enter a bounded queue without waiting. Auditing never slows down or stops traffic, so events can be lost under overload. Watch the metrics.
- A write or checkpoint error is final: no more events are recorded until restart, and each lost event is counted. A system clock before 1970 has the same effect.
- At shutdown the log stops accepting events, writes the accepted ones and ends the worker within `flush_timeout_ms`. A failed final flush makes a clean server exit an error.

| Metric | Meaning |
|--------|---------|
| `quicfuscate_audit_dropped_events_total` | Events lost before writing |
| `quicfuscate_audit_dropped_events_by_cause_total` | Same, with `cause` `queue_full`, `worker_closing` or `worker_disconnected` |
| `quicfuscate_audit_payload_rejections_total` | Events over a size limit |
| `quicfuscate_audit_persistence_errors_total` | Write and checkpoint errors |
| `quicfuscate_audit_terminal_dropped_events_total` | Events lost after a final error |
| `quicfuscate_audit_slow_flushes_total` | Flushes over the timeout |
| `quicfuscate_audit_shutdown_failures_total` | Failed shutdowns |

### Server Clock Domains

Durations, rate limits, sessions and protocol timers use a monotonic clock, so clock changes do not affect them. Tokens, quotas, QKey expiry, revocation, logs and audit use the system time. An invalid system time is an error, never the year 1970: tokens are refused, quota checks deny, registry and audit writes fail, and admin log lines are marked as invalid. Run NTP on the server.

## Applications

Both interfaces are written in Rust with Dioxus Web and Tailwind CSS 4, in the Cargo workspace `apps/dioxus/`. `admin/` and `desktop/` hold the applications, `shared/` the common controls and styles. All messages to the host and to the server, and the rules both sides share, are the types of `crates/qf-ui-contracts`. Error reports are sent only if `PUBLIC_SENTRY_DSN` was set at build time.

| Command | Purpose |
|---------|---------|
| `bun scripts/qf.js ui <admin \| desktop> [release]` | build one interface into `target/ui/<debug \| release>/`, with Cargo and pinned releases of `wasm-bindgen` and Tailwind CSS. Needs the target `wasm32-unknown-unknown` |
| `bun scripts/qf.js dev [admin \| desktop]` | serve them locally and build again after a change |
| `bun scripts/qf.js e2e <admin \| desktop> [--build=FOLDER]` | browser tests |
| `bun scripts/qf.js e2e server` | the admin interface in a browser on a real server |
| `bun scripts/qf.js parity capture`, `parity compare` | compare every state of two builds pixel by pixel |

Only the browser tests need `bun install`.

### Desktop App

The interface is `apps/dioxus/desktop/`. The native host is `apps/tauri/src-tauri/` (Tauri 2, Rust). It runs the QuicFuscate client engine inside the desktop process; there is no sidecar.

The engine carries traffic the same way on all three systems: up to 32 packets at once from the TUN device into the tunnel. On Linux and macOS the event loop watches the descriptor of the device, on Windows a thread waits for the driver. A packet that is too large for the path is answered with the size that fits, and the device follows the path.

```bash
cd apps/tauri && bun run tauri build     # builds the interface first
```

The window is fixed at 900 x 670. The app needs the same operating system rights as the CLI client to create a TUN device.

#### Desktop Views

| View | Content |
|------|---------|
| Tunnels | Tunnel list, connect and disconnect, live latency, loss, throughput, uptime, stealth and FEC mode, add, edit and import dialogs, optional multi-hop circuits |
| Settings | Log level, auto-connect on launch, start at login, updater |
| Logs | Engine log with colored levels, auto-scroll and clear. Holds the last 2000 lines |
| About | Version, CPU features |

- Stealth and FEC come from the QKey. The user cannot override them in the app.
- **Limits:** the app has no kill switch and no setting for one. All traffic uses the tunnel, see [Client Quick Start](#client-quick-start). Quitting the app restores routes and DNS.

#### Desktop Tray and Startup

- Closing the window saves the state and hides the window; the tunnel keeps running. If saving fails or takes longer than 5 seconds, the window stays open and shows the unsaved state.
- `apps/tauri/src-tauri/capabilities/main.json` names the few plugin commands the interface may use: host events, hiding the window, and updates. A test keeps it equal to what the interface calls.
- The tray shows status and the active tunnel, and offers connect, disconnect, show, hide, auto-connect, start at login and quit.
- Quit disconnects, stops the engine and exits with status 1 if cleanup failed.
- Start at login changes the operating system entry first and then saves. If saving fails, the entry is restored.
- Connecting another tunnel first cleans up the running engine. If that fails, no new engine starts.

#### Desktop Connection Loss

- The app checks its connection every second, also while its window is hidden. A lost one is taken down, which gives routes and DNS back, and its cause is shown. A server that falls silent is noticed after `security.heartbeat_timeout_ms`.
- Then it connects again with the same settings, up to ten times over about five minutes: after 1, 2, 5, 10, 20 and 30 seconds and then every 60 seconds.
- It does not try after the server ended the session for good (`qkey_expired`, `qkey_revoked` and similar, `admin_kick`). Connecting, disconnecting, deleting the tunnel or closing the app ends the attempts.
- **Between a loss and the new connection traffic does not use the tunnel**, because the app has no kill switch.

#### Desktop State and Secrets

- State is stored in `desktop_state.json` in the app configuration directory, written atomically with mode `0600` on Unix.
- QKeys are stored only in the operating system keychain, service `quicfuscate.desktop`. If the keychain is not available, saving fails with an error; the QKey is never written to disk.
- A missing state file means first start. A corrupt or unreadable file is an error and stays in place. The user can retry or continue with the current state. Tray preferences are disabled while the state is not available.
- Changes are saved after 400 ms through one queue, so writes never overlap and the newest state wins.
- Limits on load: 1000 tunnels; name and location 128 characters, longer values are shortened. Tunnels with an ID over 128 or an endpoint or SNI over 256 characters are dropped, because a shortened value would mean something else.

#### Desktop IPC Contract

The interface talks to the host through 14 Tauri commands and the plugin commands in `capabilities/main.json`:

| Group | Commands |
|-------|----------|
| QKey | `qkey_parse`, `qkey_generate` |
| Engine | `engine_connect`, `engine_rotate`, `engine_disconnect`, `engine_status`, `engine_stats`, `engine_logs_since`, `engine_logs_clear` |
| State | `save_state`, `load_state` |
| System | `detect_cpu_features`, `clipboard_read_text`, `updater_runtime_enabled` |

- Commands, answers and events use the types of `crates/qf-ui-contracts` on both sides, so a changed field does not compile.
- Implausible status, statistics and updater values are rejected, not repaired.
- The app polls status every 500 ms, statistics every 900 ms and logs every 350 ms while the window is visible. Late answers from an old poll or tunnel are dropped.

#### Desktop Updater

The updater is active only when `QUICFUSCATE_DESKTOP_UPDATER_ACTIVE` was set at build time. Debug builds read the same variable at runtime. Without it the update controls stay locked. Updates come from the `latest.json` of the GitHub release and must match the public key in `tauri.conf.json`. A signature failure is shown as its own state and nothing is installed.

### Web Admin Panel

The interface is `apps/dioxus/admin/`. The server delivers the built files from `--admin-web-root`. Unknown paths return `index.html`, so reloading a client-side route works. For development, `bun scripts/qf.js dev admin` starts a local server and the interface on port 1430; it prints a random password.

#### Admin Panel Views

| View | Content |
|------|---------|
| Dashboard | Listen address, uptime, traffic, clients, rejected connections; client list with disconnect, block and bandwidth settings; blocked addresses |
| Configuration | Admin login, reload, drain and shutdown, stealth and FEC preset, manual stealth flags with cover targets, congestion control, MTU 1200 to 9000, QKey management, reference guide |
| Logs | Live log with logging mode, copy, rotate and clear |

- Stealth presets are `dynamic`, `performance`, `stealth`, `Stealth MAX`, `manual` and `off`. QKeys accept the same names; the panel offers `dynamic`, `Stealth MAX`, `manual` and `off`.
- The panel edits the server TOML. Some keys have no effect on a CLI server, see [CLI Precedence over TOML](#cli-precedence-over-toml).
- Status refreshes every 1.2 seconds, clients every 5 and metrics every 15 seconds while the page is visible.
- Drain and shutdown need `QUICFUSCATE_ENABLE_ADMIN_SHUTDOWN=1`. Without it both routes return 404.
- QKeys appear in full only once, directly after creation. A lifetime can be set only through the API or the server default.

#### Admin HTTP API

JSON routes answer with `{ success, message, data }`. Missing fields are left out. Errors use a 4xx or 5xx status with the same envelope; transport errors such as 404, 405, 408, 413, 431, 503 and 504 are plain text.

| Route | Method | Purpose |
|-------|--------|---------|
| `/api/login`, `/api/logout` | POST | Start or end a session |
| `/api/health` | GET | Health, no login |
| `/api/csrf` | GET | Current CSRF token in the `X-CSRF-Token` header |
| `/api/admin/auth` | GET, POST | Read or change the admin login |
| `/api/status` | GET | Server status, includes `config_writable` |
| `/api/clients` | GET | Sessions |
| `/api/clients/{id}/kick`, `/api/kick` | POST | Disconnect a client |
| `/api/clients/{id}/bandwidth` | GET, POST | Bandwidth policy |
| `/api/clients/{id}/quota/reset` | POST | Reset used quota |
| `/api/blocked`, `/api/block`, `/api/unblock` | GET, POST, POST | Blocked addresses |
| `/api/qkey` | POST | Issue a QKey |
| `/api/qkeys`, `/api/qkeys/revoke` | GET, POST | List metadata, revoke |
| `/api/config`, `/api/reload` | GET and POST, POST | Read or replace the TOML file, reload |
| `/api/config/logging` | GET, POST | Logging mode |
| `/api/logs?cursor=N`, `/api/logs/clear`, `/api/logs/rotate` | GET, POST, POST | Log buffer, rotate the log file |
| `/api/metrics`, `/api/metrics/json` | GET | Prometheus text or JSON |
| `/api/drain`, `/api/drain/status`, `/api/shutdown` | POST, GET, POST | Controlled stop |

`POST /api/qkey` accepts the optional fields `name` (64 characters), `port`, `ttl_seconds`, `stealth`, `fec`, `sni_strategy` (`auto_rotating`, `fixed`, `off`), `sni_domain`, `bandwidth_policy` and `traffic_analysis_policy`. The traffic policy is bounded by `[transport.qkey_traffic_analysis_ceiling]`. The answer contains `qkey`, `created_at` and `expires_at`.

Limits: 16 connections by default, excess connections are dropped without a queue; body 1 MiB (413), headers 64 KiB (431), one deadline per request (408 for a slow body, 504 for a slow operation).

The interface reads every JSON answer into the type the server wrote it from. A wrong or missing field makes the whole answer invalid, and it never reaches the view. While the server does not answer, the interface shows it as offline.

#### Admin Login, Session and CSRF

- The first start needs a user and password from flags or environment. The server refuses `admin` with password `123` unless `QUICFUSCATE_ALLOW_WEAK_ADMIN_DEFAULTS=1` is set for tests; then every other route returns 423 until the password is changed. The start password has no other length check, so choose a long one.
- The password is stored as an Argon2 hash in `admin-auth.json` next to the configuration file. If that file exists, it replaces the start values. An unreadable or invalid file stops the server.
- A login change needs the current password. New passwords have 6 to 256 characters. The new login is written to disk first, then all sessions end. A failed write keeps the old login.
- Login sets the cookie `qf_admin_session` with `HttpOnly`, `SameSite=Strict` and a lifetime of one hour. Activity extends the session on the server. `Secure` is added when proxy trust is on and the proxy sends `X-Forwarded-Proto: https`. At most 256 sessions exist at once.
- Every POST except login and logout needs an `Origin` that matches `Host` and the header `X-CSRF-Token`. A repeated identical request is rejected as a replay for 5 minutes, unless it carries a new `X-CSRF-Nonce`. The UI creates the nonce from a secure random source and sends nothing if none is available.
- Five login attempts per address within the window lock that address for 60 seconds (429 with `Retry-After`). A successful login clears the counter. Password changes have their own counter with the same limits.

Example with curl:

```bash
B=http://127.0.0.1:9000
curl -s -c jar -D headers -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"YOUR_PASSWORD"}' $B/api/login
T=$(awk 'tolower($1)=="x-csrf-token:"{print $2}' headers | tr -d '\r')
curl -s -b jar $B/api/status
curl -s -b jar -H "Origin: $B" -H "X-CSRF-Token: $T" -H "X-CSRF-Nonce: $(uuidgen)" \
  -X POST $B/api/logs/rotate
```

#### Admin Server Persistence

| Data | File | Behavior |
|------|------|----------|
| Admin login | `admin-auth.json` in the configuration directory, else `config/local/admin-auth.json` | Invalid content stops startup |
| Blocked addresses | `<config>.blocked.json` | Applied live, then saved. If saving fails, the change stays active and the answer reports the error |
| Logging mode | `<config>.logging.json` | Missing means `normal`. Invalid content stops startup |
| QKeys | `--qkey-store`, else `<config>.qkeys.json` | See [Encrypted QKey Registry](#encrypted-qkey-registry) |
| Configuration | path from `--config` | Validated, written atomically with mode `0600`, then reloaded |

`<config>` is the configuration path without its extension, for example `/etc/quicfuscate/quicfuscate`. Without `--config`, blocked addresses and the logging mode are live only and are lost at restart.

#### Server Runtime Logging Modes

The logging mode in the admin panel is a second filter behind the static `[logging]` configuration. It cannot make the log more detailed than the configured level.

| Mode | Upper limit |
|------|-------------|
| `verbose` | trace |
| `normal` (default) | info |
| `minimal` | warn. The log API also masks IPv4 addresses and obvious secrets |
| `no-log` | off. The memory buffer is cleared and the log API returns nothing |

- Debug output on a CLI server therefore needs both `level = "debug"` in the file and mode `verbose` in the panel. With mode `normal`, a configured `debug` level, `module_levels` and `--verbose` are cut at info.
- `no-log` stops application logging. It does not stop the audit log, metrics, a reverse proxy log or the system journal of other services. Masking in `minimal` applies only to the log API, not to log files.

#### Frontend Clock Rules

- Backend timestamps are never repaired with browser time. Desktop state and all log lines use Unix milliseconds; QKey metadata uses Unix seconds. An invalid time is shown as unavailable, and the record stays visible. A saved desktop tunnel with an invalid creation time is skipped with an error.
- Rates use `performance.now()`. A gap over 5 seconds, a counter that goes back or a hidden page starts a new baseline with rate 0.

## Troubleshooting

### First Diagnostic Steps

| Question | Command |
|----------|---------|
| Is the service running, and why did it stop? | `systemctl status quicfuscate`, `journalctl -u quicfuscate -n 200` |
| Is the server ready? | `curl -s http://127.0.0.1:9000/api/health`, read `data.status` |
| Are rights and account correct? | `sudo quicfuscate capabilities --json --tun` |
| Is the port open? | `ss -lunp \| grep 4433` |
| Do packets arrive? | `sudo tcpdump -ni any udp port 4433` |
| Why was a client rejected? | Audit log, or `auth_*` and `connections_rejected` in `/api/status` |

### TLS Handshake Failures

Symptoms: `TLS error`, `TLS alert` or an unknown issuer on the client.

| Cause | Fix |
|-------|-----|
| Name mismatch | The host in `--url` must be in the certificate. Without `--url` the client expects `cloudflare-dns.com` |
| Private CA | Pass `--ca-file` |
| Certificate marked as CA | Create a leaf certificate, see [Server TLS Certificates](#server-tls-certificates) |
| Expired certificate | `openssl x509 -in server.crt -noout -dates -ext subjectAltName`. Restart the server after a renewal |
| QKey of a server up to 0.6.1 | The client uses the endpoint host as SNI. The certificate must contain that name or IP address, or issue a new QKey |

Verification cannot be switched off in release builds. `QUICFUSCATE_ALLOW_INVALID_CERTS=1` and `connection.verify_peer = false` work only in debug builds.

### Connection Timeouts and Disconnects

| Symptom | Cause and fix |
|---------|---------------|
| No answer at all | The QKey is missing or unknown: the server drops such packets without an answer. Or UDP is blocked by a firewall or cloud rule, or the server listens on `127.0.0.1` (default of `--listen`). There is no TCP fallback |
| `Timeout` after a working connection | Silence longer than `transport.max_idle_timeout` (30000 ms). Check NAT and mobile networks |
| `heartbeat timed out` | See [Heartbeat Loss](#heartbeat-loss) |
| Connects, but no traffic flows | Server without `--tun`, or client with `--split-tunnel`, see [Client Quick Start](#client-quick-start) |
| `tunnel route setup failed` | Another VPN owns the routes, or a second full-tunnel client runs. Stop it first |
| Only large transfers hang | MTU problem. Lower `--tun-mtu` on the server and allow ICMP "Packet Too Big" |

The error text shows who closed the connection: `Local ...` means this side, `Peer ...` means the other side with its code and reason.

### QKey Authentication Failures

- An unknown, expired or revoked QKey looks like a timeout on the client. Look at the server log and `/api/status`.
- A QKey is one unit. Shortened, edited or self-made values fail with a checksum error or are unknown to the server.
- The QKey may be expired, revoked or removed. The registry keeps 200 entries. Compare `/api/qkeys`.
- A new or restored registry does not know old QKeys. Check `--qkey-store`.
- After three failures the address has to wait, after ten it is blocked for 5 minutes. Users behind one NAT share this limit.
- `0.0.0.0` or `[::]` as the endpoint: the QKey comes from an older server version. Set the public address on the server and issue a new QKey, see [QKey Lifecycle](#qkey-lifecycle).

### DNS Leaks and DNS Failures

Test while connected:

```bash
resolvectl query example.com                                 # Linux with systemd-resolved
sudo tcpdump -ni eth0 port 53                                # must stay silent
```

| Symptom | Cause and fix |
|---------|---------------|
| Queries on the uplink | `--split-tunnel` is set, or a program uses a DNS server in the local network. `--kill-switch` blocks port 53 outside the tunnel on Linux and macOS |
| All names fail | The DoH endpoint is not reachable. Check routes and `--doh-provider` |
| Start fails with `would send an open DNS query outside the tunnel` or `could not resolve DoH endpoint host` | Write the addresses of the DoH server to `stealth.doh_addresses`, see [Client DNS Proxy](#client-dns-proxy) |
| `DNS proxy bind 127.0.0.1:53` | Another local DNS server uses the port. Stop it or use `--disable-doh` |
| Resolver wrong after a crash | Start and stop the client once. If it reports a conflict, compare `/etc/resolv.conf` with `/etc/resolv.conf.quicfuscate.bak` and restore it by hand |

### Kill Switch Problems

| Symptom | Fix |
|---------|-----|
| No network after a crash or lost connection | Intended. Reconnect or run the cleanup command in [Kill Switch Behavior](#kill-switch-behavior) |
| Linux: backend error | Run as root and check `nft list tables` and `iptables -S`. Remove or correct `security.firewall.backend` |
| Linux: rules disappear | Another firewall service reloaded its rules. Check `nft list table inet quicfuscate_ks` or `iptables -L QUICFUSCATE_KS -n` |
| macOS: main ruleset does not reference the anchor | Install the anchor, see [macOS Kill Switch](#macos-kill-switch). Check with `sudo pfctl -sr` |
| No traffic although connected | Tunnel routes are missing, so traffic goes to the blocked uplink |

### Server Routing Startup Errors

| Message | Fix |
|---------|-----|
| WAN interface does not exist, no default route | Set `--wan-interface` |
| Firewall owner, chain or table already exists | Another server runs in this namespace, or an old state could not be verified. Stop the other server, then use the command in [Server Firewall Teardown](#server-firewall-teardown) |
| Missing `CAP_...` | Use the shipped unit or start as root |
| Privilege target preflight failed | Create the account `quicfuscate` or set `--drop-user` and `--drop-group` |
| Memory-lock startup failed | Set `LimitMEMLOCK=infinity`, or `memory_lock_failure_policy = "best-effort"` |

### Heartbeat Loss

The message `VPN heartbeat timed out` means that nothing arrived for the configured time. Check the server log for a restart, session end or rejection, then the network path. Raise `--heartbeat-timeout-ms` for networks with long gaps. `QUICFUSCATE_CLIENT_RECV_DIAGNOSTICS=1` logs send and receive counters on the client.

### Platform-Specific Problems

| Platform | Problem | Fix |
|----------|---------|-----|
| Linux | TUN device cannot be opened | Load the `tun` module, check `/dev/net/tun` and `CAP_NET_ADMIN`. Many container hosts do not allow TUN |
| macOS | `utun` creation fails | Run as root |
| macOS | `--os macos` is rejected | Write `--os mac-os` |
| Windows | Wintun error | Run as Administrator, build with the feature `tun-windows`, and place the original amd64 `wintun.dll` next to the program. `bun scripts/qf.js package wintun` downloads and checks it |
| Windows, macOS | Server with `--tun` fails | Not supported. Use Linux |

### Admin Interface Problems

| Symptom | Cause and fix |
|---------|---------------|
| Page not found, API works | `--admin-web-root` does not contain `index.html`. Build or copy the assets |
| Login fails with a new environment password | `admin-auth.json` wins. To reset, stop the service, delete the file and start again with the values from `quicfuscate.env` |
| 429 at login | Wait 60 seconds. Behind a proxy set the trust variables from [Admin Reverse Proxy](#admin-reverse-proxy) |
| 403 `Invalid Origin` | The proxy does not pass the original `Host`, or a script sends no `Origin` |
| 403 `Replay request detected` | A script repeats a request. Send a new `X-CSRF-Nonce` |
| 404 for drain or shutdown | Set `QUICFUSCATE_ENABLE_ADMIN_SHUTDOWN=1` |
| Saved setting has no effect | It applies only to new connections, needs a restart, or a CLI flag wins. See [CLI Precedence over TOML](#cli-precedence-over-toml) |
| `quicfuscate-ctl`: connection refused or no such file | Start the server with `--admin-socket` in a directory that the service account can write, and set the same path in `QUICFUSCATE_CTL_SOCKET` |

### Log Levels and Common Messages

`error` needs action, `warn` means degraded or rejected, `info` shows normal events, `debug` protocol details and `trace` every step at very high volume.

For debug output on a server set `level = "debug"`, restart, and select mode `verbose` in the admin log view. On a client `--verbose` is enough.

| Message | Meaning |
|---------|---------|
| `AEAD limit reached` | A key has reached its usage limit. Reconnect if it persists |
| `Flow control violation` | The peer sent more than allowed. Usually a version or configuration mismatch |
| `Config reload failed` | The new file is invalid. The old policy stays active |
| `Audit log write failed` | See [Audit Failure Behavior](#audit-failure-behavior) |

## Stealth

The stealth layer shapes what a network observer can see: persona, packet lengths, timing, probe handling and the outer IP header. It does not replace QUIC cryptography. Sealed QUIC datagrams are never changed after sealing.

`crates/qf-stealth` owns configuration, personas, budgets and schedulers. `src/stealth/manager.rs` (`StealthManager`) applies them to one connection. `StealthRuntimeOwner` (`src/stealth/runtime.rs`) owns everything that outlives a connection.

No part of this section is proven against a real censor or a traffic classifier.

### Stealth Mode Names

The config name is the only accepted spelling. `anti-dpi`, `auto`, `base` and `max` are rejected in TOML.

| Config value | Enum | Purpose |
|---|---|---|
| `off` | `StealthMode::Off` | No stealth features |
| `performance` | `StealthMode::Performance` | Cheap browser baseline, costly features locked off |
| `stealth` | `StealthMode::Stealth` | Balanced stealth |
| `Stealth MAX` | `StealthMode::StealthMax` | Aggressive stealth |
| `dynamic` | `StealthMode::Dynamic` | One frozen wire image plus adaptive hints. Engine and shipped client default |
| `manual` | `StealthMode::Manual` | Operator picks each flag and the payload cipher |

`config/quicfuscate.toml` ships `dynamic`. `config/server-linux.default.toml` ships `performance`. A standalone client or server started without `--config` uses the `stealth` preset.

QKeys carry the mode as a string. `auto` and `max` of older releases mean `dynamic` and `Stealth MAX`. Clients refuse a QKey with an unknown mode and name it. The server keeps its own mode in that case and logs a warning. The standalone client with `--qkey` runs the stored mode when no `--config` is given. With a file, the mode of the file wins.

### Stealth Preset Values

These are the values of `StealthConfig::from_mode(..)`. They apply on every path as long as no key or flag overrides them.

| Setting | `off` | `performance` | `stealth` | `Stealth MAX` | `dynamic` (stealth image) | `manual` |
|---|---|---|---|---|---|---|
| HTTP/3 masquerade, QPACK persona | off | on | on | on | on | off |
| `enable_protocol_mimicry` | off | off | on | on | on | off |
| Traffic padding | off | off | on | on | on | off |
| Wire shape | none | none | `persona-trace` | `persona-trace` | `persona-trace` | `persona-trace` when padding is on |
| Wire cap per second / per burst (bytes) | 0 / 0 | 0 / 0 | 65536 / 16384 | 65536 / 16384 | 65536 / 16384 | 0 / 0 |
| Timing obfuscation | off | off | on, up to 750 us | on, up to 3000 us | on, up to 750 us | off |
| Persona rotation (next session) | off | off | off | all profiles, 120 s | off | off |
| DoH | off | on | on | on | on | off |
| Inner network fingerprint normalization | off | on | on | on | on | on |

`dynamic_wire_image = "performance"` builds `dynamic` on the `performance` preset instead.

### Effective Stealth Values

`StealthSection::to_runtime_config` is the only projection. It starts from the mode preset and replaces a value only if its key is written in `[stealth]` or `[fingerprint_rotation]`. CLI flags are written into these keys before the projection. CLI client and server, configuration reload, engine client and server, desktop app, circuit hops and a mode change at runtime all use it.

- `mode = "off"` alone is valid, and `mode = "stealth"` or `"Stealth MAX"` alone has padding and timing.
- In `dynamic` the frozen image owns the packet shape. `enable_http3_masquerading`, `use_qpack_headers`, `enable_traffic_padding`, `enable_timing_obfuscation`, `enable_protocol_mimicry`, `padding_strategy` and `normalize_target_size` have no effect there. A warning names the written ones.
- A key that contradicts the mode, such as `enable_traffic_padding = true` in `performance`, is an error.

**Server per QKey.** A QKey that names another mode than the server file gets the full image of its own mode, as on the client. The shape keys listed above and `[fingerprint_rotation]` tune the mode of the file and do not carry over. DoH, cover targets, normalization, ICMP policy and wire caps of the file still apply. The persona stays the current one of the server.

**Upgrade note.** Earlier versions replaced the preset by fixed section defaults, also for keys that were not written. Files that rely on that change their wire image:

| File names only | New behavior |
|---|---|
| `mode = "stealth"` | Padding and timing are now on |
| `mode = "Stealth MAX"` | In addition the rotation through all profiles every 120 s is on, and timing goes up to 3000 us |
| `mode = "performance"` | Protocol mimicry is off. The wire image is unchanged |
| `mode = "manual"` | Masquerading, QPACK, mimicry and DoH are now off. Write the ones you need |
| `mode = "off"` | Accepted, with everything off |

To keep the old image, write the keys, for example `enable_traffic_padding = false` and `enable_timing_obfuscation = false`. Files copied from an older `config/quicfuscate.toml` contain all keys and therefore keep their image. Delete the keys to get the full mode. On the CLI, `initial_browser`, `initial_os`, `enable_doh`, `doh_provider`, `reality_cover_targets`, `use_utls`, `kill_switch` and `heartbeat_timeout_ms` of the file now take effect.

### Stealth Validation Rules

- `off` rejects masquerade, QPACK, padding, timing, mimicry, choke and `dynamic_enabled`.
- `performance` rejects padding, timing and choke.
- `dynamic` requires `dynamic_enabled`.
- QPACK persona headers require HTTP/3 masquerade. `enable_http3_masquerading = false` alone therefore turns them off too.
- DoH requires a non-empty `doh_provider`.
- `enable_protocol_mimicry = true` is a bundle. It turns on masquerade and QPACK, except for those written themselves.
- Each cover target must be `host` or `host:port`.
- Unknown keys in `[stealth]` are rejected.

### Dynamic Wire Image

`dynamic` freezes one wire image at connect. Padding, timing, cover schedule, framing and AEAD never change during the connection. This avoids a visible change of shape under pressure.

| `dynamic_wire_image` | Effect |
|---|---|
| `stealth` (default) | Persona-trace padding and timing from the first 1-RTT packet |
| `performance` | No padding, timing or cover. FEC stays inside QUIC packets. Payload stays on standard AES-GCM. A wire ledger with the default cap is still installed, so FEC repairs are capped |

The thin image is not `mode = "performance"`. Only that mode uses the AEGIS payload.

### Stealth Wire Budget and Padding

One `BudgetLedger` per connection pays for FEC repairs, padding, keepalive PING and persona headers.

- Windows: `wire_cap_bytes_per_sec` in one second, `wire_cap_bytes_per_burst` in 200 ms. Unused budget is not carried over.
- Repairs may exceed both caps by what the protected traffic earned them, see "FEC Repairs and the Wire Budget".
- A cap of `0` means "not configured" and inherits 65536 and 16384. It does not disable the ledger.
- The ledger exists when padding is enabled, and always in `dynamic`. Without a ledger, spend requests are always granted.
- While FEC is active, half of each window belongs to repairs, see "FEC Repairs and the Wire Budget".
- A denied repair is not sent. A denied keepalive is skipped. A denied pad sends the packet at its natural length.
- The transport reserves padding for an unsealed batch and debits it only after a successful seal.

| `padding_strategy` | Behavior |
|---|---|
| `persona-trace` | Pads to the next size that the browser sends: 40, 525 or 1258 bytes of UDP payload (Firefox 1252) |
| `fixed-cell` | Pads each 1-RTT packet, counted as UDP payload, to `normalize_target_size`, which must be in `1200..=65527`. The key is rejected with any other shape |

Old names still parse: `random`, `adaptive` and `browser_mimic` map to `persona-trace`; `fixed`, `normalize` and `packet_normalize` map to `fixed-cell`.

The ledger and the free space in the datagram are the only limits of padding.

Size sources: Chromium is a wire capture, Firefox uses documented source constants for the packets after its handshake, Safari is unverified. Cover of the HTTP/3 layer is charged by an estimate and not refunded when it fails (TODO-1105).

Metrics: `quicfuscate_fec_repairs_budget_dropped_total`, `quicfuscate_cover_ping_budget_skipped_total`.

### Stealth Timing and Release Gate

- `stealth` and `dynamic` draw transport jitter from 0 to 750 us for congestion-controlled packets. With persona rotation enabled the default ceiling is 3000 us.
- `Stealth MAX` sets external pacing, which turns off transport jitter and the reorder window. Its delay comes from `FlowShaper` with a 3000 us setting and applies to ack-eliciting packets only.
- Each delay is limited to a quarter of the current PTO.
- Delays never block a thread. `QuicFuscateConnection` keeps the release time, and `next_send_deadline()` merges it with pacing, recovery, handshake and traffic-analysis deadlines.
- Windows shorter than 1 ms are not armed.
- Randomness for timing is a fast, securely seeded generator. Keys, connection IDs, tokens and path challenges use the secure generator.

`enable_realtime_choke` with `choke_target_mbps > 0` sets the maximum pacing rate of the transport. It does not add a second delay. It is only applied together with the persona (`use_utls`). `choke_burst_ms` is accepted but does not change this rate. No `[stealth]` TOML key exists for the choke in the engine schema.

### Bulk Reorder Window

The reorder window gathers a burst and swaps neighbors. It is active only while transport stealth timing is active.

| Rule | Value |
|---|---|
| Packets belong to one burst | gap of 10 ms or less |
| Window length | random, up to 3 ms |
| Quiet phase after a window | random, up to 20 ms |
| Drain budget after a window | up to 128 packets |
| No new window when queued datagrams reach | 16 |
| Open window is aborted when queued datagrams reach | 256 |

The first packet of a train leaves at once. Production then pauses, so waiting packets stay in the datagram queue and are not counted as in flight. On joining the queue, two adjacent bulk packets swap with 50 percent probability. No packet moves more than one position, which stays below the QUIC loss threshold of three.

### Traffic-Analysis Scheduler

This is a separate, stronger and costly defense in `[transport.traffic_analysis]`. It is off by default.

| `defense` | Behavior |
|---|---|
| `off` | Nothing |
| `full-padding` | Pads every 1-RTT packet to `max_udp_payload_size`. Sends idle chaff at `chaff_rate_pps` with jitter |
| `constant-rate` | Pads to `chaff_size_bytes` and sends idle chaff at an exact `constant_rate_pps` rhythm |

| Key | Default | Limit |
|---|---|---|
| `chaff_rate_pps` | 0 | 10000 |
| `chaff_size_bytes` | 1280 | 64 to 65535 |
| `constant_rate_pps` | 100 | 1000, must be above 0 for `constant-rate` |
| `idle_timeout_ms` | 30000 | 3600000 |
| `ramp_down_ms` | 5000 | 60000 |

- Real data, ACKs, control, recovery and MTU probes always go first and use up a due slot. Missed slots are not repeated in a burst.
- Only STREAM and DATAGRAM traffic keeps the scheduler active. After `idle_timeout_ms` it ramps down. Real traffic starts it again.
- At most one chaff packet waits. Congestion delays it.
- Rate and size of the defense are its own budget. The wire ledger neither pays nor limits it.
- The estimated maximum rate is logged when a policy is enabled.

`[transport.qkey_traffic_analysis_ceiling]` limits what a QKey may request. A request has no effect until the encrypted bearer authentication succeeds. `[transport.intelligent_traffic_analysis_ceiling]` is parsed and validated, but no production code raises the level during a connection.

### Maybenot Machine

`stealth.maybenot_machine` loads one serialized `maybenot` machine per connection. No preset ships one. `off` and `performance` ignore the key. An invalid string disables the adapter and logs a warning.

- Events carry direction only, not length.
- `SendPadding` becomes QUIC PADDING paid from the wire budget. At the cap it is dropped and `quicfuscate_maybenot_padding_budget_dropped_total` rises.
- `BlockOutgoing` is limited to a quarter of the PTO and never holds pure ACK packets.
- A machine may cause 10,000 steps per second by itself. One that triggers itself without end is turned off for that connection with a warning, and traffic goes on.
- Packets that fail to decrypt are not reported to the machine. Received padding counts as a normal packet.

### No Cover Traffic of Its Own

The capture of a real browser shows no packet of its own after the handshake: it sends requests, answers server data with ACKs and is silent while idle. So an idle client is silent too. Releases up to 0.6.1 sent an HTTP/3 request every 5 seconds, handshake-sized PINGs and a WebTransport session; that regular beat was easier to recognize than silence.

- One PING after half the idle timeout without peer activity keeps the connection alive. It is not mimicry and counts in `quicfuscate_cover_ping_idle_keepalive_total`.
- Padding, timing and the [traffic-analysis scheduler](#traffic-analysis-scheduler) remain. The scheduler is the way to hide idle phases, at the cost of bandwidth.
- `circuit.hops.policy.enable_cover_ping` of older releases is ignored with a warning. `enable_server_push_cover = true` is an error in the standalone parser, and the engine schema has no such key.

### Adaptive Controller

`AdaptiveController` (`src/adaptive_controller.rs`) reads transport signals and gives hints. It runs per connection in all modes. `QUICFUSCATE_CONTROLLER=0` disables it.

Inputs, all from its own connection:

- Round-trip time and its deviation as the transport measures them. A sample more than four deviations and at least 12 ms above the average is an outlier. Outliers fade with a half-life of 5 seconds.
- ECN counters, packet order, packet size and arrival histograms, and the probe level.
- Stream resets of the peer. They count for the MASQUE preference only, because every cancelled request causes one.

How long an endpoint waits before its own ACKs is no input. The `quicfuscate_stealth_signal_*_total` metrics count for the whole process and are never read back.

It controls two things and nothing else:

| Output | Bounds |
|---|---|
| ACK-eliciting threshold | 1 to 12, one step per change from the value in effect, at most one change per `policy_cooldown_ms` |
| MASQUE preference | At most one change per 800 ms. Used only in `dynamic` |

It does not control FEC, timing, padding, pacing or congestion control. This is a design decision: a learned pattern would itself become a fingerprint. Setting `QUICFUSCATE_ACK_THRESHOLD` or `QUICFUSCATE_ACK_MAX_DELAY_MS` locks the ACK threshold for the controller.

The `QUICFUSCATE_CONTROLLER_*` variables in [Configuration Reference (Full)](#configuration-reference-full) tune its limits. The former names `QUICFUSCATE_BRAIN` and `QUICFUSCATE_BRAIN_*` still work. If both are set, the current name wins.

Invalid combinations fall back to the defaults with a warning. Level changes are exported as `quicfuscate_stealth_intelligent_transitions_total`, `quicfuscate_stealth_intelligent_deescalations_total` and `quicfuscate_stealth_intelligent_reason_*_total`.

### Probe Escalation

Two separate mechanisms react to probes:

- The pattern detector looks for one byte pattern, a TLS record that starts with `16 03 01 00 00`. It exists when padding, timing or `dynamic` is enabled. A QUIC probe cannot be told apart from a real Initial by bytes, so no QUIC pattern exists.
- A sender without a QKey reaches the cover host. See [Probe Relay](#probe-relay).

Detected patterns raise a level only in `dynamic`:

| Change | Condition | Variable |
|---|---|---|
| 0 to 1 | 3 probes in 60 s | `QUICFUSCATE_STEALTH_ESCALATION_PROBE_THRESHOLD_L1` |
| 1 to 2 | 8 probes in 120 s | `QUICFUSCATE_STEALTH_ESCALATION_PROBE_THRESHOLD_L2` |
| One level down | 300 s without a probe or level change | `QUICFUSCATE_STEALTH_DEESCALATION_QUIET_PERIOD_SEC` |

A higher level can set the MASQUE preference. Level 2 keeps that preference for 20 minutes unless the level falls to 0 earlier. Padding, timing, cover and persona do not change. Metrics: `quicfuscate_stealth_probe_detected_total`, `quicfuscate_stealth_probe_switch_total`.

### Fingerprint Rotation

One connection keeps one persona. Rotation changes only the persona of the next connection or reconnect.

```toml
[fingerprint_rotation]
enabled = true
interval_secs = 300
mode = "slots"
profile_slots = ["chrome@windows", "firefox@macos", "safari@ios"]
```

- `fixed` does not rotate. `slots` uses `profile_slots`. `all` uses the full persona catalog, including personas without a capture.
- `interval_secs` must be above 0 when rotation is enabled. At most 64 slots are allowed.
- A slot is `browser` or `browser@os`. Without an OS the initial OS is used. The old `:` separator is rejected.
- `Stealth MAX` rotates through all profiles every 120 s. All other modes do not rotate unless a key or flag enables it.
- The standalone binary offers `--profile-seq` and `--profile-interval`. A sequence without an interval only sets the persona to its first entry.
- A mode change on a running client does not start or stop the rotation worker. It takes effect with the next start.

The rotation worker belongs to `StealthRuntimeOwner`. It needs a running Tokio runtime and fails to start without one. Shutdown cancels and joins all workers within 5 s, then aborts the rest.

### Outer IP and UDP Header Shaping

`src/stealth/outer_header.rs` sets socket options on the client UDP socket so that the outer header matches the persona OS.

| Persona OS | IPv4 TTL / IPv6 hop limit | IPv4 DF |
|---|---|---|
| Windows | 128 | set |
| macOS, Linux, Android | 64 | set |
| iOS | 64 | cleared |

- The standalone client and the desktop app apply it when they open the socket, for the persona of the first hop.
- Linux, macOS and Windows support both options. A test on each system reads the values back from the kernel.
- An unsupported option keeps the OS default, logs one warning per process and never breaks the connection.
- Captures on Linux confirm the table for both data paths over IPv4 and for the engine over IPv6, with every persona OS. The same captures show traffic class 0 and one source port per connection. They prove what leaves our host, not that a real system of that kind sends the same.
- The IPv4 ID field is not controlled. Linux counts it up by one for each packet of the connection, whatever the persona is.
- Not captured yet: macOS and Windows hosts, and the socket after a port migration.

### Inner Network Fingerprint Normalization

The server can rewrite decoded client packets so that the destination sees the network stack of the persona OS. It runs once, after MASQUE decoding and before the TUN or client-to-client path. It never touches sealed QUIC packets or normal downlink packets.

| Profile | TTL | SYN window |
|---|---|---|
| Linux | 64 | 29200 |
| Windows | 128 | 8192 |
| macOS and iOS | 64 | 65535 |
| Android | 64 | 64240 |

- All IPv4 packets get the profile TTL. Unfragmented packets also get DF and a running IP ID.
- Only a pure SYN to a public IPv4 destination gets the window and option order, and its MSS is lowered to at most 1460. The window scale value stays the client's own: its kernel keeps using it, so another value would stall downloads. SYN-ACK and RFC 1918 destinations stay unchanged.
- Packets whose TTL is 1 or 0 stay unchanged so that the server can answer with Time Exceeded.
- IPv6 packets are not rewritten.
- `enable_network_fingerprint_normalization = false` or `mode = "off"` gives byte-exact passthrough.
- `suppress_icmp_unreachable = true` drops ICMP unreachable messages, but never IPv4 Fragmentation Needed or ICMPv6 Packet Too Big.

An exact match with an active OS scanner is not claimed.

### Stealth Environment Variables

All variables are listed in [Configuration Reference (Full)](#configuration-reference-full). Most settings have no working variable: `StealthConfig::apply_env_overrides` is called only by tests and library users. Use TOML or CLI flags.

- `QUICFUSCATE_ACK_THRESHOLD`, `QUICFUSCATE_ACK_MAX_DELAY_MS`, `QUICFUSCATE_EXTERNAL_PACING` and `QUICFUSCATE_STEALTH_JITTER_US` change client connections. A server does not apply them to its connections.
- Setting one of the two ACK variables also stops the controller from changing the ACK threshold, on both sides.
- The padding variables do not change QUIC padding. The wire budget ledger takes its shape from the configuration.

### Removed Stealth Settings

- `stealth.enable_domain_fronting = true` is an error. `fronting_domains` is a deprecated alias for `reality_cover_targets`.
- `QUICFUSCATE_FRONTING` and `QUICFUSCATE_SERVER_PUSH_COVER` have no effect. They only log a warning when a library user calls `apply_env_overrides`. The other `QUICFUSCATE_SERVER_PUSH_*` variables are not read.

## TLS, Personas and ECH

### TLS Ownership Boundary

rustls is the only TLS implementation. It owns the ClientHello, certificate checks, transcript, session tickets and the packet keys of the handshake. The transport receives finished key objects through `QuicTlsKeyInstaller` and never sees TLS traffic secrets. Both roles use TLS 1.3 only.

- ChaCha20 suites are removed from the QUIC offer and the server list. AES-128-GCM and AES-256-GCM remain. All personas put AES-128-GCM first.
- A persona without any supported suite fails the connection.
- No code can replace the ClientHello. `QUICFUSCATE_TLS_CH_OVERRIDE_TEMPLATE` is read, but both providers report that they do not support it.
- A TLS setup failure is returned as an error. No connection is published, and a connection without completed TLS never reports HTTP/3 readiness.
- `peer_cert()` and `export_keying_material()` expose the certificate and exporter output. Exporter output is erased on drop.

### Certificate Verification and Server Identity

- Release builds always verify the server certificate. `--verify-peer` is only a compatibility flag, and `verify_peer = false` has no effect there.
- Debug builds accept invalid certificates with `verify_peer = false` or `QUICFUSCATE_ALLOW_INVALID_CERTS=1`.
- `--ca-file` or `ca_file` sets the trust roots from a PEM bundle for this connection. A missing, empty or invalid bundle fails before the kill switch is set.
- The server reads and checks its certificate and key once before it drops privileges. A key that does not match the certificate is rejected. The key buffer is erased on drop and locked in memory when `security.lock_memory` allows it. Loading a different identity in the same process is an error.
- Without a configured certificate, builds with `server` or `dev-certs` create a self-signed certificate and log a warning. When an identity was set explicitly, a load failure is an error instead.
- TLS key export through `SSLKEYLOGFILE` exists only in builds with the `wire-proof` feature. No default or packaged build includes it. `--debug-tls` prints a hint and exports nothing.

### SNI and Certificate Relation

The engine client sends `connection.sni`. If it is empty, it uses the host of the remote endpoint. The standalone client sends the host of `--url`, or without it the server name of the QKey. rustls then checks the certificate against the sent name, and a mismatch fails the connection.

QuicFuscate has no domain fronting. The SNI must be a name that the server certificate covers.

A QKey names a host that the certificate of its server covers, see [QKey Lifecycle](#qkey-lifecycle). Keys of servers up to 0.6.1 may contain a name of a public CDN instead. Clients recognize them and use the host of the endpoint.

### Persona Catalog

| Browser | Operating systems |
|---|---|
| Chrome | Windows, macOS, Linux, Android |
| Firefox | Windows, macOS, Linux, Android |
| Edge | Windows, macOS, Android |
| Safari | macOS, iOS |

Other combinations are rejected in the configuration. `mac` is accepted for `macos`. Opera and Brave exist only as internal TLS profiles and cannot be selected.

A persona sets the TLS suite order, key exchange groups, ALPN `h3`, QUIC transport parameters, User-Agent, language and HTTP/3 header order. `use_utls = false`, `--no-utls` or `mode = "off"` skips the transport-parameter and ACK overlay. Padding and timing still work then.

`crates/qf-stealth/fixtures/transport_params.toml` is the single source for the advertised and the enforced transport parameters, so both always match. The file is part of the program and is checked as a whole: unknown, missing, repeated or illegal values are refused with their name.

| Engine family | Used by | Source |
|---|---|---|
| Chromium | Chrome, Edge | Capture of Chrome 159 on macOS, 2027-01-01 |
| Firefox | Firefox | Capture of Firefox 162 on macOS, 2027-01-01 |
| WebKit | Safari | Capture of the system library that Safari 18.6 uses on macOS 15.6, 2027-01-01 |

`bun scripts/qf.js capture <chrome | firefox | safari-stack>` shows what the installed browser sends first. With `tcp` behind the name it shows the TLS connection over TCP. It starts the browser without a window and with an empty profile, gives it one local address, opens the Initial packets and prints ClientHello, transport parameters, packet sizes and frames.

A Chrome or Edge persona cuts its ClientHello into random pieces with pings and padding between them and sends datagrams of 1250 bytes. A Firefox persona cuts it in the middle of the server name and uses 1252 bytes. It takes two packets, and as in both browsers the first one carries the start and the end of the message and the second one the middle. With Firefox the two halves of the server name are in different packets. A Safari persona and connections without one send it in one piece of at least 1200 bytes. Safari itself speaks QUIC v1 only and sends no version list. The persona sends the list only when the connection starts with v2, because a server needs it there.

In `stealth`, `Stealth MAX` and `dynamic` the connection IDs have the length of the browser too: 0 bytes for the own one and 8 for the server with Chrome and Edge, 3 and 8 to 20 with Firefox. This also saves up to 20 bytes in every packet from the server. All other connections use 20 bytes for both.

A Firefox persona starts to count its packets at a random number, as the browser does: 1 to 32, and one time in eight up to 992 more. Anyone can read this number in the first packet. The other personas start at 0.

What the captures show and a persona does not do yet: both browsers start with QUIC v1, while `transport.quic_versions` starts with v2. Both always send the ECH extension, with or without a real key.

Differences from a real browser that rustls causes: no GREASE and ALPS extensions, no P-521 group, no P-256 key share of Firefox, no control over all extension positions, and its own list of signature algorithms, which includes Ed25519. By a rule of this project ChaCha20 is not offered, while browsers offer it as their second or third suite. A tunnel test opens our own first packets and compares everything else with the captures. Captured groups that the provider cannot create are left out, never faked. JA3 or JA4 equality with a browser is not claimed (TODO-1082).

### Session Tickets and Resumption

- The client keeps up to 256 sessions in a process-wide store.
- The server sends two TLS 1.3 tickets protected by a process key. When early data is enabled, it uses a stateful store with 4096 entries instead, and each ticket works once.
- Resumption is reported from the real rustls handshake kind.

### ECH on the Outer Hop

ECH hides the SNI of the first TLS connection of a circuit or of the outer hop. It is used only there. A direct connection to a dedicated VPN address gains nothing from it, because the address already identifies the service.

Conditions, all required:

1. The CLI client, the engine or the desktop app connects with a `[circuit]` or with `connection.outer_hop = "masque"`.
2. DoH works. The client asks for the `HTTPS` record of the entry hop, up to 3 times with 250 ms between tries.
3. The record contains an `ech` parameter.
4. The persona allows ECH. Chrome, Edge and Firefox do. If `[fingerprint_rotation]` is on and the hop offers a key, the dial takes a persona of the same pool that allows it. A fixed Safari persona stays and sends no ECH, and the log warns that the name is visible.

The HTTPS record is read as RFC 9460 demands. Only records of the hop name count, or of a name that it is an alias for (CNAME and AliasMode, up to three further questions). The record with the lowest priority wins, those without HTTP/3 come last, and records with an unknown mandatory parameter are skipped. A response that breaks a rule anywhere supplies nothing.

The key is looked up before the hop is dialed, before a kill switch can block the resolver, and for at most 4 seconds. A key whose TTL has not passed needs no lookup. If a lookup fails, the last known key of this process stays in use: a hop that no longer accepts it refuses the handshake, while a dial without it would show the name. A hop that answers without a key is dialed without ECH.

If a condition fails, the client dials without ECH and logs the reason. A list that rustls rejects fails the dial. ECH GREASE is not sent.

The key exchange uses `crates/qf-hpke`, a pure Rust HPKE provider: X25519, P-256 and P-384 with AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305.

Known limits (TODO-1081):

- A running connection keeps its key. A standby circuit gets its own.
- A hop that refuses an outdated key may send its present ones along. The client then dials once more with them. They count for this dial only and are never stored, so a server cannot recognize a client by them. A refusal without new keys ends the attempt with its own error. The client never repeats it without ECH, because that would show the name.
- "ECH offered" in the log means that a key was found. "ECH hides the name" means that the dial uses it. Neither says that the hop accepted it.
- The QuicFuscate server does not terminate ECH.

## Probe Relay

A censor can send its own QUIC packets to a suspicious server and look at the answer. With a cover host, the server passes such senders on: they get the genuine answers of that host, from the address of this server. This is not the Xray REALITY protocol, which works on TCP.

### When a Sender Is Relayed

All of this must hold:

1. `stealth.reality_cover_targets` is written in the server file, or `--cover-target` is given. The first entry is the cover host; without a port it is 443.
2. The sender belongs to no client connection, neither by address nor by connection ID.
3. The packet is no Initial with the ID of a valid QKey. Unknown, expired and revoked keys count as invalid.

Blocklists, GeoIP and rate limits come first. Version negotiation is left to the cover host too. Without a cover host the server answers version negotiation and stays silent otherwise.

### Relay Behavior

- Each source address and port gets its own UDP socket to the cover host. Packets pass unchanged in both directions.
- A relay drops an answer that does not fit into the path to the client, for example a path MTU probe of the next hop. The others still leave.
- A relay ends after 30 s without traffic. At most 512 run at once and 32 packets per sender wait; the rest is dropped.
- `quicfuscate_probe_relay_sessions_total` counts them.

### Choosing a Cover Host

Use a host that speaks HTTP/3 on UDP 443 and that you own or may relay to. The relay sends foreign packets from your server address and uses your bandwidth. The certificate that a prober sees is the one of the cover host, so clients should use a server name that fits it. That is not checked.

Limits: a recorded Initial of a real client still names a valid QKey and is answered by this server. How convincing the relay is against a real censor is not measured.

## HTTP/3 and MASQUE Reference

All VPN traffic runs through HTTP/3 with MASQUE. The parser and QPACK live in `src/transport/h3/`, the tunnel logic in `src/core/connection/h3_runtime.rs`, shared types in `crates/qf-transport-types`.

### Tunnel Carrier Selection

- With a TUN device, every mode uses MASQUE CONNECT-IP. This includes `off`.
- IP packets travel as QUIC DATAGRAM frames. A packet that is too large for a DATAGRAM uses a framed HTTP/3 stream with path `/tun`. This keeps the IPv6 minimum of 1280 bytes usable.
- One MASQUE layer costs 87 bytes in the worst case. The tunnel MTU is the path MTU minus this value.
- Without a TUN, the client opens a MASQUE tunnel only when the MASQUE preference of `dynamic` is set.
- The `:authority` is `QUICFUSCATE_MASQUE_PROXY`, else the first cover target, else the connection host with port 443. It is only a header on the existing connection. No other proxy is contacted (TODO-1096).
- `QUICFUSCATE_MASQUE_TRACE` with any value, also `0`, logs MASQUE packets. `QUICFUSCATE_MASQUE_DATAGRAM=1` reads MASQUE datagrams even without a registered receiver.

### HTTP/3 Masquerade

The persona adds browser headers to requests outside the `/tun` stream: MASQUE CONNECT and ordinary client requests. The `/tun` stream carries only pseudo headers and `x-qf-*` headers.

| Persona | Header behavior |
|---|---|
| Chrome, Edge | Client hints `sec-ch-ua`, `sec-ch-ua-mobile`, `sec-ch-ua-platform`, and `sec-fetch-*`. The version matches the User-Agent |
| Firefox | `Sec-Fetch-*` without client hints |
| Safari | User-Agent, Accept, language, encoding and an optional referer only |

- The order is `:method`, `:scheme`, `:authority`, `:path`, then the persona headers.
- Persona headers are charged to the wire budget. If the budget is empty, the request is sent without them.
- The charge is the exact number of bytes that the browser headers add to the request, including the QPACK table updates. The packet itself belongs to the request, which leaves either way. A request that cannot be sent gets its charge back.
- Known limit: Firefox header names keep capital letters. HTTP/3 requires lowercase names, so a strict peer can reject these requests, and the shape is not real Firefox.
- In a circuit only the first hop sends persona headers, because nobody outside sees the others.

### Functional Request Headers

| Header | Purpose |
|---|---|
| `x-qf-auth` | QKey bearer token. Never indexed by QPACK |
| `x-qf-generation` | Connection generation of the client |
| `x-qf-flow-purpose` | `tun-ip`, `next-hop-udp` or `control` |
| `x-qf-circuit-id`, `x-qf-hop-budget` | Circuit identity and remaining depth |

### QPACK Headers API

`StealthManager::get_http3_header_list(host, path)` builds the persona header list as `Vec<Header>`, or `None` when the masquerade is off. The HTTP/3 connection encodes it. The former functions that returned encoded header blocks no longer exist.

QPACK follows RFC 9204:

| Setting | Chrome, Edge | Firefox, Safari | QPACK persona off |
|---|---|---|---|
| Dynamic table capacity | 65536 | 32768 | 0 |
| Blocked streams | 16 | 8 | 0 |

- The encoder stream opens with the first insertion, the decoder stream with the first instruction. With capacity 0 neither is created.
- Nothing is preloaded into the dynamic table.
- `authorization`, `cookie`, `set-cookie`, `proxy-authorization`, `x-qf-auth` and `x-api-key` are marked never-index and are never inserted.
- A string uses Huffman coding only when that is shorter.
- A blocked field section waits on its stream until the needed insertions arrive.

### HTTP/3 Limits and Rules

| Item | Limit |
|---|---|
| Local field-section and QPACK table settings | 16 MiB |
| Local blocked-stream setting | 64 |
| Default field-section size | 1 MiB |
| Buffered HTTP/3 frame or capsule payload | 1 MiB + 16 bytes |
| Stream receive buffer | 64 KiB, reused |
| MASQUE flows per connection | 10 |
| DATAGRAM queues | 256 in each direction |

- The control stream must start with SETTINGS. Duplicate settings, reserved identifiers, reserved HTTP/2 frame types, wrong frame order and duplicate critical streams are errors.
- Unknown unidirectional stream types are ignored.
- If the peer breaks HTTP/3 or QPACK rules, the connection closes once with the matching code of RFC 9114 or RFC 9204, for example `H3_FRAME_UNEXPECTED` (`0x105`) for DATA on the control stream.
- Server Push does not exist. A push stream closes the connection with `H3_ID_ERROR` (`0x108`) on the client and `H3_STREAM_CREATION_ERROR` (`0x103`) on the server.
- Both sides advertise `SETTINGS_H3_DATAGRAM`, and the server also `SETTINGS_ENABLE_CONNECT_PROTOCOL`. Interoperability with other MASQUE implementations is not claimed.

### CONNECT-UDP

CONNECT-UDP (RFC 9298) carries the next hop of a circuit.

- Required: method `CONNECT`, protocol `connect-udp`, scheme `https`, a non-empty authority, `capsule-protocol: ?1` and path `/.well-known/masque/udp/{host}/{port}/`.
- Duplicate headers, extra path segments, invalid names and port 0 are rejected.
- A flow with purpose `next-hop-udp` needs circuit headers. The payload is an opaque QUIC packet and never reaches the TUN.
- The server accepts such a flow only when its relay service allows it. See [Relay Service Policy](#relay-service-policy).

### CONNECT-IP

CONNECT-IP (RFC 9484) carries the IP packets of the tunnel.

- The only accepted path is `/.well-known/masque/ip/*/*/`. Scoped targets or protocols are not supported.
- The purpose must be `tun-ip`.
- The tunnel is ready only after the 2xx response of the server. Payload on an unknown or not yet accepted flow is dropped. Acceptance follows QKey authentication.
- Client addresses, DNS and MTU come in a private, authenticated assignment capsule.

### MASQUE Flow IDs and Capsules

The flow ID of a DATAGRAM is the stream ID divided by 4.

| Capsule type | Use |
|---|---|
| `0x00` | DATAGRAM payload over the stream |
| `0x30` | Context registration (private) |
| `0x41` | Private packet-protection negotiation, on accepted flows only |
| Others | Passed to the control handler |

- Capsules may be split over DATA frames. A bad or cut capsule rejects the whole batch.
- Counters exist for sent and received bytes and for the type `0x00`. `quicfuscate_masque_active` shows an open tunnel.
- If a send queue is full, the packet is retried. It does not switch to another carrier.

### WebTransport

The HTTP/3 library supports WebTransport after draft-ietf-webtrans-http3-16. It is off, and the VPN itself does not use it. No command line option or configuration file turns it on, and no session starts by itself.

| Fact | Where |
|---|---|
| Configured | `Config::set_webtransport(Some(WebTransportConfig { services }))`, read with `Config::webtransport()` |
| Agreed with the peer | `Connection::webtransport_state().support`: `NotConfigured`, `WaitingForSettings`, `Missing(requirement)` or `Ready` |
| Really open | `Connection::webtransport_state().open_sessions` |

- A server lists its resources in `services`. Each has an authority, a path, the allowed web origins and whether a client without an origin may connect. An unknown resource gets status 404, a foreign origin 403, a malformed request 400 and a fifth session 429. The application hears only of requests that passed.
- A session needs `reset_stream_at`, QUIC and HTTP datagrams, extended CONNECT and session credit from the peer. The Chrome and Safari personas do not announce `reset_stream_at`, so a server refuses their sessions with status 400.
- Offering WebTransport adds settings that the browser persona does not send. The fingerprint of the connection changes.
- Limits per session: 4 streams of each kind and 1 MiB in advance. Both renew as streams end and data is read. At most 16 streams with 64 KiB each wait for a session whose request is still on its way.
- Session bytes are application data. The stealth wire budget does not pay for them.
- Not included: application protocol negotiation (`WT-Protocol`) and keying material exporters.

Releases up to 0.6.1 had `Config::set_webtransport_enabled(bool)` and `Config::webtransport_enabled()`. Replace the first with `set_webtransport`. The second mixed the three facts above. Use `Config::webtransport()` for the configuration and `webtransport_state()` for everything else.

## Bounded N-Hop MASQUE Circuits

A circuit sends the tunnel through one or more relays to an exit. Every hop is a separate QUIC connection with its own TLS, QKey, packet numbers, timers and MTU. Inner connections travel through the CONNECT-UDP flow of the hop before them.

### Circuit Configuration

`config/circuit-client.example.toml` is the template for three hops. The same schema (`CircuitConfig`) is used by TOML, CLI, admin validation and the desktop app.

| `[circuit]` key | Default | Rule |
|---|---|---|
| `max_hops` | 3 | 1 to 8. `hops` must not be longer |
| `max_parallel_circuits` | 2 | 1 or 2 |
| `allow_single_hop_fallback` | false | Needs at least 2 hops and 2 parallel circuits |
| `diversity.provider`, `region`, `jurisdiction`, `failure_domain` | false | If true, every hop needs a distinct label |

| `[[circuit.hops]]` key | Default | Rule |
|---|---|---|
| `label` | none | 1 to 128 visible characters. Not sent to relays |
| `endpoint` | none | `host:port` or `[ipv6]:port` |
| `sni` | none | Required, checked against the certificate |
| `verify_peer`, `ca_file` | true, empty | As for a direct connection |
| `qkey_id` | none | 12 hex characters |
| `qkey_hidden_id` | `false` | Hide the QKey ID in the first packet. Only for QKeys of servers after 0.6.1; the desktop app and `--qkey` set it themselves |
| `qkey_token_ref` | none | `env:NAME`, `file:PATH` or `keychain:service/account` (macOS) |
| `role` | `exit` | `relay` for all hops except the last, which must be `exit` |
| `connect_timeout_ms`, `idle_timeout_ms` | 10000, 30000 | Above 0 |
| `policy.persona`, `policy.fec_mode`, `policy.enable_traffic_padding`, `policy.enable_timing_obfuscation` | inherit | Per-hop override. FEC is off on relay hops unless set. Browser headers exist only on the first hop, the only one an observer of the client can see |

- Endpoints, QKey IDs and token references must be unique inside a circuit.
- Tokens are resolved at runtime. They are never written to diagnostics or exports.
- An engine client with a QKey and no `[circuit]` runs as a circuit with one hop.
- `alternate_circuit` defines a second route. It must not share an endpoint, QKey or token reference with the primary circuit.
- `crypto.packet_protection_mode = "advanced-required"` is rejected for circuits and for `outer_hop`.

### Circuit MTU Budget

Each relay layer costs 51 bytes: 41 for the QUIC header and tag, 10 for the HTTP Datagram. A relay with `policy.fec_mode = "auto"` costs 57 bytes more. The deepest hop must keep at least 1200 bytes, otherwise validation fails. The start value is the smaller of `transport.mtu` and `transport.max_udp_payload`. With 1500 bytes, six hops fit without FEC on the relays, and three with it.

If a carrier rejects an inner packet as too large, the runtime treats it like an ICMP "packet too big". It lowers the MTU of the inner connection, drops the packet and lets QUIC send the data again. When the carrier budget grows, normal MTU probing starts again.

### Circuit Runtime Limits

- One drive cycle moves at most 64 packets and 256 KiB per hop. An ingress queue holds at most 256 packets and 384 KiB.
- Under backpressure one finished packet per hop is kept and retried.
- The PTO backoff of nested connections is capped at factor 3 (default 16), so that several layers do not add up to long pauses.
- The circuit is ready only after every hop is authenticated and the exit has assigned addresses.
- When a hop closes during assignment, the client sends the queued close within 500 ms, also from an inner hop through the relays before it. The error names the hop and the cause.

### Relay Service Policy

The relay service is off by default. A server needs it to act as a `relay` hop.

`QUICFUSCATE_MASQUE_RELAY_ENABLED` turns it on. The allowlists and limits are the `QUICFUSCATE_MASQUE_RELAY_*` variables in [Configuration Reference (Full)](#configuration-reference-full).

- All three allowlists must be set, or the server does not start.
- Name resolution happens only after TLS and QKey authentication. The host, the address and the port must all be allowed. One address is chosen, IPv6 first, and stays fixed.
- Private, loopback, link-local, documentation and other special addresses are refused unless `ALLOW_NON_GLOBAL_TARGETS` is on.
- A repeated circuit ID at the same relay is rejected as a loop.
- Breaking a rate limit closes the association. Session end, idle timeout and shutdown close it too. Each case creates an audit event.

### Circuit Rotation and Fallback

- A new circuit is built completely before the old one is given up. During the overlap the kill switch allows both entry addresses, afterwards only the new one.
- The two circuits must have different entry addresses. The new exit must assign the same addresses and DNS servers, because the TUN stays open. If its MTU is smaller, the TUN MTU is lowered first. If that fails, the old circuit stays active.
- With an `alternate_circuit` or an allowed fallback, the standby is built at connect. If it fails to become ready, the connection attempt fails.
- When the active circuit is lost, a ready standby takes over. The one-hop fallback goes straight to the configured exit and is marked as degraded. It is still an authenticated VPN connection. Application traffic never leaves the tunnel directly.

### Circuit Privacy Boundary

| Party | Sees |
|---|---|
| Entry relay | Client address and next hop |
| Middle relay | Previous and next hop |
| Exit | Destination traffic and the previous hop |

No message contains the full route. All relays of one circuit see the same circuit ID, so cooperating relays can link their traffic. Timing and volume correlation and a global observer are also not covered. Do not call this feature onion routing or compare it with Tor.

## Cryptography Design

### Header and Payload Owners per Stealth Mode

Two owners exist. The **standard owner** is rustls with ring. It always protects Initial, Handshake, 0-RTT and all packet headers. The **private owner** is AEGIS-128L from the pinned crate `aegis` 0.9.18. It can take over only the payload of 1-RTT packets, and only after an authenticated negotiation.

| Stealth mode | Initial, Handshake, header protection | 1-RTT payload before negotiation | 1-RTT payload after negotiation |
|---|---|---|---|
| `off` | rustls/ring AES | AES-GCM | AEGIS-128L |
| `performance` | rustls/ring AES | AES-GCM | AEGIS-128L |
| `stealth` | rustls/ring AES | AES-GCM | AES-GCM, no negotiation |
| `Stealth MAX` | rustls/ring AES | AES-GCM | AES-GCM, no negotiation |
| `dynamic`, both images | rustls/ring AES | AES-GCM | AES-GCM, no negotiation |
| `manual` | rustls/ring AES | AES-GCM | AEGIS-128L if selected, else AES-GCM |

- Initial packets use AES-128-GCM. Later packets use the negotiated TLS suite, normally AES-128-GCM with SHA-256. AES-256-GCM with SHA-384 is also supported.
- Both peers must ask for AEGIS. If one does not, the connection stays on AES-GCM, except with `advanced-required`.
- The server decides by the mode of the QKey, if the QKey has one.
- A standalone client without `--config` never asks for AEGIS.
- AEGIS is not a TLS or QUIC standard suite. It works only between QuicFuscate peers. An observer cannot read the cipher from the packet, but this deviates from the QUIC standard.

### Packet Protection Settings

| `[crypto]` key | Default | Meaning |
|---|---|---|
| `packet_protection_mode` | `standard` | `standard`, `auto` or `advanced-required` |
| `aead_preference` | `auto` | `auto` or `aegis` |
| `force_aead` | empty | empty, `auto` or `aegis` |
| `private_shape_seed` | empty | 64 hex characters |

- In `off` and `performance` the stealth mode decides. `packet_protection_mode = "standard"` does **not** turn AEGIS off there (TODO-885). Use another stealth mode for AES-GCM only.
- In `manual`, AEGIS needs `packet_protection_mode = "auto"` and `aead_preference = "aegis"`.
- `standard` together with an AEGIS selection is rejected. `advanced-required` without an AEGIS selection is rejected.
- `advanced-required` is allowed only in `off`, `performance` and `manual` and only for direct connections.

### Private Payload Negotiation

The negotiation runs in capsule `0x41` on the accepted MASQUE flow. It starts after TLS, QKey authentication and flow acceptance: proposal, selection, then a confirmation from both sides.

- Keys come from the TLS exporter with HKDF. They are bound to QUIC version, ALPN, connection IDs, QKey transcript, nonces, role and connection generation.
- Each side announces the packet number from which its new key applies. The payload owner changes exactly there. Header protection stays with rustls.
- Messages have at most 512 bytes and are authenticated. Unknown flags, families or versions are rejected.
- The time limit is 10 s. In `auto` mode a timeout means the connection stays on AES-GCM. With `advanced-required` the connection fails. A forged or inconsistent message is an error in both modes.
- With `advanced-required` no tunnel payload is sent before the private owner is active. Callers see `PrivatePayloadGateClosed` and retry.
- After activation there is no way back on the same connection. A runtime switch for operators does not exist.

`private_shape_seed` changes the order and padding of the negotiation message, so that not every installation looks the same inside the encrypted channel. Both peers need the same seed. It is never sent. Generate one seed per installation. A different seed makes the negotiation fail. The timing hint derived from the seed is not used.

### Cryptographic Primitives

| Use | Implementation |
|---|---|
| AES-128-GCM, AES-256-GCM, AES header protection | ring through rustls or `RingAesGcm128` and `RingAesHp` |
| ChaCha20-Poly1305 | ring. Not offered in QUIC. Used by rustls for DoH connections |
| AEGIS-128L | `aegis` 0.9.18 through `LibAegis128L` |
| SHA-256, HMAC, HKDF | ring |
| TLS handshake, X25519, P-256, P-384 | rustls with ring |
| `X25519MLKEM768`, which also resists quantum computers | `src/qftls/hybrid_key_exchange.rs`: ring for X25519, `ml-kem` for ML-KEM-768 |
| HPKE for ECH | `crates/qf-hpke` (RustCrypto) |

ring calculates GHASH internally. The project has no own AES, GHASH, ChaCha20, Poly1305, AEGIS or MORUS code, and the old `QUICFUSCATE_GHASH*` switches do not exist. The lattice scheme ML-KEM-768 comes from the RustCrypto crate `ml-kem`.

### Key Exchange

A Chrome, Edge or Firefox persona offers `X25519MLKEM768` first, and every server prefers it. Traffic that somebody records today stays closed even if elliptic curves are broken later, and it stays as safe as X25519 if the lattice part is. A peer that does not know the group, such as release 0.6.1, takes the X25519 share that is sent next to it, without another round trip. A Safari persona and clients without a persona offer X25519 first and no lattice part. It costs about 20 microseconds per handshake on the server and 40 on the client (Apple M-series, optimized).

### Key and Nonce Lifecycle

- The nonce is the 12-byte IV with the packet number XORed into its last 8 bytes. AEGIS-128L needs 16 bytes and gets 4 zero bytes at the end.
- Initial, Handshake and Application data each have one send counter that only grows. Retry and key updates do not reset it. Only a new connection attempt does. This keeps every nonce unique per key.
- A packet number above 2^62 - 1 stops sending with `AeadLimitReached`. It never wraps.
- A key update derives a new payload key and keeps the header key. The key phase bit selects the one key that can open a packet: the current key, the previous one for late packets, or the next one, which is prepared in advance. The receiver moves to the next key only after a packet opened with it and then updates its own send key too. A forged packet therefore changes nothing and costs one failed decryption. Each side starts an update after 2^22 packets with one key, half of what AES-GCM allows, once the last update was answered. Releases up to 0.6.1 lose the connection on an update, so towards them none is started. `quicfuscate_quic_key_updates_started_total` counts updates, `quicfuscate_quic_key_limit_exceeded_total` counts keys that such a peer kept too long.
- The AEAD functions keep no state. They do not detect a reused nonce. The connection must prevent it.

Erasure: IVs, TLS exporter output, the private schedule root, derived packet and header keys, traffic secrets and QKey tokens are erased on drop. Key material is borrowed while a cipher is built, so no copy stays on the stack. The AEGIS wrapper also erases its key. The ring wrappers erase only the IV, because ring gives no way to erase its key object. Keys of Initial packets are not erased, since everybody who sees the first packet can compute them. Erasure of CPU registers is not claimed.

### Cryptographic Input Bounds

All violations return an error before any packet or key slot is changed.

| Input | Rule |
|---|---|
| AES-128-GCM and AEGIS-128L key | exactly 16 bytes |
| ChaCha20-Poly1305 key | exactly 32 bytes |
| IV | exactly 12 bytes |
| Header-protection key | exactly 16 bytes |
| Header-protection sample | exactly 16 bytes. Short packets are padded so that a sample exists |
| Packet number length | 1 to 4 bytes |
| Traffic secret in the own key schedule | exactly 32 bytes |
| HKDF-SHA256 output | at most 8160 bytes |
| Tag | 16 bytes. The output length is checked for overflow |

Sending without an installed key fails and keeps the CRYPTO, ACK and probe data for a retry. Decryption with a wrong tag returns no plaintext. Tag comparison happens inside ring and `aegis`.

HKDF follows RFC 5869, and the QUIC labels follow RFC 9001 for v1 and RFC 9369 for v2 (`quicv2 key`, `quicv2 iv`, `quicv2 hp`, `quicv2 ku`).

### Cryptography Unsafe Boundary

`crates/qf-crypto` contains no `unsafe` code. Assembly and CPU-specific code is inside ring and `aegis`, which select the implementation at runtime. Side-channel resistance and correct behavior on every CPU type rest on these libraries. The project has no own proof for it.

XOR is used only inside AEAD, header protection and FEC. There is no separate XOR obfuscation layer.

### Packet Protection Diagnostics

`quicfuscate_quic_packet_key_installs_total{level,owner,suite}` counts installed standard keys. `PacketProtectionSnapshot` shows the real owner of payload and header per level: `quic-initial-standard`, `rustls-standard`, `transport-standard`, `private-advanced` or `disabled`. Neither contains keys, tokens or peer data. Check the owner here if you must know which cipher is active. The configuration shows only the request.

Builds with the feature `wire-proof` can export packet keys for offline capture analysis. Never ship such a build.

## Transport

The transport is a QUIC v1/v2 implementation in this repository. `src/transport/` owns the connection. Root modules such as `src/transport/recovery.rs` and `src/transport/cc/mod.rs` only re-export the leaf crates, so change the crate and not the re-export.

### Packet Header and Frame Boundaries

`src/transport/packet/headers.rs` parses and formats headers. `crates/qf-transport-frames` owns the frame codec. Input is untrusted, so every length is checked before a slice or a write.

- Connection IDs are at most 20 bytes. Packet numbers use 1 to 4 bytes, big-endian.
- Initial, Handshake and 0-RTT packets carry the RFC 9000 Length field. A declared length below 20 bytes, or beyond the datagram, is rejected.
- Coalesced packets advance by their declared length. Short, Retry and Version Negotiation packets consume the rest of the datagram.
- A packet that does not open is dropped without any effect, and the packets behind it are still processed. The same holds for an Initial with invalid frames, because anyone can forge one.
- Any other opened packet comes from the peer. If it breaks a rule, for example with an ACK for a packet that was never sent, the connection closes once with the matching error code.
- CRYPTO, STREAM and DATAGRAM frame data is limited to 64 KiB per frame.
- `preflight_frame_payload` checks the syntax and packet-space legality of all frames before the first one is dispatched. A later semantic error closes the connection.
- All varint work uses the codec in `crates/qf-transport-pn/src/varint.rs`.

### Handshake CRYPTO Limits

| Limit per encryption level | Value | Result when exceeded |
|---|---|---|
| Unsent outgoing bytes | 4 MiB | Waits; one larger rustls chunk is an error |
| Sent but unacknowledged bytes | 4 MiB | New data waits for an ACK |
| Incoming receive window | 65536 bytes | Close with `CRYPTO_BUFFER_EXCEEDED` (`0x0d`) |
| Incoming separate ranges | 1024 | Close with `CRYPTO_BUFFER_EXCEEDED` |

Conflicting overlaps close with `PROTOCOL_VIOLATION`. If sealing an Initial or Handshake packet fails, its data, ACK and probe stay queued for the next one.

### QUIC Version Negotiation and Retry

Supported versions are QUIC v2 (`0x6b3343cf`) and v1 (`0x00000001`). `transport.quic_versions` sets the order; the default is `["v2", "v1"]`. Empty lists, duplicates and other names are rejected.

- The server answers an unsupported version with a stateless Version Negotiation packet. A reserved (GREASE) version is added to the advertised list.
- The client accepts a Version Negotiation packet only as the first server packet, with matching connection IDs and without its own version in the list. It restarts at most once with fresh connection IDs.
- Both sides authenticate the choice with the RFC 9368 `version_information` parameter. A v2 connection requires it. A v1 connection accepts a peer without it if no negotiation happened.
- Contradictions fail with `VERSION_NEGOTIATION_ERROR` (`0x11`), malformed parameters with `TRANSPORT_PARAMETER_ERROR` (`0x08`).
- Retry keeps the TLS transcript and all packet numbers, derives new Initial keys and disables 0-RTT for this attempt. A second Retry or an invalid tag is ignored.
- The connection ID parameters (`initial_source`, `original_destination`, `retry_source`) must match what was seen on the wire. A mismatch closes the connection.

### Stream and Control Queue Limits

| Limit | Value |
| --- | --- |
| Retained STREAM data for retransmission | 16 MiB |
| Original STREAM transmissions tracked | 16,384 |
| Pending control frames | 256 |
| Pending stream resets | 1,024 |

Receive flow control counts only newly covered bytes. Duplicates and overlaps cost no credit. An ACK is cleared from the pending state only after its frame was written. A queued close is sent ahead of other control frames. Flow control limits, stream resets and connection IDs stay with their packet until it is acknowledged. If it is lost, they are sent again, limits with their present value.

The transport accepts RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset-11), which the Firefox persona announces. The promised first bytes reach the application before the reset. Product builds never send this frame.

`transport::Connection::key_update()` returns a `Result`. With a TLS provider, the provider owns the write-key change, and a failure leaves the key phase unchanged.

### Loss Recovery

`crates/qf-transport-recovery` implements RFC 9002 per packet-number space.

| Setting | Value |
| --- | --- |
| Packet threshold | 3 |
| Time threshold | 9/8 of the larger of smoothed and latest RTT, at least 1 ms |
| Default maximum ACK delay | 25 ms |
| RTT before the first sample | `transport.initial_rtt_ms`, default 100, with half of it as variation |
| PTO backoff exponent limit | 16; 3 for circuits with more than one hop |
| Probe after a timeout | Two packets, the first with the oldest data that has no ACK |
| Persistent congestion multiplier | 3 |
| Retained sent packets per space | 16,384 packets or 64 MiB, oldest evicted first |

The lower limit for circuits exists because every hop has its own recovery. Unbounded backoff in each hop would add up to multi-second gaps.

### Congestion Control

| Value | Behavior |
| --- | --- |
| `bbr3` | Default. Model-based with Startup, Drain, ProbeBW and ProbeRTT states. |
| `bbr2` | Same state model with explicit loss limits. |
| `cubic` | RFC 9438 with RFC 9406 HyStart++. Paced. |
| `reno` | NewReno AIMD. No pacing rate. |

Set it with `--cc-algorithm` or in the configuration:

```toml
[transport]
cc_algorithm = "bbr3"
```

Any other value is rejected. A change through the engine applies to the next connection.

A paced sender pauses after each burst. A burst holds what the rate carries in one millisecond, because the timers of the event loop have that resolution. It has at least 3 packets. `bbr2` and `bbr3` send at most 64 KiB at once, `cubic` and `reno` at most 10 packets. If a timer fires late while data waits, the sender makes up for the whole delay, at most 10 ms. After a pause without data it makes up for at most one burst.

Packets of the tunnel that wait for the congestion window stand in a fair queue (FQ-CoDel, RFC 8290). Every connection inside the tunnel has a queue of its own, and one that sends little goes first, so a download does not delay a call. If packets of a connection keep waiting for longer than a round trip of the tunnel (100 to 500 ms, each packet more than a twentieth of that), its sender gets a congestion mark (ECN), or loses a packet if it does not support marks. While the tunnel itself still doubles its speed to find the bandwidth, the limit is 500 ms. A full queue drops from its longest connection. The counters are `quicfuscate_tunnel_queue_marked_total` and `quicfuscate_tunnel_queue_dropped_total`. On a 50 Mbit/s link with a 20 ms round trip, round trips stay below 40 ms during a transfer.

`bbr3` measures the minimum RTT again when it is older than its filter window and the queue has not emptied by itself since. The window shrinks to half a bandwidth-delay product until the known round trip shows up, for at most 200 ms or two round trips.

A quiet application does not lower the bandwidth estimate of `bbr2` and `bbr3` and does not end their Startup. `bbr3` also keeps it under random loss. `bbr2` lowers its rate a little with the loss. Both make up for lost packets when they probe: `bbr2` only for what the path also loses at a steady speed. Startup ends when the loss of a round jumps by more than 20 points, which is a queue that overflows. It lowers the estimate only when a queue never empties during a gain cycle or more than half of all packets are lost. After persistent congestion its window grows back to the initial window.

If the round trip stays longer for several cycles, for example after a change of the route, `bbr2` and `bbr3` measure the minimum RTT again at once. They do not wait for the end of its filter window.

The variable `QUICFUSCATE_BBR_MIN_RTT_WINDOW_MS` sets the minimum-RTT filter window for BBR2 and BBR3. The default is 10,000. Zero is ignored with a warning.

### Path MTU Discovery

DPLPMTUD (RFC 8899) is on by default. The first search sends one probe per second and gives up a size after three lost probes, so a lossy path does not look like a narrow one. Later probes keep to `pmtu_probe_interval_ms`. Until a larger size is known, packets that do not fit into a datagram travel on a stream.

| Key in `[transport]` | Default | Rule |
| --- | --- | --- |
| `disable_pmtud` | `false` | Turns probing off |
| `pmtu_min_mtu` | 1280 | At least 1200 |
| `pmtu_max_mtu` | 1500 | Not above `mtu` or `max_udp_payload` |
| `pmtu_probe_interval_ms` | 60000 | Greater than 0 |
| `pmtu_black_hole_timeout_ms` | 10000 | Greater than 0 |

These sizes are UDP payload sizes, not link MTUs. On a 1500-byte IPv4 link the largest usable payload is 1472 bytes.

- A connection starts at the minimum and probes the maximum first. After a loss it uses binary search.
- If packets above the minimum stay unacknowledged for the black-hole timeout, the size drops back to the minimum and discovery restarts.
- A probe may pass a closed congestion window only if the probe interval is at least one RTT.
- An outer hop that rejects a packet as too large lowers the limit at once, even below the minimum.

### Connection Migration

| Key in `[connection]` | Default | Meaning |
| --- | --- | --- |
| `enable_migration` | `true` | Accept a peer that moves to a new address |
| `migration_cwnd_reduction_factor` | 0.5 | Share of the congestion window kept when only the port changes. `0` resets it, `1` keeps all |
| `migration_cooldown_ms` | 750 | Minimum time between local migrations, at most 60000. `0` disables it |
| `migration_probe_target` | `"previous-window"` | Recovery boundary after a port change. Alternative: `"reduced-window"` |

The client never changes its address on purpose: that would need a fresh connection ID per path (RFC 9000, section 9.5), and browsers do not do it on a healthy path. A new address comes from a NAT or a network change. The active path changes only after a matching PATH_RESPONSE. Validation fails after 3 seconds, and only one can be pending.

- A changed IP address resets congestion control and RTT. A changed port keeps part of the window as configured.
- ACKs and losses from the old path release in-flight bytes but do not change the new path's model.
- PATH_CHALLENGE and PATH_RESPONSE skip FEC, pacing and stealth delay. An unvalidated peer path is limited to three times the received bytes.
- The standalone server keeps the old route until the new path is validated.

Limits today:

- NEW_CONNECTION_ID and RETIRE_CONNECTION_ID are accepted but have no effect. The connection ID stays the same after an address change, so an observer can link both addresses.

### Outer-Hop Fallback for Blocked UDP

`connection.outer_hop` gives the client one retry when the direct UDP dial fails.

| Value | Behavior |
| --- | --- |
| `none` | Default. Direct UDP only. |
| `masque` | One retry through the relay in `[connection.outer_hop_relay]` |
| `tls_http` | Reserved, rejected by validation |

- The relay needs `role = "relay"`. `connection.qkey_token` must be set. An explicit circuit cannot be combined with it.
- Only `stealth`, `Stealth MAX` and `dynamic` use it. The other modes stay on direct UDP.
- The direct dial always runs first. The kill switch is moved to the relay endpoint before the retry.
- An outer hop does not hide a dedicated IP address. It helps only if the relay address is shared with other traffic.
- Each relay layer costs 87 bytes, and the inner QUIC packet needs at least 1,200 bytes.

- Only silence, an unreachable message or a missing route counts. A server that answered is never avoided: a wrong certificate, a refused credential or an unfinished login end the attempt.
- Direct UDP that is rejected costs almost no time, direct UDP that is dropped 10 seconds. Without a kill switch the ECH key of the relay is looked up only when it is dialed, with one before every connection that needs it.
- The engine and the CLI with `--config` have this. The desktop app has no setting for it.

### Zero-RTT Early Data

0-RTT is off by default. `connection.enable_0rtt` or `transport.enable_early_data` enables it. It uses only the standard rustls keys.

- A server needs `[anti_replay] enabled = true`, otherwise validation fails.
- The strike register stores a SHA-256 fingerprint per packet. It rejects duplicates. When it is full, it rejects every new 0-RTT packet until old entries expire. The register is local to one process, so it does not protect several servers that share tickets.

| `[anti_replay]` key | Default |
|---|---|
| `max_ticket_age_secs` (fingerprint retention) | 10 |
| `max_entries` | 100000, at most 16777216 |
| `max_early_data_size` (per connection) | 16384 |

- The client sends early data only through `stream_send_replay_safe_0rtt()`, for one complete bidirectional stream that the caller marks as safe to repeat. DATAGRAM frames are excluded.
- VPN payload, HTTP/3, CONNECT and MASQUE never use early data. A server answers an early HTTP/3 request with status 425.
- Rejected early data is sent again in 1-RTT.

This gives no VPN reconnect speedup today.

### UDP Send and Receive Paths

| Runtime | Send | Receive |
| --- | --- | --- |
| Standalone client, Linux | GSO runs, then `sendmmsg`, then single sends | `recvmmsg` with GRO |
| Standalone client, other systems | Single sends | Single receives |
| Engine client, Linux | io_uring worker, then `sendmmsg`, then single sends | io_uring multishot, or batch receive with GRO |
| Server, Linux | io_uring worker, then GSO runs, then single sends | `recvmmsg` with GRO, optional shards |

- One flush sends at most 64 datagrams per connection. A batch call also takes at most 64.
- The Linux server answers a receive burst once per client and sends up to 32 packets read from the TUN device together. A client that logs in, leaves or changes its address is answered at once.
- On Linux the TUN device uses checksum and TCP segmentation offload (`IFF_VNET_HDR`, `TUNSETOFFLOAD`). One read takes up to 64 KiB of a TCP stream and is split into the packets that would have arrived otherwise. Server and standalone client join consecutive TCP packets of a burst before they write them, and only if splitting them again gives exactly the same packets. Neighbors that the bulk reorder window swapped return to their order. Damaged packets are never joined. A kernel without offload gets every packet on its own, and so does one that refuses a joined frame. A packet capture on the TUN device therefore shows large frames with open checksums.
- GSO is used for consecutive datagrams of equal size to one target. The last one may be shorter. If the kernel rejects GSO, the packets go out one by one.
- A batch result is checked against the prepared count and length. After a partial or invalid result the batch is not sent again, because that could duplicate packets.
- `QUICFUSCATE_RX_SHARDS` sets the number of server receive shards on Linux. `0`, the default, means the CPU count, at most 4. Other systems use one loop.
- `interface.enable_gso` and `interface.enable_gro` are accepted, but nothing in the runtime reads them.
- AF_XDP is not supported.

### io_uring Behavior and Switches

io_uring is compiled in by default and works only on Linux. If the kernel refuses it, the fallbacks above are used.

| Variable | Default | Effect |
| --- | --- | --- |
| `QUICFUSCATE_IO_URING` | on | `0` or `off` disables all rings for the process |
| `QUICFUSCATE_IO_URING_RECV_MULTISHOT` | on | `0` selects batch receive with GRO in the engine client |
| `QUICFUSCATE_IO_URING_SQPOLL` | off | Kernel polling thread. It can fail the server's privilege-drop check |
| `QUICFUSCATE_IO_URING_ZC` | off | Zero-copy send in tests of the sender. The runtime worker never uses it |

- One batch holds at most 256 packets and 524,288 bytes.
- One worker thread owns the ring and accepts one waiting request. Other senders use the fallback, so a slow ring cannot build a queue.
- Each packet ends as `Sent`, `Failed`, `NotSubmitted` or `Quarantined`. Only `Failed` and `NotSubmitted` may be sent again. `Quarantined` means the kernel may still own the packet.
- An operation has 250 ms to complete. A timeout or ring failure is a data-plane fault, because a replay could send packets twice.
- Payload memory belongs to the sender until the kernel is finished. If that cannot be proven at shutdown, the memory is leaked on purpose.

Metrics start with `quicfuscate_io_uring_`, for example `quicfuscate_io_uring_fallbacks_total`. `quicfuscate_io_uring_overtaken_total` counts packets that left although the kernel had refused an earlier one of the same batch, which is then sent late. The kernel may hand over received packets in another order. What one wave carried leaves in the order of the QUIC packet numbers.

### Transport Observer Hooks

`TransportObserver` (`crates/qf-transport-types/src/observer.rs`) has four callbacks: `on_ack`, `on_packet_recv`, `on_ecn_update` and `apply_policy`. `apply_policy` gets a narrow target that can only change the ACK threshold, and only if the operator allows it.

The controller is the only observer of a product connection. `QUICFUSCATE_CONTROLLER=0` leaves it out. It sets the ACK threshold and the MASQUE preference.

## TUN Data Path

A TUN packet travels as an IP packet inside MASQUE CONNECT-IP on the QUIC connection. CONNECT-UDP is used only between circuit hops.

### Client Address Assignment

The server assigns addresses, DNS and MTU after it has authenticated the client. The client opens its TUN only after a valid assignment and an accepted MASQUE request.

| Capsule | Content |
| --- | --- |
| `0x01` | RFC 9484 ADDRESS_ASSIGN |
| `0x03` | RFC 9484 ROUTE_ADVERTISEMENT, full tunnel |
| `0x40` | Private assignment: session, generation, addresses with prefix, DNS, MTU, or disabled |

- The private payload is version 1, at most 256 bytes, with at most 4 DNS servers.
- Unknown versions or flags, stale generations and conflicting assignments fail before the host is changed. An identical repeat is accepted.
- If the RFC 9484 capsules are present, they must match the private assignment. Circuit clients require them.
- With `--tun`, the standalone client rejects `--tun-ip`, `--tun-netmask`, `--tun-ip6`, `--tun-prefix6` and `--tun-mtu`. The server is the only source.
- Without `--tun`, no assignment is negotiated.

`--tun` is a requirement, not a preference. If the TUN cannot be opened or its reader fails, the client stops instead of running without a tunnel.

### MASQUE Flow Binding

- The flow ID is the request stream ID divided by 4. A connection holds at most 10 flows per direction.
- Each flow has one purpose: tunnel IP, next-hop UDP or control. Data on an unknown or unauthenticated flow is dropped.
- The Initial token selects the server record. The bearer is sent only after encryption, in the `x-qf-auth` header.
- Each client may send only from its assigned addresses. Client-to-client unicast is denied by default.

### Framed HTTP/3 Fallback

Packets that fit use a QUIC DATAGRAM. Others go over the `/tun` HTTP/3 stream as `QFT1`, a 2-byte big-endian length and the packet.

The fallback is used for packets above the DATAGRAM budget, or if a DATAGRAM cannot be sent for a reason other than a full queue. A full queue never triggers it. The receiver buffers at most two maximum-size frames. A bad magic or a zero length is an error.

### Tunnel MTU and Packet Too Big

The DATAGRAM budget is the confirmed path MTU minus 108 bytes for FEC, QUIC and MASQUE. The tunnel MTU is that budget, but at least 1280, because the framed fallback carries the difference. The client lowers or raises the TUN MTU as path discovery confirms a new size, up to the assigned value.

| Case | Response |
| --- | --- |
| Client reads a packet above the tunnel MTU | Local IPv4 Fragmentation Needed or IPv6 Packet Too Big |
| Server gets an IPv4 packet above its TUN MTU | Fragmentation Needed, with or without the DF bit |
| Server gets an IPv6 packet above its TUN MTU | Packet Too Big |

The server does not fragment IPv4 itself. That keeps the behavior independent of the platform's TUN driver.

### TTL Expiry in the Tunnel

A forwarded packet with TTL or hop limit 0 or 1 is answered with Time Exceeded. An expiring IPv4 packet skips fingerprint normalization first. Otherwise its TTL would be rewritten and the expiry lost, and the quoted bytes would differ from the original.

### TUN Backpressure and Queue Bounds

A full DATAGRAM queue returns `ConnectionError::DgramQueueFull`. The packet is kept and retried in order. Other send errors stop the data plane.

| Queue | Limit | When full |
| --- | --- | --- |
| Client uplink backlog | 1,024 packets | New packet dropped |
| Server downlink | 256 packets, 384 KiB, 32 per client, 5 s age | Dropped and counted by cause |
| Server DNS and ICMP replies per connection | 128 packets, 192 KiB | Dropped and counted by cause |
| Client fan-out | 256 packets, 384 KiB; per source 32 packets, 64 KiB | Dropped and counted |

`transport.dgram_send_queue_len` and `transport.dgram_recv_queue_len` default to 1024. Both must be zero or both positive.

The client keeps reading the TUN while the carrier is blocked, so the kernel queue does not overflow. It processes at most 128 packets per wake, the server 32.

| Metric | Meaning |
| --- | --- |
| `quicfuscate_tun_downlink_backpressure_pending_packets`, `_pending_bytes` | Current downlink backlog |
| `quicfuscate_tun_downlink_backpressure_events_total{event}` | `enqueued`, `retried` and `drop_*` causes |
| `quicfuscate_masque_downlink_response_events_total{event}` | The same for DNS and ICMP replies |
| `quicfuscate_bandwidth_scheduler_enqueued_total` | Normal scheduling, not backpressure |

### Client Fan-Out Queue

Broadcast and multicast packets from one client are copied to other clients through a shared FIFO. Limits are checked before the packet is copied. One drain sends at most 64 packets, and housekeeping drains the queue even without new traffic. Drops increment `quicfuscate_client_fanout_dropped_total`.

### TUN Readers and Data-Plane Faults

On Unix the TUN descriptor is registered with Tokio and read inside the runtime loop. Wintun has no such descriptor and uses a reader thread.

A stopped reader, a closed channel, a failed TUN write or a failed transport send or receive becomes a `DataPlaneFault`. The first fault is kept and ends the session. A connected QUIC session is not the same as a working tunnel:

- `quicfuscate_tun_data_plane_ready` and `quicfuscate_tun_data_plane_faults_total` report the server state.
- The JSON health output contains `tun_data_plane_ready` and turns `not_ready` after a fault.

Housekeeping runs every 5 ms under load and every 250 ms when idle, and wakes earlier for a send deadline. With `heartbeat_timeout_ms` above 0, the standalone client sends a PING every third of that time.

## FEC Operations Guide

Forward error correction (FEC) sends repair data so the receiver can rebuild lost packets without waiting for a retransmission. This matters because QUIC DATAGRAM frames are never retransmitted.

The default is `auto`: FEC starts off, costs nothing on a clean link and turns on when loss is measured. Most deployments need no FEC setting.

FEC is optional protection. An error inside FEC costs the protection of one window, never data and never the connection.

### Turning FEC On or Off

| Setting | Values | Default |
| --- | --- | --- |
| `--fec-mode` | `auto`, `off` | From the configuration |
| `[fec] mode` | `auto`, `off` | `auto` |
| `QuicFuscateEngine::set_fec_mode()` | `Auto`, `Off` | |

The engine command changes an active client connection at once. Queued source packets are kept, queued repairs are discarded, and both directions restart from the unprotected state. Without a connection it applies to the next one. The result names the scope. A running server rejects the command, because its policy changes only through a reload.

With FEC off, incoming source packets are still delivered and incoming repairs are ignored.

### How FEC Works

One code covers every loss rate: a sliding window over the last 32 source packets.

| Estimated loss | Mode | Protection |
| --- | --- | --- |
| Below 0.1% | Zero | None, no cost |
| 0.1% and more | Streaming | Repairs, each covering the last 32 sources |

- Source packets are sent unchanged and at once. Repairs never wait for a block to fill and never leave in a burst.
- The receiver delivers every source that the repairs determine, also across window borders and while newer losses stay open.
- FEC sends at most one repair per source, so it cannot repair fully when about half of all packets are lost.
- The code uses GF(2^8) with polynomial `0x11D`. Intel GFNI multiplies with `0x11B` and is not used for it.

### When Repairs Start and Stop

- Repairs start when the loss rises clearly, or after 3 lossy samples.
- They stop after 4 clean samples, but run for at least 450 ms. A sample is clean only if the loss counted over the last 512 to 1024 packets is below 0.1% as well.
- A run of acknowledged packets without a loss proves a clean link and stops them earlier. It must be seven times as long as the average distance between two losses before it, at least 32 and at most 512 packets.

Only ACKs and declared losses count as evidence. Sent packets alone do not.

### Repair Cadence

Repair cadence means one repair per N source packets.

The controller sets N to 0.4 divided by the measured loss, between 1 and 16: at 5% loss one repair for 8 sources, at 20% one for 2. The loss is counted over the last 64 to 1,024 packets.

`[fec] stream_every` (default 5), `stream_every` in the FEC file or `QUICFUSCATE_FEC_STREAM_EVERY` set the slowest cadence. Loss only makes it faster. While the link is clean and `force_on` keeps FEC running, this value applies.

### FEC Wire Format

FEC starts after the handshake and lives inside QUIC. A protected packet stays a normal QUIC packet that carries a tag. Everything is encrypted and authenticated with the packet, so nothing about FEC is visible or can be injected from outside.

| Private frame | Type | Content |
| --- | --- | --- |
| Source tag | `0x2fec` | 13 bytes: codec 5 (1), epoch (4), source count (2), total count (2), sequence (4). It marks the packet that carries it as a source |
| FEC data | `0x2fed` | Length and content, see below |

| FEC data | Layout |
| --- | --- |
| Repair | `0x45`, epoch (4), source count (2), total count (2), newest covered sequence (4), equation number (2), symbol |
| Recovery report | `0x06`, epoch (4), up to 64 entries of sequence (4) and packet length (2) |
| Empty | Announces that protected packets follow |

Both ends must support FEC. The client sends `x-qf-fec: 1` with its MASQUE request, and the server confirms with the same header. Towards a peer without this header FEC stays off and all data flows unprotected.

The receiver copies packets for recovery only while the peer uses FEC. The copying ends after 256 packets without FEC data.

- Up to 57 bytes are reserved before QUIC builds a packet, so a repair always fits the path MTU.
- Coefficients are never sent. Both sides compute them.
- The receiver keeps 4 windows of at most 255 sources each.
- Unknown flags or codecs, and a changed shape within an epoch, are rejected. The data of such a peer still arrives, only its repairs are ignored.
- Recovered packets pass normal QUIC decryption.

The sender counts reported packets as lost for congestion control, because recovery would otherwise hide real loss.

Releases up to 0.6.1 wrapped the packets of `off` and `performance` into a clear envelope (`F1 EC`) while they saw loss. In these two modes the packet inside is still accepted. Repairs in that format are ignored, and nothing is sent in it.

### FEC Protection per Traffic Class

Inner protocols that retransmit need no FEC while a link loses little. MASQUE payloads are classified before sending:

| Payload | Class |
| --- | --- |
| TCP with more than 128 payload bytes, without SYN, FIN or RST | Bulk |
| UDP with more than 384 payload bytes, not port 53 | Bulk |
| Everything else, including ICMP, fragments and IPv6 with extension headers | Protected |
| QUIC packets for the next hop of a circuit, whatever their bytes look like | Protected |

A QUIC packet that carries only bulk data is sent without FEC until the measured loss reaches 2%, and again below 1%. In between it is protected like everything else. CUBIC, which Windows, macOS, Android and most Linux systems use, takes every loss for congestion. A download through the tunnel fell from 11 to 3 Mbit/s at 3% loss and to 1 Mbit/s at 10%, with protection it keeps about 11 and 7 Mbit/s. Large UDP packets are bulk even if their protocol does not retransmit. The class is not visible on the wire.

### FEC Repairs and the Wire Budget

Stealth modes with a shared wire budget ask it before a repair is computed. A repair that the budget cannot pay is not coded and counts in `quicfuscate_fec_repairs_budget_dropped_total`. `off` and `performance` have no such budget.

A repair always has a packet of its own and costs exactly the UDP payload bytes of that packet. Padding in it is charged separately. A repair that leaves the queue without being sent is paid back as credit for the next one. Each protected packet also pays for the tag that it carries.

While FEC is active, padding and cover leave half of each window to repairs. What repairs do not use returns to padding in the course of the same window.

In addition every protected packet earns half of its size for repairs, at most one burst cap in advance. So the repair rate can follow the loss on a busy link, where the fixed caps alone would pay for too few. Earned bytes never pay for padding or cover.

The charge covers the whole QUIC packet that carries an encrypted repair.

### Engine FEC Section

`[fec]` in the main configuration:

| Key | Default | Effect |
| --- | --- | --- |
| `mode` | `auto` | `auto` or `off` |
| `enable_hysteresis` | `true` | Sets the switch threshold to 0.1, otherwise the minimum |
| `enable_kalman` | `true` | Smooths the loss estimate |
| `stream_every` | 5 | Slowest repair cadence, must be above 0 |

### Standalone FEC File

`--fec-config PATH` loads a separate file for tests and tuning. It cannot be combined with `--config`. A missing or invalid file stops startup. Unknown keys are rejected. `--fec-mode` still overrides the policy.

```toml
[adaptive_fec]
control_policy = "auto"
initial_mode = "streaming"
lambda = 0.15
```

| Key | Default | Rule |
| --- | --- | --- |
| `control_policy` (or `policy`) | `auto` | `auto` or `off` |
| `initial_mode` | `auto` | `auto`, `off` and `zero` start without repairs, `on` and `streaming` with them |
| `force_on` | `false` | Never stop repairs. Not allowed with policy `off` |
| `lambda` | 0.1 | 0 to 1. Higher reacts faster |
| `burst_window` | 20 | 1 to 2048 |
| `hysteresis` | 0.02 | 0 to below 1 |
| `kalman_enabled` | `false` | |
| `kalman_q`, `kalman_r` | 0.001, 0.01 | 1e-8 to 1 |
| `stream_every` | None, loss decides | Slowest repair cadence, above 0 |

Files for older versions still load: `modes` and the former mode names are accepted with a warning.

Without any file the product uses `lambda` 0.15, `burst_window` 16, `hysteresis` 0.1 and Kalman smoothing on. The log line `Accepted FEC policy source=` shows which source was used.

### FEC Environment Variables

The `QUICFUSCATE_FEC_*` variables are for diagnosis and tuning, see [FEC Variables](#fec-variables). They are read when a connection is created, and again when its policy changes.

### FEC Tuning Hints

- Change one value at a time and compare the metrics below with telemetry on (`--telemetry`).
- If repairs start and stop too often, raise `hysteresis` or `QUICFUSCATE_FEC_SWITCH_MIN_DOWN_MS`.
- More redundancy uses more bandwidth. On a congested link it can increase loss.

### FEC Metrics

| Metric | Use |
| --- | --- |
| `quicfuscate_fec_active_connections{mode}` | Connections per mode |
| `quicfuscate_fec_mode_switches_total`, `quicfuscate_fec_switch_reason_*_total` | How often and why the mode changes |
| `quicfuscate_fec_policy_transitions_total` | Operator changes between `auto` and `off` |
| `quicfuscate_fec_observed_loss_ppm`, `quicfuscate_fec_estimated_loss_ppm` | Measured and smoothed loss |
| `quicfuscate_fec_clean_ack_streak` | Whether the link counts as clean |
| `quicfuscate_fec_wire_overhead_sent_ppm`, `quicfuscate_fec_wire_overhead_received_ppm` | Bandwidth cost |
| `quicfuscate_fec_recovered_packets_total` | Benefit |
| `quicfuscate_fec_decoder_solve_success_ratio_ppm`, `quicfuscate_fec_decoder_solve_time_ns_total` | Decoder health and cost |
| `quicfuscate_fec_repair_ack_entries_sent_total`, `quicfuscate_fec_repair_ack_entries_received_total`, `quicfuscate_fec_repair_ack_stale_total` | Recovery feedback |
| `quicfuscate_fec_symbol_epoch_rejects_total`, `quicfuscate_fec_symbol_duplicates_total` | Late or repeated symbols, normal in small numbers |
| `quicfuscate_fec_symbol_invalid_total`, `quicfuscate_fec_symbol_resource_limited_total` | Rejected FEC input |
| `quicfuscate_fec_coding_failures_total` | Internal errors, each cost the protection of one window |

### FEC Test-Only Overrides

These are for tests and are not a product interface:

- `QUICFUSCATE_PROFILE_OVERRIDE` selects a CPU profile.
- `QUICFUSCATE_TEST_UNSET` is used by the environment guard test.

## TUN Interfaces

`TunInterface` in `src/interface.rs` connects a layer-3 TUN device to the memory pool. The shared contract is in `crates/qf-transport-types/src/tun.rs`.

| Platform | Client | Server | Backend |
| --- | --- | --- | --- |
| Linux | yes | yes | `/dev/net/tun` |
| macOS | yes | no | `utun` |
| Windows | yes, with the `tun-windows` feature | no | Wintun |
| iOS, Android, others | no app and no built-in backend | no | External factory only |

Only `interface.type = "tun"` is valid. `tap`, `raw_socket` and `xdp` are rejected. AF_XDP was removed, together with the keys `xdp_mode` and `xdp_flags`.

### Shared TUN Contract

- **Addresses.** An IPv4 address needs a contiguous netmask. An IPv6 address needs a prefix of at most 128. Neither has an implicit default.
- **Names.** A device name must not be empty or contain a NUL byte.
- **Reads.** `read()` returns 1 to `buf.len()` bytes, or `WouldBlock` when there is no packet. Zero and oversized results are errors.
- **Writes.** `write()` must take the whole packet. A short, zero or oversized result is an error. Success and traffic counters follow only after this check.
- **Read contract.** `read_contract()` says whether `read()` may block. The default is `Blocking`. The Linux batch loop of the generic client accepts only `NonBlocking` devices.
- **Waiting.** `wait_readable()` waits for input and checks for shutdown at least every 100 ms.

The standalone client and server register the descriptor with the Tokio reactor on Unix. Backends without a descriptor, such as Wintun, use a reader thread. It drains up to 32 packets per wake-up and queues about 1024 packets.

`tun_capabilities()` reports the available backends. `validate_tun_runtime_requirements()` stops the start early when there is none.

### TUN MTU Rules

- The minimum is 576, or 1280 when IPv6 is configured. This applies at open and on every live update.
- An MTU is accepted only after the device reports the requested value.
- The server lowers the requested MTU by 108 bytes for the MASQUE carrier layer. The default of 1500 gives 1392. The result never goes below the minimum.
- The client uses the smaller of the assigned MTU and the current path limit. It adjusts the live device when the path changes.

### Linux TUN Backend

- Opens `/dev/net/tun`, or `/dev/tun` as a fallback, with `IFF_TUN | IFF_NO_PI`. The descriptor is nonblocking.
- Names are limited to 15 bytes. A name that already exists is an error. The kernel must return the requested name.
- Link state, MTU and addresses are set with `ip` and read back as JSON before the device is used.
- After a failed setup, the descriptor is closed and only the interface created by this process is removed. A failed rollback is reported together with the first error.

### macOS utun Backend

- Opens `com.apple.net.utun_control` and takes the next free `utunN`. A requested name is ignored.
- The 4-byte address family header is handled with `readv` and `writev`, so packets are not copied for it. A partial write continues at the right offset.
- Addresses are set with `/sbin/ifconfig`. Because `utun` is point-to-point, the subnet routes are added explicitly. An existing route through another interface is a conflict and fails the setup.
- MTU and interface name are verified. If the name is unknown after a failure, cleanup is not reported as successful.

### Windows Wintun Backend

- `wintun.dll` is loaded only from the executable directory or System32. The release package contains the pinned version 0.14.1. `bun scripts/qf.js package wintun` downloads it and checks its SHA-256.
- The default adapter name is `QuicFuscate`. All bindings except TCP/IPv4 and TCP/IPv6 are disabled, because other bindings leak Windows traffic into the tunnel and can stall the driver. A binding that cannot be disabled is logged.
- Addresses and MTU are set with `netsh`. Startup waits up to 10 seconds until the addresses can be bound.
- An empty receive ring and a full send ring return `WouldBlock`. A terminating adapter returns `BrokenPipe`. Packets are never truncated.
- Close wakes waiting readers, waits up to 2 seconds for running operations, and then ends the session, adapter, event and DLL in this order. Failed steps stay pending and can be retried with `close()`. Dropping the device makes one retry and logs what remains.

### TUN Errors and Cleanup

- A descriptor number is given up before `close()`. A failed close is reported but never repeated, because the number may already belong to another file.
- `--tun` is mandatory once requested. If the device or its reader cannot start, the client exits with an error. It closes the connection, applies the disconnected kill-switch policy and keeps the first error.
- A lost reader, a disconnected channel, or a failed TUN write, send or receive becomes a `DataPlaneFault`. The first fault is kept and ends the session.
- On a server, a fault makes the health status `not_ready`. Metrics: `quicfuscate_tun_data_plane_ready` and `quicfuscate_tun_data_plane_faults_total`.
- Rejected opens count in `quicfuscate_tun_config_rejects_total`, `quicfuscate_tun_permission_rejects_total` and `quicfuscate_tun_requirement_rejects_total`.

### External TUN Factory

A host application can supply its own device with `register_tun_factory()`. The first registration wins for the whole process. Later calls return `false`. A registered factory is used on every platform, even where a built-in backend exists.

The factory must return a device with the requested MTU, or accept it through `set_mtu()`. The iOS build has no built-in device and fails with a configuration error without a factory. No iOS or Android application is shipped or planned.

### Server TUN Network

Server TUN mode works only on Linux. On other systems the server refuses it before it changes the host, and `RoutingManager` returns `UnsupportedPlatform`.

`ServerConfig` is the only source for the server addresses, subnets, firewall rules and client pools. Addresses in `[interface]` are optional. If present, they must match, or the server does not start. A client pool must be in ascending order, lie inside the server network and exclude the server address.

On the command line, give `--tun-ip` and `--tun-netmask` together. The client pool is then derived from the network.

Before the first change to addresses, links or forwarding, the server writes an ownership record with mode 0600 to `/run/quicfuscate/routing/`. It holds the interface index, boot ID, process ID and process start time. After a crash, the next start uses it to clean up:

- It refuses to touch the state of a live process or a record from another boot.
- It restores only values it changed itself. A value changed by someone else is left alone and logged.
- It keeps the record if a step fails.

An address that already belongs to another interface stops the setup.

## IPv6 Dual-Stack Support

IPv6 is on by default in the server. The server assigns one IPv4 and one IPv6 address to each client.

| `ServerConfig` field | Default |
| --- | --- |
| `server_ip`, `server_netmask` | `10.8.0.1`, `255.255.255.0` |
| `ip_pool_start` to `ip_pool_end` | `10.8.0.2` to `10.8.0.254` |
| `ipv6_server_ip`, `ipv6_prefix_len` | `fd00::1`, `64` |
| `ipv6_pool_start` to `ipv6_pool_end` | `fd00::2` to `fd00::fe` |
| `dns_servers` | `1.1.1.1`, `8.8.8.8` |
| `ipv6_dns_servers` | `2606:4700:4700::1111`, `2001:4860:4860::8888` |

These are Rust fields, not keys of the configuration file. The standalone server changes the IPv6 network with `--tun-ip6` and `--tun-prefix6`. It then derives a pool of up to 253 addresses.

Linux sets up forwarding and masquerading with `ip6tables` or nftables, and verifies the TUN address and prefix before the server is ready.

### IPv6 Address Assignment

The client receives its addresses, prefixes, MTU and DNS servers from the authenticated server before it opens the TUN device. The standalone client rejects `--tun-ip`, `--tun-netmask`, `--tun-ip6`, `--tun-prefix6` and `--tun-mtu` together with `--tun`.

```bash
quicfuscate client --tun --tun-name qtun0 ...
```

`ClientRuntime` uses the same assignment. The `[interface]` address keys are validated but do not replace it:

- `tun_ip6` and `tun_prefix6` are the IPv6 keys. They can be combined with an IPv4 pair in `tun_ip` and `tun_netmask`.
- An IPv6 pair in `tun_ip` and `tun_netmask` is still accepted, but not together with `tun_ip6`.

The IPv6 pool reuses released addresses first and never lists the whole range, so large prefixes cost nothing. It ignores releases outside its range.

### Disabling IPv6

An embedded server sets `ipv6_server_ip`, `ipv6_pool_start` and `ipv6_pool_end` to `None`. All three must be set or unset together. The standalone server has no switch for this.

## DNS, Kill Switch and Firewall

### Client DNS Proxy

With `client --tun` and without `--disable-doh`, the client starts a DNS proxy on `127.0.0.1:53` and, if possible, `[::1]:53`. It sends queries to the DoH endpoint and sets the system resolver to the proxy.

- The addresses of the DoH servers of Cloudflare, Google and Quad9 are built in. For another server write them to `stealth.doh_addresses`, for example `["192.0.2.1"]`, or use a URL with an IP address.
- The stealth modes never look up the name of a DoH server, because that is an open DNS query outside the tunnel. Without addresses the start fails and names the key. `off` and `performance` use the system resolver.
- If DoH fails, the answer is SERVFAIL. The proxy never falls back to plain DNS, in any stealth mode.
- DoH requests use the tunnel like all other traffic. With `--split-tunnel` they leave outside, and with the kill switch on they fail.
- Only HTTPS URLs without credentials or fragment are accepted. Redirects are not followed. One query may take 5 seconds.
- DoH is only partly browser-like: it uses HTTP/2 over TCP with the TLS library of this program. Its request headers follow the persona: `chrome` and `edge` send what Chromium sends (`User-Agent: Chrome`), `firefox` sends no name, like the browser, and neither do `safari`, `off` and `performance`. The DNS provider never sees the name of this product. In the stealth modes it needs a server with TLS 1.3 and offers the ciphers of the persona and its key exchanges. Chrome, Edge and Firefox put X25519MLKEM768 first, so a recorded lookup stays closed even if elliptic curves are broken later. An observer of the tunnel sees none of it, and with `--split-tunnel` DoH leaves in the open. It hides names, not the address of the DoH server. Compared with captures of Chrome 159, Firefox 162 and the stack of Safari 18.6, the ClientHello is still a different one: browsers also offer 12 to 17 older suites, `http/1.1`, GREASE or a P-256 share, and other extensions and signature algorithms. Only the TLS 1.3 suites, the key exchange order without P-521 and the first ALPN entry agree.
- Admission limits: 2 parallel queries, 100 per second with burst 200. The limit counts the source address, so all local programs share it.
- With `--disable-doh` the system resolver uses the DNS servers of the assignment through the tunnel. A full tunnel without any DNS server is refused.

| System | How the resolver is changed |
|--------|-----------------------------|
| Linux with systemd-resolved | `resolvectl` sets the proxy and the catch-all domain `~.` on the tunnel interface; `resolvectl revert` restores it |
| Linux without it | `/etc/resolv.conf` is replaced. Backup, owner record and lock lie next to it as `/etc/resolv.conf.quicfuscate.*` |
| macOS | `networksetup` for all network services. The old servers are saved first; if that fails, nothing changes |
| Windows | DNS servers of the tunnel adapter plus a name resolution policy rule for all names |

Restoring checks ownership. If another program changed `/etc/resolv.conf` in the meantime, the client reports the conflict and leaves the file alone. After a crash the next start restores the old state during the same boot. If restoring fails, the kill switch stays in block mode and the client reports an error. The complete crash and conflict matrix on native Linux without systemd-resolved is not yet proven.

### Server DNS Interception

The server answers every IPv4 and IPv6 UDP packet to port 53 that comes from a tunnel, whatever its destination. It forwards the query as plain DNS from the server to the IPv4 servers in its DNS list (`--vpn-dns`, default `1.1.1.1` and `8.8.8.8`). DNS over TCP and DoH pass as normal traffic.

- Fragments, wrong lengths and wrong checksums are not treated as DNS queries. A UDP checksum of zero is allowed for IPv4 only.
- Queries need exactly one question and valid names. Answers must match server, transaction ID and question. Eight false answers end the attempt. If more servers follow, the next one is asked from a new port.
- The servers are asked in the order of the list. If there is no answer within 250 ms, the next one is asked as well. The first valid answer wins, also a late one from an earlier server.
- A real NXDOMAIN is passed on. A failure or a timeout after 5 seconds gives SERVFAIL. Messages are limited to 4096 bytes.

Limits: 128 queries at once, 2000 per second for all clients and 100 per second and client. The `QUICFUSCATE_DNS_*` variables in [Configuration Reference (Full)](#configuration-reference-full) change them. Zero is invalid.

A query over a limit is dropped. See `quicfuscate_dns_intercept_dropped_total` and `quicfuscate_dns_intercept_admission_events_total`.

### Kill Switch Behavior

The kill switch blocks outgoing traffic outside the tunnel. `security.kill_switch = true` enables it for every client. `--kill-switch` and `--kill-switch=false` override the file for the CLI client. Default is off.

| State | Allowed outgoing traffic |
|-------|--------------------------|
| Blocked | Loopback |
| Connecting | Loopback, UDP to the server address and port |
| Connected | The same, DNS to the assigned servers through the tunnel, and all other tunnel traffic. Other DNS on port 53 is blocked |

- Old rules are removed before the first policy is set. If that fails, the client does not start. The key `security.cleanup_firewall_on_start` is accepted but cannot turn this off.
- Rules cover IPv4 and IPv6. If the server name has addresses of both families, one of each is allowed.
- A lost connection, socket error or heartbeat timeout switches to the blocked state. The rules stay after the process ends or crashes, on purpose.
- A clean stop with SIGINT or SIGTERM removes the rules.
- To unblock a host after a crash: `sudo quicfuscate client --remote 127.0.0.1:4433 --cleanup-firewall`. `--remote` is required by the parser but not used here.
- Incoming traffic is not filtered.

#### Linux Kill Switch

- nftables: table `inet quicfuscate_ks` with an output chain and default drop, replaced in one transaction for both families.
- iptables: chain `QUICFUSCATE_KS` with one jump from `OUTPUT`. IPv4 and IPv6 are replaced one after the other, each as a whole.
- Backend: `[security.firewall] backend = "nftables"` or `"iptables"`. Without the key nftables is used if it works, else iptables. A requested backend that does not work is an error and never replaced by the other.
- Cleanup checks both backends and removes only the names above.

#### macOS Kill Switch

macOS evaluates the QuicFuscate rules only if the main PF rules refer to their anchor. Install the reference once:

```bash
sudo scripts/install/install-macos-pf-anchor.sh install   # also: check, remove
```

- The script adds one marked line, `anchor "com.quicfuscate.killswitch" all`, to `/etc/pf.conf` and reloads it. It keeps a backup and an ownership record in `/var/db/quicfuscate/pf/`. It refuses changed markers, foreign anchors with the same name, symlinks and parallel runs.
- Without this reference `--kill-switch` fails with an explanation and removes what it loaded.
- Cleanup empties only this anchor. Known gap: if the client had to enable PF, PF stays enabled afterwards.
- Install, crash and removal of the anchor are not completely proven on native macOS (TODO-548).

#### Windows Kill Switch

- The Windows Filtering Platform is used directly. A fixed persistent provider, sublayer and filter set at the outbound transport layers covers IPv4, IPv6, other transports and raw packets.
- Permits for loopback, the exact server address and port, and the Wintun adapter have a higher weight than the block rule. Each change is one transaction; if it fails, the previous policy stays.
- There is no separate rule for port 53, because Windows permits the whole tunnel adapter.
- Cleanup removes the fixed objects and two rule names of older versions.

### Heartbeat Watchdog

The client treats inbound silence as a lost connection after `--heartbeat-timeout-ms`, else `security.heartbeat_timeout_ms`, default 30000. It sends a QUIC ping every third of this time, so an idle but healthy server keeps the connection alive. The value 0 disables the timeout; a close by the server is still detected. Time needed to open the TUN device does not count.

The engine runtime uses `security.heartbeat_timeout_ms` with its own check every 50 ms.

### Server Firewall Ownership

With `server --tun` on Linux the server sets the tunnel address, enables IP forwarding and installs NAT and forwarding rules.

| Backend | Owned objects |
|---------|---------------|
| nftables | Table `inet quicfuscate_rt` |
| iptables | Chains `QUICFUSCATE_RT` and `QUICFUSCATE_NAT` with one jump each from `FORWARD` and `POSTROUTING`, for IPv4 and IPv6 |

- Only one QuicFuscate server can own the firewall per network namespace. A second one fails before it changes anything. Use a separate namespace for each further server.
- Before any change the server writes root-only records to `/run/quicfuscate/routing/`: the old addresses and forwarding values, and `firewall-owner.json` with backend, boot ID, process and configuration.
- Existing objects with these names are never overwritten. Removal needs a matching record and unchanged rules. Otherwise the records stay and the operation fails, so nothing foreign is deleted.
- Forwarding values are restored only if nobody changed them in the meantime.
- Every removal is checked, with at most three attempts.
- Direct traffic between clients is dropped unless `--allow-client-to-client` is set.

#### Server Firewall Teardown

After the privilege drop the server can no longer change the firewall. A normal stop therefore leaves the NAT and forwarding rules in place. The next start as root removes them before it creates new ones. To remove them without a new start:

```bash
sudo systemctl stop quicfuscate
sudo quicfuscate server --cleanup-firewall
```

With `--no-drop-privileges` the server removes its rules itself at exit.

### Server Privilege Drop

On Linux the server changes to `--drop-user` and `--drop-group` after socket, TUN device, routing and certificate are ready and before it accepts traffic.

1. The target account is resolved first. UID 0 and GID 0 are refused, and missing capabilities stop the start with their names.
2. The process clears its supplementary groups, sets real, effective and saved IDs, and removes all capabilities. `no_new_privs` is set at process start.
3. Every thread is checked for the new IDs, no groups and no capabilities. Any failure stops the server before it serves clients.

The change cannot be undone. Files that the running server writes (configuration, admin login, registry, logs) must be writable for the service account. Other systems do not drop privileges.

Memory locking at startup is described under [Memory Locking Against Swap](#memory-locking-against-swap).

## Performance Architecture

QuicFuscate picks accelerated code at runtime from one CPU feature snapshot. Every accelerated path has a scalar fallback. The CPU never selects the packet cipher: the stealth mode does.

### CPU Feature Detection

`FeatureDetector` in `crates/qf-cpu/src/feature_detection.rs` runs once per process and caches the result.

- x86_64 uses `is_x86_feature_detected!` plus in-process CPUID for the AVX10.1 preview. No external `cpuid` program is started.
- AArch64 on Linux reads `/proc/cpuinfo`. On macOS the Apple Silicon crypto features are assumed and the chip name comes from `sysctl`.
- RISC-V detects the vector extension, but no RVV kernels are active.

The detector also derives one `CpuProfile`. The first matching row wins.

| Profile | Selected when |
| --- | --- |
| `X86_P4b` | AVX10.1, only in builds with `internal_avx10_preview` |
| `X86_P3e` | AVX-512F and GFNI |
| `X86_P3d` | AVX-512F, CD and VPOPCNTDQ |
| `X86_P3c` | AVX-512F, BW and VBMI2 |
| `X86_P3b` | AVX-512F, VAES and VPCLMULQDQ |
| `X86_P3a` | AVX-512F |
| `X86_P2b` / `X86_P2a` | AVX2 with BMI2 / AVX2 without BMI2 |
| `X86_P1f` | AVX |
| `X86_P1b` | AES-NI and PCLMULQDQ |
| `X86_P1a` / `X86_P0b` / `X86_P0a` | SSE4.2 / SSSE3 / SSE2 |
| `Apple_M` | Apple Silicon on macOS |
| `ARM_A2` | SVE2 |
| `ARM_A1d` | NEON, AES, PMULL and a SHA extension |
| `ARM_A1c` / `ARM_A1b` / `ARM_A1a` / `ARM_A0` | NEON with AES and PMULL / AES / CRC32 / nothing else |
| `RVV`, `Scalar` | RISC-V vector, no SIMD |

A profile is a sizing and telemetry label. It does not prove a single instruction set. A higher x86 profile does not imply BMI2, for example.

### SIMD Dispatch Policy

`CpuFeatures::simd_dispatch_matrix()` is the shared list of feature combinations. A kernel may run only when every feature in its `#[target_feature]` list was detected.

| Kernel group | Required features |
| --- | --- |
| ACK range merge (AVX-512) | F and VL |
| Byte and word operations | F and BW |
| VBMI / VBMI2 | F and VBMI / F, BW and VBMI2 |
| Vector population count | F, CD and VPOPCNTDQ |

Rules that are easy to miss:

- SVE2 kernels must also be enabled at compile time with `target_feature = "sve2"`. A generic ARM64 build on an SVE2 CPU uses NEON or scalar code.
- Instruction sets are not Cargo features. Use `RUSTFLAGS` or `target-cpu` for compile-time selection.
- `ring` and `libaegis` do their own instruction dispatch for packet encryption. QuicFuscate has no first-party AES-GCM, GHASH or ChaCha20 kernels.
- Native execution on SVE2, AVX10 and most AVX-512 variants is not proven. The code is checked by feature logic and scalar parity.

### SIMD Overrides

| Variable | Effect |
| --- | --- |
| `QUICFUSCATE_PROFILE_OVERRIDE` | Test builds only (`rust-tests`). Forces a `CpuProfile`. A profile the CPU cannot support is rejected. |

Cargo features that change low-level code:

| Feature | Default | Effect |
| --- | --- | --- |
| `internal_avx10_preview` | off | AVX10.1 detection |
| `io_uring` | on | Linux only, see "io_uring Behavior and Switches" |

### Runtime-Owned Helpers

These accelerated helpers are used by the product:

| Helper | User | Backends besides scalar |
| --- | --- | --- |
| GF(2^8) multiply and add | FEC | AVX2, SVE2, NEON |
| ACK range merge | Frame encoder | AVX-512 from 8 ranges, AVX2 and SVE2 from 4 ranges |
| QUIC varint encode and decode, STREAM header parse | Transport | ARM only |
| QPACK Huffman encode | HTTP/3 headers | AVX2, NEON |
| `decode_packet_number` | Packet open | Accepts lengths 1 to 4. Other lengths return the expected number unchanged. |
| `aggregate_congestion` | Congestion statistics | AVX-512 VNNI, AVX2, NEON |
| Histogram decay and Jensen-Shannon divergence | Adaptive controller | AVX-512, AVX2, SSE4.1, SVE2, NEON |
| `AsciiSimdBackend` | HTTP/3 request headers | AVX2, SSE2, NEON |

QPACK Huffman decoding uses the table codec in `crates/qf-simd/src/qpack.rs`.

A kernel without a product caller is deleted, together with its counters and tests. Do not add one for later use.

The telemetry export shows the detected features as `quicfuscate_cpu_feature_mask`. Histogram backends count in `HISTOGRAM_{AVX512,AVX2,SSE,NEON,SVE2,SCALAR}_OPS`.

### Matrix Extensions and AVX10 State

**Intel AMX is neither detected nor used.**

**Apple AMX is metadata only.** The `APPLE_AMX` bit marks the platform. `Apple_M` code paths use NEON.

**AVX10.1 is a preview.** With `internal_avx10_preview` the detector requires the AVX10 CPUID bit, CPUID leaf `24H` with version 1 or higher, and enabled SSE, AVX, opmask and ZMM state. Anything incomplete, and every SGX build, counts as unsupported. A detected AVX10.1 CPU sets both historical width flags and selects `X86_P4b`. `X86_P4a` remains only for old profile names.

### Unsafe Code Boundary Rules

- Check the exact feature set before calling a `#[target_feature]` function. Do not derive it from a profile name.
- A `#[target_feature]` function must not call into a wider instruction set for its remainder. The AVX-512F XOR path finishes in scalar code for this reason.
- Do not combine `#[inline(always)]` with `#[target_feature]`. Stable Rust rejects it.
- Validate lengths and dimensions in release builds, before the first pointer offset. Debug assertions are not enough.
- Read packet words with `std::ptr::read_unaligned`. Packet slices have no alignment guarantee.
- Check pointer provenance and lifetime at the owner. The pool ledger, not the caller, decides whether a block belongs to a pool.
- Under Miri the histogram code uses the scalar path, because Miri cannot run the NEON intrinsics.

### Randomness Policy

| Use | API |
| --- | --- |
| Keys, nonces, tokens | `rng::fill_secure`, `rng::fill_secure_or_abort`, `rng::secure_hex` |
| Connection IDs, path challenges, transport secrets | `transport::rand::rand_bytes`, `rand_u8`, `rand_u64`, `rand_u64_uniform` |
| Padding and jitter decisions on the hot path | `transport::rand::fast_rand_u64`, `fast_rand_u64_uniform` |

The fast functions are not cryptographic. They are seeded once per thread from secure entropy, so per-packet decisions need no system call.

## Memory Management

### MemoryPool Contract

`MemoryPool` in `crates/qf-memory-pool` hands out zeroed, 64-byte aligned blocks of one fixed size.

| Constructor | Block size |
| --- | --- |
| `new`, `try_new` | The requested size, at least 2048 bytes |
| `new_adaptive`, `try_new_adaptive` | Chosen from the MTU hint: 4096 up to MTU 1500, 16384 up to 9000, else 65536 |

- The `try_*` functions return `MemoryPoolError` for zero capacity, zero size, an invalid layout, a total above `isize::MAX`, a failed allocation or an oversized slice. The functions without `try_` panic on the same errors.
- An empty pool doubles its capacity up to its hard limit. Beyond the limit it hands out temporary blocks. They are released on return and never count as capacity.
- The default hard limit is the larger of the initial capacity and 64 MiB of blocks.
- A block is erased when it is returned. This keeps data from one connection out of the buffers of another.
- `PoolOwnershipLedger` records each block by address, origin and location. A foreign, repeated or wrong-size return is rejected, erased and released. It never enters the pool.

Hold a block in a `PooledBlock` while an operation can still fail. It returns the block on early return, error and unwind. Do not drop a raw `AlignedBox`: that bypasses the pool and leaves the ledger wrong.

```rust
use quicfuscate::optimize::{MemoryPool, PooledBlock};
use std::sync::Arc;

let pool = Arc::new(MemoryPool::try_new(1024, 65536)?);
let mut block = PooledBlock::new(Arc::clone(&pool));
block[..4].copy_from_slice(b"data");
// Dropping `block` returns it to `pool`.
```

### Pools in a Running Process

| Pool | Default size | Used for |
| --- | --- | --- |
| Global pool, `global_pool()` | 512 blocks, 4096 bytes each at MTU 1500 | FEC and DATAGRAM buffers of all connections |
| Packet pool | From `[optimization]` or the `--pool-*` flags | Packet and HTTP/3 buffers of all connections, TUN reads |

The server runtime or client runtime creates the packet pool once and passes it to every connection, circuit hop and the TUN device. See [Pool Sizing](#pool-sizing).

- A connection takes blocks only while it handles or queues packets. An idle connection or a pending login holds none, and closing a connection returns all its blocks.
- A full pool does not stop a connection. It gets temporary blocks, which are slower because they are allocated and released each time.

`global_pool()` creates the pool on first use and starts the auto-tuner. `global_pool_if_initialized()` never creates one, so a metrics scrape has no side effect.

The auto-tuner is one process-wide thread and tunes only the global pool. High use doubles the capacity, low use halves it. It also moves the per-thread cache limit between its low and high value. `MemoryPool::shutdown_auto_tuner()` stops and joins the thread. The pool stays usable. Dropping a pool does not stop the thread.

### Memory Pool Tuning and Metrics

The tuning variables are listed under [Memory Pool Variables](#memory-pool-variables).

Metrics: `quicfuscate_mem_pool_capacity`, `_in_use`, `_usage_bytes`, `_utilization_percent`, `_block_size_bytes` and `quicfuscate_mem_pool_allocations_total{source="thread_local|shared_queue|grow|ephemeral"}`. The gauges have no pool label. They show the pool that reported last.

### Memory Locking Against Swap

A server locks its memory at startup, before it loads the TLS identity. A client does not lock memory.

| Key in `[security]` | Default | Effect |
| --- | --- | --- |
| `lock_memory` | `true` | `mlockall` for the process |
| `lock_blocks` | `true` | `mlock` for each new pool block |
| `memory_lock_failure_policy` | `best-effort` | `fail-closed` stops the start when the process lock fails |

`config/server-linux.default.toml` uses `fail-closed`.

- With an unlimited `RLIMIT_MEMLOCK`, current and future memory is locked. With a finite limit, only current pages are locked and a warning is logged. The systemd unit sets `LimitMEMLOCK=infinity`.
- With `best-effort`, a failed lock marks the server as degraded. It still counts as ready.
- When a standalone Linux server drops privileges, the TLS key is locked first. The process lock follows after the verified drop, and the server is not ready until then.
- Windows has no process or block lock. `lock_memory = true` gives a degraded start there, or a failed one with `fail-closed`.
- These three keys cannot change on a live reload. A changed value is rejected and needs a restart.

The status appears as `memory_lock` in the health output of the server with policy, state, mode, limit and failure cause. States are `not-configured`, `disabled`, `deferred`, `locked`, `degraded` and `failed`. `deferred` and `failed` make the server `not_ready`.

**Known limitation (TODO-516).** A failed block lock is only logged at debug level. `mlock` works on whole pages, but blocks are aligned to 64 bytes. Releasing one block may unlock a page that a neighbour still uses. The full lock and unlock cycle is not proven on a privileged Linux host.

### NUMA and Huge Pages

NUMA placement is not implemented on Linux. The code reports one node and moves nothing. `QUICFUSCATE_NUMA_POLICY` (`local`, `interleave`, `preferred:<n>`) is parsed but changes nothing. On Windows the pool keeps one queue per NUMA node and prefers the queue of the current node. The memory itself is not bound to a node.

The huge page hint uses `MADV_HUGEPAGE` for single blocks of at least 1 MiB. Default pools use much smaller blocks, so the hint does nothing for them. The pool does not reserve 2 MiB or 1 GiB pages.

### Zero-Copy Socket Buffers

`ZeroCopyBuffer` sends from borrowed slices. `ZeroCopyRecvBuffer` receives into exclusively borrowed slices. Both make one system call without an extra copy in user space. The kernel still copies the data.

- Buffer counts are checked against `IOV_MAX` on Unix. Counts and lengths are checked against `u32::MAX` on Windows.
- `ZeroCopyTransfer` reports requested and transferred bytes. Errors are typed and are never encoded as a byte count.
- The wrapper does not retry. Datagram senders turn a partial send into a `WriteZero` error.

### Process-Wide Atomic State

Global atomics are used where a lock on the packet path would cost too much.

| State | Owner | Purpose |
| --- | --- | --- |
| Counters and gauges, `TELEMETRY_ENABLED`, `COLLECT_*_STATS` | `crates/qf-telemetry` | Metrics and collection switches |
| `LOCK_BLOCKS`, `PROCESS_MEMORY_LOCK_COVERS_FUTURE` | `crates/qf-memory-lock` | Lock policy |
| `NEXT_MEMORY_POOL_ID` | `crates/qf-memory-pool` | Pool identity for thread caches |
| `NEXT_STEALTH_RUNTIME_GENERATION` | `src/stealth/runtime.rs` | Runtime owner identity |

Controller hints are not global. `IntelligentLevelHints` belongs to one connection. New shared state should follow that pattern. Use a global only for metrics, ID counters and process-wide settings.

## Performance Tuning

Change one value at a time and measure. The defaults suit a normal internet path.

### MTU and Packet Size

```toml
[transport]
mtu = 1400              # largest UDP payload to send
max_udp_payload = 1400  # largest UDP payload to receive

[interface]
tun_mtu = 1500          # upper bound for the TUN device
```

The transport defaults are 1500. The minimum for both is 1200. Path MTU discovery runs by default between `pmtu_min_mtu = 1280` and `pmtu_max_mtu = 1500`. When you lower `mtu`, the file loader lowers `pmtu_max_mtu` to match and logs it.

If you see fragmentation or repeated loss of large packets, lower `mtu` in steps of 50. The TUN MTU follows the path automatically.

### Flow Control Buffers

```toml
[transport]
initial_max_data = 10000000
initial_max_stream_data_bidi_local = 1000000
```

These are the defaults. On a client with a browser persona (uTLS on), the persona replaces the flow-control and stream limits, so that they match the browser. The keys then affect only the server, or a client started with `--no-utls`.

### Threads and Receive Shards

```toml
[optimization]
num_worker_threads = 0   # 0 = number of available CPUs, at most 256
```

This sets the Tokio workers of the `quicfuscate` process. The runtime inside an embedded `ClientRuntime` always uses the automatic value.

On Linux the server splits receiving over several sockets. `QUICFUSCATE_RX_SHARDS=0` is the default and means one shard per CPU, at most 4. `1` selects a single loop. Other systems always use one loop.

### Pool Sizing

| Source | Setting | Default |
| --- | --- | --- |
| Configuration file | `optimization.memory_pool_size` in bytes | 5 percent of RAM, between 16 and 64 MiB |
| Environment | `QUICFUSCATE_MEMORY_POOL_MB` | Replaces the automatic value |
| Command line | `--pool-capacity`, `--pool-block` | 1024 blocks of 4096 bytes |

- The command-line values apply only without `--config`.
- `memory_pool_size = 0` also selects the automatic size. An explicit size in the file wins over the environment variable.
- `memory_pool_alignment` sets the block size, not the alignment. The block size is at least 64 KiB, and the alignment is always 64 bytes.

**One process allocates this pool once, in full, at start.** All clients share it, so more clients do not need a larger value at rest. With `lock_blocks` this memory is also locked.

- A smaller pool grows under load up to 64 MiB of blocks. A larger configured size is also its limit.
- The size is fixed at start. A server reload with another pool or block size is refused; restart instead.

Watch `quicfuscate_mem_pool_allocations_total{source="ephemeral"}`. A rising value means that a pool is at its hard limit. If that happens under normal load, set a larger `memory_pool_size`.

## Transport Overlap and Divergence vs quinn-udp

QuicFuscate does not use or wrap `quinn-udp`. Both deal with UDP socket I/O for QUIC, and that is where the overlap ends.

| Area | Owner in this repository |
| --- | --- |
| Batched UDP I/O, GSO, GRO, socket address conversion | `crates/qf-transport-udp` |
| io_uring send and receive | `src/optimize/uring_batch.rs` and its submodules |
| QUIC packets, frames, recovery, congestion control, PMTU, migration | `src/transport/` and the `crates/qf-transport-*` crates |
| FEC between QUIC packets and the UDP socket | `crates/qf-fec`, wired in `src/core/connection/` |
| MASQUE and TUN carrier | `src/core/connection/h3_runtime.rs`, `src/transport/h3/`, `src/interface/` |

Compare the packet I/O mechanics with `quinn-udp` where that helps a review. The rest of the stack has no counterpart there.

## Engine API

`quicfuscate::engine::QuicFuscateEngine` is the entry point for programs that embed QuicFuscate. The desktop app uses it. It owns one `EngineConfig` and runs a client or a server, selected by `engine.mode`.

```rust
use quicfuscate::engine::{EngineConfig, QuicFuscateEngine};

let config = EngineConfig::from_file("client.toml")?;
let mut engine = QuicFuscateEngine::new(config)?; // validates
let events = engine.subscribe_events();
engine.start()?;
engine.connect()?; // client mode only
```

`auto_start` is accepted but never starts the engine. Call `start()`.

### Engine Lifecycle

| State | Meaning |
|---|---|
| `Created` | Built and validated, not started |
| `Starting` | Runtime is coming up |
| `Running` | Ready. A client without a connection is here. |
| `Connecting`, `Connected` | Client only |
| `Stopping`, `Stopped` | Shutdown. `start()` works again from `Stopped`. |
| `Error` | Start or stop failed. `stop()` is allowed for cleanup. |

- `start()` in server mode waits for a typed acknowledgement from the server thread, at least 30 seconds or `shutdown_timeout_ms` if that is longer. A failed start ends in `Error`, never in `Starting`.
- `start()` with a kill switch first removes stale rules, then blocks traffic. A failure aborts the start.
- `connect()` returns only after the handshake finished. The limit is 10 seconds. A timeout returns to `Running` with an error.
- With `outer_hop = "masque"` a failed direct dial is retried once through the relay, only for reachability errors.
- `stop()` reports an error when the server thread does not end within `shutdown_timeout_ms`, or when the kill switch cannot be removed. It never reports a clean stop with leftover state.
- After a connection loss the kill switch blocks at once. The host must call `service_connection_health()` regularly. It promotes a ready standby circuit or returns the engine to `Running`.

### Engine Commands and Results

`apply_command(EngineCommand)` covers the same operations as the methods.

| Command | Result | Scope |
|---|---|---|
| `Start`, `Stop`, `Connect`, `Disconnect`, `Reconnect` | `State` | now |
| `PrebuildAlternateCircuit(config)`, `PromotePrebuiltAlternate`, `RotateCircuit(config)` | `Ack` | connected client. The new circuit is ready before the old one is replaced. |
| `SetStealthMode`, `SetCongestionControl` | `State` | next connection |
| `SetTrafficPadding`, `SetTimingObfuscation`, `SetZeroRtt` | `Ack` | next connection. The padding and timing keys have no effect in `dynamic` mode. |
| `SetFecMode` | `FecPolicy` | active connection if there is one, else the next. The result names scope and effective policy. |
| `GetTunCapabilities`, `GetState`, `GetStats` | `TunCapabilities`, `State`, `Stats` | read only |

A running embedded server rejects all configuration changes. Only the standalone server has a reload path.

### Engine Events and Errors

Events arrive through `subscribe_events()` (channel) or `add_callback()` (trait `EngineCallback`).

| Event | Fields |
|---|---|
| `StateChanged` | `old`, `new` |
| `Connected` | `remote` |
| `Disconnected` | `reason`: `Requested`, `RemoteClosed`, `Timeout`, `IdleTimeout`, `Error`, `DataPlane` |
| `Error` | `error` |
| `StatsUpdated` | `stats`. Sent when `stats()` is called, there is no own timer. |
| `StealthEscalated` | `from`, `to`. Sent when `set_stealth_mode` changes the mode. |

`EngineError` separates `Config`, `InvalidState`, `Tun`, `Connection`, `Backpressure` (retry is allowed), `Transport`, `DataPlane`, `Crypto`, `Io` and `Internal`. `DataPlaneFault` names the failed part: reader stopped, channel disconnected, TUN write, transport send or transport receive.

`StatsSnapshot` holds bytes, packets, active streams, uptime, RTT, loss percent, data-plane readiness and data-plane fault count.

### EngineConfig Validation and Adapter Contract

- `EngineConfig::from_file` and `from_toml` parse and normalize. They do not validate. Every boundary must call `validate()` before use. `QuicFuscateEngine::new` and the builder do this.
- Unknown keys are errors at the top level and in every section.
- Normalization does one thing: it lowers `pmtu_max_mtu` to the smaller of `mtu` and `max_udp_payload`, with a warning.
- `engine::app_config::AppConfig` is a reduced projection for FEC, stealth, optimization and anti-replay. All other sections stay in `EngineConfig` and are read by their own owner. No adapter may drop a key or replace an invalid value by a default.
- Circuit, alternate circuit and outer hop are client-only. A circuit cannot be combined with the old single-endpoint fields.
- `advanced-required` packet protection is rejected with `stealth`, `Stealth MAX` and `dynamic`, and on circuit or outer-hop paths. It must not fall back silently.

### Runtime Policy Reload

| Runtime | Trigger | Effect |
|---|---|---|
| Engine, created or stopped | `reload_config_from_file`, `update_config` | Full replacement |
| Engine, running client | same | Applies to the next connection. Only the FEC mode changes the active one. |
| Engine, running server | same | Rejected |
| Standalone server | `SIGHUP`, admin web, control socket | Next connections only. Active sessions stay unchanged. |

- A running client rejects changes to `[engine]`, `[interface]`, `[telemetry]`, `[logging]`, `[audit]`, `[crypto]`, `[optimization]`, `[security]` and `[fingerprint_rotation]`.
- A standalone reload parses and validates the complete file before it publishes anything. On an error the old policy stays active, and the failure is logged and audited.
- A standalone reload applies transport, FEC, stealth and the shutdown timeout. It rejects changed memory-lock settings and a changed pool size.
- Policies from environment variables (auth, load admission, GeoIP, blacklist, bandwidth, DNS, relay) need a restart.
- `SIGHUP` also reopens the log file, so external log rotation works.
- A reload during a drain is ignored.

## Release and Security Baseline

### Release Scope

QuicFuscate is released as source plus prebuilt binaries on GitHub Releases. The root workspace, the desktop host and the Tauri bundle carry one shared version (`workspace.package.version` in `Cargo.toml`, `apps/tauri/src-tauri/Cargo.toml`, `apps/tauri/src-tauri/tauri.conf.json`). A tag whose version differs from the manifests does not build. The supported version line is stated in `SECURITY.md`.

| Artifact | Platform | Notes |
|---|---|---|
| Server bundle | Linux x86_64, Linux ARM64 | Binary, admin web assets and installer files. Built natively per architecture, runs on Debian 12, Ubuntu 22.04 and everything newer (glibc 2.35) |
| Desktop app | macOS ARM64 | DMG plus signed `.app.tar.gz` updater archive |
| Desktop app | Linux x86_64 | `.deb` plus signed `.AppImage` |
| Desktop app | Windows x86_64 | Signed-for-update MSI with the pinned Wintun driver |
| `latest.json` | all three desktop platforms | Tauri updater manifest |
| `checksums-sha256.txt` | Linux x86_64 server bundle | A detached GPG signature is added only when a signing key is configured |

Release rules:

- Publication needs both server architectures and all three desktop builds. A partial release is not published.
- The updater manifest requires exactly one bundle and one signature for each of `darwin-aarch64`, `linux-x86_64` and `windows-x86_64`, and HTTPS download URLs. A missing, empty or duplicate pair stops the release.
- Updater signatures use the Tauri ed25519 key. They protect the update channel. They are not Apple notarization or Windows Authenticode, and those are not claimed.
- The desktop updater is active in a release build only when `QUICFUSCATE_DESKTOP_UPDATER_ACTIVE` is set at compile time. Self-built apps have no active updater.
- Developer features (test access, benchmarks, key export) must never reach a packaged build. Packaging also refuses a server binary that contains the key-export marker of the `wire-proof` feature.
- There is no released Windows or macOS server. The server TUN and routing path is Linux only.

### Security Baseline

| Area | Current rule |
|---|---|
| Packet protection | rustls owns the TLS 1.3 handshake, header protection and the standard 1-RTT keys. `stealth`, `Stealth MAX` and `dynamic` keep AES-128-GCM for the payload. `off` and `performance` move the authenticated payload to libaegis AEGIS-128L. `manual` follows `[crypto]`. |
| Peer verification | Always on in release builds. Debug builds can disable it, and they log a warning. |
| Client authentication | QKey token over the encrypted connection. Backoff, block and pending limits per source IP run before the registry lookup. A blocked client gets no hint about credential validity. |
| 0-RTT | Off by default. A server that enables it must keep `[anti_replay].enabled = true`. TUN traffic never uses 0-RTT. |
| Secrets in memory | QKey tokens and key material use zeroizing owners. Pool blocks are empty again when they return: exactly the part that was written is erased. Process and pool memory can be locked against swap. |
| Secrets on disk | QKey registry is an authenticated encrypted envelope when a key is configured. Missing, wrong or conflicting keys fail startup. Key files must not be group-writable or accessible to others. |
| Privileges | The Linux server does privileged setup first, then drops to `quicfuscate:quicfuscate` and sets no-new-privileges. `--no-drop-privileges` is for debugging only. |
| Configuration | Unknown keys and invalid values are rejected at every TOML boundary. Nothing is silently replaced by a default. |

Limits of the evidence: there is no formal verification and no external security audit. Tests and fuzzing cover regression and malformed input. Resistance against real censors and active probers is not proven end to end. Native Windows fault injection, SVE2, AVX-512 and Miri runs are not part of the regular proof.

### Threat Model

Assets: server TLS key, admin credentials and sessions, QKey registry and revocation state, desktop tunnel state and stored secrets, release signing keys.

| Boundary | Main threats | Controls |
|---|---|---|
| Public QUIC ingress | Floods, malformed packets, replay, token guessing, active probing | Stateless Retry, per-source rate limits, sustained-load admission, bounded parsers, auth backoff and block, strike register, probe detection and Reality fallback |
| Admin web API | Credential stuffing, session theft, CSRF, malformed config | Argon2id hashes, 5 login attempts per 60 seconds and key, `HttpOnly` and `SameSite=Strict` cookies, Origin check and CSRF token on writes, bounded headers, body, sessions and connections, full validation before a config write |
| Unix control socket | Local misuse | Mode `0600`, owner and identity checks, 8 KiB command limit, 5 second read deadline |
| Desktop IPC | Invalid tunnel or secret input | Typed validated commands, secrets in the OS keychain |
| Local files | Tampering, partial writes, permission drift | Atomic writes, explicit file modes, hash-chained audit log |
| Metrics ports | Information disclosure | No authentication exists. Restrict by bind address or firewall, see [Telemetry](#telemetry). |
| Update channel | Forged update | Signed bundles and an embedded public key |

Out of scope: an attacker with root on the server or client, global traffic correlation, and a hosting provider that can read process memory. A dedicated server IP stays attributable even when an outer hop is used.

Known residual risks: probe detection can raise false positives under extreme loss or jitter, and a wrong cover target produces an SNI and certificate mismatch because the list is not checked against real certificates.

### Deployment Hardening Guide

Server:

- Use the installer and its systemd unit. It limits capabilities, sets `NoNewPrivileges`, `ProtectSystem`, `ProtectHome`, `PrivateTmp` and `LimitMEMLOCK=infinity`.
- Bind the admin web server to loopback and put an HTTPS reverse proxy in front. Set `QUICFUSCATE_TRUST_PROXY` and `QUICFUSCATE_TRUSTED_PROXY_IPS` together. A malformed list disables forwarded identity completely.
- Never use the weak default admin login. The server refuses `admin`/`123` unless `QUICFUSCATE_ALLOW_WEAK_ADMIN_DEFAULTS` is set, which is only for tests.
- `--metrics-port` listens on all interfaces without authentication. Open it only behind a firewall.
- Keep `lock_memory` and `lock_blocks` on. Use `memory_lock_failure_policy = "fail-closed"` when an unlocked process is not acceptable. The Linux sample already does. The portable default is `best-effort` with degraded health.
- Encrypt the QKey registry with `QUICFUSCATE_QKEY_ENC_KEY_FILE`. Prefer the file form over the value form, because environment values are easier to leak.
- Write an audit log with `--audit-log <path>` and check it with `quicfuscate verify-audit-log <path>` before you archive or trust it.
- Allow only the QUIC UDP port and the ports you need. Leave client-to-client traffic off unless it is required.
- Back up the configuration, the QKey registry and its key separately and encrypted.

Desktop:

- Install only release builds that carry the updater signature, or build from source.
- Keep the kill switch on when a leak is worse than an outage. On macOS the pf anchor must be installed first, otherwise activation fails.

Incident steps: revoke the affected QKeys (active sessions close), change the admin password, rotate the registry key with the previous-key variables, restart, then check `quicfuscate_auth_failed_total` and the audit log.

## Build and Toolchain

### Rust Toolchain Policy

- `rust-toolchain.toml` and `config/tool-versions.env` select the floating `stable` channel for the core, the desktop host, the fuzz crate and release builds.
- There is no minimum supported Rust version. The manifests omit `rust-version` on purpose. Use a current stable compiler.
- No nightly toolchain is needed.
- Bun runs all JavaScript tooling and the frontends. Its version and the other tool versions are pinned in `config/tool-versions.env`.
- All builds use the lockfiles: `--locked` for Cargo and `--frozen-lockfile` for Bun.

### Supported Build Targets

| Target | Client | Server | State |
|---|---|---|---|
| Linux x86_64 and ARM64 | yes | yes | Released |
| macOS ARM64 | yes | no TUN routing | Desktop released |
| Windows x86_64 | yes, with `tun-windows` and Wintun | no TUN routing | Desktop released |
| macOS x86_64, other targets | not tested | no | May compile, not claimed |

CPU features are detected at run time. A Cargo feature must never select a CPU capability. The release profile uses `opt-level = 3`, thin LTO, one codegen unit and stripped symbols. Panics unwind on purpose: the admin workers and the DNS intercept workers catch a panic and keep the server alive.

### Cargo Feature Groups

Default: `client`, `server`, `rate_limiter`, `io_uring`.

| Group | Features | Effect |
|---|---|---|
| Role | `client`, `server` | `client` is a name only. `server` adds certificate generation and the MaxMind reader. |
| Runtime | `rate_limiter` | Per-source limits, load admission, GeoIP and blacklist |
| Runtime | `io_uring` | Linux ring I/O. The kernel is probed at run time and falls back. No effect elsewhere. |
| Platform | `tun-windows` | Native Wintun device |
| Certificates | `dev-certs` | Self-signed development certificates |
| Desktop IPC | `specta` | TypeScript type generation |
| Test access | `rust-tests`, `process-probes`, `engine-probe`, `benches`, `test-suite`, `masque-tests`, `tun-tests`, `simd-selfcheck` | Never ship |
| Key export | `wire-proof` | Writes TLS and payload keys for packet-capture proof. Never ship. |
| Experimental | `internal_avx10_preview`, `experimental` | Never ship |

ECH is always compiled in through the pure-Rust `qf-hpke` crate. No C crypto toolchain for ECH is needed.

### Building Binaries

```bash
# Client and server in one binary
cargo build --release --locked --bin quicfuscate

# Unix control client for the server admin socket
cargo build --release --locked --bin quicfuscate-ctl

# Admin web assets and Linux server bundle
bun scripts/qf.js package admin
bun scripts/qf.js package server --binary ./target/release/quicfuscate --assets ./assets/web-admin

# Desktop app, in apps/tauri/src-tauri
cargo tauri build -- --locked
```

Use a debug build (`cargo build`) for development. The probe binaries in `src/bin/` need explicit features, so a normal build skips them. All artifacts go to `target/` in the repository root, also for the desktop host. A profile-guided build needs Linux and root because it trains on real tunnel traffic (`bun scripts/qf.js release pgo`).

### Dependency Policy

- One policy, `deny.toml`, covers every Cargo lockfile, also the desktop host and the fuzz crate. Unknown registries and Git sources are denied, and so are yanked crates.
- Allowed licenses are permissive ones plus MPL-2.0 for the unmodified `hpke-rs` crates.
- Duplicate versions are denied in the root workspace, except for the listed splits that upstream forces.
- Prefer the standard library, then an existing dependency, then a new one. A new dependency needs a reason.
- libaegis is a normal dependency of `qf-crypto`. ring is the default crypto provider of rustls.
- Docker and Node are not part of the project.

### Panic and Invariant Rules

- Production code returns typed errors. It does not use `unwrap`, `expect`, `panic!`, `todo!` or `unimplemented!` for recoverable cases.
- A few compatibility wrappers without an error channel remain, for example the infallible `MemoryPool` constructors. Each has a narrow function-level lint exception and a fallible `try_` alternative where a caller can recover.
- Clippy runs with `-D warnings`. The stricter unwrap and expect lints are a review rule, no tool enforces them now.
- Module-wide `#![allow(...)]` for warnings, dead code or whole Clippy groups is rejected in product code.
- Two start-order rules are checked in source: memory locking comes before TLS key loading and before the first pool allocation.

### Workspace Seam Rules

- Leaf crates in `crates/` never depend on the root crate, on the client or server implementations, on a frontend or on Tauri. The dependency direction is root to leaf.
- One owner per contract. The root modules with the old names are re-exports, not second implementations. Change the leaf crate.
- A leaf that needs a root service gets it injected, for example the telemetry text exporter in `qf-metrics` or the pool refresh hook in `qf-telemetry`.
- Test hooks of a leaf sit behind its `rust-tests` feature. The root enables them only as dev-dependencies, so product builds do not expose them.
- The desktop host is a separate Cargo workspace with its own lockfile.
- The crate map is in `docs/MAP.md`.

## Developer Tooling

### Scripts Reference

All portable developer tooling has one entry point. It runs on Bun without `node_modules`:

```bash
bun scripts/qf.js help
```

| Group | Commands | Purpose |
|---|---|---|
| Rust | `test`, `lint` | affected packages and integration targets, named selections or a whole group, formatting and strict Clippy |
| Product | `test product`, `ui`, `e2e`, `parity`, `dev` | tests of the real server process, build of an interface, browser tests, pixel comparison of two interface builds, local UI and server in one foreground command |
| Checks | `check ...` | docs, paths, product source rules, dependencies, pinned versions, tooling types, frontend bundle size and the private task register |
| Measurement | `bench`, `fuzz` | named benchmarks against a baseline of the same host; all fuzz targets over seeds and generated inputs |
| Packages | `package ...` | admin web assets, server bundle, source archive, pinned Windows tunnel driver |
| Release | `release ...`, `tool install` | version agreement, signed updater manifest, profile-guided build, pinned release tools |
| Housekeeping | `clean` | frees disk space only when it is low and no build runs |

- Exit code 1 means a check failed, 2 means wrong usage.
- `test changed-library [BASE_SHA]` runs the library tests of the product, of every changed crate and of each crate that depends on one.
- `test integration <target>...` resolves the named targets from Cargo metadata. `test changed-integrations [BASE_SHA]` selects integrations alone. Shared inputs or missing Git history widen selection. Archives without Git require an explicit target or group. The workspace run adds the SIMD self-check under its own feature set.
- On a developer machine, heavy commands share one lock (`~/.cache/heavy-build.lock`). Ordinary work runs at reduced priority on macOS and Linux. Benchmark measurement keeps the lock and drops the build and harness limits. CI supplies its own limits.
- `QF_RESOURCE_USAGE=1` prints one JSON record on stderr per heavy child. Elapsed time is in milliseconds, user and system CPU time in microseconds. `maxRssNative` is Bun's native high-water mark for that child. It cannot establish simultaneous process-tree memory use.
- `QF_BINARY` makes product tests use an existing executable instead of building one.
- `bench <name> --plan` lists builds and measurement commands. Comparisons require matching host class, compiler, command, features and per-case workload. A missing baseline cannot pass. `--save-baseline` retains the previous file beside the new one under `benches/baselines/`.
- Criterion stores each run separately under `target/bench-results/<name>/run-*`. Other tooling output uses `scripts/out/`.
- Tests of the tooling itself: `bun test scripts/tooling`.

`bun scripts/qf.js measure <command>` runs any command and reports CPU time, elapsed time and the peak memory of its whole process tree. `QF_MEASURE=1` does the same for every `qf.js` command, as in the workflows. Memory is the sum of the resident memory. It is sampled twice per second for the first five seconds, then so rarely that sampling costs at most one percent of a core. The line names the processor, because hosted runners differ a lot in speed.

The browser tests of the interfaces use a host or server of their own that records every call. Rules without a browser have Rust tests beside the code, `bun scripts/qf.js test interface`.

The tunnel suite (`bun scripts/qf.js test tunnel`) runs real server and client processes in private network namespaces. It needs Linux and root and leaves no state on the host. Its programs have their own Cargo profile `tunnel`: all checks of a development build, lightly optimized, because the tests move a lot of data.

### Continuous Integration

| Workflow | Trigger | Content |
|---|---|---|
| `ci.yml` | push and pull request to `main` | tooling and docs checks on every push. Rust format, Clippy, the library tests of the product, of every changed crate and of what builds on it, and the affected integrations, and both interfaces with their browser tests, only when their inputs changed since the last green run |
| `full.yml` | manual, and before every release | all workspace tests with the io_uring suites, all-features lint and tests, a real Linux tunnel, Windows, browser tests of the release interfaces with their sizes, the admin interface on a real server, dependency and capture checks. On request, a job that a green run has already shown for the same inputs is left out, and so is what the push run of the same commit has shown. `-f lanes="windows"` runs single jobs, `-f tunnel="fec routes"` single tunnel tests. Before a release everything runs again with the programs as they ship. Everything that needs macOS runs in one job, only before a release or with the input `macos` |
| `clippy-matrix.yml` | manual | Clippy over feature combinations |
| `fuzz-scheduled.yml` | manual | all fuzz targets |
| `release.yml` | tag `v*`, manual | version and dependency checks, server bundles for x86_64 and ARM64, signed desktop bundles for macOS, Linux and Windows |
| Windows tunnel integration | manual | Authenticated Wintun tunnel |

GitHub publishes a release only for a `v*` tag, after all server and desktop jobs passed. The updater manifest needs a signed bundle for macOS ARM64, Linux x86_64 and Windows x86_64.

### TUN Factory Example

`examples/tun_factory_example.rs` registers an in-process TUN device. It shows the factory API and does not prove a platform backend.

```bash
cargo run --features tun-tests --example tun_factory_example
```

## Governance

### Owners of Truth

| Topic | Owner |
|---|---|
| Behavior | Source code. If a document disagrees, the source wins and the document is fixed. |
| Product documentation | `docs/DOCUMENTATION.md` |
| Crate map and wiring | `docs/MAP.md` |
| Configuration keys and defaults | `config/quicfuscate.toml` and the types in `crates/qf-engine-types` |
| Contribution rules | `docs/CONTRIBUTING.md` |
| Vulnerability reports and supported versions | `SECURITY.md` |
| Dependency rules | `deny.toml` |
| Tool versions | `config/tool-versions.env` |

### Decision Rules

- One topic has one owner. Do not copy content into a second document.
- Fail closed for security, configuration and firewall state. Report a failure, never hide it behind a default.
- A documented feature must exist in the code. State the proof level when a behavior is not proven end to end.
- Measure before you claim performance. Name platform, build and command.
- Remove old paths when a new one replaces them. No parallel versions.
- Keep secrets out of logs, metrics, documents and commits.
- Visible UI changes need an explicit request.
