#!/usr/bin/env bash
# Native macOS-to-Linux authenticated CONNECT-IP proof against the test host E2E
# endpoint. Mirrors the Windows wintun-tunnel-e2e.ps1 gate:
#   authenticated client -> kernel utun opens from server assignment ->
#   IPv4 + IPv6 echo through the tunnel -> graceful shutdown -> zero utun,
#   route, and pf-anchor residue.
#
# Required environment:
#   QF_MACOS_E2E_ENDPOINT  public address of the test server, host:port
#   QF_MACOS_E2E_QKEY      QKey minted on the test host E2E admin socket
#   QF_MACOS_E2E_CA        path to the test host E2E CA certificate (PEM)
# Optional:
#   QF_MACOS_E2E_BINARY    default target/debug/quicfuscate
#   QF_MACOS_E2E_TIMEOUT   readiness wait seconds, default 60
set -euo pipefail

ENDPOINT="${QF_MACOS_E2E_ENDPOINT:?set the address of the test server}"
ENDPOINT_HOST="${ENDPOINT%%:*}"
BINARY="${QF_MACOS_E2E_BINARY:-target/debug/quicfuscate}"
TIMEOUT="${QF_MACOS_E2E_TIMEOUT:-60}"
PF_ANCHOR="com.quicfuscate.killswitch"

fail() { echo "FAIL: $*" >&2; exit 1; }

[ "$(id -u)" = "0" ] || fail "root is required (utun, routes, pf anchor)"
[ -n "${QF_MACOS_E2E_QKEY:-}" ] || fail "QF_MACOS_E2E_QKEY is not set"
[ -n "${QF_MACOS_E2E_CA:-}" ] || fail "QF_MACOS_E2E_CA is not set"
[ -f "$QF_MACOS_E2E_CA" ] || fail "CA file missing: $QF_MACOS_E2E_CA"
[ -x "$BINARY" ] || fail "client binary missing: $BINARY (run: cargo build --bin quicfuscate)"

WORK_DIR="$(mktemp -d /tmp/qf-macos-e2e.XXXXXX)"
chmod 755 "$WORK_DIR"
CLIENT_PID=""

cleanup() {
  [ -n "$CLIENT_PID" ] && kill -TERM "$CLIENT_PID" 2>/dev/null || true
  [ -n "$CLIENT_PID" ] && wait "$CLIENT_PID" 2>/dev/null || true
}
trap cleanup EXIT

BASELINE_UTUNS="$(ifconfig -l | tr ' ' '\n' | grep -c '^utun' || true)"

QUICFUSCATE_MASQUE_TRACE=1 QUICFUSCATE_CLIENT_RECV_DIAGNOSTICS=1 "$BINARY" client \
  --remote "$ENDPOINT" \
  --url "https://$ENDPOINT_HOST/" \
  --qkey "$QF_MACOS_E2E_QKEY" \
  --ca-file "$QF_MACOS_E2E_CA" \
  --verify-peer \
  --no-utls \
  --disable-doh \
  --tun \
  --tun-name utun \
  --kill-switch \
  --heartbeat-timeout-ms 15000 \
  -v > "$WORK_DIR/client.log" 2>&1 &
CLIENT_PID=$!
chmod 644 "$WORK_DIR/client.log"

# The standalone client path logs nothing on TUN success — readiness is the
# interface itself: a new utun carrying the assigned 10.252.0.x address.
# NOTE: the probe must always exit 0 — under `set -o pipefail` a non-matching
# while-loop leaves status 1, which would abort the assignment via `set -e`.
find_tunnel_if() {
  local i
  for i in $(ifconfig -l | tr ' ' '\n' | grep '^utun'); do
    if ifconfig "$i" 2>/dev/null | grep -q 'inet 10\.252\.0\.'; then
      echo "$i"
      return 0
    fi
  done
  return 0
}
UTUN_IF=""
echo "INFO: waiting up to ${TIMEOUT}s for tunnel interface with 10.252.0.x ..."
for ((attempt = 0; attempt < TIMEOUT; attempt++)); do
  UTUN_IF="$(find_tunnel_if)"
  [ -n "$UTUN_IF" ] && break
  kill -0 "$CLIENT_PID" 2>/dev/null || break
  sleep 1
done
[ -n "$UTUN_IF" ] || { tail -30 "$WORK_DIR/client.log" >&2; fail "no utun with a 10.252.0.x address appeared"; }
echo "INFO: tunnel interface up: $UTUN_IF"

# Capture the utun boundary during the pings: requests prove the kernel
# handed frames to the client fd, replies prove the downlink write worked.
tcpdump -i "$UTUN_IF" -n -c 40 -w "$WORK_DIR/utun.pcap" \
  'icmp or icmp6' >/dev/null 2>&1 &
TCPDUMP_PID=$!

ping -c 5 -t 10 10.252.0.1 > "$WORK_DIR/ping4.log" 2>&1 \
  || { sleep 1; kill "$TCPDUMP_PID" 2>/dev/null; fail "IPv4 tunnel ping failed: $(tail -3 "$WORK_DIR/ping4.log")"; }
ping6 -c 5 fd00::1 > "$WORK_DIR/ping6.log" 2>&1 \
  || { sleep 1; kill "$TCPDUMP_PID" 2>/dev/null; fail "IPv6 tunnel ping failed: $(tail -3 "$WORK_DIR/ping6.log")"; }
sleep 1
kill "$TCPDUMP_PID" 2>/dev/null || true
echo "INFO: IPv4/IPv6 tunnel pings passed"

kill -TERM "$CLIENT_PID"
wait "$CLIENT_PID" 2>/dev/null || true
CLIENT_PID=""

sleep 2
if ifconfig -l | tr ' ' '\n' | grep -q "^$UTUN_IF$"; then
  fail "utun residue remains after graceful shutdown: $UTUN_IF"
fi
CURRENT_UTUNS="$(ifconfig -l | tr ' ' '\n' | grep -c '^utun' || true)"
[ "$CURRENT_UTUNS" = "$BASELINE_UTUNS" ] \
  || fail "utun count drifted: baseline=$BASELINE_UTUNS now=$CURRENT_UTUNS"
# The anchor *statement* lives in the main ruleset permanently; residue means
# rules still loaded inside the owned anchor, not the reference existing.
if [ -n "$(pfctl -a "$PF_ANCHOR" -sr 2>/dev/null)" ]; then
  fail "pf anchor residue remains after graceful shutdown: $PF_ANCHOR"
fi
if netstat -nr -f inet 2>/dev/null | grep -q "$UTUN_IF"; then
  fail "route residue remains after graceful shutdown on $UTUN_IF"
fi

echo "PASS: authenticated macOS utun tunnel carried bidirectional IPv4/IPv6 ICMP against the test host exit and left zero utun/route/pf residue"
