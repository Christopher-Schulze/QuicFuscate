// A network that lets the client reach a relay but not its server: one detour through the relay, and only for that reason.
import { expect, test } from "bun:test";
import { CIRCUIT_EXIT as EXIT, CIRCUIT_LINKS as LINKS, NO_RESOLVER, relayTo } from "../../tooling/circuit.js";
import { executable, SERVER_NAME } from "../../tooling/product.js";
import { PORT, qkeyParts, TUN, TUNNEL, withNetwork } from "../../tooling/netns.js";

const RELAY = `${LINKS[0].v4}.1`;
const SERVER = `${LINKS[1].v4}.2`;
const DETOUR = "retrying once via configured outer hop";

/**
 * The relay is also the router between client and server, so its firewall decides what the client reaches directly.
 * @param {import("../../tooling/netns.js").Network} net
 */
async function network(net) {
  const client = await net.addNode("client");
  const [relay, exit] = [await net.addNode("relay"), await net.addNode("exit")];
  await net.link(relay, client, LINKS[0]);
  await net.link(relay, exit, LINKS[1]);
  await net.defaultRoute(client, LINKS[0]);
  await net.defaultRoute(exit, LINKS[1]);
  await relay.run(["sysctl", "-qw", "net.ipv4.ip_forward=1"]);
  await relay.run(["nft", "add", "table", "inet", "censor"]);
  await relay.run(["nft", "add", "chain", "inet", "censor", "forward", "{ type filter hook forward priority 0 ; }"]);
  const gate = await net.startServer(relay, { listen: `${RELAY}:${PORT}`, tunnel: false, env: relayTo(LINKS[1]) });
  const vpn = await net.startServer(exit, { listen: `${SERVER}:${PORT}`, args: ["--vpn-dns", EXIT.v4] });
  const [own, hop] = [qkeyParts(await vpn.issueQKey()), qkeyParts(await gate.issueQKey())];
  /** @param {string} [name] that the certificate of the server must have @param {boolean} [killSwitch] @param {string} [resolver] stealth settings */
  const connect = (name = SERVER_NAME, killSwitch = true, resolver = NO_RESOLVER) => {
    const config = client.write(`${name}.toml`, `[engine]
mode = "client"

[interface]
type = "tun"
tun_name = "${TUN}"
dns_servers = ["${EXIT.v4}"]

[stealth]
${resolver}

[security]
kill_switch = ${killSwitch}

[connection]
remote = "${SERVER}:${PORT}"
sni = "${name}"
verify_peer = true
ca_file = "${net.path("ca.crt")}"
qkey_id = "${own.id}"
qkey_token = "${own.token}"
outer_hop = "masque"

[connection.outer_hop_relay]
label = "relay"
endpoint = "${RELAY}:${PORT}"
sni = "${SERVER_NAME}"
verify_peer = true
ca_file = "${net.path("ca.crt")}"
qkey_id = "${hop.id}"
qkey_token_ref = "env:QF_RELAY"
role = "relay"
`);
    const owned = client.start([executable(), "client", "--remote", `${SERVER}:${PORT}`, "--config", config], { QF_RELAY: hop.token });
    net.products.push({ node: client, role: "client", process: owned });
    return owned;
  };
  /** @param {string} verdict for direct UDP to the server */
  const censor = async (verdict) => {
    await relay.run(["nft", "flush", "chain", "inet", "censor", "forward"]);
    if (verdict !== "accept") await relay.run(["nft", "add", "rule", "inet", "censor", "forward", "ip", "daddr", SERVER, "udp", "dport", String(PORT), ...verdict.split(" ")]);
  };
  return { client, exit, gate, vpn, connect, censor };
}

test("blocked UDP takes one detour that carries traffic both ways, an open path takes none", () => withNetwork(async (net) => {
  const { client, exit, gate, vpn, connect, censor } = await network(net);
  const before = await client.hostState();
  await exit.serve([EXIT.v4], "192.0.2.53");
  // With a kill switch the key of the relay must be looked up before it closes, for at most 4 s. One case has a silent
  // resolver to prove that limit. Without a kill switch a path that is open costs nothing extra.
  const silent = "enable_doh = false";
  for (const [verdict, killSwitch, detours, limit, resolver] of /** @type {[string, boolean, number, number, string?][]} */ ([["accept", false, 0, 3, silent], ["accept", true, 0, 7, silent], ["reject", true, 1, 5], ["drop", false, 1, 16], ["drop", true, 1, 16]])) {
    await censor(verdict);
    const started = performance.now();
    const owned = connect(SERVER_NAME, killSwitch, resolver);
    await net.tunnelReady(client, [`${TUNNEL.v4}.2/24`, `${TUNNEL.v6}:2/64`], [EXIT.v4], [owned, gate.process, vpn.process], 40_000);
    const seconds = (performance.now() - started) / 1000;
    console.log(`${verdict}, kill switch ${killSwitch}: connected after ${seconds.toFixed(1)} s`);
    expect(seconds).toBeLessThan(limit);
    expect(owned.output.split(DETOUR).length - 1).toBe(detours);

    const link = await client.capture(client.device, `src host ${LINKS[0].v4}.2`);
    expect((await client.ping(EXIT.v4, 10)).loss).toBe(0);
    expect((await exit.ping(`${TUNNEL.v4}.2`)).loss).toBe(0);
    await client.tcp(EXIT.v4, 300_000, 40_000);
    expect(await client.dns(EXIT.v4)).toEqual({ rcode: 0, address: "192.0.2.53" });
    const packets = await link.stop();
    expect(packets.length).toBeGreaterThan(0);
    // Everything goes to the one endpoint in use, neither to the other one nor outside of the tunnel.
    const endpoint = detours ? RELAY : SERVER;
    expect(packets.filter(({ protocol, destination, destinationPort }) => protocol !== 17 || destination !== endpoint || destinationPort !== PORT)).toEqual([]);

    await owned.stop();
    expect(await client.hasTunnel()).toBe(false);
    expect(await client.hostState()).toEqual(before);
  }
}), 200_000);

test("a server that answers is never avoided, and a relay that fails ends the attempt", () => withNetwork(async (net) => {
  const { client, gate, connect, censor } = await network(net);
  const before = await client.hostState();
  const wrongName = connect("other.example");
  expect(await wrongName.waitForExit(20_000)).not.toBe(0);
  expect(wrongName.output).toMatch(/certificate/i);
  expect(wrongName.output).not.toContain(DETOUR);
  expect(gate.process.output).not.toContain("New client connected");
  expect(await client.hostState()).toEqual(before);

  await censor("reject");
  await gate.stop();
  const alone = connect();
  expect(await alone.waitForExit(40_000)).not.toBe(0);
  expect(alone.output.split(DETOUR).length - 1).toBe(1);
  expect(alone.output).toContain("No answer from the server");
  expect(await client.hostState()).toEqual(before);
}), 120_000);

test("a server without a route is reached through the relay, one that falls silent after the handshake is not", () => withNetwork(async (net) => {
  const { client, exit, gate, vpn, connect, censor } = await network(net);
  await exit.serve([EXIT.v4], "192.0.2.53");
  for (const kind of ["unreachable", "blackhole", "prohibit"]) {
    await client.run(["ip", "route", "add", kind, SERVER]);
    const before = await client.hostState();
    const owned = connect(SERVER_NAME, false);
    await net.tunnelReady(client, [`${TUNNEL.v4}.2/24`, `${TUNNEL.v6}:2/64`], [EXIT.v4], [owned, gate.process, vpn.process], 40_000);
    expect(owned.output.split(DETOUR).length - 1).toBe(1);
    expect((await client.ping(EXIT.v4, 5)).loss).toBe(0);
    await owned.stop();
    expect(await client.hostState()).toEqual(before);
    await client.run(["ip", "route", "del", kind, SERVER]);
  }

  // Enough for the handshake, too little for an address. The server has answered, so another way would not help.
  await censor("accept");
  const gateBefore = gate.process.output.split("New client connected").length;
  await exit.run(["nft", "add", "table", "inet", "silence"]);
  await exit.run(["nft", "add", "chain", "inet", "silence", "output", "{ type filter hook output priority 0 ; }"]);
  await exit.run(["nft", "add", "rule", "inet", "silence", "output", "udp", "sport", String(PORT), "quota", "over", "4600", "bytes", "counter", "drop"]);
  const before = await client.hostState();
  const silent = connect();
  expect(await silent.waitForExit(40_000)).not.toBe(0);
  expect(silent.output).toContain("timed out waiting for authenticated server assignment");
  expect(silent.output).not.toContain("No answer from the server");
  expect(silent.output).not.toContain(DETOUR);
  expect(gate.process.output.split("New client connected").length).toBe(gateBefore);
  expect(await client.hostState()).toEqual(before);
}), 200_000);
