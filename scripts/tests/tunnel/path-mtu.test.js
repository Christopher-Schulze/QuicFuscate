// Packets that do not fit: error messages to the sender, discovery of the link size and recovery when the link shrinks.
import { expect, test } from "bun:test";
import { waitFor } from "../../tooling/product.js";
import { clientSubnet, INTERNET, TUN, TUNNEL, withNetwork } from "../../tooling/netns.js";
/** @typedef {import("../../tooling/netns.js").Packet} Packet */

const LINK = clientSubnet(1);
const MINIMUM = 1280;
/** Largest UDP payload on an Ethernet link. */
const ETHERNET = 1472;

/** Size discovery with short intervals up to this UDP payload. @param {number} payload */
const discovery = (payload) => `[transport]
mtu = ${payload}
max_udp_payload = ${payload}
disable_pmtud = false
pmtu_min_mtu = ${MINIMUM}
pmtu_max_mtu = ${payload}
pmtu_probe_interval_ms = 1000
pmtu_black_hole_timeout_ms = 2000
`;

/** @param {import("../../tooling/netns.js").Network} net @param {number} payload */
async function tunnelWith(net, payload) {
  const nodes = await net.standard();
  const config = discovery(payload);
  const vpn = await net.startServer(nodes.server, { args: ["--config", nodes.server.write("mtu.toml", config), "--tun-mtu", String(MINIMUM)] });
  const connection = await net.connect(vpn, nodes.client, { args: ["--config", nodes.client.write("mtu.toml", config)] });
  return { ...nodes, vpn, connection };
}

/** Destinations of "too big" messages that name the tunnel size. @param {Packet[]} packets */
const tooBig = (packets) => packets.filter(({ version, protocol, payload }) => (version === 4
  ? protocol === 1 && payload[0] === 3 && payload[1] === 4 && payload.readUInt16BE(6) === MINIMUM
  : protocol === 58 && payload[0] === 2 && payload.readUInt32BE(4) === MINIMUM));
/** @param {Packet[]} packets @param {string} destination @param {number} count */
const answered = (packets, destination, count) => tooBig(packets).filter((packet) => packet.destination === destination).length >= count;
/** How often a peer confirmed the full link. @param {import("../../tooling/product.js").OwnedProcess} peer */
const confirmed = (peer) => peer.output.match(new RegExp(`DPLPMTUD confirmed path MTU: \\d+B -> ${ETHERNET}B`, "g"))?.length ?? 0;
/** One echo request of this size. The answer does not matter. @param {import("../../tooling/netns.js").Node} node @param {string} host @param {number} size @param {string[]} options */
const oversized = (node, host, size, ...options) => node.reaches(host, ["-s", String(size), ...options]);

test("a link of minimum size still carries full tunnel packets", () => withNetwork(async (net) => {
  const { client, vpn, connection } = await tunnelWith(net, MINIMUM);
  expect((await client.ping(`${TUNNEL.v6}:1`, 3, ["-s", "1200"])).loss).toBe(0);
  await waitFor("reliable carrier in both directions", () =>
    connection.process.output.includes("framed H3 tunnel uplink active") && vpn.process.output.includes("framed H3 tunnel downlink active"));
}));

test("reports oversized and expired packets to their senders", () => withNetwork(async (net) => {
  const { client, server, vpn, connection } = await tunnelWith(net, ETHERNET);
  for (const { process: peer } of [connection, vpn]) await waitFor("full link size", () => confirmed(peer) > 0, { needs: [peer] });
  /** @param {string} outcome */
  const counted = async (outcome) => (await vpn.metrics()).get(`quicfuscate_routing_packets_total{outcome="${outcome}"}`) ?? 0;

  // The client's own device lets these packets pass and each still fits one datagram, so only the server can object.
  await client.run(["ip", "link", "set", "dev", TUN, "mtu", "1500"]);
  await client.run(["ip", "route", "add", `${INTERNET.v4}.0/24`, "dev", TUN]);
  await client.run(["ip", "-6", "route", "add", `${INTERNET.v6}:/64`, "dev", TUN]);
  const atClient = await client.capture(TUN, "icmp or icmp6");
  const before = await counted("packet_too_big");
  // Separate destinations, because the first answer makes the kernel fragment later packets to the same one.
  await oversized(client, `${INTERNET.v4}.11`, 1300, "-M", "do");
  await oversized(client, `${INTERNET.v4}.12`, 1300, "-M", "dont");
  await oversized(client, `${INTERNET.v6}:11`, 1280);
  await atClient.until("size errors for the client", (packets) => answered(packets, `${TUNNEL.v4}.2`, 2) && answered(packets, `${TUNNEL.v6}:2`, 1));
  expect(await counted("packet_too_big")).toBeGreaterThanOrEqual(before + 3);
  expect(await counted("icmpv6")).toBeGreaterThan(0);

  // An expired packet is answered by the server and quoted exactly.
  const target = `${INTERNET.v4}.13`;
  await client.reaches(target, ["-t", "1"]);
  /** @param {Packet} packet */
  const expired = ({ protocol, payload, source }) => protocol === 1 && payload[0] === 11 && payload[1] === 0 && source === `${TUNNEL.v4}.1`;
  await atClient.until("time exceeded", (packets) => packets.some(expired));
  const packets = await atClient.stop();
  const request = packets.find(({ destination, ttl }) => destination === target && ttl === 1);
  const answer = packets.find(expired);
  // Default persona of the server.
  expect(answer).toMatchObject({ destination: `${TUNNEL.v4}.2`, ttl: 128, headerValid: true, payloadValid: true });
  expect(answer?.payload.subarray(8).toString("hex")).toBe(/** @type {Packet} */ (request).bytes.subarray(0, 28).toString("hex"));
  expect(await counted("time_exceeded")).toBeGreaterThan(0);
  await client.run(["ip", "link", "set", "dev", TUN, "mtu", String(MINIMUM)]);

  // The same boundary for traffic towards the client, from addresses that do not belong to the tunnel.
  const [origin4, origin6] = ["192.0.2.1", "2001:db8:ffff::1"];
  await server.run(["ip", "address", "add", `${origin4}/32`, "dev", "lo"]);
  await server.run(["ip", "-6", "address", "add", `${origin6}/128`, "dev", "lo"]);
  await server.run(["ip", "link", "set", "dev", TUN, "mtu", "1500"]);
  const atServer = await server.capture(TUN, "icmp or icmp6");
  await oversized(server, `${TUNNEL.v4}.2`, 1350, "-M", "do", "-I", origin4);
  await oversized(server, `${TUNNEL.v6}:2`, 1320, "-I", origin6);
  await atServer.until("size errors for the sender", (seen) => answered(seen, origin4, 1) && answered(seen, origin6, 1));
  await atServer.stop();
}));

test("uses the full link and survives when it shrinks", () => withNetwork(async (net) => {
  const { client, server, vpn, connection } = await tunnelWith(net, ETHERNET);
  for (const { process: peer } of [connection, vpn]) await waitFor("full link size", () => confirmed(peer) > 0, { needs: [peer] });
  // Large datagrams of the client vanish without an error. The transfer has to notice, continue and return to the full size.
  await server.serve([`${TUNNEL.v6}:1`]);
  const confirmations = confirmed(connection.process);
  await server.run(["nft", "add", "table", "inet", "narrow"]);
  await server.run(["nft", "add", "chain", "inet", "narrow", "link", "{ type filter hook prerouting priority -300 ; }"]);
  await server.run(["nft", "add", "rule", "inet", "narrow", "link", "ip", "saddr", `${LINK.v4}.2`, "meta", "length", "gt", String(MINIMUM + 28), "drop"]);
  await client.tcp(`${TUNNEL.v6}:1`, 1_000_000);
  expect(connection.process.output).toContain(`DPLPMTUD black hole detected: path MTU ${ETHERNET}B -> ${MINIMUM}B`);
  await server.run(["nft", "delete", "table", "inet", "narrow"]);
  await waitFor("full link size again", () => confirmed(connection.process) > confirmations, { timeout: 30_000, needs: [connection.process] });
  await client.tcp(`${TUNNEL.v6}:1`, 1_000_000);
}));
