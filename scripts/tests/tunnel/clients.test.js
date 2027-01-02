// Several clients on one server: address ownership, isolation, group traffic, optional direct traffic and per-client limits.
import { expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { PORT, SERVER_ADDRESS, TUN, TUNNEL, withNetwork } from "../../tooling/netns.js";
import { waitFor } from "../../tooling/product.js";
/** @typedef {import("../../tooling/netns.js").Network} Network */
/** @typedef {import("../../tooling/netns.js").Packet} Packet */

/** @param {number} host */
const v4 = (host) => `${TUNNEL.v4}.${host}`;
/** @param {number} host */
const v6 = (host) => `${TUNNEL.v6}:${host}`;
const [ECHO4, ECHO6] = [8, 128];
/** Echo requests, optionally of one sender. @param {Packet[]} packets @param {string} destination @param {string} [source] */
const requests = (packets, destination, source) => packets.filter((packet) =>
  packet.destination === destination && (!source || packet.source === source) && packet.payload[0] === (packet.version === 4 ? ECHO4 : ECHO6));
const ICMP = "icmp or icmp6";

/** Three connected clients. Their tunnel addresses are hosts 2, 3 and 4. @param {Network} net @param {string[]} args of the server */
async function threeClients(net, args) {
  const nodes = await net.standard(3);
  const vpn = await net.startServer(nodes.server, { args });
  for (const [index, client] of nodes.clients.entries()) await net.connect(vpn, client, { host: index + 2 });
  return { ...nodes, vpn };
}

test("clients own their addresses, share group traffic and stay isolated by default", () => withNetwork(async (net) => {
  const { server, clients, vpn } = await threeClients(net, []);
  const [first, second, third] = clients;
  const losses = await Promise.all(clients.flatMap((client) => [v4(1), v6(1)].map(async (host) => (await client.ping(host)).loss)));
  expect(losses).toEqual([0, 0, 0, 0, 0, 0]);

  // Only the owner of an address receives traffic for it. The group traffic below proves that every capture was live.
  const captures = await Promise.all(clients.map((client) => client.capture(TUN, ICMP)));
  const inside = await server.capture(TUN, ICMP);
  expect(await server.reaches(v4(2), ["-I", TUN])).toBe(true);
  for (const host of [v4(3), v6(3)]) expect(await first.reaches(host, ["-I", TUN])).toBe(false);

  // A borrowed source address is dropped before the server's own network stack.
  await first.run(["ip", "address", "add", `${v4(99)}/32`, "dev", TUN]);
  await first.run(["ip", "-6", "address", "add", `${v6(99)}/128`, "dev", TUN, "nodad"]);
  expect(await first.reaches(v4(1), ["-I", v4(99)])).toBe(false);
  expect(await first.reaches(v6(1), ["-I", v6(99)])).toBe(false);
  await first.run(["ip", "address", "del", `${v4(99)}/32`, "dev", TUN]);
  await first.run(["ip", "-6", "address", "del", `${v6(99)}/128`, "dev", TUN]);

  // Group traffic of one client reaches the others.
  await server.run(["ip", "route", "replace", "224.0.0.0/4", "dev", TUN]);
  await first.reaches(v4(255), ["-b", "-I", v4(2)]);
  await first.reaches("224.0.0.1", ["-I", v4(2)]);
  await first.reaches(`ff02::1%${TUN}`, ["-I", v6(2)]);
  for (const [index, client] of [second, third].entries()) {
    await captures[index + 1].until(`group traffic on ${client.name}`, (packets) =>
      [v4(255), "224.0.0.1", "ff02::1"].every((group) => requests(packets, group, group === "ff02::1" ? v6(2) : v4(2)).length > 0));
  }

  const [, atSecond, atThird] = await Promise.all(captures.map((capture) => capture.stop()));
  for (const packets of [atSecond, atThird]) for (const host of [v4(2), v4(3), v6(3)]) expect(requests(packets, host)).toEqual([]);
  const atServer = await inside.stop();
  expect(requests(atServer, v4(2)).length).toBeGreaterThan(0);
  expect(atServer.filter(({ source }) => source === v4(99) || source === v6(99))).toEqual([]);

  await server.serve([v4(1), v6(1)]);
  await Promise.all(clients.map((client) => client.tcp(v6(1), 200_000)));
  const metrics = await vpn.metrics();
  const uncounted = ["broadcast", "multicast", "fanout", "unicast", "drop_spoofed", "drop_inter_client"].filter((outcome) => !metrics.get(`quicfuscate_routing_packets_total{outcome="${outcome}"}`));
  expect(uncounted).toEqual([]);
  for (const unit of ["packets", "bytes"]) expect(metrics.get(`quicfuscate_tun_downlink_backpressure_pending_${unit}`)).toBe(0);
  expect(metrics.get("quicfuscate_rate_limited_total")).toBe(0);
}));

test("direct traffic between clients works once the operator allows it", () => withNetwork(async (net) => {
  const { clients } = await threeClients(net, ["--allow-client-to-client"]);
  for (const host of [v4(3), v6(3)]) expect((await clients[0].ping(host)).loss).toBe(0);
}));

test("the operator limits the rate and the daily volume of one client", () => withNetwork(async (net) => {
  const password = `Test_${randomBytes(12).toString("hex")}`;
  mkdirSync(net.path("web"));
  writeFileSync(net.path("web/index.html"), "<html>admin fixture</html>");
  const { server, clients, vpn } = await threeClients(net, ["--admin-web", "127.0.0.1:9000", "--admin-web-root", net.path("web"), "--admin-web-user", "test-admin", "--admin-web-password", password]);
  await server.serve([v4(1)]);
  /** @param {{ rate?: number, burst?: number, daily?: number }} limits in bytes */
  const limit = async ({ rate = 0, burst = 0, daily = 0 }) => {
    const policy = { rate_bytes_per_second: rate, burst_bytes: burst, daily_quota_bytes: daily, monthly_quota_bytes: 0, weight: 1 };
    const path = `/api/clients/${v4(2)}`;
    const data = await server.probe("admin", { origin: "http://127.0.0.1:9000", password, calls: [[`${path}/bandwidth`, policy], [`${path}/quota/reset`, {}], [`${path}/bandwidth`]] });
    expect(data.bandwidth.policy).toEqual(policy);
  };
  const [size, header] = [300, 28];
  /** Four seconds at four times the later limit. @param {import("../../tooling/netns.js").Node} client */
  const measure = async (client) => {
    const { received, seconds } = await client.udp(v4(1), { count: 2000, size });
    return { bytes: received * (size + header), rate: (received * (size + header)) / seconds };
  };

  expect((await measure(clients[0])).bytes).toBeGreaterThan(0.95 * 2000 * (size + header));
  await limit({ rate: 40_000, burst: 8000 });
  const [limited, free] = await Promise.all([measure(clients[0]), measure(clients[1])]);
  expect(limited.rate).toBeLessThan(1.15 * 40_000);
  expect(limited.rate).toBeGreaterThan(0.5 * 40_000);
  // Another client keeps its full rate.
  expect(free.bytes).toBeGreaterThan(0.95 * 2000 * (size + header));

  await limit({ daily: 100_000 });
  const { bytes } = await measure(clients[0]);
  expect(bytes).toBeLessThanOrEqual(100_000);
  expect(bytes).toBeGreaterThan(20_000);
  const denials = [...(await vpn.metrics())].filter(([series]) => series.startsWith("quicfuscate_bandwidth_denials_total{") && series.includes('outcome="daily_quota_exceeded"'));
  expect(denials.reduce((sum, [, count]) => sum + count, 0)).toBeGreaterThan(0);
}));

// The alarm once dropped the end of every handshake, so a flood kept all clients out.
test("a client still gets in while strangers flood the server", () => withNetwork(async (net) => {
  const { server, clients: [client, stranger] } = await net.standard(2);
  const vpn = await net.startServer(server, { env: { QUICFUSCATE_DDOS_ACTIVATION_WINDOW_MS: "1000", QUICFUSCATE_DDOS_SAMPLE_INTERVAL_MS: "500" } });
  const flood = stranger.start([process.execPath, stranger.write("flood.mjs", `const socket = await Bun.udpSocket({ connect: { hostname: "${SERVER_ADDRESS}", port: ${PORT} } });
for (;;) { for (let n = 0; n < 5; n += 1) socket.send(crypto.getRandomValues(new Uint8Array(1200))); await Bun.sleep(5); }`)]);
  const metric = async (/** @type {string} */ name) => (await vpn.metrics()).get(name) ?? 0;
  await waitFor("the alarm", async () => await metric("quicfuscate_ddos_active") === 1, { timeout: 15_000, needs: [vpn.process, flood] });
  await net.connect(vpn, client);
  expect(await metric("quicfuscate_ddos_active")).toBe(1);
  expect(await metric('quicfuscate_ddos_retry_total{outcome="validated"}')).toBeGreaterThan(0);
  expect((await client.ping(`${TUNNEL.v4}.1`, 20)).loss).toBeLessThan(0.1);
  await flood.stop();
}));
