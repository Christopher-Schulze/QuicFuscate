// The tunnel itself: both address families, routing to the internet, recovery after a killed server and clean removal.
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { executable, waitFor } from "../../tooling/product.js";
import { INTERNET, SERVER_ADDRESS, TUN, TUNNEL, withNetwork } from "../../tooling/netns.js";

/** Name of the routing record: the device name in hexadecimal. */
const RECORD = `${Buffer.from(TUN).toString("hex")}.json`;

test("carries IPv4 and IPv6 after a server crash and leaves nothing behind", () => withNetwork(async (net) => {
  const { server, client, internet } = await net.standard();
  const crashed = await net.startServer(server);
  expect(server.routingRecords().sort()).toEqual([RECORD, "firewall-owner.json"].sort());
  expect(JSON.parse(readFileSync(server.path(`run/quicfuscate/routing/${RECORD}`), "utf8")).firewall_backend).toBe("nftables");
  crashed.process.killTree();
  await crashed.process.exited;
  expect(server.routingRecords()).toContain(RECORD);

  // The restarted server takes over the records and rules of the dead one.
  const vpn = await net.startServer(server);
  const connection = await net.connect(vpn, client);
  for (const { process: owned } of [vpn, connection]) expect(owned.output).toContain("TLS handshake complete");
  expect((await server.tunnelAddresses()).sort()).toEqual([`${TUNNEL.v4}.1/24`, `${TUNNEL.v6}:1/64`]);
  expect(await server.forwarding()).toBe("1,1");

  for (const [node, host] of /** @type {const} */ ([[client, 1], [server, 2]])) {
    for (const address of [`${TUNNEL.v4}.${host}`, `${TUNNEL.v6}:${host}`]) expect(await node.ping(address)).toMatchObject({ sent: 5, received: 5, loss: 0 });
  }
  await server.serve([`${TUNNEL.v4}.1`, `${TUNNEL.v6}:1`]);
  expect((await client.tcp(`${TUNNEL.v4}.1`, 200_000)).peer).toBe(`${TUNNEL.v4}.2`);
  expect((await client.tcp(`${TUNNEL.v6}:1`, 200_000)).peer).toBe(`${TUNNEL.v6}:2`);
  expect(await client.udp(`${TUNNEL.v4}.1`, { count: 200 })).toMatchObject({ received: 200, corrupted: 0, duplicates: 0 });

  // The internet sees the server, never the client.
  await internet.serve([`${INTERNET.v4}.1`, `${INTERNET.v6}:1`]);
  expect((await client.tcp(`${INTERNET.v4}.1`, 4096)).peer).toBe(`${INTERNET.v4}.2`);
  expect((await client.tcp(`${INTERNET.v6}:1`, 4096)).peer).toBe(`${INTERNET.v6}:2`);

  await connection.stop();
  await vpn.stop();
  for (const node of [client, server]) expect(await node.hasTunnel()).toBe(false);
  expect(server.routingRecords()).toEqual([]);
  expect(await server.rules("quicfuscate_rt")).toBe("");
  expect(await server.forwarding()).toBe("0,0");
}));

test("a second server cannot take over the firewall, and maintenance removes what a dead one left", () => withNetwork(async (net) => {
  const { server } = await net.standard();
  await server.run(["nft", "add", "table", "inet", "foreign"]);
  await server.run(["nft", "add", "chain", "inet", "foreign", "kept"]);
  const vpn = await net.startServer(server);
  const rules = await server.rules("quicfuscate_rt");
  expect(rules).toContain("masquerade");

  const refusal = await server.refused([...net.serverArguments(`${SERVER_ADDRESS}:4434`, "qtun1", "10.93.0"), "--qkey-store", server.path("second.json")]);
  expect(refusal).toMatch(/cross-TUN|one server firewall owner/);
  expect(vpn.process.ended).toBe(false);
  expect(await server.succeeds(["ip", "link", "show", "dev", "qtun1"])).toBe(false);
  expect(server.routingRecords()).toHaveLength(2);
  expect(await server.rules("quicfuscate_rt")).toBe(rules);

  vpn.process.killTree();
  await vpn.process.exited;
  const maintenance = server.start([executable(), "server", "--cleanup-firewall"]);
  expect(await maintenance.waitForExit()).toBe(0);
  expect(await server.rules("quicfuscate_rt")).toBe("");
  expect(server.routingRecords()).toEqual([]);
  await waitFor("restored forwarding", async () => (await server.forwarding()) === "0,0", { timeout: 2000 });
  const tables = (await server.run(["nft", "list", "tables"])).output;
  expect(tables).toContain("table inet foreign");
  expect(tables).not.toContain("quicfuscate");
}));

// Servers with more than one core split their clients over several receive sockets by default.
test("a server with several receive shards carries both directions", () => withNetwork(async (net) => {
  const { server, client, vpn } = await net.tunnel({ server: { env: { QUICFUSCATE_RX_SHARDS: "3" } } });
  expect(vpn.process.output).toContain("server RX sharding active: 3 dataplane shards");
  const [serverTunnel, clientTunnel] = [`${TUNNEL.v4}.1`, `${TUNNEL.v4}.2`];
  await server.serve([serverTunnel]);
  await client.serve([clientTunnel]);
  await client.tcp(serverTunnel, 5_000_000, 30_000);
  await server.tcp(clientTunnel, 5_000_000, 30_000);
  expect((await client.udp(serverTunnel, { count: 500, rate: 500, size: 1000 })).loss).toBeLessThan(0.02);
  expect((await client.ping(serverTunnel, 20)).medianMs).toBeLessThan(20);
}));
