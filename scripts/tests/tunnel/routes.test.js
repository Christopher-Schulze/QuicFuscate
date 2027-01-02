// Connected means that all traffic uses the tunnel, and every way to end the client leaves its host as it was.
import { expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync } from "node:fs";
import { executable, waitFor } from "../../tooling/product.js";
import { clientSubnet, INTERNET, outsideTunnel, PORT, SERVER_ADDRESS, TUN, TUNNEL, withNetwork } from "../../tooling/netns.js";
/** @typedef {import("../../tooling/netns.js").Node} Node */
/** @typedef {import("../../tooling/netns.js").Packet} Packet */

const OUTSIDE = { v4: `${INTERNET.v4}.1`, v6: `${INTERNET.v6}:1` };
const GATEWAY = `${clientSubnet(1).v4}.1`;
/** Replaces one command of the client, found first in its search path. @param {Node} node @param {string} name @param {string} before statements that run ahead of the real command */
function intercept(node, name, before) {
  const real = Bun.which(name, { PATH: "/usr/sbin:/sbin:/usr/bin:/bin" });
  mkdirSync(node.path("bin"));
  chmodSync(node.write(`bin/${name}`, `#!${process.execPath}
import { existsSync, writeFileSync } from "node:fs";
const command = process.argv.slice(2);
${before}
process.exit(Bun.spawnSync([${JSON.stringify(real)}, ...command], { stdio: ["inherit", "inherit", "inherit"] }).exitCode);
`), 0o755);
  return { PATH: `${node.path("bin")}:/usr/sbin:/sbin:/usr/bin:/bin` };
}
/** Both address families of an outside host appear in a capture. @param {Packet[]} packets */
const reachesOutside = (packets) => Object.values(OUTSIDE).every((address) => packets.some(({ destination }) => destination === address));
/** @param {Node} client */
const pingOutside = (client) => Promise.all(Object.values(OUTSIDE).map((address) => client.reaches(address)));

test.each([{ mode: "without", args: [] }, { mode: "with", args: ["--kill-switch"] }])("IPv4, IPv6 and DNS to an outside host use only the tunnel $mode kill switch", ({ args }) => withNetwork(async (net) => {
  const { server, client, internet } = await net.standard();
  await internet.serve(Object.values(OUTSIDE), "192.0.2.53");
  // Without a tunnel the same traffic leaves on the link, so a leak could not go unnoticed.
  const open = await client.capture(client.device, "ip or ip6");
  await pingOutside(client);
  await open.until("open traffic", reachesOutside);
  await open.stop();
  const before = await client.hostState();

  const vpn = await net.startServer(server, { args: ["--vpn-dns", OUTSIDE.v4] });
  const connection = await net.connect(vpn, client, { args: [...args] });
  const [link, inside] = [await client.capture(client.device, "ip or ip6"), await client.capture(TUN, "ip or ip6")];
  // The outside host sees the server.
  expect((await client.tcp(OUTSIDE.v4, 100_000)).peer).toBe(`${INTERNET.v4}.2`);
  expect((await client.tcp(OUTSIDE.v6, 100_000)).peer).toBe(`${INTERNET.v6}:2`);
  expect(await client.resolver()).toBe(OUTSIDE.v4);
  expect(await client.dns(OUTSIDE.v4)).toEqual({ rcode: 0, address: "192.0.2.53" });
  const carried = await inside.stop();
  expect(reachesOutside(carried)).toBe(true);
  expect(carried.some(({ destination, destinationPort }) => destination === OUTSIDE.v4 && destinationPort === 53)).toBe(true);
  const packets = await link.stop();
  expect(packets.length).toBeGreaterThan(0);
  expect(outsideTunnel(packets)).toEqual([]);

  await connection.stop();
  expect(await client.hostState()).toEqual(before);
}));

test.each(["restart", "cleanup"])("a killed client leaves nothing behind after %s", (recovery) => withNetwork(async (net) => {
  const { server, client } = await net.standard();
  const before = await client.hostState();
  const vpn = await net.startServer(server);
  const { process: killed } = await net.connect(vpn, client);
  killed.killTree();
  await killed.exited;
  const crashed = await client.hostState();
  // The kernel removes the routes of the tunnel device, but not the one to the server.
  expect(crashed.ipv4).toContain(`${SERVER_ADDRESS} via ${GATEWAY} `);
  expect(crashed.dns).not.toBe(before.dns);

  if (recovery === "restart") {
    // The server still holds the first address for the lost session.
    await (await net.connect(vpn, client, { host: 3 })).stop();
  } else {
    const cleanup = client.start([executable(), "client", "--remote", `${SERVER_ADDRESS}:${PORT}`, "--cleanup-firewall"]);
    expect(await cleanup.waitForExit()).toBe(0);
  }
  expect(await client.hostState()).toEqual(before);
}));

test("a termination request while the routes are being installed removes them again", () => withNetwork(async (net) => {
  const { server, client } = await net.standard();
  const before = await client.hostState();
  const vpn = await net.startServer(server);
  const [reached, resume] = [client.path("reached"), client.path("resume")];
  // Holds the client after its first tunnel route until the request has arrived.
  const env = intercept(client, "ip", `if (command.includes("add") && command.includes("128.0.0.0/1")) {
  writeFileSync(${JSON.stringify(reached)}, "");
  for (let waited = 0; waited < 10_000 && !existsSync(${JSON.stringify(resume)}); waited += 20) await Bun.sleep(20);
}`);
  const { process: owned } = net.startClient(client, await vpn.issueQKey(), { env });
  await waitFor("route installation", () => existsSync(reached), { timeout: 30_000, needs: [owned] });
  expect((await client.hostState()).ipv4).toContain(`0.0.0.0/1 dev ${TUN}`);
  owned.child.kill("SIGTERM");
  // The installation is still blocked during this round trip.
  expect((await client.hostState()).ipv4).not.toContain("128.0.0.0/1");
  client.write("resume", "");
  expect(await owned.waitForExit()).not.toBe(0);
  expect(owned.output).toContain("shutdown requested during client TUN provisioning");
  // It would keep the session and its place in the limits of this address until the idle timeout.
  await waitFor("the end at the server", () => vpn.process.output.includes("ended: Peer application closed: code=0 reason=client TUN setup failed"), { timeout: 3000, needs: [vpn.process] });
  expect(await client.hasTunnel()).toBe(false);
  expect(await client.hostState()).toEqual(before);
}));

test("a route of another VPN makes the connection fail and stays", () => withNetwork(async (net) => {
  const { server, client } = await net.standard();
  const vpn = await net.startServer(server);
  // The second one collides only after the first tunnel route exists, so its failure needs a rollback.
  for (const foreign of ["0.0.0.0/1", "128.0.0.0/1"]) {
    await client.run(["ip", "route", "add", foreign, "via", GATEWAY]);
    const before = await client.hostState();
    expect(before.ipv4).toContain(foreign);
    const { process: owned } = net.startClient(client, await vpn.issueQKey());
    expect(await owned.waitForExit()).not.toBe(0);
    expect(owned.output).toContain(`route ${foreign} already exists`);
    expect(await client.hasTunnel()).toBe(false);
    expect(await client.hostState()).toEqual(before);
    await client.run(["ip", "route", "del", foreign]);
  }
}));

test("the tunnel follows a new default gateway and restores its own routes", () => withNetwork(async (net) => {
  const { server, client, gateways: [device] } = await net.standard();
  const before = await client.hostState();
  const vpn = await net.startServer(server);
  const connection = await net.connect(vpn, client);
  const serverRoute = async () => (await client.run(["ip", "route", "show", SERVER_ADDRESS])).output;
  expect(await serverRoute()).toContain(`via ${GATEWAY} `);

  // Another router takes over and the old one is gone, as after a change of the network.
  const next = `${clientSubnet(1).v4}.9`;
  await server.run(["ip", "address", "add", `${next}/32`, "dev", device]);
  await client.run(["ip", "route", "replace", "default", "via", next]);
  await waitFor("server route over the new gateway", async () => (await serverRoute()).includes(`via ${next} `), { needs: [connection.process] });
  await server.run(["ip", "address", "del", `${GATEWAY}/24`, "dev", device]);
  await server.run(["ip", "route", "add", `${clientSubnet(1).v4}.0/24`, "dev", device]);
  for (const address of [`${TUNNEL.v4}.1`, `${TUNNEL.v6}:1`]) expect((await client.ping(address)).loss).toBe(0);

  const connected = await client.hostState();
  await client.run(["ip", "route", "del", "0.0.0.0/1", "dev", TUN]);
  await client.run(["ip", "-6", "route", "del", "8000::/1", "dev", TUN]);
  await waitFor("restored tunnel routes", async () => {
    const { ipv4, ipv6 } = await client.hostState();
    return ipv4 === connected.ipv4 && ipv6 === connected.ipv6;
  }, { needs: [connection.process] });

  await connection.stop();
  expect(await client.hostState()).toEqual({ ...before, ipv4: before.ipv4.replace(`via ${GATEWAY} `, `via ${next} `) });
}));

test("an unreachable message of the network does not end a running tunnel", () => withNetwork(async (net) => {
  const { server, client, connection } = await net.tunnel();
  // What a restarting server or a forged packet causes: every datagram is answered with "port unreachable".
  const table = ["inet", "blocked"];
  await server.run(["nft", "add", "table", ...table]);
  await server.run(["nft", "add", "chain", ...table, "input", "{ type filter hook input priority -10 ; }"]);
  await server.run(["nft", "add", "rule", ...table, "input", "udp", "dport", "4433", "counter", "reject", "with", "icmpx", "type", "port-unreachable"]);
  expect((await client.ping(`${TUNNEL.v4}.1`)).loss).toBe(1);
  expect((await server.run(["nft", "list", "table", ...table])).output).not.toContain("packets 0 ");
  expect(connection.process.ended).toBe(false);
  await server.run(["nft", "delete", "table", ...table]);
  await waitFor("traffic after the interruption", async () => (await client.ping(`${TUNNEL.v4}.1`)).loss === 0, { timeout: 15_000, needs: [connection.process] });
}));

test("a second full tunnel on the same host is refused and does not disturb the first", () => withNetwork(async (net) => {
  const { client, vpn, connection } = await net.tunnel();
  const connected = await client.hostState();
  const { process: second } = net.startClient(client, await vpn.issueQKey(), { tun: "qtun1", env: { QUICFUSCATE_METRICS_ADDR: "127.0.0.1:9899" } });
  expect(await second.waitForExit()).not.toBe(0);
  expect(second.output).toContain("another running QuicFuscate client");
  expect(connection.process.ended).toBe(false);
  expect(await client.hostState()).toEqual(connected);
  expect((await client.ping(`${TUNNEL.v4}.1`)).loss).toBe(0);
}));

test("a split tunnel changes neither the other routes nor DNS", () => withNetwork(async (net) => {
  const { server, client } = await net.standard();
  const before = await client.hostState();
  const vpn = await net.startServer(server);
  const connection = await net.connect(vpn, client, { args: ["--split-tunnel"] });
  /** @param {string} routes */
  const others = (routes) => routes.split("\n").filter((route) => !route.includes(`dev ${TUN} `)).join("\n");
  const connected = await client.hostState();
  expect({ ipv4: others(connected.ipv4), ipv6: others(connected.ipv6), dns: connected.dns }).toEqual(before);
  expect(connected.ipv4).not.toContain("/1 ");
  const link = await client.capture(client.device, "ip or ip6");
  await pingOutside(client);
  await link.until("direct traffic", reachesOutside);
  await link.stop();
  await connection.stop();
  expect(await client.hostState()).toEqual(before);
}));
