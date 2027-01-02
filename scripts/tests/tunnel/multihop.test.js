// A circuit over two relays: traffic of both families end to end, no hop knows more than its neighbors, no direct fallback.
import { expect, test } from "bun:test";
import { CIRCUIT_EXIT as EXIT, CIRCUIT_LINKS as LINKS, circuit, relayTo } from "../../tooling/circuit.js";
import { executable, waitFor } from "../../tooling/product.js";
import { INTERNET, PORT, TUNNEL, withNetwork } from "../../tooling/netns.js";

test("a three-hop circuit carries traffic, hides both ends and fails closed", () => withNetwork(async (net) => {
  const client = await net.addNode("client");
  const hops = [await net.addNode("entry"), await net.addNode("relay"), await net.addNode("exit")];
  const [entry, , exit] = hops;
  const internet = await net.addNode("internet");
  await net.link(internet, exit, INTERNET);
  await net.defaultRoute(exit, INTERNET);
  for (const [index, node] of hops.entries()) await net.link(index === 0 ? client : hops[index - 1], node, LINKS[index]);

  /** @type {import("../../tooling/netns.js").TunnelServer[]} */
  const servers = [];
  for (const [index, node] of hops.entries()) {
    const listen = `${LINKS[index].v4}.2:${PORT}`;
    servers.push(await net.startServer(node, node === exit ? { listen, args: ["--vpn-dns", EXIT.v4] } : { listen, tunnel: false, env: relayTo(LINKS[index + 1]) }));
  }
  const { config, tokens } = await circuit(net, client, servers);

  const before = await client.hostState();
  // The host 2 side of a link knows its device, so every link is watched where it arrives.
  const links = await Promise.all(hops.map((node) => node.capture(node.device, "ip")));
  const owned = client.start([executable(), "client", "--remote", `${LINKS[0].v4}.2:${PORT}`, "--config", config], tokens);
  net.products.push({ node: client, role: "client", process: owned });
  await net.tunnelReady(client, [`${TUNNEL.v4}.2/24`, `${TUNNEL.v6}:2/64`], [EXIT.v4, EXIT.v6], [owned, ...servers.map((server) => server.process)], 60_000);
  await waitFor("the report of the client", () => owned.output.includes("Circuit client connected from canonical engine configuration"), { needs: [owned] });

  await exit.serve([EXIT.v4, EXIT.v6], "192.0.2.53");
  await internet.serve([`${INTERNET.v4}.1`]);
  for (const host of [EXIT.v4, EXIT.v6]) {
    const { loss, medianMs } = await client.ping(host, 20);
    expect(loss).toBe(0);
    // On idle links every hop forwards at once. Waiting for a timer took 55 to 70 ms.
    expect(medianMs).toBeLessThan(25);
    await client.tcp(host, 300_000, 40_000);
  }
  expect((await exit.ping(`${TUNNEL.v4}.2`)).loss).toBe(0);
  expect(await client.udp(EXIT.v4, { count: 200, rate: 200 })).toMatchObject({ received: 200, corrupted: 0 });
  expect(await client.dns(EXIT.v4)).toEqual({ rcode: 0, address: "192.0.2.53" });
  expect((await client.tcp(`${INTERNET.v4}.1`, 4096)).peer).toBe(`${INTERNET.v4}.2`);

  for (const [index, capture] of links.entries()) {
    const packets = await capture.stop();
    const neighbors = [`${LINKS[index].v4}.1`, `${LINKS[index].v4}.2`];
    const foreign = packets.filter(({ protocol, source, destination, sourcePort, destinationPort }) =>
      protocol !== 17 || !neighbors.includes(source) || !neighbors.includes(destination) || (sourcePort !== PORT && destinationPort !== PORT));
    expect(packets.length).toBeGreaterThan(0);
    expect(foreign.map(({ protocol, source, destination }) => `${protocol} ${source} -> ${destination}`)).toEqual([]);
  }

  servers[0].process.killTree();
  await servers[0].process.exited;
  const afterCrash = await entry.capture(entry.device, `src host ${LINKS[0].v4}.1`);
  for (const host of [EXIT.v4, `${INTERNET.v4}.1`]) expect(await client.reaches(host)).toBe(false);
  for (const { v4 } of LINKS.slice(1)) expect(await client.reaches(`${v4}.2`)).toBe(false);
  expect((await afterCrash.stop()).filter(({ protocol }) => protocol !== 17)).toEqual([]);

  await owned.stop();
  expect(await client.hasTunnel()).toBe(false);
  expect(await client.hostState()).toEqual(before);
  for (const server of servers.slice(1)) await server.stop();
  expect(await exit.hasTunnel()).toBe(false);
  expect(exit.routingRecords()).toEqual([]);
  expect(await exit.rules("quicfuscate_rt")).toBe("");
  expect(await exit.forwarding()).toBe("0,0");
}, { faults: true }));

test("the exit learns through the relay why the client gave up", () => withNetwork(async (net) => {
  const client = await net.addNode("client");
  const [entry, exit] = [await net.addNode("entry"), await net.addNode("exit")];
  await net.link(client, entry, LINKS[0]);
  await net.link(entry, exit, LINKS[1]);
  // A server that opens a tunnel needs a way out.
  await net.defaultRoute(exit, LINKS[1]);
  const servers = [
    await net.startServer(entry, { listen: `${LINKS[0].v4}.2:${PORT}`, tunnel: false, env: relayTo(LINKS[1]) }),
    await net.startServer(exit, { listen: `${LINKS[1].v4}.2:${PORT}` }),
  ];
  const { config, tokens } = await circuit(net, client, servers, "other.example");
  const owned = client.start([executable(), "client", "--remote", `${LINKS[0].v4}.2:${PORT}`, "--config", config], tokens);
  expect(await owned.waitForExit()).not.toBe(0);
  expect(owned.output).toMatch(/hop 2: .*certificate/i);
  await waitFor("close at the exit", () => servers[1].process.output.includes("ended: Peer connection closed: code=256"), { timeout: 3000, needs: [servers[1].process] });
  // The relay carried that reason, so it hears about the end last. It once kept the session until the idle timeout.
  await waitFor("close at the relay", () => servers[0].process.output.includes("ended: Peer application closed"), { timeout: 3000, needs: [servers[0].process] });
}));
