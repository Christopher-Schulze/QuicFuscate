// The application changes between two circuits without a common server while traffic runs, as its button does.
import { expect, test } from "bun:test";
import { ALTERNATE_LINKS, CIRCUIT_EXIT as EXIT, CIRCUIT_LINKS, circuit, relayTo } from "../../tooling/circuit.js";
import { PORT, TUNNEL, withNetwork } from "../../tooling/netns.js";
import { executable } from "../../tooling/product.js";

const CHANGES = 4;

test("four changes of the circuit keep the tunnel open and leave nothing behind", () => withNetwork(async (net) => {
  const client = await net.addNode("client");
  /** @param {string} name @param {import("../../tooling/netns.js").Subnet[]} links */
  const route = async (name, links) => {
    const [entry, exit] = [await net.addNode(`${name}-entry`), await net.addNode(`${name}-exit`)];
    await net.link(client, entry, links[0]);
    await net.link(entry, exit, links[1]);
    await net.defaultRoute(exit, links[1]);
    return [
      await net.startServer(entry, { listen: `${links[0].v4}.2:${PORT}`, tunnel: false, env: relayTo(links[1]) }),
      await net.startServer(exit, { listen: `${links[1].v4}.2:${PORT}`, args: ["--vpn-dns", EXIT.v4] }),
    ];
  };
  const [first, second] = [await route("first", CIRCUIT_LINKS), await route("second", ALTERNATE_LINKS)];
  const servers = [...first, ...second];
  const { config, tokens } = await circuit(net, client, first, undefined, second);

  const before = await client.hostState();
  const engine = client.start([executable("qf-e2e-desktop")], { ...tokens, QF_E2E_CONFIG: config, QF_E2E_CHANGES: String(CHANGES), QF_E2E_LOG: client.path("engine.log") });
  net.products.push({ node: client, role: "engine", process: engine });
  await net.tunnelReady(client, [`${TUNNEL.v4}.2/24`, `${TUNNEL.v6}:2/64`], [EXIT.v4, EXIT.v6], [engine, ...servers.map((server) => server.process)], 60_000);
  // One request every 20 ms over all changes. Each exit answers on the same address.
  const { loss, sent } = await client.pingUntil(EXIT.v4, engine, 0.02);
  expect(await engine.waitForExit(30_000)).toBe(0);
  const changes = [...engine.output.matchAll(/^change \d+ ms=(\d+) standby=(\w+) files=(\d+) threads=(\d+) kib=\d+ kernel=(\d+)/gm)].map(([, ...values]) => values);
  console.log(`${Math.round(loss * sent)} of ${sent} requests lost, changes took ${changes.map(([ms]) => ms).join(" ")} ms`);
  console.log(engine.output.match(/^(?:connected|change) .*/gm)?.join("\n"));
  // About 65 ms per change, most of it on an old circuit whose answers nobody reads any more.
  expect(loss * sent).toBeLessThan(CHANGES * 10);
  expect(changes.map(([, standby]) => standby)).toEqual(Array(CHANGES).fill("true"));
  for (const column of [2, 3]) expect(Number(changes.at(-1)?.[column])).toBeLessThanOrEqual(Number(changes[1][column]));
  for (const [, , , threads, kernel] of changes) expect(Number(kernel)).toBeLessThanOrEqual(Number(threads));
  expect(await client.hasTunnel()).toBe(false);
  expect(await client.hostState()).toEqual(before);
}), 120_000);
