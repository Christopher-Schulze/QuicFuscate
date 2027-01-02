// People connect and disconnect the desktop application all day in one process, and servers go away in between. Nothing may be
// left behind, neither in the process nor on the host.
import { expect, test } from "bun:test";
import { executable, waitFor } from "../../tooling/product.js";
import { TUNNEL, withNetwork } from "../../tooling/netns.js";

const CYCLES = 100;
/** Everything has been loaded and every pool has its size by then. */
const WARM = 20;
const DEVICE = "quicfuse0";
/** In ms, 30 seconds by default. */
const HEARTBEAT = 5_000;

test("a hundred connections leave no file, thread, memory, route or device behind", () => withNetwork(async (net) => {
  const { server, client } = await net.standard();
  const vpn = await net.startServer(server);
  // The kernel adds the link-local address of the wire itself a moment after the start.
  const state = async () => (await Promise.all([["ip", "route", "show", "table", "all"], ["ip", "rule"], ["ip", "-o", "link"]].map((command) => client.run(command)))).map(({ output }) => output.replace(/^local fe80:.*\n/gm, "").trim()).join("\n");
  const before = [await state(), await client.resolver()];
  const engine = client.start([executable("qf-e2e-desktop"), "--qkey", await vpn.issueQKey()], { QF_E2E_CA_FILE: net.path("ca.crt"), QF_E2E_CYCLES: String(CYCLES), RUST_LOG: "warn" });
  net.products.push({ node: client, role: "engine", process: engine });
  expect(await engine.waitForExit(140_000)).toBe(0);
  expect(engine.output).toContain("finished");
  // Every end was announced, so the server does not wait for its idle timeout.
  await waitFor("a server without clients", async () => (await vpn.metrics()).get("quicfuscate_clients_active") === 0, { timeout: 3_000, needs: [vpn.process] });
  const samples = [...engine.output.matchAll(/^cycle \d+ files=(\d+) threads=(\d+) kib=(\d+) /gm)].map(([, ...values]) => values.map(Number));
  expect(samples.length).toBe(CYCLES);
  /** @param {number[][]} part @param {number} column */
  const highest = (part, column) => Math.max(...part.map((sample) => sample[column]));
  const [early, late] = [samples.slice(WARM, WARM + 20), samples.slice(-20)];
  console.log(`after cycle ${WARM}: ${samples[WARM].join(" ")}, after cycle ${CYCLES}: ${samples[CYCLES - 1].join(" ")} (files, threads, KiB)`);
  for (const column of [0, 1]) expect(highest(late, column)).toBeLessThanOrEqual(highest(early, column));
  // Less than 20 KiB per connection, which the allocator may still spread.
  expect(highest(late, 2) - highest(early, 2)).toBeLessThan(1_600);
  expect([await state(), await client.resolver()]).toEqual(before);
  expect(await client.succeeds(["ip", "link", "show", "dev", DEVICE])).toBe(false);
}));

test("a server that disappears gives the host back while the application keeps running", () => withNetwork(async (net) => {
  const { server, client } = await net.standard();
  const vpn = await net.startServer(server);
  const host = async () => [(await client.run(["ip", "route", "show", "table", "all"])).output.replace(/^local fe80:.*\n/gm, ""), await client.resolver()];
  const before = await host();
  const engine = client.start([executable("qf-e2e-desktop"), "--qkey", await vpn.issueQKey(), "--hold-ms", "60000"], { QF_E2E_CA_FILE: net.path("ca.crt"), QF_E2E_STAY: "1", QF_E2E_HEARTBEAT_MS: String(HEARTBEAT) });
  net.products.push({ node: client, role: "engine", process: engine });
  await waitFor("the tunnel", () => client.reaches(`${TUNNEL.v4}.1`, ["-I", DEVICE]), { timeout: 30_000, needs: [engine, vpn.process] });
  expect(await host()).not.toEqual(before);
  vpn.process.killTree();
  // The server says nothing for the time of the heartbeat.
  await waitFor("the end of the connection", async () => engine.output.includes("stays"), { timeout: HEARTBEAT + 10_000, needs: [engine] });
  expect(engine.output).toContain("lost Timeout, state Running, message the server no longer answers");
  expect(engine.child.exitCode).toBeNull();
  expect(await host()).toEqual(before);
  expect(await client.succeeds(["ip", "link", "show", "dev", DEVICE])).toBe(false);
}));

test("a server that comes back gets its client back, an expired credential does not", () => withNetwork(async (net) => {
  const { server, client } = await net.standard();
  const before = await client.hostState();
  /** @param {string} qkey */
  const connect = async (qkey) => {
    const engine = client.start([executable("qf-e2e-desktop"), "--qkey", qkey, "--hold-ms", "60000"], { QF_E2E_CA_FILE: net.path("ca.crt"), QF_E2E_RECOVER: "1" });
    await waitFor("the tunnel", () => client.reaches(`${TUNNEL.v4}.1`, ["-I", DEVICE]), { timeout: 30_000, needs: [engine] });
    return engine;
  };
  const first = await net.startServer(server);
  const engine = await connect(await first.issueQKey());
  await first.stop();
  await waitFor("a failed attempt", async () => engine.output.includes("attempt failed"), { timeout: 20_000, needs: [engine] });
  // Between the attempts the computer has its own network.
  expect(await client.hostState()).toEqual(before);
  const second = await net.startServer(server, { args: ["--qkey-ttl-secs", "15"] });
  await waitFor("the connection", async () => engine.output.includes("recovered"), { timeout: 40_000, needs: [engine, second.process] });
  await waitFor("traffic", () => client.reaches(`${TUNNEL.v4}.1`, ["-I", DEVICE]), { timeout: 5000, needs: [engine] });
  engine.killTree();
  await engine.waitForExit(5000);

  const short = await connect(await second.issueQKey());
  await short.waitForExit(30_000);
  expect(short.output).toContain("reason=qkey_expired\nnot recovered");
  expect(short.output).not.toContain("attempt failed");
}), 200_000);
