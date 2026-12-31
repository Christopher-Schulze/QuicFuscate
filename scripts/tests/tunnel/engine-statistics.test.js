// What the desktop application shows comes from the engine inside of it. Its statistics have to be those of the live connection.
import { expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { executable, parseMetrics, waitFor } from "../../tooling/product.js";
import { clientSubnet, SERVER_ADDRESS, TUNNEL, withNetwork } from "../../tooling/netns.js";

/** One repair packet for four source packets from the server, so that the engine has something to recover. */
const REPAIR = `[adaptive_fec]
control_policy = "auto"
initial_mode = "streaming"
force_on = true
stream_every = 4
hysteresis = 0.5
kalman_enabled = true
`;
const CLIENT = `${TUNNEL.v4}.2`;

const SERVER = `${TUNNEL.v4}.1`;

/** Connect the engine and wait until its tunnel carries traffic. @param {import("../../tooling/netns.js").Network} net @param {string[]} args of the server @param {number} hold in ms */
async function connected(net, args, hold) {
  const { server, client } = await net.standard();
  const vpn = await net.startServer(server, { args });
  const engine = client.start([executable("qf-e2e-desktop"), "--qkey", await vpn.issueQKey(), "--hold-ms", String(hold)], { QF_E2E_CA_FILE: net.path("ca.crt") });
  net.products.push({ node: client, role: "engine", process: engine });
  const needs = [engine, vpn.process];
  await waitFor("the engine", async () => engine.output.includes("connected bytes_sent="), { timeout: 30_000, needs });
  await waitFor("the tunnel", () => server.reaches(CLIENT), { timeout: 10_000, needs });
  return { server, client, engine, needs };
}

test("latency, loss, traffic and repaired packets of a live tunnel reach the engine", () => withNetwork(async (net) => {
  writeFileSync(net.path("fec.toml"), REPAIR);
  const { server, client, engine } = await connected(net, ["--fec-config", net.path("fec.toml")], 12_000);
  await client.serve([CLIENT]);
  await client.lose(SERVER_ADDRESS, 1, 11);
  const { received } = await server.udp(CLIENT, { count: 3000, rate: 750 });
  await client.endLoss();
  expect(await engine.waitForExit(30_000)).toBe(0);

  const [, line = ""] = /^live (.*)$/m.exec(engine.output) ?? [];
  const live = Object.fromEntries(line.split(" ").map((pair) => pair.split("=")).map(([name, value]) => [name, Number(value)]));
  console.log("engine statistics:", line);
  // Both ends run on one machine. A value in seconds, or one that nobody sets, would be zero.
  expect(live.rtt_us).toBeGreaterThan(20);
  expect(live.rtt_us).toBeLessThan(200_000);
  expect(live.rtt_ms).toBe(Math.round(live.rtt_us / 1000));
  expect(live.fec_received).toBeGreaterThan(received);
  expect(live.bytes_received).toBeGreaterThan(live.fec_received * 40);
  // A repair covers four packets, so most of the 270 lost ones come back.
  expect(live.fec_recovered).toBeGreaterThan(100);
  expect(live.fec_recovered).toBeLessThan(400);
}));

test("the engine starts to protect its uploads when packets get lost", () => withNetwork(async (net) => {
  const { server, client, engine, needs } = await connected(net, [], 40_000);
  await server.serve([SERVER]);
  const recovered = async () => parseMetrics(await server.probe("http", { url: "http://127.0.0.1:9898/telemetry" })).get("quicfuscate_fec_recovered_packets_total") ?? NaN;
  expect(await recovered()).toBe(0);
  await server.lose(`${clientSubnet(1).v4}.2`, 1, 11);
  await waitFor("packets that the server recovered", async () => {
    await client.udp(SERVER, { count: 500, rate: 500 });
    const count = await recovered();
    if (!(count > 20)) throw new Error(`${count} so far`);
    return true;
  }, { timeout: 25_000, needs });
  await server.endLoss();
  await engine.stop();
}));
