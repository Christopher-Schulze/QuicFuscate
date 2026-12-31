// Loss recovery on a real path: repaired payload is counted by the product and compared with the same path without repair.
import { expect, test } from "bun:test";
import { parseMetrics, waitFor } from "../../tooling/product.js";
import { clientSubnet, TUNNEL, withNetwork } from "../../tooling/netns.js";

/** Repair from the first packet on, one repair packet for four source packets. */
const ALWAYS_ON = `[adaptive_fec]
control_policy = "auto"
initial_mode = "streaming"
force_on = true
stream_every = 4
hysteresis = 0.5
kalman_enabled = true
`;
const SERVER = `${TUNNEL.v4}.1`;
/** Lost packets per period. The periods share no factor with the repair cycle of five packets. @type {Record<string, [number, number]>} */
const LOSSES = { "fixed loss": [1, 11], "burst loss": [3, 31] };

/** Counters of the repair layer of one product process. @param {import("../../tooling/netns.js").Node} node */
async function repairState(node) {
  const metrics = parseMetrics(await node.probe("http", { url: "http://127.0.0.1:9898/telemetry" }));
  /** @param {string} name */
  const total = (name) => {
    const value = metrics.get(`quicfuscate_fec_${name}`);
    if (value === undefined) throw new Error(`missing metric: ${name}`);
    return value;
  };
  /** @param {string} mode */
  const active = (mode) => [...metrics].find(([series]) => series.startsWith(`quicfuscate_fec_active_connections{mode="${mode}"`))?.[1] ?? NaN;
  return {
    recovered: total("recovered_packets_total"), repairs: total("repair_packets_sent_total"), overhead: total("wire_overhead_sent_ppm"),
    switches: total("mode_switches_total"),
    connections: total("active_connections_total"), idle: active("zero"),
  };
}

/**
 * @param {Awaited<ReturnType<typeof repairState>>} before @param {Awaited<ReturnType<typeof repairState>>} after
 * @param {"recovered" | "repairs"} name
 */
function increase(before, after, name) {
  const [first, last] = [before[name], after[name]];
  if (!(last >= first)) throw new Error(`the ${name} counter went from ${first} to ${last}`);
  return last - first;
}

/**
 * Send the same datagrams over the same impaired path with or without repair.
 * @param {boolean} repair
 */
async function measure(repair) {
  /** @type {Record<string, { loss: number, share: number, recovered: number, repairs: number }>} */
  const results = {};
  await withNetwork(async (net) => {
    /** @param {string} path */
    const policy = (path) => (repair ? ["--fec-config", path] : ["--fec-mode", "off"]);
    const nodes = await net.standard();
    const vpn = await net.startServer(nodes.server, { args: policy(nodes.server.write("fec.toml", ALWAYS_ON)) });
    await net.connect(vpn, nodes.client, { args: policy(nodes.client.write("fec.toml", ALWAYS_ON)) });
    await nodes.server.serve([SERVER]);
    for (const [name, [burst, period]] of Object.entries(LOSSES)) {
      // Counters run on, so each period counts only what it added itself.
      const [client, server] = [await repairState(nodes.client), await repairState(nodes.server)];
      await nodes.server.lose(`${clientSubnet(1).v4}.2`, burst, period);
      const { loss, corrupted, duplicates } = await nodes.client.udp(SERVER, { count: 3000, rate: 750 });
      const dropped = await nodes.server.endLoss();
      expect([corrupted, duplicates]).toEqual([0, 0]);
      expect(dropped).toBeCloseTo(burst / period, 2);
      results[name] = {
        loss, share: loss / dropped,
        recovered: increase(server, await repairState(nodes.server), "recovered"),
        repairs: increase(client, await repairState(nodes.client), "repairs"),
      };
    }
  });
  return results;
}

test("repairs fixed and burst loss that reaches the application without it", async () => {
  const [off, on] = [await measure(false), await measure(true)];
  console.log("tunnel loss without and with repair:", JSON.stringify({ off, on }));
  for (const name of Object.keys(LOSSES)) {
    expect(off[name]).toMatchObject({ recovered: 0, repairs: 0 });
    // Without repair the application loses about what the link drops.
    expect(off[name].share).toBeGreaterThan(0.6);
    expect(on[name].recovered).toBeGreaterThan(0);
    // One repair for four sources, in every period and not only in the first one.
    expect(on[name].repairs).toBeGreaterThan(3000 / 4 * 0.8);
    expect(on[name].share).toBeLessThan(off[name].share);
  }
  expect(on["fixed loss"].loss).toBeLessThan(off["fixed loss"].loss);
});

test("adapts to loss and stops when the path is clean again", () => withNetwork(async (net) => {
  const { server, client } = await net.tunnel({ server: { args: ["--fec-mode", "auto"] }, client: { args: ["--fec-mode", "auto"] } });
  await server.serve([SERVER]);
  /** Keep traffic flowing until the client reports the state. @param {string} what @param {(state: Awaited<ReturnType<typeof repairState>>) => boolean} reached */
  const until = (what, reached) => waitFor(what, async () => {
    await client.udp(SERVER, { count: 250, rate: 500 });
    const state = await repairState(client);
    if (!reached(state)) throw new Error(JSON.stringify(state));
    return state;
  }, { timeout: 40_000 });

  expect((await client.udp(SERVER, { count: 500 })).loss).toBeLessThan(0.05);
  for (const node of [client, server]) {
    expect(await repairState(node)).toMatchObject({ repairs: 0, switches: 0, overhead: 0, connections: 1, idle: 1 });
  }

  await client.impair("loss", "20%");
  await until("repair under loss", ({ idle, repairs, switches, overhead }) => idle === 0 && repairs > 0 && switches > 0 && overhead > 0);
  const { loss } = await client.udp(SERVER, { count: 1000 });
  console.log("tunnel loss with adaptive repair at 20% link loss:", loss);
  expect(loss).toBeLessThan(0.1);

  await client.impair();
  await until("no repair on the clean path", ({ idle, connections }) => idle === connections);
  expect((await client.udp(SERVER, { count: 500 })).loss).toBeLessThan(0.1);
}));

// Windows, macOS and Android use CUBIC. It takes every loss inside the tunnel for congestion.
test("a transfer keeps its speed on a lossy link although its protocol does not know the loss", () => withNetwork(async (net) => {
  /** @type {Record<string, number>} */
  const seconds = {};
  const { server, client } = await net.standard();
  for (const mode of ["off", "auto"]) {
    const vpn = await net.startServer(server, { args: ["--fec-mode", mode] });
    const connection = await net.connect(vpn, client, { args: ["--fec-mode", mode] });
    for (const node of [client, server]) await node.run(["sysctl", "-w", "net.ipv4.tcp_congestion_control=cubic"]);
    await server.serve([SERVER]);
    await client.impair("delay", "20ms", "loss", "5%", "rate", "20mbit");
    // The loss has to be known before it can be repaired.
    await client.tcp(SERVER, 500_000, 40_000);
    seconds[mode] = 0;
    for (let run = 0; run < 3; run++) seconds[mode] += (await client.tcp(SERVER, 1_000_000, 40_000)).seconds;
    await client.impair();
    await connection.stop();
    await vpn.stop();
  }
  console.log(`3 MB at 5% loss: ${seconds.off.toFixed(1)} s without repair, ${seconds.auto.toFixed(1)} s with it`);
  expect(seconds.auto).toBeLessThan(seconds.off / 1.5);
}));
