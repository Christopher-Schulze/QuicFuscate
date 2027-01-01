// The engine of the desktop application takes packets from every kind of device. On Linux and macOS the event loop watches a
// descriptor, on Windows a thread waits for the driver. Both ways carry the same traffic here.
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { executable, parseMetrics, waitFor } from "../../tooling/product.js";
import { TUN, TUNNEL, withNetwork } from "../../tooling/netns.js";

const [SERVER, CLIENT] = [`${TUNNEL.v4}.1`, `${TUNNEL.v4}.2`];
/** Name that the engine gives its device. */
const DEVICE = "quicfuse0";
/** @type {Record<string, Record<string, string>>} */
const WAYS = { "with a descriptor": {}, "without io_uring": { QUICFUSCATE_IO_URING: "0" }, "with one request per received packet": { QUICFUSCATE_IO_URING_RECV_MULTISHOT: "0" }, "with a reader thread": { QF_E2E_WITHOUT_DESCRIPTOR: "1" } };

test.each(Object.entries(WAYS))("the engine carries traffic %s", (_, way) => withNetwork(async (net) => {
  const { server, client } = await net.standard();
  // A fast machine sends more than the server accepts from one address by default, and the loss would look like one of
  // the engine.
  const vpn = await net.startServer(server, { env: { QUICFUSCATE_RATE_LIMIT_PPS: "1000000" } });
  const engine = client.start([executable("qf-e2e-desktop"), "--qkey", await vpn.issueQKey(), "--hold-ms", "90000"], { QF_E2E_CA_FILE: net.path("ca.crt"), QUICFUSCATE_MASQUE_TRACE: "1", QF_E2E_LOG: client.path("engine.log"), ...way });
  net.products.push({ node: client, role: "engine", process: engine });
  const needs = [engine, vpn.process];
  await waitFor("the engine", async () => engine.output.includes("connected bytes_sent="), { timeout: 30_000, needs });
  await waitFor("the tunnel", () => client.reaches(SERVER, ["-I", DEVICE]), { timeout: 10_000, needs });

  await Promise.all([client.serve([CLIENT]), server.serve([SERVER])]);
  const transfer = async (/** @type {typeof client} */ from, /** @type {string} */ to) => {
    let seconds = 0;
    for (let run = 0; run < 3; run++) {
      // A transfer that stands still says where it does while it lasts.
      const slow = setTimeout(async () => {
        const { output } = await from.run(["ss", "-tino", "dst", to], { allowFailure: true });
        console.log(`slow transfer to ${to}\n${output}${vpn.process.output.split("\n").filter((line) => line.includes("stats: RTT")).slice(-3).join("\n")}`);
      }, 3_500);
      seconds += (await from.tcp(to, 10_000_000, 60_000).finally(() => clearTimeout(slow))).seconds;
    }
    return { seconds };
  };
  const [up, down] = [await transfer(client, SERVER), await transfer(server, CLIENT)];
  console.log(`30 MB up in ${up.seconds.toFixed(2)} s, down in ${down.seconds.toFixed(2)} s`);
  const devices = await Promise.all([client.capture(DEVICE, "udp port 17000"), server.capture(TUN, "udp port 17000"), client.capture(client.device, "udp src port 4433")]);
  // Traffic of the other direction makes the second loop of the engine send at the same time.
  const [{ loss, corrupted, duplicates, reordered }] = await Promise.all([client.udp(SERVER, { count: 3000, rate: 3000, size: 100, sizes: 8 }), server.tcp(CLIENT, 5_000_000, 60_000)]);
  expect((await vpn.metrics()).get("quicfuscate_rate_limited_total")).toBe(0);
  // Tells whether the kernel refused packets in the middle of a batch, which would explain a changed order.
  const counters = parseMetrics(await server.probe("http", { url: "http://127.0.0.1:9898/telemetry" }));
  const lost = ["lost", "falsely_lost"].map((name) => counters.get(`quicfuscate_quic_packets_${name}_total`));
  console.log(`packets that the server called lost: ${lost[0]}, of them wrongly: ${lost[1]}`);
  await Bun.sleep(300);
  const [atClient, atServer, onWire] = await Promise.all(devices.map((device) => device.stop()));
  if (reordered > 0) {
    for (const [place, packets, port] of /** @type {const} */ ([["enters the client", atClient, "destinationPort"], ["leaves at the server", atServer, "destinationPort"], ["enters the server", atServer, "sourcePort"], ["leaves at the client", atClient, "sourcePort"]])) {
      const order = packets.filter((packet) => packet[port] === 17000).map(({ payload, time }) => ({ sequence: payload.readUInt32BE(8), time }));
      const late = order.flatMap(({ sequence }, at) => (at > 0 && sequence < order[at - 1].sequence ? [order.slice(Math.max(0, at - 6), at + 4).map((packet) => `${packet.sequence}@${(packet.time % 100).toFixed(6)}`).join(" ")] : []));
      console.log(`${place}: ${order.length} packets, late ones: ${late.join(" | ") || "none"}`);
      if (place !== "leaves at the client") continue;
      // The length of a test packet on the wire tells its number modulo 8.
      for (const { time } of order.filter(({ sequence }, at) => at > 0 && sequence < order[at - 1].sequence)) {
        const lines = readFileSync(client.path("engine.log"), "utf8").split("\n");
        console.log(`trace:\n${lines.filter((line) => Math.abs(Number.parseFloat(line) - time) < 0.0015).join("\n")}`);
        console.log(`wire: ${onWire.filter((packet) => Math.abs(packet.time - time) < 0.004).map((packet) => `${packet.payload.length - 8}@${(packet.time % 100).toFixed(6)}`).join(" ")}`);
      }
    }
  }
  console.log(`missed wakeups of the engine: ${/missed (\d+)(?![^]*missed)/.exec(engine.output)?.[1] ?? 0}`);
  console.log(`receives reported too early and put back: ${/early (\d+)(?![^]*early \d)/.exec(engine.output)?.[1] ?? 0}`);
  console.log(`overtaken packets: engine ${/overtaken (\d+)(?![^]*overtaken)/.exec(engine.output)?.[1] ?? 0}, server ${counters.get("quicfuscate_io_uring_overtaken_total")}`);
  expect([loss, corrupted, duplicates, reordered]).toEqual([0, 0, 0, 0]);

  // A packet that the tunnel cannot carry is answered, and everything goes on.
  await client.run(["ip", "link", "set", "dev", DEVICE, "mtu", "1500"]);
  const answers = await client.capture(DEVICE, "icmp or icmp6");
  await client.reaches(SERVER, ["-I", DEVICE, "-s", "1472", "-M", "do"]);
  await answers.until("the answer to an oversized packet", (packets) => packets.some(({ version, protocol, payload }) => version === 4 && protocol === 1 && payload[0] === 3 && payload[1] === 4));
  await answers.stop();
  expect(await client.reaches(SERVER, ["-I", DEVICE])).toBe(true);
  await client.tcp(SERVER, 1_000_000, 60_000);
  expect(engine.output).not.toContain("disconnected");
  expect(engine.child.exitCode).toBeNull();
}));
