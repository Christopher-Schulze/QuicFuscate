// Optional defense against traffic analysis: an idle client must look like a steady stream of equal packets.
import { expect, test } from "bun:test";
import { PORT, withNetwork } from "../../tooling/netns.js";

const CASES = [
  // Fits the link together with the headers, which must never be fragmented.
  // Its intervals vary by 10%, and an acknowledgement or a request comes on top.
  { defense: "full-padding", rate: 10, extra: 0.3, size: 1400, transport: "mtu = 1400\nmax_udp_payload = 1400\npmtu_max_mtu = 1400\n" },
  { defense: "constant-rate", rate: 100, extra: 0.1, size: 1280, transport: "" },
];

test.each(CASES)("$defense keeps $rate packets per second", ({ defense, rate, extra, size, transport }) => withNetwork(async (net) => {
  const policy = `[transport]
${transport}
[transport.traffic_analysis]
defense = "${defense}"
chaff_rate_pps = ${defense === "full-padding" ? rate : 0}
chaff_size_bytes = 1280
constant_rate_pps = ${defense === "constant-rate" ? rate : 100}
idle_timeout_ms = 60000
ramp_down_ms = 0
`;
  const { server, client } = await net.standard();
  const vpn = await net.startServer(server);
  const connection = await net.connect(vpn, client, { args: ["--config", client.write("policy.toml", policy)] });
  expect(connection.process.output).toContain("traffic-analysis defense enabled:");

  const link = await client.capture(client.device, `udp port ${PORT}`);
  await link.until(`${defense} for six seconds`, (packets) => packets.length > 0 && packets[packets.length - 1].time - packets[0].time > 6);
  const packets = await link.stop();
  const outgoing = packets.filter(({ destinationPort }) => destinationPort === PORT);
  // The first second may still carry the end of the connection setup.
  const steady = outgoing.filter(({ time }) => time > packets[0].time + 1);
  // Every deviation with its time since the start of the capture.
  expect(steady.filter(({ length }) => length - 28 !== size).map(({ length, time }) => `${length - 28} B after ${(time - packets[0].time).toFixed(2)} s`)).toEqual([]);
  const interval = (steady[steady.length - 1].time - steady[0].time) / (steady.length - 1);
  expect(interval).toBeGreaterThan(1 / (rate * (1 + extra)));
  expect(interval).toBeLessThan(1.1 / rate);
  expect(packets.length).toBeGreaterThan(outgoing.length);
}));
