// What an observer of the link and a destination behind the server learn from packet headers about the operating system.
import { expect, test } from "bun:test";
import { INTERNET, PORT, TUN, TUNNEL, withNetwork } from "../../tooling/netns.js";
/** @typedef {import("../../tooling/netns.js").Packet} Packet */

/** Header values that passive classifiers compare. Option order and window belong to the first packet of a TCP connection. */
const PERSONAS = [
  { os: "windows", ttl: 128, window: 8192, options: ["mss", "nop", "ws", "sok", "ts"] },
  { os: "mac-os", ttl: 64, window: 65535, options: ["mss", "nop", "ws", "nop", "nop", "ts", "sok", "eol", "eol"] },
  { os: "linux", ttl: 64, window: 29200, options: ["mss", "sok", "ts", "nop", "ws"] },
  { os: "android", ttl: 64, window: 64240, options: ["mss", "sok", "ts", "nop", "ws"] },
];
const CLIENT = `${TUNNEL.v4}.2`;
const DESTINATION = `${INTERNET.v4}.1`;
/** Private destinations keep their TCP values, so the target must be a public address. @param {Packet} packet */
const isFirst = ({ source, destination, tcp }) => source === CLIENT && destination === DESTINATION && tcp?.flags === 2;
/** @param {Packet} packet */
const isUnreachable = ({ source, protocol, payload }) => source === CLIENT && protocol === 1 && payload[0] === 3 && payload[1] === 3;

/**
 * Traffic of every kind from one client, seen on its link, on its own device and behind the server's persona.
 * @param {import("../../tooling/netns.js").Network} net
 * @param {string} os
 * @param {boolean} normalize
 */
async function observe(net, os, normalize) {
  const { server, client, internet } = await net.standard();
  const config = server.write("persona.toml", `[stealth]\ninitial_browser = "chrome"\nenable_network_fingerprint_normalization = ${normalize}\nsuppress_icmp_unreachable = false\n`);
  const vpn = await net.startServer(server, { args: ["--config", config, "--os", os] });
  const link = await client.capture(client.device, `src host 10.10.1.2 and udp dst port ${PORT}`);
  await net.connect(vpn, client, { args: ["--os", os] });
  await internet.serve([DESTINATION]);
  await client.run(["ip", "route", "add", `${INTERNET.v4}.0/24`, "dev", TUN]);

  const [sent, arrived] = [await client.capture(TUN, "ip"), await server.capture(TUN, "ip")];
  expect((await client.tcp(DESTINATION, 2000)).peer).toBe(`${INTERNET.v4}.2`);
  expect(await server.reaches(CLIENT, ["-I", TUN])).toBe(true);
  // Nothing listens there, so the client's kernel objects.
  await server.udp(CLIENT, { count: 1 });
  await arrived.until("every kind of answer", (packets) => packets.some(isFirst) && packets.some(isUnreachable));
  return { outer: await link.stop(), sent: await sent.stop(), arrived: await arrived.stop() };
}

test.each(PERSONAS)("$os", ({ os, ttl, window, options }) => withNetwork(async (net) => {
  const { outer, sent, arrived } = await observe(net, os, true);
  expect(outer.length).toBeGreaterThan(0);
  expect(outer.filter((packet) => packet.ttl !== ttl || !packet.df || !packet.headerValid)).toEqual([]);

  const inner = arrived.filter(({ source }) => source === CLIENT);
  expect(inner.filter((packet) => packet.ttl !== ttl || !packet.df || !packet.headerValid || !packet.payloadValid)).toEqual([]);
  // The two TCP stacks keep using the client's scale and segment size, so rewriting those would break the flow.
  const original = sent.find(isFirst)?.tcp;
  expect(original?.scale).toBeGreaterThan(0);
  expect(inner.find(isFirst)?.tcp).toMatchObject({ window, names: options, mss: Math.min(original?.mss ?? 0, 1460), scale: original?.scale });
  // One counter for all packets, as in a single network stack.
  const steps = inner.slice(1).map(({ id }, index) => (id - inner[index].id) & 0xffff);
  expect(new Set(steps)).toEqual(new Set([1]));
}));

test("without normalization packets of the client arrive unchanged", () => withNetwork(async (net) => {
  const { sent, arrived } = await observe(net, "windows", false);
  /** @param {Packet[]} packets */
  const bytes = (packets) => packets.filter(({ source }) => source === CLIENT).map((packet) => packet.bytes.toString("hex")).sort();
  expect(bytes(arrived).length).toBeGreaterThan(5);
  expect(bytes(arrived)).toEqual(bytes(sent));
}));
