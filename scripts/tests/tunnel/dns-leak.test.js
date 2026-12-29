// Name resolution while connected: answers come through the tunnel or the local proxy, never over the link.
import { expect, test } from "bun:test";
import { outsideTunnel, SERVER_ADDRESS, TUNNEL, withNetwork } from "../../tooling/netns.js";

const ANSWER = { rcode: 0, address: "192.0.2.53" };
const VPN_RESOLVER = `${TUNNEL.v4}.1`;
/** The hosts have no systemd-resolved, so the product edits resolv.conf itself. */
const MODES = [
  { mode: "without DoH", doh: undefined, resolver: VPN_RESOLVER, answer: ANSWER },
  // This DoH server refuses every connection. The local proxy must fail closed instead of asking another resolver.
  { mode: "with DoH", doh: "https://127.0.0.1:1/dns-query", resolver: "127.0.0.1", answer: { rcode: 2, address: "" } },
];

test.each(MODES)("$mode no name lookup reaches the link and the previous resolver returns", ({ doh, resolver, answer }) => withNetwork(async (net) => {
  const { server, client } = await net.standard();
  const vpn = await net.startServer(server, { args: ["--vpn-dns", VPN_RESOLVER] });
  await server.serve([VPN_RESOLVER, SERVER_ADDRESS], ANSWER.address);
  // Before the connection the same question leaves in the clear and is answered.
  const before = await client.hostState();
  expect(await client.dns(await client.resolver())).toEqual(ANSWER);

  const connection = await net.connect(vpn, client, { doh });
  const link = await client.capture(client.device, "ip or ip6");
  expect(await client.resolver()).toBe(resolver);
  expect(await client.dns(resolver)).toEqual(answer);
  expect(await client.dns(VPN_RESOLVER)).toEqual(ANSWER);
  const packets = await link.stop();
  expect(packets.length).toBeGreaterThan(0);
  expect(outsideTunnel(packets)).toEqual([]);

  await connection.stop();
  expect(await client.hostState()).toEqual(before);
}));

test("the name of a public DoH server is not looked up in the open, also with a kill switch", () => withNetwork(async (net) => {
  const { server, client } = await net.standard();
  const vpn = await net.startServer(server);
  await server.serve([SERVER_ADDRESS], ANSWER.address);
  const link = await client.capture(client.device, "port 53");
  const connection = await net.connect(vpn, client, { doh: "https://dns.google/dns-query", args: ["--kill-switch"] });
  expect(await client.resolver()).toBe("127.0.0.1");
  expect(await link.stop()).toEqual([]);
  await connection.stop();
}));
