// Name resolution while connected: answers come through the tunnel or the local proxy, never over the link.
import { expect, test } from "bun:test";
import { waitFor } from "../../tooling/product.js";
import { clientSubnet, SERVER_ADDRESS, TUNNEL, withNetwork } from "../../tooling/netns.js";

/** Refuses every connection, so the local proxy must fail closed instead of asking another resolver. */
const UNREACHABLE_DOH = "https://127.0.0.1:1/dns-query";
const LINK = clientSubnet(1);

test("no plain DNS reaches the link and the previous resolver returns", () => withNetwork(async (net) => {
  const { server, client } = await net.standard(1, { resolver: SERVER_ADDRESS });
  /** Name server the system asks now. */
  const systemResolver = async () => /^nameserver (\S+)$/m.exec((await client.run(["cat", "/etc/resolv.conf"])).output)?.[1] ?? "";
  const vpn = await net.startServer(server, { args: ["--vpn-dns", "127.0.0.1"] });
  await server.serve(["127.0.0.1", SERVER_ADDRESS], "192.0.2.53");
  // Before the connection the same question leaves in the clear and is answered.
  expect(await systemResolver()).toBe(SERVER_ADDRESS);
  expect(await client.dns(await systemResolver())).toEqual({ rcode: 0, address: "192.0.2.53" });

  const connection = await net.connect(vpn, client, { doh: UNREACHABLE_DOH });
  await waitFor("local DNS proxy", () => connection.process.output.includes("Client DoH DNS proxy active"), { needs: [connection.process] });
  const link = await client.capture(client.device, `host ${LINK.v4}.2 or host ${LINK.v6}:2`);

  expect(await client.dns(`${TUNNEL.v4}.1`)).toEqual({ rcode: 0, address: "192.0.2.53" });
  expect(await systemResolver()).toBe("127.0.0.1");
  // The proxy answers with a server failure. It has no other way to resolve.
  expect(await client.dns(await systemResolver())).toEqual({ rcode: 2, address: "" });

  const packets = await link.stop();
  expect(packets.length).toBeGreaterThan(0);
  expect(packets.filter(({ sourcePort, destinationPort }) => sourcePort === 53 || destinationPort === 53)).toEqual([]);

  await connection.stop();
  expect(connection.process.output).toContain("Client DoH DNS proxy stopped and system DNS restored");
  expect(await systemResolver()).toBe(SERVER_ADDRESS);
}));
