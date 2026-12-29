// A credential names a server that clients can reach, and its end is the end of the session.
import { expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import { clientSubnet, PORT, qkeyParts, withNetwork } from "../../tooling/netns.js";

test("a server that listens everywhere issues credentials only with a public address", () => withNetwork(async (net) => {
  const { server, client } = await net.standard();
  const registry = () => (existsSync(server.path("qkeys.json")) ? readFileSync(server.path("qkeys.json"), "utf8") : "");
  const before = registry();
  for (const listen of [`0.0.0.0:${PORT}`, `[::]:${PORT}`]) {
    const vpn = await net.startServer(server, { listen });
    await expect(vpn.issueQKey()).rejects.toThrow("--public-address");
    await vpn.stop();
    expect(registry()).toBe(before);
  }

  const address = `${clientSubnet(1).v4}.1`;
  const vpn = await net.startServer(server, { listen: `0.0.0.0:${PORT}`, args: ["--public-address", address] });
  const { remote } = qkeyParts(await vpn.issueQKey());
  expect(remote).toBe(`${address}:${PORT}`);
  await (await net.connect(vpn, client, { remote })).stop();
}));

test("a session ends shortly after its credential expires", () => withNetwork(async (net) => {
  const LIFETIME = 10;
  const { server, client } = await net.standard();
  const before = await client.hostState();
  const vpn = await net.startServer(server, { args: ["--qkey-ttl-secs", String(LIFETIME)] });
  const issued = performance.now();
  const { process: owned } = await net.connect(vpn, client);
  expect(await owned.waitForExit(LIFETIME * 1000 + 5000)).not.toBe(0);
  // The expiry has a resolution of one second.
  const lifetime = (performance.now() - issued) / 1000;
  expect(lifetime).toBeGreaterThan(LIFETIME - 1);
  expect(lifetime).toBeLessThan(LIFETIME + 3);
  expect(owned.output).toContain("qkey_expired");
  expect(vpn.process.output).toContain("expired; ending the session");
  expect(vpn.process.ended).toBe(false);
  expect(await client.hostState()).toEqual(before);
}));
