// A server that nobody updated yet: the current client still reaches the last release, whatever browser it looks like.
import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdirSync } from "node:fs";
import { directConfig } from "../../tooling/circuit.js";
import { clientSubnet, PORT, qkeyParts, TUNNEL, withNetwork } from "../../tooling/netns.js";
import { executable } from "../../tooling/product.js";

const RELEASE = "0.6.1";
/** Published server bundles and their SHA-256. @type {Record<string, [string, string]>} */
const BUNDLES = {
  arm64: ["linux-arm64-0.6.1-20261216_034141", "ce43533f7885f8a2e103881682b2f56eca86535f532df1dea6cb97080e7891b8"],
  x64: ["0.6.1-20261216_034239", "4af815d9924c3d418dc4ffcb153ea81b44e60b90f4fc2c7dd0db572b45084615"],
};

/** The release needs glibc 2.39 and does not start on older systems. Newer builds do. */
const GLIBC = Number(/(\d+\.\d+)\s*$/m.exec(Bun.spawnSync(["ldd", "--version"]).stdout.toString().split("\n")[0])?.[1] ?? 0);

test.skipIf(GLIBC < 2.39)("every persona reaches the last released server (the release needs glibc 2.39)", () => withNetwork(async (net) => {
  const [name, checksum] = BUNDLES[process.arch];
  const bundle = `quicfuscate-server-bundle-${name}`;
  const response = await fetch(`https://github.com/Christopher-Schulze/QuicFuscate/releases/download/v${RELEASE}/${bundle}.tar.gz`);
  const archive = Buffer.from(await response.arrayBuffer());
  expect(createHash("sha256").update(archive).digest("hex")).toBe(checksum);
  const folder = net.path("released");
  mkdirSync(folder);
  await Bun.write(`${folder}.tar.gz`, archive);
  expect(Bun.spawnSync(["tar", "-xzf", `${folder}.tar.gz`, "-C", folder, "--strip-components=1"]).exitCode).toBe(0);

  const { server, client } = await net.standard();
  const host = `${clientSubnet(1).v4}.1`;
  const old = await net.startServer(server, { listen: `${host}:${PORT}`, program: `${folder}/bin/quicfuscate` });
  const { id, token } = qkeyParts(await old.issueQKey());
  await server.serve([`${TUNNEL.v4}.1`]);
  for (const [browser, os] of [["chrome", "windows"], ["firefox", "linux"], ["safari", "macos"], ["edge", "windows"]]) {
    const owned = client.start([executable(), "client", "--remote", `${host}:${PORT}`, "--config", directConfig(net, client, { host, id, browser, os })], { QF_HOP: token });
    net.products.push({ node: client, role: "client", process: owned });
    await net.tunnelReady(client, [`${TUNNEL.v4}.2/24`, `${TUNNEL.v6}:2/64`], [`${TUNNEL.v4}.1`], [owned, old.process]);
    await client.tcp(`${TUNNEL.v4}.1`, 2_000_000, 40_000);
    expect((await client.ping(`${TUNNEL.v4}.1`, 10)).loss).toBe(0);
    await owned.stop();
    console.log(`${browser} reached ${RELEASE}`);
  }
}), 150_000);
