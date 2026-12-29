// Private packet protection on the wire, checked by an independent decoder with keys that only this test exports.
import { expect, test } from "bun:test";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { executable, OwnedProcess, temporaryDirectory } from "../../tooling/product.js";
import { PORT, SERVER_ADDRESS, TUN, TUNNEL, withNetwork } from "../../tooling/netns.js";

/** Nothing but the tunnel, so every packet on the wire belongs to the exchange under test. */
const PLAIN_STEALTH = `
[stealth]
mode = "manual"
enable_http3_masquerading = false
use_qpack_headers = false
enable_protocol_mimicry = false
enable_traffic_padding = false
enable_timing_obfuscation = false
use_tls_cover = false
enable_doh = false
`;
const REQUIRED = `[crypto]\npacket_protection_mode = "advanced-required"\naead_preference = "aegis"\n${PLAIN_STEALTH}`;
const STANDARD = `[crypto]\npacket_protection_mode = "standard"\n${PLAIN_STEALTH}`;

/**
 * A private directory for the exported keys of both peers.
 * @param {import("../../tooling/netns.js").Network} net
 */
function keyFiles(net) {
  if (!readFileSync(executable()).includes("QUICFUSCATE_PRIVATE_KEY_DUMP")) throw new Error("QF_BINARY needs a build with --features wire-proof");
  const directory = temporaryDirectory();
  /** @param {string} name */
  const path = (name) => join(directory.path, name);
  // The TLS library appends, so the files must exist with private permissions before.
  for (const role of ["server", "client"]) writeFileSync(path(`tls.${role}`), "", { flag: "wx", mode: 0o600 });
  /** @param {string} role */
  const env = (role) => ({ SSLKEYLOGFILE: path(`tls.${role}`), QUICFUSCATE_PRIVATE_KEY_DUMP: path("private") });
  return {
    server: env("server"), client: env("client"),
    /** @param {string} pcap @param {"private" | "standard"} expected */
    prove: async (pcap, expected) => {
      const dumps = readdirSync(directory.path).filter((name) => name.startsWith("private."));
      expect(dumps.length > 0).toBe(expected === "private");
      await using decoder = new OwnedProcess([
        executable("qf-aead-wire-proof"), "--pcap", pcap, "--port", String(PORT), "--expect", expected,
        ...["tls.server", "tls.client"].flatMap((name) => ["--keylog", path(name)]), ...dumps.flatMap((name) => ["--privdump", path(name)]),
      ], { cwd: net.path("") });
      const code = await decoder.waitForExit(60_000);
      if (code !== 0) throw new Error(`wire proof ended with ${code}\n${decoder.tail()}`);
    },
    [Symbol.dispose]: () => {
      directory[Symbol.dispose]();
      expect(existsSync(directory.path)).toBe(false);
    },
  };
}

test("two peers that require it switch to private protection", () => withNetwork(async (net) => {
  using keys = keyFiles(net);
  const { server, client } = await net.standard();
  const vpn = await net.startServer(server, { args: ["--config", server.write("required.toml", REQUIRED)], env: keys.server });
  const wire = await client.capture(client.device, `udp port ${PORT}`);
  await net.connect(vpn, client, { args: ["--config", client.write("required.toml", REQUIRED)], env: keys.client });
  expect((await client.ping(`${TUNNEL.v4}.1`)).loss).toBe(0);
  expect((await server.ping(`${TUNNEL.v4}.2`)).loss).toBe(0);
  const packets = await wire.stop();
  expect(new Set(packets.map(({ sourcePort }) => sourcePort === PORT)).size).toBe(2);
  await keys.prove(wire.path, "private");
}));

test("a peer that requires it leaves a standard server without sending payload and stays blocked", () => withNetwork(async (net) => {
  using keys = keyFiles(net);
  const { server, client } = await net.standard();
  const vpn = await net.startServer(server, { args: ["--config", server.write("standard.toml", STANDARD)], env: keys.server });
  const wire = await client.capture(client.device, `udp port ${PORT}`);
  const before = await client.hostState();
  expect(await client.reaches(SERVER_ADDRESS)).toBe(true);
  const { process: owned } = net.startClient(client, await vpn.issueQKey(), { args: ["--config", client.write("required.toml", REQUIRED), "--kill-switch"], env: keys.client });
  // Keep offering payload until the client gives up on the peer. None of it may get an answer.
  const EXPIRED = "private packet protection negotiation deadline expired";
  const deadline = performance.now() + 20_000;
  while (!owned.output.includes(EXPIRED) && performance.now() < deadline) expect(await client.reaches(`${TUNNEL.v4}.1`, ["-I", TUN])).toBe(false);
  expect(owned.output).toContain(EXPIRED);
  expect((await wire.stop()).length).toBeGreaterThan(0);
  await keys.prove(wire.path, "standard");
  // An unusable connection must not stay open.
  expect(await owned.waitForExit()).not.toBe(0);
  expect(await client.hasTunnel()).toBe(false);
  expect(await client.hostState()).toEqual(before);
  expect(await client.rules("quicfuscate_ks")).toContain("policy drop");
  expect(await client.reaches(SERVER_ADDRESS)).toBe(false);
}));
