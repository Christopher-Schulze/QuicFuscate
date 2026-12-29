// A sender without a QKey meets the cover host behind the address of the real server.
import { expect, test } from "bun:test";
import { join } from "node:path";
import { runProduct, serverConfig, startServer, temporaryDirectory } from "../../tooling/product.js";

/** Open a UDP socket that keeps everything it receives. */
async function endpoint() {
  /** @type {{ text: string, port: number }[]} */
  const received = [];
  const socket = await Bun.udpSocket({ hostname: "127.0.0.1", socket: { data: (_socket, data, port) => { received.push({ text: data.toString("latin1"), port }); } } });
  return { socket, received, [Symbol.dispose]: () => socket.close() };
}

/** A version that no server knows, a truncated Initial and noise. */
const PROBES = ["\xc0\x1a\x2a\x3a\x4a\x08aaaaaaaa\x08bbbbbbbb".padEnd(1200, "\0"), "\xc3\x00\x00\x00\x01\x08cccccccc\x00\x00\x44\x9e".padEnd(1200, "\x01"), "noise"];

test("a scanner gets the answer of the cover host and a client still connects", async () => {
  using directory = temporaryDirectory();
  using cover = await endpoint();
  const config = `${serverConfig()}\n[stealth]\nmode = "stealth"\nreality_cover_targets = ["127.0.0.1:${cover.socket.port}"]\n`;
  await using server = await startServer(directory.path, { config });
  const scanners = [await endpoint(), await endpoint()];
  try {
    for (const [index, probe] of PROBES.entries()) {
      for (const [name, scanner] of scanners.entries()) {
        const before = cover.received.length;
        scanner.socket.send(Buffer.from(probe, "latin1"), server.port, "127.0.0.1");
        for (let wait = 0; cover.received.length === before && wait < 200; wait++) await Bun.sleep(10);
        expect(cover.received[before]?.text).toBe(probe);
        cover.socket.send(`answer ${index} for ${name}`, cover.received[before].port, "127.0.0.1");
        for (let wait = 0; scanner.received.length === index && wait < 200; wait++) await Bun.sleep(10);
        expect(scanner.received[index]).toEqual({ text: `answer ${index} for ${name}`, port: server.port });
      }
    }
    const seen = cover.received.length;
    const { qkey } = await server.issueQKey();
    const { code, output } = await runProduct(directory.path, ["qf-e2e-client", "--qkey", qkey, "--ca-file", join(directory.path, "ca.crt"), "--timeout-ms", "5000"]);
    expect(output).toContain("connected\n");
    expect(code).toBe(0);
    expect(cover.received.length).toBe(seen);
    // Nothing but the answers of the cover host reached the scanners.
    expect(scanners.map(({ received }) => received.length)).toEqual([PROBES.length, PROBES.length]);
  } finally {
    for (const scanner of scanners) scanner.socket.close();
  }
}, 60_000);
