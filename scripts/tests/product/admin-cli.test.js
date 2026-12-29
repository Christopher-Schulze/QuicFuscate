// The control CLI against the server of the same build, over the real Unix socket.
import { expect, test } from "bun:test";
import { runProduct, startServer, temporaryDirectory } from "../../tooling/product.js";

test.skipIf(process.platform === "win32")("quicfuscate-ctl reads and controls a running server (Windows has no control socket)", async () => {
  using directory = temporaryDirectory();
  await using server = await startServer(directory.path);
  /** @param {string[]} command */
  const ctl = (...command) => runProduct(directory.path, ["quicfuscate-ctl", ...command], { QUICFUSCATE_CTL_SOCKET: server.socketPath });

  const status = await ctl("status");
  expect(status.output).toMatch(/^QuicFuscate Server v\d+\.\d+\.\d+\nStatus: Running\nUptime: .+\nClients: 0\/0\nTraffic: .+ down \/ .+ up\n/);
  expect(status.code).toBe(0);
  expect(await ctl("clients")).toMatchObject({ code: 0, output: expect.stringContaining("No clients connected") });

  expect((await ctl("no-such-command")).code).not.toBe(0);
  // The server only schedules a disconnect, so an unknown session is no error.
  expect(await ctl("kick", "session:999999")).toMatchObject({ code: 0, output: expect.stringContaining("scheduled for disconnect") });

  expect((await ctl("shutdown")).code).toBe(0);
  expect(await server.process.waitForExit()).toBe(0);
  expect((await ctl("status")).code).not.toBe(0);
});
