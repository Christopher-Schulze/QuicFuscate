// Every congestion controller finishes a transfer over a long, lossy and narrow path within a fixed time.
import { expect, test } from "bun:test";
import { TUNNEL, withNetwork } from "../../tooling/netns.js";

const SERVER = `${TUNNEL.v4}.1`;

test.each(["reno", "cubic", "bbr2", "bbr3"])("%s", (algorithm) => withNetwork(async (net) => {
  // Repair changes the load on the path and has its own test, so it stays out of this one.
  const args = ["--cc-algorithm", algorithm, "--fec-mode", "off"];
  const { server, client } = await net.tunnel({ server: { args }, client: { args } });
  await server.serve([SERVER]);
  await client.impair("delay", "20ms", "5ms", "loss", "1%", "rate", "20mbit");
  // The probe ends with an error when the time is over or the content differs.
  const { seconds } = await client.tcp(SERVER, 1_000_000, 20_000);
  console.log(`${algorithm}: ${(8 / seconds).toFixed(1)} Mbit/s`);
}));

test("stays usable on a bad mobile path", () => withNetwork(async (net) => {
  const { client } = await net.tunnel();
  await client.impair("delay", "100ms", "10ms", "25%", "loss", "5%", "rate", "10mbit");
  expect((await client.ping(SERVER, 60)).loss).toBeLessThan(0.25);
  await client.impair();
  expect((await client.ping(SERVER, 20)).loss).toBeLessThan(0.1);
}));
