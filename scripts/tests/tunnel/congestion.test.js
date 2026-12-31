// Every congestion controller finishes a transfer over a long, lossy and narrow path within a fixed time.
import { describe, expect, test } from "bun:test";
import { TUNNEL, withNetwork } from "../../tooling/netns.js";

const SERVER = `${TUNNEL.v4}.1`;

const paths = {
  clean: ["delay", "20ms", "5ms", "rate", "20mbit"],
  lossy: ["delay", "20ms", "5ms", "loss", "1%", "rate", "20mbit"],
};

// Repair changes the load on the path, so every controller runs without it and together with it.
describe.each(["off", "auto"])("repair %s", (repair) => {
  test.each(["reno", "cubic", "bbr2", "bbr3"])("%s", (algorithm) => withNetwork(async (net) => {
    const args = ["--cc-algorithm", algorithm, "--fec-mode", repair];
    const { server, client } = await net.tunnel({ server: { args }, client: { args } });
    await server.serve([SERVER]);
    for (const [name, path] of Object.entries(paths)) {
      await client.impair(...path);
      const rates = [];
      for (let run = 0; run < 3; run += 1) {
        // The probe ends with an error when the time is over or the content differs.
        const { seconds } = await client.tcp(SERVER, 1_000_000, 20_000);
        rates.push(8 / seconds);
      }
      console.log(`${algorithm}, repair ${repair}, ${name}: ${rates.map((rate) => rate.toFixed(1)).join(" ")} Mbit/s`);
      // A route that grew longer after the login once held BBR3 at 3.5 Mbit/s here.
      if (algorithm.startsWith("bbr")) expect(Math.max(...rates)).toBeGreaterThan(8);
    }
  }));
});

test("stays usable on a bad mobile path", () => withNetwork(async (net) => {
  const { client } = await net.tunnel();
  await client.impair("delay", "100ms", "10ms", "25%", "loss", "5%", "rate", "10mbit");
  expect((await client.ping(SERVER, 60)).loss).toBeLessThan(0.25);
  await client.impair();
  expect((await client.ping(SERVER, 20)).loss).toBeLessThan(0.1);
}));
