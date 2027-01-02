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

// The controllers once took the 100 ms that they assume at the start for the shortest round trip of a server farther away.
test.each(["bbr2", "bbr3"])("%s uses a fast link to a server on another continent", (algorithm) => withNetwork(async (net) => {
  const args = ["--cc-algorithm", algorithm];
  const { server, client, gateways } = await net.standard();
  const link = ["delay", "100ms", "rate", "50mbit", "limit", "3000"];
  await server.run(["tc", "qdisc", "replace", "dev", gateways[0], "root", "netem", ...link]);
  await client.impair(...link);
  for (const node of [client, server]) await node.run(["sysctl", "-w", "net.ipv4.tcp_congestion_control=cubic"]);
  const vpn = await net.startServer(server, { args });
  await net.connect(vpn, client, { args });
  await server.serve([SERVER]);
  const { seconds } = await client.tcp(SERVER, 20_000_000, 60_000);
  console.log(`${algorithm}: ${(160 / seconds).toFixed(1)} Mbit/s over 200 ms`);
  // 6.7 with that, and 8 to 14 as long as our own queue dropped packets before the sender could react. Now 14 to 24:
  // the TCP connection inside needs most of the time to get going, and where it stops to double differs from run to run.
  expect(160 / seconds).toBeGreaterThan(10);
}), 90_000);

// Datagrams that nothing slows down, so only the tunnel decides what gets through: 16 Mbit/s for 20 s.
const FLOOD = `const socket = await Bun.udpSocket({ connect: { hostname: "${SERVER}", port: 9 } });
const begin = performance.now();
for (let sent = 0; performance.now() - begin < 20_000; await Bun.sleep(2)) {
  for (const due = (performance.now() - begin) * 1.6; sent < due; sent += 1) try { socket.send(new Uint8Array(1250)); } catch { /* the queue is full */ }
}
process.exit(0);`;

// BBR2 once kept a third of such a link. A lost path probe sent the packets over a stream, and a full stream ended the client.
test.each(["bbr2", "bbr3"])("%s keeps its speed on a link that loses every seventh packet", (algorithm) => withNetwork(async (net) => {
  const args = ["--cc-algorithm", algorithm, "--fec-mode", "off"];
  const { server, client, gateways } = await net.standard();
  await server.run(["tc", "qdisc", "replace", "dev", gateways[0], "root", "netem", "delay", "50ms", "rate", "20mbit"]);
  const vpn = await net.startServer(server, { args });
  await client.impair("delay", "50ms", "loss", "14%", "rate", "20mbit", "limit", "3000");
  await net.connect(vpn, client, { args });
  const flood = client.start([process.execPath, client.write("flood.mjs", FLOOD)]);
  const received = async () => {
    /** @type {{ link_type: string, stats64: { rx: { bytes: number } } }[]} */
    const links = JSON.parse((await server.run(["ip", "-s", "-j", "link"])).output);
    return Number(links.find((link) => link.link_type === "none")?.stats64.rx.bytes);
  };
  /** Mbit/s that arrive within this time. @param {number} ms */
  const arriving = async (ms) => {
    const [before, begin] = [await received(), performance.now()];
    await Bun.sleep(ms);
    return ((await received()) - before) * 8 / 1000 / (performance.now() - begin);
  };
  await Bun.sleep(2000);
  const lossy = await arriving(5000);
  await client.impair("delay", "50ms", "loss", "100%", "rate", "20mbit", "limit", "3000");
  await Bun.sleep(4000);
  await client.impair("delay", "50ms", "rate", "20mbit", "limit", "3000");
  // The next probe leaves at most as late as the outage lasted.
  await Bun.sleep(4500);
  const after = await arriving(3000);
  console.log(`${algorithm}: ${lossy.toFixed(1)} of 16 Mbit/s arrive, ${after.toFixed(1)} after an outage of 4 s`);
  expect(lossy).toBeGreaterThan(11);
  expect(after).toBeGreaterThan(12);
  await flood.waitForExit(10_000);
}), 60_000);

// A radio link delivers in time slots. Between two of them no acknowledgement arrives, and the sender once stood still.
test.each(["bbr2", "bbr3"])("%s keeps sending while the acknowledgements wait for their time slot", (algorithm) => withNetwork(async (net) => {
  const args = ["--cc-algorithm", algorithm];
  const { server, client, gateways } = await net.standard();
  for (const node of [client, server]) await node.run(["sysctl", "-w", "net.ipv4.tcp_congestion_control=cubic"]);
  const vpn = await net.startServer(server, { args });
  await server.run(["tc", "qdisc", "replace", "dev", gateways[0], "root", "netem", "delay", "5ms", "limit", "9000", "slot", "40ms", "40ms"]);
  await client.impair("delay", "5ms", "rate", "150mbit", "limit", "3000");
  await net.connect(vpn, client, { args });
  await server.serve([SERVER]);
  const rates = [];
  for (let run = 0; run < 3; run += 1) rates.push(64 / (await client.tcp(SERVER, 8_000_000, 60_000)).seconds);
  console.log(`${algorithm}: ${rates.map((rate) => rate.toFixed(1)).join(" ")} Mbit/s with slots of 40 ms`);
  // 8 to 9 before, about 29 now.
  expect(Math.max(...rates)).toBeGreaterThan(18);
}), 90_000);

test("stays usable on a bad mobile path", () => withNetwork(async (net) => {
  const { client } = await net.tunnel();
  await client.impair("delay", "100ms", "10ms", "25%", "loss", "5%", "rate", "10mbit");
  expect((await client.ping(SERVER, 60)).loss).toBeLessThan(0.25);
  await client.impair();
  expect((await client.ping(SERVER, 20)).loss).toBeLessThan(0.1);
}));

// Most devices use CUBIC, which fills every queue that it finds. The queue of the link stays short, so it is ours that has to.
test("a transfer leaves the round trips of everybody else alone", () => withNetwork(async (net) => {
  const { server, client, gateways } = await net.tunnel();
  for (const node of [client, server]) await node.run(["sysctl", "-w", "net.ipv4.tcp_congestion_control=cubic"]);
  const [serverTunnel, clientTunnel] = [`${TUNNEL.v4}.1`, `${TUNNEL.v4}.2`];
  await server.serve([serverTunnel]);
  await client.serve([clientTunnel]);
  // Room for more than a second of data, as in many routers.
  const link = ["delay", "10ms", "rate", "20mbit", "limit", "3000"];
  await server.run(["tc", "qdisc", "replace", "dev", gateways[0], "root", "netem", ...link]);
  await client.impair(...link);
  for (const [direction, from, host] of /** @type {const} */ ([["download", server, clientTunnel], ["upload", client, serverTunnel]])) {
    await from.tcp(host, 5_000_000, 60_000);
    const [{ seconds }, { medianMs, loss }] = await Promise.all([from.tcp(host, 20_000_000, 60_000), client.ping(serverTunnel, 70)]);
    console.log(`${direction}: ${(160 / seconds).toFixed(1)} Mbit/s, round trip ${medianMs} ms`);
    expect(160 / seconds).toBeGreaterThan(14);
    expect(loss).toBeLessThan(0.03);
    // Without load it is 20 ms. With a single queue and a controller that kept its own it was 90 to 170 ms, now 55 to 85.
    expect(medianMs).toBeLessThan(95);
  }
}));
