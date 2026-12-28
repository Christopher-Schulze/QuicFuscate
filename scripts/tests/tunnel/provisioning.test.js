// A server that cannot set up its tunnel device must refuse to run and remove exactly what it created.
import { expect, test } from "bun:test";
import { chmodSync, copyFileSync, mkdirSync } from "node:fs";
import { executable } from "../../tooling/product.js";
import { SERVER_ADDRESS, TUN, withNetwork } from "../../tooling/netns.js";
/** @typedef {import("../../tooling/netns.js").Network} Network */
/** @typedef {import("../../tooling/netns.js").Node} Node */

/** Start a server that must fail, and prove that its device and records are gone. @param {Network} net @param {Node} server @param {{ tun?: string, address?: string, env?: Record<string, string> }} [options] */
async function refusal(net, server, { tun = TUN, address, env } = {}) {
  const output = await server.refused([...net.serverArguments(`${SERVER_ADDRESS}:4433`, tun, address), "--qkey-store", server.path("qkeys.json")], env);
  expect(server.routingRecords()).toEqual([]);
  expect(await server.rules("quicfuscate_rt")).toBe("");
  expect(await server.forwarding()).toBe("0,0");
  return output;
}

/** @param {Node} node @param {string} name */
const hasDevice = (node, name) => node.succeeds(["ip", "link", "show", "dev", name]);

test("rejects unusable names and addresses without touching existing devices", () => withNetwork(async (net) => {
  const { server } = await net.standard();
  await refusal(net, server, { tun: "qf-name-0123456789" });
  expect((await server.run(["ip", "-json", "link", "show"])).output).not.toContain("qf-name");

  await server.run(["ip", "tuntap", "add", "dev", "foreign0", "mode", "tun"]);
  await server.run(["ip", "address", "add", "10.20.5.1/24", "dev", "foreign0"]);
  expect(await refusal(net, server, { tun: "foreign0" })).toContain("already exists");
  expect(await refusal(net, server, { address: "10.20.5" })).toMatch(/address 10\.20\.5\.1 already exists on interface foreign0/);
  expect(await server.hasTunnel()).toBe(false);
  expect(await hasDevice(server, "foreign0")).toBe(true);
}));

test("refuses to run without an uplink, also on the second attempt", () => withNetwork(async (net) => {
  const { server } = await net.standard();
  await server.run(["ip", "route", "del", "default"]);
  for (let attempt = 0; attempt < 2; attempt++) {
    expect(await refusal(net, server)).toContain("no default-route interface was detected");
    expect(await server.hasTunnel()).toBe(false);
  }
}));

test("rolls back when the device disappears during setup", () => withNetwork(async (net) => {
  const { server } = await net.standard();
  // Stands in for another administrator: removes the device whenever the server is about to use the firewall.
  const real = Bun.which("nft", { PATH: "/usr/sbin:/sbin:/usr/bin:/bin" });
  mkdirSync(server.path("bin"));
  const interfering = server.write("bin/nft", `#!${process.execPath}
Bun.spawnSync(["ip", "link", "delete", "dev", ${JSON.stringify(TUN)}]);
process.exit(Bun.spawnSync([${JSON.stringify(real)}, ...process.argv.slice(2)], { stdio: ["inherit", "inherit", "inherit"] }).exitCode);
`);
  chmodSync(interfering, 0o755);
  await refusal(net, server, { env: { PATH: `${server.path("bin")}:/usr/sbin:/sbin:/usr/bin:/bin` } });
  expect(await server.hasTunnel()).toBe(false);
}));

test("refuses without the permission to manage network devices", () => withNetwork(async (net) => {
  const { server } = await net.standard();
  // An unprivileged user cannot enter the private test directory or read its key.
  const binary = server.path("quicfuscate");
  copyFileSync(executable(), binary);
  chmodSync(binary, 0o755);
  chmodSync(net.path("server.key"), 0o644);
  chmodSync(net.path(""), 0o755);
  const owned = server.start(["setpriv", "--reuid", "65534", "--regid", "65534", "--clear-groups", binary, ...net.serverArguments()]);
  expect(await owned.waitForExit()).not.toBe(0);
  expect(owned.output).toMatch(/capabilit|permission|not permitted/i);
  expect(await server.hasTunnel()).toBe(false);
  expect(server.routingRecords()).toEqual([]);
}));
