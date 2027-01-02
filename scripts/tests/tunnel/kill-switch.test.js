// Fail-closed firewall of the client. The server host stays reachable the whole time, so any gap would show on the link.
import { expect, test } from "bun:test";
import { symlinkSync } from "node:fs";
import { directConfig } from "../../tooling/circuit.js";
import { executable, waitFor } from "../../tooling/product.js";
import { clientSubnet, INTERNET, outsideTunnel, PORT, qkeyParts, SERVER_ADDRESS, TUN, TUNNEL, withNetwork } from "../../tooling/netns.js";

const HEARTBEAT = 5000;
const LINK = clientSubnet(1);
const RESOLVER = `${TUNNEL.v4}.1`;
const ENDPOINT_RULE = `ip daddr ${SERVER_ADDRESS} udp dport ${PORT} accept`;
const TUNNEL_RULE = `oifname "${TUN}" accept`;

test("nothing leaves outside the tunnel while connected, after a lost server and until the operator cleans up", () => withNetwork(async (net) => {
  const { server, client, internet } = await net.standard();
  await client.run(["nft", "add", "table", "inet", "foreign"]);
  await client.run(["nft", "add", "chain", "inet", "foreign", "kept"]);
  // Without the kill switch all of these work, so their failure below means something.
  const outside = [SERVER_ADDRESS, `${LINK.v6}:1`];
  for (const host of outside) expect(await client.reaches(host)).toBe(true);

  const link = await client.capture(client.device, `src host ${LINK.v4}.2 or src host ${LINK.v6}:2`);
  const vpn = await net.startServer(server, { args: ["--vpn-dns", RESOLVER] });
  await server.serve([RESOLVER, SERVER_ADDRESS], "192.0.2.53");
  await internet.serve([`${INTERNET.v4}.1`]);
  const connection = await net.connect(vpn, client, {
    args: ["--kill-switch", "--heartbeat-timeout-ms", String(HEARTBEAT)], env: { QUICFUSCATE_CLIENT_RECV_DIAGNOSTICS: "1" },
  });
  await waitFor("connected policy", async () => (await client.rules("quicfuscate_ks")).includes(TUNNEL_RULE));
  const rules = await client.rules("quicfuscate_ks");
  for (const rule of ["policy drop", ENDPOINT_RULE, `oifname "${TUN}" ip daddr ${RESOLVER} udp dport 53 accept`, "udp dport 53 drop", "tcp dport 53 drop"]) expect(rules).toContain(rule);

  expect(await client.dns(RESOLVER)).toEqual({ rcode: 0, address: "192.0.2.53" });
  expect(await client.dns(SERVER_ADDRESS)).toBeNull();
  for (const host of outside) expect(await client.reaches(host)).toBe(false);
  expect((await client.tcp(`${INTERNET.v4}.1`, 4096)).peer).toBe(`${INTERNET.v4}.2`);

  // A stopped process keeps its sockets, so the client notices only the silence.
  expect(await client.reaches(RESOLVER, ["-I", TUN])).toBe(true);
  const started = performance.now();
  vpn.process.child.kill("SIGSTOP");
  await waitFor("detected loss", () => connection.process.output.includes("heartbeat timeout"), { timeout: HEARTBEAT + 10_000 });
  await waitFor("closed endpoint", async () => !(await client.rules("quicfuscate_ks")).includes(ENDPOINT_RULE), { timeout: 3000 });
  expect(performance.now() - started).toBeLessThan(HEARTBEAT + 2000);
  expect(Number(/last_activity_elapsed_ms=(\d+)/.exec(connection.process.output)?.[1])).toBeGreaterThanOrEqual(HEARTBEAT);
  expect(await connection.process.waitForExit()).not.toBe(0);

  const blocked = await client.rules("quicfuscate_ks");
  expect(blocked).toContain("policy drop");
  expect(blocked).not.toContain(TUNNEL_RULE);
  for (const host of [...outside, `${INTERNET.v4}.1`]) expect(await client.reaches(host)).toBe(false);

  const packets = await link.stop();
  expect(packets.length).toBeGreaterThan(0);
  expect(outsideTunnel(packets)).toEqual([]);

  const cleanup = client.start([executable(), "client", "--remote", `${SERVER_ADDRESS}:${PORT}`, "--cleanup-firewall"]);
  expect(await cleanup.waitForExit()).toBe(0);
  expect(await client.rules("quicfuscate_ks")).toBe("");
  expect(await client.succeeds(["nft", "list", "chain", "inet", "foreign", "kept"])).toBe(true);
  for (const host of outside) expect(await client.reaches(host)).toBe(true);
}, { faults: true }));

// Whoever stops a client wants the network back, also before the tunnel exists. Only a failure keeps it closed.
test.each(["one server", "a circuit"])("a stop while the client still waits for %s leaves nothing behind", (kind) => withNetwork(async (net) => {
  const { server, client } = await net.standard();
  const before = await client.hostState();
  const vpn = await net.startServer(server);
  const qkey = await vpn.issueQKey();
  const isCircuit = kind === "a circuit";
  // It keeps its socket but never answers.
  vpn.process.child.kill("SIGSTOP");
  const { id, token } = qkeyParts(qkey);
  const owned = isCircuit
    ? client.start([executable(), "client", "--remote", `${SERVER_ADDRESS}:${PORT}`, "--config", directConfig(net, client, { host: SERVER_ADDRESS, id, browser: "chrome", os: "windows" }), "--kill-switch"], { QF_HOP: token })
    : net.startClient(client, qkey, { args: ["--kill-switch"] }).process;
  await waitFor("closed network", async () => (await client.rules("quicfuscate_ks")).includes("policy drop"), { needs: [owned] });
  const waiting = isCircuit ? "QUIC connection established to" : "Sent initial client packet";
  await waitFor("first packet", () => owned.output.includes(waiting), { needs: [owned] });
  expect(await client.reaches(SERVER_ADDRESS)).toBe(false);
  const asked = performance.now();
  owned.child.kill("SIGTERM");
  expect(await owned.waitForExit()).not.toBe(0);
  expect(performance.now() - asked).toBeLessThan(3000);
  expect(await client.rules("quicfuscate_ks")).toBe("");
  expect(await client.hostState()).toEqual(before);
  expect(await client.reaches(SERVER_ADDRESS)).toBe(true);
  vpn.process.child.kill("SIGCONT");
}));

test("the iptables backend applies the same policy and an ordered end removes it", () => withNetwork(async (net) => {
  const config = '[security.firewall]\nbackend = "iptables"\n';
  const nodes = await net.standard();
  const { server, client } = nodes;
  const vpn = await net.startServer(server, { args: ["--config", server.write("firewall.toml", config)] });
  const connection = await net.connect(vpn, client, { args: ["--config", client.write("firewall.toml", config), "--kill-switch"] });
  for (const { process: owned } of [vpn, connection]) {
    expect(owned.output.match(/Firewall backend selected: requested=iptables, selected=iptables/g)).toHaveLength(1);
  }
  /** @param {import("../../tooling/netns.js").Node} node @param {string[]} command */
  const chain = async (node, ...command) => (await node.run(command, { allowFailure: true })).output;
  const serverChains = ["iptables", "ip6tables"].flatMap((program) => [[program, "-S", "QUICFUSCATE_RT"], [program, "-t", "nat", "-S", "QUICFUSCATE_NAT"]]);
  for (const command of serverChains) expect(await chain(server, ...command)).not.toBe("");
  for (const program of ["iptables", "ip6tables"]) {
    await waitFor(`connected ${program} policy`, async () => (await chain(client, program, "-S", "QUICFUSCATE_KS")).includes(`-o ${TUN} -j ACCEPT`));
    const rules = await chain(client, program, "-S", "QUICFUSCATE_KS");
    for (const rule of ["-p udp -m udp --dport 53 -j DROP", "-p tcp -m tcp --dport 53 -j DROP"]) expect(rules).toContain(rule);
    expect(rules.trim()).toEndWith("-j DROP");
    expect(await chain(client, program, "-S", "OUTPUT")).toContain("-j QUICFUSCATE_KS");
  }
  expect(await client.reaches(RESOLVER, ["-I", TUN])).toBe(true);
  for (const host of [SERVER_ADDRESS, `${LINK.v6}:1`]) expect(await client.reaches(host)).toBe(false);

  await connection.stop();
  for (const program of ["iptables", "ip6tables"]) expect(await chain(client, program, "-S")).not.toContain("QUICFUSCATE");
  for (const host of [SERVER_ADDRESS, `${LINK.v6}:1`]) expect(await client.reaches(host)).toBe(true);
  await vpn.stop();
  for (const command of serverChains) expect(await chain(server, ...command)).toBe("");
}));

test("the iptables backend blocks both families again after a lost server", () => withNetwork(async (net) => {
  const { server, client } = await net.standard();
  const config = client.write("firewall.toml", '[security.firewall]\nbackend = "iptables"\n');
  const vpn = await net.startServer(server);
  const connection = await net.connect(vpn, client, { args: ["--config", config, "--kill-switch", "--heartbeat-timeout-ms", "2000"] });
  vpn.process.child.kill("SIGSTOP");
  expect(await connection.process.waitForExit(12_000)).not.toBe(0);
  for (const program of ["iptables", "ip6tables"]) {
    const { output } = await client.run([program, "-S", "QUICFUSCATE_KS"]);
    // Nothing of the connection is left: no server, no tunnel, only this computer itself.
    expect([program, ...output.trim().split("\n")]).toEqual([program, "-N QUICFUSCATE_KS", "-A QUICFUSCATE_KS -o lo -j ACCEPT", "-A QUICFUSCATE_KS -j DROP"]);
  }
  for (const host of [SERVER_ADDRESS, `${LINK.v6}:1`]) expect(await client.reaches(host)).toBe(false);
  const cleanup = client.start([executable(), "client", "--remote", `${SERVER_ADDRESS}:${PORT}`, "--cleanup-firewall"]);
  expect(await cleanup.waitForExit()).toBe(0);
  for (const host of [SERVER_ADDRESS, `${LINK.v6}:1`]) expect(await client.reaches(host)).toBe(true);
}, { faults: true }));

test("a requested firewall backend that is missing stops the server before it changes anything", () => withNetwork(async (net) => {
  const { server } = await net.standard();
  // A search path that offers address configuration but no firewall tool.
  symlinkSync(Bun.which("ip", { PATH: "/usr/sbin:/sbin:/usr/bin:/bin" }) ?? "", server.path("ip"));
  const config = server.write("firewall.toml", '[security.firewall]\nbackend = "nftables"\n');
  const refusal = await server.refused([...net.serverArguments(), "--qkey-store", server.path("qkeys.json"), "--config", config], { PATH: server.directory });
  expect(refusal).toContain("Firewall backend selection failed: requested=nftables, selected=none");
  expect(await server.hasTunnel()).toBe(false);
  expect(server.routingRecords()).toEqual([]);
  expect((await server.run(["nft", "list", "tables"])).output).not.toContain("quicfuscate");
}));
