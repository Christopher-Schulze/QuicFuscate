// Cost of a release build in a real tunnel: CPU time per delivered byte, throughput and round trips under load.
// One session per arm and run, in alternating order, so a drift of the machine meets every arm alike.
import { readdirSync, readFileSync } from "node:fs";
import { buildExecutable } from "./bench.js";
import { CheckFailure, UsageError } from "./errors.js";
import { runHeavy } from "./heavy.js";
import { CIRCUIT_EXIT, CIRCUIT_LINKS, circuit, relayTo } from "./circuit.js";
import { PORT, SERVER_ADDRESS, TUNNEL, withNetwork } from "./netns.js";
import { executable, parseMetrics, waitFor } from "./product.js";

/** @typedef {{ args?: string[], env?: Record<string, string> }} Arm */
/** @typedef {{ mbits: number, client: number, server: number, median: number, p99: number }} Sample CPU in seconds per gigabyte, round trips in ms */

const FIXED_ACK = { QUICFUSCATE_ACK_THRESHOLD: "8" };
const WITHOUT_CONTROLLER = { QUICFUSCATE_CONTROLLER: "0" };
/** The client receives, so its ACK policy is the one under test. @type {Record<string, Record<string, Arm>>} */
export const COMPARISONS = {
  controller: {
    "adaptive": {},
    "fixed 8": { env: FIXED_ACK },
    "off": { env: WITHOUT_CONTROLLER },
  },
  repair: {
    "repair off": { args: ["--fec-mode", "off"] },
    "repair auto": { args: ["--fec-mode", "auto"] },
  },
  ring: {
    "io_uring on": {},
    "io_uring off": { env: { QUICFUSCATE_IO_URING: "0" } },
  },
  congestion: Object.fromEntries(["reno", "cubic", "bbr2", "bbr3"].map((name) => [name, { args: ["--cc-algorithm", name] }])),
};
/** Lost packets out of a hundred that arrive at the client. */
const PATHS = { clean: 0, "1% loss": 1 };
const TRANSFER_BYTES = 20_000_000;
const TRANSFERS = 3;
const RUNS = 5;

/** CPU seconds that a process used so far. @param {string} stat content of /proc/PID/stat @param {number} ticks per second */
export function cpuSeconds(stat, ticks) {
  // The name of the process may contain spaces and brackets.
  const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
  const [user, system] = [Number(fields[11]), Number(fields[12])];
  if (!Number.isInteger(user) || !Number.isInteger(system)) throw new Error(`unreadable process statistics: ${stat}`);
  return (user + system) / ticks;
}

/** @param {number[]} values */
export function median(values) {
  const sorted = [...values].sort((left, right) => left - right);
  return sorted.length % 2 ? sorted[sorted.length >> 1] : (sorted[sorted.length / 2 - 1] + sorted[sorted.length / 2]) / 2;
}

/** Arm order of one run: every arm is first once before one is first again. @param {string[]} names @param {number} run */
export const orderOf = (names, run) => names.map((_, index) => names[(index + run) % names.length]);

/** @param {Record<string, Sample[]>} results by path and arm @returns {string} */
export function report(results) {
  const lines = ["path and arm".padEnd(26) + "Mbit/s".padStart(9) + "client s/GB".padStart(13) + "server s/GB".padStart(13) + "rtt ms".padStart(9) + "p99 ms".padStart(9)];
  for (const [name, samples] of Object.entries(results)) {
    /** @param {keyof Sample} key @param {number} width @param {number} digits */
    const column = (key, width, digits) => median(samples.map((sample) => sample[key])).toFixed(digits).padStart(width);
    lines.push(name.padEnd(26) + column("mbits", 9, 1) + column("client", 13, 2) + column("server", 13, 2) + column("median", 9, 1) + column("p99", 9, 1));
  }
  return lines.join("\n");
}

/** @param {string} comparison */
async function measure(comparison) {
  const arms = COMPARISONS[comparison];
  const ticks = Number(Bun.spawnSync(["getconf", "CLK_TCK"]).stdout.toString());
  /** @type {Record<string, Sample[]>} */
  const results = Object.fromEntries(Object.keys(PATHS).flatMap((path) => Object.keys(arms).map((arm) => [`${path}, ${arm}`, []])));
  for (let run = 0; run < RUNS; run++) {
    for (const name of orderOf(Object.keys(arms), run)) {
      await withNetwork(async (net) => {
        const options = arms[name];
        const { server, client, vpn, connection, gateways } = await net.tunnel({ server: options, client: options });
        const receiver = `${TUNNEL.v4}.2`;
        await client.serve([receiver]);
        await server.run(["tc", "qdisc", "add", "dev", gateways[0], "root", "netem", "delay", "10ms", "limit", "20000"]);
        /** @param {{ process: { child: { pid: number } } }} product */
        const used = (product) => cpuSeconds(readFileSync(`/proc/${product.process.child.pid}/stat`, "utf8"), ticks);
        // The first transfer only opens the windows.
        await server.tcp(receiver, TRANSFER_BYTES, 120_000);
        for (const [path, loss] of Object.entries(PATHS)) {
          if (loss > 0) await client.lose(SERVER_ADDRESS, loss, 100);
          const before = [used(connection), used(vpn)];
          let seconds = 0;
          const load = async () => {
            for (let index = 0; index < TRANSFERS; index++) seconds += (await server.tcp(receiver, TRANSFER_BYTES, 120_000)).seconds;
          };
          const [, ping] = await Promise.all([load(), client.ping(`${TUNNEL.v4}.1`, 30)]);
          const gigabytes = (TRANSFERS * TRANSFER_BYTES) / 1e9;
          results[`${path}, ${name}`].push({
            mbits: (gigabytes * 8000) / seconds, client: (used(connection) - before[0]) / gigabytes, server: (used(vpn) - before[1]) / gigabytes,
            median: ping.medianMs, p99: ping.p99Ms,
          });
          if (loss > 0) await client.endLoss();
        }
      });
    }
    console.log(`run ${run + 1} of ${RUNS} done`);
  }
  console.log(report(results));
  console.log(`samples ${JSON.stringify(results)}`);
}

/**
 * Where both processes spend their time during a transfer: functions, then system calls.
 * @param {"download" | "upload"} direction @param {boolean} [ofEngine] instead of the command-line client
 */
async function profile(direction, ofEngine = false) {
  await withNetwork(async (net) => {
    const { server, client, vpn, connection } = await (ofEngine ? engineTunnel(net) : net.tunnel());
    const [sender, target, receiver] = direction === "download" ? [server, client, `${TUNNEL.v4}.2`] : [client, server, `${TUNNEL.v4}.1`];
    await target.serve([receiver]);
    await sender.tcp(receiver, TRANSFER_BYTES, 120_000);
    for (const [name, product] of /** @type {[string, { process: { child: { pid: number } } }][]} */ ([["client", connection], ["server", vpn]])) {
      const pid = String(product.process.child.pid);
      const data = net.path(`${name}.perf`);
      /** @param {string[]} command */
      const during = async (command) => {
        const observer = Bun.spawn(command, { stdout: "pipe", stderr: "pipe" });
        await sender.tcp(receiver, TRANSFER_BYTES, 120_000);
        await sender.tcp(receiver, TRANSFER_BYTES, 120_000);
        observer.kill("SIGINT");
        const [output, errors] = await Promise.all([new Response(observer.stdout).text(), new Response(observer.stderr).text()]);
        await observer.exited;
        return output + errors;
      };
      await during(["perf", "record", "-F", "1999", "-g", "-o", data, "-p", pid]);
      for (const order of [["--no-children", "-g", "none"], ["--children", "-g", "none"]]) {
        const { stdout } = Bun.spawnSync(["perf", "report", "--stdio", "--percent-limit", "0.7", ...order, "-i", data]);
        console.log(`---- ${name} ${order[0]}\n${stdout.toString().split("\n").filter((line) => line.trim() && !line.startsWith("#")).slice(0, 60).join("\n")}`);
      }
      // The largest functions with those that call them. Libraries without symbols show up as addresses.
      const callers = Bun.spawnSync(["perf", "report", "--stdio", "--no-inline", "--percent-limit", "1.5", "--no-children", "-g", "caller,0.5,callee,function,percent", "--max-stack", "12", "-i", data]);
      console.log(`---- ${name} callers\n${callers.stdout.toString().split("\n").filter((line) => line.trim() && !line.startsWith("#")).slice(0, 90).join("\n")}`);
      const calls = await during(["strace", "-f", "-c", "-p", pid]);
      console.log(`---- ${name} system calls for ${(2 * TRANSFER_BYTES) / 1e6} MB\n${calls.split("\n").filter((line) => /^\s*[\d%]/.test(line)).slice(0, 14).join("\n")}`);
    }
  });
}

/** Times that a process went to sleep so far, over all of its threads. @param {number} pid */
const sleeps = (pid) => readdirSync(`/proc/${pid}/task`).reduce((sum, thread) => sum + Number(/^voluntary_ctxt_switches:\s+(\d+)/m.exec(readFileSync(`/proc/${pid}/task/${thread}/status`, "utf8"))?.[1]), 0);

/** Round trips and a burst of answers over circuits of growing length, on links without delay. */
async function hops() {
  /** @type {number[]} */
  const medians = [];
  for (const length of [1, 2, 3]) {
    await withNetwork(async (net) => {
      const nodes = [await net.addNode("client")];
      for (let index = 0; index < length; index++) {
        nodes.push(await net.addNode(`hop${index + 1}`));
        await net.link(nodes[index], nodes[index + 1], CIRCUIT_LINKS[index]);
      }
      const [client, exit] = [nodes[0], nodes[length]];
      // A server that opens a tunnel needs a way out.
      await net.defaultRoute(exit, CIRCUIT_LINKS[length - 1]);
      const servers = [];
      for (const [index, node] of nodes.slice(1).entries()) {
        const listen = `${CIRCUIT_LINKS[index].v4}.2:${PORT}`;
        servers.push(await net.startServer(node, node === exit ? { listen } : { listen, tunnel: false, env: relayTo(CIRCUIT_LINKS[index + 1]) }));
      }
      const { config, tokens } = await circuit(net, client, servers);
      const owned = client.start([executable(), "client", "--remote", `${CIRCUIT_LINKS[0].v4}.2:${PORT}`, "--config", config], tokens);
      net.products.push({ node: client, role: "client", process: owned });
      await net.tunnelReady(client, [`${TUNNEL.v4}.2/24`, `${TUNNEL.v6}:2/64`], [CIRCUIT_EXIT.v4], [owned, ...servers.map((server) => server.process)], 60_000);
      await exit.serve([CIRCUIT_EXIT.v4]);
      const { loss, medianMs, p99Ms } = await client.ping(CIRCUIT_EXIT.v4, 1000, [], 0.02);
      const before = servers.map((server) => sleeps(server.process.child.pid));
      const burst = await client.udp(CIRCUIT_EXIT.v4, { count: 1000, rate: 20_000, size: 300 });
      const woken = servers.map((server, index) => sleeps(server.process.child.pid) - before[index]);
      medians.push(medianMs);
      console.log(`${length} hops: median ${medianMs} ms, p99 ${p99Ms} ms, lost ${loss * 100}%; burst of 1000 answers: ${burst.received} received, ${burst.reordered} out of order, ${(burst.seconds * 1000).toFixed(0)} ms, sleeps per server ${woken.join(", ")}`);
    });
  }
  console.log(`added median per relay: ${medians.slice(1).map((value, index) => (value - medians[index]).toFixed(2)).join(" and ")} ms`);
}

/**
 * A server and the engine of the desktop application with an open tunnel.
 * @param {import("./netns.js").Network} net @param {Record<string, string>} [env] of the engine @param {Record<string, string>} [serverEnv]
 * @param {number} [holdMs]
 */
async function engineTunnel(net, env = {}, serverEnv = {}, holdMs = 120_000) {
  const { server, client } = await net.standard();
  const vpn = await net.startServer(server, { env: serverEnv });
  const connection = { process: client.start([executable("qf-e2e-desktop"), "--qkey", await vpn.issueQKey(), "--hold-ms", String(holdMs)], { QF_E2E_CA_FILE: net.path("ca.crt"), ...env }) };
  net.products.push({ node: client, role: "engine", ...connection });
  const needs = [connection.process];
  await waitFor("the engine", async () => connection.process.output.includes("connected bytes_sent="), { timeout: 30_000, needs });
  await waitFor("the tunnel", () => server.reaches(`${TUNNEL.v4}.2`), { timeout: 10_000, needs });
  return { server, client, vpn, connection };
}

/** Seconds since the start that all cores of this machine together had nothing to do. @param {number} ticks */
const idleSeconds = (ticks) => Number(readFileSync("/proc/stat", "utf8").split(/\s+/, 5)[4]) / ticks;

/**
 * The engine inside of the desktop application next to the command-line client, in both directions: speed, CPU time of
 * both ends, time without any work and TCP segments that were sent twice.
 */
async function engine() {
  const ticks = Number(Bun.spawnSync(["getconf", "CLK_TCK"]).stdout.toString());
  /** @type {Record<string, (net: import("./netns.js").Network) => ReturnType<typeof engineTunnel>>} */
  const arms = {
    ...Object.fromEntries(Object.entries(COMPARISONS.ring).map(([name, { env }]) => [`engine, ${name}`, (net) => engineTunnel(net, env)])),
    "engine, server without packet limit": (net) => engineTunnel(net, {}, { QUICFUSCATE_RATE_LIMIT_PPS: "1000000" }),
    "command line": (net) => net.tunnel(),
  };
  const columns = ["Mbit/s", "client s/GB", "server s/GB", "idle s/GB", "sent twice"];
  /** @type {Record<string, number[][]>} */
  const results = Object.fromEntries(["download", "upload"].flatMap((direction) => Object.keys(arms).map((arm) => [`${direction}, ${arm}`, []])));
  for (let run = 0; run < RUNS; run++) {
    for (const arm of orderOf(Object.keys(arms), run)) await withNetwork(async (net) => {
      const { server, client, vpn, connection } = await arms[arm](net);
      const [gateway, address] = [`${TUNNEL.v4}.1`, `${TUNNEL.v4}.2`];
      await Promise.all([client.serve([address]), server.serve([gateway])]);
      for (const [name, sender, target] of /** @type {const} */ ([["download", server, address], ["upload", client, gateway]])) {
        const repeated = async () => {
          const [names, values] = (await sender.run(["grep", "^Tcp:", "/proc/net/snmp"])).output.trim().split("\n").map((line) => line.split(" "));
          return Number(values[names.indexOf("RetransSegs")]);
        };
        const counters = async () => [...[connection, vpn].map(({ process }) => cpuSeconds(readFileSync(`/proc/${process.child.pid}/stat`, "utf8"), ticks)), idleSeconds(ticks)];
        await sender.tcp(target, TRANSFER_BYTES, 120_000);
        const [twice, before] = [await repeated(), await counters()];
        let seconds = 0;
        for (let index = 0; index < TRANSFERS; index++) seconds += (await sender.tcp(target, TRANSFER_BYTES, 120_000)).seconds;
        const [after, gigabytes] = [await counters(), (TRANSFERS * TRANSFER_BYTES) / 1e9];
        results[`${name}, ${arm}`].push([(gigabytes * 8000) / seconds, ...after.map((value, index) => (value - before[index]) / gigabytes), (await repeated()) - twice]);
      }
    });
  }
  for (const [name, samples] of Object.entries(results)) {
    console.log(`${name}: ${columns.map((column, index) => `${column} ${median(samples.map((sample) => sample[index])).toFixed(1)}`).join(", ")}; Mbit/s ${samples.map(([mbits]) => mbits.toFixed(0)).join(" ")}`);
  }
}

/**
 * One connection that carries traffic in both directions until its keys changed twice, which takes 2^22 packets each
 * time, about 12 GB in all. Reports speed and resources after every gigabyte, so that a leak or a stall is visible.
 */
async function soak() {
  const [UPDATES, STEP_BYTES, MOST_STEPS] = [2, 1_000_000_000, 40];
  await withNetwork(async (net) => {
    const { server, client, vpn, connection } = await engineTunnel(net, {}, {}, 3_600_000);
    const [gateway, address] = [`${TUNNEL.v4}.1`, `${TUNNEL.v4}.2`];
    await Promise.all([client.serve([address]), server.serve([gateway])]);
    /** @param {number} pid */
    const resources = (pid) => `${readdirSync(`/proc/${pid}/fd`).length} files, ${readdirSync(`/proc/${pid}/task`).length} threads, ${/^VmRSS:\s+(\d+)/m.exec(readFileSync(`/proc/${pid}/status`, "utf8"))?.[1]} KiB`;
    for (let step = 1, updates = 0; updates < UPDATES; step++) {
      if (step > MOST_STEPS) throw new CheckFailure([`only ${updates} key updates after ${MOST_STEPS} GB`]);
      // Every third gigabyte goes up, so that both ends send data with their new keys.
      const [name, sender, target] = step % 3 === 0 ? /** @type {const} */ (["up", client, gateway]) : /** @type {const} */ (["down", server, address]);
      const { seconds } = await sender.tcp(target, STEP_BYTES, 300_000);
      for (const { process } of [connection, vpn]) if (process.ended) throw new CheckFailure([`a process ended after ${step} GB`]);
      const counters = parseMetrics(await server.probe("http", { url: "http://127.0.0.1:9898/telemetry" }));
      const [started, exceeded] = ["updates_started", "limit_exceeded"].map((name) => counters.get(`quicfuscate_quic_key_${name}_total`));
      if (started === undefined || exceeded !== 0) throw new CheckFailure([`key updates ${started}, keys over their limit ${exceeded}`]);
      updates = started;
      const [engine, gate] = [connection, vpn].map(({ process }) => resources(process.child.pid));
      console.log(`${step} GB ${name}: ${((STEP_BYTES * 8) / 1e6 / seconds).toFixed(0)} Mbit/s, ${updates} key updates; engine ${engine}; server ${gate}`);
    }
    if (!(await client.reaches(gateway))) throw new CheckFailure(["the tunnel carries nothing after the last key update"]);
  });
}

/** How often a server without clients wakes up. */
async function idle() {
  for (const shards of ["1", "4"]) {
    await withNetwork(async (net) => {
      const { server } = await net.standard();
      const vpn = await net.startServer(server, { env: { QUICFUSCATE_RX_SHARDS: shards } });
      await Bun.sleep(5000);
      const { pid } = vpn.process.child;
      const before = sleeps(pid);
      await Bun.sleep(20_000);
      console.log(`${shards} shards, no client: ${((sleeps(pid) - before) / 20).toFixed(1)} wakeups per second`);
    });
  }
}

/** How long the DNS of a tunnel takes while nothing else happens, next to a ping over the same way. */
async function dns() {
  await withNetwork(async (net) => {
    const { server, client } = await net.standard();
    const resolver = `${TUNNEL.v4}.1`;
    const vpn = await net.startServer(server, { args: ["--vpn-dns", resolver] });
    await server.serve([resolver], "192.0.2.53");
    await net.connect(vpn, client);
    const own = await server.dnsTimes(resolver, { count: 100, pauseMs: 20 });
    const times = await client.dnsTimes(resolver, { count: 200, pauseMs: 100 });
    const ping = await client.ping(resolver, 200, [], 0.1);
    const of = (/** @type {number[]} */ values) => `median ${values[values.length >> 1].toFixed(2)} ms, p99 ${values[Math.ceil(values.length * 0.99) - 1].toFixed(2)} ms`;
    console.log(`DNS through the tunnel: ${of(times)}; the resolver alone: ${of(own)}; ping: median ${ping.medianMs} ms, p99 ${ping.p99Ms} ms`);
  });
}

/** Uploads of a growing number of clients at once. The volume stays the same, so only the number of connections differs. */
async function clients() {
  const ticks = Number(Bun.spawnSync(["getconf", "CLK_TCK"]).stdout.toString());
  for (const count of [1, 8, 32]) {
    await withNetwork(async (net) => {
      const { server, clients: nodes } = await net.standard(count);
      const vpn = await net.startServer(server);
      for (const [index, node] of nodes.entries()) await net.connect(vpn, node, { host: index + 2 });
      const gateway = `${TUNNEL.v4}.1`;
      await server.serve([gateway]);
      const { pid } = vpn.process.child;
      const upload = async (/** @type {number} */ bytes) => {
        const started = performance.now();
        await Promise.all(nodes.map((node) => node.tcp(gateway, Math.floor(bytes / count), 120_000)));
        return (performance.now() - started) / 1000;
      };
      await upload(16_000_000);
      const before = cpuSeconds(readFileSync(`/proc/${pid}/stat`, "utf8"), ticks);
      let seconds = 0;
      const load = async () => {
        for (let run = 0; run < 3; run++) seconds += await upload(32_000_000);
      };
      const [, ping] = await Promise.all([load(), nodes[0].ping(gateway, 200, [], 0.03)]);
      const used = cpuSeconds(readFileSync(`/proc/${pid}/stat`, "utf8"), ticks) - before;
      const resident = /^VmRSS:\s+(\d+)/m.exec(readFileSync(`/proc/${pid}/status`, "utf8"))?.[1];
      console.log(`${count} clients: ${(768 / seconds).toFixed(0)} Mbit/s, server ${(used / 0.096).toFixed(1)} s/GB, ${(Number(resident) / 1024).toFixed(0)} MiB, rtt ${ping.medianMs} ms, p99 ${ping.p99Ms} ms, lost ${(ping.loss * 100).toFixed(0)}%`);
    });
  }
}

/** Measurements that compare no arms. @type {Record<string, () => Promise<void>>} */
const SINGLE = { profile: () => profile("download"), "profile-upload": () => profile("upload"), "profile-engine-upload": () => profile("upload", true), hops, idle, dns, clients, engine, "engine-soak": soak };

/** @param {string[]} args */
export async function runTunnelBenchmark(args) {
  const [comparison] = args;
  if (args.length !== 1 || (!Object.hasOwn(SINGLE, comparison) && !Object.hasOwn(COMPARISONS, comparison))) throw new UsageError(`Usage: bun scripts/qf.js bench tunnel <${[...Object.keys(SINGLE), ...Object.keys(COMPARISONS)].join(" | ")}>`);
  if (process.platform !== "linux" || process.getuid?.() !== 0) throw new CheckFailure(["UNAVAILABLE: tunnels need Linux and root for network namespaces"]);
  // Names of functions change no instruction. The profile needs them, and a second setting would build everything twice.
  const symbols = { CARGO_PROFILE_RELEASE_STRIP: "none", CARGO_PROFILE_RELEASE_DEBUG: "line-tables-only" };
  const extra = comparison.includes("engine") ? ["--features", "engine-probe"] : [];
  const { executable } = await buildExecutable({ kind: "bin", name: "quicfuscate" }, { env: symbols, extra });
  // It lies beside the product, where the measurement looks for it.
  if (comparison.includes("engine")) await buildExecutable({ kind: "bin", name: "qf-e2e-desktop" }, { env: symbols, extra });
  await runHeavy([process.execPath, import.meta.path, comparison], { env: { QF_BINARY: executable }, benchmark: true });
}

if (import.meta.main) {
  await (SINGLE[process.argv[2]]?.() ?? measure(process.argv[2]));
  process.exit(0);
}
