// Cost of a release build in a real tunnel: CPU time per delivered byte, throughput and round trips under load.
// One session per arm and run, in alternating order, so a drift of the machine meets every arm alike.
import { readFileSync } from "node:fs";
import { buildExecutable } from "./bench.js";
import { CheckFailure, UsageError } from "./errors.js";
import { runHeavy } from "./heavy.js";
import { SERVER_ADDRESS, TUNNEL, withNetwork } from "./netns.js";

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

/** Where both processes spend their time during one download: functions, then system calls. */
async function profile() {
  await withNetwork(async (net) => {
    const { server, client, vpn, connection } = await net.tunnel();
    const receiver = `${TUNNEL.v4}.2`;
    await client.serve([receiver]);
    await server.tcp(receiver, TRANSFER_BYTES, 120_000);
    for (const [name, product] of /** @type {[string, { process: { child: { pid: number } } }][]} */ ([["client", connection], ["server", vpn]])) {
      const pid = String(product.process.child.pid);
      const data = net.path(`${name}.perf`);
      /** @param {string[]} command */
      const during = async (command) => {
        const observer = Bun.spawn(command, { stdout: "pipe", stderr: "pipe" });
        await server.tcp(receiver, TRANSFER_BYTES, 120_000);
        await server.tcp(receiver, TRANSFER_BYTES, 120_000);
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
      const calls = await during(["strace", "-f", "-c", "-p", pid]);
      console.log(`---- ${name} system calls for ${(2 * TRANSFER_BYTES) / 1e6} MB\n${calls.split("\n").filter((line) => /^\s*[\d%]/.test(line)).slice(0, 14).join("\n")}`);
    }
  });
}

/** @param {string[]} args */
export async function runTunnelBenchmark(args) {
  const [comparison] = args;
  if (args.length !== 1 || (comparison !== "profile" && !Object.hasOwn(COMPARISONS, comparison))) throw new UsageError(`Usage: bun scripts/qf.js bench tunnel <profile | ${Object.keys(COMPARISONS).join(" | ")}>`);
  if (process.platform !== "linux" || process.getuid?.() !== 0) throw new CheckFailure(["UNAVAILABLE: tunnels need Linux and root for network namespaces"]);
  // Names of functions change no instruction, but a new profile setting rebuilds everything once.
  /** @type {Record<string, string>} */
  const symbols = comparison === "profile" ? { CARGO_PROFILE_RELEASE_STRIP: "none", CARGO_PROFILE_RELEASE_DEBUG: "line-tables-only" } : {};
  const { executable } = await buildExecutable({ kind: "bin", name: "quicfuscate" }, { env: symbols });
  await runHeavy([process.execPath, import.meta.path, comparison], { env: { QF_BINARY: executable }, benchmark: true });
}

if (import.meta.main) {
  await (process.argv[2] === "profile" ? profile() : measure(process.argv[2]));
  process.exit(0);
}
