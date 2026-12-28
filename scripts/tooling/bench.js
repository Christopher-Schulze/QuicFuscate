// Named benchmarks of real product code. Builds under the normal limits, measures at full speed and compares with the
// stored baseline of this host. A benchmark without a matching baseline is reported as such and never passes.
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync } from "node:fs";
import { cpus } from "node:os";
import { dirname, join } from "node:path";
import { CheckFailure, UsageError } from "./errors.js";
import { runHeavy } from "./heavy.js";
import { REPO_ROOT } from "./repo.js";

/**
 * @typedef {{ kind: "bench" | "bin" | "example" | "lib", name: string, features?: string }} Target
 * @typedef {{ value: number, unit: string }} Metric
 * @typedef {Record<string, Metric>} Cells measured value per benchmark case
 * @typedef {{ commit: string, rustc: string, features: string, cells: Cells }} Baseline
 * @typedef {object} Benchmark
 * @property {string} summary
 * @property {Target} target
 * @property {string[]} [cells] Criterion only: patterns for case ids, each must match at least one measured case
 * @property {string[]} [args] other programs: the exact workload
 * @property {(output: string) => Cells} [parse] other programs: validates the report and returns its metrics
 */

const LATENCY_LIMIT = 0.10;
const THROUGHPUT_LIMIT = 0.05;

/** @type {Record<string, { base: string, scale: number, better: "lower" | "higher" }>} */
const UNITS = {
  ns: { base: "ns", scale: 1, better: "lower" },
  us: { base: "ns", scale: 1e3, better: "lower" },
  ms: { base: "ns", scale: 1e6, better: "lower" },
  s: { base: "ns", scale: 1e9, better: "lower" },
  "B/s": { base: "B/s", scale: 1, better: "higher" },
  "MB/s": { base: "B/s", scale: 1e6, better: "higher" },
  "MiB/s": { base: "B/s", scale: 1024 * 1024, better: "higher" },
  "elem/s": { base: "elem/s", scale: 1, better: "higher" },
};

/** @type {Target} */
const REGRESSION = { kind: "bench", name: "ci_regression", features: "benches" };
/** @type {Target} */
const FEC = { kind: "bench", name: "fec_pipeline", features: "benches" };
const POOL_ITERATIONS = 5_000_000;
const COMPRESSIONS = 2_000;
const UDP = { batches: 20_000, batch: 32 };

/** @type {Record<string, Benchmark>} */
export const BENCHMARKS = {
  aead: {
    summary: "Packet seal and open, private AEGIS and rustls keys",
    target: REGRESSION,
    cells: ["data_aead_single_seal_batch/", "data_aead_single_open_batch/", "data_aead_batch8_seal/", "data_aead_batch8_open/", "rustls_standard_packet_key/"],
  },
  connection: {
    summary: "1-RTT packet from send to receive in memory, plain, rustls and stealth",
    target: REGRESSION,
    cells: ["connection_1rtt_send_recv/", "connection_rustls_standard_1rtt/", "connection_1rtt_stealth_compare/"],
  },
  handshake: {
    summary: "Verified TLS handshake in memory, software cost only",
    target: REGRESSION,
    cells: ["connection_tls_handshake/"],
  },
  stream: {
    summary: "STREAM frames, stream scheduler, packet numbers, connection ids, Retry",
    target: REGRESSION,
    cells: ["stream_frame_encoding/.*_direct_writer$", "stream_scheduler_multistream/", "packet_number/", "varint/", "transport_connection_id_set/", "transport_retry_receive/"],
  },
  "ack-accounting": {
    summary: "ACK accounting with up to 10240 packets in flight",
    target: REGRESSION,
    cells: ["ack_sent_byte_accounting/"],
  },
  ack: {
    summary: "ACK recovery, generation, parsing and encoding",
    target: { kind: "bench", name: "ack_pipeline", features: "benches" },
    cells: ["recovery_ack_steady/", "recovery_ack_loss_64$", "pnspace_ack_emit/", "frame_ack_parse/", "frame_ack_emit/"],
  },
  "fec-send": {
    summary: "Long-lived FEC send path, repair burst and wire envelope",
    target: FEC,
    cells: ["fec_send_reuse_hot_path/", "fec_off_policy_fast_path/", "fec_window_fill_burst/", "fec_wire_envelope/"],
  },
  "fec-recover": {
    summary: "GF(256) decoder: peeling and Wiedemann",
    target: FEC,
    cells: ["fec_peeling/", "fec_wiedemann_allocations/"],
  },
  "fec-recover16": {
    summary: "GF(65536) decoder: elimination with two lost packets per window",
    target: REGRESSION,
    cells: ["fec_decode16_elimination/"],
  },
  stealth: {
    summary: "Padding decision and Brain policy",
    target: REGRESSION,
    cells: ["transport_stealth_padding_decision/", "brain_apply_policy/", "brain_packet_observer/"],
  },
  fingerprint: {
    summary: "Raw-IP fingerprint normalizer, fails on any allocation",
    target: { kind: "bench", name: "fingerprint_normalizer", features: "benches" },
    cells: ["fingerprint_normalizer/"],
  },
  dns: {
    summary: "Synthetic SERVFAIL response",
    target: { kind: "bench", name: "dns_forwarding", features: "benches" },
    cells: ["dns_forwarding/synthetic_servfail_response$"],
  },
  entropy: {
    summary: "Secure random fill",
    target: REGRESSION,
    cells: ["rng_fill/"],
  },
  pool: {
    summary: "Warm memory pool: allocate, touch and free one block",
    target: { kind: "bin", name: "quicfuscate", features: "benches" },
    args: ["pool-bench", "--iterations", `${POOL_ITERATIONS}`, "--payload", "1400", "--warmup", "10000", "--json"],
    parse: (output) => {
      const report = lastJsonLine(output);
      requireWork("pool-bench iterations", report.items, POOL_ITERATIONS);
      return { "pool/alloc_touch_free_1400B": metric(report.duration_ms / report.items, "ms") };
    },
  },
  compression: {
    summary: "Pooled zstd compression of 256 KiB text",
    target: { kind: "example", name: "compress_bench" },
    args: ["--dataset", "text", "--size", "262144", "--iterations", `${COMPRESSIONS}`, "--json"],
    parse: (output) => {
      const report = lastJsonLine(output);
      requireWork("compressed payloads", report.successes, COMPRESSIONS);
      return { "compression/text_256KiB": metric(report.throughput_mib_s, "MiB/s") };
    },
  },
  "udp-send": {
    summary: "Batched UDP send rate on loopback, not the delivered rate",
    target: { kind: "bin", name: "harness", features: "process-probes" },
    args: ["udp-throughput", "--size", "1400", "--iters", `${UDP.batches}`, "--batch", `${UDP.batch}`],
    parse: (output) => {
      const report = Object.fromEntries([...output.matchAll(/(\w+)=(\S+)/g)].map(([, key, value]) => [key, value]));
      // The harness exits 0 after a send error and skips full socket buffers, so the counts decide.
      requireWork("sent packets", Number(report.sent_packets), UDP.batches * UDP.batch);
      if (!(Number(report.recv_bytes) > 0)) throw new CheckFailure(["the UDP receiver got nothing"]);
      return { "udp_send/1400B_batch32": metric(Number(report.throughput_MiBps), "MiB/s") };
    },
  },
};

/** @param {string} output */
function lastJsonLine(output) {
  const line = output.trim().split("\n").at(-1) ?? "";
  try {
    return JSON.parse(line);
  } catch {
    throw new CheckFailure([`expected a JSON report, got: ${line.slice(0, 200)}`]);
  }
}

/** @param {string} what @param {unknown} actual @param {number} expected */
function requireWork(what, actual, expected) {
  if (actual !== expected) throw new CheckFailure([`${what}: expected ${expected}, got ${actual}`]);
}

/**
 * A metric in its base unit. Zero, negative and non-finite values are no measurement.
 * @param {number} value
 * @param {string} unit
 * @returns {Metric}
 */
export function metric(value, unit) {
  const definition = UNITS[unit];
  if (!definition) throw new CheckFailure([`unknown unit: ${unit}`]);
  if (!Number.isFinite(value) || value <= 0) throw new CheckFailure([`not a measurement: ${value} ${unit}`]);
  return { value: value * definition.scale, unit: definition.base };
}

/**
 * Compare in the direction of the unit. Every baseline case must have been measured again.
 * @param {Cells} measured
 * @param {Cells} baseline
 */
export function compare(measured, baseline) {
  /** @type {string[]} */
  const problems = [];
  /** @type {string[]} */
  const unbaselined = [];
  for (const [id, current] of Object.entries(measured)) {
    if (!baseline[id]) {
      unbaselined.push(id);
      continue;
    }
    const now = metric(current.value, current.unit);
    const before = metric(baseline[id].value, baseline[id].unit);
    if (now.unit !== before.unit) {
      problems.push(`${id}: measured in ${now.unit}, baseline in ${before.unit}`);
      continue;
    }
    const lowerIsBetter = UNITS[now.unit].better === "lower";
    const worse = lowerIsBetter ? now.value / before.value - 1 : 1 - now.value / before.value;
    const limit = lowerIsBetter ? LATENCY_LIMIT : THROUGHPUT_LIMIT;
    if (worse > limit) problems.push(`${id}: ${(worse * 100).toFixed(1)}% worse than the baseline, limit ${limit * 100}%`);
  }
  for (const id of Object.keys(baseline)) if (!measured[id]) problems.push(`${id}: in the baseline but not measured`);
  return { problems, unbaselined };
}

/**
 * Read all Criterion results below one fresh directory. Cases with a declared throughput are judged by it, others by time.
 * @param {string} home
 * @param {string[]} patterns
 * @returns {Cells}
 */
export function readCriterion(home, patterns) {
  /** @type {Cells} */
  const cells = {};
  const reports = existsSync(home) ? [...new Bun.Glob("**/new/benchmark.json").scanSync({ cwd: home })].sort() : [];
  for (const path of reports) {
    const benchmark = JSON.parse(readFileSync(join(home, path), "utf8"));
    const estimates = JSON.parse(readFileSync(join(home, dirname(path), "estimates.json"), "utf8"));
    const time = metric((estimates.slope ?? estimates.mean).point_estimate, "ns");
    const [kind, amount] = Object.entries(benchmark.throughput ?? {})[0] ?? [];
    cells[benchmark.full_id] = kind ? metric((Number(amount) / time.value) * 1e9, kind === "Elements" ? "elem/s" : "B/s") : time;
  }
  const missing = patterns.filter((pattern) => !Object.keys(cells).some((id) => new RegExp(`^${pattern}`).test(id)));
  if (missing.length > 0) throw new CheckFailure(missing.map((pattern) => `no case was measured for ${pattern}`));
  return cells;
}

/**
 * @param {Target} target
 * @param {string[]} [extra]
 */
export function buildCommand({ kind, name, features }, extra = []) {
  const mode = { bench: ["bench", "--no-run", "--bench", name], bin: ["build", "--release", "--bin", name], example: ["build", "--release", "--example", name], lib: ["test", "--no-run", "--lib"] }[kind];
  return ["cargo", ...mode, "--locked", ...(features ? ["--features", features] : []), ...extra];
}

/**
 * Pick the one executable Cargo reports for a target.
 * @param {any[]} messages
 * @param {Target} target
 * @returns {string}
 */
export function selectExecutable(messages, { kind, name }) {
  const found = messages.filter((message) => message.reason === "compiler-artifact" && message.executable && message.target.kind.includes(kind) && message.target.name === name);
  if (found.length !== 1) throw new CheckFailure([`Cargo reported ${found.length} executables for ${kind} ${name}`]);
  return found[0].executable;
}

/**
 * Build one target under the limits and return its executable with all artifact messages.
 * @param {Target} target
 * @param {{ extra?: string[], env?: Record<string, string> }} [options]
 */
export async function buildExecutable(target, { extra = [], env = {} } = {}) {
  const command = [...buildCommand(target, extra), "--message-format=json-render-diagnostics"];
  const output = await runHeavy(command, { env, capture: true });
  const messages = output.split("\n").filter((line) => line.startsWith("{")).map((line) => JSON.parse(line));
  return { executable: selectExecutable(messages, target), messages };
}

/** @param {string[]} command */
export function readLine(command) {
  const result = Bun.spawnSync(command, { cwd: REPO_ROOT, stdout: "pipe", stderr: "pipe" });
  if (result.exitCode !== 0) throw new Error(`${command.join(" ")} failed: ${result.stderr}`);
  return result.stdout.toString().trim();
}

/** Commit of the checkout, marked when it has local changes. */
export const sourceRevision = () => readLine(["git", "describe", "--always", "--dirty", "--abbrev=40", "--exclude=*"]);

/** @param {Benchmark} benchmark */
function measuredArguments({ cells, args = [] }) {
  return cells ? ["--bench", "--noplot", `^(?:${cells.join("|")})`] : args;
}

/**
 * @param {string} name
 * @param {Benchmark} benchmark
 * @param {string} executable
 * @returns {Promise<Cells>}
 */
async function measure(name, benchmark, executable) {
  const command = [executable, ...measuredArguments(benchmark)];
  if (benchmark.cells) {
    const home = join(REPO_ROOT, "target", "bench-results", name);
    rmSync(home, { recursive: true, force: true });
    await runHeavy(command, { benchmark: true, env: { CRITERION_HOME: home } });
    return readCriterion(home, benchmark.cells);
  }
  const output = await runHeavy(command, { benchmark: true, capture: true });
  return /** @type {NonNullable<Benchmark["parse"]>} */ (benchmark.parse)(output);
}

/** Baselines are only comparable on the same kind of machine. The host name stays out of the repository. */
function baselinePath() {
  const model = (cpus()[0]?.model ?? "unknown").toLowerCase().replace(/[^a-z0-9]+/g, "-");
  return join(REPO_ROOT, "benches", "baselines", `${process.platform}-${process.arch}-${model}-${cpus().length}-cores.json`);
}

/** @param {string} path @returns {Record<string, Baseline>} */
function readBaselines(path) {
  return existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : {};
}

/** @param {number} value @param {string} unit */
const display = (value, unit) => `${value.toLocaleString("en-US", { maximumSignificantDigits: 5 })} ${unit}`;

/** @param {string[]} args */
export async function runBenchmarks(args) {
  const flags = args.filter((arg) => arg.startsWith("-"));
  const names = args.filter((arg) => !arg.startsWith("-"));
  const selected = names.length === 1 && names[0] === "all" ? Object.keys(BENCHMARKS) : [...new Set(names)];
  const unknown = [...flags.filter((flag) => !["--plan", "--save-baseline"].includes(flag)), ...selected.filter((name) => !Object.hasOwn(BENCHMARKS, name))];
  if (selected.length === 0 || unknown.length > 0) {
    const width = Math.max(...Object.keys(BENCHMARKS).map((name) => name.length));
    const rows = Object.entries(BENCHMARKS).map(([name, { summary }]) => `  ${name.padEnd(width)}  ${summary}`);
    const problem = unknown.length > 0 ? [`unknown: ${unknown.join(", ")}`] : [];
    throw new UsageError([...problem, "Usage: bun scripts/qf.js bench <all | name...> [--plan] [--save-baseline]", "", ...rows].join("\n"));
  }
  if (flags.includes("--plan")) {
    for (const build of new Set(selected.map((name) => buildCommand(BENCHMARKS[name].target).join(" ")))) console.log(`build    ${build}`);
    for (const name of selected) console.log(`measure  ${name}: <${BENCHMARKS[name].target.name}> ${measuredArguments(BENCHMARKS[name]).join(" ")}`);
    return;
  }

  const path = baselinePath();
  const baselines = readBaselines(path);
  const provenance = { commit: sourceRevision(), rustc: readLine(["rustc", "--version"]) };
  /** @type {Map<string, ReturnType<typeof buildExecutable>>} */
  const builds = new Map();
  /** @type {string[]} */
  const problems = [];
  /** @type {Record<string, Baseline>} */
  const saved = {};
  for (const name of selected) {
    const { target } = BENCHMARKS[name];
    const features = target.features ?? "default";
    const key = buildCommand(target).join(" ");
    try {
      const build = builds.get(key) ?? buildExecutable(target);
      builds.set(key, build);
      const cells = await measure(name, BENCHMARKS[name], (await build).executable);
      for (const [id, { value, unit }] of Object.entries(cells)) console.log(`  ${id}  ${display(value, unit)}`);
      saved[name] = { ...provenance, features, cells };
      if (flags.includes("--save-baseline")) continue;
      const matching = baselines[name]?.features === features ? baselines[name].cells : {};
      const result = compare(cells, matching);
      problems.push(...result.problems.map((problem) => `${name}: ${problem}`));
      if (result.unbaselined.length > 0) problems.push(`${name}: UNBASELINED, no baseline on this host for ${result.unbaselined.length} of ${Object.keys(cells).length} cases`);
    } catch (error) {
      if (!(error instanceof CheckFailure)) throw error;
      problems.push(...error.problems.map((problem) => `${name}: ${problem}`));
    }
  }
  if (flags.includes("--save-baseline") && Object.keys(saved).length > 0) {
    mkdirSync(dirname(path), { recursive: true });
    await Bun.write(`${path}.new`, `${JSON.stringify({ ...baselines, ...saved }, null, 2)}\n`);
    renameSync(`${path}.new`, path);
    console.log(`BASELINE: saved ${Object.keys(saved).join(", ")} to ${path}`);
  }
  if (problems.length > 0) throw new CheckFailure(problems);
  if (!flags.includes("--save-baseline")) console.log(`PASS: ${selected.length} benchmarks within the limits`);
}
