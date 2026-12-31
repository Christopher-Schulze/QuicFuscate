// Named benchmarks of real product code. Builds under the normal limits, measures at full speed and compares with the
// stored baseline of this host. A benchmark without a matching baseline is reported as such and never passes.
import { existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { cpus } from "node:os";
import { dirname, join } from "node:path";
import { CheckFailure, UsageError } from "./errors.js";
import { runHeavy } from "./heavy.js";
import { REPO_ROOT } from "./repo.js";

/**
 * @typedef {{ kind: "bench" | "bin" | "example" | "lib", name: string, features?: string }} Target
 * @typedef {{ value: number, unit: string, method?: string, work?: number, better?: "higher" | "lower" }} Metric
 * @typedef {"B/s" | "elem/s" | "ns"} Dimension
 * @typedef {Record<string, Metric>} Cells measured value per benchmark case
 * @typedef {{ commit: string, rustc: string, host: string, features: string, command: string[], cells: Cells }} Baseline
 * @typedef {object} Benchmark
 * @property {string} summary
 * @property {Target} target
 * @property {string[]} [cells] Criterion only: patterns for case ids, each must match at least one measured case
 * @property {Dimension | Record<string, Dimension>} [unit] expected dimension for every Criterion group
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
  "bit/s": { base: "B/s", scale: 1 / 8, better: "higher" },
  "Mbit/s": { base: "B/s", scale: 1e6 / 8, better: "higher" },
  "elem/s": { base: "elem/s", scale: 1, better: "higher" },
};

/** @type {Target} */
const REGRESSION = { kind: "bench", name: "ci_regression", features: "benches" };
/** @type {Target} */
const FEC = { kind: "bench", name: "fec_pipeline", features: "benches" };
const POOL_ITERATIONS = 5_000_000;
const POOL_PAYLOAD = 1400;
const POOL_WARMUP = 10_000;

/** @type {Record<string, Benchmark>} */
export const BENCHMARKS = {
  aead: {
    unit: "B/s",
    summary: "Packet seal and open, private AEGIS and rustls keys",
    target: REGRESSION,
    cells: ["data_aead_single_seal_batch/", "data_aead_single_open_batch/", "data_aead_batch8_seal/", "data_aead_batch8_open/", "rustls_standard_packet_key/"],
  },
  connection: {
    unit: "B/s",
    summary: "1-RTT packet from send to receive in memory, plain, rustls and stealth",
    target: REGRESSION,
    cells: ["connection_1rtt_send_recv/", "connection_rustls_standard_1rtt/", "connection_1rtt_stealth_compare/"],
  },
  handshake: {
    unit: "elem/s",
    summary: "Verified TLS handshake in memory, software cost only",
    target: REGRESSION,
    cells: ["connection_tls_handshake/"],
  },
  stream: {
    unit: {
      stream_frame_encoding: "B/s", stream_scheduler_multistream: "elem/s", packet_number: "elem/s",
      varint: "elem/s", transport_connection_id_set: "elem/s", transport_retry_receive: "elem/s",
    },
    summary: "STREAM frames, stream scheduler, packet numbers, connection ids, Retry",
    target: REGRESSION,
    cells: ["stream_frame_encoding/.*_direct_writer$", "stream_scheduler_multistream/", "packet_number/", "varint/", "transport_connection_id_set/", "transport_retry_receive/"],
  },
  "ack-accounting": {
    unit: "elem/s",
    summary: "ACK accounting with up to 10240 packets in flight",
    target: REGRESSION,
    cells: ["ack_sent_byte_accounting/"],
  },
  ack: {
    unit: "ns",
    summary: "ACK recovery, generation, parsing and encoding",
    target: { kind: "bench", name: "ack_pipeline", features: "benches" },
    cells: ["recovery_ack_steady/", "recovery_ack_loss_64$", "pnspace_ack_emit/", "frame_ack_parse/", "frame_ack_emit/"],
  },
  fec: {
    unit: { fec_send: "B/s", fec_receive: "elem/s" },
    summary: "Protected and clean send path, receiver under loss",
    target: FEC,
    cells: ["fec_send/", "fec_receive/"],
  },
  stealth: {
    unit: "elem/s",
    summary: "Padding decision and controller policy",
    target: REGRESSION,
    cells: ["stealth_padding_choice/", "controller_apply_policy/", "controller_packet_observer/"],
  },
  fingerprint: {
    unit: "B/s",
    summary: "Raw-IP fingerprint normalizer, fails on any allocation",
    target: { kind: "bench", name: "fingerprint_normalizer", features: "benches" },
    cells: ["fingerprint_normalizer/"],
  },
  dns: {
    unit: "elem/s",
    summary: "Synthetic SERVFAIL response",
    target: { kind: "bench", name: "dns_forwarding", features: "benches" },
    cells: ["dns_forwarding/synthetic_servfail_response$"],
  },
  entropy: {
    unit: "B/s",
    summary: "Secure random fill",
    target: REGRESSION,
    cells: ["rng_fill/"],
  },
  pool: {
    summary: "Warm memory pool: allocate, touch and free one block",
    target: { kind: "bin", name: "quicfuscate", features: "benches" },
    args: ["pool-bench", "--iterations", `${POOL_ITERATIONS}`, "--payload", `${POOL_PAYLOAD}`, "--warmup", `${POOL_WARMUP}`, "--json"],
    parse: (output) => {
      const report = lastJsonLine(output);
      requireWork("pool-bench iterations", report?.items, POOL_ITERATIONS);
      requireWork("program", report.bench_name, "pool-bench");
      requireWork("payload", report.payload_bytes, POOL_PAYLOAD);
      requireWork("warmup", report.warmup, POOL_WARMUP);
      requireWork("pool capacity", report.pool_capacity, 1024);
      requireWork("block size", report.block_size, 4096);
      const duration = metric(report.duration_ms, "ms");
      const latency = metric(duration.value / report.items, "ns");
      return { [`pool/alloc_touch_free_${POOL_PAYLOAD}B`]: { ...latency, method: "elapsed/iterations", work: report.items, better: "lower" } };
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

/** @param {string} what @param {unknown} actual @param {number | string} expected */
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
  if (typeof unit !== "string" || !Object.hasOwn(UNITS, unit)) throw new CheckFailure([`unknown unit: ${unit}`]);
  const definition = UNITS[unit];
  const scaled = value * definition.scale;
  if (!Number.isFinite(value) || !Number.isFinite(scaled) || scaled <= 0) throw new CheckFailure([`not a measurement: ${value} ${unit}`]);
  return { value: scaled, unit: definition.base };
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
    const now = metric(current.value, current.unit);
    if (!Object.hasOwn(baseline, id)) {
      unbaselined.push(id);
      continue;
    }
    const previous = baseline[id];
    const before = metric(previous?.value, previous?.unit);
    if (now.unit !== before.unit) {
      problems.push(`${id}: measured in ${now.unit}, baseline in ${before.unit}`);
      continue;
    }
    if (current.method !== previous.method || current.work !== previous.work || current.better !== previous.better) {
      problems.push(`${id}: different sampling method, work or direction`);
      continue;
    }
    const lowerIsBetter = UNITS[now.unit].better === "lower";
    const worse = (lowerIsBetter ? now.value - before.value : before.value - now.value) / before.value;
    const limit = lowerIsBetter ? LATENCY_LIMIT : THROUGHPUT_LIMIT;
    if (worse > limit) problems.push(`${id}: ${(worse * 100).toFixed(1)}% worse than the baseline, limit ${limit * 100}%`);
  }
  for (const id of Object.keys(baseline)) if (!Object.hasOwn(measured, id)) problems.push(`${id}: in the baseline but not measured`);
  if (!problems.length && !Object.keys(measured).length) problems.push("no measurements");
  return { problems, unbaselined };
}

/**
 * @param {string} directory
 * @param {{full_id: string, throughput: Record<string, number> | null}} benchmark
 * @param {Dimension | undefined} expected
 * @returns {Metric}
 */
function criterionMetric(directory, { full_id: id, throughput }, expected) {
  const estimates = JSON.parse(readFileSync(join(directory, "estimates.json"), "utf8"));
  const { sampling_mode: mode, iters, times } = JSON.parse(readFileSync(join(directory, "sample.json"), "utf8"));
  const linear = mode === "Linear";
  if ((!linear && mode !== "Flat") || !Array.isArray(iters) || !Array.isArray(times) || iters.length < 2 || iters.length !== times.length) {
    throw new CheckFailure([`${id}: invalid Criterion samples`]);
  }
  // Criterion fits a line through the origin for Linear and averages time per iteration for Flat.
  const time = metric((linear ? estimates.slope : estimates.mean)?.point_estimate, "ns");
  let numerator = 0;
  let denominator = 0;
  for (let index = 0; index < times.length; index++) {
    const count = iters[index];
    const elapsed = times[index];
    if (!Number.isSafeInteger(count) || count <= 0 || !Number.isFinite(elapsed) || elapsed <= 0) {
      throw new CheckFailure([`${id}: invalid Criterion sample ${index}`]);
    }
    numerator += linear ? count * elapsed : elapsed / count;
    denominator += linear ? count * count : 1;
  }
  const observed = numerator / denominator;
  if (!Number.isFinite(observed) || Math.abs(observed - time.value) > time.value * 1e-10) {
    throw new CheckFailure([`${id}: estimate disagrees with raw samples`]);
  }

  let measurement = time;
  let work = 1;
  if (throughput !== null) {
    const keys = Object.keys(throughput ?? {});
    const kind = keys[0];
    work = throughput?.[kind];
    if (keys.length !== 1 || !["Elements", "Bytes", "BytesDecimal"].includes(kind) || !Number.isSafeInteger(work) || work <= 0) {
      throw new CheckFailure([`${id}: invalid Criterion throughput`]);
    }
    measurement = metric((work / time.value) * 1e9, kind === "Elements" ? "elem/s" : "B/s");
  }
  if (expected && expected !== measurement.unit) throw new CheckFailure([`${id}: expected ${expected}, got ${measurement.unit}`]);
  return { ...measurement, work, method: `Criterion ${mode} n=${iters.length}`, better: UNITS[measurement.unit].better };
}

/**
 * Read all Criterion results below one fresh directory. Cases with a declared throughput are judged by it, others by time.
 * @param {string} home
 * @param {string[]} patterns
 * @param {Benchmark["unit"]} [unit]
 * @returns {Cells}
 */
export function readCriterion(home, patterns, unit) {
  if (!patterns.length || patterns.some((pattern) => !pattern.trim())) throw new CheckFailure(["empty Criterion filter"]);
  const filters = patterns.map((pattern) => ({ pattern, regex: new RegExp(`^(?:${pattern})`), matched: false }));
  /** @type {Cells} */
  const cells = Object.create(null);
  const problems = [];
  const reports = existsSync(home) ? [...new Bun.Glob("**/new/benchmark.json").scanSync({ cwd: home })].sort() : [];
  for (const path of reports) {
    const report = JSON.parse(readFileSync(join(home, path), "utf8"));
    const id = report?.full_id;
    if (typeof id !== "string" || !id.trim()) throw new CheckFailure([`${path}: invalid Criterion case id`]);
    if (Object.hasOwn(cells, id)) throw new CheckFailure([`${id}: duplicate Criterion case`]);
    let selected = false;
    for (const filter of filters) {
      if (filter.regex.test(id)) selected = filter.matched = true;
    }
    if (!selected) problems.push(`${id}: unexpected Criterion case`);
    const expected = typeof unit === "string" ? unit : unit?.[id.split("/", 1)[0]];
    if (unit && !expected) throw new CheckFailure([`${id}: undeclared Criterion dimension`]);
    cells[id] = criterionMetric(join(home, dirname(path)), report, expected);
  }
  for (const { pattern, matched } of filters) if (!matched) problems.push(`no case was measured for ${pattern}`);
  if (problems.length) throw new CheckFailure(problems);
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
    const root = join(REPO_ROOT, "target", "bench-results", name);
    mkdirSync(root, { recursive: true });
    const home = mkdtempSync(join(root, "run-"));
    console.log(`Criterion samples: ${home}`);
    await runHeavy(command, { benchmark: true, env: { CRITERION_HOME: home } });
    return readCriterion(home, benchmark.cells, benchmark.unit);
  }
  const output = await runHeavy(command, { benchmark: true, capture: true });
  return /** @type {NonNullable<Benchmark["parse"]>} */ (benchmark.parse)(output);
}

/** Baselines are only comparable on the same kind of machine. The host name stays out of the repository. */
function baselineHost() {
  const processors = cpus();
  const model = processors[0]?.model.trim().toLowerCase().replace(/[^a-z0-9]+/g, "-");
  if (!model || model === "unknown") throw new CheckFailure(["cannot identify benchmark CPU"]);
  return `${process.platform}-${process.arch}-${model}-${processors.length}-cores`;
}

/** @param {string} path @returns {Record<string, Baseline>} */
function readBaselines(path) {
  if (!existsSync(path)) return {};
  const data = JSON.parse(readFileSync(path, "utf8"));
  if (!data || typeof data !== "object" || Array.isArray(data)) throw new CheckFailure([`invalid baseline: ${path}`]);
  return data;
}

/** @param {Baseline} measured @param {Baseline | undefined} baseline */
export function compareBaseline(measured, baseline) {
  const matching = baseline && typeof baseline.commit === "string" && baseline.commit.trim()
    && baseline.host === measured.host && baseline.rustc === measured.rustc && baseline.features === measured.features
    && JSON.stringify(baseline.command) === JSON.stringify(measured.command);
  return compare(measured.cells, matching ? baseline.cells : {});
}

/** @param {string} path @param {Record<string, Baseline>} original @param {Record<string, Baseline>} saved */
export function saveBaselines(path, original, saved) {
  mkdirSync(dirname(path), { recursive: true });
  const candidate = `${path}.new`;
  writeFileSync(candidate, `${JSON.stringify({ ...original, ...saved }, null, 2)}\n`, { flag: "wx" });
  // The exclusive candidate serializes writers. Keep both versions on any conflict.
  if (JSON.stringify(readBaselines(path)) !== JSON.stringify(original)) throw new CheckFailure([`baseline changed during measurement: ${path}`]);
  if (existsSync(path)) linkSync(path, `${path}.${Date.now()}.previous`);
  renameSync(candidate, path);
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

  const host = baselineHost();
  const path = join(REPO_ROOT, "benches", "baselines", `${host}.json`);
  const baselines = readBaselines(path);
  const provenance = { commit: sourceRevision(), rustc: readLine(["rustc", "--version"]) };
  /** @type {Map<string, string>} */
  const builds = new Map();
  /** @type {string[]} */
  const problems = [];
  /** @type {Record<string, Baseline>} */
  const saved = {};
  for (const name of selected) {
    const { target } = BENCHMARKS[name];
    const features = target.features ?? "default";
    const build = buildCommand(target);
    const key = JSON.stringify(build);
    try {
      let executable = builds.get(key);
      if (!executable) {
        executable = (await buildExecutable(target)).executable;
        builds.set(key, executable);
      }
      const cells = await measure(name, BENCHMARKS[name], executable);
      for (const [id, { value, unit }] of Object.entries(cells)) console.log(`  ${id}  ${display(value, unit)}`);
      saved[name] = { ...provenance, host, features, command: [...build, "--", ...measuredArguments(BENCHMARKS[name])], cells };
      if (flags.includes("--save-baseline")) continue;
      const result = compareBaseline(saved[name], baselines[name]);
      problems.push(...result.problems.map((problem) => `${name}: ${problem}`));
      if (result.unbaselined.length > 0) problems.push(`${name}: UNBASELINED, no baseline on this host for ${result.unbaselined.length} of ${Object.keys(cells).length} cases`);
    } catch (error) {
      if (!(error instanceof CheckFailure)) throw error;
      problems.push(...error.problems.map((problem) => `${name}: ${problem}`));
      break;
    }
  }
  if (problems.length > 0) throw new CheckFailure(problems);
  if (flags.includes("--save-baseline")) {
    saveBaselines(path, baselines, saved);
    console.log(`BASELINE: saved ${Object.keys(saved).join(", ")} to ${path}`);
  }
  if (!flags.includes("--save-baseline")) console.log(`PASS: ${selected.length} benchmarks within the limits`);
}
