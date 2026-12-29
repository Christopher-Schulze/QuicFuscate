import { afterAll, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { BENCHMARKS, compare, compareBaseline, metric, readCriterion, runBenchmarks, saveBaselines, selectExecutable } from "./bench.js";
import { REPO_ROOT } from "./repo.js";

const scratch = mkdtempSync(join(tmpdir(), "qf-bench-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

/** @param {string} home @param {string} id @param {object | null} throughput @param {object} estimates @param {object} sample */
function writeCase(home, id, throughput, estimates, sample) {
  const directory = join(home, id, "new");
  mkdirSync(directory, { recursive: true });
  writeFileSync(join(directory, "benchmark.json"), JSON.stringify({ full_id: id, throughput }));
  writeFileSync(join(directory, "estimates.json"), JSON.stringify(estimates));
  writeFileSync(join(directory, "sample.json"), JSON.stringify(sample));
}

test("every selected case is registered in the source of its Cargo target", async () => {
  const manifest = /** @type {any} */ (Bun.TOML.parse(await Bun.file(join(REPO_ROOT, "Cargo.toml")).text()));
  /** @type {Map<string, string>} */
  const sources = new Map();
  for (const [name, { target, cells = [], unit }] of Object.entries(BENCHMARKS)) {
    const declared = manifest[target.kind].find((/** @type {any} */ entry) => entry.name === target.name);
    expect(declared, name).toBeDefined();
    for (const feature of declared["required-features"] ?? []) expect(target.features, name).toContain(feature);
    const source = sources.get(declared.path) ?? await Bun.file(join(REPO_ROOT, declared.path)).text();
    sources.set(declared.path, source);
    for (const pattern of cells) {
      const group = /^\w+/.exec(pattern)?.[0];
      expect(typeof unit === "string" ? unit : unit?.[group ?? ""], pattern).toBeDefined();
      expect(source.includes(`benchmark_group("${group}")`) || source.includes(`bench_function("${group}"`), `${name}: ${pattern}`).toBe(true);
    }
  }
});

test("reads Criterion estimates with unit and rejects missing or empty measurements", () => {
  const home = join(scratch, "criterion");
  writeCase(home, "seal/1000B", { Bytes: 1000 }, { slope: { point_estimate: 500 }, mean: { point_estimate: 900 } },
    { sampling_mode: "Linear", iters: [1, 2, 3], times: [2000, 520, 1320] });
  const flat = { sampling_mode: "Flat", iters: [2, 2], times: [70, 90] };
  writeCase(home, "ack/8", null, { slope: null, mean: { point_estimate: 40 } }, flat);
  writeCase(home, "frames/4", { Elements: 4 }, { slope: null, mean: { point_estimate: 2 } }, { ...flat, times: [3, 5] });
  expect(readCriterion(home, ["seal/", "ack/8$", "frames/"], { seal: "B/s", ack: "ns", frames: "elem/s" })).toEqual({
    "seal/1000B": { value: 2e9, unit: "B/s", work: 1000, method: "Criterion Linear n=3", better: "higher" },
    "ack/8": { value: 40, unit: "ns", work: 1, method: "Criterion Flat n=2", better: "lower" },
    "frames/4": { value: 2e9, unit: "elem/s", work: 4, method: "Criterion Flat n=2", better: "higher" },
  });
  expect(() => readCriterion(home, ["seal/", "ack/8$"])).toThrow("frames/4: unexpected Criterion case");
  expect(() => readCriterion(home, [])).toThrow("empty Criterion filter");
  expect(() => readCriterion(home, ["seal/", "open/"])).toThrow("no case was measured for open/");
  expect(() => readCriterion(join(scratch, "nothing"), ["seal/"])).toThrow("no case was measured");
  writeCase(home, "ack/9", null, { slope: null, mean: { point_estimate: 0 } }, flat);
  expect(() => readCriterion(home, ["ack/"])).toThrow("not a measurement");
});

test("Criterion rejects invalid raw samples even when an estimate looks valid", () => {
  const home = join(scratch, "samples");
  const sample = { sampling_mode: "Flat", iters: [2, 2], times: [70, 90] };
  for (const change of [{ iters: [], times: [] }, { times: [80] }, { times: [0, 160] }, { times: [-1, 161] },
    { iters: [0, 1] }, { iters: [1, 1.5] }, { times: ["70", 90] }, { sampling_mode: "Other" }]) {
    writeCase(home, "cell", null, { mean: { point_estimate: 40 } }, { ...sample, ...change });
    expect(() => readCriterion(home, ["cell$"])).toThrow("invalid Criterion sample");
  }
  writeCase(home, "cell", null, { mean: { point_estimate: 41 } }, sample);
  expect(() => readCriterion(home, ["cell$"])).toThrow("estimate disagrees");
});

test("Criterion requires unambiguous work, the registered dimension and unique case ids", () => {
  const home = join(scratch, "work");
  const sample = { sampling_mode: "Flat", iters: [1, 1], times: [1, 3] };
  const estimates = { mean: { point_estimate: 2 } };
  for (const work of [{}, { Unknown: 1 }, { Elements: 1, Bytes: 1 }, { Bytes: "1" }, { Bytes: 0 }, { Bytes: 1.5 }]) {
    writeCase(home, "fec_send/1", work, estimates, sample);
    expect(() => readCriterion(home, ["fec_send/"])).toThrow("invalid Criterion throughput");
  }
  writeCase(home, "fec_send/1", null, estimates, sample);
  expect(() => readCriterion(home, ["fec_send/"], BENCHMARKS.fec.unit)).toThrow("expected B/s, got ns");
  writeCase(home, "fec_send/1", { BytesDecimal: 1 }, estimates, sample);
  expect(readCriterion(home, ["fec_send/"], BENCHMARKS.fec.unit)["fec_send/1"].value).toBe(5e8);
  writeCase(home, "other", null, estimates, sample);
  writeFileSync(join(home, "other/new/benchmark.json"), JSON.stringify({ full_id: "fec_send/1", throughput: null }));
  expect(() => readCriterion(home, ["fec_send/"])).toThrow("duplicate Criterion case");
});

test("compares in the direction of the unit", () => {
  const time = (/** @type {number} */ value, unit = "ns") => ({ cell: { value, unit } });
  expect(compare(time(109), time(100)).problems).toEqual([]);
  expect(compare(time(110), time(100)).problems).toEqual([]);
  expect(compare(time(111), time(100)).problems).toEqual(["cell: 11.0% worse than the baseline, limit 10%"]);
  expect(compare(time(50), time(100)).problems).toEqual([]);
  expect(compare(time(96, "B/s"), time(100, "B/s")).problems).toEqual([]);
  expect(compare(time(95, "B/s"), time(100, "B/s")).problems).toEqual([]);
  expect(compare(time(94, "B/s"), time(100, "B/s")).problems).toHaveLength(1);
  expect(compare(time(200, "B/s"), time(100, "B/s")).problems).toEqual([]);
  expect(compare(time(2, "ms"), time(2_000_000)).problems).toEqual([]);
  expect(compare(time(2, "us"), time(2000)).problems).toEqual([]);
  expect(compare(time(100), time(100, "B/s")).problems).toEqual(["cell: measured in ns, baseline in B/s"]);
});

test("a missing baseline and a vanished case are both reported", () => {
  const cell = { value: 1, unit: "ns" };
  expect(compare({ added: cell }, {})).toEqual({ problems: [], unbaselined: ["added"] });
  expect(compare({}, { gone: cell }).problems).toEqual(["gone: in the baseline but not measured"]);
  expect(compare({}, {}).problems).toEqual(["no measurements"]);
  expect(compare({ constructor: cell }, {}).unbaselined).toEqual(["constructor"]);
  expect(() => compare({ added: { ...cell, value: 0 } }, {})).toThrow("not a measurement");
});

test("metrics must be positive and have a known unit", () => {
  expect(metric(1, "MiB/s")).toEqual({ value: 1048576, unit: "B/s" });
  expect(metric(8, "Mbit/s")).toEqual(metric(1, "MB/s"));
  expect(metric(8, "bit/s")).toEqual(metric(1, "B/s"));
  expect(() => metric(Number.MAX_VALUE, "ms")).toThrow("not a measurement");
  expect(() => metric(1, "constructor")).toThrow("unknown unit");
  for (const value of [0, -1, NaN, Infinity]) expect(() => metric(value, "ns")).toThrow("not a measurement");
  expect(() => metric(1, "parsec")).toThrow("unknown unit");
});

test("program reports with missing work are rejected", () => {
  const pool = /** @type {(output: string) => object} */ (BENCHMARKS.pool.parse);
  const report = { bench_name: "pool-bench", items: 5000000, duration_ms: 500, payload_bytes: 1400, warmup: 10000, pool_capacity: 1024, block_size: 4096 };
  expect(pool(`log line\n${JSON.stringify(report)}\n`)).toEqual({
    "pool/alloc_touch_free_1400B": { value: 100, unit: "ns", method: "elapsed/iterations", work: 5000000, better: "lower" },
  });
  for (const change of [{ bench_name: "other" }, { duration_ms: "500" }, { duration_ms: 0 }, { payload_bytes: 1200 },
    { warmup: 0 }, { pool_capacity: 1 }, { block_size: 2048 }]) {
    expect(() => pool(JSON.stringify({ ...report, ...change }))).toThrow();
  }
  expect(() => pool('{"items":10,"duration_ms":1}')).toThrow("expected 5000000, got 10");
  expect(() => pool("")).toThrow("expected a JSON report");
});

test("baseline identity binds host, compiler, build, workload and sampling across revisions", () => {
  const cell = { value: 100, unit: "ns", method: "Criterion Flat n=100", work: 1, better: /** @type {const} */ ("lower") };
  const run = { host: "arm64", commit: "current", features: "benches", rustc: "rustc 1", command: ["cargo", "bench", "--", "^ack/"], cells: { ack: cell } };
  expect(compareBaseline(run, { ...run, commit: "previous" })).toEqual({ problems: [], unbaselined: [] });
  for (const change of [{ host: "x64" }, { rustc: "rustc 2" }, { features: "default" }, { command: ["cargo", "bench"] }, { commit: "" }]) {
    expect(compareBaseline(run, { ...run, ...change }).unbaselined).toEqual(["ack"]);
  }
  for (const change of [{ work: 2 }, { method: "Criterion Linear n=100" }, { better: /** @type {const} */ ("higher") }]) {
    expect(compareBaseline(run, { ...run, cells: { ack: { ...cell, ...change } } }).problems).toHaveLength(1);
  }

  const directory = join(scratch, "baselines");
  const path = join(directory, "host.json");
  const previous = { ack: run, retained: run };
  const next = { ack: { ...run, commit: "new" } };
  saveBaselines(path, {}, previous);
  saveBaselines(path, previous, next);
  const backup = readdirSync(directory).find((name) => name.endsWith(".previous"));
  expect(JSON.parse(readFileSync(join(directory, backup ?? ""), "utf8"))).toEqual(previous);
  const current = JSON.parse(readFileSync(path, "utf8"));
  expect(current).toEqual({ ...previous, ...next });
  expect(() => saveBaselines(path, previous, previous)).toThrow("baseline changed");
  expect(JSON.parse(readFileSync(path, "utf8"))).toEqual(current);
});

test("takes exactly one executable from the Cargo messages", () => {
  const artifact = { reason: "compiler-artifact", executable: "/t/ci-1", target: { kind: ["bench"], name: "ci" } };
  const product = { ...artifact, executable: "/t/ci", target: { kind: ["bin"], name: "ci" } };
  /** @type {import("./bench.js").Target} */
  const target = { kind: "bench", name: "ci" };
  expect(selectExecutable([{ reason: "build-finished" }, product, artifact], target)).toBe("/t/ci-1");
  expect(() => selectExecutable([product], target)).toThrow("0 executables");
  expect(() => selectExecutable([artifact, artifact], target)).toThrow("2 executables");
});

test("a misspelled or empty selection fails before any work", async () => {
  for (const args of [[], ["nope"], ["aead", "--pln"], ["all", "aead"], ["toString"]]) await expect(runBenchmarks(args)).rejects.toThrow("Usage:");
});

test("the plans start no process", () => {
  const script = `for (const [file, run, args] of [["bench.js", "runBenchmarks", ["all", "--plan"]], ["pgo.js", "runPgoBuild", ["--plan"]], ["fuzz.js", "runFuzz", ["--plan"]]])
    await (await import(${JSON.stringify(import.meta.dir)} + "/" + file))[run](args);`;
  // Without a PATH every attempt to start cargo, rustc or git throws.
  const result = Bun.spawnSync([process.execPath, "-e", script], { env: { PATH: "" }, stdout: "pipe", stderr: "pipe" });
  expect(result.stderr.toString()).toBe("");
  expect(result.exitCode).toBe(0);
  expect(result.stdout.toString()).toContain("tunnel/base.test.js");
});
