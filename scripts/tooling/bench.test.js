import { afterAll, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { BENCHMARKS, compare, metric, readCriterion, runBenchmarks, selectExecutable } from "./bench.js";
import { REPO_ROOT } from "./repo.js";

const scratch = mkdtempSync(join(tmpdir(), "qf-bench-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

/** @param {string} home @param {string} id @param {object | null} throughput @param {object} estimates */
function writeCase(home, id, throughput, estimates) {
  const directory = join(home, id, "new");
  mkdirSync(directory, { recursive: true });
  writeFileSync(join(directory, "benchmark.json"), JSON.stringify({ full_id: id, throughput }));
  writeFileSync(join(directory, "estimates.json"), JSON.stringify(estimates));
}

test("every selected case is registered in the source of its Cargo target", async () => {
  const manifest = /** @type {any} */ (Bun.TOML.parse(await Bun.file(join(REPO_ROOT, "Cargo.toml")).text()));
  for (const [name, { target, cells = [] }] of Object.entries(BENCHMARKS)) {
    const declared = manifest[target.kind].find((/** @type {any} */ entry) => entry.name === target.name);
    expect(declared, name).toBeDefined();
    for (const feature of declared["required-features"] ?? []) expect(target.features, name).toContain(feature);
    const source = await Bun.file(join(REPO_ROOT, declared.path)).text();
    for (const pattern of cells) {
      const group = /^\w+/.exec(pattern)?.[0];
      expect(source.includes(`benchmark_group("${group}")`) || source.includes(`bench_function("${group}"`), `${name}: ${pattern}`).toBe(true);
    }
  }
});

test("reads Criterion estimates with unit and rejects missing or empty measurements", () => {
  const home = join(scratch, "criterion");
  writeCase(home, "seal/1000B", { Bytes: 1000 }, { slope: { point_estimate: 500 }, mean: { point_estimate: 900 } });
  writeCase(home, "ack/8", null, { slope: null, mean: { point_estimate: 40 } });
  writeCase(home, "frames/4", { Elements: 4 }, { slope: null, mean: { point_estimate: 2 } });
  expect(readCriterion(home, ["seal/", "ack/8$"])).toEqual({
    "seal/1000B": { value: 2e9, unit: "B/s" }, "ack/8": { value: 40, unit: "ns" }, "frames/4": { value: 2e9, unit: "elem/s" },
  });
  expect(() => readCriterion(home, ["seal/", "open/"])).toThrow("no case was measured for open/");
  expect(() => readCriterion(join(scratch, "nothing"), ["seal/"])).toThrow("no case was measured");
  writeCase(home, "ack/9", null, { slope: null, mean: { point_estimate: 0 } });
  expect(() => readCriterion(home, ["ack/"])).toThrow("not a measurement");
});

test("compares in the direction of the unit", () => {
  const time = (/** @type {number} */ value, unit = "ns") => ({ cell: { value, unit } });
  expect(compare(time(109), time(100)).problems).toEqual([]);
  expect(compare(time(111), time(100)).problems).toEqual(["cell: 11.0% worse than the baseline, limit 10%"]);
  expect(compare(time(50), time(100)).problems).toEqual([]);
  expect(compare(time(96, "B/s"), time(100, "B/s")).problems).toEqual([]);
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
});

test("metrics must be positive and have a known unit", () => {
  expect(metric(1, "MiB/s")).toEqual({ value: 1048576, unit: "B/s" });
  for (const value of [0, -1, NaN, Infinity]) expect(() => metric(value, "ns")).toThrow("not a measurement");
  expect(() => metric(1, "parsec")).toThrow("unknown unit");
});

test("program reports with missing work are rejected", () => {
  const pool = /** @type {(output: string) => object} */ (BENCHMARKS.pool.parse);
  expect(pool('log line\n{"items":5000000,"duration_ms":500}\n')).toEqual({ "pool/alloc_touch_free_1400B": { value: 100, unit: "ns" } });
  expect(() => pool('{"items":10,"duration_ms":1}')).toThrow("expected 5000000, got 10");
  expect(() => pool("")).toThrow("expected a JSON report");
  const udp = /** @type {(output: string) => object} */ (BENCHMARKS["udp-send"].parse);
  expect(udp("sent_packets=640000 recv_bytes=99 throughput_MiBps=2.0")).toEqual({ "udp_send/1400B_batch32": { value: 2097152, unit: "B/s" } });
  expect(() => udp("sent_packets=639999 recv_bytes=99 throughput_MiBps=2.0")).toThrow("sent packets");
  expect(() => udp("sent_packets=640000 recv_bytes=0 throughput_MiBps=2.0")).toThrow("got nothing");
  expect(() => udp("")).toThrow("sent packets");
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
  expect(result.stdout.toString()).toContain("tun-e2e-netns.sh");
});
