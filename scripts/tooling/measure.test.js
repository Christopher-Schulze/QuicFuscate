import { expect, test } from "bun:test";
import { cpuText, measure, runMeasured, samplePause, treeMemory } from "./measure.js";

const js = (/** @type {string} */ code) => [process.execPath, "-e", code];
/** Runs the code one process further down and ends like it. A signal has no exit code and counts as a failure. */
const spawn = (/** @type {string} */ code) => `const child = Bun.spawn(${JSON.stringify(js(code))}, { stdio: ["ignore", "inherit", "inherit"] }); await child.exited; process.exit(child.exitCode ?? 1);`;

test("the memory of a tree follows descendants, keeps orphans and forgets ended processes", () => {
  const row = (/** @type {number} */ pid, /** @type {number} */ parent) => ({ pid, parent, bytes: pid });
  const members = new Set([10]);
  expect(treeMemory([row(400, 30), row(10, 1), row(30, 20), row(20, 10), row(7, 1)], members)).toBe(460);
  expect(treeMemory([row(400, 1), row(10, 1), row(7, 1)], members)).toBe(410);
  expect([...members].sort()).toEqual([10, 400]);
});

test.skipIf(process.platform === "win32")("counts the work and memory of a grandchild", async () => {
  // Reading the CPU time is a system call, so the work runs in batches between two reads. It changes every page of the
  // block, and the content is random: a system that is short of memory compresses idle or uniform pages, and then they do not count.
  const work = "const block = new Uint8Array(120 << 20); for (let i = 0; i < block.length; i += 65536) crypto.getRandomValues(block.subarray(i, i + 65536)); const use = () => { for (let i = 0; i < block.length; i += 4096) block[i] += 1; }; const end = process.cpuUsage().user + 700_000; while (process.cpuUsage().user < end) use(); for (let i = 0; i < 12; i += 1) { use(); await Bun.sleep(50); }";
  // On a busy computer the block may appear only after the dense samples of a normal measurement.
  const { exitCode, cpu, elapsedSeconds, peakBytes } = await measure(js(spawn(spawn(work))), {}, () => 200);
  expect(exitCode).toBe(0);
  expect(cpu?.userSeconds).toBeGreaterThan(0.6);
  expect(elapsedSeconds).toBeGreaterThan(1.2);
  expect(peakBytes).toBeGreaterThan(120 << 20);
}, 20_000);

test("the failure of a grandchild reaches the caller", async () => {
  await expect(runMeasured(js(spawn(spawn("process.exit(17)"))))).rejects.toThrow("exited with 17");
  expect((await measure(js(spawn(spawn("process.exit(0)"))))).exitCode).toBe(0);
});

test.skipIf(process.platform === "win32")("a killed command and a killed grandchild both fail", async () => {
  const kill = "process.kill(process.pid, 'SIGKILL'); await Bun.sleep(5000);";
  await expect(runMeasured(js(kill))).rejects.toThrow("exited with SIGKILL");
  await expect(runMeasured(js(spawn(spawn(kill))))).rejects.toThrow("exited with 1");
});

test("a missing CPU time is reported as missing and never as zero", () => {
  expect(cpuText(null)).toBe("no CPU time");
  expect(cpuText({ userSeconds: 1.25, systemSeconds: 0.5 })).toBe("1.8 CPU s (1.3 user, 0.5 system)");
});

test("a long measurement hardly costs anything itself", () => {
  expect([samplePause(1, 40), samplePause(9, 40)]).toEqual([500, 500]);
  expect([samplePause(10, 2), samplePause(10, 20), samplePause(10, 400)]).toEqual([500, 2_000, 5_000]);
});

test("a failing command fails and an idle one costs almost nothing", async () => {
  await expect(runMeasured(js("process.exit(3)"))).rejects.toThrow("exited with 3");
  const { cpu } = await measure(js("await Bun.sleep(700)"));
  expect(cpu ? cpu.userSeconds + cpu.systemSeconds : Infinity).toBeLessThan(0.5);
  await expect(runMeasured([])).rejects.toThrow("Usage");
});
