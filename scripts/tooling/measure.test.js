import { expect, test } from "bun:test";
import { measure, runMeasured, treeMemory } from "./measure.js";

const js = (/** @type {string} */ code) => [process.execPath, "-e", code];
const spawn = (/** @type {string} */ code) => `await Bun.spawn(${JSON.stringify(js(code))}, { stdio: ["ignore", "inherit", "inherit"] }).exited;`;

test("the memory of a tree follows descendants, keeps orphans and forgets ended processes", () => {
  const row = (/** @type {number} */ pid, /** @type {number} */ parent) => ({ pid, parent, bytes: pid });
  const members = new Set([10]);
  expect(treeMemory([row(400, 30), row(10, 1), row(30, 20), row(20, 10), row(7, 1)], members)).toBe(460);
  expect(treeMemory([row(400, 1), row(10, 1), row(7, 1)], members)).toBe(410);
  expect([...members].sort()).toEqual([10, 400]);
});

test.skipIf(process.platform === "win32")("counts the work and memory of a grandchild", async () => {
  const work = "const block = new Uint8Array(120 << 20).fill(1); const end = process.cpuUsage().user + 700_000; while (process.cpuUsage().user < end) block[0] += 1; await Bun.sleep(600);";
  const { exitCode, userSeconds, elapsedSeconds, peakBytes } = await measure(js(spawn(spawn(work))));
  expect(exitCode).toBe(0);
  expect(userSeconds).toBeGreaterThan(0.6);
  expect(elapsedSeconds).toBeGreaterThan(1.2);
  expect(peakBytes).toBeGreaterThan(120 << 20);
}, 20_000);

test("a failing command fails and an idle one costs almost nothing", async () => {
  await expect(runMeasured(js("process.exit(3)"))).rejects.toThrow("exited with 3");
  const { userSeconds, systemSeconds } = await measure(js("await Bun.sleep(700)"));
  expect(userSeconds + systemSeconds).toBeLessThan(0.5);
  await expect(runMeasured([])).rejects.toThrow("Usage");
});
