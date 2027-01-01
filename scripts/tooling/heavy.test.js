import { expect, test } from "bun:test";
import { requireFreeSpace, runHeavy, spaceProblem } from "./heavy.js";

test("stops below the free space limit", () => {
  expect(() => requireFreeSpace(1)).not.toThrow();
  expect(() => requireFreeSpace(Number.MAX_SAFE_INTEGER)).toThrow("GB free");
});

test("the limit is exact in bytes and in the KiB that df prints", () => {
  for (const free of [9_999_999_999, 9_765_624 * 1024]) expect(spaceProblem(free)).toContain("bun scripts/qf.js clean");
  for (const free of [10_000_000_000, 10_000_000_001, 9_765_625 * 1024, 9_765_626 * 1024]) expect(spaceProblem(free)).toBeNull();
  expect(spaceProblem(4_999_999_999, 5_000_000_000)).toContain("5.0 GB needed");
});

test("a finished command keeps its result when it filled the disk", async () => {
  const { CI, QF_HEAVY_LOCK_HELD } = process.env;
  /** @type {string[]} */
  const warnings = [];
  const warn = console.warn;
  console.warn = (/** @type {unknown[]} */ ...text) => { warnings.push(text.join(" ")); };
  try {
    delete process.env.CI;
    process.env.QF_HEAVY_LOCK_HELD = "1";
    let asked = 0;
    // Enough before the command, too little after it.
    const space = { valueOf: () => (asked++ === 0 ? 1 : Number.MAX_SAFE_INTEGER) };
    const options = { capture: true, space: /** @type {number} */ (/** @type {unknown} */ (space)) };
    expect(await runHeavy([process.execPath, "-e", "console.log(42)"], options)).toBe("42\n");
    expect(warnings.join()).toContain("Before the next step");
  } finally {
    console.warn = warn;
    if (CI !== undefined) process.env.CI = CI;
    if (QF_HEAVY_LOCK_HELD === undefined) delete process.env.QF_HEAVY_LOCK_HELD;
    else process.env.QF_HEAVY_LOCK_HELD = QF_HEAVY_LOCK_HELD;
  }
});

test("ordinary children respect both the host and caller limits, measurement inherits neither", async () => {
  const { CI, CARGO_BUILD_JOBS, QF_HEAVY_LOCK_HELD } = process.env;
  const command = [process.execPath, "-e", "console.log(JSON.stringify([process.env.CARGO_BUILD_JOBS, process.env.RUST_TEST_THREADS]))"];
  const options = { capture: true, space: 1, env: { CARGO_BUILD_JOBS: "8", RUST_TEST_THREADS: "8" } };
  try {
    delete process.env.CI;
    // Only the limits are tested. Another project may hold the machine lock for minutes.
    process.env.QF_HEAVY_LOCK_HELD = "1";
    process.env.CARGO_BUILD_JOBS = "8";
    expect(JSON.parse(await runHeavy(command, options))).toEqual(["2", "1"]);
    process.env.CARGO_BUILD_JOBS = "1";
    expect(JSON.parse(await runHeavy(command, options))).toEqual(["1", "1"]);
    expect(JSON.parse(await runHeavy(command, { ...options, benchmark: true }))).toEqual([null, null]);
  } finally {
    if (CI === undefined) delete process.env.CI;
    else process.env.CI = CI;
    if (CARGO_BUILD_JOBS === undefined) delete process.env.CARGO_BUILD_JOBS;
    else process.env.CARGO_BUILD_JOBS = CARGO_BUILD_JOBS;
    if (QF_HEAVY_LOCK_HELD === undefined) delete process.env.QF_HEAVY_LOCK_HELD;
    else process.env.QF_HEAVY_LOCK_HELD = QF_HEAVY_LOCK_HELD;
  }
});
