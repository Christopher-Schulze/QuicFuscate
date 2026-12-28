import { expect, test } from "bun:test";
import { fuzzProblems, runFuzz } from "./fuzz.js";

const SOURCE = "pub mod frames;\npub mod varint;\n";
const TESTS = "tests::frames_stable: test\ntests::varint_stable: test\n";

test("every declared target needs a test and seeds", () => {
  expect(fuzzProblems(SOURCE, TESTS, () => 1)).toEqual([]);
  expect(fuzzProblems(SOURCE, "", () => 1)).toEqual(["frames: no test runs this target", "varint: no test runs this target"]);
  expect(fuzzProblems(SOURCE, TESTS, (target) => (target === "varint" ? 0 : 3))).toEqual(["varint: no seeds"]);
  expect(fuzzProblems("", TESTS, () => 1)).toEqual(["targets.rs declares no fuzz target"]);
});

test("rejects unknown options before any work", async () => {
  await expect(runFuzz(["--duration"])).rejects.toThrow("Usage:");
});
