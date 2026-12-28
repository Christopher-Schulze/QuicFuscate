// Runs every fuzz target over its curated seeds and generated inputs. The dev profile keeps overflow and debug checks on.
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { buildCommand, buildExecutable } from "./bench.js";
import { CheckFailure, UsageError } from "./errors.js";
import { runHeavy } from "./heavy.js";
import { REPO_ROOT } from "./repo.js";

const FUZZ_ROOT = join(REPO_ROOT, "scripts", "tests", "fuzz");
/** @type {import("./bench.js").Target} */
const TARGET = { kind: "lib", name: "quicfuscate_fuzz" };
const EXTRA = ["--manifest-path", join(FUZZ_ROOT, "Cargo.toml")];

/**
 * Every source target needs seeds and a compiled test. The Rust loader ignores a missing seed directory.
 * @param {string} source content of targets.rs
 * @param {string} testList output of the test binary with `--list --format terse`
 * @param {(target: string) => number} seedCount
 */
export function fuzzProblems(source, testList, seedCount) {
  const targets = [...source.matchAll(/^pub mod (\w+);$/gm)].map((match) => match[1]);
  if (targets.length === 0) return ["targets.rs declares no fuzz target"];
  const tests = new Set(testList.split("\n").map((line) => line.trim()));
  return targets.flatMap((target) => [
    ...(tests.has(`tests::${target}_stable: test`) ? [] : [`${target}: no test runs this target`]),
    ...(seedCount(target) > 0 ? [] : [`${target}: no seeds`]),
  ]);
}

/** @param {string} target */
function countSeeds(target) {
  const directory = join(FUZZ_ROOT, "seeds", target);
  return existsSync(directory) ? readdirSync(directory).length : 0;
}

/** @param {string[]} args */
export async function runFuzz(args) {
  if (args.length > 1 || (args[0] && args[0] !== "--plan")) throw new UsageError("Usage: bun scripts/qf.js fuzz [--plan]");
  if (args[0] === "--plan") {
    console.log(`build    ${buildCommand(TARGET, EXTRA).join(" ")}\nrun      <${TARGET.name}>`);
    return;
  }
  const { executable } = await buildExecutable(TARGET, { extra: EXTRA });
  const list = Bun.spawnSync([executable, "--list", "--format", "terse"], { stdout: "pipe", stderr: "pipe" });
  if (list.exitCode !== 0) throw new CheckFailure([`cannot list the fuzz tests: ${list.stderr}`]);
  const problems = fuzzProblems(readFileSync(join(FUZZ_ROOT, "src", "targets.rs"), "utf8"), list.stdout.toString(), countSeeds);
  if (problems.length > 0) throw new CheckFailure(problems);
  await runHeavy([executable]);
  console.log("PASS: fuzz targets");
}
