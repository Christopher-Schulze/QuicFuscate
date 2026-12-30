// Type checks and unit tests of both Svelte apps and the shared UI, the same way locally and on the hosted runner.
import { join } from "node:path";
import { expectNoArguments } from "./errors.js";
import { runHeavy } from "./heavy.js";
import { REPO_ROOT } from "./repo.js";

const STEPS = [
  ["apps/svelte-admin", "check"], ["apps/svelte-admin", "test:unit"],
  ["apps/svelte-desktop", "check"], ["apps/svelte-desktop", "test:unit"],
  ["packages/ui", "test"],
];

/** @param {string[]} args */
export async function runFrontendTests(args) {
  expectNoArguments(args);
  for (const [directory, script] of STEPS) await runHeavy([process.execPath, "run", script], { cwd: join(REPO_ROOT, directory) });
}
