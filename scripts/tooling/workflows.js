// GitHub reports a broken workflow only after the push. actionlint knows its rules and checks every file before.
import { join } from "node:path";
import { CheckFailure, expectNoArguments } from "./errors.js";
import { REPO_ROOT } from "./repo.js";
import { installTool } from "./tools.js";

/** @param {string} root @returns {Promise<string[]>} one line per problem */
export async function workflowProblems(root) {
  const actionlint = join(await installTool("actionlint"), process.platform === "win32" ? "actionlint.exe" : "actionlint");
  // The two optional helpers differ per machine, so their findings would too.
  const { exitCode, stdout, stderr } = Bun.spawnSync([actionlint, "-oneline", "-no-color", "-shellcheck=", "-pyflakes="], { cwd: root });
  if (exitCode === 0) return [];
  return `${stdout}${stderr}`.trim().split("\n");
}

/** @param {string[]} args */
export async function runWorkflowCheck(args) {
  expectNoArguments(args);
  const problems = await workflowProblems(REPO_ROOT);
  if (problems.length > 0) throw new CheckFailure(problems);
  console.log("PASS: workflows");
}
