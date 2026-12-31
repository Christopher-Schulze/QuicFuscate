// One dependency policy (deny.toml) for every Cargo lockfile: advisories, licenses and sources.
import { join } from "node:path";
import { CheckFailure, expectNoArguments } from "./errors.js";
import { REPO_ROOT } from "./repo.js";
import { installTool } from "./tools.js";

/** Duplicate versions are only limited in the product graph. The interface, desktop and fuzz graphs follow their frameworks. */
const LOCKED_GRAPHS = {
  "Cargo.toml": ["advisories", "bans", "licenses", "sources"],
  "apps/dioxus/Cargo.toml": ["advisories", "licenses", "sources"],
  "apps/tauri/src-tauri/Cargo.toml": ["advisories", "licenses", "sources"],
  "scripts/tests/fuzz/Cargo.toml": ["advisories", "licenses", "sources"],
};

/** Files that decide which foreign code is built. @param {string} path */
export const isDependencyInput = (path) => /(^|\/)(Cargo\.lock|bun\.lock|deny\.toml)$/.test(path);

/** Check the dependencies if a commit that is not published yet changes them. Advisories for unchanged ones are the job of the scheduled run. */
export async function checkChangedDependencies() {
  const { exitCode, stdout } = Bun.spawnSync(["git", "diff", "--name-only", "@{upstream}...HEAD"], { cwd: REPO_ROOT, stderr: "ignore" });
  const changed = stdout.toString().split("\n").filter(isDependencyInput);
  if (exitCode !== 0 || changed.length === 0) return;
  console.log(`changed: ${changed.join(", ")}`);
  await runDependencyCheck([]);
  const audit = Bun.spawnSync([process.execPath, "audit"], { cwd: REPO_ROOT, stdout: "pipe", stderr: "pipe" });
  if (audit.exitCode !== 0) throw new CheckFailure([`bun.lock\n${audit.stdout}${audit.stderr}`]);
}

/** @param {string[]} args */
export async function runDependencyCheck(args) {
  expectNoArguments(args);
  const cargoDeny = join(await installTool("cargo-deny"), "cargo-deny");
  /** @type {string[]} */
  const problems = [];
  Object.entries(LOCKED_GRAPHS).forEach(([manifest, checks], index) => {
    // The first run refreshes the advisory database, the others reuse it.
    const offline = index > 0 ? ["--disable-fetch"] : [];
    const result = Bun.spawnSync(
      [cargoDeny, "--manifest-path", manifest, "--locked", "check", "--config", join(REPO_ROOT, "deny.toml"), "--hide-inclusion-graph", ...offline, ...checks],
      { cwd: REPO_ROOT, stdout: "pipe", stderr: "pipe" },
    );
    if (result.exitCode !== 0) problems.push(`${manifest}\n${result.stdout}${result.stderr}`);
  });
  if (problems.length > 0) throw new CheckFailure(problems);
  console.log(`PASS: dependencies of ${Object.keys(LOCKED_GRAPHS).length} lockfiles`);
}
