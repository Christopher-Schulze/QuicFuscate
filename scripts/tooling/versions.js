// One pinned version per tool. Every workflow and manifest must agree with config/tool-versions.env.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { CheckFailure, expectNoArguments } from "./errors.js";
import { REPO_ROOT } from "./repo.js";
import { staleToolPins } from "./tools.js";

/** @returns {Record<string, string>} */
export function toolVersions(root = REPO_ROOT) {
  const text = readFileSync(join(root, "config/tool-versions.env"), "utf8");
  return Object.fromEntries([...text.matchAll(/^([A-Z_]+)="([^"]+)"$/gm)].map(([, name, value]) => [name, value]));
}

/** GitHub reports a broken workflow only after the push. @param {string} text @returns {string | null} */
export function workflowProblem(text) {
  /** @type {{ jobs?: Record<string, { needs?: string | string[], steps?: unknown[], uses?: string }> }} */
  let workflow;
  try {
    workflow = /** @type {any} */ (Bun.YAML.parse(text));
  } catch (error) {
    return `is not valid YAML: ${error instanceof Error ? error.message : error}`;
  }
  const jobs = workflow?.jobs ?? {};
  if (Object.keys(jobs).length === 0) return "has no jobs";
  for (const [name, { needs = [], steps, uses }] of Object.entries(jobs)) {
    if (!steps?.length && !uses) return `job ${name} has no steps`;
    const missing = [needs].flat().find((job) => !Object.hasOwn(jobs, job));
    if (missing) return `job ${name} needs the unknown job ${missing}`;
  }
  return null;
}

/** @param {string} root */
export function checkVersions(root) {
  const versions = toolVersions(root);
  const problems = staleToolPins(versions);
  const workflows = readdirSync(join(root, ".github/workflows")).filter((file) => file.endsWith(".yml"));
  for (const file of workflows) {
    const text = readFileSync(join(root, ".github/workflows", file), "utf8");
    const broken = workflowProblem(text);
    if (broken) problems.push(`.github/workflows/${file} ${broken}`);
    text.split("\n").forEach((line, index) => {
      const at = `.github/workflows/${file}:${index + 1}`;
      if (/^\s*#/.test(line)) return;
      const bun = /bun-version:\s*"?([^"\s]+)/.exec(line)?.[1];
      if (bun && bun !== versions.BUN_VERSION) problems.push(`${at}: Bun ${bun}, expected ${versions.BUN_VERSION}`);
      if (/\bbun install\b/.test(line) && !line.includes("--frozen-lockfile")) problems.push(`${at}: bun install is not frozen`);
      if (/\bcargo install\b/.test(line)) problems.push(`${at}: compiles a tool, use 'bun scripts/qf.js tool install'`);
      if (/\bcargo (?:build|check|clippy|test|run|tauri build)\b/.test(line) && !line.includes("--locked") && !line.trimEnd().endsWith("\\")) {
        problems.push(`${at}: Cargo runs without --locked`);
      }
      if (/dtolnay\/rust-toolchain@(?!stable)/.test(line)) problems.push(`${at}: use dtolnay/rust-toolchain@stable with a toolchain input`);
      const rust = /^\s*toolchain:\s*"?([^"\s]+)/.exec(line)?.[1];
      if (rust && rust !== versions.RUST_TOOLCHAIN) problems.push(`${at}: Rust ${rust}, expected ${versions.RUST_TOOLCHAIN}`);
    });
  }
  if (!readFileSync(join(root, "rust-toolchain.toml"), "utf8").includes(`channel = "${versions.RUST_TOOLCHAIN}"`)) {
    problems.push(`rust-toolchain.toml: channel is not ${versions.RUST_TOOLCHAIN}`);
  }
  for (const app of ["svelte-admin", "svelte-desktop"]) {
    const manifest = JSON.parse(readFileSync(join(root, "apps", app, "package.json"), "utf8"));
    const playwright = manifest.devDependencies["@playwright/test"];
    if (playwright !== versions.PLAYWRIGHT_VERSION) {
      problems.push(`apps/${app}/package.json: Playwright ${playwright}, expected ${versions.PLAYWRIGHT_VERSION}`);
    }
  }
  if (Bun.version !== versions.BUN_VERSION) problems.push(`running Bun ${Bun.version}, expected ${versions.BUN_VERSION}`);
  return problems;
}

/** @param {string[]} args */
export async function runVersionCheck(args) {
  expectNoArguments(args);
  const problems = checkVersions(REPO_ROOT);
  if (problems.length > 0) throw new CheckFailure(problems);
  console.log("PASS: versions");
}
