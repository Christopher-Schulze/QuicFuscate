// Selects the lanes whose inputs differ from the last green run. Unknown paths select every lane.
// A proof counts once: what a green run already showed for the same inputs does not run again.
import { appendFileSync } from "node:fs";
import { UsageError } from "./errors.js";
import { gitPaths, REPO_ROOT } from "./repo.js";

/** Both lanes start through these files. A test derives them from the imports of the commands. */
const SHARED = /^scripts\/(?:qf|tooling\/(?:errors|heavy|measure|repo))\.js$/;
/** Both interfaces show the version in Cargo.toml and read nothing else there. */
const VERSION = "Cargo.toml#version";
const FRONTEND = /^(?:apps\/dioxus\/|crates\/qf-ui-contracts\/|scripts\/tests\/frontend\/|config\/tool-versions\.env$|scripts\/tooling\/(?:dev|frontend|product|tools|ui-build|ui-parity|versions)\.js$|package\.json$|bun\.lock$|Cargo\.toml#version$)/;
const RUST = /^(?:src|crates|benches|examples|config|\.cargo|apps\/dioxus)\/|^scripts\/tests\/(?:rust|fixtures|fuzz)\/|^scripts\/benchmarks\/.*\.rs$|^scripts\/tooling\/(?:ci-sources|rust)\.js$|^(?:build\.rs|Cargo\.(?:toml|toml#version|lock)|rust-toolchain\.toml|rustfmt\.toml|clippy\.toml)$/;
/** No compiler, Rust test or frontend test reads these. The tooling lane checks them on every push. */
const NEITHER = /^(?:docs\/|assets\/logo\/|\.github\/(?:ISSUE_TEMPLATE\/|workflows\/(?!ci\.yml$))|scripts\/(?:tooling\/(?!ci-scope)|tests\/(?:install|tunnel|product)\/|install\/|benchmarks\/(?!.*\.rs$))|apps\/tauri\/|[^/]+\.md$|LICENSE$|\.gitignore$)/;

/** @param {string[] | null} paths null means that no green run is known */
export function selectLanes(paths) {
  if (!paths) return { rust: true, frontend: true };
  const both = paths.some((path) => SHARED.test(path) || (!FRONTEND.test(path) && !RUST.test(path) && !NEITHER.test(path)));
  return { rust: both || paths.some((path) => RUST.test(path)), frontend: both || paths.some((path) => FRONTEND.test(path)) };
}

/** The product itself and everything that decides how it is built. */
const PRODUCT = /^(?:src|crates|config|\.cargo)\/|^(?:build\.rs|Cargo\.(?:toml|lock)|rust-toolchain\.toml)$/;
/** The full workflow, and the modules that start every command of it. */
const START = /^\.github\/workflows\/full\.yml$|^scripts\/(?:qf|tooling\/(?:ci-scope|ci-sources|errors|heavy|measure|repo))\.js$/;
const either = (/** @type {RegExp[]} */ ...patterns) => new RegExp(patterns.map(({ source }) => source).join("|"));

/**
 * Lanes of the full run: the job that runs them and the files that decide their result.
 * @type {Record<string, { job: string, inputs: RegExp }>}
 */
const FULL_LANES = {
  frontend: { job: "frontend", inputs: either(FRONTEND, START) },
  // The same interface on a real server, so the product counts as well.
  "admin-server": { job: "frontend", inputs: either(FRONTEND, START, PRODUCT) },
  "linux-tunnel": { job: "linux-tunnel", inputs: either(PRODUCT, START, /^(?:assets\/web-admin|scripts\/(?:install|tests\/(?:tunnel|install|fixtures)))\/|^scripts\/tooling\/(?:capture-initial|circuit|netns|package|product|release|rust|tools|ui-build|versions)\.js$/) },
  windows: { job: "windows", inputs: either(PRODUCT, START, /^scripts\/tooling\/rust\.js$/) },
};

/** @param {string} name */
function fullLane(name) {
  if (!Object.hasOwn(FULL_LANES, name)) throw new UsageError(`unknown lane: ${name} (${Object.keys(FULL_LANES).join(", ")})`);
  return FULL_LANES[name];
}

/** Whether a lane of the full run has to run. @param {string} lane @param {string[] | null} paths null means that no green run is known */
export function selectFullLane(lane, paths) {
  const { inputs } = fullLane(lane);
  return !paths || paths.some((path) => inputs.test(path));
}

/**
 * One answer of the GitHub API, or null without credentials, access or a usable answer.
 * @param {string} path below the repository @param {typeof fetch} request @returns {Promise<any>}
 */
async function ask(path, request) {
  const { GITHUB_API_URL: api, GITHUB_REPOSITORY: repository, GITHUB_TOKEN: token } = process.env;
  if (!api || !repository || !token) return null;
  try {
    const response = await request(`${api}/repos/${repository}/${path}`, {
      headers: { authorization: `Bearer ${token}`, accept: "application/vnd.github+json" }, signal: AbortSignal.timeout(20_000),
    });
    return response.ok ? await response.json() : null;
  } catch {
    return null;
  }
}

/**
 * The last commit for which a complete full run showed this lane green. A run of single lanes or tests has another
 * title and proves nothing here, and in older ones the workspace tests were skipped.
 * @param {string} lane @param {typeof fetch} [request]
 */
export async function lastGreenLane(lane, request = fetch) {
  const { job: owner } = fullLane(lane);
  const answer = await ask("actions/workflows/full.yml/runs?branch=main&status=completed&per_page=20", request);
  for (const { id, head_sha: commit, display_title: title } of answer?.workflow_runs ?? []) {
    if (title !== "Full verification" || !/^[a-f0-9]{40}$/.test(commit)) continue;
    const { jobs = [] } = (await ask(`actions/runs/${id}/jobs?per_page=30`, request)) ?? {};
    const isGreen = (/** @type {string} */ name) => jobs.some((/** @type {{ name: string, conclusion: string }} */ job) => job.name === name && job.conclusion === "success");
    if (isGreen(owner) && isGreen("full-tests")) return commit;
  }
  return null;
}

/**
 * Whether the push run of exactly this commit is green. It is waited for, because both often start together.
 * @param {string} commit @param {typeof fetch} [request] @param {number} [pause] in ms @param {number} [attempts]
 */
export async function isProvenByPush(commit, request = fetch, pause = 10_000, attempts = 36) {
  for (let attempt = 1; ; attempt++) {
    const answer = await ask(`actions/workflows/ci.yml/runs?head_sha=${commit}&event=push&per_page=1`, request);
    const [run] = answer?.workflow_runs ?? [];
    if (!run || run.head_sha !== commit) return false;
    if (run.status === "completed") return run.conclusion === "success";
    if (attempt >= attempts) return false;
    await Bun.sleep(pause);
  }
}

/**
 * The tree of the last green run, not of the previous push. A failure therefore stays selected until it is fixed.
 * @param {typeof fetch} [request]
 */
export async function lastGreenCommit(request = fetch) {
  const answer = await ask("actions/workflows/ci.yml/runs?branch=main&event=push&status=success&per_page=1", request);
  const commit = answer?.workflow_runs?.[0]?.head_sha ?? "";
  return /^[a-f0-9]{40}$/.test(commit) ? commit : null;
}

/** Compares two trees, so it also works across a rewritten or shallow history. @param {string} root @param {string | null} base */
export function changedSince(root, base) {
  if (!base) return null;
  const fetched = Bun.spawnSync(["git", "fetch", "-q", "--no-tags", "--depth=1", "origin", base], { cwd: root });
  if (fetched.exitCode !== 0) return null;
  const paths = gitPaths(root, ["diff", "--no-renames", "--name-only", base, "HEAD"]);
  const manifest = Bun.spawnSync(["git", "diff", "--unified=0", base, "HEAD", "--", "Cargo.toml"], { cwd: root });
  if (manifest.exitCode !== 0) return null;
  return /^[+-]\s*version\s*=/m.test(manifest.stdout.toString()) ? [...paths, VERSION] : paths;
}

/** Tell the next steps of the job. @param {Record<string, string | boolean>} values */
function publish(values) {
  const lines = Object.entries(values).map(([name, value]) => `${name}=${value}`).join("\n");
  console.log(lines);
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `${lines}\n`);
}

/** @param {string[]} args */
export async function runCiScope(args) {
  const [lane] = args;
  if (args.length > 1) throw new UsageError(`Usage: bun scripts/qf.js ci scope [pushed | ${Object.keys(FULL_LANES).join(" | ")}]`);
  // A release proves everything again.
  const isComplete = process.env.QF_COMPLETE === "true";
  if (lane === "pushed") return publish({ proven: !isComplete && await isProvenByPush(process.env.GITHUB_SHA ?? "") });
  if (lane) {
    const green = isComplete ? null : await lastGreenLane(lane);
    const changed = changedSince(REPO_ROOT, green);
    console.log(changed ? `${changed.length} paths differ from ${green}, the last green run of ${lane}` : `No green run of ${lane} to compare with`);
    return publish({ run: selectFullLane(lane, changed) });
  }
  const base = await lastGreenCommit();
  const paths = changedSince(REPO_ROOT, base);
  const lanes = selectLanes(paths);
  console.log(paths ? `${paths.length} paths differ from the last green run ${base}` : "No green run to compare with: every lane runs");
  publish({ ...lanes, base: paths && base ? base : "" });
}
