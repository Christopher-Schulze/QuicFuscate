// Selects the push lanes whose inputs differ from the last green push run. Unknown paths select every lane.
import { appendFileSync } from "node:fs";
import { UsageError } from "./errors.js";
import { gitPaths, REPO_ROOT } from "./repo.js";

/** Both lanes start through these files. A test derives them from the imports of the commands. */
const SHARED = /^scripts\/(?:qf|tooling\/(?:errors|heavy|measure|repo))\.js$/;
/** Both interfaces show the version in Cargo.toml and read nothing else there. */
const VERSION = "Cargo.toml#version";
const FRONTEND = /^(?:apps\/(?:dioxus|svelte-(?:admin|desktop))\/|crates\/qf-ui-contracts\/|packages\/|scripts\/tests\/frontend\/|assets\/logo\/|config\/tool-versions\.env$|scripts\/tooling\/(?:dev|direct-icons|frontend|product|tools|ui-build|ui-parity|versions)\.js$|package\.json$|bun\.lock$|Cargo\.toml#version$)/;
const RUST = /^(?:src|crates|benches|examples|config|\.cargo|apps\/dioxus)\/|^scripts\/tests\/(?:rust|fixtures|fuzz)\/|^scripts\/benchmarks\/.*\.rs$|^scripts\/tooling\/(?:ci-sources|rust)\.js$|^(?:build\.rs|Cargo\.(?:toml|toml#version|lock)|rust-toolchain\.toml|rustfmt\.toml|clippy\.toml)$/;
/** No compiler, Rust test or frontend test reads these. The tooling lane checks them on every push. */
const NEITHER = /^(?:docs\/|\.github\/(?:ISSUE_TEMPLATE\/|workflows\/(?!ci\.yml$))|scripts\/(?:tooling\/(?!ci-scope)|tests\/(?:tunnel|product)\/|install\/|benchmarks\/(?!.*\.rs$))|apps\/tauri\/|[^/]+\.md$|LICENSE$|\.gitignore$)/;

/** @param {string[] | null} paths null means that no green run is known */
export function selectLanes(paths) {
  if (!paths) return { rust: true, frontend: true };
  const both = paths.some((path) => SHARED.test(path) || (!FRONTEND.test(path) && !RUST.test(path) && !NEITHER.test(path)));
  return { rust: both || paths.some((path) => RUST.test(path)), frontend: both || paths.some((path) => FRONTEND.test(path)) };
}

/**
 * The tree of the last green run, not of the previous push. A failure therefore stays selected until it is fixed.
 * @param {typeof fetch} [request]
 */
export async function lastGreenCommit(request = fetch) {
  const { GITHUB_API_URL: api, GITHUB_REPOSITORY: repository, GITHUB_TOKEN: token } = process.env;
  if (!api || !repository || !token) return null;
  try {
    const response = await request(`${api}/repos/${repository}/actions/workflows/ci.yml/runs?branch=main&event=push&status=success&per_page=1`, {
      headers: { authorization: `Bearer ${token}`, accept: "application/vnd.github+json" }, signal: AbortSignal.timeout(20_000),
    });
    const { workflow_runs: [run] = [] } = /** @type {{ workflow_runs?: { head_sha: string }[] }} */ (response.ok ? await response.json() : {});
    return run && /^[a-f0-9]{40}$/.test(run.head_sha) ? run.head_sha : null;
  } catch {
    return null;
  }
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

/** @param {string[]} args */
export async function runCiScope(args) {
  if (args.length > 0) throw new UsageError("Usage: bun scripts/qf.js ci scope");
  const base = await lastGreenCommit();
  const paths = changedSince(REPO_ROOT, base);
  const lanes = selectLanes(paths);
  console.log(paths ? `${paths.length} paths differ from the last green run ${base}` : "No green run to compare with: every lane runs");
  const lines = Object.entries({ ...lanes, base: paths ? base : "" }).map(([lane, selected]) => `${lane}=${selected}`).join("\n");
  console.log(lines);
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `${lines}\n`);
}
