// Rust checks. Each command compiles one feature set once and runs every selected test exactly once.
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { UsageError } from "./errors.js";
import { runHeavy } from "./heavy.js";
import { gitPaths, REPO_ROOT } from "./repo.js";

const PRODUCT = "quicfuscate";
const DESKTOP_MANIFEST = "apps/tauri/src-tauri/Cargo.toml";

/** All failures of a long run at once, instead of one per run. */
const WORKSPACE_TESTS = ["cargo", "test", "--locked", "--workspace", "--features", "rust-tests", "--no-fail-fast"];
const DESKTOP_TESTS = ["cargo", "test", "--locked", "--manifest-path", DESKTOP_MANIFEST];
/** @type {Record<string, string[][] | undefined>} */
const WHOLE_GROUPS = {
  library: [["cargo", "test", "--locked", "--workspace", "--lib", "--features", "rust-tests"]],
  workspace: [WORKSPACE_TESTS],
  desktop: [DESKTOP_TESTS],
  all: [WORKSPACE_TESTS, DESKTOP_TESTS],
  // Library tests only: the integration targets do not change with the extra features.
  "all-features": [["cargo", "test", "--locked", "--workspace", "--all-features", "--lib"]],
};

/**
 * Map changed files to the Cargo packages whose own tests cover them.
 * @param {string[]} paths
 */
export function affectedPackages(paths) {
  /** @type {Set<string>} */
  const packages = new Set();
  let desktop = false;
  let everything = false;
  for (const path of paths) {
    const crate = /^crates\/([^/]+)\//.exec(path)?.[1];
    if (crate) packages.add(crate);
    else if (/^(?:src|benches|examples|scripts\/tests\/rust|config)\//.test(path) || path === "build.rs") packages.add(PRODUCT);
    else if (path.startsWith("apps/tauri/")) desktop = true;
    else if (/^(?:Cargo\.(?:toml|lock)|rust-toolchain\.toml|\.cargo\/.*)$/.test(path)) everything = true;
  }
  return { packages: [...packages].sort(), desktop, everything };
}

/** Files that differ from the pushed state, including new ones. */
function changedPaths() {
  return [
    ...gitPaths(REPO_ROOT, ["diff", "--name-only", "origin/main"]),
    ...gitPaths(REPO_ROOT, ["ls-files", "-o", "--exclude-standard"]),
  ];
}

/** @param {string[]} command */
async function runCargoTests(command) {
  // The desktop host embeds the built frontend. Its tests need the folder, not the content.
  if (command === DESKTOP_TESTS) mkdirSync(join(REPO_ROOT, "apps/svelte-desktop/build"), { recursive: true });
  await runHeavy(command);
}

/** @param {string[]} args */
export async function runRustTests(args) {
  const [scope, ...filters] = args;
  const group = WHOLE_GROUPS[scope ?? ""];
  if (group) {
    if (filters.length > 0) throw new UsageError(`test ${scope} takes no filter`);
    for (const command of group) await runCargoTests(command);
    return;
  }
  if (scope && !scope.startsWith("-")) {
    // The leaf crates and the product all declare `rust-tests` where they need it.
    await runHeavy(["cargo", "test", "--locked", "-p", scope, ...(scope === PRODUCT ? ["--features", "rust-tests"] : []), ...(filters.length > 0 ? ["--lib", "--", ...filters] : [])]);
    return;
  }
  if (scope) throw new UsageError(`Usage: bun scripts/qf.js test [all | library | workspace | desktop | all-features | <package> [filter...]]`);

  const { packages, desktop, everything } = affectedPackages(changedPaths());
  if (everything) return runRustTests(["all"]);
  if (packages.length === 0 && !desktop) {
    console.log("Nothing to test: no Rust change against origin/main");
    return;
  }
  if (packages.length > 0) {
    const selected = packages.flatMap((name) => ["-p", name]);
    const features = packages.includes(PRODUCT) ? ["--features", `${PRODUCT}/rust-tests`] : [];
    await runHeavy(["cargo", "test", "--locked", ...selected, ...features, "--lib", "--bins"]);
  }
  if (desktop) await runCargoTests(DESKTOP_TESTS);
}

/**
 * The privilege test builds the product and every probe binary next to it, so one Cargo call prepares all product tests.
 * @param {string[]} args test file filters
 */
export async function runProductTests(args) {
  let binary = process.env.QF_BINARY;
  if (!binary) {
    await runHeavy(["cargo", "test", "--locked", "--test", "it-privilege-boundary", "--features", "process-probes"]);
    binary = join(REPO_ROOT, "target/debug", process.platform === "win32" ? "quicfuscate.exe" : "quicfuscate");
  }
  await runHeavy([process.execPath, "test", ...(args.length > 0 ? args : ["scripts/tests/product"])], { env: { QF_BINARY: binary } });
}

/** @param {string[]} args */
export async function runRustLint(args) {
  if (args.length > 1 || (args[0] && args[0] !== "all-features")) throw new UsageError("Usage: bun scripts/qf.js lint [all-features]");
  await runHeavy(["cargo", "fmt", "--all", "--", "--check"]);
  const features = args[0] === "all-features" ? ["--all-features"] : ["--features", "rust-tests"];
  await runHeavy(["cargo", "clippy", "--locked", "--workspace", "--all-targets", ...features, "--", "-D", "warnings"]);
}
