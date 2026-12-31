// Builds an interface from apps/dioxus into a folder of static files: the program as WebAssembly, its loader, styles and pictures.
import { copyFileSync, existsSync, mkdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { UsageError } from "./errors.js";
import { runHeavy } from "./heavy.js";
import { REPO_ROOT } from "./repo.js";
import { installTool } from "./tools.js";

const WORKSPACE = join(REPO_ROOT, "apps/dioxus");
/** Files that go into the build unchanged, by the name they get there. */
const APPS = {
  desktop: { "index.html": "apps/dioxus/desktop/index.html", "start.js": "apps/dioxus/desktop/start.js", "logo.png": "assets/logo/QuicFuscate_clean.png", "favicon.png": "apps/svelte-desktop/src/lib/assets/favicon.png" },
};
/** @typedef {keyof typeof APPS} App */

/** @param {App} app @param {{ release?: boolean }} [options] @returns {Promise<string>} the folder with the finished build */
export async function buildInterface(app, { release = false } = {}) {
  const metadata = JSON.parse(await runHeavy(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], { cwd: WORKSPACE, capture: true }));
  const output = join(metadata.target_directory, "ui", release ? "release" : "debug", app);
  const profile = release ? ["--release"] : [];
  await runHeavy(["cargo", "build", "--locked", "--target", "wasm32-unknown-unknown", "-p", `qf-ui-${app}`, ...profile], { cwd: WORKSPACE });
  const program = join(metadata.target_directory, "wasm32-unknown-unknown", release ? "release" : "debug", `qf-ui-${app}.wasm`);
  const suffix = process.platform === "win32" ? ".exe" : "";
  const bindgen = join(await installTool("wasm-bindgen"), `wasm-bindgen${suffix}`);
  await runHeavy([bindgen, "--target", "web", "--no-typescript", "--out-name", "app", "--out-dir", output, program]);
  const tailwind = join(await installTool("tailwindcss"), `tailwindcss${suffix}`);
  await runHeavy([tailwind, "--input", join(WORKSPACE, app, "app.css"), "--output", join(output, "app.css"), ...(release ? ["--minify"] : [])], { cwd: WORKSPACE });
  for (const [name, source] of Object.entries(APPS[app])) {
    mkdirSync(dirname(join(output, name)), { recursive: true });
    copyFileSync(join(REPO_ROOT, source), join(output, name));
  }
  return output;
}

/** @param {string[]} args */
export async function runInterfaceBuild(args) {
  const [app, mode] = args;
  if (!Object.hasOwn(APPS, app ?? "") || args.length > 2 || (mode && mode !== "release")) throw new UsageError("Usage: bun scripts/qf.js ui <desktop> [release]");
  const output = await buildInterface(/** @type {App} */ (app), { release: mode === "release" });
  const wasm = join(output, "app_bg.wasm");
  if (!existsSync(wasm)) throw new Error(`no ${wasm}`);
  console.log(`${output}\nprogram ${statSync(wasm).size} bytes, ${Bun.gzipSync(readFileSync(wasm)).length} compressed`);
}
