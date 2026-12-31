// Builds an interface from apps/dioxus into a folder of static files: the program as WebAssembly, its loader, styles and pictures.
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { CheckFailure, UsageError } from "./errors.js";
import { runHeavy } from "./heavy.js";
import { REPO_ROOT } from "./repo.js";
import { installTool } from "./tools.js";

const WORKSPACE = join(REPO_ROOT, "apps/dioxus");
/** Files that go into the build unchanged, by the name they get there. The logo is `assets/logo/QuicFuscate_clean.png` in four times its largest size on the page. */
const APPS = {
  admin: { "index.html": "apps/dioxus/admin/index.html", "start.js": "apps/dioxus/admin/start.js", "logo.png": "apps/dioxus/logo.png", "favicon.png": "apps/dioxus/favicon.png" },
  desktop: { "index.html": "apps/dioxus/desktop/index.html", "start.js": "apps/dioxus/desktop/start.js", "logo.png": "apps/dioxus/logo.png", "favicon.png": "apps/dioxus/favicon.png" },
};
/** @typedef {keyof typeof APPS} Interface */
export const INTERFACES = /** @type {Interface[]} */ (Object.keys(APPS));
/** @param {string | undefined} name @returns {name is Interface} */
export const isInterface = (name) => name !== undefined && Object.hasOwn(APPS, name);

/** Measured growth of a build from nothing, 1.6 GB, with room to spare and the 2 GiB that always have to stay free. */
const SPACE = 5_000_000_000;

/** A step of a second that writes a few megabytes. It needs neither the machine lock nor its reserve of space. @param {string[]} command */
function runLight(command) {
  console.log(`$ ${command.join(" ")}`);
  const { exitCode } = Bun.spawnSync(command, { cwd: WORKSPACE, stdio: ["ignore", "inherit", "inherit"] });
  if (exitCode !== 0) throw new CheckFailure([`${command[0]} exited with ${exitCode}`]);
}

/** @param {Interface} app @param {{ release?: boolean }} [options] @returns {Promise<string>} the folder with the finished build */
export async function buildInterface(app, { release = false } = {}) {
  const metadata = JSON.parse(await runHeavy(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], { cwd: WORKSPACE, capture: true, space: SPACE }));
  const output = join(metadata.target_directory, "ui", release ? "release" : "debug", app);
  const profile = release ? ["--release"] : [];
  await runHeavy(["cargo", "build", "--locked", "--target", "wasm32-unknown-unknown", "-p", `qf-ui-${app}`, ...profile], { cwd: WORKSPACE, space: SPACE });
  const program = join(metadata.target_directory, "wasm32-unknown-unknown", release ? "release" : "debug", `qf-ui-${app}.wasm`);
  const suffix = process.platform === "win32" ? ".exe" : "";
  const bindgen = join(await installTool("wasm-bindgen"), `wasm-bindgen${suffix}`);
  // Nothing of an earlier build may be shipped.
  rmSync(output, { recursive: true, force: true });
  runLight([bindgen, "--target", "web", "--no-typescript", "--out-name", "app", "--out-dir", output, program]);
  const tailwind = join(await installTool("tailwindcss"), `tailwindcss${suffix}`);
  runLight([tailwind, "--input", join(WORKSPACE, app, "app.css"), "--output", join(output, "app.css"), ...(release ? ["--minify"] : [])]);
  for (const [name, source] of Object.entries(APPS[app])) {
    mkdirSync(dirname(join(output, name)), { recursive: true });
    copyFileSync(join(REPO_ROOT, source), join(output, name));
  }
  return output;
}

/** @param {string[]} args */
export async function runInterfaceBuild(args) {
  const [app, mode] = args;
  if (!isInterface(app) || args.length > 2 || (mode && mode !== "release")) throw new UsageError("Usage: bun scripts/qf.js ui <admin|desktop> [release]");
  const output = await buildInterface(app, { release: mode === "release" });
  const wasm = join(output, "app_bg.wasm");
  if (!existsSync(wasm)) throw new Error(`no ${wasm}`);
  console.log(`${output}\nprogram ${statSync(wasm).size} bytes, ${Bun.gzipSync(readFileSync(wasm)).length} compressed`);
}
