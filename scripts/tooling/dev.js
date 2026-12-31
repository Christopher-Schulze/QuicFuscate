// Local development: the running stack in one foreground command, browser tests and the disk cleanup.
import { existsSync, realpathSync, rmSync, watch } from "node:fs";
import { createRequire } from "node:module";
import { join, relative, resolve, sep } from "node:path";
import { CheckFailure, expectNoArguments, UsageError } from "./errors.js";
import { acquireHeavyLock, freeSpace, runHeavy, spaceProblem } from "./heavy.js";
import { OwnedProcess, startServer, temporaryDirectory, wasInterrupted } from "./product.js";
import { REPO_ROOT } from "./repo.js";
import { buildInterface, INTERFACES, isInterface } from "./ui-build.js";
import { serve } from "./ui-parity.js";
import { toolVersions } from "./versions.js";

/** The desktop host loads its interface from this port while it is developed, see tauri.conf.json. */
const DEV_PORTS = { admin: 1430, desktop: 4173 };
/** What an interface is built from. */
const SOURCES = ["apps/dioxus", "crates/qf-ui-contracts"];
const ADMIN_PORT = 9000;
/** Fresh for every run and printed with the login hint. */
const ADMIN_PASSWORD = crypto.randomUUID();

/** Run a heavy step in an own process, which gives the machine-wide lock back before the servers start. @param {string[]} command */
async function prepare(command) {
  const script = `const { runHeavy } = await import(${JSON.stringify(import.meta.resolve("./heavy.js"))}); await runHeavy(${JSON.stringify(command)});`;
  // The interface build takes the lock by itself.
  const child = Bun.spawn(command[0] === "cargo" ? [process.execPath, "-e", script] : command, { cwd: REPO_ROOT, stdio: ["ignore", "inherit", "inherit"] });
  if ((await child.exited) !== 0) throw new CheckFailure(["the build failed"]);
}

/** Build again after a change, one build at a time. The page shows it after a reload. @param {string[][]} build */
function rebuildOnChange(build) {
  /** @type {Promise<void> | null} */
  let running = null;
  let isStale = false;
  const rebuild = async () => {
    do {
      isStale = false;
      try {
        for (const command of build) await prepare(command);
        console.log("Rebuilt. Reload the page.");
      } catch {
        console.error("The last build failed. The page keeps the one before.");
      }
    } while (isStale);
    running = null;
  };
  return SOURCES.map((source) => watch(join(REPO_ROOT, source), { recursive: true }, (_event, name) => {
    if (!name || !/\.(?:rs|css|html|js|toml)$/.test(name)) return;
    isStale = true;
    running ??= rebuild();
  }));
}

/** @param {string[]} args */
export async function runDev(args) {
  const [only] = args;
  if (args.length > 1 || (only && !isInterface(only))) throw new UsageError("Usage: bun scripts/qf.js dev [admin|desktop]");
  const apps = isInterface(only) ? [only] : INTERFACES;
  const withServer = apps.includes("admin");
  const program = join(import.meta.dir, "../qf.js");
  const build = apps.map((app) => [process.execPath, program, "ui", app]);
  for (const command of [...(withServer && !process.env.QF_BINARY ? [["cargo", "build", "--locked", "--bin", "quicfuscate"]] : []), ...build]) await prepare(command);

  using directory = temporaryDirectory();
  /** @type {OwnedProcess[]} */
  const processes = [];
  if (withServer) {
    process.env.QF_BINARY ??= join(REPO_ROOT, process.env.CARGO_TARGET_DIR ?? "target", "debug", process.platform === "win32" ? "quicfuscate.exe" : "quicfuscate");
    const server = await startServer(directory.path, { webPort: ADMIN_PORT, password: ADMIN_PASSWORD, echo: true });
    processes.push(server.process);
    console.log(`Server: 127.0.0.1:${server.port}, admin login ${server.admin.user} / ${ADMIN_PASSWORD}`);
  }
  const output = join(REPO_ROOT, process.env.CARGO_TARGET_DIR ?? "target", "ui/debug");
  const pages = apps.map((app) => serve(join(output, app), DEV_PORTS[app], app === "admin" ? `http://127.0.0.1:${ADMIN_PORT}` : undefined));
  const watchers = rebuildOnChange(build);
  apps.forEach((app, index) => console.log(`${app}: ${pages[index].url}`));
  console.log("Press Ctrl-C to stop everything.");
  const code = await Promise.race([/** @type {Promise<number>} */ (new Promise(() => {})), ...processes.map((owned) => owned.exited)]);
  for (const each of watchers) each.close();
  for (const page of pages) page.stop(true);
  await Promise.all(processes.map((owned) => owned.stop()));
  if (!wasInterrupted()) throw new CheckFailure([`a development process ended by itself with ${code}`]);
}

const E2E_USAGE = "Usage: bun scripts/qf.js e2e <server|admin|desktop> [--build=FOLDER] [playwright option...]";

/** The folder of a finished build, or a new one. @param {import("./ui-build.js").Interface} app @param {string[]} options consumes `--build` */
async function interfaceUnderTest(app, options) {
  const build = options[0]?.startsWith("--build=") ? resolve(/** @type {string} */ (options.shift()).slice("--build=".length)) : await buildInterface(app);
  if (!existsSync(join(build, "index.html"))) throw new UsageError(`no index.html in ${build}`);
  return build;
}

/** Fails with the command that helps when the pinned browser is missing. */
async function requireBrowser() {
  const install = "run 'bun install --frozen-lockfile' and 'bunx playwright install chromium'";
  const require = createRequire(join(REPO_ROOT, "package.json"));
  /** @type {{ version: string }} */
  let manifest;
  try {
    manifest = require("@playwright/test/package.json");
  } catch {
    throw new CheckFailure([`Playwright is not installed: ${install}`]);
  }
  const expected = toolVersions().PLAYWRIGHT_VERSION;
  if (manifest.version !== expected) throw new CheckFailure([`Playwright ${manifest.version} is installed, expected ${expected}: ${install}`]);
  const { chromium } = /** @type {typeof import("playwright-core")} */ (require("@playwright/test"));
  if (!existsSync(chromium.executablePath())) throw new CheckFailure([`the pinned Chromium is not installed: ${install}`]);
}

/** The tests only write a few pictures. */
const TEST_SPACE = 3_000_000_000;

/** @param {string[]} args */
export async function runBrowserTests(args) {
  const [name, ...options] = args;
  const app = name === "server" ? "admin" : name;
  if (!isInterface(app)) throw new UsageError(E2E_USAGE);
  await requireBrowser();
  const build = await interfaceUnderTest(app, options);
  if (name === "server") {
    if (options.length > 0) throw new UsageError(E2E_USAGE);
    await runHeavy([process.execPath, "test", "--timeout", "120000", "./scripts/tests/frontend/real-server.test.js"], { env: { QF_UI_BUILD: build }, space: TEST_SPACE });
    return;
  }
  // Playwright warns about contradicting color settings in every worker.
  delete process.env.NO_COLOR;
  delete process.env.FORCE_COLOR;
  const server = serve(build);
  try {
    const env = { QF_UI_TESTS: app === "admin" ? "web-admin" : app, QF_UI_ORIGIN: server.url.origin };
    await runHeavy([process.execPath, "run", "playwright", "test", "--config", "scripts/tests/frontend/playwright.config.ts", ...options], { env, space: TEST_SPACE });
  } finally {
    server.stop(true);
  }
}

// ---- disk cleanup ----

const MANIFESTS = ["Cargo.toml", "apps/dioxus/Cargo.toml", "apps/tauri/src-tauri/Cargo.toml", "scripts/tests/fuzz/Cargo.toml"];

/** Directories in which Cargo keeps the output of every workspace of this checkout. */
function cargoOutputs() {
  const paths = MANIFESTS.flatMap((manifest) => {
    const result = Bun.spawnSync(["cargo", "metadata", "--no-deps", "--format-version", "1", "--manifest-path", manifest], { cwd: REPO_ROOT, stderr: "pipe" });
    if (result.exitCode !== 0) throw new Error(`cargo metadata failed for ${manifest}: ${result.stderr}`);
    const { target_directory: target, build_directory: build } = JSON.parse(result.stdout.toString());
    return build ? [target, build] : [target];
  });
  return [...new Set(paths)].filter((path) => existsSync(path));
}

/**
 * Refuses every directory that is not inside this checkout, so a shared one is never deleted.
 * @param {string} root @param {string[]} outputs
 */
export function requireOwned(root, outputs) {
  for (const output of outputs) {
    const path = relative(realpathSync(root), realpathSync(output));
    if (path === "" || path === ".." || path.startsWith(`..${sep}`) || path.includes(":")) throw new CheckFailure([`not owned by this checkout, nothing deleted: ${output}`]);
  }
}

/** Wait until no Cargo process uses the directories, and keep new ones out while this process lives. @param {string[]} outputs */
function acquireCargoLocks(outputs) {
  if (process.platform === "win32") return; // Windows refuses to delete files that are in use.
  for (const output of outputs) {
    for (const path of new Bun.Glob("{*,*/*}/.cargo*lock").scanSync({ cwd: output, dot: true, absolute: true })) acquireHeavyLock(path);
  }
}

/** @param {string[]} args */
export async function runClean(args) {
  expectNoArguments(args);
  /** @param {number} bytes */
  const gigabytes = (bytes) => `${(bytes / 1e9).toFixed(2)} GB`;
  const isEnough = () => {
    const free = freeSpace();
    if (spaceProblem(free)) return false;
    console.log(`Nothing to clean: ${gigabytes(free)} free`);
    return true;
  };
  if (isEnough()) return;
  acquireHeavyLock();
  // Another project may have made room meanwhile.
  if (isEnough()) return;
  const outputs = cargoOutputs();
  requireOwned(REPO_ROOT, outputs);
  acquireCargoLocks(outputs);
  for (const path of outputs) {
    const before = freeSpace();
    rmSync(path, { recursive: true, force: true });
    console.log(`${new Date().toISOString()} deleted ${path}: ${gigabytes(freeSpace() - before)} freed`);
  }
  if (spaceProblem(freeSpace())) throw new CheckFailure([`only ${gigabytes(freeSpace())} free after the cleanup, the rest is not build output of this checkout`]);
  console.log(`${gigabytes(freeSpace())} free`);
}
