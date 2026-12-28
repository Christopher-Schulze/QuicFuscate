// Local development: the running stack in one foreground command, browser tests and the disk cleanup.
import { existsSync, readdirSync, readFileSync, realpathSync, rmSync, statfsSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { CheckFailure, expectNoArguments, UsageError } from "./errors.js";
import { acquireHeavyLock, runHeavy } from "./heavy.js";
import { OwnedProcess, startServer, temporaryDirectory, waitFor, wasInterrupted } from "./product.js";
import { REPO_ROOT } from "./repo.js";
import { toolVersions } from "./versions.js";

const APPS = { admin: "apps/svelte-admin", desktop: "apps/svelte-desktop" };
/** Fixed by the `dev` scripts of the apps. The admin app forwards /api to the server on ADMIN_PORT. */
const DEV_URLS = { admin: "http://localhost:1430/", desktop: "http://localhost:4173/" };
const ADMIN_PORT = 9000;
/** Fresh for every run and printed with the login hint. */
const ADMIN_PASSWORD = crypto.randomUUID();

/** @typedef {keyof typeof APPS} App */
/** @param {string | undefined} name @returns {name is App} */
const isApp = (name) => name !== undefined && Object.hasOwn(APPS, name);

/** Run heavy steps in an own process, which gives the machine-wide lock back before the servers start. @param {string[][]} commands */
async function prepare(commands) {
  const script = `import { runHeavy } from ${JSON.stringify(import.meta.resolve("./heavy.js"))};
    for (const command of ${JSON.stringify(commands)}) await runHeavy(command);`;
  const child = Bun.spawn([process.execPath, "-e", script], { cwd: REPO_ROOT, stdio: ["ignore", "inherit", "inherit"] });
  if ((await child.exited) !== 0) throw new CheckFailure(["the build failed"]);
}

/** @param {string[]} args */
export async function runDev(args) {
  const [only] = args;
  if (args.length > 1 || (only && !isApp(only))) throw new UsageError("Usage: bun scripts/qf.js dev [admin|desktop]");
  const apps = isApp(only) ? [only] : /** @type {App[]} */ (Object.keys(APPS));
  const withServer = apps.includes("admin");
  await prepare([
    [process.execPath, "install", "--frozen-lockfile", "--no-progress"],
    ...(withServer && !process.env.QF_BINARY ? [["cargo", "build", "--locked", "--bin", "quicfuscate"]] : []),
  ]);

  using directory = temporaryDirectory();
  /** @type {OwnedProcess[]} */
  const processes = [];
  if (withServer) {
    process.env.QF_BINARY ??= join(REPO_ROOT, process.env.CARGO_TARGET_DIR ?? "target", "debug", process.platform === "win32" ? "quicfuscate.exe" : "quicfuscate");
    const server = await startServer(directory.path, { webPort: ADMIN_PORT, password: ADMIN_PASSWORD, echo: true });
    processes.push(server.process);
    console.log(`Server: 127.0.0.1:${server.port}, admin login ${server.admin.user} / ${ADMIN_PASSWORD}`);
  }
  for (const app of apps) processes.push(new OwnedProcess([process.execPath, "run", "dev"], { cwd: join(REPO_ROOT, APPS[app]), echo: true }));
  for (const app of apps) {
    await waitFor(`${app} app`, async () => (await fetch(DEV_URLS[app])).ok, { timeout: 60_000, needs: processes });
    console.log(`${app}: ${DEV_URLS[app]}`);
  }
  console.log("Press Ctrl-C to stop everything.");
  const code = await Promise.race(processes.map((owned) => owned.exited));
  await Promise.all(processes.map((owned) => owned.stop()));
  if (!wasInterrupted()) throw new CheckFailure([`a development process ended by itself with ${code}`]);
}

/** @param {string[]} args */
export async function runBrowserTests(args) {
  const [app, ...options] = args;
  if (!isApp(app)) throw new UsageError("Usage: bun scripts/qf.js e2e <admin|desktop> [playwright option...]");
  const cwd = join(REPO_ROOT, APPS[app]);
  const install = `run 'bun install --frozen-lockfile' and, in ${APPS[app]}, 'bun run test:e2e:install'`;
  /** @type {string} */
  let entry;
  try {
    entry = Bun.resolveSync("@playwright/test", cwd);
  } catch {
    throw new CheckFailure([`Playwright is not installed: ${install}`]);
  }
  const { version } = JSON.parse(readFileSync(Bun.resolveSync("@playwright/test/package.json", cwd), "utf8"));
  const expected = toolVersions().PLAYWRIGHT_VERSION;
  if (version !== expected) throw new CheckFailure([`Playwright ${version} is installed, expected ${expected}`]);
  const { chromium } = /** @type {{ chromium: { executablePath(): string } }} */ (await import(entry));
  if (!existsSync(chromium.executablePath())) throw new CheckFailure([`the pinned Chromium is not installed: ${install}`]);
  // Playwright warns about contradicting color settings in every worker.
  delete process.env.NO_COLOR;
  delete process.env.FORCE_COLOR;
  await runHeavy([process.execPath, "run", "playwright", "test", ...options], { cwd, env: { NODE_PATH: join(cwd, "node_modules") } });
}

// ---- disk cleanup ----

const MINIMUM_FREE = 10_000_000_000;
const MANIFESTS = ["Cargo.toml", "apps/tauri/src-tauri/Cargo.toml", "scripts/tests/fuzz/Cargo.toml"];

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
 * What to delete in which order: release output, then other targets including fuzzing, then everything.
 * @param {string} root checkout that must own every directory
 * @param {string[]} outputs
 */
export function cleanupStages(root, outputs) {
  for (const output of outputs) {
    const path = relative(realpathSync(root), realpathSync(output));
    if (path === "" || path === ".." || path.startsWith(`..${sep}`) || path.includes(":")) throw new CheckFailure([`not owned by this checkout, nothing deleted: ${output}`]);
  }
  /** @param {(name: string) => boolean} matches */
  const children = (matches) => outputs.flatMap((output) => readdirSync(output, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && matches(entry.name)).map((entry) => join(output, entry.name)));
  return [children((name) => name === "release"), children((name) => /^\w+-\w+-[\w-]+$/.test(name)), outputs].filter((stage) => stage.length > 0);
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
  const free = () => {
    const { bavail, bsize } = statfsSync(REPO_ROOT);
    return bavail * bsize;
  };
  /** @param {number} bytes */
  const gigabytes = (bytes) => `${(bytes / 1e9).toFixed(2)} GB`;
  if (free() >= MINIMUM_FREE) {
    console.log(`Nothing to clean: ${gigabytes(free())} free`);
    return;
  }
  acquireHeavyLock();
  const outputs = cargoOutputs();
  const stages = cleanupStages(REPO_ROOT, outputs);
  acquireCargoLocks(outputs);
  for (const stage of stages) {
    if (free() >= MINIMUM_FREE) break;
    for (const path of stage) {
      const before = free();
      rmSync(path, { recursive: true, force: true });
      console.log(`${new Date().toISOString()} deleted ${path}: ${gigabytes(free() - before)} freed`);
    }
  }
  if (free() < MINIMUM_FREE) throw new CheckFailure([`only ${gigabytes(free())} free after the cleanup, ${gigabytes(MINIMUM_FREE)} needed`]);
  console.log(`${gigabytes(free())} free`);
}
