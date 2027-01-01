// Runs compiles, tests and other heavy work gently on a shared developer machine: one heavy run at a
// time across all projects, at low priority. CI runners are not shared, so nothing is held back there.
import { dlopen, FFIType, ptr } from "bun:ffi";
import { closeSync, mkdirSync, openSync, statfsSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { CheckFailure } from "./errors.js";
import { REPO_ROOT } from "./repo.js";

/** The same file `lockf -k` uses, so plain shell commands and other projects take part. */
export const LOCK_PATH = join(homedir(), ".cache", "heavy-build.lock");
const HELD = "QF_HEAVY_LOCK_HELD";
/** Nobody waits longer than this. The caller then does other work or uses another machine. */
const MAXIMUM_WAIT_MS = 10 * 60_000;
export const MINIMUM_FREE_BYTES = 10_000_000_000;
/** What checks that build nothing leave free, such as the type check and the tests of these tools. */
export const SMALL_FREE_BYTES = 2 * 1024 ** 3;

/**
 * Wait a limited time for the machine-wide lock. The kernel releases it when this process ends, even after a crash.
 * @param {string} path
 * @param {number} maximumWait milliseconds
 */
export function acquireHeavyLock(path = LOCK_PATH, maximumWait = MAXIMUM_WAIT_MS) {
  const busy = () => new CheckFailure([`another heavy run still holds the machine lock after ${Math.round(maximumWait / 1000)} s: use the remote runner, continue with other work, or stop the holder if it is yours (lsof ${path})`]);
  if (process.platform === "win32") {
    const { symbols } = dlopen("kernel32.dll", {
      CreateMutexW: { args: [FFIType.ptr, FFIType.i32, FFIType.ptr], returns: FFIType.ptr },
      WaitForSingleObject: { args: [FFIType.ptr, FFIType.u32], returns: FFIType.u32 },
    });
    const name = Buffer.from("Local\\heavy-build-lock\0", "utf16le");
    const mutex = symbols.CreateMutexW(null, 0, ptr(name));
    const waited = mutex ? symbols.WaitForSingleObject(mutex, maximumWait) : 0xffffffff;
    if (waited === 0x102) throw busy();
    if (waited === 0xffffffff) throw new Error("cannot take the heavy-run lock");
    return;
  }
  mkdirSync(dirname(path), { recursive: true });
  const { symbols } = dlopen(process.platform === "darwin" ? "libSystem.B.dylib" : "libc.so.6", {
    flock: { args: [FFIType.i32, FFIType.i32], returns: FFIType.i32 },
  });
  const descriptor = openSync(path, "a");
  const [exclusive, nonBlocking] = [2, 4];
  const take = () => symbols.flock(descriptor, exclusive | nonBlocking) === 0;
  if (take()) return;
  console.error(`Waiting up to ${Math.round(maximumWait / 1000)} s for another heavy run on this machine...`);
  const deadline = performance.now() + maximumWait;
  for (let delay = 10; performance.now() < deadline; delay = Math.min(delay * 2, 1000)) {
    Bun.sleepSync(Math.max(1, Math.min(delay, Math.ceil(deadline - performance.now()))));
    if (take()) return;
  }
  closeSync(descriptor);
  throw busy();
}

/** Exact bytes that this user can still write on the volume of the checkout. */
export function freeSpace() {
  const { bavail, bsize } = statfsSync(REPO_ROOT);
  return bavail * bsize;
}

/** What to do when `free` bytes are not enough, or nothing. At exactly the limit there is nothing to do. @param {number} free */
export const spaceProblem = (free, minimum = MINIMUM_FREE_BYTES) =>
  (free < minimum ? `only ${(free / 1e9).toFixed(2)} GB free, ${(minimum / 1e9).toFixed(1)} GB needed: run bun scripts/qf.js clean` : null);

/** Stop before work that writes artifacts would fill the disk. Limit from AGENTS.md section 21. */
export function requireFreeSpace(minimum = MINIMUM_FREE_BYTES) {
  const problem = spaceProblem(freeSpace(), minimum);
  if (problem) throw new CheckFailure([problem]);
}

/** @param {string[]} command */
function lowPriority(command) {
  if (process.platform === "darwin") return ["taskpolicy", "-c", "utility", ...command];
  if (process.platform === "linux") return ["nice", "-n", "10", ...command];
  return command;
}

/**
 * Run one heavy command and fail when it fails.
 * @param {string[]} command
 * @param {{ cwd?: string, env?: Record<string, string>, benchmark?: boolean, capture?: boolean, space?: number }} [options]
 *   `space` is what a command with a known small output needs instead of the usual reserve,
 *   `benchmark` keeps full speed, `capture` returns standard output instead of printing it
 * @returns {Promise<string>} captured standard output, otherwise empty
 */
export async function runHeavy(command, { cwd = REPO_ROOT, env = {}, benchmark = false, capture = false, space } = {}) {
  const shared = !process.env.CI;
  if (shared && !process.env[HELD]) {
    acquireHeavyLock();
    process.env[HELD] = "1";
  }
  if (shared) requireFreeSpace(space);
  const environment = { ...process.env, ...env };
  if (benchmark) {
    delete environment.CARGO_BUILD_JOBS;
    delete environment.RUST_TEST_THREADS;
  } else if (shared) {
    environment.CARGO_BUILD_JOBS = process.env.CARGO_BUILD_JOBS === "1" || env.CARGO_BUILD_JOBS === "1" ? "1" : "2";
    environment.RUST_TEST_THREADS = "1";
  }
  console.log(`$ ${command.join(" ")}`);
  const measure = process.env.QF_RESOURCE_USAGE === "1";
  const start = measure ? performance.now() : 0;
  const child = Bun.spawn(shared && !benchmark ? lowPriority(command) : command, {
    cwd,
    env: environment,
    stdio: ["ignore", capture ? "pipe" : "inherit", "inherit"],
  });
  const output = child.stdout ? await new Response(child.stdout).text() : "";
  const exitCode = await child.exited;
  // Bun reports wait statistics for one child. Its RSS high-water mark is not a simultaneous tree peak.
  if (measure) {
    const usage = child.resourceUsage();
    console.error(JSON.stringify({
      scope: "child", pid: child.pid, platform: process.platform, benchmark, exitCode, signal: child.signalCode,
      elapsedMs: performance.now() - start, userUs: usage?.cpuTime.user.toString() ?? null,
      systemUs: usage?.cpuTime.system.toString() ?? null, maxRssNative: usage?.maxRSS ?? null,
    }));
  }
  if (exitCode !== 0 || child.signalCode) {
    if (output) console.error(output.trimEnd());
    throw new CheckFailure([`${command.join(" ")} exited with ${child.signalCode ?? exitCode}`]);
  }
  // The result of this command stays valid. Only the next one has to wait for room.
  const problem = shared ? spaceProblem(freeSpace(), space) : null;
  if (problem) console.warn(`Before the next step: ${problem}`);
  return output;
}
