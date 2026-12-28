// Runs compiles, tests and other heavy work gently on a shared developer machine: one heavy run at a
// time across all projects, at low priority. CI runners are not shared, so nothing is held back there.
import { dlopen, FFIType, ptr } from "bun:ffi";
import { mkdirSync, openSync, statfsSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { CheckFailure } from "./errors.js";
import { REPO_ROOT } from "./repo.js";

/** The same file `lockf -k` uses, so plain shell commands and other projects take part. */
export const LOCK_PATH = join(homedir(), ".cache", "heavy-build.lock");
const HELD = "QF_HEAVY_LOCK_HELD";
const MINIMUM_FREE_BYTES = 10_000_000_000;

/**
 * Wait for the machine-wide lock without spinning. The kernel releases it when this process ends, even after a crash.
 * @param {string} path
 */
export function acquireHeavyLock(path = LOCK_PATH) {
  if (process.platform === "win32") {
    const { symbols } = dlopen("kernel32.dll", {
      CreateMutexW: { args: [FFIType.ptr, FFIType.i32, FFIType.ptr], returns: FFIType.ptr },
      WaitForSingleObject: { args: [FFIType.ptr, FFIType.u32], returns: FFIType.u32 },
    });
    const name = Buffer.from("Local\\heavy-build-lock\0", "utf16le");
    const mutex = symbols.CreateMutexW(null, 0, ptr(name));
    if (!mutex || symbols.WaitForSingleObject(mutex, 0xffffffff) === 0xffffffff) throw new Error("cannot take the heavy-run lock");
    return;
  }
  mkdirSync(dirname(path), { recursive: true });
  const { symbols } = dlopen(process.platform === "darwin" ? "libSystem.B.dylib" : "libc.so.6", {
    flock: { args: [FFIType.i32, FFIType.i32], returns: FFIType.i32 },
  });
  const descriptor = openSync(path, "a");
  const [exclusive, nonBlocking] = [2, 4];
  if (symbols.flock(descriptor, exclusive | nonBlocking) === 0) return;
  console.error("Waiting for another heavy run on this machine to finish...");
  if (symbols.flock(descriptor, exclusive) !== 0) throw new Error(`cannot lock ${path}`);
}

/** Stop before work that writes artifacts would fill the disk. Limit from AGENTS.md section 21. */
export function requireFreeSpace(minimum = MINIMUM_FREE_BYTES) {
  const { bavail, bsize } = statfsSync(REPO_ROOT);
  const free = bavail * bsize;
  if (free < minimum) throw new CheckFailure([`only ${(free / 1e9).toFixed(1)} GB free, ${(minimum / 1e9).toFixed(1)} GB needed: run cargo clean --release first, then cargo clean if that is not enough`]);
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
 * @param {{ cwd?: string, env?: Record<string, string>, benchmark?: boolean, capture?: boolean }} [options]
 *   `benchmark` keeps full speed, `capture` returns standard output instead of printing it
 * @returns {Promise<string>} captured standard output, otherwise empty
 */
export async function runHeavy(command, { cwd = REPO_ROOT, env = {}, benchmark = false, capture = false } = {}) {
  const shared = !process.env.CI;
  if (shared && !process.env[HELD]) {
    acquireHeavyLock();
    process.env[HELD] = "1";
  }
  if (shared) requireFreeSpace();
  const limits = shared && !benchmark ? { CARGO_BUILD_JOBS: process.env.CARGO_BUILD_JOBS ?? "2", RUST_TEST_THREADS: process.env.RUST_TEST_THREADS ?? "1" } : {};
  console.log(`$ ${command.join(" ")}`);
  const child = Bun.spawn(shared && !benchmark ? lowPriority(command) : command, {
    cwd,
    env: { ...process.env, ...limits, ...env },
    stdio: ["ignore", capture ? "pipe" : "inherit", "inherit"],
  });
  const output = child.stdout ? await new Response(child.stdout).text() : "";
  const exitCode = await child.exited;
  if (exitCode !== 0) throw new CheckFailure([`${command.join(" ")} exited with ${child.signalCode ?? exitCode}`]);
  return output;
}
