// Measures one command together with everything it starts: CPU time, elapsed time and peak memory.
import { CheckFailure, UsageError } from "./errors.js";

const SAMPLE_MS = 500;

/** @typedef {{ pid: number, parent: number, bytes: number }} ProcessRow */

/** @returns {ProcessRow[]} every process of this machine, empty where `ps` does not exist */
function processTable() {
  if (process.platform === "win32") return [];
  const { stdout } = Bun.spawnSync(["ps", "-Ao", "pid=,ppid=,rss="], { stderr: "ignore" });
  return stdout.toString().trim().split("\n").map((line) => line.trim().split(/\s+/).map(Number))
    .map(([pid, parent, kibibytes]) => ({ pid, parent, bytes: kibibytes * 1024 }));
}

/**
 * Sum of the resident memory of a process and its descendants. A process that was once in the tree still counts
 * after its parent has ended and the system has given it a new one.
 * @param {ProcessRow[]} rows @param {Set<number>} members updated to the living members
 */
export function treeMemory(rows, members) {
  const alive = new Set(rows.map(({ pid }) => pid));
  for (const pid of members) if (!alive.has(pid)) members.delete(pid);
  for (let size = -1; size !== members.size;) {
    size = members.size;
    for (const { pid, parent } of rows) if (members.has(parent)) members.add(pid);
  }
  return rows.reduce((sum, { pid, bytes }) => sum + (members.has(pid) ? bytes : 0), 0);
}

/**
 * @param {string[]} command
 * @param {{ cwd?: string, env?: Record<string, string | undefined> }} [options]
 * The kernel adds the CPU time of every descendant that was waited for. Memory is sampled, so a short peak can be missed.
 */
export async function measure(command, options = {}) {
  const start = performance.now();
  const child = Bun.spawn(command, { ...options, stdio: ["inherit", "inherit", "inherit"] });
  const members = new Set([child.pid]);
  let peakBytes = 0;
  const sample = () => { peakBytes = Math.max(peakBytes, treeMemory(processTable(), members)); };
  sample();
  const timer = setInterval(sample, SAMPLE_MS);
  await child.exited;
  clearInterval(timer);
  const usage = child.resourceUsage();
  const [userSeconds, systemSeconds] = [usage?.cpuTime.user, usage?.cpuTime.system].map((time) => Number(time ?? 0) / 1e6);
  return { exitCode: child.exitCode, signal: child.signalCode, userSeconds, systemSeconds, elapsedSeconds: (performance.now() - start) / 1000, peakBytes };
}

/** @param {string[]} command @param {{ env?: Record<string, string | undefined> }} [options] */
export async function runMeasured(command, options) {
  if (command.length === 0) throw new UsageError("Usage: bun scripts/qf.js measure <command> [argument...]");
  const { exitCode, signal, userSeconds, systemSeconds, elapsedSeconds, peakBytes } = await measure(command, options);
  const memory = peakBytes > 0 ? `peak memory ${(peakBytes / 1048576).toFixed(0)} MiB of the process tree, sampled every ${SAMPLE_MS} ms` : "memory not measured on this platform";
  console.error(`MEASURED: ${(userSeconds + systemSeconds).toFixed(1)} CPU s (${userSeconds.toFixed(1)} user, ${systemSeconds.toFixed(1)} system), ${elapsedSeconds.toFixed(1)} s elapsed, ${memory}`);
  if (exitCode !== 0 || signal) throw new CheckFailure([`${command.join(" ")} exited with ${signal ?? exitCode}`]);
}
