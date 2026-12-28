import { join, resolve } from "node:path";

/** Repository root. Tests point QF_ROOT at a disposable copy. */
export const REPO_ROOT = resolve(process.env.QF_ROOT ?? join(import.meta.dir, "../.."));

/**
 * Run git once and return its NUL-separated output as a list.
 * @param {string} root
 * @param {string[]} args
 */
export function gitPaths(root, args) {
  const result = Bun.spawnSync(["git", ...args, "-z"], { cwd: root });
  if (result.exitCode !== 0) throw new Error(`git ${args.join(" ")} failed: ${result.stderr.toString().trim()}`);
  return result.stdout.toString().split("\0").filter(Boolean);
}
