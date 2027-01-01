// Cargo decides by modification time what to rebuild, and a checkout makes every file new. This keeps the time
// that a file had when its present content first met the build cache.
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { dirname, extname, join } from "node:path";
import { UsageError } from "./errors.js";
import { gitPaths, REPO_ROOT } from "./repo.js";

/** Part of the build cache, so both always belong together. */
const MANIFEST = "target/qf-sources.json";

/** @typedef {Record<string, [content: string, seconds: number]>} Sources */

/** Content ID of every regular file in the checkout. @param {string} root @returns {Map<string, string>} */
function contents(root) {
  return new Map(gitPaths(root, ["ls-files", "--stage"]).flatMap((entry) => {
    const [, mode, id, path] = /^(\d+) ([a-f0-9]+) 0\t(.+)$/s.exec(entry) ?? [];
    return mode?.startsWith("100") ? [[path, id]] : [];
  }));
}

/** @param {string} root */
export function saveSources(root) {
  /** @type {Sources} */
  const sources = {};
  for (const [path, id] of contents(root)) sources[path] = [id, statSync(join(root, path)).mtimeMs / 1000];
  mkdirSync(dirname(join(root, MANIFEST)), { recursive: true });
  writeFileSync(join(root, MANIFEST), JSON.stringify(sources));
}

/**
 * Only a file with exactly the recorded content gets its time back. A program that was last built before that
 * time stays outdated, also when no later run built it. Everything else keeps the time of the checkout.
 * @param {string} root @returns {{ kept: number, changed: number }}
 */
export function restoreSources(root) {
  const current = contents(root);
  /** @type {Sources} */
  const sources = existsSync(join(root, MANIFEST)) ? JSON.parse(readFileSync(join(root, MANIFEST), "utf8")) : {};
  let kept = 0;
  for (const [path, id] of current) {
    const [content, seconds] = Object.hasOwn(sources, path) ? sources[path] : [];
    if (content !== id || seconds === undefined) continue;
    utimesSync(join(root, path), seconds, seconds);
    kept += 1;
  }
  return { kept, changed: current.size - kept };
}

/** Directories with the output of one build profile, for the host and for other targets. @param {string} target */
function profiles(target) {
  const inside = (/** @type {string} */ path) => readdirSync(path, { withFileTypes: true }).filter((entry) => entry.isDirectory()).map(({ name }) => join(path, name));
  return inside(target).flatMap((path) => [path, ...inside(path)]).filter((path) => existsSync(join(path, "deps")));
}

/**
 * Takes out of the build cache what the next run builds again anyway: the product, because every lane with this cache
 * runs only when it changed, and all linked programs. They were three quarters of what every run had to unpack.
 * @param {string} root @returns {number} removed files
 */
export function dropProducts(root) {
  const target = join(root, "target");
  rmSync(join(target, "ui"), { recursive: true, force: true });
  let removed = 0;
  for (const profile of profiles(target)) {
    rmSync(join(profile, "examples"), { recursive: true, force: true });
    for (const [directory, isProduct] of /** @type {[string, (name: string) => boolean][]} */ ([
      [profile, (name) => !name.startsWith(".")],
      // A library keeps an ending: rlib, rmeta, d, or so, dylib and dll for a macro. A linked program has none, exe or pdb.
      [join(profile, "deps"), (name) => /^(?:lib)?quicfuscate[-.]/.test(name) || ["", ".exe", ".pdb"].includes(extname(name))],
    ])) {
      for (const entry of readdirSync(directory, { withFileTypes: true })) {
        if (!entry.isFile() || !isProduct(entry.name)) continue;
        rmSync(join(directory, entry.name));
        removed += 1;
      }
    }
  }
  return removed;
}

/** @param {string[]} args */
export async function runCiSources(args) {
  if (args.length !== 1 || !["save", "restore"].includes(args[0])) throw new UsageError("Usage: bun scripts/qf.js ci sources <save | restore>");
  // Without the check a local edit could be recorded under the content of the last commit.
  const edited = gitPaths(REPO_ROOT, ["diff", "--name-only"]);
  if (edited.length > 0) throw new UsageError(`ci sources needs a clean checkout, edited: ${edited[0]}`);
  if (args[0] === "save") {
    saveSources(REPO_ROOT);
    // Only on a runner that is thrown away. Anywhere else these are the programs somebody works with.
    if (process.env.GITHUB_ACTIONS === "true") console.log(`${dropProducts(REPO_ROOT)} files of the product are not kept`);
    return;
  }
  const { kept, changed } = restoreSources(REPO_ROOT);
  console.log(`${kept} files are unchanged since the cached build, ${changed} are new or changed`);
}
