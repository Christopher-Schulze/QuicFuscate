import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkPaths } from "./path-scope.js";

/** @type {string} */
let root;
/** @param {string[]} args */
const git = (...args) => expect(Bun.spawnSync(["git", ...args], { cwd: root }).exitCode).toBe(0);

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "qf-paths-"));
  mkdirSync(join(root, "src"));
  writeFileSync(join(root, ".gitignore"), "*.log\n*.weird\n");
  writeFileSync(join(root, "src/größe file.rs"), "");
  git("init", "-q");
  git("add", ".");
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

test("classifies tracked and ignored paths", () => {
  writeFileSync(join(root, "x.log"), "");
  const { problems, tracked, ignored, trackedPaths } = checkPaths(root);
  expect(trackedPaths).toEqual([".gitignore", "src/größe file.rs"]);
  expect(problems).toEqual([]);
  expect([tracked.get("rust"), ignored.get("temporary files")]).toEqual([1, 1]);
});

test("the source inventory excludes ignored files and reports unusual untracked names", () => {
  const name = "src/  new ü.rs";
  writeFileSync(join(root, name), "fn added() {}");
  writeFileSync(join(root, "debug.log"), "local output");
  const result = checkPaths(root);
  expect(result.problems).toEqual([`untracked path is neither committed nor ignored: ${name}`]);
  expect(result.trackedPaths).toEqual([".gitignore", "src/größe file.rs"]);
  git("add", "--", name);
  expect(checkPaths(root).trackedPaths).toContain(name);
});

test("reports unknown tracked, unknown ignored and stray paths", () => {
  mkdirSync(join(root, "mystery"));
  writeFileSync(join(root, "mystery/a"), "");
  git("add", ".");
  writeFileSync(join(root, "b.weird"), "");
  writeFileSync(join(root, "stray"), "");
  mkdirSync(join(root, "docs/todo"), { recursive: true });
  writeFileSync(join(root, "docs/todo/todo-1-x.md"), "");
  git("add", "docs");
  expect(checkPaths(root).problems).toEqual([
    "private path is tracked by Git: docs/todo/todo-1-x.md",
    "unclassified tracked path: mystery/a",
    "unclassified ignored path: b.weird",
    "untracked path is neither committed nor ignored: stray",
  ]);
});
