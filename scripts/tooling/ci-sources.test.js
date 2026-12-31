import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, statSync, unlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { restoreSources, saveSources } from "./ci-sources.js";

test("only files with the recorded content keep the time of their first build", () => {
  const root = mkdtempSync(join(tmpdir(), "qf-sources-"));
  const { GIT_DIR, GIT_INDEX_FILE, GIT_WORK_TREE, ...env } = process.env;
  const git = (/** @type {string[]} */ ...args) => {
    const { exitCode, stderr } = Bun.spawnSync(["git", ...args], { cwd: root, env });
    if (exitCode !== 0) throw new Error(stderr.toString());
  };
  /** A new checkout of these files, all with the same new time. @param {number} time @param {Record<string, string>} files */
  const checkout = (time, files) => {
    for (const [name, text] of Object.entries(files)) {
      writeFileSync(join(root, name), text);
      utimesSync(join(root, name), time, time);
    }
    git("add", "-A", ".");
  };
  const time = (/** @type {string} */ name) => statSync(join(root, name)).mtimeMs / 1000;
  try {
    git("init", "-q");
    mkdirSync(join(root, "target"));
    writeFileSync(join(root, ".gitignore"), "target\n");
    checkout(1000, { "same.rs": "a", "edited.rs": "a", "removed.rs": "a", "constructor": "a" });
    expect(restoreSources(root)).toEqual({ kept: 0, changed: 5 });
    saveSources(root);

    unlinkSync(join(root, "removed.rs"));
    checkout(2000, { "same.rs": "a", "edited.rs": "b", "added.rs": "a", "constructor": "a" });
    expect(restoreSources(root)).toEqual({ kept: 3, changed: 2 });
    expect([time("same.rs"), time("edited.rs"), time("added.rs")]).toEqual([1000, 2000, 2000]);
    saveSources(root);

    // The edit stays newer than everything that was built before it, also for a program that run two skipped.
    checkout(3000, { "same.rs": "a", "edited.rs": "b", "added.rs": "a", "constructor": "a" });
    restoreSources(root);
    expect([time("same.rs"), time("edited.rs"), time("added.rs")]).toEqual([1000, 2000, 2000]);

    // Going back to older content is a change too, because the cache now belongs to the newer one.
    checkout(4000, { "edited.rs": "a" });
    restoreSources(root);
    expect(time("edited.rs")).toBe(4000);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
