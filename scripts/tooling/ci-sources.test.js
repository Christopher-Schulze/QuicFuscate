import { expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, rmSync, statSync, unlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { dropProducts, restoreSources, saveSources } from "./ci-sources.js";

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

test("the cache keeps libraries, macros and build scripts, not the product and the linked programs", () => {
  const root = mkdtempSync(join(tmpdir(), "qf-products-"));
  const kept = ["debug/.cargo-lock", "debug/deps/libqf_fec-1.rlib", "debug/deps/libqf_fec-1.rmeta", "debug/deps/qf_fec-1.d", "debug/deps/libserde_derive-1.so", "debug/deps/serde_derive-1.dll",
    "debug/build/ring-1/build-script-build", "debug/.fingerprint/quicfuscate-1/lib-quicfuscate", "x86_64-unknown-linux-gnu/release/deps/libring-1.rlib", "wasm32-unknown-unknown/debug/deps/libqf_ui_shared-1.rlib", "qf-sources.json"];
  const dropped = ["debug/quicfuscate", "debug/quicfuscate.d", "debug/deps/libquicfuscate-1.rlib", "debug/deps/quicfuscate-1", "debug/deps/quicfuscate-1.d", "debug/deps/qf_fec-2", "debug/deps/qf_fec-2.exe", "debug/deps/qf_fec-2.pdb",
    "debug/examples/tun-1", "release/quicfuscate", "release/deps/quicfuscate_ctl-1", "x86_64-unknown-linux-gnu/release/quicfuscate", "ui/release/admin/index.html"];
  try {
    for (const path of [...kept, ...dropped]) {
      mkdirSync(dirname(join(root, "target", path)), { recursive: true });
      writeFileSync(join(root, "target", path), "");
    }
    mkdirSync(join(root, "target/release/deps"), { recursive: true });
    dropProducts(root);
    const left = (/** @type {string[]} */ paths) => paths.filter((path) => existsSync(join(root, "target", path)));
    expect(left(kept)).toEqual(kept);
    expect(left(dropped)).toEqual([]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
