import { expect, test } from "bun:test";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { REPO_ROOT } from "./repo.js";
import { checkVersions } from "./versions.js";

/** @param {string} before @param {string} after */
function problemsAfter(before, after) {
  const root = mkdtempSync(join(tmpdir(), "qf-versions-"));
  try {
    for (const path of ["config/tool-versions.env", ".github/workflows", "rust-toolchain.toml", "apps/svelte-admin/package.json", "apps/svelte-desktop/package.json"]) {
      cpSync(join(REPO_ROOT, path), join(root, path), { recursive: true });
    }
    const workflow = join(root, ".github/workflows/ci.yml");
    const text = readFileSync(workflow, "utf8");
    expect(text).toContain(before);
    writeFileSync(workflow, text.replace(before, after));
    return checkVersions(root);
  } finally {
    rmSync(root, { recursive: true });
  }
}

test("a workflow runs actions only from a commit that cannot move", () => {
  const checkout = /uses: actions\/checkout@([0-9a-f]{40}) # (\S+)/.exec(readFileSync(join(REPO_ROOT, ".github/workflows/ci.yml"), "utf8"));
  if (!checkout) throw new Error("ci.yml checks out nothing");
  const [line, commit, release] = checkout;
  expect(problemsAfter(line, line)).toEqual([]);
  for (const changed of [`uses: actions/checkout@${release}`, `uses: actions/checkout@${commit}`, `uses: actions/checkout@${commit.slice(0, 12)} # ${release}`]) {
    expect(problemsAfter(line, changed)).toEqual([expect.stringContaining("needs a full commit")]);
  }
  const other = `${commit.slice(1)}${commit[0]}`;
  expect(problemsAfter(line, `uses: actions/checkout@${other} # ${release}`).join()).toContain("two different commits");
  expect(problemsAfter(line, "uses: docker://image")).toEqual([expect.stringContaining("cannot read which action runs")]);
});
