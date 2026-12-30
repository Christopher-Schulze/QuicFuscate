import { afterAll, beforeAll, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { workflowProblems } from "./workflows.js";

const GOOD = `on: push
jobs:
  scope:
    runs-on: ubuntu-latest
    outputs:
      rust: \${{ steps.pick.outputs.rust }}
    steps:
      - id: pick
        run: echo "rust=true" >> "$GITHUB_OUTPUT"
  rust:
    needs: scope
    if: \${{ needs.scope.outputs.rust == 'true' }}
    runs-on: ubuntu-latest
    steps:
      - run: cargo test
`;
let root = "";

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "qf-workflows-"));
  mkdirSync(join(root, ".github/workflows"), { recursive: true });
  if (!Bun.spawnSync(["git", "init", "-q"], { cwd: root }).success) throw new Error("git init failed");
});
afterAll(() => rmSync(root, { recursive: true, force: true }));

/** @param {string} text */
const check = async (text) => {
  writeFileSync(join(root, ".github/workflows/ci.yml"), text);
  return (await workflowProblems(root)).join("\n");
};

test("finds what GitHub would refuse, and conditions that would silently never be true", async () => {
  expect(await check(GOOD)).toBe("");
  expect(await check(GOOD.replace("  rust:\n    needs", "<<<<<<< HEAD\n  rust:\n    needs"))).toContain("could not parse as YAML");
  expect(await check(GOOD.replace("      - run: cargo test\n", "      - name: nothing to run\n"))).toContain("step must run script");
  expect(await check(GOOD.replace("  scope:\n", "  scope:\n    needs: rust\n"))).toContain("cyclic");
  expect(await check(GOOD.replace("needs: scope", "needs: gone"))).toContain("gone");
  expect(await check(GOOD.replace("needs.scope.outputs.rust ==", "needs.scope.outputs.rusty =="))).toContain("rusty");
});
