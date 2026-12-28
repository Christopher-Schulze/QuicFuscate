import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkDocs, githubSlug } from "./docs-truth.js";

const OWNER = "Current task status and evidence ownership are canonical only in `docs/todo.md`. Others are historical snapshots.\n";
/** @type {string} */
let root;
/** @param {string} path @param {string} text */
const write = (path, text) => writeFileSync(join(root, path), text);

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "qf-docs-"));
  mkdirSync(join(root, "docs/todo/done"), { recursive: true });
  write("Cargo.toml", '[package]\nversion = "1.2.3"\n');
  write("SECURITY.md", "| Version | Supported |\n| 1.2.x | Yes |\n");
  write("README.md", "# Readme\n[Map](docs/MAP.md#first-part) [Web](https://example.com/x)\n");
  write("docs/MAP.md", `${OWNER}## First part\n`);
  write("docs/DOCUMENTATION.md", `${OWNER}## Topic\n- TODO-1 remains open.\n- TODO-2 is complete.\n`);
  write("docs/CONTRIBUTING.md", "# Contributing\n");
  write("docs/todo.md", "## Active\n- TODO-1 [One](todo/todo-1-one.md)\n");
  write("docs/todo/todo-1-one.md", "---\nid: TODO-1\ntitle: One\nstatus: ACTIVE\n---\n");
  write("docs/todo/done/todo-2-two.md", "# Two\n");
  write("docs/todo/completed.md", "### TODO-2 - Two\n- Detail: `docs/todo/done/todo-2-two.md`\n");
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

test("accepts consistent docs with and without the private register", () => {
  expect(checkDocs(root)).toMatchObject({ problems: [], references: 2, links: 1, registered: true });
  rmSync(join(root, "docs/todo.md"));
  expect(checkDocs(root)).toMatchObject({ problems: [], registered: false });
});

test.each([
  ["finished TODO described as open", "docs/DOCUMENTATION.md", `${OWNER}- TODO-2 remains open.\n`, "TODO-2 is finished but described as open"],
  ["open TODO described as complete", "docs/DOCUMENTATION.md", `${OWNER}- TODO-1 is complete.\n`, "TODO-1 is not finished but described as complete"],
  ["unregistered TODO", "docs/DOCUMENTATION.md", `${OWNER}- See TODO-77.\n`, "unregistered task reference TODO-77"],
  ["missing status owner", "docs/MAP.md", "## First part\n", 'missing text "Current task status'],
  ["broken link", "README.md", "[x](docs/missing.md)\n", "broken local link docs/missing.md"],
  ["broken anchor", "README.md", "[x](docs/MAP.md#nope)\n", "broken local anchor docs/MAP.md#nope"],
  ["duplicate anchor", "docs/CONTRIBUTING.md", "# Same\n## Same\n", "duplicate Markdown anchor #same"],
  ["unsupported version", "SECURITY.md", "| 1.1.x | Yes |\n", "1.2.x is not marked as supported"],
])("rejects %s", (_name, path, text, expected) => {
  write(path, text);
  expect(checkDocs(root).problems.join("\n")).toContain(expected);
});

test("dated evidence sections may keep old status wording", () => {
  write("docs/DOCUMENTATION.md", `${OWNER}## Audit (2026-01-01)\n- TODO-2 remains open.\n`);
  expect(checkDocs(root).problems).toEqual([]);
});

test("slugs follow GitHub", () => {
  expect(githubSlug("API & <b>Größe</b>: v2_x")).toBe("api--größe-v2_x");
});
