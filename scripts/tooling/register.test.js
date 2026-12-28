import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { findCycle, validateRegister } from "./register.js";

/** @type {string} */
let root;

/** @param {string} path @param {string} text */
const write = (path, text) => writeFileSync(join(root, path), text);
/** @param {string} path @param {string} from @param {string} to */
function edit(path, from, to) {
  const text = readFileSync(join(root, path), "utf8");
  expect(text).toContain(from);
  write(path, text.replace(from, to));
}
/** @param {number} id @param {string} status @param {string} [extra] */
const detail = (id, status, extra = "depends_on: []") =>
  write(`docs/todo/todo-${id}-item.md`, `---\nid: TODO-${id}\ntitle: Item ${id}\nseverity: LOW\nphase: S\npriority: P3\nstatus: ${status}\ncreated: 2026-01-01\n${extra}\n---\n\n# Item\n`);
/** @param {number} id */
const entry = (id) => `- TODO-${id} [Item ${id}](todo/todo-${id}-item.md) - note`;
const problems = () => validateRegister(root).problems;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "qf-register-"));
  mkdirSync(join(root, "docs/todo/done"), { recursive: true });
  write("docs/todo.md", [
    "# Board", "", "## Active", entry(1), "", "## Blocked", entry(2), "", "## Queue", "### 01. Group", entry(3), entry(4), "",
    "## Standing", entry(5), "", "## Paused", entry(6), entry(7), "",
  ].join("\n"));
  detail(1, "ACTIVE");
  detail(2, "BLOCKED");
  detail(3, "PARTIAL");
  detail(4, "OPEN", "execution_owner: TODO-3\ndepends_on: [TODO-3]");
  detail(5, "OPEN");
  detail(6, "DEFERRED");
  detail(7, "STOPPED");
  write("docs/todo/done/todo-8-old.md", "# Older than the schema\n");
  write("docs/todo/done/notes.md", "# No ID\n");
  write("docs/todo/completed.md", "### TODO-8 - Old\n- DONE.\n- Detail: `docs/todo/done/todo-8-old.md`\n");
  write("docs/todo/archive-exceptions.tsv", "path\tclassification\tcanonical_id\tstatus\treason\ndocs/todo/done/notes.md\tlegacy_archive_no_id\t-\tARCHIVED\told\n");
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

test("accepts every supported live status", () => {
  const register = validateRegister(root);
  expect(register.problems).toEqual([]);
  expect([register.live.size, register.finished.size]).toEqual([7, 1]);
});

/** @type {[string, () => void, string][]} */
const REJECTED = [
  ["unknown status", () => detail(3, "PAUSED"), "TODO-3 has status 'PAUSED'"],
  ["status in the wrong section", () => detail(2, "OPEN"), "TODO-2 has status 'OPEN' in Blocked"],
  ["finished work on the board", () => detail(3, "DONE"), "TODO-3 has status 'DONE' in Queue"],
  ["duplicate entry", () => edit("docs/todo.md", entry(4), `${entry(4)}\n${entry(4)}`), "duplicate entry TODO-4"],
  ["duplicate across history", () => write("docs/todo/completed.md", "### TODO-3 - Item\n- Detail: `docs/todo/done/todo-8-old.md`\n"), "duplicate entry TODO-3"],
  ["missing detail", () => unlinkSync(join(root, "docs/todo/todo-4-item.md")), "TODO-4 detail is missing"],
  ["detail that is not on the board", () => detail(9, "OPEN"), "todo-9-item.md: not on the board"],
  ["malformed entry", () => edit("docs/todo.md", entry(4), "- TODO-4 without a link"), "malformed entry"],
  ["link to another TODO", () => edit("docs/todo.md", "(todo/todo-4-item.md)", "(todo/todo-3-item.md)"), "TODO-4 links to todo-3-item.md"],
  ["escaping link", () => edit("docs/todo.md", "(todo/todo-4-item.md)", "(todo/../../x.md)"), "TODO-4 links to ../../x.md"],
  ["changed title", () => edit("docs/todo.md", "[Item 4]", "[Other]"), "TODO-4 title differs"],
  ["missing frontmatter", () => write("docs/todo/todo-4-item.md", "# Item\n"), "missing frontmatter"],
  ["missing field", () => detail(4, "OPEN", ""), "missing field depends_on"],
  ["unknown dependency", () => detail(3, "OPEN", "depends_on: [TODO-99]"), "unknown dependency TODO-99"],
  ["finished dependency", () => detail(3, "OPEN", "depends_on: [TODO-8]"), "dependency TODO-8 is already finished"],
  ["self dependency", () => detail(3, "OPEN", "depends_on: [TODO-3]"), "depends on itself"],
  ["dependency queued later", () => detail(3, "OPEN", "depends_on: [TODO-4]"), "queued before its dependency TODO-4"],
  ["dependency cycle", () => { detail(1, "ACTIVE", "depends_on: [TODO-2]"); detail(2, "BLOCKED", "depends_on: [TODO-1]"); }, "dependency cycle: TODO-1 -> TODO-2 -> TODO-1"],
  ["owner cycle", () => detail(3, "OPEN", "execution_owner: TODO-4\ndepends_on: []"), "owner cycle"],
  ["unknown owner", () => detail(3, "OPEN", "execution_owner: TODO-8\ndepends_on: []"), "execution_owner TODO-8 is not a live TODO"],
  ["unknown section", () => edit("docs/todo.md", "## Paused", "## Later"), "unexpected section 'Later'"],
  ["missing section", () => edit("docs/todo.md", `## Paused\n${entry(6)}\n${entry(7)}`, ""), "missing section 'Paused'"],
  ["sections out of order", () => edit("docs/todo.md", "## Active", "## Queue"), "repeated or out of order"],
  ["history without detail", () => write("docs/todo/completed.md", "### TODO-8 - Old\n- DONE.\n"), "TODO-8 has no detail link"],
  ["false completion", () => write("docs/todo/done/todo-8-old.md", "---\nid: TODO-8\nstatus: OPEN\n---\n"), "finished TODO-8 has status 'OPEN'"],
  ["archived file without history", () => write("docs/todo/done/todo-10-x.md", "# X\n"), "TODO-10 is not in"],
  ["undeclared archive note", () => write("docs/todo/done/extra.md", "# X\n"), "extra.md: missing from"],
  ["removed archive note", () => unlinkSync(join(root, "docs/todo/done/notes.md")), "notes.md is no valid exception"],
];
test.each(REJECTED)("rejects %s", (_name, breakIt, expected) => {
  breakIt();
  expect(problems().join("\n")).toContain(expected);
});

test("finds no cycle in a diamond", () => {
  expect(findCycle(new Map([["a", ["b", "c"]], ["b", ["d"]], ["c", ["d"]], ["d", []]]))).toBeNull();
});
