// Reader and validator for the private TODO register. This is the only parser of these files.
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { CheckFailure, expectNoArguments } from "./errors.js";
import { REPO_ROOT } from "./repo.js";

const BOARD = "docs/todo.md";
const DETAILS = "docs/todo";
const ARCHIVE = "docs/todo/done";
const HISTORY = "docs/todo/completed.md";
const ARCHIVE_EXCEPTIONS = "docs/todo/archive-exceptions.tsv";
const ARCHIVE_EXCEPTIONS_HEADER = "path\tclassification\tcanonical_id\tstatus\treason";

/** Board sections in order, with the detail statuses each one may hold. */
const SECTION_STATUSES = {
  Active: ["ACTIVE", "IN_PROGRESS"],
  Blocked: ["BLOCKED"],
  Queue: ["OPEN", "PARTIAL", "QUEUED"],
  Standing: ["OPEN"],
  Paused: ["DEFERRED", "STOPPED"],
};
const FINISHED_STATUSES = new Set([
  "DONE", "COMPLETE", "COMPLETED", "CLOSED", "AUDIT_COMPLETE", "SCRAP", "SKIP", "REFUSED",
]);
const REQUIRED_FIELDS = ["id", "title", "severity", "phase", "priority", "status", "created", "depends_on"];

const BOARD_ENTRY = /^- (TODO-\d+) \[(.+)\]\(todo\/(\S+\.md)\)(?: - .+)?$/;
const HISTORY_HEADING = /^### (TODO-\d+)\s+(.+)$/;
const HISTORY_DETAIL = /^- Detail:\s+`([^`]+)`\s*$/;

/**
 * @typedef {object} Todo
 * @property {string} id
 * @property {string} title
 * @property {string} status
 * @property {string} path
 * @property {string} section
 * @property {string[]} dependsOn
 * @property {string | null} owner
 */

/**
 * @param {string} text
 * @returns {Map<string, string> | null} frontmatter fields, or null when the block is missing
 */
export function parseFrontmatter(text) {
  const end = text.startsWith("---\n") ? text.indexOf("\n---\n", 3) : -1;
  if (end < 0) return null;
  const fields = new Map();
  for (const line of text.slice(4, end).split("\n")) {
    const field = /^([a-z_]+):\s*(.*?)\s*$/.exec(line);
    if (field) fields.set(field[1], field[2].replace(/^"(.*)"$/, "$1"));
  }
  return fields;
}

/** @param {string} text */
const todoIds = (text) => text.match(/\bTODO-\d+\b/g) ?? [];

/**
 * Find one dependency cycle with a depth-first walk.
 * @param {Map<string, string[]>} edges
 * @returns {string[] | null}
 */
export function findCycle(edges) {
  const finished = new Set();
  /** @type {string[]} */
  const trail = [];
  /** @param {string} node @returns {string[] | null} */
  const visit = (node) => {
    const start = trail.indexOf(node);
    if (start >= 0) return [...trail.slice(start), node];
    if (finished.has(node)) return null;
    trail.push(node);
    for (const next of edges.get(node) ?? []) {
      const cycle = visit(next);
      if (cycle) return cycle;
    }
    trail.pop();
    finished.add(node);
    return null;
  };
  for (const node of edges.keys()) {
    const cycle = visit(node);
    if (cycle) return cycle;
  }
  return null;
}

/**
 * Read the whole register in one pass over each file.
 * @param {string} root
 */
export function loadRegister(root) {
  /** @type {string[]} */
  const problems = [];
  /** @type {Map<string, Todo>} */
  const live = new Map();
  /** @type {Map<string, string>} finished ID to status */
  const finished = new Map();
  const sectionNames = Object.keys(SECTION_STATUSES);
  let section = "";
  let sectionIndex = -1;

  readFileSync(join(root, BOARD), "utf8").split("\n").forEach((line, index) => {
    const at = `${BOARD}:${index + 1}`;
    if (line.startsWith("## ")) {
      section = line.slice(3).trim();
      const position = sectionNames.indexOf(section);
      if (section === "Completed") return;
      if (position < 0) problems.push(`${at}: unexpected section '${section}'`);
      else if (position <= sectionIndex) problems.push(`${at}: section '${section}' is repeated or out of order`);
      sectionIndex = Math.max(sectionIndex, position);
      return;
    }
    if (!/^\s*[-*] \[?TODO-\d+/.test(line) || section === "Completed") return;
    const entry = BOARD_ENTRY.exec(line);
    if (!entry) return void problems.push(`${at}: malformed entry: ${line.slice(0, 80)}`);
    const [, id, title, file] = entry;
    if (live.has(id)) return void problems.push(`${at}: duplicate entry ${id}`);
    const path = `${DETAILS}/${file}`;
    if (!new RegExp(`^todo-${id.slice(5)}-[a-z0-9-]+\\.md$`).test(file)) problems.push(`${at}: ${id} links to ${file}`);
    if (!existsSync(join(root, path))) return void problems.push(`${at}: ${id} detail is missing: ${path}`);

    const fields = parseFrontmatter(readFileSync(join(root, path), "utf8"));
    if (!fields) return void problems.push(`${path}: missing frontmatter`);
    for (const name of REQUIRED_FIELDS) if (!fields.get(name)) problems.push(`${path}: missing field ${name}`);
    if (fields.get("id") !== id) problems.push(`${path}: id is ${fields.get("id")}, expected ${id}`);
    if (fields.get("title") !== title) problems.push(`${at}: ${id} title differs from its detail`);
    const status = fields.get("status") ?? "";
    const allowed = SECTION_STATUSES[/** @type {keyof typeof SECTION_STATUSES} */ (section)] ?? [];
    if (!allowed.includes(status)) {
      problems.push(`${at}: ${id} has status '${status}' in ${section || "no section"}, expected ${allowed.join(" or ")}`);
    }
    live.set(id, {
      id, title, status, path, section,
      dependsOn: todoIds(fields.get("depends_on") ?? ""),
      owner: fields.get("execution_owner") ?? null,
    });
  });
  for (const name of sectionNames.slice(sectionIndex + 1)) problems.push(`${BOARD}: missing section '${name}'`);

  readHistory(root, live, finished, problems);
  return { live, finished, problems };
}

/**
 * @param {string} root
 * @param {Map<string, Todo>} live
 * @param {Map<string, string>} finished
 * @param {string[]} problems
 */
function readHistory(root, live, finished, problems) {
  let current = "";
  readFileSync(join(root, HISTORY), "utf8").split("\n").forEach((line, index) => {
    const at = `${HISTORY}:${index + 1}`;
    const heading = HISTORY_HEADING.exec(line);
    if (heading) {
      if (current) problems.push(`${HISTORY}: ${current} has no detail link`);
      current = heading[1];
      if (live.has(current) || finished.has(current)) problems.push(`${at}: duplicate entry ${current}`);
      return;
    }
    const detail = HISTORY_DETAIL.exec(line);
    if (!detail || !current) return;
    const path = join(root, detail[1]);
    if (!detail[1].startsWith(`${ARCHIVE}/`)) problems.push(`${at}: ${current} detail is not archived: ${detail[1]}`);
    if (!existsSync(path)) {
      problems.push(`${at}: ${current} detail is missing: ${detail[1]}`);
    } else {
      // Archives older than the frontmatter schema carry no status. Their place in the history is the status.
      const status = parseFrontmatter(readFileSync(path, "utf8"))?.get("status")?.split(/[\s#]/)[0].toUpperCase() ?? "DONE";
      if (!FINISHED_STATUSES.has(status)) problems.push(`${detail[1]}: finished ${current} has status '${status}'`);
      finished.set(current, status);
    }
    current = "";
  });
  if (current) problems.push(`${HISTORY}: ${current} has no detail link`);
}

/**
 * @param {string} root
 * @returns the register with all problems found, empty when valid
 */
export function validateRegister(root) {
  const register = loadRegister(root);
  const { live, finished, problems } = register;
  /** @param {string} id */
  const known = (id) => live.has(id) || finished.has(id);

  for (const file of readdirSync(join(root, DETAILS))) {
    const id = /^todo-(\d+)-.*\.md$/.exec(file)?.[1];
    if (id && live.get(`TODO-${id}`)?.path !== `${DETAILS}/${file}`) problems.push(`${DETAILS}/${file}: not on the board`);
  }

  const order = [...live.values()].filter(({ section }) => section === "Queue").map(({ id }) => id);
  for (const { id, path, section, dependsOn, owner } of live.values()) {
    for (const dependency of dependsOn) {
      if (dependency === id) problems.push(`${path}: depends on itself`);
      else if (!known(dependency)) problems.push(`${path}: unknown dependency ${dependency}`);
      else if (finished.has(dependency)) problems.push(`${path}: dependency ${dependency} is already finished`);
      else if (section === "Queue" && order.indexOf(dependency) > order.indexOf(id)) {
        problems.push(`${path}: is queued before its dependency ${dependency}`);
      }
    }
    if (owner === id) problems.push(`${path}: owns itself`);
    else if (owner && !live.has(owner)) problems.push(`${path}: execution_owner ${owner} is not a live TODO`);
  }
  for (const [kind, edges] of /** @type {const} */ ([
    ["dependency", new Map([...live].map(([id, todo]) => [id, todo.dependsOn]))],
    ["owner", new Map([...live].map(([id, todo]) => [id, todo.owner ? [todo.owner] : []]))],
  ])) {
    const cycle = findCycle(edges);
    if (cycle) problems.push(`${kind} cycle: ${cycle.join(" -> ")}`);
  }
  problems.push(...validateArchive(root, finished));
  return register;
}

/**
 * Every archived file belongs to one finished ID or to a declared exception.
 * @param {string} root
 * @param {Map<string, string>} finished
 */
function validateArchive(root, finished) {
  /** @type {string[]} */
  const problems = [];
  /** @type {Map<string, string[]>} */
  const byId = new Map();
  /** @type {Map<string, string>} path to canonical ID, "-" when the file has none */
  const expected = new Map();
  for (const file of readdirSync(join(root, ARCHIVE)).filter((name) => name.endsWith(".md"))) {
    const number = /^todo-(\d+)-/.exec(file)?.[1];
    const path = `${ARCHIVE}/${file}`;
    if (number) byId.set(`TODO-${number}`, [...(byId.get(`TODO-${number}`) ?? []), path]);
    else expected.set(path, "-");
  }
  for (const [id, paths] of byId) {
    if (!finished.has(id)) problems.push(`${paths[0]}: archived but ${id} is not in ${HISTORY}`);
    if (paths.length > 1) for (const path of paths) expected.set(path, id);
  }
  const [header, ...rows] = readFileSync(join(root, ARCHIVE_EXCEPTIONS), "utf8").trimEnd().split("\n");
  if (header !== ARCHIVE_EXCEPTIONS_HEADER) problems.push(`${ARCHIVE_EXCEPTIONS}: invalid header`);
  for (const row of rows) {
    const [path, , canonicalId] = row.split("\t");
    if (expected.get(path) !== canonicalId) problems.push(`${ARCHIVE_EXCEPTIONS}: ${basename(path)} is no valid exception`);
    expected.delete(path);
  }
  for (const path of expected.keys()) problems.push(`${path}: missing from ${ARCHIVE_EXCEPTIONS}`);
  return problems;
}

/** @param {string} root */
export const hasRegister = (root) => existsSync(join(root, BOARD));

/** @param {string[]} args */
export async function runRegisterCheck(args) {
  expectNoArguments(args);
  if (!hasRegister(REPO_ROOT)) {
    console.log("SKIP: no private TODO register in this checkout");
    return;
  }
  const { live, finished, problems } = validateRegister(REPO_ROOT);
  if (problems.length > 0) throw new CheckFailure(problems);
  console.log(`PASS: register live=${live.size} finished=${finished.size}`);
}
