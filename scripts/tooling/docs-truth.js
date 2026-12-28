// Checks the public docs against the repository: links, anchors, TODO claims and the supported version.
import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { CheckFailure, expectNoArguments } from "./errors.js";
import { hasRegister, loadRegister } from "./register.js";
import { REPO_ROOT } from "./repo.js";

const DOCS = ["docs/DOCUMENTATION.md", "docs/MAP.md", "README.md", "SECURITY.md", "docs/CONTRIBUTING.md"];
const STATUS_OWNER_DOCS = ["docs/DOCUMENTATION.md", "docs/MAP.md"];
const STATUS_OWNER_PHRASES = [
  "Current task status and evidence ownership are canonical only in `docs/todo.md`",
  "historical snapshots",
];

const HEADING = /^#{1,6}\s+(.+?)\s*#*\s*$/;
const LINK = /\[[^\]]+\]\(([^)]+)\)/g;
const CLAIMS_OPEN = new RegExp(
  [
    String.raw`\b(?:remains?|still)\s+(?:open|blocked|pending|unclaimed)\b`,
    String.raw`\b(?:proof|acceptance|gate|task|work|implementation)\s+is\s+(?:open|blocked|pending|unclaimed)\b`,
    String.raw`\b(?:open|pending|unclaimed)\s+under\s+TODO-\d+\b`,
  ].join("|"),
  "i",
);
const CLAIMS_DONE =
  /\bTODO-\d+\s+(?:(?:is|was|are|were|now)\s+)?(?:complete|completed|closed)\b|\bTODO-\d+\s+(?:is|was|are|were)\s+done\b/i;
const HISTORICAL_HEADING =
  /\(20\d\d-\d\d-\d\d|\b(?:deep audit|follow-up audit|audit reconciliation|implementation reconciliation|live audit|audit register|evidence|session)\b/i;

/** @param {string} heading */
export function githubSlug(heading) {
  return heading.replace(/<[^>]+>/g, "").trim().toLowerCase().replace(/[^\p{L}\p{N}_\s-]/gu, "").replace(/\s/g, "-");
}

/** @param {string} root */
export function checkDocs(root) {
  /** @type {string[]} */
  const problems = [];
  const register = hasRegister(root) ? loadRegister(root) : null;
  /** @type {Map<string, string[]>} */
  const lineCache = new Map();
  /** @type {Map<string, Set<string>>} */
  const slugCache = new Map();
  /** @param {string} path */
  const linesOf = (path) => {
    const lines = lineCache.get(path) ?? readFileSync(path, "utf8").split("\n");
    lineCache.set(path, lines);
    return lines;
  };
  /** @param {string} path */
  const slugsOf = (path) => {
    const slugs = slugCache.get(path) ?? new Set(linesOf(path).flatMap((line) => HEADING.exec(line)?.[1] ?? []).map(githubSlug));
    slugCache.set(path, slugs);
    return slugs;
  };

  let references = 0;
  let links = 0;
  for (const doc of DOCS) {
    const path = join(root, doc);
    if (!existsSync(path)) {
      problems.push(`${doc}: missing`);
      continue;
    }
    const lines = linesOf(path);
    if (STATUS_OWNER_DOCS.includes(doc)) {
      const text = lines.join("\n");
      for (const phrase of STATUS_OWNER_PHRASES) if (!text.includes(phrase)) problems.push(`${doc}: missing text "${phrase}"`);
    }
    /** @type {Map<string, number>} */
    const slugs = new Map();
    let historical = false;
    lines.forEach((line, index) => {
      const at = `${doc}:${index + 1}`;
      const heading = HEADING.exec(line)?.[1];
      if (heading) {
        const slug = githubSlug(heading);
        const first = slugs.get(slug);
        if (first) problems.push(`${at}: duplicate Markdown anchor #${slug}, first at line ${first}`);
        else slugs.set(slug, index + 1);
        historical = HISTORICAL_HEADING.test(heading);
      }
      const ids = new Set(line.match(/\bTODO-\d+\b/g));
      references += ids.size;
      // A line naming several TODOs has no single status owner, so only unambiguous lines are judged.
      if (register && ids.size === 1 && !historical) {
        const [id] = ids;
        const isFinished = register.finished.has(id);
        if (!isFinished && !register.live.has(id)) problems.push(`${at}: unregistered task reference ${id}`);
        if (isFinished && CLAIMS_OPEN.test(line)) problems.push(`${at}: ${id} is finished but described as open`);
        if (register.live.has(id) && CLAIMS_DONE.test(line)) problems.push(`${at}: ${id} is not finished but described as complete`);
      }
      for (const [, raw] of line.matchAll(LINK)) {
        const target = raw.trim().split(/\s/)[0].replace(/^<|>$/g, "");
        if (/^(?:https?:\/\/|mailto:)/.test(target)) continue;
        links += 1;
        const [file, anchor] = target.split("#", 2);
        const destination = file ? resolve(dirname(path), decodeURIComponent(file)) : path;
        if (!existsSync(destination)) problems.push(`${at}: broken local link ${target}`);
        else if (anchor && (!statSync(destination).isFile() || !slugsOf(destination).has(githubSlug(anchor)))) {
          problems.push(`${at}: broken local anchor ${target}`);
        }
      }
    });
  }

  const version = /^version\s*=\s*"(\d+\.\d+)\.\d+"/m.exec(readFileSync(join(root, "Cargo.toml"), "utf8"))?.[1];
  const supported = new RegExp(`^\\|\\s*${version?.replace(".", "\\.")}\\.x\\s*\\|\\s*Yes\\s*\\|$`, "m");
  if (!version) problems.push("Cargo.toml: no package version");
  else if (!supported.test(readFileSync(join(root, "SECURITY.md"), "utf8"))) {
    problems.push(`SECURITY.md: current line ${version}.x is not marked as supported`);
  }
  return { problems, references, links, registered: register !== null };
}

/** @param {string[]} args */
export async function runDocsCheck(args) {
  expectNoArguments(args);
  const { problems, references, links, registered } = checkDocs(REPO_ROOT);
  if (problems.length > 0) throw new CheckFailure(problems);
  console.log(`PASS: docs references=${references} links=${links} task_status=${registered ? "checked" : "no private register"}`);
}
