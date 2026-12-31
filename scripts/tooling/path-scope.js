// Every path in the checkout must belong to a known owner class, so nothing stays outside the audits unnoticed.
import { CheckFailure, expectNoArguments } from "./errors.js";
import { gitPaths, REPO_ROOT } from "./repo.js";

/** @type {[RegExp, string][]} first match wins */
const TRACKED = [
  [/^(?:\.gitattributes|\.gitignore|Cargo\.(?:lock|toml)|README\.md|SECURITY\.md|LICENSE|CODE_OF_CONDUCT\.md|build\.rs|bun\.lock|deny\.toml|package\.json|rust-toolchain\.toml|rustfmt\.toml)$/, "project root"],
  [/^\.cargo\//, "cargo configuration"],
  [/^\.github\//, "ci"],
  [/^apps\/dioxus\//, "interfaces in Rust"],
  [/^apps\/svelte-admin\//, "admin frontend"],
  [/^apps\/svelte-desktop\//, "desktop frontend"],
  [/^apps\/tauri\//, "desktop host"],
  [/^packages\//, "shared frontend"],
  [/^archive\//, "historical archive"],
  [/^assets\//, "runtime assets"],
  [/^benches\//, "benchmarks"],
  [/^config\//, "configuration"],
  [/^docs\//, "documentation"],
  [/^examples\//, "examples"],
  [/^scripts\//, "tooling"],
  [/^(?:src|crates)\//, "rust"],
];

/** @type {[RegExp, string][]} first match wins */
const IGNORED = [
  [/^AGENTS\.md$|(?:^|\/)\.(?:claude|opencode)\//, "local agent configuration"],
  [/^docs\/todo(?:\.md$|\/)/, "private register"],
  [/^rust-analyzer\.toml$|^\.(?:vscode|idea)\//, "local editor settings"],
  [/^docs\/profiling\//, "profiling evidence"],
  [/(?:^|\/)target\//, "cargo output"],
  [/(?:^|\/)node_modules\//, "javascript dependencies"],
  [/^scripts\/out\//, "tooling output"],
  [/^config\/(?:local\/|admin-auth\.json$)|(?:^|\/)\.env(?:$|\.)|\.(?:pem|p12|pfx|key|crt)$/, "local secrets"],
  [/^config\/[^/]+\.(?:runtime|logging|qkeys)\.json$/, "local runtime state"],
  [/^assets\/web-admin\/|(?:^|\/)(?:build|dist|\.svelte-kit|\.vite|\.playwright|playwright-report|test-results)\//, "frontend output"],
  [/^scripts\/tests\/fuzz\/(?:corpus|artifacts)\//, "fuzz output"],
  [/\/resources\/windows\/wintun\.dll$/, "provisioned driver"],
  [/(?:^|\/)(?:\.DS_Store|\.DS_Storage|Thumbs\.db|ehthumbs\.db|desktop\.ini)$/, "os metadata"],
  [/\.(?:log|orig|bak|swp|tsbuildinfo)$|(?:^|\/)\.cache\//, "temporary files"],
];

/**
 * @param {string[]} paths
 * @param {[RegExp, string][]} rules
 */
export function classify(paths, rules) {
  /** @type {Map<string, number>} */
  const counts = new Map();
  /** @type {string[]} */
  const unknown = [];
  for (const path of paths) {
    const name = rules.find(([pattern]) => pattern.test(path))?.[1];
    if (name) counts.set(name, (counts.get(name) ?? 0) + 1);
    else unknown.push(path);
  }
  return { counts, unknown };
}

/** Local-only files that must never be committed. */
const PRIVATE = /^(?:(?:AGENTS|CLAUDE|GEMINI)\.md$|\.claude\/|docs\/todo(?:\.md$|\/))/;

/** @param {string} root */
export function checkPaths(root) {
  /** @type {string[]} */
  const trackedPaths = [];
  /** @type {string[]} */
  const untracked = [];
  // -t tags untracked paths with "? ". Keep whitespace and newlines in the path itself.
  for (const entry of gitPaths(root, ["ls-files", "-t", "--cached", "--others", "--exclude-standard"])) {
    (entry.startsWith("? ") ? untracked : trackedPaths).push(entry.slice(2));
  }
  const tracked = classify(trackedPaths, TRACKED);
  const ignored = classify(gitPaths(root, ["ls-files", "-o", "--ignored", "--exclude-standard"]), IGNORED);
  const problems = [
    ...trackedPaths.filter((path) => PRIVATE.test(path)).map((path) => `private path is tracked by Git: ${path}`),
    ...tracked.unknown.map((path) => `unclassified tracked path: ${path}`),
    ...ignored.unknown.map((path) => `unclassified ignored path: ${path}`),
    ...untracked.map((path) => `untracked path is neither committed nor ignored: ${path}`),
  ];
  return { problems, tracked: tracked.counts, ignored: ignored.counts, trackedPaths };
}

/** @param {string[]} args */
export async function runPathCheck(args) {
  expectNoArguments(args);
  const { problems, tracked, ignored, trackedPaths } = checkPaths(REPO_ROOT);
  if (problems.length > 0) throw new CheckFailure(problems);
  /** @param {Map<string, number>} counts */
  const list = (counts) => [...counts].map(([name, count]) => `${name}=${count}`).join(", ");
  console.log(`PASS: paths\n  tracked: ${list(tracked)}\n  ignored: ${list(ignored)}`);
  // After a successful check no untracked source remains to add to this snapshot.
  return trackedPaths;
}
