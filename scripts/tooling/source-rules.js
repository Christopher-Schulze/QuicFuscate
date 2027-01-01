// Product invariants that no compiler, lint, test or other check proves. All rules share one read per file.
import { readFileSync } from "node:fs";
import { extname, join } from "node:path";
import { CheckFailure, UsageError } from "./errors.js";
import { gitPaths, REPO_ROOT } from "./repo.js";

/** @typedef {Map<string, string>} Sources repository path to text */

const TEXT = new Set([".html", ".js", ".json", ".jsonc", ".md", ".plist", ".ps1", ".py", ".rs", ".service", ".sh", ".toml", ".ts", ".tsx", ".txt", ".yaml", ".yml"]);
const TEST_PATH = /(?:^|\/)(?:bench|benches|fixtures|tests?|tests_inline)\/|(?:^|\/)tests?(?:_[a-z]+)?\.rs$|(?:^|\/)tests?-[^/]*$|\.(?:test|pw)\.[a-z]+$/;

const SECRET_TOKEN = new RegExp(
  [
    String.raw`-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----(?:\\n|\s)+[A-Za-z0-9+/=]{40}`,
    String.raw`\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_\w{60,}|AKIA[0-9A-Z]{16}|xox[abprs]-[\w-]{20,})`,
    // Base64 of "untrusted comment: rsign encrypted secret key" and its minisign variant: a Tauri updater signing key.
    String.raw`\bdW50cnVzdGVkIGNvbW1lbnQ6IH(?:JzaWdu|1pbmlzaWdu)IGVuY3J5cHRlZCBzZWNyZXQga2V5`,
  ].join("|"),
  "g",
);
const SECRET_ASSIGNMENT =
  /["']?(?:password|secret|token|api[_-]?key|private[_-]?key|credential)["']?\s*[:=]\s*(["'])(?<value>[^"']{8,})\1/i;

const BLANKET_ALLOW = /^\s*#!\[allow\([^\]]*\b(?:warnings|unused|dead_code|clippy::(?:all|correctness|suspicious|missing_safety_doc))\b/;

/** Calls whose order is a security or liveness contract that still compiles when swapped. */
const CALL_ORDER = [
  { path: "src/main/server.rs", first: ".apply_before_tls_identity(", then: "::load_server_identity(", why: "memory must be locked before TLS keys are loaded" },
  { path: "src/engine/engine.rs", first: ".apply_before_tls_identity(", then: "::global_pool()", why: "the memory-lock policy must precede the first pool allocation" },
  { path: "src/implementations/client/io_driver/runtime.rs", first: ".finalize_authenticated_assignment(", then: ".mark_ready(", why: "packet protection must be negotiated before traffic is admitted" },
  { path: "src/implementations/server/live_auth.rs", first: ".accept_peer_masque_flow(", then: ".private_packet_protection_control_tick(", why: "the peer flow must exist before the first control proposal is consumed" },
];

const FEATURE_WORKFLOW = ".github/workflows/clippy-matrix.yml";
/** @type {Record<string, string>} */
const MATRIX_EXCLUDED = {
  "tun-windows": "compiles only on Windows",
};
/** Test access, key export and unproven code. None of it may reach a packaged build. */
const NEVER_SHIPPED = /^(?:benches|dev-certs|engine-probe|experimental|internal_.*|masque-tests|process-probes|rust-tests|simd-selfcheck|test-suite|tun-tests|wire-proof)$/;
/** A Cargo feature cannot prove a CPU capability. These must stay runtime detection. */
const CPU_FEATURE = /^(?:aes|amx.*|avx.*|bmi\d|crc|fma|gfni|neon|sha\d*|simd-all|sse.*|sve\d?|vaes|vpclmulqdq)$/;

const PERSONAS = "crates/qf-stealth/src/fingerprint_profile.rs";
const PERSONA_VERSIONS = "crates/qf-stealth/src/lib.rs";
const PERSONA_FIXTURES = "crates/qf-stealth/fixtures/transport_params.toml";
const PERSONA_MAX_AGE_MONTHS = 6;

const FUZZ = "scripts/tests/fuzz";

/** @param {string} text @param {number} offset */
const lineAt = (text, offset) => text.slice(0, offset).split("\n").length;

/**
 * Read every committed or new text file once. Files deleted in the working tree are skipped.
 * @param {string} root
 * @param {string[]} [paths] validated inventory from this invocation only
 */
function readSources(root, paths = gitPaths(root, ["ls-files", "--cached", "--others", "--exclude-standard"])) {
  /** @type {Sources} */
  const sources = new Map();
  for (const path of paths) {
    if (!TEXT.has(extname(path)) && !/(?:^|\/)\.env/.test(path)) continue;
    try {
      sources.set(path, readFileSync(join(root, path), "utf8"));
    } catch (error) {
      if (/** @type {NodeJS.ErrnoException} */ (error).code !== "ENOENT") throw error;
    }
  }
  return { paths, sources };
}

/** Findings name only the place, never the value. @param {Sources} sources */
function secretProblems(sources) {
  /** @type {string[]} */
  const problems = [];
  for (const [path, text] of sources) {
    for (const match of text.matchAll(SECRET_TOKEN)) problems.push(`${path}:${lineAt(text, match.index)}: committed key or access token`);
    if (extname(path) === ".md" || TEST_PATH.test(path) || !/password|secret|token|key|credential/i.test(text)) continue;
    text.split("\n").forEach((line, index) => {
      if (/^\s*(?:#|\/\/|\/?\*|<!--)/.test(line)) return;
      const value = SECRET_ASSIGNMENT.exec(line)?.groups?.value;
      if (value && !value.includes("$")) problems.push(`${path}:${index + 1}: secret literal in shipped source`);
    });
  }
  return problems;
}

/** @param {Sources} sources */
function rustProblems(sources) {
  /** @type {string[]} */
  const problems = [];
  for (const [path, text] of sources) {
    if (!/^(?:src|crates|apps\/dioxus|apps\/tauri\/src-tauri\/src)\/.*\.rs$/.test(path)) continue;
    if (text.includes("#![allow(") && !TEST_PATH.test(path)) {
      text.split("\n").forEach((line, index) => {
        if (BLANKET_ALLOW.test(line)) problems.push(`${path}:${index + 1}: module-wide allow switches off a required lint`);
      });
    }
    // The FEC field is 0x11D. The GFNI multiply instruction always reduces with 0x11B and corrupts repairs.
    if (/^(?:crates\/qf-fec\/src|src\/fec)\//.test(path)) {
      for (const match of text.matchAll(/_gf2p8mul_epi8\s*\(/g)) problems.push(`${path}:${lineAt(text, match.index)}: GFNI multiplies in the wrong field for FEC`);
    }
  }
  for (const { path, first, then, why } of CALL_ORDER) {
    const code = sources.get(path)?.replace(/\/\/.*$/gm, "") ?? "";
    const [before, after] = [code.indexOf(first), code.indexOf(then)];
    if (before < 0 || after < 0) problems.push(`${path}: cannot find ${before < 0 ? first : then} - update CALL_ORDER: ${why}`);
    else if (before > after) problems.push(`${path}:${lineAt(code, after)}: ${then} runs before ${first} - ${why}`);
  }
  return problems;
}

/**
 * All local features that a selection switches on.
 * @param {Record<string, string[]>} features
 * @param {string[]} selection
 */
function featureClosure(features, selection) {
  const active = new Set(selection);
  for (const name of active) for (const next of features[name] ?? []) if (next in features) active.add(next);
  return active;
}

/** @param {Sources} sources */
function featureProblems(sources) {
  /** @type {string[]} */
  const problems = [];
  const { features } = /** @type {{ features: Record<string, string[]> }} */ (Bun.TOML.parse(sources.get("Cargo.toml") ?? ""));
  const workflow = /** @type {any} */ (Bun.YAML.parse(sources.get(FEATURE_WORKFLOW) ?? ""));
  /** @type {unknown} */
  const cells = workflow?.jobs?.["clippy-matrix"]?.strategy?.matrix?.features;
  if (!Array.isArray(cells) || cells.length === 0) return [`${FEATURE_WORKFLOW}: job clippy-matrix has no matrix.features list`];
  const linted = new Set(cells.flatMap((cell) => String(cell).split(",")).map((name) => name.trim()).filter(Boolean));

  // Every cell keeps the default features, so those are always linted.
  const covered = new Set([...linted, "default", ...features.default]);
  for (const name of Object.keys(features)) {
    if (!covered.has(name) && !(name in MATRIX_EXCLUDED)) problems.push(`Cargo.toml: feature ${name} is neither linted in ${FEATURE_WORKFLOW} nor excluded with a reason`);
    if (covered.has(name) && name in MATRIX_EXCLUDED) problems.push(`${FEATURE_WORKFLOW}: feature ${name} is linted but still listed as excluded`);
    if (CPU_FEATURE.test(name)) problems.push(`Cargo.toml: feature ${name} looks like a CPU capability, detect it at run time`);
  }
  for (const name of [...linted, ...Object.keys(MATRIX_EXCLUDED)]) {
    if (!(name in features)) problems.push(`${FEATURE_WORKFLOW}: feature ${name} does not exist in Cargo.toml`);
  }

  const desktopPath = "apps/tauri/src-tauri/Cargo.toml";
  const desktop = /** @type {any} */ (Bun.TOML.parse(sources.get(desktopPath) ?? ""));
  const desktopFeatures = [desktop, ...Object.values(desktop.target ?? {})].flatMap((scope) => scope.dependencies?.quicfuscate?.features ?? []);
  for (const [path, selection] of /** @type {[string, string[]][]} */ ([["Cargo.toml", ["default"]], [desktopPath, desktopFeatures]])) {
    for (const name of featureClosure(features, selection)) {
      if (NEVER_SHIPPED.test(name)) problems.push(`${path}: developer feature ${name} would reach a packaged build`);
    }
  }
  return problems;
}

/** @param {string} yearMonth @param {Date} now */
function ageInMonths(yearMonth, now) {
  const [year, month] = yearMonth.split("-").map(Number);
  return (now.getUTCFullYear() - year) * 12 + now.getUTCMonth() + 1 - month;
}

/**
 * A browser persona is only cover while it matches a current browser and does not contradict itself.
 * @param {Sources} sources
 * @param {Date | null} now null skips the age limits, which change without any commit
 */
function personaProblems(sources, now) {
  /** @type {string[]} */
  const problems = [];
  // Chrome and Edge share one constant.
  const chromium = /macro_rules! chromium_version\b[^"]*"(\d+)"/.exec(sources.get(PERSONA_VERSIONS) ?? "")?.[1] ?? "";
  const catalog = (sources.get(PERSONAS) ?? "").replaceAll(/",\s*chromium_version!\(\)(?:,\s*")?/g, `${chromium}.`);
  const snapshot = /PROFILE_CATALOG_SNAPSHOT:\s*&str\s*=\s*"(\d{4}-\d{2})"/.exec(catalog)?.[1];
  if (!snapshot) problems.push(`${PERSONAS}: no PROFILE_CATALOG_SNAPSHOT date`);
  else if (now && ageInMonths(snapshot, now) > PERSONA_MAX_AGE_MONTHS) problems.push(`${PERSONAS}: persona catalog ${snapshot} is older than ${PERSONA_MAX_AGE_MONTHS} months`);

  /** @param {RegExp} pattern */
  const majors = (pattern) => [...new Set([...catalog.matchAll(pattern)].map((match) => match[1]))].sort().join(", ");
  for (const [name, pattern, otherName, otherPattern] of /** @type {[string, RegExp, string, RegExp][]} */ ([
    ["Chrome", /Chrome\/(\d+)\./g, "Edge", /Edg\/(\d+)\./g],
    ["Firefox", /Firefox\/(\d+)\./g, "Gecko rv", /rv:(\d+)\./g],
    ["Safari", /Version\/(\d+)\./g, "iOS", /iPhone OS (\d+)_/g],
  ])) {
    const [versions, others] = [majors(pattern), majors(otherPattern)];
    if (!/^\d+$/.test(versions) || versions !== others) problems.push(`${PERSONAS}: ${name} [${versions}] and ${otherName} [${others}] must share one major version`);
  }

  const fixtures = /** @type {Record<string, any>} */ (Bun.TOML.parse(sources.get(PERSONA_FIXTURES) ?? ""));
  for (const engine of ["chrome", "firefox", "safari"]) {
    const { provenance, captured_at: capturedAt } = fixtures[engine] ?? {};
    const at = `${PERSONA_FIXTURES}: [${engine}]`;
    if (!["wire-capture", "stack-capture", "source-constants", "unverified-catalog"].includes(provenance) || !/^\d{4}-\d{2}-\d{2}$/.test(capturedAt)) {
      problems.push(`${at} needs a known provenance and a captured_at date`);
    } else if (now && provenance !== "unverified-catalog" && ageInMonths(capturedAt, now) > PERSONA_MAX_AGE_MONTHS) {
      problems.push(`${at} capture ${capturedAt} is older than ${PERSONA_MAX_AGE_MONTHS} months`);
    }
  }
  return problems;
}

/**
 * The fuzz runner loops over TARGETS and accepts a missing seed folder, so a forgotten entry would pass silently.
 * @param {string[]} paths
 * @param {Sources} sources
 */
function fuzzProblems(paths, sources) {
  const list = /const TARGETS:[^=]*=\s*\[([^\]]*)\]/.exec(sources.get(`${FUZZ}/src/lib.rs`) ?? "")?.[1] ?? "";
  const declared = new Set([...list.matchAll(/"(\w+)"/g)].map((match) => match[1]));
  /** @param {RegExp} pattern */
  const found = (pattern) => new Set(paths.flatMap((path) => pattern.exec(path)?.[1] ?? []));
  const files = found(/^scripts\/tests\/fuzz\/src\/targets\/(\w+)\.rs$/);
  const seeds = found(/^scripts\/tests\/fuzz\/seeds\/(\w+)\/./);
  const problems = declared.size > 0 ? [] : [`${FUZZ}/src/lib.rs: no fuzz TARGETS`];
  for (const name of new Set([...declared, ...files, ...seeds])) {
    if (!declared.has(name)) problems.push(`${FUZZ}: target ${name} never runs, it is missing in TARGETS`);
    else if (!files.has(name)) problems.push(`${FUZZ}: target ${name} has no source file`);
    else if (!seeds.has(name)) problems.push(`${FUZZ}: target ${name} has no seeds`);
  }
  return problems;
}

/** @param {string} root @param {Date | null} [now] @param {string[]} [inventory] */
export function checkSource(root, now = null, inventory) {
  const { paths, sources } = readSources(root, inventory);
  const problems = [
    ...paths.filter((path) => path.startsWith("assets/web-admin/")).map((path) => `${path}: generated admin bundle must not be committed`),
    ...secretProblems(sources),
    ...rustProblems(sources),
    ...featureProblems(sources),
    ...personaProblems(sources, now),
    ...fuzzProblems(paths, sources),
  ];
  return { problems, files: sources.size };
}

/** @param {string[]} args @param {string[]} [inventory] */
export async function runSourceCheck(args, inventory) {
  if (args.length > 1 || (args[0] && args[0] !== "--ages")) throw new UsageError("Usage: bun scripts/qf.js check source [--ages]");
  const { problems, files } = checkSource(REPO_ROOT, args[0] ? new Date() : null, inventory);
  if (problems.length > 0) throw new CheckFailure(problems);
  console.log(`PASS: source rules files=${files}`);
}
