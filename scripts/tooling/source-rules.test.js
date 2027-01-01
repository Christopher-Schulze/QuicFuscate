import { afterAll, afterEach, beforeAll, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { gitPaths } from "./repo.js";
import { checkSource } from "./source-rules.js";

const NOW = new Date("2026-10-15T00:00:00Z");
const MATRIX = ".github/workflows/clippy-matrix.yml";
const PERSONAS = "crates/qf-stealth/src/fingerprint_profile.rs";
const FIXTURES = "crates/qf-stealth/fixtures/transport_params.toml";
const DESKTOP = "apps/tauri/src-tauri/Cargo.toml";

const CARGO = `[features]
default = ["client"]
client = []
rust-tests = []
wire-proof = []
specta = []
tun-windows = []
`;
const MATRIX_YAML = 'jobs:\n  clippy-matrix:\n    strategy:\n      matrix:\n        features: ["", "rust-tests,wire-proof", "specta"]\n';
const CATALOG = `pub const PROFILE_CATALOG_SNAPSHOT: &str = "2026-09";
"Chrome/153.0" "Chrome/153.0 Edg/153.0" "rv:156.0 Firefox/156.0" "iPhone OS 26_0 Version/26.0"
`;
/** @param {string} engine @param {string} provenance @param {string} date */
const fixture = (engine, provenance, date) => `[${engine}]\nprovenance = "${provenance}"\ncaptured_at = "${date}"\n`;
const FIXTURE_TOML = fixture("chrome", "wire-capture", "2026-09-22") + fixture("firefox", "source-constants", "2026-09-22");

/** @type {Record<string, string>} */
const VALID = {
  "Cargo.toml": CARGO,
  [DESKTOP]: '[dependencies]\nquicfuscate = { path = "../../..", features = ["specta"] }\n',
  [MATRIX]: MATRIX_YAML,
  [PERSONAS]: CATALOG,
  // An unverified fixture may be old, because it never claims to match a real browser.
  [FIXTURES]: FIXTURE_TOML + fixture("safari", "unverified-catalog", "2020-01-01"),
  "src/main/server.rs": "// server::load_server_identity(\npolicy.apply_before_tls_identity(x);\nserver::load_server_identity(y);\n",
  "src/engine/engine.rs": "policy.apply_before_tls_identity(x);\noptimize::global_pool();\n",
  "src/implementations/client/io_driver/runtime.rs": "guard.finalize_authenticated_assignment();\nguard.mark_ready();\n",
  "src/implementations/server/live_auth.rs": "conn.accept_peer_masque_flow(id);\nconn.private_packet_protection_control_tick();\n",
  "scripts/tests/fuzz/src/lib.rs": 'pub const TARGETS: [&str; 1] = ["varint"];\n',
  "scripts/tests/fuzz/src/targets/varint.rs": "",
  "scripts/tests/fuzz/seeds/varint/one": "1",
};

/** @type {string} */
let root;
/** @type {string[]} */
let inventory;
/** @type {Set<string>} */
const changed = new Set();
/** @param {string} path @param {string} text */
const write = (path, text) => {
  changed.add(path);
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), text);
};

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "qf-source-"));
  expect(Bun.spawnSync(["git", "init", "-q"], { cwd: root }).exitCode).toBe(0);
  for (const [path, text] of Object.entries(VALID)) write(path, text);
  changed.clear();
  inventory = gitPaths(root, ["ls-files", "--cached", "--others", "--exclude-standard"]);
  expect(inventory.sort()).toEqual(Object.keys(VALID).sort());
});
afterEach(() => {
  for (const path of changed) {
    if (Object.hasOwn(VALID, path)) write(path, VALID[path]);
    else rmSync(join(root, path));
  }
  changed.clear();
});
afterAll(() => rmSync(root, { recursive: true, force: true }));

test("accepts valid sources and harmless look-alikes", () => {
  write("config/server.toml", '# token = "an-example-value"\ntoken = "$QF_TOKEN_FROM_ENV"\n');
  write("src/auth/tests.rs", '#![allow(dead_code)]\nlet token = "test-only-value";\n');
  write("src/local.rs", "#[allow(dead_code)]\nfn a() {}\n");
  write("crates/qf-simd/src/x86.rs", "_mm512_gf2p8mul_epi8(a, b);\n");
  expect(checkSource(root, NOW).problems).toEqual([]);
});

// Secrets are assembled at run time, so this file never contains one.
const KEY_BLOCK = `-----BEGIN ${"PRIVATE"} KEY-----\n${"A".repeat(64)}\n`;
const UPDATER_KEY = Buffer.from("untrusted comment: rsign encrypted secret key\nx").toString("base64");

test.each([
  ["private key, also in tests", "src/tests/key.rs", KEY_BLOCK, "src/tests/key.rs:1: committed key or access token"],
  ["updater signing key", "docs/release.md", `line\n${UPDATER_KEY}\n`, "docs/release.md:2: committed key or access token"],
  ["access token", ".env.local", `X=${"gh"}p_${"a1".repeat(18)}\n`, ".env.local:1: committed key or access token"],
  ["secret literal", "src/auth.rs", '\nlet password = "correct-horse";\n', "src/auth.rs:2: secret literal in shipped source"],
  ["committed admin bundle", "assets/web-admin/index.html", "", "assets/web-admin/index.html: generated admin bundle"],
  ["module-wide allow", "src/a.rs", "\n#![allow(unused_mut, dead_code)]\n", "src/a.rs:2: module-wide allow"],
  ["GFNI in FEC", "crates/qf-fec/src/gf.rs", "\n_mm512_gf2p8mul_epi8(a, b);\n", "crates/qf-fec/src/gf.rs:2: GFNI multiplies in the wrong field"],
  ["swapped security order", "src/main/server.rs", "server::load_server_identity(y);\npolicy.apply_before_tls_identity(x);\n", "src/main/server.rs:1: ::load_server_identity( runs before"],
  ["lost security call", "src/engine/engine.rs", "optimize::global_pool();\n", "src/engine/engine.rs: cannot find .apply_before_tls_identity("],
  ["unlinted feature", "Cargo.toml", `${CARGO}turbo = []\n`, "feature turbo is neither linted"],
  ["CPU capability feature", "Cargo.toml", `${CARGO}avx2 = []\n`, "feature avx2 looks like a CPU capability"],
  ["removed feature in the matrix", "Cargo.toml", CARGO.replace("specta = []\n", ""), "feature specta does not exist"],
  ["stale exclusion", MATRIX, MATRIX_YAML.replace('"specta"', '"specta", "tun-windows"'), "feature tun-windows is linted but still listed as excluded"],
  ["missing matrix", MATRIX, "jobs: {}\n", "no matrix.features list"],
  ["key export in default", "Cargo.toml", CARGO.replace("client = []", 'client = ["wire-proof"]'), "Cargo.toml: developer feature wire-proof would reach"],
  ["test access in the desktop app", DESKTOP, "[target.'cfg(windows)'.dependencies]\nquicfuscate = { path = \"x\", features = [\"rust-tests\"] }\n", `${DESKTOP}: developer feature rust-tests would reach`],
  ["old persona catalog", PERSONAS, CATALOG.replace("2026-09", "2026-03"), "persona catalog 2026-03 is older than 6 months"],
  ["undated persona catalog", PERSONAS, CATALOG.replace("SNAPSHOT", "X"), "no PROFILE_CATALOG_SNAPSHOT date"],
  ["partly updated browser", PERSONAS, CATALOG.replace("Edg/153", "Edg/152"), "Chrome [153] and Edge [152] must share"],
  ["two versions of one browser", PERSONAS, CATALOG.replace("Chrome/153", "Chrome/151"), "Chrome [151, 153]"],
  ["constant without a value", PERSONAS, CATALOG.replaceAll('153.0"', '", chromium_version!()').replace("Chrome/153.0 ", 'Chrome/", chromium_version!(), " '), "Chrome [] and Edge [] must share"],
  ["old capture", FIXTURES, VALID[FIXTURES].replace("2026-09-22", "2026-01-02"), "[chrome] capture 2026-01-02 is older"],
  ["missing engine fixture", FIXTURES, FIXTURE_TOML, "[safari] needs a known provenance"],
  ["undeclared fuzz target", "scripts/tests/fuzz/src/targets/frames.rs", "", "target frames never runs"],
  ["fuzz target without source", "scripts/tests/fuzz/src/lib.rs", 'const TARGETS: [&str; 2] = ["varint", "frames"];', "target frames has no source file"],
])("rejects %s", (_name, path, text, expected) => {
  write(path, text);
  // Content changes reuse the validated inventory. New paths still exercise Git discovery.
  const { problems } = checkSource(root, NOW, inventory.includes(path) ? inventory : undefined);
  expect(problems.join("\n")).toContain(expected);
});

test("a fuzz target needs seeds, and findings never print the secret", () => {
  changed.add("scripts/tests/fuzz/seeds/varint/one");
  rmSync(join(root, "scripts/tests/fuzz/seeds"), { recursive: true });
  write("src/auth.rs", 'let secret = "correct-horse";\n');
  const text = checkSource(root, NOW).problems.join("\n");
  expect(text).toContain("target varint has no seeds");
  expect(text).not.toContain("correct-horse");
});
