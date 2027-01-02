import { expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, posix } from "node:path";
import { changedSince, isProvenByPush, lastGreenCommit, lastGreenLane, selectFullLane, selectLanes } from "./ci-scope.js";
import { gitPaths, REPO_ROOT } from "./repo.js";

const both = { rust: true, frontend: true };

test("runs a lane only when one of its inputs changed", () => {
  expect(selectLanes([])).toEqual({ rust: false, frontend: false });
  expect(selectLanes(["docs/DOCUMENTATION.md", "README.md", "scripts/tooling/docs-truth.js"])).toEqual({ rust: false, frontend: false });
  for (const path of ["src/core/connection.rs", "crates/qf-fec/Cargo.toml", "config/quicfuscate.toml", "Cargo.lock", "Cargo.toml", "scripts/tooling/rust.js", "scripts/tests/rust/rt-interface.rs"]) {
    expect(selectLanes(["docs/MAP.md", path])).toEqual({ rust: true, frontend: false });
  }
  for (const path of ["scripts/tests/frontend/desktop/e2e/app.pw.ts", "scripts/tooling/ui-build.js", "bun.lock"]) {
    expect(selectLanes([path])).toEqual({ rust: false, frontend: true });
  }
});

test("shared, unknown and undecidable changes run everything", () => {
  expect(selectLanes(null)).toEqual(both);
  for (const path of ["Cargo.toml#version", ".github/workflows/ci.yml", "scripts/tooling/ci-scope.js", "new-area/file.txt"]) expect(selectLanes([path])).toEqual(both);
});

test("a lane runs when any module of its own commands changed", () => {
  /** @param {string[]} open every module that these load, with themselves */
  const modules = (open) => {
    const found = new Set(open);
    for (const file of found) {
      for (const [, target] of readFileSync(join(REPO_ROOT, file), "utf8").matchAll(/^import .* from "(\.[^"]+)";$/gm)) {
        found.add(posix.join(posix.dirname(file), target));
      }
    }
    return [...found];
  };
  // qf.js loads the command and, with QF_MEASURE, the observer only when it needs them.
  const shared = ["scripts/qf.js", "scripts/tooling/measure.js"];
  const rust = modules([...shared, "scripts/tooling/rust.js", "scripts/tooling/ci-sources.js"]);
  const frontend = modules([...shared, "scripts/tooling/frontend.js"]);
  expect(frontend).toContain("scripts/tooling/heavy.js");
  expect(rust.filter((path) => !selectLanes([path]).rust)).toEqual([]);
  expect(frontend.filter((path) => !selectLanes([path]).frontend)).toEqual([]);
  const tunnel = modules([...shared, "scripts/tooling/netns.js", "scripts/tooling/rust.js", ...gitPaths(REPO_ROOT, ["ls-files", "scripts/tests/tunnel/*.js", "scripts/tests/install/*.js"])]);
  expect(tunnel).toContain("scripts/tooling/capture-initial.js");
  expect(tunnel.filter((path) => !selectFullLane("linux-tunnel", [path]))).toEqual([]);
  expect(frontend.filter((path) => !selectFullLane("frontend", [path]))).toEqual([]);
  expect(modules([...shared, "scripts/tooling/rust.js"]).filter((path) => !selectFullLane("windows", [path]))).toEqual([]);
});

test("every Cargo target selects Rust, wherever its source lives", () => {
  /** @typedef {{ path?: string }} Target */
  const manifest = /** @type {Record<string, Target[] | undefined>} */ (Bun.TOML.parse(readFileSync(join(REPO_ROOT, "Cargo.toml"), "utf8")));
  const sources = ["bin", "bench", "test", "example"].flatMap((kind) => manifest[kind] ?? []).flatMap(({ path }) => path ?? []);
  expect(sources.length).toBeGreaterThan(30);
  expect(sources.filter((path) => !selectLanes([path]).rust)).toEqual([]);
});

test("every file the interfaces take from elsewhere selects their lane", () => {
  const files = gitPaths(REPO_ROOT, ["ls-files"]);
  const tracked = new Set(files);
  const imported = new Set();
  for (const file of files.filter((path) => /\.(?:ts|js|css|html)$/.test(path) && selectLanes([path]).frontend && !selectLanes([path]).rust)) {
    for (const [, target] of readFileSync(join(REPO_ROOT, file), "utf8").matchAll(/["'(]((?:\.\.\/)+[^"'()?\s]+)["')?]/g)) {
      const path = posix.normalize(posix.join(posix.dirname(file), target));
      if (tracked.has(path)) imported.add(path);
    }
  }
  // Files that the build copies are named by their path from the root.
  for (const [, path] of readFileSync(join(REPO_ROOT, "scripts/tooling/ui-build.js"), "utf8").matchAll(/"([\w-]+\/[^"]+\.\w+)"/g)) if (tracked.has(path)) imported.add(path);
  expect(imported.has("apps/dioxus/logo.png")).toBe(true);
  expect([...imported].filter((path) => !selectLanes([path]).frontend)).toEqual([]);
});

test("every area of the repository is assigned on purpose", () => {
  // Rust checks and browser tests both cover the interfaces.
  const interfaces = /^(?:apps\/dioxus|crates\/qf-ui-contracts)\//;
  const paths = gitPaths(REPO_ROOT, ["ls-files"]);
  expect(paths.filter((path) => interfaces.test(path) && !(selectLanes([path]).rust && selectLanes([path]).frontend))).toEqual([]);
  const unassigned = paths.filter((path) => !interfaces.test(path) && selectLanes([path]).rust && selectLanes([path]).frontend);
  expect(unassigned.filter((path) => /^(?:src|crates|apps|packages|docs)\//.test(path))).toEqual([]);
});

test("a missing answer, a failed request and a bad commit ID all mean unknown", async () => {
  const saved = { ...process.env };
  Object.assign(process.env, { GITHUB_API_URL: "https://api.example", GITHUB_REPOSITORY: "a/b", GITHUB_TOKEN: "t" });
  /** @param {() => Promise<Response>} answer */
  const ask = (answer) => lastGreenCommit(/** @type {typeof fetch} */ (/** @type {unknown} */ (answer)));
  try {
    const id = "a".repeat(40);
    expect(await ask(async () => Response.json({ workflow_runs: [{ head_sha: id }] }))).toBe(id);
    expect(await ask(async () => Response.json({ workflow_runs: [] }))).toBeNull();
    expect(await ask(async () => Response.json({ workflow_runs: [{ head_sha: "--upload-pack=x" }] }))).toBeNull();
    expect(await ask(async () => new Response("no", { status: 403 }))).toBeNull();
    expect(await ask(async () => { throw new Error("offline"); })).toBeNull();
    delete process.env.GITHUB_TOKEN;
    expect(await ask(async () => Response.json({ workflow_runs: [{ head_sha: id }] }))).toBeNull();
  } finally {
    for (const name of ["GITHUB_API_URL", "GITHUB_REPOSITORY", "GITHUB_TOKEN"]) {
      if (saved[name] === undefined) delete process.env[name];
      else process.env[name] = saved[name];
    }
  }
});

/** Answers every request by the first matching part of its address. @param {Record<string, unknown>} answers */
const github = (answers) => /** @type {typeof fetch} */ (/** @type {unknown} */ (async (/** @type {string} */ address) => {
  const found = Object.entries(answers).find(([part]) => address.includes(part));
  const answer = typeof found?.[1] === "function" ? found[1]() : found?.[1];
  return answer ? Response.json(answer) : new Response("no", { status: 404 });
}));

/** @param {() => Promise<void>} run */
async function withCredentials(run) {
  const saved = { ...process.env };
  Object.assign(process.env, { GITHUB_API_URL: "https://api.example", GITHUB_REPOSITORY: "a/b", GITHUB_TOKEN: "t" });
  try {
    await run();
  } finally {
    for (const name of ["GITHUB_API_URL", "GITHUB_REPOSITORY", "GITHUB_TOKEN"]) {
      if (saved[name] === undefined) delete process.env[name];
      else process.env[name] = saved[name];
    }
  }
}

test("a lane of the full run is compared with the last complete run that showed it green", () => withCredentials(async () => {
  const [single, red, skipped, green] = ["1", "2", "3", "4"].map((digit) => digit.repeat(40));
  const run = (/** @type {number} */ id, /** @type {string} */ commit, title = "Full verification") => ({ id, head_sha: commit, display_title: title });
  const jobs = (/** @type {Record<string, string>} */ conclusions) => ({ jobs: Object.entries(conclusions).map(([name, conclusion]) => ({ name, conclusion })) });
  const request = github({
    "full.yml/runs": { workflow_runs: [run(1, single, "Full verification: windows"), run(2, red), run(3, skipped), run(4, green)] },
    "runs/1/jobs": jobs({ windows: "success", "full-tests": "success" }),
    "runs/2/jobs": jobs({ windows: "failure", "full-tests": "success", frontend: "success" }),
    // Only named tunnel tests ran here.
    "runs/3/jobs": jobs({ windows: "success", "linux-tunnel": "success", "full-tests": "skipped" }),
    "runs/4/jobs": jobs({ windows: "success", "linux-tunnel": "success", "full-tests": "success" }),
  });
  expect(await lastGreenLane("windows", request)).toBe(green);
  expect(await lastGreenLane("frontend", request)).toBe(red);
  expect(await lastGreenLane("admin-server", request)).toBe(red);
  expect(lastGreenLane("unknown", request)).rejects.toThrow("unknown lane");
  expect(await lastGreenLane("windows", github({}))).toBeNull();
}));

test("the push run proves only its own green commit, and a running one is waited for", () => withCredentials(async () => {
  const commit = "a".repeat(40);
  const answers = [{ status: "queued" }, { status: "in_progress" }, { status: "completed", conclusion: "success" }];
  const running = github({ "ci.yml/runs": () => ({ workflow_runs: [{ head_sha: commit, ...answers.shift() }] }) });
  expect(await isProvenByPush(commit, running, 1)).toBe(true);
  expect(answers).toEqual([]);
  for (const [state, attempts] of /** @type {[Record<string, string>, number][]} */ ([[{ status: "completed", conclusion: "failure" }, 1], [{ status: "completed", conclusion: "cancelled" }, 1], [{ status: "in_progress" }, 2], [{ status: "completed", conclusion: "success", head_sha: "b".repeat(40) }, 1]])) {
    expect(await isProvenByPush(commit, github({ "ci.yml/runs": { workflow_runs: [{ head_sha: commit, ...state }] } }), 1, attempts)).toBe(false);
  }
  expect(await isProvenByPush(commit, github({ "ci.yml/runs": { workflow_runs: [] } }), 1)).toBe(false);
  expect(await isProvenByPush(commit, github({}), 1)).toBe(false);
}));

test("a lane of the full run starts for each of its inputs and for nothing else", () => {
  const all = ["frontend", "admin-server", "linux-tunnel", "windows"];
  const product = ["admin-server", "linux-tunnel", "windows"];
  const lanes = (/** @type {string} */ path) => all.filter((lane) => selectFullLane(lane, [path]));
  for (const path of ["src/core.rs", "crates/qf-fec/src/lib.rs", "Cargo.lock"]) expect([path, lanes(path)]).toEqual([path, product]);
  for (const path of [".github/workflows/full.yml", "scripts/qf.js", "scripts/tooling/ci-scope.js", "crates/qf-ui-contracts/src/lib.rs"]) expect([path, lanes(path)]).toEqual([path, all]);
  for (const path of ["docs/DOCUMENTATION.md", "README.md", "scripts/tests/rust/rt-interface.rs", ".github/workflows/release.yml", "scripts/tooling/docs-truth.js", "benches/fec_pipeline.rs"]) expect([path, lanes(path)]).toEqual([path, []]);
  for (const path of ["scripts/tests/tunnel/base.test.js", "scripts/tests/install/installer.test.js", "scripts/install/install-server-linux.sh", "scripts/tooling/netns.js", "scripts/tooling/circuit.js"]) expect([path, lanes(path)]).toEqual([path, ["linux-tunnel"]]);
  expect(lanes("apps/dioxus/admin/src/main.rs")).toEqual(["frontend", "admin-server"]);
  for (const lane of all) expect(selectFullLane(lane, null)).toBe(true);
  expect(() => selectFullLane("gone", [])).toThrow("unknown lane");
});

test("compares with a commit the shallow checkout does not have yet", () => {
  const root = mkdtempSync(join(tmpdir(), "qf-scope-"));
  /** @param {string} cwd @param {string[]} args */
  const git = (cwd, ...args) => {
    const { GIT_DIR, GIT_INDEX_FILE, GIT_WORK_TREE, ...env } = process.env;
    const result = Bun.spawnSync(["git", "-c", "user.name=T", "-c", "user.email=t@example.com", ...args], { cwd, env });
    if (result.exitCode !== 0) throw new Error(result.stderr.toString());
    return result.stdout.toString().trim();
  };
  try {
    const source = join(root, "source");
    git(root, "init", "-q", source);
    git(source, "config", "uploadpack.allowAnySHA1InWant", "true");
    /** @param {string} name @param {string} [content] */
    const commit = (name, content = name) => { writeFileSync(join(source, name), content); git(source, "add", "."); git(source, "commit", "-q", "-m", name); return git(source, "rev-parse", "HEAD"); };
    const green = commit("a.md");
    commit("b.rs");
    commit("c.md");
    const checkout = join(root, "checkout");
    git(root, "clone", "-q", "--depth=1", `file://${source}`, checkout);
    expect(changedSince(checkout, green)).toEqual(["b.rs", "c.md"]);
    expect(changedSince(checkout, "f".repeat(40))).toBeNull();
    const versions = join(root, "versions");
    const old = commit("Cargo.toml", '[workspace.package]\nversion = "1.0.0"\n[features]\n');
    const feature = commit("Cargo.toml", '[workspace.package]\nversion = "1.0.0"\n[features]\nextra = []\n');
    commit("Cargo.toml", '[workspace.package]\nversion = "1.0.1"\n[features]\nextra = []\n');
    git(root, "clone", "-q", "--depth=1", `file://${source}`, versions);
    expect(changedSince(versions, feature)).toEqual(["Cargo.toml", "Cargo.toml#version"]);
    git(versions, "checkout", "-q", feature);
    expect(changedSince(versions, old)).toEqual(["Cargo.toml"]);
    const indented = commit("Cargo.toml", '[workspace.package]\n  version = "1.0.1"\n');
    const next = commit("Cargo.toml", '[workspace.package]\n  version = "1.0.2"\n');
    git(versions, "fetch", "-q", "--depth=1", "origin", next);
    git(versions, "checkout", "-q", next);
    expect(changedSince(versions, indented)).toEqual(["Cargo.toml", "Cargo.toml#version"]);
    expect(changedSince(checkout, null)).toBeNull();
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
  // More than thirty git processes, on a computer that may be busy with other projects. The limit only ends a hanging one.
}, 120_000);
