import { expect, test } from "bun:test";
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { acquireHeavyLock } from "./heavy.js";
import { gitPaths, REPO_ROOT } from "./repo.js";
import { affectedIntegrations, affectedLibraries, affectedPackages, affectsInterface, changedPaths, includedFeatures, integrationGroups, verifyTestOutput } from "./rust.js";

const manifest = /** @type {{test: import("./rust.js").Integration[], features: Record<string, string[]>}} */ (
  Bun.TOML.parse(readFileSync(join(REPO_ROOT, "Cargo.toml"), "utf8"))
);
const simd = "scripts/tests/rust/rt-simd-selfcheck.rs";
const privilege = "scripts/tests/rust/integration/privilege_boundary.rs";

test("maps changes to the packages that own them", () => {
  expect(affectedPackages(["crates/qf-fec/src/lib.rs", "src/core.rs", "docs/MAP.md", "scripts/qf.js"])).toEqual({
    packages: ["qf-fec", "quicfuscate"], desktop: false, everything: false,
  });
  expect(affectedPackages(["apps/tauri/src-tauri/src/main.rs"])).toEqual({ packages: [], desktop: true, everything: false });
  expect(affectedPackages(["Cargo.lock"]).everything).toBe(true);
  expect(affectedPackages(["README.md"])).toEqual({ packages: [], desktop: false, everything: false });
});

test("the interface is tested when it or its messages change", () => {
  expect(["apps/dioxus/desktop/src/main.rs", "crates/qf-ui-contracts/src/desktop.rs", "crates/qf-fec/src/lib.rs"].map((path) => affectsInterface([path]))).toEqual([true, true, false]);
});

test("library tests run for the product, the changed crates and everything that builds on them", () => {
  const packages = ["quicfuscate", ...readdirSync(join(REPO_ROOT, "crates"))].map((name) => {
    const path = name === "quicfuscate" ? "Cargo.toml" : `crates/${name}/Cargo.toml`;
    const { dependencies = {}, "dev-dependencies": development = {} } = /** @type {Record<string, Record<string, unknown>>} */ (Bun.TOML.parse(readFileSync(join(REPO_ROOT, path), "utf8")));
    return { name, dependencies: Object.keys({ ...dependencies, ...development }).map((each) => ({ name: each, path: each })) };
  });
  const all = packages.map(({ name }) => name);
  expect(affectedLibraries(["src/core.rs", "scripts/tooling/rust.js", "docs/MAP.md"], packages)).toEqual(["quicfuscate"]);
  expect(affectedLibraries(["config/quicfuscate.toml"], packages)).toContain("qf-engine-types");
  const common = affectedLibraries(["crates/qf-common/src/lib.rs"], packages);
  expect(common).toContain("quicfuscate");
  expect(common).toContain("qf-common");
  // Directly and through another crate.
  for (const { name, dependencies } of packages) if (dependencies.some((each) => common.includes(each.name))) expect(common).toContain(name);
  expect(common.length).toBeGreaterThan(5);
  for (const paths of [null, ["Cargo.lock"], ["rust-toolchain.toml"], ["crates/removed/src/lib.rs"]]) expect(affectedLibraries(paths, packages)).toEqual(all);
});

test("no leaf crate reads a file outside its folder except the sample configurations", () => {
  const outside = gitPaths(REPO_ROOT, ["ls-files", "crates"]).filter((path) => path.endsWith(".rs")).flatMap((path) =>
    [...readFileSync(join(REPO_ROOT, path), "utf8").matchAll(/"((?:\.\.\/){2,}[^"]*)"/g)].map(([, target]) => `${path} ${target}`));
  expect(outside.length).toBeGreaterThan(0);
  expect(outside.filter((each) => !/^crates\/qf-engine-types\/\S+ \.\.\/\.\.\/config(?:\/|$)/.test(each))).toEqual([]);
});

test("direct integration changes select Cargo targets by path, without library or binary harnesses", () => {
  const paths = [simd, privilege, privilege, "README.md"];
  expect(affectedPackages(paths).packages).toEqual([]);
  expect(affectedIntegrations(paths, manifest.test).map(({ name }) => name).sort()).toEqual(["it-privilege-boundary", "rt-simd-selfcheck"]);
  expect(affectedPackages([...paths, "src/main.rs"]).packages).toEqual(["quicfuscate"]);
  expect(affectedIntegrations(["docs/MAP.md"], manifest.test)).toEqual([]);
});

test("missing history, renamed targets, helpers, shared fixtures and leaf consumers widen selection", () => {
  for (const paths of [null, [simd, "scripts/tests/rust/old-name.rs"], ["scripts/tests/rust/integration/common/mod.rs"],
    ["scripts/tests/fixtures/input.bin"], ["crates/qf-simd/src/lib.rs"], ["src/optimize/transport.rs"], ["Cargo.toml"]]) {
    expect(affectedIntegrations(paths, manifest.test)).toEqual(manifest.test);
  }
});

test("untracked files enter the local diff and invalid bases never produce an empty success", () => {
  const root = mkdtempSync(join(tmpdir(), "qf-git-"));
  try {
    expect(() => changedPaths(root)).toThrow("requires a Git checkout");
    expect(Bun.spawnSync(["git", "init", "-q"], { cwd: root }).success).toBe(true);
    const empty = Bun.spawnSync(["git", "mktree"], { cwd: root, stdin: "ignore" });
    expect(empty.success).toBe(true);
    mkdirSync(join(root, "scripts/tests/rust"), { recursive: true });
    copyFileSync(join(REPO_ROOT, simd), join(root, simd));
    expect(changedPaths(root, empty.stdout.toString().trim())).toEqual([simd]);
    expect(changedPaths(root, "--quiet")).toBeNull();
    // Two commits without a common ancestor, as in the shallow checkout of a pull request.
    /** @param {string[]} args */
    const git = (...args) => Bun.spawnSync(["git", "-c", "user.name=T", "-c", "user.email=t@example.com", ...args], { cwd: root }).stdout.toString().trim();
    const base = git("commit-tree", empty.stdout.toString().trim(), "-m", "base");
    git("add", "-A");
    git("commit", "-q", "-m", "unrelated");
    expect(git("merge-base", base, "HEAD")).toBe("");
    expect(changedPaths(root, base)).toEqual([simd]);
    expect(changedPaths(root, "0".repeat(40))).toBeNull();
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("the Linux transport lane requires each native case from both targets", () => {
  const targets = ["rt-transport-uring", "rt-io-hotpath-kernel-integration"];
  const reports = targets.map((target) => {
    const source = readFileSync(join(REPO_ROOT, `scripts/tests/rust/${target}.rs`), "utf8");
    const names = [...source.matchAll(/^#\[test\]\s+#\[cfg\(target_os = "linux"\)\]\s+fn (\w+)\(/gm)];
    return [...names.map(([, name]) => `test ${name} ... ok`), `test result: ok. ${names.length} passed; 0 failed;`].join("\n");
  });
  const output = reports.join("\n");
  verifyTestOutput(output, targets);
  expect(() => verifyTestOutput(output.replace("uring_recv_batch_loopback", "renamed"), targets)).toThrow("uring_recv_batch_loopback");
  expect(() => verifyTestOutput(reports[0], targets, false)).toThrow("zc_batch_sendmmsg_kernel_path_sends_all_datagrams");
});

test("included features share one compile, others get their own and unavailable hosts never pass empty targets", () => {
  const groups = integrationGroups(manifest.test, includedFeatures(manifest.features), "linux", "x64");
  expect(groups.size).toBe(1);
  const normal = groups.get("rust-tests")?.map(({ name }) => name);
  expect(normal).toContain("it-privilege-boundary");
  expect(normal).toContain("rt-transport-uring");
  expect(normal).toContain("rt-io-hotpath-kernel-integration");
  expect(normal).toContain("rt-simd-selfcheck");
  // Without the inclusion the target would still run, in a build of its own.
  const isolated = integrationGroups(manifest.test, ["rust-tests", ...manifest.features.default], "linux", "x64").get("rust-tests,simd-selfcheck") ?? [];
  expect(isolated.map(({ name }) => name)).toEqual(["rt-simd-selfcheck"]);
  expect(() => integrationGroups([{ ...isolated[0], "required-features": ["rust-tests"] }], [])).toThrow("must require simd-selfcheck");
  const native = integrationGroups(manifest.test, [], "linux", "x64").get("io_uring,rust-tests") ?? [];
  expect(native.length).toBe(2);
  expect(integrationGroups(native, [], "darwin", "arm64").size).toBe(0);
});

test("the Windows proof needs its named cases, not just a green summary", () => {
  const names = ["the_kernel_takes_over_the_header_of_every_persona", "disabled_fingerprint_policy_requests_nothing"];
  const uplink = ["a_device_without_descriptor_delivers_everything_in_order_and_wakes_only_for_packets", "a_reader_ends_with_its_loop_and_leaves_the_device_to_the_next_one"];
  const lines = [...names.map((name) => `test stealth::outer_header::tests::${name} ... ok`), ...uplink.map((name) => `test implementations::client::uplink::tests::${name} ... ok`)];
  const report = [...lines, "test result: ok. 4 passed; 0 failed;"].join("\r\n");
  verifyTestOutput(report, ["what only Windows does"], false);
  expect(() => verifyTestOutput("test result: ok. 0 passed; 0 failed;", ["what only Windows does"], false)).toThrow(names[0]);
  expect(() => verifyTestOutput(report.replace(`${names[0]} ... ok`, `${names[0]} ... ignored`), ["what only Windows does"], false)).toThrow(names[0]);
});

test("a green libtest summary cannot hide zero cases, a renamed case, a duplicate or a missing integration", () => {
  const source = readFileSync(join(REPO_ROOT, simd), "utf8");
  const passed = [...source.matchAll(/^#\[test\]\s+fn (\w+)\(/gm)].map(([, name]) => `test ${name} ... ok`);
  const output = [...passed, `test result: ok. ${passed.length} passed; 0 failed;`].join("\n");
  const names = ["rt-simd-selfcheck"];
  verifyTestOutput(output, names);
  expect(() => verifyTestOutput("test result: ok. 0 passed; 0 failed;", names)).toThrow("nonempty");
  expect(() => verifyTestOutput(output.replace("varint_roundtrip_and_consistency", "renamed"), names)).toThrow("varint_roundtrip_and_consistency");
  expect(() => verifyTestOutput(`${output}\n${passed[0]}`, names)).toThrow("exactly one");
  expect(() => verifyTestOutput(output, [...names, "it-logging-runtime"])).toThrow("nonempty");
});

test.skipIf(process.platform === "win32")("the lock excludes a second process and is released after a kill", async () => {
  const directory = mkdtempSync(join(tmpdir(), "qf-lock-"));
  const lock = join(directory, "lock");
  const script = `import { acquireHeavyLock } from ${JSON.stringify(join(import.meta.dir, "heavy.js"))};
    acquireHeavyLock(${JSON.stringify(lock)}); console.log("held"); await Bun.sleep(60000);`;
  const start = () => Bun.spawn([process.execPath, "-e", script], { stdout: "pipe", stderr: "pipe" });
  /** @param {ReturnType<typeof start>} child @param {"stdout" | "stderr"} stream */
  const firstOutput = async (child, stream) => new TextDecoder().decode((await child[stream].getReader().read()).value);
  const holder = start();
  try {
    expect(await firstOutput(holder, "stdout")).toContain("held");
    expect(() => acquireHeavyLock(lock, 100)).toThrow("still holds the machine lock");
    const waiter = start();
    try {
      expect(await firstOutput(waiter, "stderr")).toContain("Waiting");
      holder.kill("SIGKILL");
      expect(await firstOutput(waiter, "stdout")).toContain("held");
    } finally {
      waiter.kill("SIGKILL");
      await waiter.exited;
    }
  } finally {
    holder.kill("SIGKILL");
    await holder.exited;
    rmSync(directory, { recursive: true, force: true });
  }
});
