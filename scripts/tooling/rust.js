// Rust checks. Each command compiles one feature set once and runs every selected test exactly once.
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { CheckFailure, UsageError } from "./errors.js";
import { runHeavy } from "./heavy.js";
import { gitPaths, REPO_ROOT } from "./repo.js";

const PRODUCT = "quicfuscate";
const DESKTOP_MANIFEST = "apps/tauri/src-tauri/Cargo.toml";
const INTERFACE_MANIFEST = "apps/dioxus/Cargo.toml";
const SIMD = "rt-simd-selfcheck";
const HISTOGRAM = "rt-histogram";
const WINDOWS = "what only Windows does";
const LINUX = ["rt-transport-uring", "rt-io-hotpath-kernel-integration"];
const SHARED = /^(?:Cargo\.(?:toml|lock)|rust-toolchain\.toml|\.cargo\/.*)$/;
const INTEGRATION_INPUT = /^(?:build\.rs$|src\/|crates\/|config\/|scripts\/tests\/(?:rust|fixtures)\/|tests\/)/;

/** All failures of a long run at once, instead of one per run. */
const WORKSPACE_TESTS = ["cargo", "test", "--locked", "--workspace", "--features", "rust-tests", "--no-fail-fast"];
const DESKTOP_TESTS = ["cargo", "test", "--locked", "--manifest-path", DESKTOP_MANIFEST];
const INTERFACE_TESTS = ["cargo", "test", "--locked", "--manifest-path", INTERFACE_MANIFEST];
/** @type {Record<string, string[][] | undefined>} */
const WHOLE_GROUPS = {
  library: [["cargo", "test", "--locked", "--workspace", "--lib", "--features", "rust-tests"], INTERFACE_TESTS],
  interface: [INTERFACE_TESTS],
  workspace: [WORKSPACE_TESTS],
  // What `workspace` tests and the push lane does not: the programs and the examples in the documentation.
  remainder: [
    ["cargo", "test", "--locked", "--workspace", "--features", "rust-tests", "--no-fail-fast", "--bins"],
    ["cargo", "test", "--locked", "--workspace", "--features", "rust-tests", "--no-fail-fast", "--doc"],
  ],
  desktop: [DESKTOP_TESTS],
  all: [WORKSPACE_TESTS, INTERFACE_TESTS, DESKTOP_TESTS],
  "all-features": [["cargo", "test", "--locked", "--workspace", "--all-features", "--lib"]],
};

/**
 * Map changed files to the Cargo packages whose own tests cover them.
 * @param {string[]} paths
 */
export function affectedPackages(paths) {
  /** @type {Set<string>} */
  const packages = new Set();
  let desktop = false;
  let everything = false;
  for (const path of paths) {
    const crate = /^crates\/([^/]+)\//.exec(path)?.[1];
    if (crate) packages.add(crate);
    else if (/^(?:src|benches|examples|config)\//.test(path) || path === "build.rs") packages.add(PRODUCT);
    else if (path.startsWith("apps/tauri/")) desktop = true;
    else if (SHARED.test(path)) everything = true;
  }
  return { packages: [...packages].sort(), desktop, everything };
}

/** The interface has its own workspace and shares its messages with the product. @param {string[]} paths */
export const affectsInterface = (paths) => paths.some((path) => /^(?:apps\/dioxus|crates\/qf-ui-contracts)\//.test(path));

/** A missing comparison base means unknown impact. A missing repository is an error.
 * Two trees are compared, so a shallow checkout without a common ancestor works as well.
 * @param {string} root @param {string} [base]
 */
export function changedPaths(root, base) {
  if (!existsSync(join(root, ".git"))) throw new CheckFailure(["Automatic selection requires a Git checkout. Use test integration <target> or test workspace for a source archive."]);
  if (base !== undefined && (!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i.test(base) || /^0+$/.test(base))) return null;
  const added = gitPaths(root, ["ls-files", "-o", "--exclude-standard"]);
  try {
    // Both halves of a rename matter, including a move out of the test tree.
    return [...new Set([...gitPaths(root, ["diff", "--no-renames", "--name-only", base ?? "origin/main"]), ...added])];
  } catch (error) {
    console.warn(String(error));
    return null;
  }
}

/** @typedef {{name: string, path: string, "required-features"?: string[]}} Integration */

/** Read the root package only. No dependency resolution or network access.
 * @typedef {{name:string, id:string, dependencies: {name: string, path?: string}[], features: Record<string,string[]>, targets: {name:string, kind:string[], src_path:string, "required-features"?:string[]}[]}} CargoPackage
 */
function workspacePackages() {
  const result = Bun.spawnSync(["cargo", "metadata", "--frozen", "--no-deps", "--format-version", "1"], { cwd: REPO_ROOT });
  if (result.exitCode !== 0) throw new CheckFailure([`Cargo metadata failed: ${result.stderr}`]);
  return /** @type {{packages: CargoPackage[]}} */ (JSON.parse(result.stdout.toString())).packages;
}

function integrationInventory() {
  const packages = workspacePackages();
  const product = packages.find(({ name }) => name === PRODUCT);
  if (!product) throw new CheckFailure([`missing Cargo package: ${PRODUCT}`]);
  const tests = product.targets.filter(({ kind }) => kind.includes("test")).map((target) => ({
    ...target, path: relative(REPO_ROOT, target.src_path).replaceAll("\\", "/"),
  }));
  const simd = tests.find(({ name }) => name === SIMD);
  if (!simd?.["required-features"]?.includes("simd-selfcheck") || product.features.default?.includes("simd-selfcheck")) {
    throw new CheckFailure([`${SIMD} must require simd-selfcheck, which never ships`]);
  }
  return { product, tests };
}

/**
 * The packages whose library tests can come out differently: the product, every changed leaf crate and every crate that
 * depends on one. Shared inputs and an unknown crate select all, as does `null`.
 * @param {string[] | null} paths @param {Pick<CargoPackage, "name" | "dependencies">[]} packages
 */
export function affectedLibraries(paths, packages) {
  const all = packages.map(({ name }) => name);
  if (!paths || paths.some((path) => SHARED.test(path))) return all;
  const changed = new Set([PRODUCT]);
  for (const path of paths) {
    const crate = /^crates\/([^/]+)\//.exec(path)?.[1];
    // The sample configurations are read by the crate that owns their types.
    if (crate) changed.add(crate);
    else if (path.startsWith("config/")) changed.add("qf-engine-types");
  }
  if ([...changed].some((name) => !all.includes(name))) return all;
  for (let size = 0; size !== changed.size;) {
    size = changed.size;
    for (const { name, dependencies } of packages) if (dependencies.some((each) => each.path && changed.has(each.name))) changed.add(name);
  }
  return all.filter((name) => changed.has(name));
}

/** Unknown helpers, removed paths and shared inputs widen to the complete integration set.
 * @param {string[] | null} paths @param {Integration[]} tests
 */
export function affectedIntegrations(paths, tests) {
  if (!paths) return tests;
  const selected = new Set();
  const names = new Map(tests.map(({ name, path }) => [path, name]));
  for (const path of paths) {
    const name = names.get(path);
    if (name) selected.add(name);
    else if (SHARED.test(path) || INTEGRATION_INPUT.test(path)) {
      // The root package re-exports its leaf crates. A direct Rust import search misses transitive callers.
      return tests;
    }
  }
  return tests.filter(({ name }) => selected.has(name));
}

/** Features that `rust-tests` builds anyway: the default ones and those it includes. @param {Record<string, string[] | undefined>} features */
export function includedFeatures(features) {
  return ["rust-tests", ...(features.default ?? []), ...(features["rust-tests"] ?? [])];
}

/** Group only equal effective features. An included feature such as io_uring costs no extra compile.
 * @param {Integration[]} tests @param {string[]} included @param {string} [platform] @param {string} [arch]
 */
export function integrationGroups(tests, included, platform = process.platform, arch = process.arch) {
  /** @type {Map<string, Integration[]>} */
  const groups = new Map();
  for (const target of tests) {
    const { name } = target;
    if ((LINUX.includes(name) && platform !== "linux") || (name === "rt-ack-merge-parity" && arch !== "x64")) {
      console.log(`UNAVAILABLE: ${name} on ${platform}/${arch}`);
      continue;
    }
    // rust-tests also enables the privilege and logging probes used by integration subprocesses.
    const required = target["required-features"] ?? [];
    if (name === SIMD && !required.includes("simd-selfcheck")) throw new CheckFailure([`${name} must require simd-selfcheck`]);
    const features = [...new Set(["rust-tests", ...required.filter((feature) => !included.includes(feature))])].sort().join(",");
    if (!groups.has(features)) groups.set(features, []);
    groups.get(features)?.push(target);
  }
  return groups;
}

/** @param {string} output @param {string[]} targets @param {boolean} [integrationsOnly] */
export function verifyTestOutput(output, targets, integrationsOnly = true) {
  const counts = [...output.matchAll(/^test result: ok\. (\d+) passed;/gm)];
  if (integrationsOnly && (counts.length !== targets.length || counts.some((match) => Number(match[1]) === 0))) {
    throw new CheckFailure([`expected one nonempty libtest result for each of: ${targets.join(", ")}`]);
  }
  /** @type {Map<string, number>} */
  const passed = new Map();
  for (const [, name] of output.matchAll(/^test (\S+) \.\.\. ok\r?$/gm)) passed.set(name, (passed.get(name) ?? 0) + 1);
  /** @type {Record<string, string[]>} */
  const required = {
    [SIMD]: ["varint_roundtrip_and_consistency", "congestion_aggregation_matches_scalar"],
    [HISTOGRAM]: process.arch === "x64" ? ["decay_histogram_x86_backends_match_scalar", "jensen_shannon_x86_backends_match_scalar"] : [],
    [WINDOWS]: ["stealth::outer_header::tests::the_kernel_takes_over_the_header_of_every_persona", "stealth::outer_header::tests::disabled_fingerprint_policy_requests_nothing",
      "implementations::client::uplink::tests::a_device_without_descriptor_delivers_everything_in_order_and_wakes_only_for_packets",
      "implementations::client::uplink::tests::a_reader_ends_with_its_loop_and_leaves_the_device_to_the_next_one"],
    "it-privilege-boundary": [
      "unknown_and_root_identities_fail_closed", "capability_cli_json_is_clean_and_reports_each_target_lookup",
      "capability_report_is_serializable_and_readiness_is_fail_closed",
      ...(process.platform === "linux" ? ["privileged_drop_is_isolated_in_a_subprocess"] : []),
    ],
    "rt-transport-uring": [
      "uring_batch_sender_initialises", "uring_batch_sends_all_datagrams_on_loopback",
      "uring_sendmsg_partial_send_retry_subsets_deliver_exactly_once", "uring_batch_empty_returns_zero",
      "uring_batch_invalid_fd_returns_error", "uring_batch_admission_rejects_packet_count_before_copying",
      "uring_batch_admission_rejects_aggregate_bytes_before_copying", "uring_batch_to_admission_rejects_packet_count_before_copying",
      "uring_batch_worker_sends_and_joins_without_executor_blocking", "uring_batch_handles_large_batch_beyond_queue_depth",
      "uring_sqpoll_field_reflects_mode", "uring_zc_probe_is_consistent", "uring_zc_opt_in_loopback_and_error_contract",
      "uring_sendmsg_zc_partial_send_retry_subset_delivers_exactly_once", "uring_unconnected_batch_delivers_to_unconnected_socket",
      "uring_recv_batch_initialises", "uring_recv_batch_loopback", "uring_recv_batch_with_addr", "uring_recv_batch_repost_cycle",
      "uring_batch_worker_flat_adoption_returns_buffers_intact", "uring_batch_worker_connected_flat_slab_returns_buffers_intact",
    ],
    "rt-io-hotpath-kernel-integration": ["zc_batch_sendmmsg_kernel_path_sends_all_datagrams"],
  };
  for (const target of targets) {
    for (const name of required[target] ?? []) {
      if (passed.get(name) !== 1) throw new CheckFailure([`${target}: expected exactly one passing ${name}`]);
    }
  }
  if (targets.includes("it-privilege-boundary") && process.platform === "linux" && process.geteuid?.() !== 0) {
    console.log("UNAVAILABLE: native privilege drop requires root");
  }
}

/** @param {ReturnType<typeof integrationInventory>} inventory @param {Integration[]} selected */
async function runIntegrations({ product }, selected) {
  for (const [features, tests] of integrationGroups(selected, includedFeatures(product.features))) {
    const names = tests.map(({ name }) => name);
    for (const test of tests) {
      const source = readFileSync(join(REPO_ROOT, test.path), "utf8");
      for (const [cfg] of source.matchAll(/^#!\[cfg\(.*\)\]/gm)) {
        for (const [, feature] of cfg.matchAll(/feature\s*=\s*"([^"]+)"/g)) {
          if (!test["required-features"]?.includes(feature)) throw new CheckFailure([`${test.name}: Cargo does not declare ${feature}`]);
        }
      }
    }
    const command = ["cargo", "test", "--locked", "-p", PRODUCT, "--features", features, ...names.flatMap((name) => ["--test", name])];
    const output = await runHeavy([...command, "--message-format=json-render-diagnostics", "--", "--format=pretty", "--color=never"], { capture: true });
    const lines = output.split("\n");
    const artifacts = lines.filter((line) => line.startsWith('{"reason":"compiler-artifact"')).map((line) => JSON.parse(line));
    const report = lines.filter((line) => !line.startsWith('{"reason":')).join("\n");
    console.log(report.trim());
    for (const test of tests) {
      const matches = artifacts.filter((entry) => entry.target.name === test.name && entry.target.kind.includes("test"));
      const [artifact] = matches;
      if (matches.length !== 1 || artifact.package_id !== product.id || !artifact.executable || !artifact.profile.test ||
          relative(REPO_ROOT, artifact.target.src_path).replaceAll("\\", "/") !== test.path ||
          ![...features.split(","), ...(test["required-features"] ?? [])].every((feature) => artifact.features.includes(feature))) {
        throw new CheckFailure([`missing or mismatched Cargo test artifact: ${test.name}`]);
      }
    }
    verifyTestOutput(report, names);
  }
}

/** @param {string[]} command */
async function runCargoTests(command) {
  // The desktop host embeds the built frontend. Its tests need the folder, not the content.
  if (command === DESKTOP_TESTS) mkdirSync(join(REPO_ROOT, "target/ui/release/desktop"), { recursive: true });
  if (command !== WORKSPACE_TESTS) {
    await runHeavy(command);
    return;
  }
  const inventory = integrationInventory();
  const output = await runHeavy([...command, "--", "--format=pretty", "--color=never"], { capture: true });
  console.log(output.trim());
  verifyTestOutput(output, ["it-privilege-boundary", SIMD, HISTOGRAM, ...(process.platform === "linux" ? LINUX : [])], false);
  // Cargo omits targets with additional required features from the normal workspace run.
  const enabled = new Set(includedFeatures(inventory.product.features));
  await runIntegrations(inventory, inventory.tests.filter((test) => test["required-features"]?.some((feature) => !enabled.has(feature))));
}

/** @param {string[]} args */
export async function runRustTests(args) {
  const [scope, ...filters] = args;
  if (scope === "integration") {
    if (!filters.length) throw new UsageError("Usage: bun scripts/qf.js test integration <target>...");
    const inventory = integrationInventory();
    const selected = [...new Set(filters)].map((name) => {
      const target = inventory.tests.find((test) => test.name === name);
      if (!target) throw new UsageError(`unknown integration target: ${name}`);
      return target;
    });
    return runIntegrations(inventory, selected);
  }
  if (scope === "changed-integrations") {
    if (filters.length > 1) throw new UsageError("Usage: bun scripts/qf.js test changed-integrations [BASE_SHA]");
    const paths = changedPaths(REPO_ROOT, filters[0] ?? (process.env.CI ? "" : undefined));
    if (paths === null) console.warn("Base unavailable: selecting all Rust integration targets");
    return runAffectedIntegrations(paths);
  }
  if (scope === "changed-library") {
    if (filters.length > 1) throw new UsageError("Usage: bun scripts/qf.js test changed-library [BASE_SHA]");
    const paths = changedPaths(REPO_ROOT, filters[0] ?? (process.env.CI ? "" : undefined));
    const packages = workspacePackages();
    const selected = affectedLibraries(paths, packages);
    console.log(selected.length === packages.length ? "Library tests of every package" : `Library tests of: ${selected.join(", ")}`);
    await runHeavy(["cargo", "test", "--locked", ...(selected.length === packages.length ? ["--workspace"] : selected.flatMap((name) => ["-p", name])), "--lib", "--features", "rust-tests"]);
    if (!paths || affectsInterface(paths)) await runHeavy(INTERFACE_TESTS);
    return;
  }
  if (scope === "windows") {
    if (filters.length > 0) throw new UsageError("test windows takes no filter");
    if (process.platform !== "win32") throw new CheckFailure(["test windows needs a Windows machine: it tests real sockets and the way without a TUN descriptor"]);
    const output = await runHeavy(["cargo", "test", "--locked", "-p", PRODUCT, "--lib", "--features", "tun-windows,rust-tests", "--", "outer_header", "client::uplink"], { capture: true });
    console.log(output.trim());
    verifyTestOutput(output, [WINDOWS], false);
    return;
  }
  const group = Object.hasOwn(WHOLE_GROUPS, scope) ? WHOLE_GROUPS[scope] : undefined;
  if (group) {
    if (filters.length > 0) throw new UsageError(`test ${scope} takes no filter`);
    for (const command of group) await runCargoTests(command);
    return;
  }
  if (scope && !scope.startsWith("-")) {
    // The leaf crates and the product all declare `rust-tests` where they need it.
    const command = ["cargo", "test", "--locked", "-p", scope, ...(scope === PRODUCT ? ["--features", "rust-tests"] : [])];
    if (filters.length === 0) {
      await runHeavy(command);
      return;
    }
    const output = await runHeavy([...command, "--lib", "--", ...filters], { capture: true });
    console.log(output.trim());
    if (!/^test result: ok\. [1-9]\d* passed;/m.test(output)) throw new CheckFailure([`${scope}: no library tests passed for ${filters.join(" ")}. For an integration use test integration <target>.`]);
    return;
  }
  if (scope) throw new UsageError("Usage: bun scripts/qf.js test [all | library | workspace | remainder | interface | desktop | windows | all-features | integration <target>... | changed-library [BASE_SHA] | changed-integrations [BASE_SHA] | <package> [filter...]]");

  const paths = changedPaths(REPO_ROOT);
  if (paths === null) {
    console.warn("Base unavailable: selecting all Rust tests");
    return runRustTests(["all"]);
  }
  const { packages, desktop, everything } = affectedPackages(paths);
  if (everything) return runRustTests(["all"]);
  if (packages.length > 0) {
    const selected = packages.flatMap((name) => ["-p", name]);
    const features = packages.includes(PRODUCT) ? ["--features", `${PRODUCT}/rust-tests`] : [];
    await runHeavy(["cargo", "test", "--locked", ...selected, ...features, "--lib", "--bins"]);
  }
  await runAffectedIntegrations(paths);
  if (affectsInterface(paths)) await runHeavy(INTERFACE_TESTS);
  if (desktop) await runCargoTests(DESKTOP_TESTS);
}

/** @param {string[] | null} paths */
async function runAffectedIntegrations(paths) {
  if (paths && !paths.some((path) => SHARED.test(path) || INTEGRATION_INPUT.test(path))) {
    console.log("No affected Rust integration targets");
    return;
  }
  const inventory = integrationInventory();
  await runIntegrations(inventory, affectedIntegrations(paths, inventory.tests));
}

/**
 * The privilege test builds the product and every probe binary next to it, so one Cargo call prepares all product tests.
 * @param {string[]} args test file filters
 */
export async function runProductTests(args) {
  let binary = process.env.QF_BINARY;
  if (!binary) {
    await runHeavy(["cargo", "test", "--locked", "--test", "it-privilege-boundary", "--features", "process-probes"]);
    binary = join(REPO_ROOT, "target/debug", process.platform === "win32" ? "quicfuscate.exe" : "quicfuscate");
  }
  await runHeavy([process.execPath, "test", ...(args.length > 0 ? args : ["scripts/tests/product"])], { env: { QF_BINARY: binary } });
}

/** @param {string[]} args */
export async function runInstallerTest(args) {
  if (args.length > 0) throw new UsageError("Usage: bun scripts/qf.js test installer");
  if (process.platform !== "linux" || process.getuid?.() !== 0) throw new CheckFailure(["UNAVAILABLE: the installer needs Linux with systemd and root"]);
  if (process.env.QF_DISPOSABLE_HOST !== "1") throw new CheckFailure(["the test installs and removes a system service: set QF_DISPOSABLE_HOST=1 on a machine that is thrown away"]);
  await runHeavy([process.execPath, "test", "--timeout", "120000", "scripts/tests/install"]);
}

/**
 * `all-features` covers every feature together and none at all. `features` is only that, for a commit that has passed
 * the ordinary lint.
 * @param {string[]} args
 */
export async function runRustLint(args) {
  const [scope] = args;
  if (args.length > 1 || (scope && !["all-features", "features"].includes(scope))) throw new UsageError("Usage: bun scripts/qf.js lint [all-features | features]");
  const clippy = (/** @type {string[]} */ ...selection) => runHeavy(["cargo", "clippy", "--locked", ...selection, "--", "-D", "warnings"]);
  if (scope !== "features") await runHeavy(["cargo", "fmt", "--all", "--", "--check"]);
  await clippy("--workspace", "--all-targets", ...(scope ? ["--all-features"] : ["--features", "rust-tests"]));
  // The opposite end: code of a feature that is switched off must not be left over.
  if (scope) await clippy("-p", PRODUCT, "--no-default-features");
  if (scope === "features") return;
  // Test helpers can hide a mistake that only the shipped build has, so the product is checked without them as well.
  await clippy("-p", PRODUCT);
  await runHeavy(["cargo", "fmt", "--all", "--manifest-path", INTERFACE_MANIFEST, "--", "--check"]);
  await clippy("--manifest-path", INTERFACE_MANIFEST, "--workspace", "--all-targets");
}
