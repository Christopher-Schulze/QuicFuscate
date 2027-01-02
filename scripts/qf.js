#!/usr/bin/env bun
// Single entry point for all portable developer tooling. Run `bun scripts/qf.js help`.
import { CheckFailure, UsageError } from "./tooling/errors.js";

/**
 * @typedef {object} Command
 * @property {string} summary
 * @property {(args: string[]) => Promise<void>} run
 */

/** @type {Record<string, Command>} */
const COMMANDS = {
  test: {
    summary: "Run affected Rust tests, a package, integration <target>..., changed-integrations [BASE_SHA], workspace or all",
    run: async (args) => (await import("./tooling/rust.js")).runRustTests(args),
  },
  lint: {
    summary: "Check formatting and strict Clippy for the workspace, optionally with `all-features`, or only `features`",
    run: async (args) => (await import("./tooling/rust.js")).runRustLint(args),
  },
  check: {
    summary: "Run every fast check of the repository, exactly as the push workflow does",
    run: runFastChecks,
  },
  "check register": {
    summary: "Validate the private TODO register (skipped in a public clone without it)",
    run: async (args) => (await import("./tooling/register.js")).runRegisterCheck(args),
  },
  "check docs": {
    summary: "Validate links, anchors, TODO status claims and the supported version in the public docs",
    run: async (args) => (await import("./tooling/docs-truth.js")).runDocsCheck(args),
  },
  "check paths": {
    summary: "Require a known owner class for every tracked, ignored and untracked path",
    run: async (args) => { await (await import("./tooling/path-scope.js")).runPathCheck(args); },
  },
  "test product": {
    summary: "Test the real product process: build it once or use QF_BINARY",
    run: async (args) => (await import("./tooling/rust.js")).runProductTests(args),
  },
  "test tunnel": {
    summary: "Test real VPN tunnels in network namespaces (Linux, root)",
    run: async (args) => (await import("./tooling/netns.js")).runTunnelTests(args),
  },
  "test installer": {
    summary: "Install, update and remove the server as a service (Linux, root, only on a machine that is thrown away)",
    run: async (args) => (await import("./tooling/rust.js")).runInstallerTest(args),
  },
  e2e: {
    summary: "Run the browser tests of `admin` or `desktop`, options go to Playwright. `server` uses a real server",
    run: async (args) => (await import("./tooling/dev.js")).runBrowserTests(args),
  },
  ui: {
    summary: "Build an interface from apps/dioxus into static files",
    run: async (args) => (await import("./tooling/ui-build.js")).runInterfaceBuild(args),
  },
  parity: {
    summary: "Capture every state of an interface build, or compare two captures pixel by pixel",
    run: async (args) => (await import("./tooling/ui-parity.js")).runParity(args),
  },
  capture: {
    summary: "Show the first QUIC connection of an installed browser, `firefox`, `chrome` or `safari-stack`, or with `tcp` its first TLS connection",
    run: async (args) => (await import("./tooling/capture-initial.js")).runCapture(args),
  },
  dev: {
    summary: "Run the local UI and server in the foreground until Ctrl-C, for `admin` or `desktop`",
    run: async (args) => (await import("./tooling/dev.js")).runDev(args),
  },
  remote: {
    summary: "Run on QF_REMOTE in a private workspace, then use `remote clean` to remove that workspace",
    run: async (args) => (await import("./tooling/remote.js")).runRemote(args),
  },
  clean: {
    summary: "Delete all Cargo output, only when below the 10 GB limit and no build is running",
    run: async (args) => (await import("./tooling/dev.js")).runClean(args),
  },
  "package admin": {
    summary: "Build and publish the admin web assets",
    run: async (args) => (await import("./tooling/package.js")).runPackageAdmin(args),
  },
  "package server": {
    summary: "Create the server bundle from a release binary",
    run: async (args) => (await import("./tooling/package.js")).runPackageServer(args),
  },
  "package source": {
    summary: "Create a source archive of the committed files",
    run: async (args) => (await import("./tooling/package.js")).runPackageSource(args),
  },
  "package wintun": {
    summary: "Provision the pinned Windows tunnel driver",
    run: async (args) => (await import("./tooling/package.js")).runProvisionWintun(args),
  },
  "check source": {
    summary: "Check product rules no compiler enforces: secrets, start order, feature coverage, fixtures",
    run: async (args) => (await import("./tooling/source-rules.js")).runSourceCheck(args),
  },
  "check bundles": {
    summary: "Check the size budget of both release interfaces",
    run: async (args) => (await import("./tooling/release.js")).runBundleCheck(args),
  },
  bench: {
    summary: "Measure named benchmarks, or `all`, and compare them with the baseline of this host. `tunnel` compares policies in real tunnels (Linux, root)",
    run: async (args) => (args[0] === "tunnel" ? (await import("./tooling/tunnel-bench.js")).runTunnelBenchmark(args.slice(1)) : (await import("./tooling/bench.js")).runBenchmarks(args)),
  },
  fuzz: {
    summary: "Run every fuzz target over its seeds and generated inputs",
    run: async (args) => (await import("./tooling/fuzz.js")).runFuzz(args),
  },
  "release pgo": {
    summary: "Build a release trained on real tunnel traffic (Linux, root)",
    run: async (args) => (await import("./tooling/pgo.js")).runPgoBuild(args),
  },
  "release version": {
    summary: "Require one version in all manifests, optionally matching `--tag vX.Y.Z`",
    run: async (args) => (await import("./tooling/release.js")).runReleaseVersion(args),
  },
  "release updater": {
    summary: "Verify every signed desktop bundle and write the updater manifest",
    run: async (args) => (await import("./tooling/release.js")).runReleaseUpdater(args),
  },
  "check deps": {
    summary: "Check advisories, licenses and sources of every Cargo lockfile against deny.toml",
    run: async (args) => (await import("./tooling/deps.js")).runDependencyCheck(args),
  },
  "check versions": {
    summary: "Require one pinned version per tool and locked, frozen commands in every workflow",
    run: async (args) => (await import("./tooling/versions.js")).runVersionCheck(args),
  },
  "tool install": {
    summary: "Install pinned release tools as verified prebuilt binaries",
    run: async (args) => (await import("./tooling/tools.js")).runToolInstall(args),
  },
  "ci scope": {
    summary: "Select the push lanes, or tell whether one lane of the full run has new inputs or the push lane was green (GitHub Actions)",
    run: async (args) => (await import("./tooling/ci-scope.js")).runCiScope(args),
  },
  "ci sources": {
    summary: "save or restore the file times of the cached build, so unchanged packages are not rebuilt (GitHub Actions)",
    run: async (args) => (await import("./tooling/ci-sources.js")).runCiSources(args),
  },
  "check workflows": {
    summary: "Check every GitHub workflow with the pinned actionlint",
    run: async (args) => (await import("./tooling/workflows.js")).runWorkflowCheck(args),
  },
  measure: {
    summary: "Run any command and report CPU time and peak memory of its whole process tree",
    run: (args) => import("./tooling/measure.js").then(({ runMeasured }) => runMeasured(args)),
  },
  "test frontend": {
    summary: "Build both interfaces and run their browser tests, optionally as `release`",
    run: async (args) => (await import("./tooling/frontend.js")).runFrontendTests(args),
  },
  "check types": {
    summary: "Type-check the tooling with strict JSDoc types, without node_modules",
    run: async (args) => (await import("./tooling/types.js")).runTypeCheck(args),
  },
};

/** Cheap local checks precede the cached type checker and tooling tests. @param {string[]} args */
async function runFastChecks(args) {
  if (args.length > 0) throw new UsageError(`unknown check: ${args.join(" ")}\n\n${helpText()}`);
  for (const name of ["versions", "workflows"]) await COMMANDS[`check ${name}`].run([]);
  const inventory = await (await import("./tooling/path-scope.js")).runPathCheck([]);
  await (await import("./tooling/source-rules.js")).runSourceCheck([], inventory);
  for (const name of ["docs", "register", "types"]) await COMMANDS[`check ${name}`].run([]);
  await (await import("./tooling/deps.js")).checkChangedDependencies();
  const { runHeavy, SMALL_FREE_BYTES } = await import("./tooling/heavy.js");
  await runHeavy([process.execPath, "test", "scripts/tooling"], { cwd: `${import.meta.dir}/..`, space: SMALL_FREE_BYTES });
}

function helpText() {
  const width = Math.max(...Object.keys(COMMANDS).map((name) => name.length));
  const rows = Object.entries(COMMANDS).map(([name, { summary }]) => `  ${name.padEnd(width)}  ${summary}`);
  return ["Usage: bun scripts/qf.js <command> [options]", "", "Commands:", ...rows].join("\n");
}

/** @param {string[]} argv */
async function main(argv) {
  // The workflows set this, so every command there reports what it really costs.
  if (process.env.QF_MEASURE === "1" && argv.length > 0) {
    const { runMeasured } = await import("./tooling/measure.js");
    return runMeasured([process.execPath, ...process.argv.slice(1)], { env: { ...process.env, QF_MEASURE: undefined } });
  }
  if (argv.length === 0 || ["help", "-h", "--help"].includes(argv[0])) {
    console.log(helpText());
    return;
  }
  for (const words of [2, 1]) {
    const name = argv.slice(0, words).join(" ");
    if (Object.hasOwn(COMMANDS, name)) return COMMANDS[name].run(argv.slice(words));
  }
  throw new UsageError(`unknown command: ${argv.slice(0, 2).join(" ")}\n\n${helpText()}`);
}

try {
  await main(process.argv.slice(2));
} catch (error) {
  if (error instanceof CheckFailure) {
    for (const problem of error.problems) console.error(`FAIL: ${problem}`);
    process.exitCode = 1;
  } else if (error instanceof UsageError) {
    console.error(error.message);
    process.exitCode = 2;
  } else {
    throw error;
  }
}
