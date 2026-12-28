// Profile-guided release build: instrument, train, merge, rebuild. The final build never carries developer features.
import { copyFileSync, existsSync, mkdirSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { buildCommand, buildExecutable, readLine, sourceRevision } from "./bench.js";
import { CheckFailure, UsageError } from "./errors.js";
import { runHeavy } from "./heavy.js";
import { REPO_ROOT } from "./repo.js";

/** Real traffic through both ends of the tunnel. */
const TRAINING = join(REPO_ROOT, "scripts", "tests", "tun-e2e-netns.sh");
const DEVELOPER_FEATURES = ["benches", "rust-tests", "process-probes", "wire-proof", "aead-bakeoff", "test-suite"];
/** @type {import("./bench.js").Target} */
const PRODUCT = { kind: "bin", name: "quicfuscate" };

/**
 * Non-empty raw profiles below a directory.
 * @param {string} directory
 * @param {number} minimum number of processes that must have written one
 */
export function collectProfiles(directory, minimum) {
  const profiles = readdirSync(directory).filter((name) => name.endsWith(".profraw")).map((name) => join(directory, name)).filter((path) => statSync(path).size > 0);
  if (profiles.length < minimum) throw new CheckFailure([`${directory}: ${profiles.length} usable profiles, expected at least ${minimum}`]);
  return profiles;
}

/** @param {string} id `<source>#<name>@<version>`, or `<source>/<name>#<version>` when the directory has the package name */
function packageName(id) {
  const [source, fragment = ""] = id.split("#");
  return fragment.includes("@") ? fragment.split("@")[0] : source.slice(source.lastIndexOf("/") + 1);
}

/** @param {any[]} messages */
export function developerFeatures(messages) {
  const found = messages.filter((message) => message.reason === "compiler-artifact").flatMap((message) =>
    message.features.filter((/** @type {string} */ name) => DEVELOPER_FEATURES.includes(name)).map((/** @type {string} */ name) => `${packageName(message.package_id)}: ${name}`));
  return [...new Set(found)];
}

/** @param {string[]} args */
export async function runPgoBuild(args) {
  if (args.length > 1 || (args[0] && args[0] !== "--plan")) throw new UsageError("Usage: bun scripts/qf.js release pgo [--plan]");
  if (args[0] === "--plan") {
    const build = buildCommand(PRODUCT, ["--target", "<host>"]).join(" ");
    console.log(`build    ${build}  (-Cprofile-generate)\ntrain    bash ${TRAINING}\nmerge    llvm-profdata\nbuild    ${build}  (-Cprofile-use)`);
    return;
  }
  if (process.platform !== "linux" || process.getuid?.() !== 0) throw new CheckFailure(["UNAVAILABLE: training needs Linux and root for network namespaces"]);

  const rustc = readLine(["rustc", "-vV"]);
  const host = /^host: (.+)$/m.exec(rustc)?.[1] ?? "";
  const profdata = join(readLine(["rustc", "--print", "sysroot"]), "lib", "rustlib", host, "bin", "llvm-profdata");
  if (!existsSync(profdata)) throw new CheckFailure(["UNAVAILABLE: llvm-profdata is missing, run: rustup component add llvm-tools"]);

  // A new directory per run also puts a new profile path into the compiler flags, so Cargo never reuses an older result.
  const run = join(REPO_ROOT, "scripts", "out", "build", `pgo-${new Date().toISOString().replace(/[:.]/g, "-")}`);
  mkdirSync(run, { recursive: true });
  // With an explicit target the flags do not reach build scripts, which would write profiles of their own.
  const extra = ["--target", host];
  /** @param {string} flags */
  const environment = (flags) => ({ CARGO_TARGET_DIR: join(REPO_ROOT, "target", "pgo"), CARGO_ENCODED_RUSTFLAGS: flags });

  // Both builds use the exact product features. Cargo mixes features into symbol names, and profiles are matched by symbol name.
  const instrumented = await buildExecutable(PRODUCT, { extra, env: environment("-Cprofile-generate") });
  await runHeavy(["bash", TRAINING], {
    env: {
      LLVM_PROFILE_FILE: join(run, "%p-%m.profraw"),
      QF_E2E_BINARY: instrumented.executable,
      QF_E2E_READY_HOOK: join(REPO_ROOT, "scripts", "tests", "tun-e2e-hooks", "udp-ready.sh"),
      QF_E2E_HOOK_OUTPUT_DIR: run,
      QF_E2E_LOG_DIR: run,
    },
  });
  // Client and server must both have written one.
  const profiles = collectProfiles(run, 2);

  const merged = join(run, "merged.profdata");
  await runHeavy([profdata, "merge", "-o", merged, ...profiles]);
  const final = await buildExecutable(PRODUCT, { extra, env: environment(`-Cprofile-use=${merged}`) });
  const leaked = developerFeatures(final.messages);
  if (leaked.length > 0) throw new CheckFailure(leaked.map((entry) => `developer feature in the final build: ${entry}`));

  const artifact = join(run, "quicfuscate");
  copyFileSync(final.executable, artifact);
  const manifest = {
    schema: "quicfuscate.pgo.v1", commit: sourceRevision(), rustc, host, profiles: profiles.length,
    sha256: new Bun.CryptoHasher("sha256").update(await Bun.file(artifact).bytes()).digest("hex"),
  };
  await Bun.write(join(run, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  console.log(`PASS: PGO build ${artifact}`);
}
