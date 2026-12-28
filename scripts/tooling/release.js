// Release decisions: one product version, bounded frontend bundles and a signed updater manifest.
import { createHash, createPublicKey, verify } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { parseArgs } from "node:util";
import { CheckFailure, expectNoArguments, UsageError } from "./errors.js";
import { REPO_ROOT } from "./repo.js";

const SEMVER = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const TAURI_CONFIG = "apps/tauri/src-tauri/tauri.conf.json";
const PACKAGES = ["package.json", "apps/svelte-admin/package.json", "apps/svelte-desktop/package.json", "apps/tauri/package.json", TAURI_CONFIG];
const VERSION_VIEWS = ["apps/svelte-desktop/src/lib/components/views/AboutView.svelte", "apps/svelte-admin/src/lib/components/views/AboutView.svelte"];

/** Bytes of all files in the production build. */
const BUNDLE_BUDGETS = { "apps/svelte-admin/build": 4_500_000, "apps/svelte-desktop/build": 4_500_000 };

/** Every updater platform is required. A missing one would leave those users without updates. */
const UPDATER_BUNDLES = { "darwin-aarch64": ".app.tar.gz", "linux-x86_64": ".AppImage", "windows-x86_64": ".msi" };

/**
 * @template {string} Name
 * @param {string[]} args
 * @param {readonly Name[]} names
 * @returns {Partial<Record<Name, string>>}
 */
function readOptions(args, names) {
  try {
    const options = Object.fromEntries(names.map((name) => [name, { type: /** @type {const} */ ("string") }]));
    return /** @type {Partial<Record<Name, string>>} */ (parseArgs({ args, options }).values);
  } catch (error) {
    throw new UsageError(/** @type {Error} */ (error).message);
  }
}

/**
 * @param {string} root
 * @param {string} [tag] release tag that must name the product version
 */
export function checkReleaseVersion(root, tag) {
  /** @param {string} path */
  const read = (path) => readFileSync(join(root, path), "utf8");
  const manifest = /** @type {any} */ (Bun.TOML.parse(read("Cargo.toml")));
  const desktop = /** @type {any} */ (Bun.TOML.parse(read("apps/tauri/src-tauri/Cargo.toml")));
  const version = String(manifest.workspace?.package?.version);
  /** @type {string[]} */
  const problems = [];
  if (!SEMVER.test(version)) problems.push(`Cargo.toml: invalid product version ${version}`);
  const owners = [["apps/tauri/src-tauri/Cargo.toml", desktop.package?.version], ...PACKAGES.map((path) => [path, JSON.parse(read(path)).version])];
  for (const [path, actual] of owners) if (actual !== version) problems.push(`${path}: version ${actual}, expected ${version}`);
  for (const path of VERSION_VIEWS) {
    const text = read(path);
    if (/["'`]v?\d+\.\d+\.\d+/.test(text) || !text.includes("__RELEASE_VERSION__")) problems.push(`${path}: must show __RELEASE_VERSION__, not a fixed version`);
  }
  if (tag !== undefined && tag !== `v${version}`) problems.push(`release tag ${tag} does not match product version ${version}`);
  return { problems, version };
}

/** @param {string[]} args */
export async function runReleaseVersion(args) {
  const { problems, version } = checkReleaseVersion(REPO_ROOT, readOptions(args, ["tag"]).tag);
  if (problems.length > 0) throw new CheckFailure(problems);
  console.log(`PASS: release version ${version}`);
}

/** @param {string} directory */
const filesBelow = (directory) =>
  readdirSync(directory, { recursive: true, withFileTypes: true }).filter((entry) => entry.isFile()).map((entry) => join(entry.parentPath, entry.name));

/** @param {string} root @param {Record<string, number>} [budgets] */
export function checkBundles(root, budgets = BUNDLE_BUDGETS) {
  /** @type {string[]} */
  const problems = [];
  /** @type {Record<string, number>} */
  const sizes = {};
  for (const [path, budget] of Object.entries(budgets)) {
    const directory = join(root, path);
    sizes[path] = existsSync(directory) ? filesBelow(directory).reduce((total, file) => total + statSync(file).size, 0) : 0;
    if (sizes[path] === 0) problems.push(`${path}: production bundle is missing or empty`);
    else if (sizes[path] > budget) problems.push(`${path}: ${sizes[path]} bytes exceed the budget of ${budget}`);
  }
  return { problems, sizes };
}

/** @param {string[]} args */
export async function runBundleCheck(args) {
  expectNoArguments(args);
  const { problems, sizes } = checkBundles(REPO_ROOT);
  if (problems.length > 0) throw new CheckFailure(problems);
  console.log(`PASS: bundles ${Object.entries(sizes).map(([path, size]) => `${path}=${size}`).join(" ")}`);
}

/**
 * Verify a Tauri updater signature the way the installed app does: base64 around the minisign text format.
 * @param {Uint8Array} bundle
 * @param {string} signature content of the .sig file
 * @param {string} publicKey `plugins.updater.pubkey` of tauri.conf.json
 */
export function isSignedBy(bundle, signature, publicKey) {
  const key = Buffer.from(Buffer.from(publicKey, "base64").toString().split("\n")[1] ?? "", "base64");
  const [, signatureLine = "", comment = "", globalLine = ""] = Buffer.from(signature, "base64").toString().split(/\r?\n/);
  const signed = Buffer.from(signatureLine, "base64");
  const trusted = /^trusted comment: (.*)$/.exec(comment)?.[1];
  // Two algorithm bytes, eight key id bytes, then the raw key or signature.
  if (key.length !== 42 || signed.length !== 74 || trusted === undefined || !key.subarray(2, 10).equals(signed.subarray(2, 10))) return false;
  const algorithm = signed.toString("latin1", 0, 2);
  if (algorithm !== "ED" && algorithm !== "Ed") return false;
  const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), key.subarray(10)]);
  const verifier = createPublicKey({ key: spki, format: "der", type: "spki" });
  const message = algorithm === "ED" ? createHash("blake2b512").update(bundle).digest() : bundle;
  return verify(null, message, verifier, signed.subarray(10))
    && verify(null, Buffer.concat([signed.subarray(10), Buffer.from(trusted)]), verifier, Buffer.from(globalLine, "base64"));
}

/**
 * @param {{ artifactRoot: string, tag: string, baseUrl: string, publicKey: string, now?: Date }} release
 */
export function updaterManifest({ artifactRoot, tag, baseUrl, publicKey, now = new Date() }) {
  /** @type {string[]} */
  const problems = [];
  if (!tag.startsWith("v") || !SEMVER.test(tag.slice(1))) problems.push(`release tag is not a version: ${tag}`);
  if (!URL.canParse(baseUrl) || new URL(baseUrl).protocol !== "https:") problems.push(`base URL is not HTTPS: ${baseUrl}`);
  const files = filesBelow(artifactRoot);
  /** @type {Record<string, { signature: string, url: string }>} */
  const platforms = {};
  for (const [platform, suffix] of Object.entries(UPDATER_BUNDLES)) {
    const bundles = files.filter((file) => file.endsWith(suffix));
    const signatures = files.filter((file) => file.endsWith(`${suffix}.sig`));
    if (bundles.length !== 1 || signatures.length !== 1 || signatures[0] !== `${bundles[0]}.sig`) {
      problems.push(`${platform}: expected one *${suffix} with its .sig, found ${bundles.length} and ${signatures.length}`);
      continue;
    }
    const signature = readFileSync(signatures[0], "utf8");
    if (!isSignedBy(readFileSync(bundles[0]), signature, publicKey)) problems.push(`${platform}: signature of ${basename(bundles[0])} does not match the updater key in ${TAURI_CONFIG}`);
    platforms[platform] = { signature, url: `${baseUrl.replace(/\/+$/, "")}/${basename(bundles[0])}` };
  }
  const manifest = { version: tag.slice(1), notes: `QuicFuscate ${tag}`, pub_date: now.toISOString().replace(/\.\d+Z$/, "Z"), platforms };
  return { problems, manifest };
}

/** @param {string[]} args */
export async function runReleaseUpdater(args) {
  const { "artifact-root": artifactRoot, tag, "base-url": baseUrl, output } = readOptions(args, ["artifact-root", "tag", "base-url", "output"]);
  if (!artifactRoot || !tag || !baseUrl || !output) {
    throw new UsageError("Usage: bun scripts/qf.js release updater --artifact-root <dir> --tag <vX.Y.Z> --base-url <https url> --output <file>");
  }
  if (!existsSync(artifactRoot)) throw new CheckFailure([`${artifactRoot}: missing`]);
  if (existsSync(output)) throw new CheckFailure([`${output}: already exists`]);
  const publicKey = JSON.parse(readFileSync(join(REPO_ROOT, TAURI_CONFIG), "utf8")).plugins.updater.pubkey;
  const { problems, manifest } = updaterManifest({ artifactRoot, tag, baseUrl, publicKey });
  if (problems.length > 0) throw new CheckFailure(problems);
  writeFileSync(output, `${JSON.stringify(manifest, null, 2)}\n`, { flag: "wx" });
  console.log(`PASS: updater manifest ${output} platforms=${Object.keys(manifest.platforms).join(",")}`);
}
