// Builds what leaves the repository: admin web assets, the server bundle, the source archive and the Windows driver.
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { parseArgs } from "node:util";
import { CheckFailure, expectNoArguments, UsageError } from "./errors.js";
import { checkReleaseVersion } from "./release.js";
import { REPO_ROOT } from "./repo.js";
import { verifySha256 } from "./tools.js";
import { buildInterface } from "./ui-build.js";

const ADMIN_ASSETS = join(REPO_ROOT, "assets/web-admin");
const OUTPUT = join(REPO_ROOT, "scripts/out");
/** Only builds with the `wire-proof` feature contain this name. They can export session keys. */
const KEY_EXPORT_MARKER = "QUICFUSCATE_PRIVATE_KEY_DUMP";
/** Debian 12 has 2.36 and Ubuntu 22.04 has 2.35. */
const OLDEST_GLIBC = "2.35";

/** The newest glibc that a program asks for, or null without one. @param {Uint8Array} program */
export function neededGlibc(program) {
  const versions = [...Buffer.from(program).toString("latin1").matchAll(/GLIBC_(\d+)\.(\d+)[\d.]*\0/g)].map(([, major, minor]) => [Number(major), Number(minor)]);
  const newest = versions.sort((left, right) => left[0] - right[0] || left[1] - right[1]).at(-1);
  return newest ? newest.join(".") : null;
}

/** Whether the supported systems can start a program. @param {Uint8Array} program */
export function requireOldSystems(program) {
  const needed = neededGlibc(program);
  if (needed !== null && Bun.semver.order(`${needed}.0`, `${OLDEST_GLIBC}.0`) > 0) {
    throw new CheckFailure([`the program needs glibc ${needed}, but Debian 12 and Ubuntu 22.04 have to start it: build it on a system with glibc ${OLDEST_GLIBC}`]);
  }
}

/** The product version, after every manifest agreed on it. */
function releaseVersion() {
  const { problems, version } = checkReleaseVersion(REPO_ROOT);
  if (problems.length > 0) throw new CheckFailure(problems);
  return version;
}

/** Text options only, unknown ones are an error. @param {string[]} args @param {string[]} names @param {string} usage @returns {Record<string, string | undefined>} */
function textOptions(args, names, usage) {
  try {
    const options = Object.fromEntries(names.map((name) => [name, { type: /** @type {const} */ ("string") }]));
    return parseArgs({ args, options }).values;
  } catch (error) {
    throw new UsageError(`${/** @type {Error} */ (error).message}\nUsage: bun scripts/qf.js ${usage}`);
  }
}

const timestamp = () => new Date().toISOString().replace(/[-:]|\.\d+Z/g, "").replace("T", "_");

// ---- admin web assets ----

/**
 * Replace a directory by a complete copy of another one. The old content stays until the new one is ready.
 * @param {string} source
 * @param {string} destination
 */
export function publishDirectory(source, destination) {
  const [staging, previous] = ["staging", "previous"].map((name) => `${destination}.${name}.${process.pid}`);
  try {
    mkdirSync(dirname(destination), { recursive: true });
    cpSync(source, staging, { recursive: true });
    if (!existsSync(join(staging, "index.html"))) throw new Error(`${source} has no index.html`);
    if (existsSync(destination)) renameSync(destination, previous);
    try {
      renameSync(staging, destination);
    } catch (error) {
      if (existsSync(previous)) renameSync(previous, destination);
      throw error;
    }
  } finally {
    rmSync(staging, { recursive: true, force: true });
    if (existsSync(destination)) rmSync(previous, { recursive: true, force: true });
  }
}

/** @param {string[]} args */
export async function runPackageAdmin(args) {
  expectNoArguments(args);
  publishDirectory(await buildInterface("admin", { release: true }), ADMIN_ASSETS);
  console.log(ADMIN_ASSETS);
}

// ---- server bundle ----

/** @typedef {{ path: string, content: Uint8Array, mode?: number }} ArchiveEntry */

/**
 * Pack files as a gzip tarball. File modes come from the entries, so a bundle made on Windows is executable too.
 * @param {ArchiveEntry[]} entries
 */
export function packTarball(entries) {
  const seconds = Math.floor(Date.now() / 1000);
  /** @type {Uint8Array[]} */
  const blocks = [];
  for (const { path, content, mode = 0o644 } of entries) {
    // Names above 100 bytes move their leading directories into the prefix field.
    const split = Buffer.byteLength(path) > 100 ? path.indexOf("/", path.length - 101) : -1;
    const [prefix, name] = split < 0 ? ["", path] : [path.slice(0, split), path.slice(split + 1)];
    if (Buffer.byteLength(name) > 100 || Buffer.byteLength(prefix) > 155) throw new Error(`path is too long for a tarball: ${path}`);
    const header = Buffer.alloc(512);
    /** @param {number} offset @param {number} length @param {number} value */
    const octal = (offset, length, value) => header.write(`${value.toString(8).padStart(length - 1, "0")}\0`, offset);
    header.write(name, 0);
    octal(100, 8, mode);
    octal(108, 8, 0);
    octal(116, 8, 0);
    octal(124, 12, content.length);
    octal(136, 12, seconds);
    header.write("        0", 148); // blank checksum, then the type of a regular file
    header.write("ustar\x0000", 257);
    header.write(prefix, 345);
    octal(148, 7, header.reduce((sum, byte) => sum + byte, 0));
    blocks.push(header, content, Buffer.alloc((512 - (content.length % 512)) % 512));
  }
  return Bun.gzipSync(Buffer.concat([...blocks, Buffer.alloc(1024)]));
}

/** @param {string} directory @param {string} prefix @returns {ArchiveEntry[]} */
function filesBelow(directory, prefix) {
  return readdirSync(directory, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => join(entry.parentPath, entry.name))
    .sort()
    .map((path) => ({ path: `${prefix}/${relative(directory, path).replaceAll("\\", "/")}`, content: readFileSync(path) }));
}

/**
 * Write the deployable server tarball and return its path.
 * @param {{ binary: string, assets?: string, outDir?: string, name?: string }} options
 */
export async function buildServerBundle({ binary, assets = ADMIN_ASSETS, outDir = join(OUTPUT, "build"), name = "quicfuscate-server-bundle" }) {
  if (!existsSync(binary)) throw new CheckFailure([`binary not found: ${binary}`]);
  const program = readFileSync(binary);
  // Only a release has to run elsewhere. A local package is for this machine.
  if (process.env.CI) requireOldSystems(program);
  if (program.includes(KEY_EXPORT_MARKER)) throw new CheckFailure([`refusing to package a wire-proof diagnostic binary: ${binary}`]);
  if (!existsSync(join(assets, "index.html"))) {
    throw new CheckFailure([`assets missing: ${join(assets, "index.html")} (run 'bun scripts/qf.js package admin' first)`]);
  }
  if (process.platform === "linux") {
    if (Bun.spawnSync([resolve(binary), "--version"]).exitCode !== 0) throw new CheckFailure([`binary does not run: ${binary}`]);
  } else {
    console.error(`Note: the binary was not started, ${process.platform} cannot run a Linux server`);
  }
  const base = `${name}-${releaseVersion()}-${timestamp()}`;
  const archive = packTarball([
    { path: `${base}/bin/quicfuscate`, content: program, mode: 0o755 },
    ...filesBelow(assets, `${base}/share/admin-web`),
    { path: `${base}/ops/quicfuscate-server.service`, content: readFileSync(join(REPO_ROOT, "scripts/install/quicfuscate-server.service")) },
    { path: `${base}/ops/install-server-linux.sh`, content: readFileSync(join(REPO_ROOT, "scripts/install/install-server-linux.sh")), mode: 0o755 },
    { path: `${base}/ops/server-linux.default.toml`, content: readFileSync(join(REPO_ROOT, "config/server-linux.default.toml")) },
  ]);
  const packed = (await new Bun.Archive(archive).files()).get(`${base}/bin/quicfuscate`);
  if (!packed || !Buffer.from(await packed.arrayBuffer()).equals(program)) throw new Error("the packaged binary differs from its source");
  mkdirSync(outDir, { recursive: true });
  const path = join(outDir, `${base}.tar.gz`);
  writeFileSync(path, archive, { flag: "wx" });
  console.log(`binary sha256: ${createHash("sha256").update(program).digest("hex")}`);
  return path;
}

/** @param {string[]} args */
export async function runPackageServer(args) {
  const usage = "package server --binary <path> [--assets <directory>] [--out-dir <directory>] [--name <name>]";
  const { binary, assets, "out-dir": outDir, name } = textOptions(args, ["binary", "assets", "out-dir", "name"], usage);
  if (!binary) throw new UsageError(`--binary is required\nUsage: bun scripts/qf.js ${usage}`);
  console.log(await buildServerBundle({ binary, assets, outDir, name }));
}

// ---- source archive ----

const PRIVATE_NAMES = /(?:^|\/)(?:config\/local|dev-certs)\/|(?:^|\/)(?:\.env(?:\..*)?|admin-auth\.json|id_(?:rsa|ed25519)(?:\..*)?)$|\.(?:key|pem|p12|pfx|jks|keystore)$|qkeys\.json$/;
const PRIVATE_KEY = /^-----BEGIN [A-Z ]*PRIVATE KEY-----/m;

/**
 * Archive members that must never be published, by name or because they contain a private key.
 * @param {Uint8Array} archive
 */
export async function privateMembers(archive) {
  const found = [];
  for (const [path, file] of await new Bun.Archive(archive).files()) {
    if (PRIVATE_NAMES.test(path) || PRIVATE_KEY.test(Buffer.from(await file.arrayBuffer()).toString("latin1"))) found.push(path);
  }
  return found;
}

/** @param {string[]} args */
export async function runPackageSource(args) {
  const { output } = textOptions(args, ["output"], "package source [--output <file>]");
  const base = `quicfuscate-${releaseVersion()}-source`;
  // Only committed files are read, so local state cannot get in.
  const result = Bun.spawnSync(
    ["git", "archive", "--format=tar.gz", `--prefix=${base}/`, "HEAD", "--", ".", ":(exclude)archive", ":(exclude)config/local", ":(exclude)*qkeys.json"],
    { cwd: REPO_ROOT, stderr: "pipe" },
  );
  if (result.exitCode !== 0) throw new Error(`git archive failed: ${result.stderr}`);
  const found = await privateMembers(result.stdout);
  if (found.length > 0) throw new CheckFailure(found.map((path) => `private material in the source archive: ${path}`));
  const path = resolve(output ?? join(OUTPUT, "releases/source", `${base}-${timestamp()}.tar.gz`));
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, result.stdout, { flag: "wx" });
  console.log(path);
}

// ---- Wintun ----

const WINTUN = {
  version: "0.14.1",
  url: "https://www.wintun.net/builds/wintun-0.14.1.zip",
  archive_sha256: "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51",
  dll: "wintun/bin/amd64/wintun.dll",
  dll_sha256: "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
};

/**
 * Put the verified driver library into a directory and record its origin. A different file there is never replaced.
 * @param {Uint8Array} library
 * @param {string} directory
 * @param {string} evidence
 * @param {string} [sha256]
 */
export function placeWintun(library, directory, evidence, sha256 = WINTUN.dll_sha256) {
  verifySha256(library, sha256, "wintun.dll");
  const destination = join(directory, "wintun.dll");
  if (existsSync(destination)) verifySha256(readFileSync(destination), sha256, `existing ${destination}`);
  else {
    mkdirSync(directory, { recursive: true });
    writeFileSync(destination, library);
  }
  mkdirSync(dirname(evidence), { recursive: true });
  const { version, url, archive_sha256 } = WINTUN;
  writeFileSync(evidence, `${JSON.stringify({
    schema: "quicfuscate.wintun-provenance.v2", version, source_url: url, archive_sha256, dll_architecture: "amd64", dll_sha256: sha256, destination,
  }, null, 2)}\n`);
  return destination;
}

/** @param {string[]} args pairs of a destination directory and an evidence file */
export async function runProvisionWintun(args) {
  if (args.length === 0 || args.length % 2 !== 0 || args.some((arg) => arg.startsWith("-"))) {
    throw new UsageError("Usage: bun scripts/qf.js package wintun (<directory> <evidence.json>)...");
  }
  const response = await fetch(WINTUN.url);
  if (!response.ok) throw new Error(`cannot download Wintun: HTTP ${response.status}`);
  const archive = new Uint8Array(await response.arrayBuffer());
  verifySha256(archive, WINTUN.archive_sha256, "Wintun archive");
  const library = (await new Bun.Archive(archive).files(WINTUN.dll)).get(WINTUN.dll);
  if (!library) throw new Error(`the Wintun archive has no ${WINTUN.dll}`);
  const bytes = new Uint8Array(await library.arrayBuffer());
  for (let index = 0; index < args.length; index += 2) console.log(placeWintun(bytes, args[index], args[index + 1]));
}
