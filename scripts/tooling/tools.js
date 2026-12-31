// Installs the pinned third-party release tools as verified prebuilt binaries instead of compiling them.
import { createHash } from "node:crypto";
import { appendFileSync, chmodSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";
import { UsageError } from "./errors.js";
import { toolVersions } from "./versions.js";

/** SHA-256 of the release archive and of the program in it, per `<platform>-<arch>`, for exactly the version in config/tool-versions.env. */
const TOOLS = {
  "tauri-cli": {
    versionKey: "TAURI_CLI_VERSION",
    checkedVersion: "2.13.1",
    binary: "cargo-tauri",
    /** @param {string} v @param {string} file */
    url: (v, file) => `https://github.com/tauri-apps/tauri/releases/download/tauri-cli-v${v}/cargo-tauri-${file}`,
    files: {
      "darwin-arm64": ["aarch64-apple-darwin.zip", "226c0e0983c7f94df459997f673a8a118c63771b0175f6acf5a21b9307f2f468", "d2bf8b8bf570b8982fc83d537dcd1184a2c89dee05e9440c40d5cfc7633b6d4e"],
      "darwin-x64": ["x86_64-apple-darwin.zip", "e6e9fbb485e76150007e0977da7739195d1ff001b1eb9d0c59449871db4f9bc7", "8d5cc15806981c707ecc0db9bdcaa5d937b54316624568f14583b06ff0647d10"],
      "linux-arm64": ["aarch64-unknown-linux-gnu.tgz", "2b90893a29fee1ea98a45220aac18fea5cd3ad3e01250269292942cf86a4e115", "c35ab9344f14c88bafad82ced106224629cb64496ae88a6314aa1da5ada024e2"],
      "linux-x64": ["x86_64-unknown-linux-gnu.tgz", "a7ce5f42f83c7c6d943b64497969a36d496ca7a10f5be1c4e231e4c29684a245", "bca8975425a1629a6a0e2da6bf50526d097e9cedd1f9ecde7fc25d5cefb8eaef"],
      "win32-x64": ["x86_64-pc-windows-msvc.zip", "b4ecddd30c3150e0c9ca829a2b65d8c56e03adfb94bb9bb2437cafb2c0b32f3c", "3bd762172bea731a75b69a2a5607b3bb650c6993a799f612d1ef19a9d6ad0b03"],
    },
  },
  "cargo-deny": {
    versionKey: "CARGO_DENY_VERSION",
    checkedVersion: "0.19.0",
    binary: "cargo-deny",
    /** @param {string} v @param {string} file */
    url: (v, file) => `https://github.com/EmbarkStudios/cargo-deny/releases/download/${v}/cargo-deny-${file}`,
    files: {
      "darwin-arm64": ["0.19.0-aarch64-apple-darwin.tar.gz", "a22f2023c06f3eefd099a5d42dd828fd4fa74d1e1c167bd1dbc3cf59ad62ded0", "a486c7b4707713bab29563216ebd17c2cc1108349070b69e9d3ceacdb4970e62"],
      "darwin-x64": ["0.19.0-x86_64-apple-darwin.tar.gz", "c42163655413f7e872638cd8c4345a327b512ef0ab99109e9cced691b95af5fb", "ad6866d8bd242f066dac20845168c22bb1abffdcaac8fdbb35c29d957cb039a2"],
      "linux-arm64": ["0.19.0-aarch64-unknown-linux-musl.tar.gz", "2b3567a60b7491c159d1cef8b7d8479d1ad2a31e29ef49462634ad4552fcc77d", "eabd6cde3ad9f5bcb0c5683cb97cdddb94b93ae3fe4dd2418d2dbb553be4b575"],
      "linux-x64": ["0.19.0-x86_64-unknown-linux-musl.tar.gz", "0e8c2aa59128612c90d9e09c02204e912f29a5b8d9a64671b94608cbe09e064f", "06f9d1a0ba92b201bff1215b6dc24e669b212c151ecd52cae5d38aab73931d3c"],
      "win32-x64": ["0.19.0-x86_64-pc-windows-msvc.tar.gz", "413f0e2ce780d0d14ba8e9339f9fb033419a8a971ec7714faec518e4a664bdb0", "4eb0969bfd3b2d8240eac2976c5de70eb6006e8e436cda408e81fff837f4661c"],
    },
  },
  actionlint: {
    versionKey: "ACTIONLINT_VERSION",
    checkedVersion: "1.7.12",
    binary: "actionlint",
    /** @param {string} v @param {string} file */
    url: (v, file) => `https://github.com/rhysd/actionlint/releases/download/v${v}/actionlint_${v}_${file}`,
    files: {
      "darwin-arm64": ["darwin_arm64.tar.gz", "aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f", "8db11704dc296f096216db4db65d86cd7f0ebfdf4c38453a1da276b137b88388"],
      "darwin-x64": ["darwin_amd64.tar.gz", "5b44c3bc2255115c9b69e30efc0fecdf498fdb63c5d58e17084fd5f16324c644", "d1f7cee75ae2873609bd9567b4600bebc5315a5e733e73202987a44fafdd53b2"],
      "linux-arm64": ["linux_arm64.tar.gz", "325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6", "ac0323433c2853ec3fb978c611430c5b3dc5d43c58d1a1ec031b00ab572beb60"],
      "linux-x64": ["linux_amd64.tar.gz", "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8", "c872d6db8c6bf83a8eaa704fc93999f027d55dffbc63b8a6abdccb47df5f4cd4"],
      "win32-x64": ["windows_amd64.zip", "6e7241b51e6817ea6a047693d8e6fed13b31819c9a0dd6c5a726e1592d22f6e9", "54ca21be3de4c7cfa26914aa8b61bd76bf573ef3caac5f80d110558cdf241718"],
    },
  },
};

/** @typedef {keyof typeof TOOLS} ToolName */

/** Tools whose recorded checksums belong to another version than the pinned one. */
export function staleToolPins(versions = toolVersions()) {
  return Object.entries(TOOLS)
    .filter(([, tool]) => versions[tool.versionKey] !== tool.checkedVersion)
    .map(([name, tool]) => `${name}: checksums are for ${tool.checkedVersion}, config pins ${versions[tool.versionKey]}`);
}

/**
 * @param {Uint8Array} content
 * @param {string} expected
 * @param {string} name
 */
export function verifySha256(content, expected, name) {
  const actual = createHash("sha256").update(content).digest("hex");
  if (actual !== expected) throw new Error(`checksum mismatch for ${name}: expected ${expected}, got ${actual}`);
}

/** The cache is only trusted as far as its content, so this runs before every use. @param {string} path @param {string} expected @param {string} name */
export function verifyProgram(path, expected, name) {
  if (!lstatSync(path, { throwIfNoEntry: false })?.isFile()) throw new Error(`${name}: ${path} is no regular file. Delete its folder to install it again`);
  verifySha256(readFileSync(path), expected, `${name} at ${path}`);
}

/**
 * @param {ToolName} name
 * @returns {Promise<string>} directory that holds the verified executable
 */
export async function installTool(name) {
  const tool = TOOLS[name];
  const target = /** @type {keyof typeof tool.files} */ (`${process.platform}-${process.arch}`);
  if (!tool.files[target]) throw new Error(`${name} has no verified prebuilt binary for ${target}`);
  const [file, sha256, programSha256] = tool.files[target];
  const executable = process.platform === "win32" ? `${tool.binary}.exe` : tool.binary;
  const root = process.env.QF_CACHE ?? join(homedir(), ".cache", "quicfuscate");
  // The checksum is part of the path, so a changed pin can never pick up an older binary.
  const directory = join(root, "tools", `${name}-${tool.checkedVersion}-${sha256.slice(0, 12)}`);
  if (existsSync(directory)) {
    verifyProgram(join(directory, executable), programSha256, name);
    return directory;
  }

  const response = await fetch(tool.url(tool.checkedVersion, file));
  if (!response.ok) throw new Error(`cannot download ${name}: HTTP ${response.status}`);
  const archive = new Uint8Array(await response.arrayBuffer());
  verifySha256(archive, sha256, name);

  const staging = `${directory}.${process.pid}`;
  mkdirSync(staging, { recursive: true });
  try {
    const archivePath = join(staging, "archive");
    await Bun.write(archivePath, archive);
    // The system tar reads zip archives on macOS and Windows. Linux downloads are tarballs.
    const unpack = Bun.spawnSync(["tar", "-xf", "archive"], { cwd: staging, stderr: "pipe" });
    if (unpack.exitCode !== 0) throw new Error(`cannot unpack ${name}: ${unpack.stderr}`);
    rmSync(archivePath);
    const found = readdirSync(staging, { recursive: true, encoding: "utf8" })
      .map((path) => join(staging, path))
      .filter((path) => basename(path) === executable);
    if (found.length !== 1) throw new Error(`${name}: expected one ${executable} in the archive, found ${found.length}`);
    verifyProgram(found[0], programSha256, name);
    chmodSync(found[0], 0o755);
    if (dirname(found[0]) !== staging) renameSync(found[0], join(staging, executable));
    renameSync(staging, directory);
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
  return directory;
}

/** @param {string[]} args */
export async function runToolInstall(args) {
  const known = Object.keys(TOOLS);
  const unknown = args.filter((name) => !known.includes(name));
  if (args.length === 0 || unknown.length > 0) {
    throw new UsageError(`Usage: bun scripts/qf.js tool install <${known.join("|")}>...`);
  }
  const stale = staleToolPins();
  if (stale.length > 0) throw new Error(stale.join("\n"));
  for (const name of /** @type {ToolName[]} */ (args)) {
    const directory = await installTool(name);
    if (process.env.GITHUB_PATH) appendFileSync(process.env.GITHUB_PATH, `${directory}\n`);
    console.log(directory);
  }
}
