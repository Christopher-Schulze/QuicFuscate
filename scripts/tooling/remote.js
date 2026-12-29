// Runs a tooling command on another machine over SSH, so Linux builds and tests do not load this one.
// Everything lives in one owned directory there, including the Rust toolchain and all caches.
import { UsageError, CheckFailure } from "./errors.js";
import { gitPaths, REPO_ROOT } from "./repo.js";

/** Relative to the remote home directory. The only path this module ever writes to or deletes. */
const REMOTE_DIRECTORY = "quicfuscate-remote";
const SAFE_ARGUMENT = /^[A-Za-z0-9_.:=/@-]+$/;

/** @param {string | undefined} host @returns {string} */
function remoteHost(host = process.env.QF_REMOTE) {
  if (!host || !/^[A-Za-z0-9_.@-]+$/.test(host) || host.startsWith("-")) {
    throw new UsageError("Set QF_REMOTE to the SSH host or alias of your own test machine");
  }
  return host;
}

/**
 * The remote shell script for one run. Arguments are restricted, so nothing needs quoting.
 * @param {string[]} args
 * @param {boolean} root
 */
export function remoteScript(args, root) {
  const unsafe = args.find((argument) => !SAFE_ARGUMENT.test(argument));
  if (unsafe !== undefined) throw new UsageError(`argument is not allowed for a remote run: ${unsafe}`);
  const environment = [
    'HOME="$HOME"', 'CARGO_HOME="$base/cargo"', 'RUSTUP_HOME="$base/rustup"', "RUSTUP_AUTO_INSTALL=1", 'QF_CACHE="$base/cache"', 'TMPDIR="$base/tmp"',
    'PATH="$HOME/.cargo/bin:$PATH"', "CARGO_BUILD_JOBS=1", "CARGO_INCREMENTAL=0",
  ].join(" ");
  return [
    "set -eu",
    `base="$HOME/${REMOTE_DIRECTORY}"`,
    'mkdir -p "$base/source" "$base/incoming" "$base/tmp"',
    // Two runs share this directory, so the second one waits, but never without an end.
    'exec 9>>"$base/lock"',
    'flock -w 600 9 || { echo "another remote run is still active after 600 s" >&2; exit 75; }',
    // Replace only files whose content changed. Cargo rebuilds by modification time, so touching every file
    // would compile the whole workspace again. The build output stays.
    'find "$base/incoming" -mindepth 1 -delete',
    'tar -xf - -C "$base/incoming"',
    'rsync -rlpc --delete --exclude=/target "$base/incoming/" "$base/source/"',
    'cd "$base/source"',
    // Only the inner runner knows when a build ends and full-speed measurement starts.
    `${root ? "sudo -n " : ""}env ${environment} "$(command -v bun)" scripts/qf.js ${args.join(" ")} </dev/null 9>&-`,
  ].join("\n");
}

/** Exactly what the next commit would contain, independent of unfinished work next to it. */
function stagedArchive() {
  const tree = Bun.spawnSync(["git", "write-tree"], { cwd: REPO_ROOT }).stdout.toString().trim();
  if (!/^[0-9a-f]{40,64}$/.test(tree)) throw new Error("cannot read the staged tree");
  return Bun.spawn(["git", "archive", "--format=tar", tree], { cwd: REPO_ROOT, stdout: "pipe" });
}

/** The working tree including unfinished work. @param {string[]} files */
function workingTreeArchive(files) {
  return Bun.spawn(["tar", "--no-xattrs", "-cf", "-", "-T", "-"], {
    cwd: REPO_ROOT, stdin: Buffer.from(files.join("\n")), stdout: "pipe", env: { ...process.env, COPYFILE_DISABLE: "1" },
  });
}

/** @param {string} host @param {string} script @param {ReturnType<typeof stagedArchive> | ReturnType<typeof workingTreeArchive> | null} archive */
async function runSsh(host, script, archive) {
  const child = Bun.spawn(["ssh", "-o", "BatchMode=yes", "-o", "ServerAliveInterval=30", host, script], {
    stdin: archive ? archive.stdout : "ignore", stdout: "inherit", stderr: "inherit",
  });
  const exitCode = await child.exited;
  if (archive && (await archive.exited) !== 0) throw new Error("cannot pack the working tree");
  if (exitCode !== 0) throw new CheckFailure([`remote run on ${host} exited with ${exitCode}`]);
}

/** @param {string[]} args */
export async function runRemote(args) {
  const host = remoteHost();
  if (args[0] === "clean" && args.length === 1) {
    const script = [
      "set -eu",
      `base="$HOME/${REMOTE_DIRECTORY}"`,
      'if [ -e "$base/lock" ]; then exec 9<"$base/lock"; flock -n 9 || { echo "a remote run is active" >&2; exit 75; }; fi',
      // Tests started as root leave root-owned files.
      '[ -e "$base" ] && { rm -rf "$base" 2>/dev/null || sudo -n rm -rf "$base"; }',
      '[ ! -e "$base" ]',
      "! pgrep -af quicfuscate-remote | grep -v pgrep",
      'ip netns list 2>/dev/null | grep -c "^qf" | grep -qx 0',
    ].join("\n");
    await runSsh(host, script, null);
    console.log(`PASS: ${host} has no files, processes or namespaces left`);
    return;
  }
  const command = [...args];
  /** @param {string} name */
  const option = (name) => command[0] === name && command.shift() !== undefined;
  const staged = option("--staged");
  const root = option("--root");
  if (command.length === 0) throw new UsageError("Usage: bun scripts/qf.js remote [--staged] [--root] <command...> | clean");
  if (staged) return runSsh(host, remoteScript(command, root), stagedArchive());
  const files = gitPaths(REPO_ROOT, ["ls-files", "--cached", "--others", "--exclude-standard"]);
  const deleted = new Set(gitPaths(REPO_ROOT, ["ls-files", "--deleted"]));
  await runSsh(host, remoteScript(command, root), workingTreeArchive(files.filter((path) => !deleted.has(path))));
}
