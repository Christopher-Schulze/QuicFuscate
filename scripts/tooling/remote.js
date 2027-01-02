// Runs a tooling command on another machine over SSH, so Linux builds and tests do not load this one.
// Everything lives in one owned directory there, including the Rust toolchain and all caches.
import { createHash, randomBytes } from "node:crypto";
import { lstatSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { UsageError, CheckFailure } from "./errors.js";
import { gitPaths, REPO_ROOT } from "./repo.js";

const SAFE_ARGUMENT = /^[A-Za-z0-9_.:=/@-]+$/;
const RUN_TOKEN = /^[a-f0-9]{64}$/;

/** @typedef {{token: string, fresh: boolean}} Workspace */

/** A second checkout, host or explicitly named session cannot claim this run.
 * @param {string} host @param {boolean} clean
 */
export function workspace(host, clean) {
  const cache = join(process.env.QF_CACHE ?? join(homedir(), ".cache", "quicfuscate"), "remote");
  const key = JSON.stringify([REPO_ROOT, host, process.env.QF_REMOTE_RUN ?? ""]);
  const receipt = join(cache, createHash("sha256").update(key).digest("hex"));
  const previous = lstatSync(receipt, { throwIfNoEntry: false });
  if (previous && (!previous.isFile() || previous.nlink !== 1 || previous.size !== 64)) {
    throw new CheckFailure([`invalid remote workspace receipt: ${receipt}`]);
  }
  if (clean && !previous) throw new CheckFailure([`no workspace receipt for ${host} in this checkout`]);
  const token = previous ? readFileSync(receipt, "utf8") : randomBytes(32).toString("hex");
  if (!RUN_TOKEN.test(token)) throw new CheckFailure([`invalid remote workspace token: ${receipt}`]);
  if (!previous) {
    mkdirSync(cache, { recursive: true, mode: 0o700 });
    writeFileSync(receipt, token, { flag: "wx", mode: 0o600 });
  }
  return {
    token, fresh: !previous,
    release() {
      if (readFileSync(receipt, "utf8") !== token) throw new CheckFailure(["remote receipt changed during cleanup"]);
      unlinkSync(receipt);
    },
  };
}

/** Lock the directory itself. A replaced directory must fail even after waiting for the old lock.
 * @param {Workspace} run @param {boolean} clean
 */
function claim({ token, fresh }, clean) {
  if (!RUN_TOKEN.test(token) || (fresh && clean)) throw new UsageError("invalid remote workspace");
  return [
    "set -eu",
    "umask 077",
    'parent="$HOME/TESTING"',
    `base="$parent/qf-${token.slice(0, 32)}"`,
    'conflict() { printf "Remote workspace conflict: %s (%s)\\n" "$base" "$1" >&2; exit 75; }',
    ...(fresh ? ['mkdir -p "$parent"'] : []),
    '[ "$(realpath -e "$parent")" = "$parent" ] && [ -O "$parent" ] || conflict parent',
    ...(fresh ? ['mkdir -m 700 "$base" || conflict collision'] : []),
    '[ -d "$base" ] && [ ! -L "$base" ] || conflict directory',
    'exec 9<"$base"',
    clean ? 'flock -n 9 || conflict busy' : 'flock -w 600 9 || conflict timeout',
    'identity=$(stat -Lc "%d-%i-%u-%a" /proc/self/fd/9)',
    'verify() { [ "$(stat -c "%d-%i-%u-%a" "$base")" = "$identity" ] && [ -O "$base" ] && [ "${identity##*-}" = 700 ] || conflict identity; }',
    'verify',
    'read -r boot </proc/sys/kernel/random/boot_id',
    `owner="$base/.owner-${token.slice(32)}-$identity-$boot"`,
    ...(fresh ? ['mkdir "$owner"'] : []),
    '[ -d "$owner" ] && [ ! -L "$owner" ] && [ -O "$owner" ] || conflict owner',
    'for dir in source incoming tmp cache cargo rustup source/target; do [ ! -L "$base/$dir" ] || conflict "$dir"; done',
    'printf "Workspace %s (%s, boot %s)\\n" "$base" "$identity" "$boot" >&2',
    ...(fresh ? [] : [CHECK_CONSUMERS, 'verify']),
  ];
}

// One procfs pass before reusing or removing a workspace, including commands with relative paths.
const CHECK_CONSUMERS = `QF_WORKSPACE="$base" bun -e '
      import { readdirSync, readlinkSync, readFileSync } from "node:fs";
      const base = process.env.QF_WORKSPACE;
      for (const pid of readdirSync("/proc")) {
        if (!/^[0-9]+$/.test(pid)) continue;
        for (const name of ["cwd", "exe", "cmdline"]) {
          const entry = "/proc/" + pid + "/" + name;
          let value;
          try { value = name === "cmdline" ? readFileSync(entry, "utf8") : readlinkSync(entry); }
          catch (error) {
            if (["ENOENT", "EACCES", "EPERM"].includes(error.code)) continue;
            throw error;
          }
          if (value === base || value.includes(base + "/") || value.includes(base + "\\0")) {
            throw Error("workspace in use by PID " + pid);
          }
        }
      }' || conflict consumer`;

// Ends every process of this workspace, except for the shell that holds its lock. Nobody else may use the workspace.
const STOP_CONSUMERS = `QF_WORKSPACE="$base" QF_KEEP="$$" bun -e '
      import { readdirSync, readlinkSync, readFileSync } from "node:fs";
      const base = process.env.QF_WORKSPACE;
      const own = [process.env.QF_KEEP];
      const parentOf = (pid) => readFileSync("/proc/" + pid + "/stat", "utf8").split(") ").at(-1).split(" ")[1];
      for (let pid = String(process.pid); Number(pid) > 1; pid = parentOf(pid)) own.push(pid);
      const consumers = () => readdirSync("/proc").filter((pid) => /^[0-9]+$/.test(pid) && !own.includes(pid) && ["cwd", "exe", "cmdline"].some((name) => {
        try { return (name === "cmdline" ? readFileSync("/proc/" + pid + "/cmdline", "utf8") : readlinkSync("/proc/" + pid + "/" + name)).includes(base + "/"); }
        catch { return false; }
      }));
      for (const signal of ["SIGINT", "SIGTERM", "SIGKILL"]) {
        for (const pid of consumers()) try { process.kill(Number(pid), signal); } catch {}
        for (let waited = 0; waited < 5000 && consumers().length > 0; waited += 100) await Bun.sleep(100);
      }'`;

/** @param {Workspace} run */
export function cleanupScript(run) {
  return [
    ...claim(run, true),
    'namespaces=$(ip netns list)',
    'if printf "%s\\n" "$namespaces" | grep -q "^qf"; then conflict namespace; fi',
    'verify',
    // Root tests may have created private directories. Choose the removal mode before changing anything.
    'if [ -d "$owner/privileged" ]; then sudo -n rm -r --one-file-system -- "$base"; else rm -r --one-file-system -- "$base"; fi',
    '[ ! -e "$base" ] && [ ! -L "$base" ] || conflict residue',
  ].join("\n");
}

/** @param {string | undefined} host @returns {string} */
function remoteHost(host = process.env.QF_REMOTE) {
  if (!host || !/^[A-Za-z0-9_.@-]+$/.test(host) || host.startsWith("-")) {
    throw new UsageError("Set QF_REMOTE to the SSH host or alias of your own test machine");
  }
  return host;
}

/** @param {string[]} args */
function validateCommand(args) {
  const unsafe = args.find((argument) => !SAFE_ARGUMENT.test(argument));
  if (unsafe !== undefined) throw new UsageError(`argument is not allowed for a remote run: ${unsafe}`);
}

/**
 * The remote shell script for one run. Arguments are restricted, so nothing needs quoting.
 * @param {string[]} args
 * @param {boolean} root
 * @param {Workspace} run
 */
export function remoteScript(args, root, run) {
  validateCommand(args);
  const environment = [
    'HOME="$HOME"', 'CARGO_HOME="$base/cargo"', 'RUSTUP_HOME="$base/rustup"', "RUSTUP_AUTO_INSTALL=1", 'QF_CACHE="$base/cache"', 'TMPDIR="$base/tmp"',
    'PATH="$HOME/.cargo/bin:$PATH"', "CARGO_BUILD_JOBS=1",
  ].join(" ");
  return [
    ...claim(run, false),
    'mkdir -p "$base/source" "$base/incoming" "$base/tmp"',
    // Replace only files whose content changed. Cargo rebuilds by modification time, so touching every file
    // would compile the whole workspace again. The build output stays.
    'find "$base/incoming" -mindepth 1 -delete',
    'tar -xf - -C "$base/incoming"',
    "exec 8<&0",
    'rsync -rlpc --delete --exclude=/target "$base/incoming/" "$base/source/"',
    'cd "$base/source"',
    ...(root ? ['mkdir -p "$owner/privileged"'] : []),
    // Only the inner runner knows when a build ends and full-speed measurement starts.
    `${root ? "sudo -n " : ""}env ${environment} "$(command -v bun)" scripts/qf.js ${args.join(" ")} </dev/null 8<&- 9>&- & runner=$!`,
    // The caller keeps this input open. Its end means that the caller is gone, and then nobody needs the run any more.
    `{ cat <&8; ${root ? STOP_CONSUMERS.replace(" bun -e", ' sudo -n --preserve-env=QF_WORKSPACE,QF_KEEP "$(command -v bun)" -e') : STOP_CONSUMERS}; } >/dev/null 2>&1 9>&- & guard=$!`,
    'status=0; wait "$runner" || status=$?',
    'kill "$guard" 2>/dev/null || true',
    // What root built belongs to the owner again, so the next run of either kind continues from it.
    ...(root ? ['verify', 'sudo -n find "$base" -xdev -user root -exec chown -h "$(id -u):$(id -g)" {} +'] : []),
    'exit "$status"',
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
  const child = Bun.spawn(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=30", host, script], {
    stdin: archive ? "pipe" : "ignore", stdout: "inherit", stderr: "inherit",
  });
  if (archive && child.stdin) {
    // Stays open until the run is over, also if this process is killed: then it closes, and the host ends the run.
    try {
      for await (const chunk of archive.stdout) {
        child.stdin.write(chunk);
        await child.stdin.flush();
      }
    } catch (error) {
      // The host refused the workspace. Its exit code tells it.
      if (/** @type {NodeJS.ErrnoException} */ (error).code !== "EPIPE") throw error;
    }
  }
  const exitCode = await child.exited;
  if (archive && (await archive.exited) !== 0) throw new Error("cannot pack the working tree");
  if (exitCode !== 0) throw new CheckFailure([`remote run on ${host} exited with ${exitCode}`]);
}

/** @param {string[]} args */
export async function runRemote(args) {
  const host = remoteHost();
  if (args[0] === "clean" && args.length === 1) {
    const run = workspace(host, true);
    await runSsh(host, cleanupScript(run), null);
    run.release();
    console.log(`PASS: removed the verified workspace on ${host}`);
    return;
  }
  const command = [...args];
  /** @param {string} name */
  const option = (name) => command[0] === name && command.shift() !== undefined;
  const staged = option("--staged");
  const root = option("--root");
  if (command.length === 0) throw new UsageError("Usage: bun scripts/qf.js remote [--staged] [--root] <command...> | clean");
  validateCommand(command);
  if (staged) return runSsh(host, remoteScript(command, root, workspace(host, false)), stagedArchive());
  const files = gitPaths(REPO_ROOT, ["ls-files", "--cached", "--others", "--exclude-standard"]);
  const deleted = new Set(gitPaths(REPO_ROOT, ["ls-files", "--deleted"]));
  await runSsh(host, remoteScript(command, root, workspace(host, false)), workingTreeArchive(files.filter((path) => !deleted.has(path))));
}
