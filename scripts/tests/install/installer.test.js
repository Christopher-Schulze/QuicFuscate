// The Linux installer on a machine that is thrown away afterwards: refusals that change nothing, install, update, return to
// the previous version, a taken port and complete removal. Start it with `test installer`.
import { afterAll, beforeAll, expect, test } from "bun:test";
import { createSocket } from "node:dgram";
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { requireOldSystems } from "../../tooling/package.js";
import { waitFor, writeTlsIdentity } from "../../tooling/product.js";
import { REPO_ROOT } from "../../tooling/repo.js";

const INSTALLER = join(REPO_ROOT, "scripts/install/install-server-linux.sh");
const BINARY = process.env.QF_BINARY ?? join(REPO_ROOT, "target/release/quicfuscate");
const SERVICE = "quicfuscate.service";
/** The service has a private /tmp, so its files live elsewhere. */
const FILES = "/etc/qf-test";
const [CERT, KEY, WEB] = [`${FILES}/server.crt`, `${FILES}/server.key`, `${FILES}/web`];
/** Everything that an installation leaves on a host. */
const PROGRAM = ["/usr/local/bin/quicfuscate", "/usr/share/quicfuscate", "/etc/systemd/system/quicfuscate.service"];
const DATA = ["/etc/quicfuscate", "/var/lib/quicfuscate", "/var/log/quicfuscate"];

/** @param {string[]} command */
function run(command) {
  const { exitCode, stdout, stderr } = Bun.spawnSync(command, { stdout: "pipe", stderr: "pipe" });
  return { code: exitCode, output: `${stdout}${stderr}` };
}
/** @param {string[]} command */
function succeed(command) {
  const { code, output } = run(command);
  if (code !== 0) throw new Error(`${command.join(" ")} ended with ${code}:\n${output}`);
  return output.trim();
}
/** @param {string[]} [more] @param {string} [binary] */
const installation = (more = [], binary = BINARY) => ["bash", INSTALLER, "--binary", binary, "--cert", CERT, "--key", KEY, "--assets", WEB, ...more];
/** The commands of the documentation, so that they stay true. */
function documentedRemoval() {
  const section = /#### Remove the Server\n[\s\S]*?```bash\n([\s\S]*?)```/.exec(readFileSync(join(REPO_ROOT, "docs/DOCUMENTATION.md"), "utf8"))?.[1];
  if (!section) throw new Error("the documentation does not say how to remove the server");
  return section;
}
/** @param {string} name @param {string} content an executable file */
function program(name, content) {
  writeFileSync(join(FILES, name), content);
  chmodSync(join(FILES, name), 0o755);
  return join(FILES, name);
}
const present = () => [...PROGRAM, ...DATA].filter((path) => existsSync(path));
const pid = () => succeed(["systemctl", "show", "-p", "MainPID", "--value", SERVICE]);
const settings = () => succeed(["sha256sum", "/etc/quicfuscate/quicfuscate.toml", "/etc/quicfuscate/quicfuscate.env", "/etc/quicfuscate/qkey-registry.key"]);
const tunnels = () => succeed(["ip", "-o", "link", "show", "type", "tun"]);

beforeAll(() => {
  if (process.env.QF_DISPOSABLE_HOST !== "1") throw new Error("this test installs a system service: only on a machine that is thrown away, with QF_DISPOSABLE_HOST=1");
  expect(present()).toEqual([]);
  mkdirSync(WEB, { recursive: true });
  writeTlsIdentity(FILES);
  writeFileSync(join(WEB, "index.html"), "<!doctype html><title>test</title>");
});
afterAll(() => {
  if (process.env.QF_DISPOSABLE_HOST === "1") rmSync(FILES, { recursive: true, force: true });
});

test("a host that cannot run the server gets the reason and stays as it was", () => {
  const foreign = program("foreign", "no program");
  // What the loader says on a system with an older library.
  const tooNew = program("too-new", "#!/bin/sh\necho \"$0: /lib/x86_64-linux-gnu/libc.so.6: version \\`GLIBC_9.99' not found (required by $0)\" >&2\nexit 1\n");
  /** @type {[command: string[], reason: string][]} */
  const refusals = [
    // This user may not read the checkout.
    [["sudo", "-u", "nobody", "bash", program("installer.sh", readFileSync(INSTALLER, "utf8"))], "must run as root"],
    [["bash", INSTALLER, "--binary", BINARY, "--assets", WEB], "--cert and --key are required"],
    [installation(["--cert", `${FILES}/missing.crt`]), "cert not found"],
    [installation(["--assets", `${FILES}/missing`]), "admin web assets missing"],
    [installation([], `${FILES}/missing`), "binary not found"],
    [installation([], foreign), "use the bundle for this CPU"],
    [installation([], tooNew), "this system is too old for the program"],
    [installation(["--unknown"]), "unknown argument"],
    // A container without the device: /dev/net is empty for this one command.
    [["unshare", "--mount", "bash", "-c", 'mount -t tmpfs none /dev/net && exec "$@"', "bash", ...installation()], "this host has no TUN device"],
  ];
  for (const [command, reason] of refusals) {
    const { code, output } = run(command);
    expect(output).toContain(reason);
    expect(code).not.toBe(0);
    expect(present()).toEqual([]);
    expect(run(["id", "quicfuscate"]).code).not.toBe(0);
  }
});

test("an installed server provides the tunnel and keeps its secrets private", async () => {
  const output = succeed(installation(["--public-address", "vpn.example.org"]));
  expect(output).toContain("quicfuscate.service is active");
  // The device reports its state as UNKNOWN, so its address is the proof.
  await waitFor("the tunnel address", async () => /(?:\d+\.){3}\d+/.test(succeed(["ip", "-br", "addr", "show", "type", "tun"])), { timeout: 5_000 });
  expect(readFileSync("/proc/sys/net/ipv4/ip_forward", "utf8").trim()).toBe("1");
  const credentials = readFileSync("/etc/quicfuscate/admin-credentials", "utf8");
  const password = /^password=(.+)$/m.exec(credentials)?.[1] ?? "";
  expect(password.length).toBeGreaterThanOrEqual(24);
  expect(output).not.toContain(password);
  expect(succeed(["journalctl", "-u", SERVICE, "--no-pager"])).not.toContain(password);
  /** @param {string} path */
  const mode = (path) => (statSync(path).mode & 0o777).toString(8);
  expect([mode("/etc/quicfuscate/admin-credentials"), mode("/etc/quicfuscate/quicfuscate.env"), mode("/etc/quicfuscate/qkey-registry.key")]).toEqual(["600", "640", "640"]);
  expect((await fetch("http://127.0.0.1:9000/")).ok).toBe(true);
  expect(readFileSync("/usr/local/bin/quicfuscate").equals(readFileSync(BINARY))).toBe(true);
  expect(() => requireOldSystems(readFileSync(BINARY))).not.toThrow();
});

test("a second run is an update, and a version that does not start is taken back", () => {
  const [before, kept] = [pid(), settings()];
  succeed(installation());
  expect(pid()).not.toBe(before);
  expect(settings()).toBe(kept);
  const broken = run(installation([], program("broken", '#!/bin/sh\n[ "$1" = --version ]\n')));
  expect(broken.code).not.toBe(0);
  expect(broken.output).toContain("the previous version runs again");
  succeed(["systemctl", "is-active", SERVICE]);
  expect(readFileSync("/usr/local/bin/quicfuscate").equals(readFileSync(BINARY))).toBe(true);
  const running = pid();
  expect(run(installation([], join(FILES, "foreign"))).code).not.toBe(0);
  expect([pid(), settings()]).toEqual([running, kept]);
});

test("a stopped server leaves no device, and removing it leaves nothing", () => {
  succeed(["systemctl", "disable", "--now", SERVICE]);
  expect(tunnels()).toBe("");
  succeed(["bash", "-euc", documentedRemoval()]);
  expect(present()).toEqual([]);
  expect(run(["id", "quicfuscate"]).code).not.toBe(0);
  expect(run(["systemctl", "cat", SERVICE]).code).not.toBe(0);
});

test("a taken port is named, and the host is clean after the removal", async () => {
  const socket = createSocket("udp4");
  await new Promise((done) => { socket.bind(4433, "0.0.0.0", () => done(undefined)); });
  try {
    const { code, output } = run(installation(["--public-address", "vpn.example.org"]));
    expect(code).not.toBe(0);
    expect(output).toContain("failed to start");
    expect(output).toMatch(/address (?:is )?already in use/i);
    expect(tunnels()).toBe("");
  } finally {
    socket.close();
  }
  succeed(["bash", "-euc", documentedRemoval()]);
  expect(present()).toEqual([]);
});
