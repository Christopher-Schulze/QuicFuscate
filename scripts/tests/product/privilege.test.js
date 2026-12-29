// Privilege diagnostics, the start order around memory locking and the irreversible privilege drop.
import { expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { executable, refusedServer, runProduct, temporaryDirectory, writeTlsIdentity } from "../../tooling/product.js";

const LINUX = process.platform === "linux";
const ROOT = process.getuid?.() === 0;

test("capability diagnostics print clean JSON and report each unknown account", async () => {
  using directory = temporaryDirectory();
  const missing = `quicfuscate-missing-${process.pid}`;
  // Both streams are captured together, so any extra line breaks the parser.
  const { code, output } = await runProduct(directory.path, ["quicfuscate", "capabilities", "--json", "--user", missing, "--group", missing, "--tun"], { RUST_LOG: undefined });
  expect(code).toBe(0);
  expect(JSON.parse(output)).toMatchObject({ target_user_exists: false, target_group_exists: false, target_error: expect.stringContaining("not found") });
});

test.skipIf(LINUX && ROOT)("a required memory lock fails before the TLS identity is read (root can lock on Linux)", async () => {
  using directory = temporaryDirectory();
  writeTlsIdentity(directory.path);
  rmSync(join(directory.path, "server.key"));
  /** @param {boolean} required */
  const start = (required) => refusedServer(directory.path, {
    // Some hosts let users lock enough memory for a small server.
    ...(LINUX ? { lockedKiB: 64 } : {}),
    config: `[engine]\nmode = "server"\n\n[security]\nlock_memory = ${required}\nmemory_lock_failure_policy = "fail-closed"\n`,
  });
  const identityFailure = await start(false);
  expect(identityFailure).not.toContain("memory-lock startup failed");
  expect(identityFailure).toContain("Failed to load server key");
  const lockFailure = await start(true);
  expect(lockFailure).toContain("server memory-lock startup failed");
  expect(lockFailure).not.toContain("server.key");
}, 60_000);

const elevation = LINUX && !ROOT ? ["sudo", "-n", "--"] : [];
const canElevate = LINUX && (ROOT || (Bun.which("sudo") !== null && Bun.spawnSync(["sudo", "-n", "true"]).exitCode === 0));

// QF_REQUIRE_ROOT turns the skip into a failure on hosts that must deliver this proof.
test.skipIf(!canElevate && !process.env.QF_REQUIRE_ROOT).each([["standard", []], ["tokio", ["--tokio-threads", "8"]]])(
  "root is given up for good in every %s thread (needs root on Linux)",
  (mode, args) => {
    expect(LINUX).toBe(true);
    /** @param {string} flag */
    const account = (flag) => Number(Bun.spawnSync(["id", flag, "nobody"]).stdout.toString().trim());
    const [uid, gid] = [account("-u"), account("-g")];
    expect(uid).toBeGreaterThan(0);
    const result = Bun.spawnSync([...elevation, executable("qf-privilege-probe"), String(uid), String(gid), ...args]);
    expect(result.stderr.toString()).toContain(`PRIVILEGE_PROBE_STATE mode=${mode} threads_verified=`);
    expect(result.exitCode).toBe(0); // the probe itself fails when root can be regained
    expect(JSON.parse(result.stdout.toString())).toMatchObject({
      real_uid: uid, effective_uid: uid, saved_uid: uid, real_gid: gid, effective_gid: gid, saved_gid: gid, supplementary_groups: [],
      effective_capabilities: 0, permitted_capabilities: 0, inheritable_capabilities: 0, ambient_capabilities: 0, no_new_privileges: true,
    });
  },
);
