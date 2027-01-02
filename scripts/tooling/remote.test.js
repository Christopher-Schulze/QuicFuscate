import { expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { cleanupScript, remoteScript, runRemote, workspace } from "./remote.js";

const run = { token: "1".repeat(32) + "f".repeat(32), fresh: true };

test("keeps every remote path inside the owned directory", () => {
  const script = remoteScript(["test", "qf-fec", "receiver::tests"], false, run);
  expect(script).toContain('parent="$HOME/TESTING"');
  expect(script).toContain(`base="$parent/qf-${run.token.slice(0, 32)}"`);
  expect(script).toContain('mkdir -m 700 "$base" || conflict collision');
  expect(script).not.toContain("quicfuscate-remote");
  expect(script).toContain("scripts/qf.js test qf-fec receiver::tests");
  expect(script).not.toContain("sudo");
  expect(remoteScript(["bench", "fec"], false, run)).not.toContain("nice -n");
  // The build output must survive, everything else must match the sent files.
  expect(script).toContain('--delete --exclude=/target "$base/incoming/" "$base/source/"');
  const asRoot = remoteScript(["test", "tunnel"], true, run);
  expect(asRoot).toContain("sudo -n env");
  // Files of root would force a complete rebuild, so they return to the owner, also after a failure.
  expect(asRoot).toMatch(/\|\| status=\$\?\n[^]*-user root -exec chown [^\n]*\nexit "\$status"$/);
  expect(script).toMatch(/\|\| status=\$\?\n[^]*exit "\$status"$/);
  expect(script).not.toContain("chown");
  // The input outlives the transfer. When it ends, the caller is gone and the guard ends the run, as root if root runs it.
  for (const [text, runner] of [[script, 'bun -e'], [asRoot, 'sudo -n --preserve-env=QF_WORKSPACE,QF_KEEP']]) {
    expect(text.indexOf("exec 8<&0")).toBeGreaterThan(text.indexOf("tar -xf -"));
    expect(text).toMatch(/\{ cat <&8; QF_WORKSPACE=[^]*SIGKILL[^]*\} >\/dev\/null 2>&1 9>&- & guard=\$!/);
    expect(text.slice(text.indexOf("cat <&8"))).toContain(runner);
    expect(text).toContain('kill "$guard"');
  }
  expect(() => cleanupScript(run)).toThrow("invalid remote workspace");
  const cleanup = cleanupScript({ ...run, fresh: false });
  expect(cleanup).toContain(`owner="$base/.owner-${run.token.slice(32)}-$identity-$boot"`);
  expect(cleanup).toContain("flock -n 9 || conflict busy");
  expect(cleanup).not.toContain("mkdir ");
  expect(cleanup).not.toContain("quicfuscate-remote");
});

test("reuses only the same checkout, host and session until verified cleanup", () => {
  const cache = mkdtempSync(join(tmpdir(), "qf-receipt-"));
  const { QF_CACHE, QF_REMOTE_RUN } = process.env;
  try {
    process.env.QF_CACHE = cache;
    process.env.QF_REMOTE_RUN = "one";
    expect(() => workspace("host", true)).toThrow("no workspace receipt");
    const first = workspace("host", false);
    expect(first.fresh).toBe(true);
    const resumed = workspace("host", false);
    expect(resumed.fresh).toBe(false);
    expect(resumed.token).toBe(first.token);
    expect(workspace("other", false).token).not.toBe(first.token);
    process.env.QF_REMOTE_RUN = "two";
    const second = workspace("host", false);
    expect(second.token).not.toBe(first.token);
    process.env.QF_REMOTE_RUN = "one";
    workspace("host", true).release();
    expect(() => workspace("host", true)).toThrow("no workspace receipt");
    const replacement = workspace("host", false);
    expect(() => resumed.release()).toThrow("changed during cleanup");
    expect(workspace("host", true).token).toBe(replacement.token);
    process.env.QF_REMOTE_RUN = "two";
    expect(workspace("host", true).token).toBe(second.token);
  } finally {
    if (QF_CACHE === undefined) delete process.env.QF_CACHE;
    else process.env.QF_CACHE = QF_CACHE;
    if (QF_REMOTE_RUN === undefined) delete process.env.QF_REMOTE_RUN;
    else process.env.QF_REMOTE_RUN = QF_REMOTE_RUN;
    rmSync(cache, { recursive: true });
  }
});

test.each(["$(id)", "a;b", "a b", "`x`", "a|b", "'", "\n"])("rejects shell syntax in %p", (argument) => {
  expect(() => remoteScript(["test", argument], false, run)).toThrow("not allowed");
  expect(() => cleanupScript({ token: argument, fresh: false })).toThrow("invalid remote workspace");
});

test("needs an explicit host", () => {
  const previous = process.env.QF_REMOTE;
  delete process.env.QF_REMOTE;
  try {
    expect(runRemote(["test"])).rejects.toThrow("QF_REMOTE");
  } finally {
    if (previous !== undefined) process.env.QF_REMOTE = previous;
  }
});
