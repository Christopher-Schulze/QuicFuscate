import { expect, test } from "bun:test";
import { remoteScript, runRemote } from "./remote.js";

test("keeps every remote path inside the owned directory", () => {
  const script = remoteScript(["test", "qf-fec", "receiver::tests"], false);
  expect(script).toContain('base="$HOME/quicfuscate-remote"');
  expect(script).toContain("scripts/qf.js test qf-fec receiver::tests");
  expect(script).not.toContain("sudo");
  expect(remoteScript(["bench", "fec"], false)).not.toContain("nice -n");
  // The build output must survive, everything else must match the sent files.
  expect(script).toContain('--delete --exclude=/target "$base/incoming/" "$base/source/"');
  expect(remoteScript(["test", "tunnel"], true)).toContain("sudo -n env");
});

test.each(["$(id)", "a;b", "a b", "`x`", "a|b", "'", "\n"])("rejects shell syntax in %p", (argument) => {
  expect(() => remoteScript(["test", argument], false)).toThrow("not allowed");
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
