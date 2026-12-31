import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, renameSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { temporaryDirectory } from "./product.js";
import { installTool, verifyProgram } from "./tools.js";

test("a cached program is checked before every use", () => {
  using directory = temporaryDirectory();
  const path = join(directory.path, "tool");
  const digest = createHash("sha256").update("good").digest("hex");
  expect(() => verifyProgram(path, digest, "tool")).toThrow("no regular file");
  writeFileSync(path, "good");
  verifyProgram(path, digest, "tool");
  writeFileSync(path, "evil");
  expect(() => verifyProgram(path, digest, "tool")).toThrow("checksum mismatch");
  if (process.platform === "win32") return;
  writeFileSync(path, "good");
  renameSync(path, `${path}-real`);
  symlinkSync(`${path}-real`, path);
  expect(() => verifyProgram(path, digest, "tool")).toThrow("no regular file");
});

test("a damaged cache stops the installation instead of running or replacing the program", async () => {
  using cache = temporaryDirectory();
  const saved = process.env.QF_CACHE;
  try {
    // The real one, already in the cache because the workflow check needs it too.
    const real = await installTool("actionlint");
    const [name] = readdirSync(join(real, "..")).filter((entry) => real.endsWith(entry));
    process.env.QF_CACHE = cache.path;
    mkdirSync(join(cache.path, "tools", name), { recursive: true });
    writeFileSync(join(cache.path, "tools", name, process.platform === "win32" ? "actionlint.exe" : "actionlint"), "broken");
    await expect(installTool("actionlint")).rejects.toThrow("checksum mismatch");
  } finally {
    if (saved === undefined) delete process.env.QF_CACHE;
    else process.env.QF_CACHE = saved;
  }
});
