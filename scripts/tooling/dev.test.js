import { expect, test } from "bun:test";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { cleanupStages, runBrowserTests, runClean, runDev } from "./dev.js";
import { UsageError } from "./errors.js";
import { temporaryDirectory } from "./product.js";

test("cleanup goes from release output over other targets to everything", () => {
  using directory = temporaryDirectory();
  const target = join(directory.path, "target");
  for (const name of ["debug", "release", "wasm32-unknown-unknown/debug", "aarch64-apple-darwin/release"]) mkdirSync(join(target, name), { recursive: true });
  const [release, others, everything, ...rest] = cleanupStages(directory.path, [target]);
  expect(release).toEqual([join(target, "release")]);
  expect(others.sort()).toEqual([join(target, "aarch64-apple-darwin"), join(target, "wasm32-unknown-unknown")]);
  expect(everything).toEqual([target]);
  expect(rest).toEqual([]);
  expect(cleanupStages(directory.path, [])).toEqual([]);
});

test("cleanup refuses the checkout itself and directories outside of it", () => {
  using directory = temporaryDirectory();
  const [root, shared] = ["checkout", "shared-target"].map((name) => join(directory.path, name));
  for (const path of [root, shared, join(root, "target")]) mkdirSync(path);
  for (const output of [shared, directory.path, root]) expect(() => cleanupStages(root, [join(root, "target"), output])).toThrow("not owned by this checkout");
});

test("wrong arguments never start anything", async () => {
  await expect(runDev(["amdin"])).rejects.toThrow(UsageError);
  await expect(runBrowserTests([])).rejects.toThrow(UsageError);
  await expect(runBrowserTests(["toString"])).rejects.toThrow(UsageError);
  await expect(runClean(["all"])).rejects.toThrow(UsageError);
});
