import { expect, test } from "bun:test";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { requireOwned, runBrowserTests, runClean, runDev } from "./dev.js";
import { UsageError } from "./errors.js";
import { temporaryDirectory } from "./product.js";

test("cleanup refuses the checkout itself and directories outside of it", () => {
  using directory = temporaryDirectory();
  const [root, shared] = ["checkout", "shared-target"].map((name) => join(directory.path, name));
  for (const path of [root, shared, join(root, "target")]) mkdirSync(path);
  for (const output of [shared, directory.path, root]) expect(() => requireOwned(root, [join(root, "target"), output])).toThrow("not owned by this checkout");
  expect(() => requireOwned(root, [join(root, "target")])).not.toThrow();
});

test("wrong arguments never start anything", async () => {
  await expect(runDev(["amdin"])).rejects.toThrow(UsageError);
  await expect(runBrowserTests([])).rejects.toThrow(UsageError);
  await expect(runBrowserTests(["toString"])).rejects.toThrow(UsageError);
  await expect(runClean(["all"])).rejects.toThrow(UsageError);
});
