import { afterAll, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { collectProfiles, developerFeatures, runPgoBuild } from "./pgo.js";

const scratch = mkdtempSync(join(tmpdir(), "qf-pgo-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

/** @param {string} id @param {string[]} features */
const artifact = (id, features) => ({ reason: "compiler-artifact", package_id: id, features });
const FEC = "path+file:///repo/crates/qf-fec#0.1.0";
const PRODUCT = "path+file:///repo#quicfuscate@0.6.1";

test("training without enough non-empty profiles fails", () => {
  expect(() => collectProfiles(scratch, 1)).toThrow("0 usable profiles");
  writeFileSync(join(scratch, "1-a.profraw"), "");
  writeFileSync(join(scratch, "notes.txt"), "x");
  expect(() => collectProfiles(scratch, 1)).toThrow("0 usable profiles");
  writeFileSync(join(scratch, "2-a.profraw"), "data");
  expect(collectProfiles(scratch, 1)).toEqual([join(scratch, "2-a.profraw")]);
  expect(() => collectProfiles(scratch, 2)).toThrow("expected at least 2");
});

test("finds developer features in the final build", () => {
  expect(developerFeatures([artifact(FEC, ["benches"]), artifact(PRODUCT, ["client"]), artifact(PRODUCT, ["benches"])])).toEqual(["qf-fec: benches", "quicfuscate: benches"]);
  expect(developerFeatures([artifact(FEC, []), artifact(PRODUCT, ["client", "server"]), { reason: "build-finished" }])).toEqual([]);
});

test("rejects unknown options before any work", async () => {
  await expect(runPgoBuild(["--dataplane"])).rejects.toThrow("Usage:");
});
