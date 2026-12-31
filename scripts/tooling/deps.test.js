import { expect, test } from "bun:test";
import { isDependencyInput } from "./deps.js";

test("every lockfile and the policy trigger the dependency check, nothing else does", () => {
  const inputs = ["Cargo.lock", "apps/tauri/src-tauri/Cargo.lock", "scripts/tests/fuzz/Cargo.lock", "bun.lock", "deny.toml"];
  expect(inputs.filter(isDependencyInput)).toEqual(inputs);
  expect(["Cargo.toml", "docs/Cargo.lock.md", "src/lock.rs", "xCargo.lock"].filter(isDependencyInput)).toEqual([]);
});
