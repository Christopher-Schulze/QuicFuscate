import { expect, test } from "bun:test";
import { requireFreeSpace } from "./heavy.js";

test("stops below the free space limit", () => {
  expect(() => requireFreeSpace(1)).not.toThrow();
  expect(() => requireFreeSpace(Number.MAX_SAFE_INTEGER)).toThrow("GB free");
});
