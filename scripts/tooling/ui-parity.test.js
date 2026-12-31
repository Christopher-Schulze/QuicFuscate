import { expect, test } from "bun:test";
import { changedLines } from "./ui-parity.js";

test("a comparison names lines that are missing, new or repeated", () => {
  expect(changedLines(["a", "b"], ["a", "b"])).toEqual([]);
  expect(changedLines(["a", "b"], ["b", "c"])).toEqual(["- a", "+ c"]);
  expect(changedLines(["a"], ["a", "a"])).toEqual(["+ a"]);
});
