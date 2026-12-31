import { expect, test } from "bun:test";
import { cpuSeconds, median, orderOf, report } from "./tunnel-bench.js";

test("CPU time is read behind the process name", () => {
  const stat = `42 (a (b) c) S 1 42 42 0 -1 4194560 100 0 0 0 250 50 7 9 20 0 4 0 100`;
  expect(cpuSeconds(stat, 100)).toBe(3);
  expect(() => cpuSeconds("42 (gone)", 100)).toThrow("unreadable");
});

test("every arm goes first once before one does so again", () => {
  const names = ["a", "b", "c"];
  expect([0, 1, 2, 3].map((run) => orderOf(names, run).join(""))).toEqual(["abc", "bca", "cab", "abc"]);
});

test("the report shows medians, so one bad run changes nothing", () => {
  expect(median([9, 1, 2])).toBe(2);
  expect(median([4, 1, 2, 3])).toBe(2.5);
  const sample = { mbits: 100, client: 5, server: 6, median: 10, p99: 20 };
  const text = report({ "clean, off": [sample, sample, { ...sample, mbits: 1, client: 99 }] });
  expect(text.split("\n")[1].split(/\s+/)).toEqual(["clean,", "off", "100.0", "5.00", "6.00", "10.0", "20.0"]);
});
