import { expect, test } from "bun:test";
import { workflowProblem } from "./versions.js";

const good = "on: push\njobs:\n  a:\n    steps:\n      - run: x\n  b:\n    needs: [a]\n    uses: ./c.yml\n";

test("finds a workflow that GitHub would refuse", () => {
  expect(workflowProblem(good)).toBeNull();
  expect(workflowProblem(good.replace("  b:", "<<<<<<< HEAD\n  b:"))).toContain("not valid YAML");
  expect(workflowProblem(good.replace("[a]", "[gone]"))).toBe("job b needs the unknown job gone");
  expect(workflowProblem(good.replace("    steps:\n      - run: x\n", "    timeout-minutes: 5\n"))).toBe("job a has no steps");
  expect(workflowProblem("on: push\n")).toBe("has no jobs");
});
