#!/usr/bin/env bun
// Single entry point for all portable developer tooling. Run `bun scripts/qf.js help`.
import { CheckFailure, UsageError } from "./tooling/errors.js";

/**
 * @typedef {object} Command
 * @property {string} summary
 * @property {(args: string[]) => Promise<void>} run
 */

/** @type {Record<string, Command>} */
const COMMANDS = {
  "check register": {
    summary: "Validate the private TODO register (skipped in a public clone without it)",
    run: async (args) => (await import("./tooling/register.js")).runRegisterCheck(args),
  },
  "check docs": {
    summary: "Validate links, anchors, TODO status claims and the supported version in the public docs",
    run: async (args) => (await import("./tooling/docs-truth.js")).runDocsCheck(args),
  },
  "check paths": {
    summary: "Require a known owner class for every tracked, ignored and untracked path",
    run: async (args) => (await import("./tooling/path-scope.js")).runPathCheck(args),
  },
  "check types": {
    summary: "Type-check the tooling with strict JSDoc types, without node_modules",
    run: async (args) => (await import("./tooling/types.js")).runTypeCheck(args),
  },
};

function helpText() {
  const width = Math.max(...Object.keys(COMMANDS).map((name) => name.length));
  const rows = Object.entries(COMMANDS).map(([name, { summary }]) => `  ${name.padEnd(width)}  ${summary}`);
  return ["Usage: bun scripts/qf.js <command> [options]", "", "Commands:", ...rows].join("\n");
}

/** @param {string[]} argv */
async function main(argv) {
  if (argv.length === 0 || ["help", "-h", "--help"].includes(argv[0])) {
    console.log(helpText());
    return;
  }
  for (const words of [2, 1]) {
    const command = COMMANDS[argv.slice(0, words).join(" ")];
    if (command) return command.run(argv.slice(words));
  }
  throw new UsageError(`unknown command: ${argv.slice(0, 2).join(" ")}\n\n${helpText()}`);
}

try {
  await main(process.argv.slice(2));
} catch (error) {
  if (error instanceof CheckFailure) {
    for (const problem of error.problems) console.error(`FAIL: ${problem}`);
    process.exitCode = 1;
  } else if (error instanceof UsageError) {
    console.error(error.message);
    process.exitCode = 2;
  } else {
    throw error;
  }
}
