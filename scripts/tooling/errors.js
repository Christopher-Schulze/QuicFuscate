/** A check ran and found problems. Exit code 1. */
export class CheckFailure extends Error {
  /** @param {string[]} problems */
  constructor(problems) {
    super(problems.join("\n"));
    this.problems = problems;
  }
}

/** The command line itself is wrong. Exit code 2. */
export class UsageError extends Error {}

/**
 * Reject arguments for commands that take none, so a typo never looks like a pass.
 * @param {string[]} args
 */
export function expectNoArguments(args) {
  if (args.length > 0) throw new UsageError(`unexpected argument: ${args[0]}`);
}
