// Both interfaces built and tested in the browser, the same way locally and on the hosted runner.
import { runBrowserTests } from "./dev.js";
import { UsageError } from "./errors.js";
import { buildInterface, INTERFACES } from "./ui-build.js";

/** @param {string[]} args */
export async function runFrontendTests(args) {
  const [mode] = args;
  if (args.length > 1 || (mode && mode !== "release")) throw new UsageError("Usage: bun scripts/qf.js test frontend [release]");
  for (const app of INTERFACES) await runBrowserTests([app, `--build=${await buildInterface(app, { release: mode === "release" })}`]);
}
