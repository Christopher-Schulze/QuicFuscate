import { defineConfig, devices } from "@playwright/test";

// `bun scripts/qf.js e2e` serves the interface under test and names both here.
const { QF_UI_TESTS: tests, QF_UI_ORIGIN: origin } = process.env;
if (!tests || !origin) throw new Error("start the browser tests with: bun scripts/qf.js e2e <admin|desktop>");
const isCI = !!process.env.CI;

export default defineConfig({
  testDir: `./${tests}/e2e`,
  testMatch: "**/*.pw.ts",
  outputDir: `../../out/browser-tests/${tests}`,
  // The screenshot baselines are from macOS and cannot match the hosted Linux runner. Everything else runs there.
  grepInvert: isCI ? /screenshot$/ : undefined,
  fullyParallel: false,
  forbidOnly: isCI,
  retries: isCI ? 2 : 0,
  timeout: isCI ? 60_000 : 30_000,
  workers: 1,
  reporter: process.env.PW_HTML === "1" ? [["html", { open: "never" }]] : [["list"]],
  use: {
    baseURL: origin,
    channel: "chromium",
    // Every test loads the interface anew. Compiling it a second time for speed never pays off within a second.
    launchOptions: { args: ["--js-flags=--liftoff-only"] },
    trace: "on-first-retry",
    screenshot: "only-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
