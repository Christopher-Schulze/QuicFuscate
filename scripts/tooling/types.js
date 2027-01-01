// Strict type check for the plain JavaScript tooling. Declarations live in one versioned user cache,
// so the checkout never gets a node_modules directory.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { CheckFailure, expectNoArguments } from "./errors.js";
import { runHeavy, SMALL_FREE_BYTES } from "./heavy.js";
import { REPO_ROOT } from "./repo.js";

/** Exact declaration packages. The Bun version must match the one that runs the tooling in CI. */
const PACKAGES = [
  {
    name: "bun-types",
    url: "https://registry.npmjs.org/bun-types/-/bun-types-1.5.0.tgz",
    integrity: "sha512-HRxf3tNMrtEtkN0nxmBQYyMGxXufB67mFDxuDqxjvBsPsl7w1sdegPZbB7m8I57YhK+wMCNQt3yaKI4NFATr6w==",
  },
  {
    // Placed as `node` because type roots are looked up by plain directory name.
    name: "node",
    url: "https://registry.npmjs.org/@types/node/-/node-26.6.12.tgz",
    integrity: "sha512-h66s0eBOU3ft10iH445vz5xkINr7pxStqYUwrKDsTPlSFX8cpr95NvPL7//EXRZSWHAS5lhQMp+sRWO5a3teXg==",
  },
  {
    // The version the browser tests use, see bun.lock.
    name: "playwright-core",
    url: "https://registry.npmjs.org/playwright-core/-/playwright-core-1.58.2.tgz",
    integrity: "sha512-yZkEtftgwS8CsfYo7nm0KE8jsvm6i/PTgVtB8DL726wNf6H2IMsDuxCpJj59KDaxCtSnrWan2AeDqM7JBaultg==",
  },
  {
    name: "undici-types",
    url: "https://registry.npmjs.org/undici-types/-/undici-types-8.9.0.tgz",
    integrity: "sha512-KTDyRTYX8sWmKXAikPHHSyc63CRPETMctyjKFupcC6OBLXT3xsN0e9aF7m+mIXutFWpUXuedtowG7iLOzp0kQg==",
  },
];

const cacheKey = createHash("sha256").update(JSON.stringify(PACKAGES)).digest("hex").slice(0, 16);
const cacheRoot = join(process.env.QF_CACHE ?? join(homedir(), ".cache", "quicfuscate"), "types", cacheKey);

/** Publish only complete, immutable cache entries, including when two checkouts start cold.
 * @param {string} destination @param {(staging: string) => Promise<void>} populate
 */
async function provision(destination, populate) {
  if (existsSync(destination)) return;
  mkdirSync(dirname(destination), { recursive: true });
  const staging = mkdtempSync(`${destination}.`);
  try {
    await populate(staging);
    try {
      renameSync(staging, destination);
      return;
    } catch (error) {
      if (!existsSync(destination)) throw error;
    }
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
}

/** @param {string[]} args */
export async function runTypeCheck(args) {
  expectNoArguments(args);
  await provision(cacheRoot, async (staging) => {
    for (const { name, url, integrity } of PACKAGES) {
      const response = await fetch(url);
      if (!response.ok) throw new Error(`cannot download ${name}: HTTP ${response.status}`);
      const archive = await response.arrayBuffer();
      const actual = `sha512-${createHash("sha512").update(new Uint8Array(archive)).digest("base64")}`;
      if (actual !== integrity) throw new Error(`integrity mismatch for ${name}: ${actual}`);
      for (const [path, file] of await new Bun.Archive(archive).files()) {
        // npm archives have one top-level folder whose name varies between packages.
        const relative = path.slice(path.indexOf("/") + 1);
        if (!/\.(?:d\.[mc]?ts|json)$/.test(relative) || relative.split("/").includes("..")) continue;
        await Bun.write(join(staging, name, relative), file);
      }
    }
  });
  const contents = JSON.stringify({
    compilerOptions: {
      allowJs: true, checkJs: true, noEmit: true, strict: true, noUnusedLocals: true, noUnusedParameters: true,
      noImplicitReturns: true, skipLibCheck: true, target: "ESNext", module: "Preserve", lib: ["ESNext"],
      typeRoots: [cacheRoot], types: ["bun-types", "node"],
      paths: { "undici-types": [join(cacheRoot, "undici-types/index.d.ts")], "playwright-core": [join(cacheRoot, "playwright-core/index.d.ts")] },
    },
    include: [join(REPO_ROOT, "scripts/qf.js"), join(REPO_ROOT, "scripts/tooling/**/*.js"), join(REPO_ROOT, "scripts/tests/product/**/*.js"), join(REPO_ROOT, "scripts/tests/frontend/parity/**/*.js"), join(REPO_ROOT, "scripts/tests/tunnel/**/*.js")],
  });
  const directory = join(cacheRoot, createHash("sha256").update(contents).digest("hex").slice(0, 16));
  const config = join(directory, "tsconfig.json");
  await provision(directory, async (staging) => {
    writeFileSync(join(staging, "tsconfig.json"), contents, { flag: "wx" });
  });
  if (readFileSync(config, "utf8") !== contents) throw new CheckFailure([`invalid type check configuration: ${config}`]);
  await runHeavy([process.execPath, "check", "--no-script", "--threads=1", "--no-pretty", "-p", config], { space: SMALL_FREE_BYTES });
  console.log("PASS: types");
}
