// Compares two builds of an interface: the same states, the same pixels, the same accessible content and the same focus.
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { inflateSync } from "node:zlib";
import { CheckFailure, UsageError } from "./errors.js";
import { REPO_ROOT } from "./repo.js";
import { describe, finishAnimations, prepare, prepareAdmin } from "../tests/frontend/parity/page.js";

const USAGE = "Usage: bun scripts/qf.js parity capture <desktop | admin> <build directory> <output directory> [case...] | parity compare <reference> <candidate>";
/** Every clock starts here, so ages, dates and intervals are the same in every run. */
const NOW = new Date("2025-01-01T12:00:00Z");
/** Divides every polling interval of the interfaces. */
const CLOCK_STEP = 50;
/** The size of the window. */
const APPS = { desktop: { width: 900, height: 670 }, admin: { width: 900, height: 937 } };

/**
 * The Mac application shows its pages in WebKit, which blurs backgrounds under the prefixed name as well. The minifier of
 * the Svelte build keeps only that name, and Chromium would show the page without any blur.
 * @param {string} styles
 */
export const likeWebKit = (styles) => styles.replace(/\{[^{}]*\}/g, (rule) => {
  const [, value] = /-webkit-backdrop-filter:([^;}]+)/.exec(rule) ?? [];
  return value === undefined || /[{;\s]backdrop-filter:/.test(rule) ? rule : rule.replace("{", `{backdrop-filter:${value};`);
});

/** The server only accepts requests from its own origin. @param {Request} request @param {string} target */
function forward(request, target) {
  const headers = new Headers(request.headers);
  headers.delete("host");
  headers.set("origin", new URL(target).origin);
  return fetch(target, { method: request.method, headers, body: request.body, redirect: "manual" });
}

/** Serves a finished build, with the start page for every unknown path. @param {string} directory @param {number} [port] @param {string} [server] gets every request below /api */
export function serve(directory, port = 0, server) {
  return Bun.serve({
    port, hostname: "127.0.0.1",
    async fetch(request) {
      const { pathname, search } = new URL(request.url);
      if (server && pathname.startsWith("/api/")) return forward(request, `${server}${pathname}${search}`);
      const path = join(directory, decodeURIComponent(pathname));
      const file = Bun.file(path);
      if (path.startsWith(directory) && !path.endsWith("/") && await file.exists()) {
        return path.endsWith(".css") ? new Response(likeWebKit(await file.text()), { headers: { "Content-Type": "text/css" } }) : new Response(file);
      }
      return new Response(Bun.file(join(directory, "index.html")));
    },
  });
}

/** @returns {typeof import("playwright-core")} */
const playwright = () => createRequire(join(REPO_ROOT, "package.json"))("@playwright/test");

/**
 * Images are decoded in the background, so take the first picture that repeats. The browser may also scale an image from
 * a larger copy that is still in its cache, and edges depend on which parts were redrawn before, so the whole page is
 * drawn once more when all copies are there. Endless animations are removed, because the browser keeps moving parts at
 * whatever sharpness they had last. @param {import("playwright-core").Page} page */
async function steadyScreenshot(page) {
  await page.addStyleTag({ content: "*, ::before, ::after { transition: none !important }" });
  await page.evaluate(() => { for (const animation of document.getAnimations()) if (animation.effect?.getComputedTiming().endTime === Infinity) animation.cancel(); });
  await page.evaluate(() => Promise.all([...document.images].map((image) => image.decode())));
  await page.screenshot();
  const hidden = await page.addStyleTag({ content: "* { visibility: hidden !important }" });
  await page.screenshot();
  await hidden.evaluate((style) => /** @type {Element} */ (style).remove());
  let previous = await page.screenshot({ caret: "hide" });
  for (let attempt = 0; attempt < 10; attempt += 1) {
    const next = await page.screenshot({ caret: "hide" });
    if (next.equals(previous)) return next;
    previous = next;
  }
  throw new Error("the page never stops changing");
}

/** @param {keyof typeof APPS} app @param {string} build @param {string} output @param {string[]} only */
async function capture(app, build, output, only) {
  const directory = resolve(build);
  if (!existsSync(join(directory, "index.html"))) throw new UsageError(`no index.html in ${directory}`);
  mkdirSync(output, { recursive: true });
  if (readdirSync(output).length > 0) throw new UsageError(`${output} is not empty`);
  const { CASES } = await import(`../tests/frontend/parity/${app}.js`);
  const unknown = only.filter((name) => !CASES.some((/** @type {{ name: string }} */ each) => each.name === name));
  if (unknown.length > 0) throw new UsageError(`unknown cases: ${unknown.join(", ")}`);
  const server = serve(directory);
  // Drawn by the processor: graphics hardware rounds blurred backgrounds differently from run to run.
  const browser = await playwright().chromium.launch({ channel: "chromium", args: ["--disable-gpu", "--disable-smooth-scrolling"] });
  try {
    for (const each of CASES) {
      const { name, options = {}, steps } = each;
      if (only.length > 0 && !only.includes(name)) continue;
      const context = await browser.newContext({
        viewport: { width: options.width ?? APPS[app].width, height: options.height ?? APPS[app].height }, deviceScaleFactor: options.scale ?? 1,
        locale: "en-US", timezoneId: "UTC", colorScheme: "light", reducedMotion: options.reducedMotion ?? "no-preference",
      });
      const page = await context.newPage();
      // Other work on the same machine can take most of it.
      page.setDefaultTimeout(180_000);
      /** @type {string[]} */
      const errors = [];
      page.on("pageerror", (error) => errors.push(error.message));
      // Installed clocks keep running until they are paused.
      await page.clock.install({ time: new Date(NOW.getTime() - 1_000) });
      await page.clock.pauseAt(NOW);
      if (app === "admin") await page.addInitScript(prepareAdmin, each.server);
      else await page.addInitScript(prepare, each.host ?? null);
      // Everything is loaded before the clock moves for the first time.
      await page.goto(server.url.href, { waitUntil: "networkidle" });
      await page.locator('#qf-app-stage[data-hydrated="true"]').waitFor();
      const settle = async (milliseconds = 600) => {
        // Small steps: answers from the host arrive before the next timer, and no animation runs on real time.
        for (let passed = 0; passed < milliseconds; passed += CLOCK_STEP) { await page.clock.runFor(CLOCK_STEP); await page.evaluate(finishAnimations); }
        // A finished animation can start the next one or remove its element.
        for (let round = 0; round < 3; round += 1) { await page.evaluate(finishAnimations); await page.clock.runFor(20); }
      };
      // Long enough for every poller of the application to have answered twice.
      await settle(2_000);
      await steps?.(page, settle);
      await page.evaluate(() => document.fonts.ready.then(() => {}));
      const content = { ...(await page.evaluate(describe)), accessible: (await page.locator("body").ariaSnapshot()).split("\n"), errors };
      writeFileSync(join(output, `${name}.json`), `${JSON.stringify(content, null, 1)}\n`);
      writeFileSync(join(output, `${name}.png`), await steadyScreenshot(page));
      await context.close();
      console.log(`captured ${name}`);
    }
  } finally {
    await browser.close();
    server.stop(true);
  }
}

/** Pixels of the PNG files a browser writes: 8 bits per channel, not interlaced. @param {Buffer} file */
export function readPng(file) {
  const [width, height, depth, color, interlaced] = [file.readUInt32BE(16), file.readUInt32BE(20), file[24], file[25], file[28]];
  const channels = { 2: 3, 6: 4 }[color];
  if (file.toString("latin1", 1, 4) !== "PNG" || depth !== 8 || channels === undefined || interlaced !== 0) throw new Error("not a PNG file of the expected kind");
  /** @type {Buffer[]} */
  const parts = [];
  for (let at = 8; at < file.length; at += 12 + file.readUInt32BE(at)) {
    if (file.toString("latin1", at + 4, at + 8) === "IDAT") parts.push(file.subarray(at + 8, at + 8 + file.readUInt32BE(at)));
  }
  const packed = inflateSync(Buffer.concat(parts));
  const stride = width * channels;
  const pixels = new Uint8Array(stride * height);
  for (let y = 0; y < height; y += 1) {
    const filter = packed[y * (stride + 1)];
    for (let x = 0; x < stride; x += 1) {
      const at = y * stride + x;
      const left = x >= channels ? pixels[at - channels] : 0;
      const up = y > 0 ? pixels[at - stride] : 0;
      const corner = x >= channels && y > 0 ? pixels[at - stride - channels] : 0;
      const nearest = () => {
        const [toLeft, toUp, toCorner] = [Math.abs(up - corner), Math.abs(left - corner), Math.abs(left + up - 2 * corner)];
        if (toLeft <= toUp && toLeft <= toCorner) return left;
        return toUp <= toCorner ? up : corner;
      };
      const predicted = [0, left, up, (left + up) >> 1][filter] ?? nearest();
      pixels[at] = packed[y * (stride + 1) + 1 + x] + predicted;
    }
  }
  return { width, height, channels, pixels };
}

/** Number of differing pixels and the area around them, or null for equal pictures. @param {Buffer} reference @param {Buffer} candidate */
export function differingPixels(reference, candidate) {
  if (reference.equals(candidate)) return null;
  const [first, second] = [readPng(reference), readPng(candidate)];
  if (first.width !== second.width || first.height !== second.height || first.channels !== second.channels) {
    return { count: Infinity, area: `${first.width}x${first.height} and ${second.width}x${second.height}` };
  }
  let [count, left, top, right, bottom] = [0, Infinity, Infinity, 0, 0];
  for (let pixel = 0; pixel < first.width * first.height; pixel += 1) {
    const at = pixel * first.channels;
    let equal = true;
    for (let channel = 0; channel < first.channels; channel += 1) equal &&= first.pixels[at + channel] === second.pixels[at + channel];
    if (equal) continue;
    const [x, y] = [pixel % first.width, Math.floor(pixel / first.width)];
    count += 1;
    [left, top, right, bottom] = [Math.min(left, x), Math.min(top, y), Math.max(right, x), Math.max(bottom, y)];
  }
  return count === 0 ? null : { count, area: `${left},${top} to ${right},${bottom}` };
}

/** Lines that only one side has. @param {string[]} reference @param {string[]} candidate */
export function changedLines(reference, candidate) {
  const rest = [...candidate];
  const missing = reference.filter((line) => { const at = rest.indexOf(line); if (at >= 0) rest.splice(at, 1); return at < 0; });
  return [...missing.map((line) => `- ${line}`), ...rest.map((line) => `+ ${line}`)];
}

/** @param {string} reference @param {string} candidate */
function compare(reference, candidate) {
  const names = (/** @type {string} */ directory) => readdirSync(directory).filter((name) => name.endsWith(".png")).map((name) => name.slice(0, -4)).sort();
  const cases = names(reference);
  if (cases.length === 0) throw new UsageError(`no captures in ${reference}`);
  /** @type {string[]} */
  const problems = changedLines(cases, names(candidate)).map((line) => `case ${line}`);
  for (const name of cases) {
    if (!existsSync(join(candidate, `${name}.png`))) continue;
    const read = (/** @type {string} */ directory) => ({ image: readFileSync(join(directory, `${name}.png`)), content: JSON.parse(readFileSync(join(directory, `${name}.json`), "utf8")) });
    const [left, right] = [read(reference), read(candidate)];
    const pixels = differingPixels(left.image, right.image);
    const lines = ["rows", "accessible", "motion", "errors"].flatMap((key) => changedLines(left.content[key], right.content[key]).slice(0, 12).map((line) => `  ${key} ${line}`));
    if (left.content.focus !== right.content.focus) lines.push(`  focus - ${left.content.focus}`, `  focus + ${right.content.focus}`);
    if (pixels) lines.unshift(`  ${pixels.count} pixels differ in ${pixels.area}`);
    if (lines.length > 0) problems.push(`${name}\n${lines.join("\n")}`);
  }
  if (problems.length > 0) throw new CheckFailure(problems);
  console.log(`PASS: ${cases.length} states are identical`);
}

/** @param {string[]} args */
export async function runParity(args) {
  const [action, ...rest] = args;
  if (action === "compare" && rest.length === 2) return compare(rest[0], rest[1]);
  const [app, build, output, ...only] = rest;
  if (action !== "capture" || !Object.hasOwn(APPS, app ?? "") || !build || !output) throw new UsageError(USAGE);
  return capture(/** @type {keyof typeof APPS} */ (app), build, output, only);
}
