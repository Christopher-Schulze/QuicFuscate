// The admin interface in a real browser on the real server: `e2e server`. It needs QF_BINARY or target/debug, and the
// interface built with `ui admin`.
import { afterAll, beforeAll, expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { startServer, temporaryDirectory } from "../../tooling/product.js";
import { REPO_ROOT } from "../../tooling/repo.js";

/** @type {typeof import("playwright-core")} */
const { chromium } = createRequire(join(REPO_ROOT, "apps/svelte-admin/package.json"))("@playwright/test");
const INTERFACE = join(REPO_ROOT, "target/ui/debug/admin");
const [FIRST, SECOND] = [crypto.randomUUID(), crypto.randomUUID()];

/** @type {ReturnType<typeof temporaryDirectory>} */
let directory;
/** @type {Awaited<ReturnType<typeof startServer>>} */
let server;
/** @type {import("playwright-core").Browser} */
let browser;
/** @type {import("playwright-core").Page} */
let page;
/** @type {string[]} */
const problems = [];

beforeAll(async () => {
  if (!existsSync(join(INTERFACE, "index.html"))) throw new Error("build the interface first: bun scripts/qf.js ui admin");
  process.env.QF_BINARY ??= join(REPO_ROOT, "target/debug", process.platform === "win32" ? "quicfuscate.exe" : "quicfuscate");
  directory = temporaryDirectory();
  server = await startServer(directory.path, { webRoot: INTERFACE, password: FIRST });
  browser = await chromium.launch({ channel: "chromium" });
  page = await browser.newPage({ viewport: { width: 900, height: 937 } });
  page.on("pageerror", (error) => problems.push(error.message));
  page.on("console", (message) => { if (message.type() === "error" && !/status of 40[134]/.test(message.text())) problems.push(message.text()); });
  await page.goto(server.admin.origin);
});

afterAll(async () => {
  await browser?.close();
  await server?.stop();
  directory?.[Symbol.dispose]();
});

/** @param {string} name */
const button = (name) => page.getByRole("button", { name, exact: true }).first();
/** @param {string} name */
const view = (name) => page.getByRole("navigation", { name: "Primary" }).getByRole("button", { name, exact: true }).click();
/** @param {string} title */
const dialog = (title) => page.getByRole("dialog", { name: title });
/** @param {string} text */
const toast = (text) => page.getByTestId("toast-message").filter({ hasText: text }).waitFor();
/** @param {string} password */
async function logIn(password) {
  await page.getByLabel("Username", { exact: true }).fill(server.admin.user);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await button("Login").click();
}
const saved = () => readFileSync(join(directory.path, "server.toml"), "utf8");

test("only the right password opens the interface", async () => {
  await page.getByText("Admin Login").waitFor();
  await logIn(SECOND);
  await page.locator('[data-auth-feedback="reject"]').waitFor();
  await logIn(FIRST);
  await page.getByText("Admin Login").waitFor({ state: "detached" });
});

test("the dashboard shows the server that is running", async () => {
  await page.getByText("Online", { exact: true }).waitFor();
  await page.getByText(`127.0.0.1:${server.port}`, { exact: true }).waitFor();
  await page.getByText("No IP activity detected").waitFor();
});

test("a changed setting reaches the configuration file and nothing else in it changes", async () => {
  await view("Configuration");
  const before = saved();
  await page.getByLabel("MTU", { exact: true }).fill("1300");
  await button("Save").click();
  await toast("Changes saved");
  expect(saved()).toContain("mtu = 1300");
  for (const line of before.split("\n").filter((line) => line.trim())) expect(saved()).toContain(line);
  await button("Stealth preset").click();
  await page.getByRole("option", { name: "Stealth MAX", exact: true }).click();
  await button("Save").click();
  await page.waitForFunction(() => /** @type {HTMLButtonElement} */ ([...document.querySelectorAll("main button")].find((each) => each.textContent?.includes("Save"))).disabled);
  expect(saved()).toContain('mode = "Stealth MAX"');
});

test("a value the server refuses is not taken for saved", async () => {
  await page.getByLabel("MTU", { exact: true }).fill("99");
  expect(await button("Save").isDisabled()).toBe(true);
  await page.getByLabel("MTU", { exact: true }).fill("1300");
});

test("a QKey is issued, listed and revoked", async () => {
  await button("Generate").click();
  await dialog("Generate QKey").getByLabel("Name of the Connection").fill("Phone");
  await dialog("Generate QKey").getByRole("button", { name: "Generate" }).click();
  await dialog("Issued QKey").getByText(/^QKey-/).waitFor();
  await dialog("Issued QKey").getByRole("button", { name: "Done" }).click();
  const row = page.getByTestId("qkey-row").filter({ hasText: "Phone" });
  await row.waitFor();
  await row.getByRole("button", { name: "Revoke" }).click();
  await row.waitFor({ state: "detached" });
  await page.getByText("No Keys created").waitFor();
  const { keys } = /** @type {{ keys: unknown[] }} */ (await server.admin.login().then(() => server.admin.call("/api/qkeys")));
  expect(keys).toEqual([]);
});

test("the log shows real lines and the mode is kept", async () => {
  await button("Reload").click();
  await toast("Server reloaded");
  await view("Logs");
  await page.getByText(/^\d+ entries$/).waitFor();
  await page.getByTestId("log-mode-minimal").click();
  await button("Save").click();
  await toast("Changes saved");
  await view("Dashboard");
  await view("Logs");
  await page.locator('[data-testid="log-mode-minimal"][aria-checked="true"]').waitFor();
});

test("a new password ends the session and works from then on", async () => {
  await view("Configuration");
  await button("Change Password").click();
  const form = dialog("Change Password");
  await form.getByLabel("Current Password").fill(SECOND);
  await form.getByLabel("New Password").fill(SECOND);
  await form.getByLabel("Confirm Password").fill(SECOND);
  await form.getByRole("button", { name: "Save" }).click();
  await form.getByText("Invalid current password.").waitFor();
  await form.getByLabel("Current Password").fill(FIRST);
  await form.getByRole("button", { name: "Save" }).click();
  await page.getByText("Admin Login").waitFor();
  await logIn(SECOND);
  await page.getByText("Admin Login").waitFor({ state: "detached" });
});

test("logging out leads to the login and nothing went wrong on the way", async () => {
  await button("Logout").click();
  await page.getByText("Admin Login").waitFor();
  expect(problems).toEqual([]);
});
