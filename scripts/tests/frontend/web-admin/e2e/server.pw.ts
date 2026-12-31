import { expect, test, type Page } from "@playwright/test";
import { CASES, type ServerState } from "../../parity/admin.js";
import { prepareAdmin } from "../../parity/page.js";

/** The interface together with a server that records every request. */

type Call = [request: string, body: any];
type TestWindow = Window & { testServer: { server: ServerState; calls: Call[]; isReleased: boolean } };
const STATE = CASES.find(({ name }) => name === "dashboard")!.server;

async function open(page: Page, change: Partial<ServerState> = {}): Promise<void> {
  await page.addInitScript(prepareAdmin, { ...STATE, ...change, data: { ...STATE.data, ...change.data } });
  await page.goto("/");
  await expect(page.getByRole("navigation", { name: "Primary" })).toBeVisible();
}

const calls = (page: Page, request: string): Promise<any[]> =>
  page.evaluate((name) => (window as unknown as TestWindow).testServer.calls.filter(([each]) => each === name).map(([, body]) => body), request);
const setServer = (page: Page, change: { data?: Record<string, unknown>; errors?: ServerState["errors"]; pending?: string[] }): Promise<void> =>
  page.evaluate(({ data, ...rest }) => {
    const { server } = (window as unknown as TestWindow).testServer;
    Object.assign(server, rest);
    Object.assign(server.data, data);
  }, change as any);
const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true }).first();
const view = (page: Page, name: string): Promise<void> => page.getByRole("navigation", { name: "Primary" }).getByRole("button", { name, exact: true }).click();
const setVisibility = (page: Page, state: string): Promise<void> =>
  page.evaluate((next) => { Object.defineProperty(document, "visibilityState", { configurable: true, get: () => next }); }, state);

test("an answer in a wrong form counts as no answer", async ({ page }) => {
  await open(page, { data: { "/api/status": { version: "0.6.1", listen: 7 }, "/api/clients": { ip: "198.51.100.7" }, "/api/blocked": ["203.0.113.99"] } });
  await expect(page.getByText("Offline", { exact: true })).toBeVisible();
  await expect(page.getByText("No IP activity detected")).toBeVisible();
  await setServer(page, { data: { "/api/status": STATE.data["/api/status"], "/api/clients": STATE.data["/api/clients"] } });
  await expect(page.getByText("Online", { exact: true })).toBeVisible();
  await expect(page.getByText("198.51.100.7")).toBeVisible({ timeout: 8_000 });
});

test("a hidden page asks nothing and catches up when it is shown", async ({ page }) => {
  await open(page);
  await expect(page.getByText("Online", { exact: true })).toBeVisible();
  await setVisibility(page, "hidden");
  await page.waitForTimeout(1_500);
  const before = (await calls(page, "GET /api/status")).length;
  await page.waitForTimeout(2_600);
  expect((await calls(page, "GET /api/status")).length).toBe(before);
  await setVisibility(page, "visible");
  await expect.poll(async () => (await calls(page, "GET /api/status")).length).toBeGreaterThan(before);
});

test("blocking an address shows at once and is sent once", async ({ page }) => {
  await open(page, { pending: ["POST /api/block"] });
  await button(page, "Block IP").click();
  await expect(page.getByRole("button", { name: "Unblock IP" })).toHaveCount(3);
  await expect.poll(() => calls(page, "POST /api/block")).toHaveLength(1);
  await page.waitForTimeout(300);
  expect(await calls(page, "POST /api/block")).toEqual([{ ip: "198.51.100.7" }]);
});

test("a refused block is taken back", async ({ page }) => {
  await open(page, { errors: { "POST /api/block": [400, "The list is read-only"] } });
  await button(page, "Block IP").click();
  await expect.poll(() => calls(page, "POST /api/block")).toHaveLength(1);
  await expect(page.getByRole("button", { name: "Unblock IP" })).toHaveCount(2);
});

test("a list from before a change does not undo it", async ({ page }) => {
  await open(page);
  await expect(page.getByRole("button", { name: "Unblock IP" })).toHaveCount(2);
  await setServer(page, { pending: ["GET /api/blocked"] });
  const asked = (await calls(page, "GET /api/blocked")).length;
  await expect.poll(async () => (await calls(page, "GET /api/blocked")).length, { timeout: 8_000 }).toBeGreaterThan(asked);
  // The question above is answered with the old list, and only after the address is unblocked.
  await setServer(page, { pending: [], data: { "/api/blocked": { ips: ["203.0.113.100"] } } });
  await button(page, "Unblock IP").click();
  await expect(page.getByTestId("toast-message").filter({ hasText: "Unblocked" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Unblock IP" })).toHaveCount(1);
  await page.evaluate(() => { (window as unknown as TestWindow).testServer.isReleased = true; });
  await page.waitForTimeout(500);
  expect(await page.getByRole("button", { name: "Unblock IP" }).count()).toBe(1);
});

test("bandwidth limits are sent as numbers and only when they are allowed", async ({ page }) => {
  await open(page);
  await button(page, "Bandwidth settings").click();
  const dialog = page.getByRole("dialog", { name: "Bandwidth & Quota" });
  await dialog.getByLabel("Weight (>=1)").fill("0");
  await dialog.getByRole("button", { name: "Save" }).click();
  expect(await calls(page, "POST /api/clients/client-1/bandwidth")).toEqual([]);
  await expect(dialog.getByRole("button", { name: "Save" })).toHaveCount(0);
  await dialog.getByRole("button", { name: "Close" }).click();
  await button(page, "Bandwidth settings").click();
  await dialog.getByLabel("Weight (>=1)").fill("5");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(page.getByTestId("toast-message")).toHaveText("Bandwidth updated");
  expect(await calls(page, "POST /api/clients/client-1/bandwidth")).toEqual([
    { rate_bytes_per_second: 12_500_000, burst_bytes: 2_500_000, daily_quota_bytes: 10_737_418_240, monthly_quota_bytes: 107_374_182_400, weight: 5 },
  ]);
});

test("a QKey is only requested with a possible port", async ({ page }) => {
  await open(page);
  await view(page, "Configuration");
  await button(page, "Generate").click();
  const dialog = page.getByRole("dialog", { name: "Generate QKey" });
  await dialog.getByLabel("Port [1-65535]").fill("70000");
  const generate = dialog.getByRole("button", { name: "Generate" });
  if (await generate.isEnabled()) await generate.click();
  expect(await calls(page, "POST /api/qkey")).toEqual([]);
  await dialog.getByLabel("Port [1-65535]").fill("8443");
  await generate.click();
  await expect(page.getByRole("dialog", { name: "Issued QKey" })).toBeVisible();
  expect((await calls(page, "POST /api/qkey")).map(({ port }) => port)).toEqual([8443]);
});

test("the log is emptied only after the question is confirmed", async ({ page }) => {
  await open(page);
  await view(page, "Logs");
  await expect(page.getByText("60 entries")).toBeVisible();
  await button(page, "Clear").click();
  await page.getByRole("dialog").getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByText("60 entries")).toBeVisible();
  expect(await calls(page, "POST /api/logs/clear")).toEqual([]);
  await button(page, "Clear").click();
  await setServer(page, { data: { "/api/logs": { lines: [], cursor: 0, mode: "normal" } } });
  await page.getByRole("dialog").getByRole("button", { name: "Clear" }).click();
  await expect(page.getByText("60 entries")).toHaveCount(0);
  expect(await calls(page, "POST /api/logs/clear")).toHaveLength(1);
});

test("a lost server is shown as offline and found again", async ({ page }) => {
  await open(page);
  await expect(page.getByText("Online", { exact: true })).toBeVisible();
  await setServer(page, { errors: { "GET /api/status": [503, "Draining"] } });
  await expect(page.getByText("Offline", { exact: true })).toBeVisible({ timeout: 5_000 });
  await setServer(page, { errors: {} });
  await expect(page.getByText("Online", { exact: true })).toBeVisible({ timeout: 5_000 });
});
