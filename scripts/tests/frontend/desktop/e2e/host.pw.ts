import { expect, test, type Page } from "@playwright/test";
import { CASES, type HostState } from "../../parity/desktop.js";
import { prepare } from "../../parity/page.js";

/** The application together with a desktop host that records every call. */

type Call = [command: string, parameters: any];
interface TestHost {
  host: Partial<HostState>;
  calls: Call[];
  emit(event: string, payload: unknown): void;
  send(id: number, message: unknown): void;
}
type TestWindow = Window & { testHost: TestHost };

const state = (name: string): Partial<HostState> => {
  const found = CASES.find((each) => each.name === name)?.host;
  if (!found) throw new Error(`no state ${name}`);
  return found;
};

async function open(page: Page, host: Partial<HostState>): Promise<void> {
  await page.addInitScript(prepare, host);
  await page.goto("/");
  await expect(page.locator('#qf-app-stage[data-hydrated="true"]')).toBeVisible();
}

const calls = (page: Page, command: string): Promise<any[]> =>
  page.evaluate((name) => (window as unknown as TestWindow).testHost.calls.filter(([each]) => each === name).map(([, parameters]) => parameters), command);
const setHost = (page: Page, change: Partial<HostState>): Promise<void> =>
  page.evaluate((next) => { Object.assign((window as unknown as TestWindow).testHost.host, next); }, change as any);
const emit = (page: Page, event: string, payload: unknown = null): Promise<void> =>
  page.evaluate(([name, content]) => (window as unknown as TestWindow).testHost.emit(name as string, content), [event, payload]);
const press = (page: Page, name: string): Promise<void> => page.getByRole("button", { name, exact: true }).first().click();
const card = (page: Page, name: string) => page.locator("[data-tunnel-card]", { hasText: name });
const view = (page: Page, name: string): Promise<void> => page.getByRole("navigation", { name: "Primary" }).getByRole("button", { name, exact: true }).click();
const CLOSE = "qf://persistence-close-requested";

test.describe("connection", () => {
  test("connecting sends the whole tunnel once, also when pressed twice", async ({ page }) => {
    await open(page, { ...state("tunnels"), pending: ["engine_connect"] });
    await press(page, "Connect");
    const button = page.getByRole("button", { name: "Connect", exact: true });
    await expect(button).toBeDisabled();
    await expect(button).toHaveText("Connecting");
    await button.click({ force: true });
    const [call, ...more] = await calls(page, "engine_connect");
    expect(more).toEqual([]);
    expect(call.request).toMatchObject({ tunnelId: "tunnel-0", sniOverride: null, circuit: null, alternateCircuit: null });
    expect(call.request.qkeyData).toMatch(/^QKey-/);
    expect(call.request.settings.general.logLevel).toBe("info");
  });

  test("a refused connection returns to the start and says why", async ({ page }) => {
    await open(page, { ...state("tunnels"), failing: ["engine_connect"] });
    await press(page, "Connect");
    await expect(page.getByRole("alert")).toContainText("engine_connect failed in this test");
    await expect(page.getByRole("button", { name: "Connect", exact: true })).toBeEnabled();
  });

  test("a refused disconnection is reported", async ({ page }) => {
    await open(page, { ...state("tunnels-connected"), failing: ["engine_disconnect"] });
    await press(page, "Disconnect");
    await page.getByRole("dialog").getByRole("button", { name: "Disconnect" }).click();
    await expect(page.getByTestId("toast-message")).toHaveText("Disconnect failed");
  });

  test("switching closes the old connection before it opens the new one", async ({ page }) => {
    await open(page, state("tunnels-connected"));
    await expect(page.getByRole("button", { name: "Disconnect", exact: true })).toBeVisible();
    await card(page, "Reykjavik").locator("button").first().click();
    await press(page, "Connect");
    await page.getByRole("dialog").getByRole("button", { name: "Switch" }).click();
    await expect(page.getByTestId("toast-message")).toHaveText('Switched connection to "Reykjavik"');
    const order = await page.evaluate(() => (window as unknown as TestWindow).testHost.calls.map(([name]) => name).filter((name) => /connect$/.test(name)));
    expect(order).toEqual(["engine_disconnect", "engine_connect"]);
    expect((await calls(page, "engine_connect"))[0].request.tunnelId).toBe("tunnel-1");
  });

  test("a rotation uses the standby circuit and keeps the old one as standby", async ({ page }) => {
    await open(page, state("tunnel-circuit"));
    await press(page, "Rotate circuit");
    await expect(page.getByTestId("toast-message")).toHaveText("Circuit rotated after readiness verification");
    const [rotation] = await calls(page, "engine_rotate");
    expect(rotation).toMatchObject({ tunnelId: "tunnel-0", sniOverride: null });
    expect(rotation.circuit.hops.map((hop: { id: string }) => hop.id)).toEqual(["b-1", "b-2"]);
    await expect.poll(async () => (await calls(page, "save_state")).length).toBe(1);
    const [{ data }] = await calls(page, "save_state");
    expect([data.tunnels[0].circuit.hops[0].id, data.tunnels[0].alternateCircuit.hops[0].id]).toEqual(["b-1", "a-1"]);
  });

  test("deleting a connected tunnel ends its connection", async ({ page }) => {
    await open(page, state("tunnels-connected"));
    await expect(page.getByRole("button", { name: "Disconnect", exact: true })).toBeVisible();
    await card(page, "Berlin").getByRole("button", { name: "Open configuration" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
    await page.getByRole("dialog", { name: "Delete Tunnel" }).getByRole("button", { name: "Delete" }).click();
    await expect(card(page, "Berlin")).toHaveCount(0);
    expect((await calls(page, "engine_disconnect")).length).toBe(1);
  });
});

test.describe("saved state", () => {
  test("changes that follow each other are saved once and completely", async ({ page }) => {
    await open(page, state("tunnels"));
    await expect(card(page, "Berlin")).toBeVisible();
    // In one go, because a slow computer would otherwise take longer than the pause before a save.
    await page.evaluate(async (names) => {
      for (const name of names) {
        [...document.querySelectorAll("[data-tunnel-card]")].find((each) => each.textContent?.includes(name))?.querySelector("button")?.click();
        await new Promise(requestAnimationFrame);
      }
    }, ["Reykjavik", "A tunnel", "Reykjavik"]);
    await expect.poll(async () => (await calls(page, "save_state")).length).toBe(1);
    await page.waitForTimeout(600);
    const saves = await calls(page, "save_state");
    expect(saves.length).toBe(1);
    expect(saves[0].data).toMatchObject({ schemaVersion: 1, selectedTunnelId: "tunnel-1" });
    expect(saves[0].data.tunnels.length).toBe(3);
  });

  test("nothing is saved while nothing changed", async ({ page }) => {
    await open(page, state("tunnels"));
    await view(page, "Logs");
    await view(page, "Tunnels");
    await page.waitForTimeout(700);
    expect(await calls(page, "save_state")).toEqual([]);
  });

  test("a failed save stays visible until it worked", async ({ page }) => {
    await open(page, { ...state("tunnels"), failing: ["save_state"] });
    await card(page, "Reykjavik").locator("button").first().click();
    const alert = page.getByRole("alert");
    await expect(alert).toContainText("Changes are not saved: save_state failed in this test");
    await setHost(page, { failing: [] });
    await alert.getByRole("button", { name: "Retry Save" }).click();
    await expect(alert).toHaveCount(0);
    expect((await calls(page, "save_state")).at(-1).data.selectedTunnelId).toBe("tunnel-1");
  });

  test("the window only closes when everything is saved", async ({ page }) => {
    await open(page, { ...state("tunnels"), failing: ["save_state"] });
    await card(page, "Reykjavik").locator("button").first().click();
    await emit(page, CLOSE);
    await expect(page.getByRole("alert")).toContainText("Changes are not saved");
    expect(await calls(page, "plugin:window|hide")).toEqual([]);
    await setHost(page, { failing: [] });
    await emit(page, CLOSE);
    await expect.poll(async () => (await calls(page, "plugin:window|hide")).length).toBe(1);
  });

  test("a state that cannot be loaded is never overwritten without a decision", async ({ page }) => {
    await open(page, { ...state("tunnels"), failing: ["load_state"] });
    const alert = page.getByRole("alert");
    await expect(alert).toContainText("Stored desktop state could not be loaded");
    await emit(page, CLOSE);
    await page.waitForTimeout(600);
    expect([await calls(page, "save_state"), await calls(page, "plugin:window|hide")]).toEqual([[], []]);
    await setHost(page, { failing: [] });
    await alert.getByRole("button", { name: "Retry Load" }).click();
    await expect(card(page, "Berlin")).toBeVisible();
    await expect(alert).toHaveCount(0);
  });

  test("replacing a state that cannot be loaded saves the present one", async ({ page }) => {
    await open(page, { ...state("tunnels"), failing: ["load_state"] });
    await page.getByRole("alert").getByRole("button", { name: "Use Current State" }).click();
    await expect.poll(async () => (await calls(page, "save_state")).length).toBe(1);
    expect((await calls(page, "save_state"))[0].data.tunnels).toEqual([]);
  });

  test("settings of the tray are taken over and others are kept", async ({ page }) => {
    await open(page, state("tunnels"));
    await expect(card(page, "Berlin")).toBeVisible();
    await emit(page, "qf://settings-changed", { settings: { general: { startAtLogin: true, unknown: 7 } } });
    await view(page, "Configuration");
    await expect(page.getByRole("switch", { name: "Start at login" })).toHaveAttribute("aria-checked", "true");
    await expect.poll(async () => (await calls(page, "save_state")).at(-1)?.data.settings.general).toMatchObject({ startAtLogin: true, unknown: 7, logLevel: "info" });
  });
});

test.describe("what the engine reports", () => {
  test("a hidden window asks nothing", async ({ page }) => {
    await open(page, state("tunnels"));
    await page.evaluate(() => { Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "hidden" }); });
    await page.waitForTimeout(1_000);
    const before = (await calls(page, "engine_status")).length;
    await page.waitForTimeout(1_500);
    expect((await calls(page, "engine_status")).length).toBe(before);
    await page.evaluate(() => { Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" }); });
    await expect.poll(async () => (await calls(page, "engine_status")).length).toBeGreaterThan(before);
  });

  test("a malformed answer is named and not shown as a measurement", async ({ page }) => {
    const connected = state("tunnels-connected");
    await open(page, { ...connected, stats: { ...connected.stats, bytesIn: -1 } });
    await expect(page.getByRole("alert")).toContainText("Engine statistics were discarded");
  });

  test("log lines are read once and clearing starts from the beginning", async ({ page }) => {
    await open(page, state("logs"));
    await view(page, "Logs");
    await expect(page.getByText("60 entries")).toBeVisible();
    await page.waitForTimeout(900);
    await expect(page.getByText("60 entries")).toBeVisible();
    expect((await calls(page, "engine_logs_since")).map(({ cursor }) => cursor).slice(0, 3)).toEqual([0, 60, 60]);
    await setHost(page, { logs: [] });
    await press(page, "Clear");
    await page.getByRole("dialog").getByRole("button", { name: "Clear" }).click();
    await expect(page.getByText("Waiting for engine output...")).toBeVisible();
    expect((await calls(page, "engine_logs_clear")).length).toBe(1);
    await expect.poll(async () => (await calls(page, "engine_logs_since")).at(-1).cursor).toBe(0);
  });
});

test.describe("updates", () => {
  const withUpdates = (more: Partial<HostState> = {}): Partial<HostState> => {
    const tunnels = state("tunnels");
    return { ...tunnels, state: { ...(tunnels.state as object), settings: { general: { updaterEnabled: true } } }, updater: { rid: 5, currentVersion: "0.6.1", version: "0.7.0" }, ...more };
  };

  test("a release is found, downloaded in order and installed", async ({ page }) => {
    await open(page, withUpdates({ pending: ["plugin:updater|download_and_install"] }));
    await view(page, "Configuration");
    await press(page, "Check now");
    await expect(page.getByText("Update 0.7.0 available [current 0.6.1]")).toBeVisible();
    await press(page, "Install");
    await expect.poll(async () => (await calls(page, "plugin:updater|download_and_install")).length).toBe(1);
    const [{ onEvent, rid }] = await calls(page, "plugin:updater|download_and_install");
    expect(rid).toBe(5);
    await page.evaluate((id) => {
      const { send } = (window as unknown as TestWindow).testHost;
      // The second message overtakes the first one.
      send(id, { index: 1, message: { event: "Progress", data: { chunkLength: 400 } } });
      send(id, { index: 0, message: { event: "Started", data: { contentLength: 1000 } } });
      send(id, { index: 2, message: { event: "Progress", data: { chunkLength: 100 } } });
    }, Number(String(onEvent).replace("__CHANNEL__:", "")));
    await expect(page.getByText("Downloading 500 / 1000 bytes")).toBeVisible();
  });

  test("a bad signature is called by its name", async ({ page }) => {
    await open(page, withUpdates());
    await view(page, "Configuration");
    await press(page, "Check now");
    await page.evaluate(() => {
      const { testHost } = window as unknown as TestWindow;
      const internals = (window as any).__TAURI_INTERNALS__;
      const invoke = internals.invoke;
      internals.invoke = (name: string, parameters: unknown) => name === "plugin:updater|download_and_install" ? Promise.reject("The signature does not match") : invoke(name, parameters);
      void testHost;
    });
    await press(page, "Install");
    await expect(page.getByText("Signature failure: The signature does not match")).toBeVisible();
  });
});
