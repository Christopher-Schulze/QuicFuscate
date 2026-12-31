// Every state of the desktop interface that a replacement has to reproduce, driven only by what a user can see.
/** @typedef {import("playwright-core").Page} Page */
/** @typedef {{ name: string, host?: Partial<HostState> | null, options?: { reducedMotion?: "reduce", scale?: number, width?: number, height?: number }, steps?: (page: Page, settle: (milliseconds?: number) => Promise<void>) => Promise<void> }} ParityCase `host: null` runs without the Tauri host */
/** @typedef {{ state: unknown, status: unknown, stats: Record<string, any>, transfer: { down: number, up: number }, logs: unknown[], cpu: string[], failing: string[], pending: string[], clipboard: string, qkey: unknown, updater: unknown }} HostState `failing` commands give an error, `pending` ones never answer */

const CREATED = 1_735_689_600_000;
const tunnel = (/** @type {number} */ index, /** @type {object} */ more = {}) => ({
  id: `tunnel-${index}`, name: ["Berlin Primary", "Reykjavik", "A tunnel with a very long name that has to be cut off somewhere"][index],
  remote: ["203.0.113.10:4433", "vpn.example.org:443", "[2001:db8::7]:4433"][index], sni: ["cdn.example.com", "vpn.example.org", "static.example.net"][index],
  qkey: index === 2 ? "" : "QKey-eyJyZW1vdGUiOiIyMDMuMC4xMTMuMTA6NDQzMyJ9", createdAt: CREATED + index, hasToken: index !== 2,
  countryCode: ["DE", "IS", null][index], location: ["Berlin", null, null][index], debugSniOverride: null, circuit: null, alternateCircuit: null, ...more,
});
const SETTINGS = { general: {}, hardware: {} };
const TUNNELS = { schemaVersion: 1, tunnels: [tunnel(0), tunnel(1), tunnel(2)], selectedTunnelId: "tunnel-0", settings: SETTINGS };
const CONNECTED = { state: "Connected", activeTunnelId: "tunnel-0", lastError: null };
const STATS = {
  latencyMs: 23.4, lossPercent: 0.4, bytesIn: 1_234_567_890, bytesOut: 98_765_432, packetsIn: 912_345, packetsOut: 123_456, uptimeSecs: 4_521,
  fecMode: "auto", stealthMode: "dynamic", fecActivityPercent: 12.5, fecRecoveredPackets: 321, currentSni: "cdn.example.com",
  circuitGeneration: 0, circuitState: "direct", effectiveTunnelMtu: 1392, hops: [],
};
const hop = (/** @type {string} */ id, /** @type {string} */ role) => ({
  id, label: `Hop ${id}`, remote: "203.0.113.20:4433", sni: "cdn.example.com", qkeyId: "0123456789ab", qkey: "QKey-eyJyZW1vdGUiOiIyMDMuMC4xMTMuMTA6NDQzMyJ9", role,
  provider: null, region: null, jurisdiction: null, failureDomain: null, verifyPeer: true, caFile: "", connectTimeoutMs: 10_000, idleTimeoutMs: 30_000,
  policy: { persona: null, fecMode: null, enableTrafficPadding: null, enableTimingObfuscation: null }, hasToken: true,
});
const circuit = (/** @type {string} */ name) => ({
  hops: [hop(`${name}-1`, "relay"), hop(`${name}-2`, "exit")], maxHops: 3, maxParallelCircuits: 2, allowSingleHopFallback: false,
  diversity: { provider: false, region: false, jurisdiction: false, failureDomain: false },
});
const CIRCUIT = { ...TUNNELS, tunnels: [tunnel(0, { circuit: circuit("a"), alternateCircuit: circuit("b") }), tunnel(1)] };
const LEVELS = ["info", "warn", "error", "debug", "trace"];
const LOGS = Array.from({ length: 60 }, (_, index) => ({
  seq: index + 1, tsMs: CREATED + index * 1_234, timestampValid: true, timestampError: null, level: LEVELS[index % 5],
  message: index % 7 === 3 ? `A longer message that does not fit into one line ${"and goes on ".repeat(12)}` : `Event number ${index + 1}`, target: index % 3 ? "quicfuscate::engine" : null,
}));
const HOST = { state: TUNNELS, logs: LOGS, cpu: ["NEON", "AES", "PMULL", "SHA2", "CRC32"] };

const open = (/** @type {string} */ tab) => async (/** @type {Page} */ page, /** @type {(milliseconds?: number) => Promise<void>} */ settle) => {
  await page.getByRole("navigation", { name: "Primary" }).getByRole("button", { name: tab, exact: true }).click();
  await settle();
};
const press = (/** @type {string} */ name) => async (/** @type {Page} */ page, /** @type {(milliseconds?: number) => Promise<void>} */ settle) => {
  await page.getByRole("button", { name, exact: true }).first().click();
  await settle();
};
/** @param {string} label @param {string} text @returns {NonNullable<ParityCase["steps"]>} */
const type = (label, text) => async (page, settle) => { await page.getByLabel(label).fill(text); await settle(); };
/** @param {string} title @returns {NonNullable<ParityCase["steps"]>} */
const pressIn = (title, /** @type {string} */ name) => async (page, settle) => {
  await page.getByRole("dialog", { name: title }).getByRole("button", { name, exact: true }).click();
  await settle();
};
/** @param {string} keys @returns {NonNullable<ParityCase["steps"]>} */
const keyboard = (keys) => async (page, settle) => { await page.keyboard.press(keys); await settle(); };
/** @param {string} name @returns {NonNullable<ParityCase["steps"]>} */
const select = (name) => async (page, settle) => { await page.locator("[data-tunnel-card]", { hasText: name }).locator("button").first().click(); await settle(); };
/** @param {...NonNullable<ParityCase["steps"]>} steps @returns {NonNullable<ParityCase["steps"]>} */
const all = (...steps) => async (page, settle) => { for (const step of steps) await step(page, settle); };

/** @type {ParityCase[]} */
export const CASES = [
  { name: "browser-tunnels", host: null },
  { name: "tunnels-empty", host: { state: { ...TUNNELS, tunnels: [], selectedTunnelId: null } } },
  { name: "tunnels", host: HOST },
  { name: "tunnels-connected", host: { ...HOST, status: CONNECTED, stats: STATS } },
  // Ends before a measurement and a sample of the curve fall into the same millisecond, where their order is open.
  { name: "tunnels-transferring", host: { ...HOST, status: CONNECTED, stats: STATS, transfer: { down: 2_500_000, up: 400_000 } }, steps: (_, settle) => settle(18_000) },
  { name: "tunnels-connected-no-measurements", host: { ...HOST, status: CONNECTED, stats: { ...STATS, latencyMs: null, lossPercent: null, fecActivityPercent: null, currentSni: null } } },
  { name: "tunnels-engine-error", host: { ...HOST, status: { state: "Running", activeTunnelId: null, lastError: "server did not answer within 10 s" } } },
  { name: "tunnels-long-name", host: { ...HOST, state: { ...TUNNELS, selectedTunnelId: "tunnel-2" } } },
  { name: "state-cannot-be-loaded", host: { ...HOST, failing: ["load_state"] } },
  { name: "dialog-create", host: HOST, steps: press("Open tunnel composer") },
  { name: "dialog-import", host: HOST, steps: press("Open QKey vault") },
  { name: "dialog-configuration", host: HOST, steps: press("Open configuration") },
  { name: "dialog-create-invalid", host: HOST, steps: all(press("Open tunnel composer"), type("Name of the Connection", "Test"), type("Remote [IP-Address:Port]", "not valid"), pressIn("Create Tunnel", "Create Tunnel")) },
  { name: "dialog-create-country", host: HOST, steps: all(press("Open tunnel composer"), press("-"), keyboard("g"), keyboard("ArrowDown")) },
  { name: "dialog-create-done", host: HOST, steps: all(press("Open tunnel composer"), type("Name of the Connection", "Test"), type("Remote [IP-Address:Port]", "198.51.100.7:443"), pressIn("Create Tunnel", "Create Tunnel")) },
  { name: "dialog-create-escape", host: HOST, steps: all(press("Open tunnel composer"), keyboard("Escape")) },
  { name: "dialog-import-filled", host: { ...HOST, clipboard: "text QKey-eyJyZW1vdGUiOiIyMDMuMC4xMTMuMTA6NDQzMyJ9" }, steps: all(press("Open QKey vault"), press("Paste")) },
  { name: "dialog-import-refused", host: { ...HOST, clipboard: "QKey-abc", failing: ["qkey_parse"] }, steps: all(press("Open QKey vault"), press("Paste"), pressIn("Import QKey", "Import")) },
  { name: "dialog-import-done", host: { ...HOST, clipboard: "QKey-abc" }, steps: all(press("Open QKey vault"), press("Paste"), pressIn("Import QKey", "Import")) },
  { name: "dialog-configuration-changed", host: HOST, steps: all(press("Open configuration"), type("Name of the Connection", "Another name")) },
  { name: "dialog-configuration-saved", host: HOST, steps: all(press("Open configuration"), type("Name of the Connection", "Another name"), pressIn("Tunnel Configuration", "Save")) },
  { name: "dialog-delete", host: HOST, steps: all(press("Open configuration"), pressIn("Tunnel Configuration", "Delete")) },
  { name: "dialog-delete-done", host: HOST, steps: all(press("Open configuration"), pressIn("Tunnel Configuration", "Delete"), pressIn("Delete Tunnel", "Delete")) },
  { name: "dialog-disconnect", host: { ...HOST, status: CONNECTED, stats: STATS }, steps: press("Disconnect") },
  { name: "dialog-switch", host: { ...HOST, status: CONNECTED, stats: STATS }, steps: all(select("Reykjavik"), press("Connect")) },
  { name: "dialog-clear-logs", host: HOST, steps: all(open("Logs"), press("Clear")) },
  { name: "logs-cleared", host: HOST, steps: all(open("Logs"), press("Clear"), pressIn("Clear Live Output", "Clear")) },
  { name: "tunnel-selected", host: HOST, steps: select("A tunnel") },
  { name: "tunnel-connecting", host: { ...HOST, pending: ["engine_connect"] }, steps: press("Connect") },
  { name: "tunnel-connect-refused", host: { ...HOST, failing: ["engine_connect"] }, steps: press("Connect") },
  { name: "tunnel-connected-by-click", host: HOST, steps: press("Connect") },
  { name: "tunnel-circuit", host: { ...HOST, state: CIRCUIT, status: CONNECTED, stats: STATS } },
  { name: "tunnel-circuit-rotated", host: { ...HOST, state: CIRCUIT, status: CONNECTED, stats: STATS }, steps: press("Rotate circuit") },
  { name: "browser-connect", host: null, steps: all(press("Open tunnel composer"), type("Name of the Connection", "Test"), type("Remote [IP-Address:Port]", "198.51.100.7:443"), pressIn("Create Tunnel", "Create Tunnel")) },
  { name: "configuration-log-level", host: HOST, steps: all(open("Configuration"), async (page, settle) => { await page.getByLabel("Log level").click(); await settle(); }) },
  { name: "configuration-log-level-keyboard", host: HOST, steps: all(open("Configuration"), async (page, settle) => { await page.getByLabel("Log level").focus(); await settle(); }, keyboard("Enter"), keyboard("ArrowDown"), keyboard("Enter")) },
  { name: "configuration-switched", host: HOST, steps: all(open("Configuration"), async (page, settle) => { await page.getByRole("switch", { name: "Start at login" }).click(); await settle(); }) },
  { name: "state-save-refused", host: { ...HOST, failing: ["save_state"] }, steps: all(select("Reykjavik"), (_, settle) => settle(1_000)) },
  { name: "fatal-error", host: HOST, steps: async (page, settle) => { await page.evaluate(() => window.dispatchEvent(new ErrorEvent("error", { error: new Error("something broke in this test") }))); await settle(); } },
  { name: "fatal-error-retried", host: HOST, steps: async (page, settle) => { await page.evaluate(() => window.dispatchEvent(new ErrorEvent("error", { error: new Error("something broke in this test") }))); await settle(); await page.getByRole("button", { name: "Try Again" }).click(); await settle(); } },
  { name: "configuration", host: HOST, steps: open("Configuration") },
  { name: "configuration-scrolled", host: HOST, steps: all(open("Configuration"), async (page, settle) => { await page.mouse.move(520, 400); await page.mouse.wheel(0, 5000); await settle(); }) },
  { name: "logs-empty", host: { ...HOST, logs: [] }, steps: open("Logs") },
  { name: "logs", host: HOST, steps: all(open("Logs"), (_, settle) => settle(1_000)) },
  { name: "about", host: HOST, steps: open("About") },
  { name: "about-no-cpu", host: { ...HOST, failing: ["detect_cpu_features"] }, steps: open("About") },
  { name: "keyboard-focus", host: HOST, steps: async (page, settle) => { for (let index = 0; index < 3; index += 1) await page.keyboard.press("Tab"); await settle(); } },
  { name: "shortcut-help", host: HOST, steps: async (page, settle) => { await page.keyboard.press("Control+/"); await settle(400); } },
  { name: "tunnels-double-density", host: { ...HOST, status: CONNECTED, stats: STATS }, options: { scale: 2 } },
  { name: "configuration-reduced-motion", host: HOST, options: { reducedMotion: "reduce" }, steps: open("Configuration") },
];
