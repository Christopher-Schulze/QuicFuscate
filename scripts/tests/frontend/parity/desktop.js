// Every state of the desktop interface that a replacement has to reproduce, driven only by what a user can see.
/** @typedef {import("playwright-core").Page} Page */
/** @typedef {{ name: string, host?: Partial<HostState> | null, options?: { reducedMotion?: "reduce", scale?: number, width?: number, height?: number }, steps?: (page: Page, settle: (milliseconds?: number) => Promise<void>) => Promise<void> }} ParityCase `host: null` runs without the Tauri host */
/** @typedef {{ state: unknown, status: unknown, stats: Record<string, any>, transfer: { down: number, up: number }, logs: unknown[], cpu: string[], failing: string[] }} HostState */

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
/** @param {...NonNullable<ParityCase["steps"]>} steps @returns {NonNullable<ParityCase["steps"]>} */
const all = (...steps) => async (page, settle) => { for (const step of steps) await step(page, settle); };

/** @type {ParityCase[]} */
export const CASES = [
  { name: "browser-tunnels", host: null },
  { name: "tunnels-empty", host: { state: { ...TUNNELS, tunnels: [], selectedTunnelId: null } } },
  { name: "tunnels", host: HOST },
  { name: "tunnels-connected", host: { ...HOST, status: CONNECTED, stats: STATS } },
  { name: "tunnels-transferring", host: { ...HOST, status: CONNECTED, stats: STATS, transfer: { down: 2_500_000, up: 400_000 } }, steps: (_, settle) => settle(30_000) },
  { name: "tunnels-connected-no-measurements", host: { ...HOST, status: CONNECTED, stats: { ...STATS, latencyMs: null, lossPercent: null, fecActivityPercent: null, currentSni: null } } },
  { name: "tunnels-engine-error", host: { ...HOST, status: { state: "Running", activeTunnelId: null, lastError: "server did not answer within 10 s" } } },
  { name: "tunnels-long-name", host: { ...HOST, state: { ...TUNNELS, selectedTunnelId: "tunnel-2" } } },
  { name: "state-cannot-be-loaded", host: { ...HOST, failing: ["load_state"] } },
  { name: "dialog-create", host: HOST, steps: press("Open tunnel composer") },
  { name: "dialog-import", host: HOST, steps: press("Open QKey vault") },
  { name: "dialog-configuration", host: HOST, steps: press("Open configuration") },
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
