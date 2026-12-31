// Every state of the admin interface that a replacement has to reproduce, driven only by what a user can see.
/** @typedef {import("playwright-core").Page} Page */
/** @typedef {(page: Page, settle: (milliseconds?: number) => Promise<void>) => Promise<void>} Step */
/** @typedef {{ data: Record<string, unknown>, transfer: { down: number, up: number }, errors: Record<string, [status: number, message: string]>, pending: string[] }} ServerState `errors` and `pending` are keyed by "METHOD /path" */

const TIME = 1_735_689_600;
const KEY = (/** @type {number} */ index, /** @type {object} */ more = {}) => ({ id: `${index}`.repeat(12), name: ["Office Berlin", "Laptop", null][index], created_at: TIME + index * 86_400, expires_at: null, stealth: "dynamic", fec: "auto", ...more });
const LEVELS = ["info", "warn", "error", "debug", "info"];
const LOGS = Array.from({ length: 60 }, (_, index) => ({
  ts: (TIME + index) * 1000 + 250, timestamp_valid: true, timestamp_error: null, level: LEVELS[index % 5],
  msg: index % 7 === 3 ? `A longer message that does not fit into one line ${"and goes on ".repeat(12)}` : `Event number ${index + 1}`,
}));
const POLICY = { rate_bytes_per_second: 12_500_000, burst_bytes: 2_500_000, daily_quota_bytes: 10_737_418_240, monthly_quota_bytes: 107_374_182_400, weight: 2 };
const CONFIG = `# Server configuration
[transport]
cc_algorithm = "bbr3"
mtu = 1400 # outer packet size
enable_pacing = true

[stealth]
mode = "dynamic"
enable_doh = true

[fec]
mode = "auto"
`;
const DATA = {
  "/api/admin/auth": { user: "admin", requires_password_change: false },
  "/api/status": { version: "0.6.1", uptime_secs: 93_784, clients_active: 3, clients_total: 17, bytes_in: 1_234_567_890, bytes_out: 98_765_432, listen: "0.0.0.0:4433", config_writable: true },
  "/api/metrics/json": { metrics: { quicfuscate_connections_rejected: 1_234, quicfuscate_bytes_in_total: 1_234_567_890, quicfuscate_bytes_out_total: 98_765_432 } },
  "/api/clients": [
    { id: "client-1", ip: "198.51.100.7", bytes_in: 1000, bytes_out: 2000, connected_secs: 60, stealth_mode: "dynamic" },
    { id: "client-2", ip: "2001:db8:1234:5678:9abc:def0:1234:5678", bytes_in: 1000, bytes_out: 2000, connected_secs: null, stealth_mode: null },
  ],
  "/api/blocked": { ips: ["203.0.113.99", "203.0.113.100"] },
  "/api/config": { config: CONFIG },
  "/api/config/logging": { mode: "normal" },
  "/api/logs": { lines: LOGS, cursor: 60, mode: "normal" },
  "/api/qkeys": { keys: [KEY(0), KEY(1, { expires_at: TIME + 30 * 86_400, stealth: "manual", fec: "off" }), KEY(2, { stealth: null, fec: null })] },
  "/api/drain/status": { state: "running", active_connections: 3, grace_period_ms: 30_000, drain_elapsed_ms: 0 },
  "/api/clients/client-1/bandwidth": { client_id: "client-1", bandwidth: { policy: POLICY, uplink_available_bytes: 2_500_000, downlink_available_bytes: 1_250_000, daily_used_bytes: 1_073_741_824, daily_remaining_bytes: 9_663_676_416, monthly_used_bytes: 5_368_709_120, monthly_remaining_bytes: 102_005_473_280 } },
  "/api/qkey": { qkey: "QKey-eyJyZW1vdGUiOiIyMDMuMC4xMTMuMTA6NDQzMyIsInNuaSI6ImNkbi5leGFtcGxlLmNvbSJ9", created_at: TIME, expires_at: null },
  "/api/login": { user: "admin", requires_password_change: false },
};
/** @param {Partial<ServerState>} [more] */
const server = (more = {}) => ({ transfer: { down: 0, up: 0 }, errors: {}, pending: [], ...more, data: { ...DATA, ...more.data } });

/** @param {...Step} steps @returns {Step} */
const all = (...steps) => async (page, settle) => { for (const step of steps) await step(page, settle); };
/** @param {string} tab @returns {Step} */
const open = (tab) => async (page, settle) => {
  await page.getByRole("navigation", { name: "Primary" }).getByRole("button", { name: tab, exact: true }).click();
  await settle(1_500);
};
/** @param {string} name @returns {Step} */
const press = (name) => async (page, settle) => { await page.getByRole("button", { name, exact: true }).first().click(); await settle(); };
/** @param {string} title @param {string} name @returns {Step} */
const pressIn = (title, name) => async (page, settle) => { await page.getByRole("dialog", { name: title }).getByRole("button", { name, exact: true }).click(); await settle(); };
/** @param {string} label @param {string} text @returns {Step} */
const type = (label, text) => async (page, settle) => { await page.getByLabel(label, { exact: true }).fill(text); await settle(); };
/** @param {string} label @param {string} option @returns {Step} */
const choose = (label, option) => async (page, settle) => {
  await page.getByRole("button", { name: label, exact: true }).click();
  await settle();
  await page.getByRole("option", { name: option, exact: true }).click();
  await settle();
};
/** @param {number} distance @returns {Step} */
const scroll = (distance) => async (page, settle) => { await page.mouse.move(520, 500); await page.mouse.wheel(0, distance); await settle(); };
/** @param {string} keys @returns {Step} */
const keyboard = (keys) => async (page, settle) => { await page.keyboard.press(keys); await settle(); };

const configuration = open("Configuration");
const logs = open("Logs");
const DENIED = { "GET /api/status": /** @type {[number, string]} */ ([401, "Unauthorized"]), "GET /api/admin/auth": /** @type {[number, string]} */ ([401, "Unauthorized"]) };

/** @type {{ name: string, server: ServerState, options?: { reducedMotion?: "reduce", scale?: number, width?: number, height?: number }, steps?: Step }[]} */
export const CASES = [
  { name: "dashboard", server: server() },
  { name: "dashboard-traffic", server: server({ transfer: { down: 2_500_000, up: 400_000 } }), steps: (_, settle) => settle(6_000) },
  { name: "dashboard-empty", server: server({ data: { "/api/clients": [], "/api/blocked": { ips: [] } } }) },
  { name: "dashboard-no-blocked", server: server({ data: { "/api/blocked": { ips: [] } } }) },
  { name: "dashboard-loading", server: server({ pending: ["GET /api/status", "GET /api/metrics/json", "GET /api/clients"] }) },
  { name: "dashboard-refused", server: server({ errors: { "GET /api/status": [400, "Status is not available"], "GET /api/clients": [400, "Clients are not available"] } }) },
  { name: "dashboard-cleared", server: server(), steps: press("Clear") },
  { name: "dashboard-refreshed", server: server(), steps: press("Refresh") },
  { name: "dashboard-blocked-one", server: server(), steps: press("Block IP") },
  { name: "dashboard-unblocked-one", server: server(), steps: press("Unblock IP") },
  { name: "dashboard-block-pending", server: server({ pending: ["POST /api/block"] }), steps: press("Block IP") },
  { name: "dashboard-kick-pending", server: server({ pending: ["POST /api/clients/client-1/kick"] }), steps: press("Disconnect client") },
  { name: "dashboard-kicked", server: server(), steps: press("Disconnect client") },
  { name: "dialog-bandwidth", server: server(), steps: press("Bandwidth settings") },
  { name: "dialog-bandwidth-loading", server: server({ pending: ["GET /api/clients/client-1/bandwidth"] }), steps: press("Bandwidth settings") },
  { name: "dialog-bandwidth-missing", server: server({ errors: { "GET /api/clients/client-1/bandwidth": [404, "Not found"] } }), steps: press("Bandwidth settings") },
  { name: "dialog-bandwidth-invalid", server: server(), steps: all(press("Bandwidth settings"), type("Weight (>=1)", "0"), pressIn("Bandwidth & Quota", "Save")) },
  { name: "dialog-bandwidth-saved", server: server(), steps: all(press("Bandwidth settings"), pressIn("Bandwidth & Quota", "Save")) },
  { name: "login", server: server({ errors: DENIED }) },
  { name: "login-filled", server: server({ errors: DENIED }), steps: type("Password", "secret") },
  { name: "login-refused", server: server({ errors: { ...DENIED, "POST /api/login": [401, "Invalid credentials"] } }), steps: all(type("Password", "secret"), press("Login")) },
  { name: "login-refused-over", server: server({ errors: { ...DENIED, "POST /api/login": [401, "Invalid credentials"] } }), steps: all(type("Password", "secret"), press("Login"), (_, settle) => settle(1_000)) },
  { name: "login-done", server: server({ errors: { "GET /api/admin/auth": [401, "Unauthorized"], "GET /api/metrics/json": [401, "Unauthorized"] } }), steps: all(type("Password", "secret"), press("Login")) },
  { name: "configuration", server: server(), steps: configuration },
  { name: "configuration-middle", server: server(), steps: all(configuration, scroll(320)) },
  { name: "configuration-end", server: server(), steps: all(configuration, scroll(5_000)) },
  { name: "configuration-manual", server: server(), steps: all(configuration, choose("Stealth preset", "manual")) },
  { name: "configuration-manual-changed", server: server(), steps: all(configuration, choose("Stealth preset", "manual"), async (page, settle) => { await page.getByRole("switch", { name: "Traffic Padding" }).click(); await settle(); }, type("Cover targets", "a.example, b.example:443")) },
  { name: "configuration-select", server: server(), steps: all(configuration, async (page, settle) => { await page.getByRole("button", { name: "Congestion control" }).click(); await settle(); }) },
  { name: "configuration-custom", server: server({ data: { "/api/config": { config: CONFIG.replace("bbr3", "vegas") } } }), steps: configuration },
  { name: "configuration-bad-mtu", server: server(), steps: all(configuration, type("MTU", "99")) },
  { name: "configuration-changed", server: server(), steps: all(configuration, type("MTU", "1300")) },
  { name: "configuration-save-pending", server: server({ pending: ["POST /api/config"] }), steps: all(configuration, type("MTU", "1300"), press("Save")) },
  { name: "configuration-save-refused", server: server({ errors: { "POST /api/config": [400, "Read only"] } }), steps: all(configuration, type("MTU", "1300"), press("Save")) },
  { name: "configuration-leave", server: server(), steps: all(configuration, type("MTU", "1300"), open("Logs")) },
  { name: "configuration-refresh-discard", server: server(), steps: all(configuration, type("MTU", "1300"), press("Refresh")) },
  { name: "configuration-draining", server: server({ data: { "/api/drain/status": { state: "draining", active_connections: 2, grace_period_ms: 30_000, drain_elapsed_ms: 75_000 } } }), steps: configuration },
  { name: "configuration-password-required", server: server({ data: { "/api/admin/auth": { user: "admin", requires_password_change: true } } }) },
  { name: "dialog-username", server: server(), steps: all(configuration, press("Change Username")) },
  { name: "dialog-username-refused", server: server({ errors: { "POST /api/admin/auth": [401, "Unauthorized"] } }), steps: all(configuration, press("Change Username"), type("New Username", "root"), type("Current Password", "secret"), pressIn("Change Username", "Save")) },
  { name: "dialog-password", server: server(), steps: all(configuration, press("Change Password")) },
  { name: "dialog-password-changed", server: server(), steps: all(configuration, press("Change Password"), type("Current Password", "secret"), type("New Password", "secret2"), type("Confirm Password", "secret2"), pressIn("Change Password", "Save")) },
  { name: "dialog-drain", server: server(), steps: all(configuration, press("Drain")) },
  { name: "dialog-shutdown", server: server(), steps: all(configuration, press("Shutdown")) },
  { name: "server-reloaded", server: server(), steps: all(configuration, press("Reload")) },
  { name: "qkeys-empty", server: server({ data: { "/api/qkeys": { keys: [] } } }), steps: all(configuration, scroll(320)) },
  { name: "qkeys-selected", server: server(), steps: all(configuration, scroll(320), press("Select All")) },
  { name: "qkeys-revoked", server: server(), steps: all(configuration, scroll(320), press("Revoke")) },
  { name: "dialog-generate", server: server(), steps: all(configuration, press("Generate")) },
  { name: "dialog-generate-advanced", server: server(), steps: all(configuration, press("Generate"), press("Advanced Show"), choose("Cover SNI mode", "Manual")) },
  { name: "dialog-generate-domains", server: server(), steps: all(configuration, press("Generate"), choose("Cover SNI mode", "Manual"), async (page, settle) => { await page.getByRole("button", { name: "Fixed SNI domain" }).click(); await settle(); }) },
  { name: "dialog-generate-bad-port", server: server(), steps: all(configuration, press("Generate"), type("Port [1-65535]", "0")) },
  { name: "dialog-issued", server: server(), steps: all(configuration, press("Generate"), type("Name of the Connection", "Phone"), pressIn("Generate QKey", "Generate")) },
  { name: "logs", server: server(), steps: logs },
  { name: "logs-empty", server: server({ data: { "/api/logs": { lines: [], cursor: 0, mode: "normal" } } }), steps: logs },
  { name: "logs-loading", server: server({ pending: ["GET /api/logs"] }), steps: logs },
  { name: "logs-mode-changed", server: server(), steps: all(logs, async (page, settle) => { await page.getByRole("radio", { name: "Minimal" }).click(); await settle(); }) },
  { name: "logs-none", server: server({ data: { "/api/config/logging": { mode: "no-log" } } }), steps: logs },
  { name: "logs-rotated", server: server(), steps: all(logs, press("Rotate")) },
  { name: "dialog-clear-logs", server: server(), steps: all(logs, press("Clear")) },
  { name: "about", server: server(), steps: open("About") },
  { name: "logged-out", server: server(), steps: press("Logout") },
  { name: "keyboard-focus", server: server(), steps: async (page, settle) => { for (let index = 0; index < 6; index += 1) await page.keyboard.press("Tab"); await settle(); } },
  { name: "dashboard-wide", server: server(), options: { width: 1440, height: 1000 } },
  { name: "dashboard-low", server: server(), options: { width: 900, height: 600 } },
  { name: "dashboard-double-density", server: server(), options: { scale: 2 } },
  { name: "configuration-reduced-motion", server: server(), options: { reducedMotion: "reduce" }, steps: all(configuration, choose("Stealth preset", "manual"), keyboard("Escape")) },
];
