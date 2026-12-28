// The admin web interface of a real server with a connected client.
import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { serverConfig, startClient, startServer, temporaryDirectory, waitFor } from "../../tooling/product.js";

test("an operator logs in, changes settings, revokes a connected client and controls the logs", async () => {
  using directory = temporaryDirectory();
  await using server = await startServer(directory.path);
  const { admin } = server;
  /** @param {string} path */
  const status = async (path) => (await admin.request(path)).status;

  expect(await (await admin.request("/")).text()).toBe("<html>admin fixture</html>");
  expect(await status("/api/status")).toBe(401);
  await admin.login();
  expect((await admin.request("/api/csrf")).headers.get("X-CSRF-Token")).toMatch(/^[0-9a-f]+$/);
  expect(await admin.call("/api/admin/auth")).toEqual({ user: admin.user, requires_password_change: false });

  // A new password ends the session. Only the new one works afterwards.
  const next = `${admin.password}_next`;
  await admin.call("/api/admin/auth", { new_username: admin.user, current_password: admin.password, new_password: next });
  expect(await status("/api/status")).toBe(401);
  await expect(admin.login()).rejects.toThrow("HTTP 401");
  admin.password = next;
  await admin.login();

  expect(await admin.call("/api/status")).toMatchObject({ version: expect.any(String), uptime_secs: expect.any(Number), clients_active: 0 });
  expect(await admin.call("/api/clients")).toEqual([]);
  expect(await (await admin.request("/api/metrics")).text()).toContain("quicfuscate_up 1");
  expect(await admin.call("/api/config")).toMatchObject({ config: serverConfig() });

  const issuedAt = Date.now() / 1000;
  const { qkey, expires_at } = await admin.call("/api/qkey", { ttl_seconds: 120 });
  expect(qkey).toStartWith("QKey-");
  expect(expires_at).toBeGreaterThanOrEqual(Math.floor(issuedAt) + 120);
  expect(expires_at).toBeLessThanOrEqual(issuedAt + 125);

  await using client = startClient(directory.path, server, qkey);
  const needs = [server.process, client];
  await waitFor("authenticated client", async () => (await server.metric("quicfuscate_auth_succeeded_total")) === 1, { timeout: 20_000, needs });
  const changed = serverConfig(2000);
  await admin.call("/api/config", { config: changed });
  expect(await admin.call("/api/config")).toMatchObject({ config: changed });
  expect(client.ended).toBe(false); // new settings leave the session alone

  const id = createHash("sha256").update(qkey).digest("hex").slice(0, 12);
  /** @returns {Promise<Record<string, unknown> | undefined>} */
  const listed = async () => (await admin.call("/api/qkeys")).keys.find((/** @type {{ id: string }} */ entry) => entry.id === id);
  expect(await listed()).toMatchObject({ expires_at });
  await admin.call("/api/qkeys/revoke", { id });
  const revoked = await listed();
  expect(!revoked || revoked.revoked || revoked.disabled || revoked.is_revoked).toBeTruthy();
  expect(await client.waitForExit(10_000)).toBe(1);
  expect(client.output).toContain("VPN server closed the connection");
  await waitFor("no stale client", async () => (await admin.call("/api/clients")).length === 0, { timeout: 10_000, needs: [server.process] });

  /** @returns {Promise<{ lines: { msg: string }[], cursor: number }>} */
  const logs = () => admin.call("/api/logs?cursor=0");
  /** @param {{ lines: { msg: string }[] }} page */
  const text = ({ lines }) => lines.map(({ msg }) => msg).join("\n");
  expect(text(await logs())).toContain("127.0.0.1");
  await admin.call("/api/config/logging", { mode: "minimal" });
  const redacted = text(await logs());
  expect(redacted).toContain("<ip>");
  expect(redacted).not.toContain("127.0.0.1");
  await admin.call("/api/config/logging", { mode: "no-log" });
  expect(await logs()).toMatchObject({ lines: [], cursor: 0 });
  await admin.call("/api/config/logging", { mode: "normal" });

  await admin.call("/api/logout", {});
  expect(await status("/api/status")).toBe(401);
  await server.stop();
}, 90_000);
