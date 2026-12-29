// Reload, drain and orderly close between a real server and two real clients.
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { runProduct, serverConfig, startClient, startServer, temporaryDirectory, waitFor } from "../../tooling/product.js";

const GRACE_MS = 5000;

test.skipIf(process.platform === "win32")("SIGHUP keeps sessions, drain refuses newcomers and closes the rest at its deadline (Windows has no SIGHUP or SIGTERM)", async () => {
  using directory = temporaryDirectory();
  await using server = await startServer(directory.path, { config: serverConfig(GRACE_MS), env: { QUICFUSCATE_ENABLE_ADMIN_SHUTDOWN: "1" } });
  const { admin } = server;
  const { qkey } = await server.issueQKey();
  await using leaving = startClient(directory.path, server, qkey);
  await using staying = startClient(directory.path, server, qkey);
  const needs = [server.process, leaving, staying];
  await waitFor("two authenticated clients", async () => (await server.metric("quicfuscate_auth_succeeded_total")) === 2, { timeout: 20_000, needs });
  const before = await admin.call("/api/status");
  expect(before.clients_active).toBe(2);

  server.process.child.kill("SIGHUP");
  await waitFor("reload", () => /Configuration reloaded successfully \(SIGHUP\): scope=NextConnectionOnly.*active_sessions_unchanged=2/.test(server.process.output), { needs });
  expect(await admin.call("/api/drain/status")).toEqual({ state: "running", active_connections: 2, grace_period_ms: GRACE_MS, drain_elapsed_ms: 0 });

  const started = performance.now();
  await admin.call("/api/drain", {});
  expect(await admin.call("/api/drain/status")).toMatchObject({ state: "draining", active_connections: 2, grace_period_ms: GRACE_MS });

  const newcomer = await Bun.udpSocket({ hostname: "127.0.0.1" });
  newcomer.send("new-connection-attempt", server.port, "127.0.0.1");
  const refused = await waitFor("refused newcomer", async () => {
    const status = await admin.call("/api/status");
    return status.connections_rejected > before.connections_rejected && status;
  }, { timeout: 2000, needs });
  newcomer.close();
  expect(refused).toMatchObject({ clients_active: 2, connections_rejected: before.connections_rejected + 1 });

  expect(await leaving.stop()).toBe(0);
  await waitFor("closed client", async () => (await admin.call("/api/drain/status")).active_connections === 1, { timeout: 4000, needs: [server.process, staying] });

  expect(await server.process.waitForExit(GRACE_MS + 3000)).toBe(0);
  const elapsed = performance.now() - started;
  expect(elapsed).toBeGreaterThanOrEqual(GRACE_MS - 100);
  expect(elapsed).toBeLessThan(GRACE_MS + 2000);

  // The close frame arrived, so the client ends at once and stays fail-closed.
  expect(await staying.waitForExit(3000)).toBe(1);
  expect(staying.output).toContain("VPN server closed the connection; firewall remains fail-closed");
  expect(leaving.output).not.toContain("Client shutdown frame flush failed");
  const log = server.process.output;
  expect(log).toContain(`Server drain started (reason=admin_drain, grace_ms=${GRACE_MS})`);
  expect(log).toContain("Server drain complete (active_clients=1");
  expect(log).toContain("Server stopped");
  expect(log).not.toMatch(/Failed to flush shutdown frame|Final shutdown frame flush exceeded/);

  const auditLog = join(directory.path, "audit.ndjson");
  expect((await runProduct(directory.path, ["quicfuscate", "verify-audit-log", auditLog])).code).toBe(0);
  const audit = readFileSync(auditLog, "utf8");
  expect(audit).toMatch(/SIGHUP triggered next-connection-only config reload.*; 2 active sessions unchanged/);
  const events = audit.trim().split("\n").map((line) => JSON.parse(line).event);
  const minimum = { client_authenticated: 2, admin_action: 1, config_reloaded: 1, connection_established: 2, connection_closed: 1 };
  for (const [event, count] of Object.entries(minimum)) expect([event, events.filter((name) => name === event).length >= count]).toEqual([event, true]);
}, 90_000);
