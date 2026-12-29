// Backoff, block, recovery and pruning of failed QKey logins, driven by real packets.
import { createHash } from "node:crypto";
import { expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { refusedServer, runProduct, startServer, temporaryDirectory } from "../../tooling/product.js";

const MAX_CPU_MICROSECONDS = 10_000_000;
const ZERO = {
  attempts_total: 0, succeeded_total: 0, failed_total: 0, backoff_rejected_total: 0, blocked_rejected_total: 0,
  capacity_rejected_total: 0, abandoned_total: 0,
};

/** @param {number} blockSeconds */
const policy = (blockSeconds) => ({
  QUICFUSCATE_AUTH_POLICY_ENABLED: "true", QUICFUSCATE_AUTH_BACKOFF_AFTER_FAILURES: "2", QUICFUSCATE_AUTH_BACKOFF_BASE_MS: "500",
  QUICFUSCATE_AUTH_BACKOFF_MAX_MS: "1000", QUICFUSCATE_AUTH_BLOCK_AFTER_FAILURES: "4", QUICFUSCATE_AUTH_BLOCK_DURATION_SECS: String(blockSeconds),
  QUICFUSCATE_AUTH_IDLE_TIMEOUT_SECS: "3", QUICFUSCATE_AUTH_PRUNE_INTERVAL_SECS: "1", QUICFUSCATE_AUTH_MAX_TRACKED_IPS: "16",
  QUICFUSCATE_AUTH_MAX_PENDING_PER_IP: "4",
});

/** Start a server together with an attacker and a legitimate client of it. @param {string} directory @param {number} blockSeconds */
async function startScenario(directory, blockSeconds) {
  const server = await startServer(directory, { env: policy(blockSeconds) });
  const { qkey } = await server.issueQKey();
  const client = ["qf-e2e-client", "--qkey", qkey, "--ca-file", join(directory, "ca.crt"), "--timeout-ms", "5000"];
  const issued = createHash("sha256").update(qkey).digest("hex").slice(0, 12);
  const wrong = issued === "000000000000" ? "ffffffffffff" : "000000000000";
  /** @param {keyof typeof ZERO} name @param {number} value */
  const counts = (name, value) => server.reaches(`quicfuscate_auth_${name}`, value);
  const scenario = {
    server, qkey, counts,
    /** Send Initials with an unknown credential. */
    attack: async (count = 1) => {
      const { output } = await runProduct(directory, [...client, "--initial-token", wrong, "--initial-only", "--initial-count", String(count), "--initial-interval-us", "2000"]);
      expect(output).toContain(`initial-sent count=${count}\n`);
    },
    /** @param {string[]} args */
    connect: async (...args) => {
      const { code, output } = await runProduct(directory, [...client, ...args]);
      expect(output).toContain("connected\n");
      expect(code).toBe(0);
    },
    /** Two failures, then backoff of 500 ms and 1000 ms, then the fourth failure that blocks. */
    failUntilBlocked: async () => {
      await scenario.attack();
      await counts("failed_total", 1);
      // The second packet follows within milliseconds, so it always meets the delay of the first.
      await scenario.attack(2);
      await counts("failed_total", 2);
      await counts("backoff_rejected_total", 1);
      await Bun.sleep(600);
      await scenario.attack(2);
      await counts("failed_total", 3);
      await counts("backoff_rejected_total", 2);
      await Bun.sleep(1100);
      await scenario.attack();
      await counts("failed_total", 4);
    },
    totals: async () => Object.fromEntries(await Promise.all(Object.keys(ZERO).map(async (name) => [name, await server.metric(`quicfuscate_auth_${name}`)]))),
    /** Audit events by denial reason, plus successful logins. Read after the server has ended. */
    audit: () => {
      const events = readFileSync(join(directory, "audit.ndjson"), "utf8").trim().split("\n").map((line) => JSON.parse(line));
      /** @param {string} reason */
      const denied = (reason) => events.filter((event) => event.reason === reason).length;
      return {
        failed: denied("qkey_initial_auth_denied"), backoff: denied("qkey_auth_backoff"), blocked: denied("qkey_auth_blocked"),
        succeeded: events.filter(({ event }) => event === "client_authenticated").length,
      };
    },
    [Symbol.asyncDispose]: () => server[Symbol.asyncDispose](),
  };
  return scenario;
}

test("an invalid policy stops the start before any state exists", async () => {
  using directory = temporaryDirectory();
  const output = await refusedServer(directory.path, { env: { QUICFUSCATE_AUTH_BACKOFF_AFTER_FAILURES: "0" } });
  expect(output).toContain("auth backoff threshold must be at least 1");
  for (const name of ["admin.sock", "qkeys.json", "audit.ndjson"]) expect(existsSync(join(directory.path, name))).toBe(false);
}, 60_000);

test("a source is delayed, blocked, admitted again after the block and finally forgotten", async () => {
  using directory = temporaryDirectory();
  await using scenario = await startScenario(directory.path, 2);
  const { server, counts } = scenario;
  expect(await scenario.totals()).toEqual(ZERO);
  expect(await server.metric("quicfuscate_auth_state_tracked_ips")).toBe(0);
  expect(await server.metric("quicfuscate_auth_state_pruned_total")).toBe(0);

  await scenario.failUntilBlocked();
  await scenario.attack();
  await counts("blocked_rejected_total", 1);
  await Bun.sleep(2200);
  await scenario.connect();
  await counts("succeeded_total", 1);
  // The success reset the history, so the next failure is a first one and is not delayed.
  await scenario.attack();
  await counts("failed_total", 5);
  expect(await scenario.totals()).toEqual({ ...ZERO, attempts_total: 9, succeeded_total: 1, failed_total: 5, backoff_rejected_total: 2, blocked_rejected_total: 1 });

  await server.reaches("quicfuscate_auth_state_tracked_ips", 0, 10_000);
  expect(await server.metric("quicfuscate_auth_state_pruned_total")).toBeGreaterThanOrEqual(1);
  await server.stop();
  expect(scenario.audit()).toEqual({ failed: 5, backoff: 2, blocked: 1, succeeded: 1 });
}, 90_000);

test("a flood from a blocked source is counted exactly and costs little", async () => {
  using directory = temporaryDirectory();
  await using scenario = await startScenario(directory.path, 300);
  const { server } = scenario;
  await scenario.failUntilBlocked();
  await scenario.attack(94);
  await scenario.counts("attempts_total", 100);
  expect(await scenario.totals()).toEqual({ ...ZERO, attempts_total: 100, failed_total: 4, backoff_rejected_total: 2, blocked_rejected_total: 94 });
  expect(await server.metric("quicfuscate_auth_state_tracked_ips")).toBe(1);
  expect(await server.metric("quicfuscate_rate_limited_total")).toBe(96);
  await server.stop();
  expect(scenario.audit()).toEqual({ failed: 4, backoff: 2, blocked: 94, succeeded: 0 });
  expect(server.process.output).not.toContain(scenario.qkey);
  expect(Number(server.process.child.resourceUsage()?.cpuTime.total)).toBeLessThanOrEqual(MAX_CPU_MICROSECONDS);
}, 90_000);

test.skipIf(process.platform === "darwin")("a blocked source does not affect another address (macOS has no second loopback address by default)", async () => {
  using directory = temporaryDirectory();
  await using scenario = await startScenario(directory.path, 300);
  await scenario.failUntilBlocked();
  await scenario.connect("--local", "127.0.0.2:0");
  await scenario.counts("succeeded_total", 1);
  await scenario.attack();
  await scenario.counts("blocked_rejected_total", 1);
}, 90_000);
