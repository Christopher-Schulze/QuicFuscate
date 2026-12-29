// DDoS admission, GeoIP and blacklist behavior of the real server and its policy probe.
import { expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { adminSocket, freePort, refusedServer, runProduct, startProduct, startServer, temporaryDirectory, waitFor, writeTlsIdentity } from "../../tooling/product.js";
import { verifySha256 } from "../../tooling/tools.js";

const ACTIVE = "quicfuscate_ddos_active";
const ACTIVATED = 'quicfuscate_ddos_transitions_total{transition="activated"}';
const CLEARED = 'quicfuscate_ddos_transitions_total{transition="cleared"}';
const RETRY_ISSUED = 'quicfuscate_ddos_retry_total{outcome="issued"}';
const RETRY_VALIDATED = 'quicfuscate_ddos_retry_total{outcome="validated"}';
const MAX_MEMORY_GROWTH = 64 * 1024 * 1024;
const MAX_CPU_MICROSECONDS = 15_000_000;

/** Official MaxMind test databases of one fixed revision. */
const DATABASES = {
  Country: "b37601903448683d241af52893c8cbf0fed461e0cdebe0bfaca01891fdeb6db9",
  City: "ed972738e4e03a3e56e12041a6af4d91592249d110f7e4a647e5f2fa0e639c09",
};

/** Download once into the user cache and verify on every use. @param {keyof typeof DATABASES} kind */
async function database(kind) {
  const sha256 = DATABASES[kind];
  const directory = join(process.env.QF_CACHE ?? join(homedir(), ".cache", "quicfuscate"), "fixtures");
  const path = join(directory, `${sha256}.mmdb`);
  if (!existsSync(path)) {
    const response = await fetch(`https://raw.githubusercontent.com/maxmind/MaxMind-DB/7ef0ff7a28a05d08020fe1a7d9902d2b71f8bc1b/test-data/GeoIP2-${kind}-Test.mmdb`);
    if (!response.ok) throw new Error(`cannot download the ${kind} test database: HTTP ${response.status}`);
    const bytes = new Uint8Array(await response.arrayBuffer());
    verifySha256(bytes, sha256, kind);
    mkdirSync(directory, { recursive: true });
    await Bun.write(`${path}.${process.pid}`, bytes);
    renameSync(`${path}.${process.pid}`, path);
  }
  verifySha256(readFileSync(path), sha256, kind);
  return path;
}

/** @param {string} path */
const geoip = (path) => ({ QUICFUSCATE_GEOIP_DB_PATH: path, QUICFUSCATE_GEOIP_BLOCKED_COUNTRIES: "GB" });

test("a verified country database blocks exactly the configured country", async () => {
  using directory = temporaryDirectory();
  const { code, output } = await runProduct(directory.path, [
    "qf-ddos-policy-probe", "geoip", "--database", await database("Country"), "--blocked-country", "GB",
    "--expect-blocked", "81.2.69.142", "--expect-allowed", "89.160.20.128",
  ]);
  expect(output).toContain('"status":"active"');
  expect(code).toBe(0);
}, 60_000);

test("a database of another kind stops the server start", async () => {
  using directory = temporaryDirectory();
  expect(await refusedServer(directory.path, { env: geoip(await database("City")) })).toContain("has unsupported type");
}, 60_000);

test.skipIf(process.platform === "win32" || process.getuid?.() === 0)("an unreadable database stops the server start (needs file modes that bind the user)", async () => {
  using directory = temporaryDirectory();
  const path = join(directory.path, "country.mmdb");
  await Bun.write(path, Bun.file(await database("Country")));
  chmodSync(path, 0o000);
  expect(await refusedServer(directory.path, { env: geoip(path) })).toContain("GeoIP database is unreadable");
}, 60_000);

test("the blacklist syncs over verified HTTPS and survives a restart with a dead feed", async () => {
  using directory = temporaryDirectory();
  writeTlsIdentity(directory.path);
  /** @param {string} name */
  const path = (name) => join(directory.path, name);
  using feed = Bun.serve({
    hostname: "127.0.0.1", port: 0, tls: { cert: Bun.file(path("server.crt")), key: Bun.file(path("server.key")) },
    fetch: () => new Response("# controlled feed\n203.0.113.7\n2001:db8::7\n"),
  });
  const { code, output } = await runProduct(directory.path, [
    "qf-ddos-policy-probe", "blacklist", "--sync-url", `https://127.0.0.1:${feed.port}/blocklist.txt`,
    "--failure-url", `https://127.0.0.1:${await freePort("tcp")}/unreachable`, "--cache", path("cache.json"), "--ca-certificate", path("ca.crt"),
    "--expected-entries", "2", "--expect-blocked", "203.0.113.7", "--expect-blocked", "2001:db8::7", "--expect-allowed", "198.51.100.7",
  ]);
  expect(output).toContain('"failed_refresh_preserved_last_known_good":true');
  expect(code).toBe(0);
}, 60_000);

test("a flood turns on Retry for new clients only, then clears within the resource budget", async () => {
  using directory = temporaryDirectory();
  const env = {
    ...geoip(await database("Country")),
    QUICFUSCATE_DDOS_ENABLED: "true", QUICFUSCATE_DDOS_SAMPLE_INTERVAL_MS: "100", QUICFUSCATE_DDOS_ACTIVATION_WINDOW_MS: "200",
    QUICFUSCATE_DDOS_CLEAR_WINDOW_MS: "2000", QUICFUSCATE_DDOS_EWMA_ALPHA: "0.1", QUICFUSCATE_DDOS_SPIKE_MULTIPLIER: "2",
    QUICFUSCATE_DDOS_CLEAR_FACTOR: "1.1", QUICFUSCATE_DDOS_ENHANCED_PACKET_COST: "2", QUICFUSCATE_DDOS_RETRY_ENABLED: "true",
    QUICFUSCATE_DDOS_RETRY_TOKEN_LIFETIME_SECS: "10",
  };

  // The idle server proves the reported GeoIP state and gives the memory baseline.
  const password = "One_password_for_both_runs_1";
  await using idle = await startServer(directory.path, { env, password });
  expect(JSON.parse(await idle.observe("/health"))).toMatchObject({ geoip_status: "active" });
  for (const [state, value] of /** @type {const} */ ([["active", 1], ["disabled", 0], ["failed", 0]])) {
    expect(await idle.metric(`quicfuscate_geoip_activation{state="${state}"}`)).toBe(value);
  }
  if (process.platform !== "win32") {
    expect(await adminSocket(idle.socketPath, { cmd: "status" })).toMatchObject({ success: true, data: { geoip: { active: true, status: "active" } } });
  }
  await idle.stop();

  // The server stores the credentials of its first start, and they win over the flags of later ones.
  await using server = await startServer(directory.path, { env, password });
  for (const series of [ACTIVE, ACTIVATED, CLEARED, RETRY_ISSUED, RETRY_VALIDATED]) expect(await server.metric(series)).toBe(0);
  const { qkey } = await server.issueQKey();
  const client = ["qf-e2e-client", "--qkey", qkey, "--ca-file", join(directory.path, "ca.crt")];
  const floodSource = `127.0.0.1:${await freePort("udp")}`;
  /** @param {number} count @param {number} intervalMicroseconds */
  const sendInitials = async (count, intervalMicroseconds) => {
    const { output } = await runProduct(directory.path, [
      ...client, "--initial-only", "--initial-count", String(count), "--initial-interval-us", String(intervalMicroseconds), "--local", floodSource,
    ]);
    expect(output).toContain(`initial-sent count=${count}\n`);
  };

  await Bun.sleep(300); // a few empty sample intervals before the baseline
  // Short enough to end within the activation window on a slow machine too. Otherwise it is a flood itself.
  await sendInitials(20, 100);
  await waitFor("baseline rate", async () => (await server.metric("quicfuscate_ddos_current_pps")) >= 1, { timeout: 5000, needs: [server.process] });
  await Bun.sleep(110); // one full sample interval

  await using established = startProduct(directory.path, [...client, "--timeout-ms", "8000", "--hold-ms", "12000"]);
  await waitFor("established client", () => established.output.includes("connected\n"), { needs: [established, server.process] });
  expect(await server.metric(RETRY_ISSUED)).toBe(0);

  await sendInitials(800, 1000);
  await server.reaches(ACTIVE, 1);
  await server.reaches(ACTIVATED, 1);
  await waitFor("first Retry", async () => (await server.metric(RETRY_ISSUED)) >= 1, { timeout: 5000, needs: [server.process, established] });

  const issuedBefore = await server.metric(RETRY_ISSUED);
  const newcomer = await runProduct(directory.path, [...client, "--timeout-ms", "8000"]);
  expect(newcomer.output).toContain("connected\n");
  await waitFor("validated Retry", async () => (await server.metric(RETRY_VALIDATED)) >= 1, { timeout: 5000, needs: [server.process, established] });
  expect(await server.metric(RETRY_ISSUED)).toBeGreaterThan(issuedBefore);

  await server.reaches(ACTIVE, 0);
  await server.reaches(CLEARED, 1);
  const issuedAtClear = await server.metric(RETRY_ISSUED);
  // The client that was connected before the flood keeps two-way traffic and never sees a Retry.
  expect(await established.waitForExit(20_000)).toBe(0);
  expect(established.output).toMatch(/^hold-proof duration_ms=\d+ pings=[1-9]\d* sent=[1-9]\d* recv=[1-9]\d* established=1$/m);
  expect(await server.metric(RETRY_ISSUED)).toBe(issuedAtClear);

  await server.stop();
  expect(server.process.output).not.toContain(qkey);
  const [before, after] = [idle, server].map((each) => each.process.child.resourceUsage());
  if (!before || !after) throw new Error("no resource usage of an ended server");
  expect(after.maxRSS - before.maxRSS).toBeLessThanOrEqual(MAX_MEMORY_GROWTH);
  expect(Number(after.cpuTime.total)).toBeLessThanOrEqual(MAX_CPU_MICROSECONDS);
}, 120_000);
