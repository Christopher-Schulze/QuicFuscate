// Runs the real product executables for process tests and local development: owned process trees,
// observed readiness, bounded output, the admin interfaces and a throwaway TLS identity.
import { generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { UsageError } from "./errors.js";

const WINDOWS = process.platform === "win32";
const OUTPUT_LIMIT = 8 * 1024 * 1024;
const STOP_TIMEOUT = 15_000;
export const SERVER_NAME = "vpn.example.org";

/**
 * Path of a built executable: QF_BINARY for the product, its neighbors for the test probes.
 * @param {string} name
 */
export function executable(name = "quicfuscate") {
  const product = process.env.QF_BINARY;
  if (!product) throw new UsageError("QF_BINARY must point at the built quicfuscate executable");
  const path = name === "quicfuscate" ? resolve(product) : join(dirname(resolve(product)), WINDOWS ? `${name}.exe` : name);
  if (!existsSync(path)) throw new UsageError(`missing executable: ${path}`);
  return path;
}

/** @type {Set<string>} */
const directories = new Set();

/** A private directory that disappears at the end of the `using` scope, or with this process. */
export function temporaryDirectory() {
  const path = mkdtempSync(join(tmpdir(), "qf-product-"));
  directories.add(path);
  guardOwnedState();
  return { path, [Symbol.dispose]: () => removeDirectory(path) };
}

/** @param {string} path */
function removeDirectory(path) {
  rmSync(path, { recursive: true, force: true, maxRetries: 5 });
  directories.delete(path);
}

/**
 * Poll until the probe returns something truthy. Fails at once when a needed process has ended.
 * @template T
 * @param {string} what
 * @param {() => T | Promise<T>} probe
 * @param {{ timeout?: number, needs?: OwnedProcess[] }} [options]
 * @returns {Promise<NonNullable<T>>}
 */
export async function waitFor(what, probe, { timeout = 15_000, needs = [] } = {}) {
  const deadline = performance.now() + timeout;
  let last = "";
  for (;;) {
    try {
      const value = await probe();
      if (value) return value;
      last = "";
    } catch (error) {
      last = `\nlast error: ${error}`;
    }
    const ended = needs.find((owned) => owned.ended);
    if (!ended && performance.now() < deadline) {
      await Bun.sleep(25);
      continue;
    }
    const reason = ended ? `process ended with ${ended.child.signalCode ?? ended.child.exitCode}` : `not reached within ${timeout} ms`;
    throw new Error(`${what}: ${reason}${last}\n${needs.map((owned) => owned.tail()).join("\n")}`);
  }
}

/** @type {Set<OwnedProcess>} */
const running = new Set();
let guarded = false;
let interrupted = false;

/** Whether the user ended this process, for example with Ctrl-C. */
export const wasInterrupted = () => interrupted;

/** End every owned process tree and remove its files when this process ends, also on Ctrl-C or a failing test. */
function guardOwnedState() {
  if (guarded) return;
  guarded = true;
  process.on("exit", () => {
    for (const owned of running) owned.killTree();
    for (const path of directories) removeDirectory(path);
  });
  for (const signal of /** @type {const} */ (["SIGINT", "SIGTERM", "SIGHUP"])) {
    process.once(signal, async () => {
      interrupted = true;
      await Promise.allSettled([...running].map((owned) => owned.stop()));
      process.exit(130);
    });
  }
}

/** One started process including everything it starts itself. */
export class OwnedProcess {
  #text = "";
  #truncated = false;
  /** @type {Promise<void>[]} */
  #readers;

  /**
   * @param {string[]} command literal arguments, never a shell string
   * @param {{ cwd?: string, env?: Record<string, string | undefined>, echo?: boolean }} [options] `echo` passes the output on instead of keeping it
   */
  constructor(command, { cwd, env, echo = false } = {}) {
    guardOwnedState();
    // Unix gets an own process group. Windows keeps the console, so Ctrl-C reaches the child too.
    this.child = Bun.spawn(command, { cwd, env: env ?? process.env, detached: !WINDOWS, stdio: ["ignore", "pipe", "pipe"] });
    running.add(this);
    this.#readers = [this.#capture(this.child.stdout, echo), this.#capture(this.child.stderr, echo)];
    this.exited = this.child.exited.then(async (code) => {
      this.killTree();
      running.delete(this);
      await Promise.all(this.#readers);
      return code;
    });
  }

  /** @param {ReadableStream<Uint8Array>} stream @param {boolean} echo */
  async #capture(stream, echo) {
    const decoder = new TextDecoder();
    for await (const chunk of stream) {
      if (echo) process.stdout.write(chunk);
      else if (this.#text.length < OUTPUT_LIMIT) this.#text += decoder.decode(chunk, { stream: true });
      else this.#truncated = true;
    }
  }

  get ended() {
    return this.child.exitCode !== null || this.child.signalCode !== null;
  }

  /** Everything written so far. A truncated capture proves nothing, so it is an error. */
  get output() {
    if (this.#truncated) throw new Error(`process wrote more than ${OUTPUT_LIMIT} characters`);
    return this.#text;
  }

  tail() {
    return this.#text.split("\n").slice(-60).join("\n");
  }

  killTree() {
    if (WINDOWS) {
      if (!this.ended) Bun.spawnSync(["taskkill", "/PID", String(this.child.pid), "/T", "/F"]);
      return;
    }
    try {
      process.kill(-this.child.pid, "SIGKILL");
    } catch (error) {
      // macOS reports EPERM instead of ESRCH for a group that only holds the unreaped leader.
      if (!["ESRCH", "EPERM"].includes(/** @type {NodeJS.ErrnoException} */ (error).code ?? "")) throw error;
    }
  }

  /**
   * Wait for the process to end by itself.
   * @param {number} [timeout]
   */
  async waitForExit(timeout = STOP_TIMEOUT) {
    const code = await Promise.race([this.exited, Bun.sleep(timeout).then(() => null)]);
    if (code !== null) return code;
    this.killTree();
    await this.exited;
    throw new Error(`process did not end within ${timeout} ms\n${this.tail()}`);
  }

  /** Ask the process to end and return its exit code. Windows has no such signal and ends the tree. */
  async stop() {
    if (!this.ended) {
      if (WINDOWS) this.killTree();
      else this.child.kill("SIGTERM");
    }
    return this.waitForExit();
  }

  async [Symbol.asyncDispose]() {
    this.killTree();
    await this.exited;
  }
}

/** Environment without the caller's product settings and home, so no test depends on or touches them. @param {string} directory */
function productEnvironment(directory) {
  const inherited = Object.entries(process.env).filter(([name]) => !name.startsWith("QUICFUSCATE_"));
  return { .../** @type {Record<string, string>} */ (Object.fromEntries(inherited)), HOME: directory, USERPROFILE: directory, RUST_LOG: "info", QUICFUSCATE_CONTROLLER: "0" };
}

/**
 * Start a built executable with a clean environment inside its temporary directory.
 * @param {string} directory
 * @param {string[]} command executable name and arguments
 * @param {Record<string, string | undefined>} [env]
 * @param {boolean} [echo]
 */
export function startProduct(directory, [name, ...args], env = {}, echo = false) {
  return new OwnedProcess([...(name === "bash" ? [name] : [executable(name)]), ...args], { cwd: directory, echo, env: { ...productEnvironment(directory), ...env } });
}

/**
 * Run a built executable to its end.
 * @param {string} directory
 * @param {string[]} command executable name and arguments
 * @param {Record<string, string | undefined>} [env]
 */
export async function runProduct(directory, command, env) {
  await using owned = startProduct(directory, command, env);
  const code = await owned.waitForExit(30_000);
  return { code, output: owned.output };
}

/** @param {"tcp" | "udp"} kind */
export async function freePort(kind) {
  if (kind === "udp") {
    const socket = await Bun.udpSocket({ hostname: "127.0.0.1" });
    const { port } = socket;
    socket.close();
    return port;
  }
  const listener = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
  const { port } = listener;
  listener.stop(true);
  return port;
}

// ---- TLS identity ----

/** @param {number} tag @param {(Uint8Array | number[])[]} parts */
function der(tag, ...parts) {
  const body = Buffer.concat(parts.map((part) => Uint8Array.from(part)));
  const size = body.length < 128 ? [body.length] : body.length < 256 ? [0x81, body.length] : [0x82, body.length >> 8, body.length & 0xff];
  return Buffer.concat([Uint8Array.from([tag, ...size]), body]);
}
const [SEQUENCE, OID, OCTETS, BITS, INTEGER] = [0x30, 0x06, 0x04, 0x03, 0x02];
const CRITICAL = [0x01, 0x01, 0xff];
const ECDSA_SHA256 = der(SEQUENCE, der(OID, [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]));

/** @param {number} id last arc below 2.5.29 @param {Uint8Array} value @param {number[]} [critical] */
const extension = (id, value, critical = []) => der(SEQUENCE, der(OID, [0x55, 0x1d, id]), critical, der(OCTETS, value));
/** @param {string} name */
const commonName = (name) => der(SEQUENCE, der(0x31, der(SEQUENCE, der(OID, [0x55, 0x04, 0x03]), der(0x0c, Buffer.from(name)))));
/** @param {number} days from now */
const utcTime = (days) => der(0x17, Buffer.from(`${new Date(Date.now() + days * 86_400_000).toISOString().replace(/[-:T]|\.\d+/g, "").slice(2)}`));
/** @param {string} label @param {Uint8Array} bytes */
const pem = (label, bytes) => `-----BEGIN ${label}-----\n${Buffer.from(bytes).toString("base64").replace(/.{64}(?=.)/g, "$&\n")}\n-----END ${label}-----\n`;

/** @param {{ subject: string, issuer: string, publicKey: import("node:crypto").KeyObject, signer: import("node:crypto").KeyObject, extensions: Uint8Array[] }} options */
function certificate({ subject, issuer, publicKey, signer, extensions }) {
  const body = der(
    SEQUENCE,
    der(0xa0, der(INTEGER, [2])), der(INTEGER, [0x01, ...randomBytes(15)]), ECDSA_SHA256, commonName(issuer),
    der(SEQUENCE, utcTime(-1), utcTime(1)), commonName(subject), publicKey.export({ type: "spki", format: "der" }),
    der(0xa3, der(SEQUENCE, ...extensions)),
  );
  return pem("CERTIFICATE", der(SEQUENCE, body, ECDSA_SHA256, der(BITS, [0], sign("sha256", body, signer))));
}

/** Write ca.crt, server.crt and server.key, valid for one day and only for loopback and the front domain. @param {string} directory */
export function writeTlsIdentity(directory) {
  const issuer = "QuicFuscate Test CA";
  const [authority, server] = [0, 1].map(() => generateKeyPairSync("ec", { namedCurve: "P-256" }));
  const signer = authority.privateKey;
  const names = [...[SERVER_NAME, "localhost"].map((name) => der(0x82, Buffer.from(name))), der(0x87, [127, 0, 0, 1])];
  const ca = certificate({
    subject: issuer, issuer, publicKey: authority.publicKey, signer,
    extensions: [extension(19, der(SEQUENCE, CRITICAL, der(INTEGER, [0])), CRITICAL), extension(15, der(BITS, [1, 0x06]), CRITICAL)],
  });
  const leaf = certificate({
    subject: SERVER_NAME, issuer, publicKey: server.publicKey, signer,
    extensions: [
      extension(19, der(SEQUENCE), CRITICAL),
      extension(15, der(BITS, [7, 0x80]), CRITICAL),
      extension(37, der(SEQUENCE, der(OID, [0x2b, 6, 1, 5, 5, 7, 3, 1]))),
      extension(17, der(SEQUENCE, ...names)),
    ],
  });
  writeFileSync(join(directory, "ca.crt"), ca);
  writeFileSync(join(directory, "server.crt"), leaf);
  writeFileSync(join(directory, "server.key"), server.privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
}

// ---- admin interfaces ----

/** @typedef {{ success: boolean, message?: string, data?: any }} AdminResponse */

/** Browser-like client of the admin web interface. */
export class AdminClient {
  #cookie = "";
  #csrf = "";

  /** @param {string} origin @param {string} [password] */
  constructor(origin, password = `Test_${randomBytes(12).toString("hex")}`) {
    this.origin = origin;
    this.password = password;
    this.user = "test-admin";
  }

  /** @param {string} path @param {unknown} [body] sent as POST when given */
  async request(path, body) {
    const response = await fetch(`${this.origin}${path}`, {
      method: body === undefined ? "GET" : "POST",
      headers: {
        Cookie: this.#cookie, Origin: this.origin, "Content-Type": "application/json",
        "X-CSRF-Token": this.#csrf, "X-CSRF-Nonce": randomBytes(8).toString("hex"),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(10_000),
    });
    const cookie = response.headers.getSetCookie()[0];
    if (cookie) this.#cookie = cookie.split(";")[0];
    this.#csrf = response.headers.get("X-CSRF-Token") ?? this.#csrf;
    return response;
  }

  /** @param {string} path @param {unknown} [body] @returns {Promise<any>} the `data` of a successful answer */
  async call(path, body) {
    const response = await this.request(path, body);
    const text = await response.text();
    const answer = /** @type {AdminResponse} */ (response.headers.get("Content-Type")?.startsWith("application/json") ? JSON.parse(text) : { success: false, message: text });
    if (!response.ok || !answer.success) throw new Error(`${path}: HTTP ${response.status} ${answer.message}`);
    return answer.data;
  }

  login() {
    return this.call("/api/login", { username: this.user, password: this.password });
  }
}

/**
 * Send one command to the Unix admin socket.
 * @param {string} path
 * @param {{ cmd: string, [key: string]: unknown }} command
 * @returns {Promise<AdminResponse>}
 */
export function adminSocket(path, command) {
  return new Promise((done, fail) => {
    let text = "";
    const socket = connect(path, () => socket.write(`${JSON.stringify(command)}\n`));
    socket.setEncoding("utf8").setTimeout(5000, () => socket.destroy(new Error("admin socket timed out")));
    socket.on("data", (chunk) => { text += chunk; });
    socket.on("error", fail);
    socket.on("close", () => {
      if (text.endsWith("\n")) done(JSON.parse(text));
      else fail(new Error(`incomplete admin socket answer: ${text}`));
    });
  });
}

/** Sample values of a Prometheus text by full series name. @param {string} text */
export function parseMetrics(text) {
  return new Map(text.split("\n").flatMap((line) => {
    const [, series, value] = /^([^#\s]\S*) (\S+)$/.exec(line) ?? [];
    return series ? [/** @type {[string, number]} */ ([series, Number(value)])] : [];
  }));
}

// ---- server ----

/** Startup settings without process-wide memory locking, which unprivileged hosts refuse. @param {number} [graceMs] */
export const serverConfig = (graceMs = 1000) => `[engine]\nmode = "server"\nshutdown_timeout_ms = ${graceMs}\n\n[security]\nlock_memory = false\n`;

/** @typedef {{ config?: string, env?: Record<string, string>, webPort?: number, webRoot?: string, password?: string, echo?: boolean, lockedKiB?: number }} ServerOptions `lockedKiB` limits the memory that the server may lock */

/**
 * Prepare the directory and the command line of a loopback server. Existing files of a restart are kept.
 * @param {string} directory
 * @param {ServerOptions} options
 */
async function serverLaunch(directory, { config = serverConfig(), env = {}, webPort, webRoot = join(directory, "web"), password }) {
  /** @param {string} name */
  const path = (name) => join(directory, name);
  if (!existsSync(path("server.crt"))) writeTlsIdentity(directory);
  writeFileSync(path("server.toml"), config);
  if (!existsSync(webRoot)) {
    mkdirSync(webRoot, { recursive: true });
    writeFileSync(join(webRoot, "index.html"), "<html>admin fixture</html>");
  }
  const [port, metricsPort] = [await freePort("udp"), await freePort("tcp")];
  const web = `127.0.0.1:${webPort ?? (await freePort("tcp"))}`;
  const admin = new AdminClient(`http://${web}`, password);
  const command = [
    "quicfuscate", "server", "--listen", `127.0.0.1:${port}`, "--public-address", "127.0.0.1", "--metrics-port", String(metricsPort),
    "--cert", path("server.crt"), "--key", path("server.key"),
    "--config", path("server.toml"), "--qkey-store", path("qkeys.json"), "--audit-log", path("audit.ndjson"),
    "--admin-web", web, "--admin-web-root", webRoot,
    "--admin-web-user", admin.user, "--admin-web-password", admin.password,
    ...(WINDOWS ? [] : ["--admin-socket", path("admin.sock")]),
    "--pool-capacity", "32", "--disable-doh", "--no-drop-privileges",
  ];
  return { admin, command, env: { ...env, ...(WINDOWS ? { QUICFUSCATE_ENABLE_ADMIN_SHUTDOWN: "1" } : {}) }, port, metricsPort };
}

/**
 * Start a server that must refuse to run, and return its output.
 * @param {string} directory
 * @param {ServerOptions} [options]
 */
export async function refusedServer(directory, options = {}) {
  const { command, env } = await serverLaunch(directory, options);
  const [name, ...args] = command;
  const limited = options.lockedKiB === undefined ? command : ["bash", "-c", 'ulimit -l "$0" && exec "$@"', String(options.lockedKiB), executable(name), ...args];
  const { code, output } = await runProduct(directory, limited, env);
  if (code === 0) throw new Error(`server ended successfully instead of refusing to start\n${output}`);
  return output;
}

/**
 * Start a server and wait until it answers on every interface.
 * @param {string} directory
 * @param {ServerOptions} [options]
 */
export async function startServer(directory, options = {}) {
  const { admin, command, env, port, metricsPort } = await serverLaunch(directory, options);
  const owned = startProduct(directory, command, env, options.echo);
  const socketPath = join(directory, "admin.sock");
  const server = {
    admin, port, socketPath, process: owned,
    /** @param {string} path */
    observe: async (path) => {
      const response = await fetch(`http://127.0.0.1:${metricsPort}${path}`, { signal: AbortSignal.timeout(5000) });
      if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
      return response.text();
    },
    /** @param {string} series */
    metric: async (series) => {
      const value = parseMetrics(await server.observe("/metrics")).get(series);
      if (value === undefined) throw new Error(`missing metric: ${series}`);
      return value;
    },
    /** Wait for an exact value. @param {string} series @param {number} expected @param {number} [timeout] */
    reaches: (series, expected, timeout = 5000) =>
      waitFor(`${series} = ${expected}`, async () => {
        const value = await server.metric(series);
        if (value !== expected) throw new Error(`value is ${value}`);
        return true;
      }, { timeout, needs: [owned] }),
    /** Issue a credential through the admin interface. */
    issueQKey: async () => {
      await admin.login();
      return /** @type {{ qkey: string, expires_at: number }} */ (await admin.call("/api/qkey", { ttl_seconds: 120 }));
    },
    /** End the server the way an operator does and require success. */
    stop: async () => {
      if (WINDOWS) {
        await admin.login();
        await admin.call("/api/shutdown", {});
      }
      const code = await (WINDOWS ? owned.waitForExit() : owned.stop());
      if (code !== 0) throw new Error(`server ended with ${code}\n${owned.tail()}`);
    },
    [Symbol.asyncDispose]: () => owned[Symbol.asyncDispose](),
  };
  try {
    await waitFor("server readiness", async () => {
      await server.observe("/health");
      return (await admin.request("/")).ok && (WINDOWS || existsSync(socketPath));
    }, { timeout: 30_000, needs: [owned] });
  } catch (error) {
    await owned[Symbol.asyncDispose]();
    throw error;
  }
  return server;
}

/**
 * Start the product client against a loopback server.
 * @param {string} directory
 * @param {{ port: number }} server
 * @param {string} qkey
 */
export function startClient(directory, server, qkey) {
  return startProduct(directory, [
    "quicfuscate", "client", "--remote", `127.0.0.1:${server.port}`, "--qkey", qkey,
    "--ca-file", join(directory, "ca.crt"), "--no-utls", "--verify-peer", "--disable-doh", "--disable-fronting",
  ]);
}
