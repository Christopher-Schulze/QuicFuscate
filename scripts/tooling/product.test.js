import { expect, test } from "bun:test";
import { X509Certificate } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";
import { AdminClient, adminSocket, FRONT_DOMAIN, freePort, OwnedProcess, parseMetrics, temporaryDirectory, waitFor, writeTlsIdentity } from "./product.js";

/** @param {string} source */
const script = (source) => [process.execPath, "-e", source];
/** Starts a child that starts a grandchild, and prints the grandchild's PID. */
const FAMILY = `const child = Bun.spawn([process.execPath, "-e", "await Bun.sleep(60000)"]); console.log("child " + child.pid); await Bun.sleep(60000);`;
/** @param {number} pid */
const alive = (pid) => {
  try {
    return process.kill(pid, 0);
  } catch {
    return false;
  }
};

test("captures both streams, the exit code and the resources of an ended process", async () => {
  await using owned = new OwnedProcess(script(`console.log("out ü"); console.error("err"); process.exit(3)`));
  expect(await owned.waitForExit()).toBe(3);
  expect(owned.output).toContain("out ü");
  expect(owned.output).toContain("err");
  expect(owned.child.resourceUsage()?.maxRSS).toBeGreaterThan(1024 * 1024);
});

test("a wait fails at once when the process ends, and at its deadline otherwise", async () => {
  await using ended = new OwnedProcess(script(`console.log("last words"); process.exit(7)`));
  await expect(waitFor("readiness", () => false, { needs: [ended] })).rejects.toThrow(/readiness: process ended with 7[^]*last words/);
  await expect(waitFor("value", () => { throw new Error("refused"); }, { timeout: 50 })).rejects.toThrow(/within 50 ms[^]*refused/);
});

test("ending a process also ends what it started", async () => {
  await using owned = new OwnedProcess(script(FAMILY));
  const grandchild = Number((await waitFor("grandchild", () => /child (\d+)/.exec(owned.output), { needs: [owned] }))[1]);
  expect(alive(grandchild)).toBe(true);
  await owned.stop();
  await waitFor("grandchild exit", () => !alive(grandchild));
});

test.skipIf(process.platform === "win32")("Ctrl-C ends every owned process tree (signals between processes are Unix only)", async () => {
  const source = `import { OwnedProcess } from ${JSON.stringify(join(import.meta.dir, "product.js"))};
    new OwnedProcess([process.execPath, "-e", ${JSON.stringify(FAMILY)}], { echo: true }); await Bun.sleep(60000);`;
  await using parent = new OwnedProcess(script(source));
  const grandchild = Number((await waitFor("grandchild", () => /child (\d+)/.exec(parent.output), { needs: [parent] }))[1]);
  parent.child.kill("SIGINT");
  expect(await parent.waitForExit()).toBe(130);
  await waitFor("grandchild exit", () => !alive(grandchild));
});

test("the TLS identity is accepted by a verifying client and only for its names", async () => {
  using directory = temporaryDirectory();
  writeTlsIdentity(directory.path);
  /** @param {string} name */
  const read = (name) => readFileSync(join(directory.path, name), "utf8");
  const [ca, leaf] = [new X509Certificate(read("ca.crt")), new X509Certificate(read("server.crt"))];
  expect([ca.ca, leaf.ca, leaf.checkIssued(ca), leaf.verify(ca.publicKey)]).toEqual([true, false, true, true]);
  expect(leaf.checkHost(FRONT_DOMAIN)).toBe(FRONT_DOMAIN);
  expect(leaf.checkHost("example.com")).toBeUndefined();

  using server = Bun.serve({ port: 0, hostname: "127.0.0.1", tls: { cert: read("server.crt"), key: read("server.key") }, fetch: () => new Response("ok") });
  const url = `https://127.0.0.1:${server.port}/`;
  expect(await (await fetch(url, { tls: { ca: read("ca.crt") } })).text()).toBe("ok");
  await expect(fetch(url)).rejects.toThrow();
});

test("a temporary directory disappears with its scope", () => {
  let path = "";
  {
    using directory = temporaryDirectory();
    path = directory.path;
    expect(existsSync(path)).toBe(true);
  }
  expect(existsSync(path)).toBe(false);
});

test("free ports can be bound right away", async () => {
  using server = Bun.serve({ hostname: "127.0.0.1", port: await freePort("tcp"), fetch: () => new Response() });
  expect(server.port).toBeGreaterThan(0);
  expect(await freePort("udp")).toBeGreaterThan(0);
});

test("the admin client keeps its session and rejects failures", async () => {
  using server = Bun.serve({
    port: 0, hostname: "127.0.0.1",
    fetch: async (request) => {
      const path = new URL(request.url).pathname;
      if (path === "/api/login") return Response.json({ success: true, data: await request.json() }, { headers: { "Set-Cookie": "session=1; HttpOnly", "X-CSRF-Token": "token" } });
      if (path === "/api/plain") return new Response("too large", { status: 413 });
      return Response.json({ success: path !== "/api/refused", message: "refused", data: Object.fromEntries(request.headers) });
    },
  });
  const admin = new AdminClient(`http://127.0.0.1:${server.port}`);
  expect(await admin.login()).toEqual({ username: admin.user, password: admin.password });
  expect(await admin.call("/api/any", {})).toMatchObject({ cookie: "session=1", "x-csrf-token": "token", origin: admin.origin });
  await expect(admin.call("/api/refused")).rejects.toThrow("refused");
  await expect(admin.call("/api/plain")).rejects.toThrow("HTTP 413 too large");
});

test.skipIf(process.platform === "win32")("the admin socket client needs a complete answer (the product has this socket on Unix only)", async () => {
  using directory = temporaryDirectory();
  const path = join(directory.path, "admin.sock");
  const server = createServer((socket) => socket.once("data", (line) => socket.end(String(line).includes("status") ? '{"success":true}\n' : '{"succ')));
  await new Promise((ready) => server.listen(path, () => ready(null)));
  try {
    expect(await adminSocket(path, { cmd: "status" })).toEqual({ success: true });
    await expect(adminSocket(path, { cmd: "other" })).rejects.toThrow("incomplete");
  } finally {
    server.close();
  }
});

test("reads metrics by their full series name", () => {
  const metrics = parseMetrics('# HELP a text\n# TYPE a counter\na_total 3\nb{state="on"} 1\n\nbad line here\n');
  expect([...metrics]).toEqual([["a_total", 3], ['b{state="on"}', 1]]);
});
