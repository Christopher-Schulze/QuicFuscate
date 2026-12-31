import { expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { UsageError } from "./errors.js";
import { buildServerBundle, packTarball, neededGlibc, placeWintun, privateMembers, publishDirectory, requireOldSystems, runPackageServer, runProvisionWintun } from "./package.js";
import { temporaryDirectory } from "./product.js";

/** @param {string} root @param {Record<string, string>} files */
function write(root, files) {
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(join(root, path, ".."), { recursive: true });
    writeFileSync(join(root, path), content);
  }
}

test("publishing replaces the old assets completely or not at all", () => {
  using directory = temporaryDirectory();
  const [source, destination] = ["source", "published"].map((name) => join(directory.path, name));
  write(directory.path, { "source/index.html": "new", "source/_app/a.js": "a", "published/index.html": "old", "published/stale.js": "s" });
  publishDirectory(source, destination);
  expect(readdirSync(destination).sort()).toEqual(["_app", "index.html"]);

  rmSync(join(source, "index.html"));
  expect(() => publishDirectory(source, destination)).toThrow("no index.html");
  rmSync(source, { recursive: true });
  expect(() => publishDirectory(source, destination)).toThrow();
  expect(readFileSync(join(destination, "index.html"), "utf8")).toBe("new");
  expect(readdirSync(directory.path)).toEqual(["published"]); // no leftovers
});

test("tarballs keep content, long paths and file modes", async () => {
  using directory = temporaryDirectory();
  const long = `${"d".repeat(90)}/${"n".repeat(95)}`;
  const archive = packTarball([
    { path: "bundle/run", content: Buffer.from("x".repeat(513)), mode: 0o755 },
    { path: long, content: Buffer.from("long") },
    { path: "empty", content: new Uint8Array() },
  ]);
  await new Bun.Archive(archive).extract(directory.path);
  expect(readFileSync(join(directory.path, "bundle/run"), "utf8")).toBe("x".repeat(513));
  expect(readFileSync(join(directory.path, long), "utf8")).toBe("long");
  expect(statSync(join(directory.path, "empty")).size).toBe(0);
  if (process.platform !== "win32") expect([statSync(join(directory.path, "bundle/run")).mode & 0o777, statSync(join(directory.path, long)).mode & 0o777]).toEqual([0o755, 0o644]);
  // The system tar checks the header checksums independently.
  await Bun.write(join(directory.path, "archive.tar.gz"), archive);
  expect(Bun.spawnSync(["tar", "-tzf", "archive.tar.gz"], { cwd: directory.path }).stdout.toString().split(/\r?\n/)).toEqual(["bundle/run", long, "empty", ""]);
  expect(() => packTarball([{ path: "n".repeat(101), content: new Uint8Array() }])).toThrow("too long");
});

test("the server bundle holds the deployable files and refuses unsafe input", async () => {
  using directory = temporaryDirectory();
  /** @param {string} name */
  const path = (name) => join(directory.path, name);
  write(directory.path, { server: "#!/bin/sh\nexit 0\n", diagnostic: "\0QUICFUSCATE_PRIVATE_KEY_DUMP\0", "web/index.html": "<html>", "web/_app/a.js": "a" });
  chmodSync(path("server"), 0o755);
  const bundle = await buildServerBundle({ binary: path("server"), assets: path("web"), outDir: path("out"), name: "bundle" });
  const members = [...(await new Bun.Archive(await Bun.file(bundle).bytes()).files()).keys()].map((name) => name.replace(/^[^/]+\//, "")).sort();
  expect(bundle).toMatch(/bundle-\d+\.\d+\.\d+-\d{8}_\d{6}\.tar\.gz$/);
  expect(members).toEqual(["bin/quicfuscate", "ops/install-server-linux.sh", "ops/quicfuscate-server.service", "ops/server-linux.default.toml", "share/admin-web/_app/a.js", "share/admin-web/index.html"]);

  await expect(buildServerBundle({ binary: path("diagnostic"), assets: path("web"), outDir: path("refused") })).rejects.toThrow("wire-proof diagnostic binary");
  await expect(buildServerBundle({ binary: path("server"), assets: path("none"), outDir: path("refused") })).rejects.toThrow("assets missing");
  await expect(buildServerBundle({ binary: path("none"), assets: path("web"), outDir: path("refused") })).rejects.toThrow("binary not found");
  expect(existsSync(path("refused"))).toBe(false);
});

test("a release that older systems cannot start is not packed", () => {
  const program = (/** @type {string[]} */ ...versions) => Buffer.from(versions.map((version) => `GLIBC_${version}\0`).join("junk"), "latin1");
  expect(neededGlibc(program("2.2.5", "2.17", "2.9"))).toBe("2.17");
  expect(neededGlibc(Buffer.from("GLIBC_PRIVATE\0 static"))).toBeNull();
  for (const old of [["2.35", "2.4"], ["2.17"], []]) expect(() => requireOldSystems(program(...old))).not.toThrow();
  expect(() => requireOldSystems(program("2.17", "2.39"))).toThrow("needs glibc 2.39");
  expect(() => requireOldSystems(program("3.0"))).toThrow("needs glibc 3.0");
});

test("wrong options are usage errors", async () => {
  await expect(runPackageServer(["--binry", "x"])).rejects.toThrow(UsageError);
  await expect(runPackageServer([])).rejects.toThrow("--binary is required");
  await expect(runProvisionWintun(["only-a-directory"])).rejects.toThrow(UsageError);
});

test("the source gate finds private files by name and by content", async () => {
  const text = Buffer.from("text");
  const key = Buffer.from(`note\n-----BEGIN EC ${"PRIVATE"} KEY-----\nabc`);
  const archive = packTarball([
    { path: "root/src/key.rs", content: text }, { path: "root/docs/monkey.md", content: text }, { path: "root/config/local/state.json", content: text },
    { path: "root/server.key", content: text }, { path: "root/.env.production", content: text }, { path: "root/config/a.qkeys.json", content: text },
    { path: "root/notes.txt", content: key },
  ]);
  expect((await privateMembers(archive)).sort()).toEqual(["root/.env.production", "root/config/a.qkeys.json", "root/config/local/state.json", "root/notes.txt", "root/server.key"]);
});

test("the driver is verified, recorded and never replaces another file", () => {
  using directory = temporaryDirectory();
  const library = Buffer.from("driver");
  const sha256 = createHash("sha256").update(library).digest("hex");
  const [target, evidence] = [join(directory.path, "a/b"), join(directory.path, "evidence/wintun.json")];
  expect(() => placeWintun(library, target, evidence)).toThrow("checksum mismatch");
  expect(existsSync(target)).toBe(false);
  const destination = placeWintun(library, target, evidence, sha256);
  expect(placeWintun(library, target, evidence, sha256)).toBe(destination);
  expect(JSON.parse(readFileSync(evidence, "utf8"))).toMatchObject({ version: "0.14.1", dll_sha256: sha256, destination });
  writeFileSync(destination, "other");
  expect(() => placeWintun(library, target, evidence, sha256)).toThrow("checksum mismatch for existing");
  expect(readFileSync(destination, "utf8")).toBe("other");
});
