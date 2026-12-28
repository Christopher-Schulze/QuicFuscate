import { afterEach, beforeEach, expect, test } from "bun:test";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { UsageError } from "./errors.js";
import { checkBundles, checkReleaseVersion, isSignedBy, runReleaseUpdater, runReleaseVersion, updaterManifest } from "./release.js";

/** @type {string} */
let root;
/** @param {string} path @param {string} text */
const write = (path, text) => {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), text);
};
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "qf-release-"));
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

const ABOUT = "apps/svelte-admin/src/lib/components/views/AboutView.svelte";

function writeVersions() {
  write("Cargo.toml", '[workspace.package]\nversion = "1.2.3"\n');
  write("apps/tauri/src-tauri/Cargo.toml", '[package]\nversion = "1.2.3"\n');
  for (const path of ["package.json", "apps/svelte-admin/package.json", "apps/svelte-desktop/package.json", "apps/tauri/package.json", "apps/tauri/src-tauri/tauri.conf.json"]) {
    write(path, '{ "version": "1.2.3" }');
  }
  for (const app of ["svelte-admin", "svelte-desktop"]) write(`apps/${app}/src/lib/components/views/AboutView.svelte`, "<p>{__RELEASE_VERSION__}</p>");
}

test("accepts one version everywhere and its tag", () => {
  writeVersions();
  expect(checkReleaseVersion(root)).toEqual({ problems: [], version: "1.2.3" });
  expect(checkReleaseVersion(root, "v1.2.3").problems).toEqual([]);
});

test.each([
  ["package drift", "apps/tauri/package.json", '{ "version": "1.2.2" }', "apps/tauri/package.json: version 1.2.2, expected 1.2.3"],
  ["desktop crate drift", "apps/tauri/src-tauri/Cargo.toml", '[package]\nversion = "1.2.4"\n', "Cargo.toml: version 1.2.4, expected 1.2.3"],
  ["invalid version", "Cargo.toml", '[workspace.package]\nversion = "1.2"\n', "invalid product version 1.2"],
  ["fixed version in a view", ABOUT, '{__RELEASE_VERSION__ ?? "v0.2.0"}', "must show __RELEASE_VERSION__"],
  ["view without version", ABOUT, "<p>About</p>", "must show __RELEASE_VERSION__"],
])("rejects %s", (_name, path, text, expected) => {
  writeVersions();
  write(path, text);
  expect(checkReleaseVersion(root).problems.join("\n")).toContain(expected);
});

test("rejects a tag of another version and mistyped options", async () => {
  writeVersions();
  for (const tag of ["v1.2.4", "1.2.3", ""]) expect(checkReleaseVersion(root, tag).problems).toHaveLength(1);
  await expect(runReleaseVersion(["--tga", "v1.2.3"])).rejects.toBeInstanceOf(UsageError);
  await expect(runReleaseUpdater(["--tag", "v1.2.3"])).rejects.toBeInstanceOf(UsageError);
});

test("bundles must exist and stay within budget", () => {
  write("a/index.html", "12345");
  write("a/nested/x.js", "12345");
  expect(checkBundles(root, { a: 10 })).toEqual({ problems: [], sizes: { a: 10 } });
  expect(checkBundles(root, { a: 9, b: 9 }).problems).toEqual(["a: 10 bytes exceed the budget of 9", "b: production bundle is missing or empty"]);
});

/** Minisign key and signatures exactly as Tauri stores them. */
function signer(keyId = "12345678") {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const raw = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  const pubkey = btoa(`untrusted comment: minisign public key\n${Buffer.concat([Buffer.from(`Ed${keyId}`), raw]).toString("base64")}\n`);
  /** @param {string} data */
  const signFile = (data, comment = "file:x") => {
    const signature = sign(null, createHash("blake2b512").update(data).digest(), privateKey);
    const line = Buffer.concat([Buffer.from(`ED${keyId}`), signature]).toString("base64");
    const global = sign(null, Buffer.concat([signature, Buffer.from(comment)]), privateKey).toString("base64");
    return btoa(`untrusted comment: signature\n${line}\ntrusted comment: ${comment}\n${global}\n`);
  };
  return { pubkey, signFile };
}

test("signatures bind the bundle, the key and the trusted comment", () => {
  const { pubkey, signFile } = signer();
  const signature = signFile("data");
  const data = Buffer.from("data");
  expect(isSignedBy(data, signature, pubkey)).toBe(true);
  expect(isSignedBy(Buffer.from("Data"), signature, pubkey)).toBe(false);
  expect(isSignedBy(data, signature, signer().pubkey)).toBe(false);
  expect(isSignedBy(data, signature, signer("87654321").pubkey)).toBe(false);
  expect(isSignedBy(data, btoa(atob(signature).replace("file:x", "file:y")), pubkey)).toBe(false);
  for (const broken of ["", "garbage", btoa("a\nb\nc\nd")]) expect(isSignedBy(data, broken, pubkey)).toBe(false);
});

test("the updater manifest needs every platform, signed with the updater key", () => {
  const { pubkey, signFile } = signer();
  const release = { artifactRoot: root, tag: "v1.2.3", baseUrl: "https://example.com/v1.2.3/", publicKey: pubkey, now: new Date("2026-01-02T03:04:05.678Z") };
  for (const path of ["mac/A.app.tar.gz", "linux/A.AppImage", "win/A.msi"]) {
    write(path, path);
    write(`${path}.sig`, signFile(path));
  }
  const { problems, manifest } = updaterManifest(release);
  expect(problems).toEqual([]);
  expect(manifest).toMatchObject({ version: "1.2.3", pub_date: "2026-01-02T03:04:05Z" });
  expect(manifest.platforms["windows-x86_64"]).toEqual({ signature: signFile("win/A.msi"), url: "https://example.com/v1.2.3/A.msi" });

  expect(updaterManifest({ ...release, tag: "latest", baseUrl: "http://example.com" }).problems).toEqual(["release tag is not a version: latest", "base URL is not HTTPS: http://example.com"]);
  write("win/A.msi", "changed after signing");
  write("mac/B.app.tar.gz", "second bundle");
  rmSync(join(root, "linux/A.AppImage.sig"));
  expect(updaterManifest(release).problems).toEqual([
    "darwin-aarch64: expected one *.app.tar.gz with its .sig, found 2 and 1",
    "linux-x86_64: expected one *.AppImage with its .sig, found 1 and 0",
    "windows-x86_64: signature of A.msi does not match the updater key in apps/tauri/src-tauri/tauri.conf.json",
  ]);
});
