// Encryption at rest of the QKey registry across real server restarts.
import { expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { refusedServer, startServer, temporaryDirectory } from "../../tooling/product.js";

const TOKEN_HASH = "0123456789abcdef".repeat(4);
/** @param {string} id @param {string} hash */
const plaintextRegistry = (id, hash) => `${JSON.stringify([{ id, token_sha256: hash, created_at: 1 }])}\n`;

test("migrates to an encrypted registry, refuses wrong keys and tampering, and rotates the key", async () => {
  using directory = temporaryDirectory();
  /** @param {string} name */
  const path = (name) => join(directory.path, name);
  const [registry, backup] = [path("qkeys.json"), path("qkeys.json.backup")];
  const stored = () => [readFileSync(registry), readFileSync(backup)];
  /** @param {string} name */
  const key = (name) => {
    writeFileSync(path(name), randomBytes(32), { mode: 0o600 });
    return path(name);
  };
  const [oldKey, newKey, wrongKey] = ["old.key", "new.key", "wrong.key"].map(key);
  /** @param {string} current @param {string} [previous] */
  const keys = (current, previous) => ({
    env: { QUICFUSCATE_QKEY_ENC_KEY_FILE: current, ...(previous ? { QUICFUSCATE_QKEY_ENC_PREVIOUS_KEY_FILE: previous } : {}) },
  });
  /** Run a server once and return its output. @param {string} current @param {string} [previous] */
  const runOnce = async (current, previous) => {
    await using server = await startServer(directory.path, keys(current, previous));
    await server.stop();
    return server.process.output;
  };
  const outputs = [];

  writeFileSync(registry, plaintextRegistry("a1b2c3d4e5f6", TOKEN_HASH), { mode: 0o600 });
  outputs.push(await runOnce(oldKey));
  const migrated = stored();
  for (const file of migrated) {
    expect(file.subarray(0, 6).toString()).toBe("QFQREG");
    expect(file.includes(TOKEN_HASH)).toBe(false);
  }
  if (process.platform !== "win32") for (const file of [registry, backup]) expect(statSync(file).mode & 0o777).toBe(0o640);

  outputs.push(await runOnce(oldKey));
  expect(stored()).toEqual(migrated); // an unchanged key never rewrites the files

  const tampered = Buffer.from(migrated[0]);
  tampered[tampered.length - 1] ^= 0x80;
  /** @type {[string, string | Buffer, string][]} */
  const refusals = [
    ["plaintext primary does not match the encrypted recovery backup", plaintextRegistry("f".repeat(12), "f".repeat(64)), oldKey],
    ["WrongKey", migrated[0], wrongKey],
    ['Corrupt("authentication failed")', tampered, oldKey],
  ];
  for (const [reason, primary, current] of refusals) {
    writeFileSync(registry, primary);
    const output = await refusedServer(directory.path, keys(current));
    expect(output).toContain(reason);
    expect(stored()).toEqual([Buffer.from(primary), migrated[1]]); // a refused start changes nothing
    outputs.push(output);
  }
  writeFileSync(registry, migrated[0]);

  outputs.push(await runOnce(newKey, oldKey));
  const rotated = stored();
  expect(rotated[0]).not.toEqual(migrated[0]);
  expect(rotated[1]).toEqual(migrated[0]);
  expect(rotated[0].includes(TOKEN_HASH)).toBe(false);
  outputs.push(await runOnce(newKey));
  expect(stored()).toEqual(rotated);

  expect(outputs.join("\n")).not.toContain(TOKEN_HASH);
  expect(readdirSync(directory.path).filter((name) => name.includes(".tmp-"))).toEqual([]);
}, 120_000);
