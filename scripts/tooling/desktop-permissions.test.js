// The desktop host refuses every plugin call that its capability file does not name, and only the running application
// would show it. The interface and the file therefore have to agree exactly.
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { REPO_ROOT } from "./repo.js";

const CORE = new Set(["event", "window"]);
/** @param {string} path */
const read = (path) => readFileSync(join(REPO_ROOT, path), "utf8");

test("the interface may use exactly the plugin commands it calls", () => {
  const calls = [...read("apps/dioxus/desktop/src/host.rs").matchAll(/"plugin:([a-z-]+)\|([a-z_]+)"/g)];
  const needed = calls.map(([, plugin, command]) => `${CORE.has(plugin) ? "core:" : ""}${plugin}:allow-${command.replaceAll("_", "-")}`);
  const { permissions, windows } = JSON.parse(read("apps/tauri/src-tauri/capabilities/main.json"));
  expect(needed.length).toBeGreaterThan(0);
  expect(permissions.toSorted()).toEqual([...new Set(needed)].toSorted());
  expect(windows).toEqual(["main"]);
});
