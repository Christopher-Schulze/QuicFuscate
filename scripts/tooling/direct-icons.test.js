import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { directIcons, directImports, iconFiles } from "./direct-icons.js";

const files = new Map([["Check", "/i/check.svelte"], ["AlertCircle", "/i/circle-alert.js"], ["X", "/i/x.svelte"]]);

test("points every named import at its icon and keeps the line numbers", () => {
  expect(directImports('import { Check } from "@lucide/svelte";', files)).toBe('import Check from "/i/check.svelte";');
  expect(directImports("a\nimport {\n  AlertCircle,\n  X as Close,\n} from '@lucide/svelte';\nb", files))
    .toBe('a\nimport AlertCircle from "/i/circle-alert.js"; import Close from "/i/x.svelte"\n\n\n;\nb');
  expect(directImports('import { Check } from "elsewhere";', files)).toBe('import { Check } from "elsewhere";');
});

test("an unknown icon and an unsupported form fail instead of disappearing", () => {
  expect(() => directImports('import { Missing } from "@lucide/svelte";', files)).toThrow('no icon for the import "Missing"');
  expect(() => directImports('import { type Icon } from "@lucide/svelte";', files)).toThrow('no icon for the import "type Icon"');
});

test("reads the export lists of the package, with comments and aliases", () => {
  const root = mkdtempSync(join(tmpdir(), "qf-icons-"));
  try {
    for (const directory of ["icons", "aliases"]) mkdirSync(join(root, directory));
    writeFileSync(join(root, "index.js"), "");
    writeFileSync(join(root, "icons/index.js"), "/** } */\nexport { default as Check } from './check.svelte';\n");
    writeFileSync(join(root, "aliases/aliases.js"), "export {\n/** @deprecated use {@link Check} */\ndefault as Tick } from '../icons/tick.js';\n");
    for (const list of ["prefixed", "suffixed"]) writeFileSync(join(root, `aliases/${list}.js`), "");
    const found = iconFiles(join(root, "index.js"));
    expect([...found.keys()]).toEqual(["Check", "Tick"]);
    expect(found.get("Tick")).toEndWith("/icons/tick.js");
    const plugin = directIcons(join(root, "index.js"));
    expect(plugin.transform('import { Tick } from "@lucide/svelte"', "/app/A.svelte")?.code).toContain("/icons/tick.js");
    expect(plugin.transform('import { Tick } from "@lucide/svelte"', "/app/node_modules/x/A.svelte")).toBeNull();
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
