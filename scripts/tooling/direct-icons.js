// The icon package exports about 1,700 components from one file. Every build and every isolated test file would
// load them all for the few icons in use. This Vite plugin points each named import at the file of its icon.
import { readFileSync, realpathSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const IMPORT = /import\s*\{([^}]*)\}\s*from\s*(["'])@lucide\/svelte\2/g;
const EXPORT = /export\s*\{([^}]*)\}\s*from\s*["']([^"']+)["']/g;

/** @param {string} entry main file of the installed package @returns {Map<string, string>} icon name to file */
export function iconFiles(entry) {
  const root = dirname(realpathSync(entry));
  /** @type {Map<string, string>} */
  const files = new Map();
  for (const list of ["icons/index.js", "aliases/aliases.js", "aliases/prefixed.js", "aliases/suffixed.js"]) {
    const path = join(root, list);
    const source = readFileSync(path, "utf8").replace(/\/\*[^]*?\*\//g, "");
    for (const [, names, target] of source.matchAll(EXPORT)) {
      for (const [, name] of names.matchAll(/default as (\w+)/g)) files.set(name, resolve(dirname(path), target).replaceAll("\\", "/"));
    }
  }
  return files;
}

/** @param {string} code @param {Map<string, string>} files @returns {string} the same lines with direct imports */
export function directImports(code, files) {
  return code.replace(IMPORT, (statement, /** @type {string} */ names) => {
    const imports = names.split(",").map((name) => name.trim()).filter(Boolean).map((name) => {
      const [, exported, local = exported] = /^(\w+)(?:\s+as\s+(\w+))?$/.exec(name) ?? [];
      const file = files.get(exported);
      if (!file) throw new Error(`@lucide/svelte has no icon for the import "${name}"`);
      return `import ${local} from ${JSON.stringify(file)}`;
    });
    return imports.join("; ") + "\n".repeat(statement.split("\n").length - 1);
  });
}

/** @param {string} entry main file of the installed package */
export function directIcons(entry) {
  /** @type {Map<string, string> | undefined} */
  let files;
  return {
    name: "qf-direct-icons",
    enforce: /** @type {const} */ ("pre"),
    /** @param {string} code @param {string} id */
    transform(code, id) {
      if (id.includes("/node_modules/") || !code.includes("@lucide/svelte")) return null;
      files ??= iconFiles(entry);
      return { code: directImports(code, files), map: null };
    },
  };
}
