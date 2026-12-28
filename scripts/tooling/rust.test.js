import { expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { acquireHeavyLock } from "./heavy.js"; import { affectedPackages } from "./rust.js";

test("maps changes to the packages that own them", () => {
  expect(affectedPackages(["crates/qf-fec/src/lib.rs", "src/core.rs", "docs/MAP.md", "scripts/qf.js"])).toEqual({
    packages: ["qf-fec", "quicfuscate"], desktop: false, everything: false,
  });
  expect(affectedPackages(["apps/tauri/src-tauri/src/main.rs"])).toEqual({ packages: [], desktop: true, everything: false });
  expect(affectedPackages(["Cargo.lock"]).everything).toBe(true);
  expect(affectedPackages(["README.md"])).toEqual({ packages: [], desktop: false, everything: false });
});

test.skipIf(process.platform === "win32")("the lock excludes a second process and is released after a kill", async () => {
  const directory = mkdtempSync(join(tmpdir(), "qf-lock-"));
  const lock = join(directory, "lock");
  const script = `import { acquireHeavyLock } from ${JSON.stringify(join(import.meta.dir, "heavy.js"))};
    acquireHeavyLock(${JSON.stringify(lock)}); console.log("held"); await Bun.sleep(60000);`;
  const start = () => Bun.spawn([process.execPath, "-e", script], { stdout: "pipe", stderr: "pipe" });
  /** @param {ReturnType<typeof start>} child @param {"stdout" | "stderr"} stream */
  const firstOutput = async (child, stream) => new TextDecoder().decode((await child[stream].getReader().read()).value);
  const holder = start();
  try {
    expect(await firstOutput(holder, "stdout")).toContain("held");
    expect(() => acquireHeavyLock(lock, 100)).toThrow("still holds the machine lock");
    const waiter = start();
    try {
      expect(await firstOutput(waiter, "stderr")).toContain("Waiting");
      holder.kill("SIGKILL");
      expect(await firstOutput(waiter, "stdout")).toContain("held");
    } finally {
      waiter.kill("SIGKILL");
      await waiter.exited;
    }
  } finally {
    holder.kill("SIGKILL");
    await holder.exited;
    rmSync(directory, { recursive: true, force: true });
  }
});
