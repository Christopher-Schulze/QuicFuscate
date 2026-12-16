import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

/**
 * clipboard.ts reads through the generated Specta binding
 * `commands.clipboardReadText()`, whose `invoke("clipboard_read_text")` ends in
 * `window.__TAURI_INTERNALS__.invoke`. Only that native IPC entry,
 * `navigator.clipboard`, and `fetch` are replaced here; the binding, the
 * Specta result unwrapping, and `readClipboardTextDirect` all run for real.
 */

const invokeMock = vi.fn();

import { readClipboardTextDirect } from "../../../../../../../apps/svelte-desktop/src/lib/clipboard";

function setTauriRuntime(active: boolean): void {
  if (active) {
    (window as typeof window & { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {
      invoke: invokeMock,
    };
  } else {
    delete (window as typeof window & { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
  }
}

function setNavigatorClipboard(readText: () => Promise<string>): void {
  Object.defineProperty(window.navigator, "clipboard", {
    configurable: true,
    value: { readText, writeText: vi.fn(async () => undefined) },
  });
}

function setUserAgent(value: string): void {
  Object.defineProperty(navigator, "userAgent", { configurable: true, value });
}

const FIREFOX_USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/120.0";
const WEBKIT_USER_AGENT = "Mozilla/5.0 (Macintosh; Intel Mac OS X) AppleWebKit/537.36";

function bridgeResponse(body: unknown, ok = true): Response {
  return { ok, json: async () => body } as Response;
}

describe("readClipboardTextDirect", () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    setTauriRuntime(false);
    invokeMock.mockReset();
    invokeMock.mockRejectedValue(new Error("native clipboard unavailable"));
    fetchMock.mockReset();
    fetchMock.mockRejectedValue(new Error("dev bridge unavailable"));
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    setTauriRuntime(false);
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  describe("Tauri runtime path with a working native command", () => {
    test("returns the native text without touching navigator or the dev bridge", async () => {
      setTauriRuntime(true);
      invokeMock.mockResolvedValue("native text");
      const readText = vi.fn(async () => "navigator text");
      setNavigatorClipboard(readText);

      const result = await readClipboardTextDirect();

      expect(result).toBe("native text");
      expect(invokeMock).toHaveBeenCalledTimes(1);
      expect(invokeMock.mock.calls[0][0]).toBe("clipboard_read_text");
      expect(readText).not.toHaveBeenCalled();
      expect(fetchMock).not.toHaveBeenCalled();
    });

    test("falls back to navigator when the native command returns an empty string", async () => {
      setTauriRuntime(true);
      invokeMock.mockResolvedValue("");
      const readText = vi.fn(async () => "navigator text");
      setNavigatorClipboard(readText);

      const result = await readClipboardTextDirect();

      expect(result).toBe("navigator text");
      expect(readText).toHaveBeenCalledTimes(1);
    });

    test("falls back to navigator when the native command reports a typed error", async () => {
      setTauriRuntime(true);
      invokeMock.mockRejectedValue("clipboard backend refused");
      const readText = vi.fn(async () => "navigator text");
      setNavigatorClipboard(readText);

      const result = await readClipboardTextDirect();

      expect(result).toBe("navigator text");
      expect(invokeMock).toHaveBeenCalledTimes(1);
      expect(readText).toHaveBeenCalledTimes(1);
    });
  });

  describe("Tauri runtime path with a failing native command", () => {
    test("falls back to navigator.clipboard when Tauri invoke is unavailable", async () => {
      setTauriRuntime(true);
      setNavigatorClipboard(async () => "navigator fallback");

      const result = await readClipboardTextDirect();

      expect(result).toBe("navigator fallback");
      expect(invokeMock).toHaveBeenCalledTimes(1);
    });

    test("returns empty string when both Tauri invoke and navigator.clipboard fail", async () => {
      setTauriRuntime(true);
      setNavigatorClipboard(async () => { throw new Error("permission denied"); });

      const result = await readClipboardTextDirect();

      expect(result).toBe("");
    });

    test("returns empty string when navigator.clipboard returns empty string", async () => {
      setTauriRuntime(true);
      setNavigatorClipboard(async () => "");

      const result = await readClipboardTextDirect();

      expect(result).toBe("");
    });
  });

  describe("browser / non-Tauri path", () => {
    test("returns text from navigator.clipboard in non-Tauri, non-WebKit browser", async () => {
      setTauriRuntime(false);
      setUserAgent(FIREFOX_USER_AGENT);
      setNavigatorClipboard(async () => "browser clipboard text");

      const result = await readClipboardTextDirect();

      expect(result).toBe("browser clipboard text");
    });

    test("returns empty string when navigator.clipboard throws in non-Tauri path", async () => {
      setTauriRuntime(false);
      setUserAgent(FIREFOX_USER_AGENT);
      setNavigatorClipboard(async () => { throw new Error("clipboard access denied"); });

      const result = await readClipboardTextDirect();

      expect(result).toBe("");
    });

    test("returns empty string in non-Tauri WebKit browser (no clipboard API access)", async () => {
      setTauriRuntime(false);
      setUserAgent(WEBKIT_USER_AGENT);
      const readText = vi.fn(async () => "must not be read");
      setNavigatorClipboard(readText);

      const result = await readClipboardTextDirect();

      expect(result).toBe("");
      expect(readText).not.toHaveBeenCalled();
      expect(invokeMock).not.toHaveBeenCalled();
    });
  });

  describe("development bridge", () => {
    test("returns the bridge text before any browser clipboard access", async () => {
      setUserAgent(FIREFOX_USER_AGENT);
      fetchMock.mockResolvedValue(bridgeResponse({ text: "bridge text" }));
      const readText = vi.fn(async () => "navigator text");
      setNavigatorClipboard(readText);

      const result = await readClipboardTextDirect();

      expect(result).toBe("bridge text");
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(fetchMock).toHaveBeenCalledWith(
        "/__dev_clipboard/read",
        expect.objectContaining({
          method: "GET",
          credentials: "same-origin",
          cache: "no-store",
          headers: { "x-dev-clipboard": "1" },
        }),
      );
      expect(readText).not.toHaveBeenCalled();
    });

    test("serves a WebKit browser that has no clipboard API access", async () => {
      setUserAgent(WEBKIT_USER_AGENT);
      fetchMock.mockResolvedValue(bridgeResponse({ text: "bridge text" }));

      expect(await readClipboardTextDirect()).toBe("bridge text");
    });

    test("ignores a rejected bridge response and continues to navigator", async () => {
      setUserAgent(FIREFOX_USER_AGENT);
      fetchMock.mockResolvedValue(bridgeResponse({ text: "forbidden body" }, false));
      setNavigatorClipboard(async () => "navigator text");

      expect(await readClipboardTextDirect()).toBe("navigator text");
    });

    test("ignores a bridge payload whose text is not a string", async () => {
      setUserAgent(FIREFOX_USER_AGENT);
      fetchMock.mockResolvedValue(bridgeResponse({ text: 42 }));
      setNavigatorClipboard(async () => "navigator text");

      expect(await readClipboardTextDirect()).toBe("navigator text");
    });

    test("is never consulted inside the Tauri runtime", async () => {
      setTauriRuntime(true);
      fetchMock.mockResolvedValue(bridgeResponse({ text: "bridge text" }));
      setNavigatorClipboard(async () => "");

      expect(await readClipboardTextDirect()).toBe("");
      expect(fetchMock).not.toHaveBeenCalled();
    });
  });
});
