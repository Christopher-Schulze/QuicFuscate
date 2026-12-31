// Functions that run inside the page. Each one is sent there alone, so it may only use what it declares itself.
/// <reference lib="dom" />
/// <reference lib="dom.iterable" />

/**
 * Runs in the page before anything else: a fixed random source and a Tauri host that answers from fixtures.
 * @param {Partial<import("./desktop.js").HostState> | null} host
 */
export function prepare(host) {
  const start = Date.now();
  let seed = 42;
  Math.random = () => { seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648; return seed / 2_147_483_648; };
  if (host === null) return;
  /** @type {Record<string, (parameters: any) => unknown>} */
  const commands = {
    load_state: () => host.state ?? null,
    save_state: () => null,
    engine_status: () => host.status ?? { state: "Running", activeTunnelId: null, lastError: null },
    engine_stats: () => {
      if (!host.stats || !host.transfer) return host.stats ?? null;
      // A repeating wave, so the chart shows a curve that is the same in every run.
      const seconds = (Date.now() - start) / 1000;
      const moved = (/** @type {number} */ perSecond) => Math.round(perSecond * (seconds + 0.6 * Math.sin(seconds)));
      return { ...host.stats, bytesIn: host.stats.bytesIn + moved(host.transfer.down), bytesOut: host.stats.bytesOut + moved(host.transfer.up) };
    },
    engine_logs_since: ({ cursor }) => ({ cursor: host.logs?.length ?? 0, lines: (host.logs ?? []).slice(cursor) }),
    engine_logs_clear: () => null,
    detect_cpu_features: () => host.cpu ?? [],
    updater_runtime_enabled: () => false,
    clipboard_read_text: () => host.clipboard ?? "",
    qkey_parse: () => host.qkey ?? { qkeyId: "0123456789ab", remote: "203.0.113.10:4433", sni: "cdn.example.com", hasToken: true, stealth: "dynamic", fec: "auto", extra: null },
    engine_connect: () => null,
    engine_disconnect: () => null,
    engine_rotate: () => null,
  };
  let callbacks = 0;
  /** @type {any} */ (window).__TAURI_INTERNALS__ = {
    metadata: { currentWindow: { label: "main" }, currentWebview: { label: "main", windowLabel: "main" } },
    transformCallback: () => (callbacks += 1),
    unregisterCallback: () => {},
    invoke: async (/** @type {string} */ command, /** @type {unknown} */ parameters) => {
      if (host.pending?.includes(command)) return new Promise(() => {});
      if (host.failing?.includes(command)) throw `${command} failed in this test`;
      return commands[command] ? commands[command](parameters) : null;
    },
  };
}

/** What assistive technology and a layout check see, readable in a difference. */
export function describe() {
  const round = (/** @type {number} */ value) => Math.round(value * 100) / 100;
  const visible = [...document.querySelectorAll("body *")].filter((element) => element.checkVisibility({ opacityProperty: true, visibilityProperty: true }));
  const rows = visible.flatMap((element) => {
    const text = [...element.childNodes].filter((node) => node.nodeType === Node.TEXT_NODE).map((node) => node.textContent?.replace(/\s+/g, " ").trim()).filter(Boolean).join(" ");
    if (!text && !["BUTTON", "INPUT", "TEXTAREA", "IMG", "CANVAS", "svg", "NAV", "MAIN"].includes(element.tagName)) return [];
    const { x, y, width, height } = element.getBoundingClientRect();
    return [`${element.tagName.toLowerCase()} ${[x, y, width, height].map(round).join(",")} ${text}`];
  });
  // Endless animations are not in the picture, so they are compared by what they do.
  const motion = document.getAnimations().flatMap(({ effect }) => {
    if (!(effect instanceof KeyframeEffect) || effect.getComputedTiming().endTime !== Infinity) return [];
    const { duration, easing, direction } = effect.getTiming();
    return [`${effect.target?.tagName.toLowerCase()}${effect.pseudoElement ?? ""} ${duration} ${easing} ${direction} ${JSON.stringify(effect.getKeyframes().map((frame) => Object.entries(frame).sort()))}`];
  }).sort();
  const focus = document.activeElement;
  return { rows, motion, focus: focus && focus !== document.body ? `${focus.tagName.toLowerCase()} ${focus.getAttribute("aria-label") ?? focus.textContent?.replace(/\s/g, "").slice(0, 60)}` : "page" };
}

/** Bring every animation to its end, and the endless ones to their first frame. Resolves when the application was told about it. */
export async function finishAnimations() {
  await Promise.all(document.getAnimations().map((animation) => {
    if (animation.effect?.getComputedTiming().endTime === Infinity) { animation.pause(); animation.currentTime = 0; return; }
    if (animation.playState === "finished") return;
    return new Promise((resolve) => {
      for (const end of ["finish", "cancel", "remove"]) animation.addEventListener(end, resolve, { once: true });
      animation.finish();
    });
  }));
}
