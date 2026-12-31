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
    clipboard_read_text: () => "",
  };
  let callbacks = 0;
  /** @type {any} */ (window).__TAURI_INTERNALS__ = {
    metadata: { currentWindow: { label: "main" }, currentWebview: { label: "main", windowLabel: "main" } },
    transformCallback: () => (callbacks += 1),
    unregisterCallback: () => {},
    invoke: async (/** @type {string} */ command, /** @type {unknown} */ parameters) => {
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
    const text = [...element.childNodes].filter((node) => node.nodeType === Node.TEXT_NODE).map((node) => node.textContent?.trim()).filter(Boolean).join(" ");
    if (!text && !["BUTTON", "INPUT", "TEXTAREA", "IMG", "CANVAS", "svg", "NAV", "MAIN"].includes(element.tagName)) return [];
    const { x, y, width, height } = element.getBoundingClientRect();
    return [`${element.tagName.toLowerCase()} ${[x, y, width, height].map(round).join(",")} ${text}`];
  });
  // Endless animations are not in the picture, so they are compared by what they do.
  const motion = document.getAnimations().flatMap(({ effect }) => {
    if (!(effect instanceof KeyframeEffect) || effect.getComputedTiming().endTime !== Infinity) return [];
    const { duration, easing, direction } = effect.getTiming();
    return [`${effect.target?.tagName.toLowerCase()}${effect.pseudoElement ?? ""} ${duration} ${easing} ${direction} ${JSON.stringify(effect.getKeyframes())}`];
  }).sort();
  const focus = document.activeElement;
  return { rows, motion, focus: focus && focus !== document.body ? `${focus.tagName.toLowerCase()} ${focus.getAttribute("aria-label") ?? focus.textContent?.trim().slice(0, 60)}` : "page" };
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

/** Number of differing pixels and the area around them, or null for equal images. Runs in a page. @param {[string, string]} images */
export async function differingPixels(images) {
  const [first, second] = await Promise.all(images.map(async (image) => {
    const bitmap = await createImageBitmap(await (await fetch(`data:image/png;base64,${image}`)).blob());
    const context = /** @type {OffscreenCanvasRenderingContext2D} */ (new OffscreenCanvas(bitmap.width, bitmap.height).getContext("2d"));
    context.drawImage(bitmap, 0, 0);
    return context.getImageData(0, 0, bitmap.width, bitmap.height);
  }));
  if (first.width !== second.width || first.height !== second.height) return { count: Infinity, area: `${first.width}x${first.height} and ${second.width}x${second.height}` };
  let [count, left, top, right, bottom] = [0, Infinity, Infinity, 0, 0];
  for (let at = 0; at < first.data.length; at += 4) {
    if ([0, 1, 2, 3].every((channel) => first.data[at + channel] === second.data[at + channel])) continue;
    const [x, y] = [(at / 4) % first.width, Math.floor(at / 4 / first.width)];
    count += 1;
    [left, top, right, bottom] = [Math.min(left, x), Math.min(top, y), Math.max(right, x), Math.max(bottom, y)];
  }
  return count === 0 ? null : { count, area: `${left},${top} to ${right},${bottom}` };
}
