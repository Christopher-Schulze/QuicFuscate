import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

const setAnchorMock = vi.hoisted(() => vi.fn());

vi.mock("@quicfuscate/ui", () => ({
  setAnchor: setAnchorMock,
  getAnchor: vi.fn(() => null),
  getToasts: vi.fn(() => []),
  addToast: vi.fn(),
  removeToast: vi.fn(),
  getToneStyle: vi.fn(),
  notify: vi.fn(),
  notifySuccess: vi.fn(),
  notifyWarning: vi.fn(),
  notifyError: vi.fn(),
  cn: vi.fn((...args: string[]) => args.filter(Boolean).join(" ")),
  ripple: vi.fn(),
  createCopyFeedback: vi.fn(),
}));

vi.mock("../../../../../packages/ui/index.ts", () => ({
  setAnchor: setAnchorMock,
  getAnchor: vi.fn(() => null),
  getToasts: vi.fn(() => []),
  addToast: vi.fn(),
  removeToast: vi.fn(),
  getToneStyle: vi.fn(),
  notify: vi.fn(),
  notifySuccess: vi.fn(),
  notifyWarning: vi.fn(),
  notifyError: vi.fn(),
  cn: vi.fn((...args: string[]) => args.filter(Boolean).join(" ")),
  ripple: vi.fn(),
  createCopyFeedback: vi.fn(),
}));

import { useAnchorSync } from "../../../../../apps/svelte-admin/src/lib/use-anchor-sync";

function makeElement(rect: Partial<DOMRect> = {}): HTMLDivElement {
  const el = document.createElement("div");
  const fullRect: DOMRect = {
    left: 0, top: 0, right: 100, bottom: 100,
    width: 100, height: 50,
    x: 0, y: 0,
    toJSON: () => ({}),
    ...rect,
  };
  el.getBoundingClientRect = () => fullRect;
  return el;
}

function rectOf(left: number, top: number, width: number, height: number): DOMRect {
  return {
    left, top, right: left + width, bottom: top + height,
    width, height, x: left, y: top,
    toJSON: () => ({}),
  };
}

/** Element whose reported rect can change between syncs, like a real layout. */
function makeMovableElement<T extends HTMLElement>(el: T, initial: DOMRect): { el: T; moveTo: (rect: DOMRect) => void } {
  let current = initial;
  el.getBoundingClientRect = () => current;
  return { el, moveTo: (rect) => { current = rect; } };
}

type ObserverRecord = {
  callback: ResizeObserverCallback;
  observed: Element[];
  disconnects: number;
};

/** Replaces the browser ResizeObserver and exposes every instance the helper creates. */
function installResizeObserver(): { records: ObserverRecord[]; restore: () => void } {
  const records: ObserverRecord[] = [];
  const original = globalThis.ResizeObserver;
  class RecordingResizeObserver {
    private readonly record: ObserverRecord;
    constructor(callback: ResizeObserverCallback) {
      this.record = { callback, observed: [], disconnects: 0 };
      records.push(this.record);
    }
    observe(target: Element): void { this.record.observed.push(target); }
    unobserve(): void {}
    disconnect(): void { this.record.disconnects += 1; }
  }
  Object.defineProperty(globalThis, "ResizeObserver", {
    configurable: true, writable: true, value: RecordingResizeObserver,
  });
  return {
    records,
    restore: () => {
      Object.defineProperty(globalThis, "ResizeObserver", {
        configurable: true, writable: true, value: original,
      });
    },
  };
}

describe("useAnchorSync", () => {
  beforeEach(() => {
    setAnchorMock.mockReset();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  test("returns void and does nothing when element is undefined", () => {
    const cleanup = useAnchorSync(undefined);
    expect(cleanup).toBeUndefined();
    expect(setAnchorMock).not.toHaveBeenCalled();
  });

  test("calls setAnchor immediately with element center position", () => {
    const el = makeElement({ left: 40, top: 20, width: 80, height: 60 });
    document.body.appendChild(el);

    const cleanup = useAnchorSync(el);

    // x = round(left + width/2) = round(40 + 40) = 80
    // y = round(top + height/2) = round(20 + 30) = 50
    expect(setAnchorMock).toHaveBeenCalledWith({ x: 80, y: 50 });

    if (cleanup) cleanup();
    document.body.removeChild(el);
  });

  test("uses main element center for x when element is inside <main>", () => {
    const main = document.createElement("main");
    const el = makeElement({ left: 10, top: 20, width: 60, height: 40 });
    // main covers left=0, width=400 => center x = 200
    main.getBoundingClientRect = () => ({
      left: 0, top: 0, right: 400, bottom: 300,
      width: 400, height: 300,
      x: 0, y: 0,
      toJSON: () => ({}),
    });
    main.appendChild(el);
    document.body.appendChild(main);

    const cleanup = useAnchorSync(el);

    // x = round(0 + 400/2) = 200, y = round(20 + 40/2) = 40
    expect(setAnchorMock).toHaveBeenCalledWith({ x: 200, y: 40 });

    if (cleanup) cleanup();
    document.body.removeChild(main);
  });

  test("re-syncs on window resize event", () => {
    const el = makeElement({ left: 50, top: 10, width: 100, height: 20 });
    document.body.appendChild(el);

    const cleanup = useAnchorSync(el);
    setAnchorMock.mockClear();

    window.dispatchEvent(new Event("resize"));

    // x = round(50 + 50) = 100, y = round(10 + 10) = 20
    expect(setAnchorMock).toHaveBeenCalledWith({ x: 100, y: 20 });

    if (cleanup) cleanup();
    document.body.removeChild(el);
  });

  test("cleanup removes event listeners so resize no longer triggers sync", () => {
    const el = makeElement({ left: 0, top: 0, width: 100, height: 100 });
    document.body.appendChild(el);

    const cleanup = useAnchorSync(el);
    if (cleanup) cleanup();
    setAnchorMock.mockClear();

    window.dispatchEvent(new Event("resize"));

    expect(setAnchorMock).not.toHaveBeenCalled();

    document.body.removeChild(el);
  });

  test("cleanup disconnects ResizeObserver", () => {
    const disconnectMock = vi.fn();
    const observeMock = vi.fn();

    const OriginalResizeObserver = globalThis.ResizeObserver;
    class MockResizeObserver {
      callback: ResizeObserverCallback;
      constructor(cb: ResizeObserverCallback) { this.callback = cb; }
      observe = observeMock;
      unobserve = vi.fn();
      disconnect = disconnectMock;
    }
    Object.defineProperty(globalThis, "ResizeObserver", {
      configurable: true, writable: true,
      value: MockResizeObserver,
    });

    const el = makeElement({ left: 0, top: 0, width: 50, height: 50 });
    document.body.appendChild(el);

    const cleanup = useAnchorSync(el);
    if (cleanup) cleanup();

    expect(disconnectMock).toHaveBeenCalled();

    Object.defineProperty(globalThis, "ResizeObserver", {
      configurable: true, writable: true,
      value: OriginalResizeObserver,
    });
    document.body.removeChild(el);
  });

  test("re-syncs from the new rect when a nested scroller scrolls", () => {
    const scroller = document.createElement("div");
    const { el, moveTo } = makeMovableElement(document.createElement("div"), rectOf(20, 100, 60, 40));
    scroller.appendChild(el);
    document.body.appendChild(scroller);

    const cleanup = useAnchorSync(el);
    setAnchorMock.mockClear();

    // Scroll events do not bubble, so only the capturing window listener sees
    // a scroll that happens inside a nested container.
    moveTo(rectOf(20, 30, 60, 40));
    scroller.dispatchEvent(new Event("scroll", { bubbles: false }));

    expect(setAnchorMock).toHaveBeenCalledTimes(1);
    expect(setAnchorMock).toHaveBeenCalledWith({ x: 50, y: 50 });

    if (cleanup) cleanup();
    document.body.removeChild(scroller);
  });

  test("observes the element and its main container and re-syncs on observer callbacks", () => {
    const observer = installResizeObserver();
    const mainHandle = makeMovableElement(document.createElement("main"), rectOf(0, 0, 400, 300));
    const { el, moveTo } = makeMovableElement(document.createElement("div"), rectOf(10, 20, 60, 40));
    mainHandle.el.appendChild(el);
    document.body.appendChild(mainHandle.el);

    const cleanup = useAnchorSync(el);

    expect(observer.records).toHaveLength(1);
    expect(observer.records[0].observed).toEqual([el, mainHandle.el]);

    setAnchorMock.mockClear();
    mainHandle.moveTo(rectOf(100, 0, 600, 300));
    moveTo(rectOf(110, 60, 60, 20));
    observer.records[0].callback([], observer.records[0] as unknown as ResizeObserver);

    // x follows the resized main (100 + 600 / 2), y follows the moved element (60 + 20 / 2).
    expect(setAnchorMock).toHaveBeenCalledTimes(1);
    expect(setAnchorMock).toHaveBeenCalledWith({ x: 400, y: 70 });

    if (cleanup) cleanup();
    observer.restore();
    document.body.removeChild(mainHandle.el);
  });

  test("observes only the element when it has no main container", () => {
    const observer = installResizeObserver();
    const { el } = makeMovableElement(document.createElement("div"), rectOf(0, 0, 50, 50));
    document.body.appendChild(el);

    const cleanup = useAnchorSync(el);

    expect(observer.records[0].observed).toEqual([el]);

    if (cleanup) cleanup();
    observer.restore();
    document.body.removeChild(el);
  });

  test("cleanup stops the scroll path and disconnects its observer exactly once", () => {
    const observer = installResizeObserver();
    const scroller = document.createElement("div");
    const { el, moveTo } = makeMovableElement(document.createElement("div"), rectOf(0, 0, 100, 100));
    scroller.appendChild(el);
    document.body.appendChild(scroller);

    const cleanup = useAnchorSync(el);
    if (cleanup) cleanup();
    setAnchorMock.mockClear();

    moveTo(rectOf(0, 500, 100, 100));
    scroller.dispatchEvent(new Event("scroll", { bubbles: false }));
    window.dispatchEvent(new Event("scroll"));

    expect(setAnchorMock).not.toHaveBeenCalled();
    expect(observer.records).toHaveLength(1);
    expect(observer.records[0].disconnects).toBe(1);

    observer.restore();
    document.body.removeChild(scroller);
  });
});
