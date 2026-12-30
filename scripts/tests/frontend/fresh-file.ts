// First setup file. All test files of a project share one jsdom window, because a new one per file costs far more
// than the tests. So each file starts by undoing what an earlier file may have left behind: listeners, patched
// globals, the document, storage and loaded modules with their mocks. Vitest runs setup files before every file.
import { vi } from "vitest";

type Listener = [target: EventTarget, type: string, listener: EventListenerOrEventListenerObject | null, options?: boolean | AddEventListenerOptions];
type Shared = { listeners: Listener[]; before: Map<object, Map<PropertyKey, PropertyDescriptor>> };
const holder = globalThis as typeof globalThis & { qfSharedWindow?: Shared };

/** Everything that outlives a test file and that tests or components are known to change. */
function owners(): object[] {
  return [globalThis, window.navigator, document, document.body, document.documentElement, Element.prototype, HTMLElement.prototype, HTMLCanvasElement.prototype, Range.prototype];
}

/** Records listeners on the long-lived targets, so that they can be removed again. */
function trackListeners(listeners: Listener[]): void {
  for (const target of [globalThis as unknown as EventTarget, document, document.body, document.documentElement]) {
    const add = target.addEventListener.bind(target);
    Object.defineProperty(target, "addEventListener", {
      configurable: true,
      writable: true,
      value: (...entry: [string, EventListenerOrEventListenerObject | null, (boolean | AddEventListenerOptions)?]) => {
        listeners.push([target, ...entry]);
        add(...entry);
      },
    });
  }
}

function descriptors(owner: object): Map<PropertyKey, PropertyDescriptor> {
  return new Map(Reflect.ownKeys(owner).map((key) => [key, Object.getOwnPropertyDescriptor(owner, key) as PropertyDescriptor]));
}

function restore({ listeners, before }: Shared): void {
  for (const [target, type, listener, options] of listeners.splice(0)) target.removeEventListener(type, listener, options);
  for (const [owner, original] of before) {
    for (const key of Reflect.ownKeys(owner)) if (!original.has(key)) Reflect.deleteProperty(owner, key);
    for (const [key, descriptor] of original) {
      const now = Object.getOwnPropertyDescriptor(owner, key);
      if (now?.value !== descriptor.value || now?.get !== descriptor.get || now?.set !== descriptor.set) Reflect.defineProperty(owner, key, descriptor);
    }
  }
}

if (holder.qfSharedWindow) {
  restore(holder.qfSharedWindow);
} else {
  const shared: Shared = { listeners: [], before: new Map() };
  holder.qfSharedWindow = shared;
  trackListeners(shared.listeners);
  for (const owner of owners()) shared.before.set(owner, descriptors(owner));
}
for (const element of [document.documentElement, document.body, document.head]) {
  for (const { name } of [...element.attributes]) element.removeAttribute(name);
}
document.head.replaceChildren();
document.body.replaceChildren();
globalThis.localStorage?.clear();
globalThis.sessionStorage?.clear();
vi.resetModules();
