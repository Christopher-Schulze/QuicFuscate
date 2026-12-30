import { expect, test, vi } from "vitest";

const reset = () => import("../../fresh-file");

test("a test file never sees what an earlier one left behind", async () => {
  const listener = vi.fn();
  const originalAgent = navigator.userAgent;
  const originalFetch = globalThis.fetch;
  document.addEventListener("click", listener);
  window.addEventListener("resize", listener, true);
  Object.assign(globalThis, { leakedGlobal: true, fetch: listener });
  Object.defineProperty(navigator, "userAgent", { configurable: true, value: "leaked" });
  Object.defineProperty(Element.prototype, "animate", { configurable: true, value: listener });
  document.body.innerHTML = "<main>leaked</main>";
  document.body.style.overflow = "hidden";
  document.head.append(document.createElement("style"));
  document.documentElement.dataset.theme = "leaked";
  const identity = await import("../../test-identity");
  const first = identity.createDeterministicTestUuid();
  expect(identity.createDeterministicTestUuid()).not.toBe(first);

  // The setup run of this file has loaded the module already. A reset lets it run once more, as before the next file.
  vi.resetModules();
  await reset();

  document.dispatchEvent(new Event("click"));
  window.dispatchEvent(new Event("resize"));
  expect(listener).not.toHaveBeenCalled();
  expect("leakedGlobal" in globalThis).toBe(false);
  expect(globalThis.fetch).toBe(originalFetch);
  expect(navigator.userAgent).toBe(originalAgent);
  expect(Object.getOwnPropertyDescriptor(Element.prototype, "animate")?.value).not.toBe(listener);
  expect(document.documentElement.outerHTML).toBe("<html><head></head><body></body></html>");
  expect((await import("../../test-identity")).createDeterministicTestUuid()).toBe(first);
});
