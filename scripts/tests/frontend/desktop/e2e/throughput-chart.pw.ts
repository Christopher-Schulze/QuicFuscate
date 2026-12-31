import { expect, test, type Page } from "@playwright/test";
import { CASES } from "../../parity/desktop.js";
import { prepare } from "../../parity/page.js";

/** Opens a fixed state of the application and counts the chart's timers and drawn frames. */
async function open(page: Page, name: string): Promise<void> {
  const state = CASES.find((each) => each.name === name);
  if (!state?.host) throw new Error(`no state ${name}`);
  await page.addInitScript(prepare, state.host);
  await page.addInitScript(() => {
    const counts = { timers: 0, draws: 0 };
    Object.assign(window, { chartCounts: counts });
    const setInterval = window.setInterval.bind(window);
    window.setInterval = ((handler: () => void, delay: number) => {
      if (delay < 60) counts.timers += 1;
      return setInterval(handler, delay);
    }) as typeof window.setInterval;
    const clearRect = CanvasRenderingContext2D.prototype.clearRect;
    CanvasRenderingContext2D.prototype.clearRect = function (...area) {
      counts.draws += 1;
      clearRect.apply(this, area);
    };
  });
  await page.goto("/");
  await expect(page.locator('#qf-app-stage[data-hydrated="true"]')).toBeVisible();
}

const counts = (page: Page): Promise<{ timers: number; draws: number }> =>
  page.evaluate(() => ({ ...(window as unknown as { chartCounts: { timers: number; draws: number } }).chartCounts }));

test("a connected tunnel draws its measured rate on a scale in the same unit", async ({ page }) => {
  await open(page, "tunnels-transferring");
  // The state moves between 8 and 32 Mbit/s, so its scale never needs more than 50 Mbit/s.
  await expect(page.getByText(/^(20|50) Mbit\/s$/).first()).toBeVisible({ timeout: 8_000 });
  await page.waitForTimeout(3_000);
  await expect(page.getByText(/^\d{3,} Mbit\/s$/)).toHaveCount(0);
  const curvePixels = await page.locator("canvas").evaluate((canvas: HTMLCanvasElement) => {
    const { data } = canvas.getContext("2d")!.getImageData(0, 0, canvas.width, canvas.height);
    let blue = 0;
    for (let at = 0; at < data.length; at += 4) if (data[at + 3] > 200 && data[at + 2] > data[at] + 80) blue += 1;
    return blue;
  });
  expect(curvePixels).toBeGreaterThan(200);
  expect((await counts(page)).timers).toBe(1);
});

test("the chart does nothing while no tunnel is connected", async ({ page }) => {
  await open(page, "tunnels");
  await page.waitForTimeout(1_000);
  const before = await counts(page);
  await page.waitForTimeout(1_000);
  expect(await counts(page)).toEqual(before);
  expect(before.timers).toBe(0);
});
