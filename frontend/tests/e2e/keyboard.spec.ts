import { expect, test } from "@playwright/test";
import { demo, signIn } from "./helpers";

test("the main screens work with a keyboard alone", async ({ page }) => {
  test.setTimeout(150_000);
  const d = demo();
  await signIn(page, d.people.security_analyst.email, d.password, d.people.security_analyst.secret);
  const problems: string[] = [];
  for (const path of ["/dashboard", "/live", "/bankshield", "/api-guardian", "/auditor", "/intelligence", "/incidents", "/assets", "/notifications", "/account"]) {
    await page.goto(path);
    await page.locator("main h1").waitFor();
    await expect(page.locator("main [aria-label=Loading]")).toHaveCount(0);
    const seen = new Set<string>();
    let first = "", wrapped = false;
    for (let i = 0; i < 250 && !wrapped; i++) {
      await page.keyboard.press("Tab");
      const now = await page.evaluate(() => {
        const el = document.activeElement as HTMLElement | null;
        if (!el || el === document.body) return null;
        el.dataset.tabId ??= String(Math.random());
        const style = getComputedStyle(el), box = el.getBoundingClientRect();
        const marked = (style.outlineStyle !== "none" && parseFloat(style.outlineWidth) > 0) || style.boxShadow !== "none";
        return { id: el.dataset.tabId, marked, onScreen: box.width > 0 && box.bottom > 0 && box.top < innerHeight, html: el.outerHTML.slice(0, 140), text: el.textContent ?? "", inMain: !!el.closest("main") };
      });
      if (!now) { wrapped = seen.size > 0; continue; }
      if (!first) { first = now.text; if (!/skip/i.test(first)) problems.push(`${path}: the first stop is not the skip link (${now.html})`); }
      if (seen.has(now.id)) { wrapped = true; break; }
      seen.add(now.id);
      if (!now.marked) problems.push(`${path}: focus is invisible on ${now.html}`);
      if (!now.onScreen) problems.push(`${path}: focus is off screen on ${now.html}`);
    }
    if (!wrapped) problems.push(`${path}: Tab never came back round`);
    const missed = await page.evaluate(() => [...document.querySelectorAll<HTMLElement>("main a[href], main button:not(:disabled), main input:not(:disabled), main select:not(:disabled)")]
      .filter((el) => el.checkVisibility() && !el.dataset.tabId && el.tabIndex >= 0 && !(el as HTMLInputElement).matches("[type=radio]")).map((el) => el.outerHTML.slice(0, 140)));
    problems.push(...missed.map((m) => `${path}: Tab never reached ${m}`));
  }
  expect(problems).toEqual([]);

  await page.goto("/intelligence");
  const node = page.locator(".react-flow__node").first();
  await node.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByText(/linked items within two steps/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Clear", exact: true })).toBeVisible();
});
