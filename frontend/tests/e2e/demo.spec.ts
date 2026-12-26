import { expect, test } from "@playwright/test";
import { watch } from "./helpers";

test.skip(!process.env.DEMO, "Set DEMO=1 and BASE_URL to test the public demo");
test("a visitor opens the demo with one click and every screen has something to show", async ({ page }) => {
  test.setTimeout(300_000);
  await page.goto("/");
  await page.getByRole("link", { name: "Open the live demo" }).click();
  await page.getByRole("button", { name: "Open the demo" }).click();
  await page.waitForURL("**/dashboard", { timeout: 120_000 });
  await expect(page.getByText("Shared demo with made-up data")).toBeVisible();
  const problems: string[] = [];
  for (const path of ["/dashboard", "/live", "/bankshield", "/leakwatch", "/api-guardian", "/fraudsense", "/auditor", "/intelligence", "/incidents", "/assets", "/reports", "/notifications", "/integrations", "/users", "/settings", "/audit-log", "/account"]) {
    const errors = watch(page);
    await page.goto(path);
    await page.locator("main h1").waitFor({ timeout: 30_000 });
    await expect(page.locator("main [aria-label=Loading]")).toHaveCount(0, { timeout: 30_000 });
    problems.push(...errors.map((e) => `${path}: ${e}`));
    if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/demo${path.replace("/", "_")}.png` });
    page.removeAllListeners();
  }
  expect(problems).toEqual([]);
  await page.goto("/live");
  await expect(page.locator("#main").getByText("Connected")).toBeVisible();
  await expect(page.getByText(/acct_demo_live/).first()).toBeVisible({ timeout: 60_000 });
});
