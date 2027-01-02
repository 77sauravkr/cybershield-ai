import { AxeBuilder } from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { demo, signIn, watch } from "./helpers";

const PAGES = [
  "/dashboard", "/live", "/bankshield", "/bankshield?tab=approvals", "/leakwatch", "/api-guardian", "/fraudsense", "/fraudsense?tab=payments", "/fraudsense?tab=blocked", "/fraudsense?tab=rings", "/api-guardian?tab=shadow", "/vendors", "/auditor", "/intelligence", "/intelligence?tab=alerts", "/intelligence?tab=rules", "/incidents", "/incidents?tab=board", "/incidents?tab=tasks",
  "/assets", "/assets?view=tree", "/reports", "/resilience", "/resilience?tab=simulation", "/notifications", "/integrations", "/integrations?tab=agents", "/integrations?tab=incoming", "/users", "/users?tab=roles", "/settings", "/settings?tab=security", "/settings?tab=payments", "/settings?tab=sso", "/settings?tab=keys", "/audit-log", "/account",
];
const SIZES = [{ name: "desktop", width: 1440, height: 1000 }, { name: "tablet", width: 820, height: 1180 }, { name: "phone", width: 390, height: 844 }];

/** One person per size, so the runs do not compete for the same sign-in codes. */
const WHO = { desktop: "org_owner", tablet: "security_lead", phone: "security_analyst" } as const;
for (const size of SIZES) {
  test(`every screen on a ${size.name}: no errors, no sideways scroll, no accessibility violations`, async ({ browser }) => {
    test.setTimeout(300_000);
    const d = demo();
    const who = WHO[size.name as keyof typeof WHO];
    const context = await browser.newContext({ viewport: size });
    const page = await context.newPage();
    await signIn(page, d.people[who].email, d.password, d.people[who].secret);
    const problems: string[] = [];
    for (const path of PAGES) {
      const errors = watch(page);
      await page.goto(path);
      await page.locator("main").waitFor();
      await expect(page.locator("main [aria-label=Loading]")).toHaveCount(0);
      await page.evaluate(() => Promise.all(document.getAnimations().filter((a) => a.effect?.getTiming().iterations !== Infinity).map((a) => a.finished.catch(() => {}))));
      const wide = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
      if (wide > 0) problems.push(`${path}: ${wide}px too wide`);
      const axe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
      problems.push(...axe.violations.map((v) => `${path}: ${v.id} ${v.nodes[0].html.slice(0, 200)}`), ...errors.map((e) => `${path}: ${e}`));
      if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/${size.name}${path.replace(/[/?=&]/g, "_")}.png` });
      page.removeAllListeners();
    }
    expect(problems).toEqual([]);
  });
}

test("public pages have no accessibility violations", async ({ page }) => {
  for (const path of ["/", "/login", "/register", "/forgot-password", "/no-such-page"]) {
    await page.goto(path);
    await page.locator("h1, p").first().waitFor();
    const axe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
    expect(axe.violations.map((v) => `${path}: ${v.id} ${v.nodes[0].html.slice(0, 200)}`)).toEqual([]);
  }
});

test("a fraud analyst and an auditor see only what their role allows", async ({ browser }) => {
  const d = demo();
  for (const [role, hidden, shown] of [["fraud_analyst", "/leakwatch", "FraudSense AI"], ["auditor_readonly", "/admin", "Reports"]] as const) {
    const page = await (await browser.newContext()).newPage();
    await signIn(page, d.people[role].email, d.password, d.people[role].secret);
    await expect(page.getByRole("link", { name: shown })).toBeVisible();
    await page.goto(hidden);
    await expect(page.getByText("You don't have access to this page")).toBeVisible();
    await page.goto("/incidents");
    if (role === "auditor_readonly") await expect(page.getByRole("button", { name: "New case" })).toHaveCount(0);
    await page.context().close();
  }
});
