import { AxeBuilder } from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { mailLink, signIn, totp, watch } from "./helpers";

/** Blueprint 19.1: onboarding, demo data, BankShield alert, correlation, investigation, closure, report export. */
test("a new customer goes from sign-up to a closed case and a downloaded report", async ({ page }) => {
  test.setTimeout(240_000);
  const id = `${Date.now().toString(36)}${test.info().workerIndex}`; // two browsers can start in the same millisecond
  const email = `lead-${id}@journey.example.com`;
  const password = "Correct-Horse-Battery-9";
  const errors = watch(page, [/401/, /auth\/refresh/]);

  await page.goto("/register");
  await page.getByLabel("Full name").fill("Journey Lead");
  await page.getByLabel("Work email").fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page.getByText("Check your email")).toBeVisible();
  await page.goto(await mailLink(email));
  await page.getByRole("button", { name: "Confirm email" }).click();
  await page.getByRole("link", { name: "Continue to sign in" }).click();
  await signIn(page, email, password);

  await page.getByLabel("Organisation name").fill(`Journey Bank ${id}`);
  await page.getByRole("button", { name: "Create and continue" }).click();
  await page.getByRole("heading", { name: "Two-step verification" }).waitFor();
  await page.getByRole("button", { name: /start|set up/i }).click();
  const secret = (await page.locator("code").first().innerText()).trim();
  await page.getByLabel("6-digit code").fill(totp(secret));
  await page.getByRole("button", { name: "Turn on" }).click();
  await page.getByLabel("I have saved my backup codes").check();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.goto("/onboarding");
  await page.getByRole("button", { name: "Continue and verify later" }).click();
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByRole("button", { name: "Open the dashboard" }).click();
  await page.waitForURL("**/dashboard");

  // The demo events run through the real pipeline, and the correlator opens the cases.
  await expect(async () => {
    await page.goto("/incidents");
    await expect(page.getByRole("button", { name: /Risky sign-in followed by an unusual transfer/ })).toBeVisible({ timeout: 2500 });
  }).toPass({ timeout: 90_000 });

  await page.goto("/intelligence?tab=alerts");
  await page.getByRole("button", { name: /Impossible travel/ }).first().click();
  await expect(page.getByRole("dialog").getByText("Rules that fired")).toBeVisible();
  await page.getByRole("button", { name: "Close", exact: true }).click();
  await page.getByRole("button", { name: /Credential stuffing/ }).first().click();
  await page.getByRole("button", { name: "Acknowledge" }).click();
  await expect(page.getByText("Alert updated.")).toBeVisible();

  await page.goto("/incidents");
  await page.getByRole("button", { name: /Risky sign-in followed by an unusual transfer/ }).click();
  await page.getByRole("button", { name: "Take this case" }).click();
  await expect(page.getByLabel("Owner").last()).not.toHaveValue("");
  for (const step of ["Start triage", "Start investigation"]) await page.getByRole("button", { name: step }).click();
  await page.getByRole("button", { name: "Add note" }).click();
  await page.getByRole("dialog").getByLabel("Note").fill("Called the customer. <img src=x onerror=alert(1)> They did not make this transfer.");
  await page.getByRole("dialog").getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("<img src=x onerror=alert(1)>").first()).toBeVisible();
  await page.getByRole("tab", { name: /Evidence/ }).click();
  await page.getByRole("button", { name: "Attach a file" }).click();
  await page.getByLabel("File", { exact: true }).setInputFiles({ name: "device.json", mimeType: "application/json", buffer: Buffer.from('{"device":"new"}') });
  await page.getByRole("dialog").getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("device.json").first()).toBeVisible();
  for (const step of ["Mark contained", "Mark resolved"]) await page.getByRole("button", { name: step }).click();
  await page.getByRole("button", { name: "Close case" }).click();
  await page.getByLabel("How did it end?").selectOption("true_positive_contained");
  await page.getByLabel("What happened and what was done").fill("Transfer held, sessions ended and the customer has a new password.");
  await page.getByRole("dialog").getByRole("button", { name: "Close case" }).click();
  await expect(page.getByText("Case closed.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Reopen" })).toBeVisible();

  await page.goto("/reports");
  await page.getByLabel("Report", { exact: true }).selectOption("incident_closure");
  await page.getByLabel("Case").selectOption({ index: 1 });
  await page.getByLabel("Include demo data").check();
  await page.getByRole("button", { name: "Generate" }).click();
  const button = page.getByRole("button", { name: /^Download/ }).first();
  await button.waitFor({ timeout: 45_000 });
  const [file] = await Promise.all([page.waitForEvent("download"), button.click()]);
  expect(file.suggestedFilename()).toMatch(/\.pdf$/);

  await page.goto("/audit-log");
  await page.getByRole("button", { name: "Check integrity" }).click();
  await expect(page.getByText(/entries are intact/)).toBeVisible();
  expect(errors).toEqual([]);

  // A critical action with an old second step: the page asks for a code, then finishes the action by itself.
  let refused = 0;
  await page.route("**/ingestion-keys", async (route) => {
    if (route.request().method() !== "POST" || refused++) return route.continue();
    await route.fulfill({ status: 403, json: { data: null, meta: {}, error: { code: "STEP_UP_REQUIRED", message: "Confirm it is you to continue.", details: [] } } });
  });
  const clean = async () => expect((await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze()).violations.map((v) => `${v.id} ${v.nodes[0].html.slice(0, 200)}`)).toEqual([]);
  await page.goto("/settings?tab=keys");
  await page.getByRole("button", { name: "New key" }).click();
  await page.getByLabel("What uses it").fill("Core banking feed");
  await page.getByLabel(/^Networks it may be used from/).fill("203.0.113.0/24");
  await page.getByLabel("Accept signed requests only").check();
  await clean();
  await page.getByRole("button", { name: "Create", exact: true }).click();
  const confirm = page.getByRole("dialog", { name: "Confirm it's you" });
  await confirm.getByLabel("6-digit code").waitFor();
  await clean();
  const shown = page.getByText(/^css_/);
  for (let i = 0; i < 3 && !(await shown.isVisible()); i++) { // a code works once, and a quick run is still in the 30 seconds of the last one
    if (i) await page.waitForTimeout(30_500 - (Date.now() % 30_000));
    await confirm.getByLabel("6-digit code").fill(totp(secret));
    await confirm.getByRole("button", { name: "Confirm" }).click();
    await Promise.any([shown.waitFor(), confirm.getByRole("alert").waitFor()]);
  }
  await expect(shown).toBeVisible();
  await clean();
  await page.getByRole("button", { name: "Close", exact: true }).click();
  await expect(page.getByText("203.0.113.0/24")).toBeVisible();
  await page.getByRole("button", { name: "Change Core banking feed" }).click();
  await clean();
  await page.getByRole("button", { name: "Replace signing secret" }).click();
  await page.keyboard.press("Escape"); // closes only the question on top
  await expect(page.getByRole("dialog", { name: "Change Core banking feed" })).toBeVisible();
});
