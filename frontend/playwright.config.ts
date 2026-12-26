import { defineConfig, devices } from "@playwright/test";

const local = process.env.CHROME_PATH ? { launchOptions: { executablePath: process.env.CHROME_PATH, args: ["--no-sandbox"] } } : {};
/** Runs against a live stack (scripts/dev_up.sh or docker compose) and a demo workspace made by scripts/demo_data.py. */
export default defineConfig({
  testDir: "tests/e2e",
  fullyParallel: true,
  workers: 3,
  timeout: 90_000,
  expect: { timeout: 15_000 },
  reporter: [["list"]],
  use: { baseURL: process.env.BASE_URL ?? "http://localhost:5173", trace: "retain-on-failure", timezoneId: "Asia/Kolkata", locale: "en-IN", actionTimeout: 15_000, navigationTimeout: 20_000 },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"], ...local } }, ...(process.env.CI ? [{ name: "firefox", use: { ...devices["Desktop Firefox"] } }] : [])],
});
