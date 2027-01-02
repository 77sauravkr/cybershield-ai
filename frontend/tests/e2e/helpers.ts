import { execFileSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import { expect, type Page } from "@playwright/test";

export interface Demo { password: string; organization_id: string; people: Record<string, { email: string; secret: string }> }
export const demo = (): Demo => JSON.parse(readFileSync(process.env.DEMO_FILE ?? "/tmp/demo.json", "utf8"));

export function totp(secret: string, at = Date.now()): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = [...secret.replace(/=/g, "")].map((c) => alphabet.indexOf(c).toString(2).padStart(5, "0")).join("");
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(Math.floor(at / 30_000)));
  const hash = createHmac("sha1", Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)))).update(message).digest();
  return String((hash.readUInt32BE(hash[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

/** The link in the newest email to this address: from Mailpit when it runs, else from the development outbox in Redis. */
export async function mailLink(to: string): Promise<string> {
  let link = "";
  await expect.poll(async () => {
    if (process.env.MAILPIT_URL) {
      const list = await (await fetch(`${process.env.MAILPIT_URL}/api/v1/search?query=${encodeURIComponent(`to:${to}`)}`)).json();
      if (list.messages?.[0]) link = (await (await fetch(`${process.env.MAILPIT_URL}/api/v1/message/${list.messages[0].ID}`)).json()).Text.match(/https?:\/\/\S+token=\S+/)?.[0] ?? "";
    } else {
      const rows = execFileSync("redis-cli", ["--raw", "lrange", "email:outbox", "0", "-1"], { encoding: "utf8" }).split("\n").filter(Boolean).map((r) => JSON.parse(r));
      link = rows.find((r) => r.to === to)?.link ?? "";
    }
    return link;
  }).toContain("token=");
  const url = new URL(link);
  return url.pathname + url.search;
}

/** A code works once, so two sign-ins of one person in the same 30 seconds wait for the next code. */
export async function signIn(page: Page, email: string, password: string, secret = "") {
  await page.goto("/login");
  await page.getByLabel("Work email").fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  if (secret) {
    const code = page.getByLabel(/6-digit code/);
    await code.waitFor();
    for (let i = 0; i < 4; i++) {
      await code.fill(totp(secret));
      await page.getByRole("button", { name: "Verify" }).click();
      // Wait for the answer itself. Guessing from the time made a slow server look like a refused code.
      const inside = page.waitForURL((u) => u.pathname !== "/login", { timeout: 30_000 }).then(() => true);
      const refused = page.getByRole("alert").waitFor({ timeout: 30_000 }).then(() => false);
      if (await Promise.any([inside, refused])) return;
      await page.waitForTimeout(30_500 - (Date.now() % 30_000));
    }
  }
  await page.waitForURL((u) => u.pathname !== "/login");
}

/** Anything the browser complains about fails the test. */
export function watch(page: Page, allow: RegExp[] = []) {
  const seen: string[] = [];
  const add = (t: string) => { if (!allow.some((a) => a.test(t))) seen.push(t.slice(0, 300)); };
  page.on("pageerror", (e) => add(`page error: ${e.message}`));
  page.on("console", (m) => m.type() === "error" && add(`console: ${m.text()}`));
  page.on("response", (r) => { if (r.status() >= 400) add(`${r.status()} ${new URL(r.url()).pathname}`); });
  return seen;
}
