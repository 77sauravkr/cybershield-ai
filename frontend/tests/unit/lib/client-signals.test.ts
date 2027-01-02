import { beforeEach, expect, it } from "vitest";
import { watchClient } from "../../../../sdk/web/client-signals.js";

let clock = 0;
const type = (pauses: number[]) => pauses.forEach((p) => { clock += p; document.body.dispatchEvent(new KeyboardEvent("keydown", { key: "secret", bubbles: true })); });
beforeEach(() => { clock = 1000; document.body.innerHTML = '<input data-account-number><input id="other">'; });

it("measures rhythm only after enough keys, and ignores pauses for thinking", () => {
  const w = watchClient({ now: () => clock });
  type([0, ...Array(10).fill(100)]);
  expect(w.read().typing_cadence_var).toBeNull();
  type([...Array(12).fill(100), 9000, 100]);
  expect(w.read().typing_cadence_var).toBe(0);
  type(Array.from({ length: 40 }, (_, i) => (i % 2 ? 60 : 300)));
  expect(w.read().typing_cadence_var).toBeGreaterThan(0.3);
  w.stop();
});

it("notes a paste into the account field and nowhere else, and never what was pasted or typed", () => {
  const w = watchClient({ now: () => clock });
  document.querySelector("#other")!.dispatchEvent(new Event("paste", { bubbles: true }));
  expect(w.read().account_number_pasted).toBe(false);
  document.querySelector("[data-account-number]")!.dispatchEvent(new Event("paste", { bubbles: true }));
  type(Array(30).fill(90));
  const seen = w.read({ remote_access_active: true, keystrokes: "x" } as never);
  expect(seen).toMatchObject({ account_number_pasted: true, remote_access_active: true, screen_share_active: false });
  expect(JSON.stringify(seen)).not.toMatch(/secret|keystrokes/);
  w.stop();
  const before = JSON.stringify(w.read());
  type([5, 400, 30]);
  expect(JSON.stringify(w.read())).toBe(before);
});
