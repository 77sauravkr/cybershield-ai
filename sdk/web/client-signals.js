/**
 * Signs that somebody else may be steering a customer's banking session. For the bank's own web pages.
 *
 * It measures the pauses between keys and never which keys: it does not read `event.key`, field values or the clipboard.
 * It sends nothing by itself. Put the result of `read()` into your own request, and let your server pass it on to
 * POST /api/v1/bankshield/client-signals. An ingestion key does not belong in a web page.
 *
 * A web page cannot see remote access tools or other apps. Your mobile app can; pass what it knows to `read()`.
 */
export function watchClient({ root = document, accountField = "[data-account-number]", now = () => performance.now() } = {}) {
  let last = 0;
  let count = 0;
  let mean = 0;
  let spread = 0;
  let pasted = false;

  const onKey = () => {
    const at = now();
    const pause = at - last;
    if (last && pause > 15 && pause < 2000) { // longer pauses are thinking, not typing
      count += 1;
      const delta = pause - mean;
      mean += delta / count;
      spread += delta * (pause - mean);
    }
    last = at;
  };
  const onPaste = (event) => {
    if (event.target?.matches?.(accountField)) pasted = true;
  };
  root.addEventListener("keydown", onKey, { passive: true, capture: true });
  root.addEventListener("paste", onPaste, { passive: true, capture: true });

  return {
    /** `app` may hold what a native app knows: remote_access_active, screen_share_active, accessibility_overlay. */
    read(app = {}) {
      const enough = count >= 20;
      return {
        typing_cadence_var: enough ? Math.round((Math.sqrt(spread / count) / mean) * 1000) / 1000 : null,
        account_number_pasted: pasted,
        automation_detected: globalThis.navigator?.webdriver === true,
        remote_access_active: app.remote_access_active === true,
        screen_share_active: app.screen_share_active === true,
        accessibility_overlay: app.accessibility_overlay === true,
      };
    },
    stop() {
      root.removeEventListener("keydown", onKey, { capture: true });
      root.removeEventListener("paste", onPaste, { capture: true });
    },
  };
}
