// Pure policy helpers for the browser bridge. Keeping them separate makes the
// blocked-subresource vs blocked-navigation behavior unit-testable without
// launching Chromium.
export function isFatalBlock(entry) {
  if (!entry || typeof entry !== "object") return false;
  if (entry.fatal === true) return true;
  if (entry.source === "post_action_url_check" || entry.action_blocked === true) return true;
  const rt = String(entry.resource_type || "").toLowerCase();
  return rt === "document" || rt === "main_frame" || rt === "navigation";
}

export function fatalBlocksSince(blocked, blockedBefore) {
  const start = Number.isFinite(Number(blockedBefore)) ? Math.max(0, Number(blockedBefore)) : 0;
  return (Array.isArray(blocked) ? blocked.slice(start) : []).filter(isFatalBlock);
}

export function actionOutcome({ blocked, blockedBefore, url, error }) {
  const recent = (Array.isArray(blocked) ? blocked : []).slice(-20);
  if (error) {
    return { ok: false, error: String(error), url: url || "", blocked: recent };
  }
  const fatal = fatalBlocksSince(blocked, blockedBefore);
  if (fatal.length > 0) {
    const newest = fatal[fatal.length - 1];
    return { ok: false, error: "scope blocked: " + (newest.reason || newest.url || "out of scope"), url: url || "", blocked: recent };
  }
  return { ok: true, url: url || "", blocked: recent };
}
