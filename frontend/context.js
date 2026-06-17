/**
 * context.js — Dynamic device & environment context detection
 */

export function getContext() {
  // --- Device fingerprint ---
  const ua      = navigator.userAgent;
  const cores   = navigator.hardwareConcurrency ?? 1;
  const screen  = `${window.screen.width}x${window.screen.height}`;
  const trusted = cores >= 4 && !ua.includes("Mobile"); // treat high-core desktop as trusted

  // --- Time context ---
  const now  = new Date();
  const hour = now.getHours();
  const validTimeWindow = hour >= 7 && hour < 22; // 7am–10pm

  // --- Region (timezone heuristic) ---
  const tz     = Intl.DateTimeFormat().resolvedOptions().timeZone ?? "";
  const region = tz.toLowerCase().includes("asia") ? 0 : 0; // 0=allowed for demo

  // --- Risk score (mirrors server-side logic) ---
  let risk = 0;
  if (hour < 7 || hour >= 22) risk += 0.25;
  if (!trusted)               risk += 0.35;
  if (region === 1)            risk += 0.30;
  risk = Math.min(risk, 1.0);

  return {
    device:    trusted        ? 1 : 0,
    time:      validTimeWindow ? 1 : 0,
    region,
    hour,
    riskScore: parseFloat(risk.toFixed(3)),
    meta: { ua: ua.slice(0, 80), cores, screen, timezone: tz },
  };
}
