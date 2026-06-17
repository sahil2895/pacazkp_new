/**
 * policy.js — Risk-based policy engine
 *
 * Computes a risk score from contextual signals (time, device, region, IP)
 * and selects the appropriate policy tier (1=LOW, 2=MEDIUM, 3=HIGH).
 * Returns the authorised policy set for that tier.
 */

// Authorised policy values per tier.
// In production, load from DB / config.
const POLICY_SETS = {
  1: [1, 101, 201, 301, 401], // LOW  — identity+device
  2: [2, 102, 202, 302, 402], // MEDIUM — +time
  3: [3, 103, 203, 303, 403], // HIGH — +region
};

/**
 * Compute a risk score [0, 1] from request context.
 * Higher score → higher security policy required.
 *
 * @param {object} ctx - { ip, userAgent, hour, region, deviceTrust }
 * @returns {number} risk score 0–1
 */
export function computeRisk(ctx = {}) {
  let risk = 0;
  const { hour = new Date().getHours(), deviceTrust = 1, region = 0 } = ctx;

  // Off-hours access (before 7am or after 10pm) → elevated risk
  if (hour < 7 || hour >= 22) risk += 0.25;

  // Unknown or untrusted device
  if (!deviceTrust) risk += 0.35;

  // Restricted region
  if (region === 1) risk += 0.30;

  // Clamp to [0, 1]
  return Math.min(risk, 1.0);
}

/**
 * Choose policy tier from risk score.
 * @param {number} risk - [0, 1]
 * @returns {number} 1 | 2 | 3
 */
export function choosePolicy(risk) {
  if (risk < 0.3) return 1; // LOW
  if (risk < 0.7) return 2; // MEDIUM
  return 3;                  // HIGH
}

/**
 * Return the full policy set for a tier.
 * @param {number} tier - 1 | 2 | 3
 * @returns {number[]}
 */
export function getPolicySet(tier) {
  return POLICY_SETS[tier] ?? POLICY_SETS[1];
}

/**
 * All-in-one: compute risk → choose tier → return tier + set.
 * @param {object} ctx
 * @returns {{ risk, tier, policySet }}
 */
export function evaluatePolicy(ctx = {}) {
  const risk = computeRisk(ctx);
  const tier = choosePolicy(risk);
  const policySet = getPolicySet(tier);
  return { risk: parseFloat(risk.toFixed(3)), tier, policySet };
}
