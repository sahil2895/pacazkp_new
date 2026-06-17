/**
 * zkp.js — Client-side ZKP proof generation
 * Uses snarkjs (loaded via CDN in index.html)
 */

const BACKEND = "http://localhost:3000";
const WASM    = "./policy_adaptive.wasm";   // served alongside index.html
const ZKEY    = "./policy.zkey";            // copied from zk/keys/d10_final.zkey

/**
 * Fetch policy + Merkle path from backend.
 * @param {object} ctx — from context.js getContext()
 * @returns {Promise<object>} policy server response
 */
export async function fetchPolicy(ctx) {
  const params = new URLSearchParams({
    hour:   ctx.hour,
    device: ctx.device,
    region: ctx.region,
  });
  const res = await fetch(`${BACKEND}/policy?${params}`);
  if (!res.ok) throw new Error(`Policy fetch failed: ${res.status}`);
  return res.json();
}

/**
 * Build circuit inputs from context + policy server response.
 * @param {object} ctx     — from getContext()
 * @param {object} policy  — from fetchPolicy()
 * @param {string} identity — user-provided identity (hashed before use)
 * @returns {object} circuit input map
 */
export function buildInputs(ctx, policy, identity) {
  // Simple identity hash: convert string to a BigInt fingerprint
  const idHash = [...identity].reduce(
    (acc, c) => (acc * 31n + BigInt(c.charCodeAt(0))) % (2n ** 128n),
    0n
  );

  return {
    identity:     idHash.toString(),
    device:       String(ctx.device),
    time:         String(ctx.time),
    region:       String(ctx.region),
    policy:       String(policy.policy),
    merkleRoot:   policy.merkleRoot,
    pathElements: policy.pathElements,
    pathIndices:  policy.pathIndices.map(String),
  };
}

/**
 * Generate a Groth16 proof using snarkjs.
 * @param {object} inputs — from buildInputs()
 * @param {function} [onProgress] — called with status strings
 * @returns {Promise<{ proof, publicSignals }>}
 */
export async function generateProof(inputs, onProgress) {
  if (typeof snarkjs === "undefined") {
    throw new Error("snarkjs not loaded. Check CDN script in index.html.");
  }
  onProgress?.("Computing witness…");
  const result = await snarkjs.groth16.fullProve(inputs, WASM, ZKEY);
  onProgress?.("Proof generated.");
  return result;
}

/**
 * Submit proof to backend /login and get JWT.
 * @param {object} proof
 * @param {string[]} publicSignals
 * @param {number} tier
 * @returns {Promise<{ status, token?, reason? }>}
 */
export async function submitProof(proof, publicSignals, tier) {
  const res = await fetch(`${BACKEND}/login`, {
    method:  "POST",
    headers: { "Content-Type": "application/json" },
    body:    JSON.stringify({ proof, publicSignals, tier }),
  });
  return res.json();
}
