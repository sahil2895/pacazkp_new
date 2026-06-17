/**
 * verifier.js — Groth16 proof verification service
 * Loads the verification key ONCE at startup (not per-request).
 * Validates proof AND checks that the access output signal is non-zero.
 */

import { groth16 } from "snarkjs";
import { readFileSync, existsSync } from "fs";
import { resolve, dirname } from "path";
import { fileURLToPath } from "url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const VKEY_PATH = resolve(
  __dirname,
  "../zk/keys/verification_key_d10.json"
);

let vKey = null;

/** Load the verification key at module initialisation */
function loadVKey() {
  if (!existsSync(VKEY_PATH)) {
    console.warn(
      `⚠️  Verification key not found at ${VKEY_PATH}.\n` +
      `   Run: bash zk/setup.sh  to generate it.`
    );
    return null;
  }
  const key = JSON.parse(readFileSync(VKEY_PATH, "utf8"));
  console.log(`✅ Verification key loaded: ${VKEY_PATH}`);
  return key;
}

vKey = loadVKey();

/**
 * Verify a Groth16 proof.
 *
 * @param {object}   proof         - snarkjs proof object
 * @param {string[]} publicSignals - [access, merkleRoot]
 * @returns {Promise<{ valid: boolean, access: bigint, reason?: string }>}
 */
export async function verify(proof, publicSignals) {
  if (!vKey) {
    return { valid: false, reason: "Verification key not loaded. Run setup first." };
  }

  let cryptoValid = false;
  try {
    cryptoValid = await groth16.verify(vKey, publicSignals, proof);
  } catch (err) {
    return { valid: false, reason: `Proof verification threw: ${err.message}` };
  }

  if (!cryptoValid) {
    return { valid: false, reason: "Groth16 proof is cryptographically invalid." };
  }

  // Public signals layout: [access, merkleRoot]
  const access = BigInt(publicSignals[0]);
  if (access === 0n) {
    return { valid: false, reason: "Proof is valid but access credential is zero (policy denied)." };
  }

  return { valid: true, access };
}

/** Reload the verification key (useful after re-running setup) */
export function reloadVKey() {
  vKey = loadVKey();
}
