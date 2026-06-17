/**
 * auth.js — JWT issuance and validation
 */

import jwt from "jsonwebtoken";

const SECRET  = process.env.JWT_SECRET  ?? "pa-ca-zkp-dev-secret-change-in-production";
const EXPIRY  = process.env.JWT_EXPIRY  ?? "1h";

/**
 * Issue a signed JWT after successful ZKP verification.
 * @param {{ tier: number, merkleRoot: string }} payload
 * @returns {string} signed JWT
 */
export function issueToken(payload) {
  return jwt.sign(
    { ...payload, iat: Math.floor(Date.now() / 1000) },
    SECRET,
    { expiresIn: EXPIRY, algorithm: "HS256" }
  );
}

/**
 * Verify and decode a JWT.
 * @param {string} token
 * @returns {{ valid: boolean, payload?: object, reason?: string }}
 */
export function verifyToken(token) {
  try {
    const payload = jwt.verify(token, SECRET, { algorithms: ["HS256"] });
    return { valid: true, payload };
  } catch (err) {
    return { valid: false, reason: err.message };
  }
}
