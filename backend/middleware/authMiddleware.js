/**
 * authMiddleware.js — JWT bearer token guard
 */

import { verifyToken } from "../auth.js";

export function requireAuth(req, res, next) {
  const header = req.headers["authorization"] ?? "";
  if (!header.startsWith("Bearer ")) {
    return res.status(401).json({ error: "Missing Authorization header" });
  }
  const token = header.slice(7);
  const { valid, payload, reason } = verifyToken(token);
  if (!valid) {
    return res.status(401).json({ error: "Invalid token", detail: reason });
  }
  req.user = payload;
  next();
}
