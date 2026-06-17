/**
 * loginRoute.js — POST /login
 * Accepts ZKP proof + public signals, verifies them, issues JWT on success.
 */

import { Router } from "express";
import { verify } from "../verifier.js";
import { issueToken } from "../auth.js";

const router = Router();

router.post("/", async (req, res) => {
  const { proof, publicSignals, tier } = req.body;

  if (!proof || !publicSignals) {
    return res.status(400).json({ error: "Missing proof or publicSignals" });
  }

  const result = await verify(proof, publicSignals);

  if (!result.valid) {
    return res.status(403).json({
      status: "ACCESS DENIED",
      reason: result.reason,
    });
  }

  const token = issueToken({
    tier: tier ?? 1,
    merkleRoot: publicSignals[1],
    access: result.access.toString(),
  });

  return res.status(200).json({
    status: "ACCESS GRANTED",
    token,
    expiresIn: process.env.JWT_EXPIRY ?? "1h",
    access: result.access.toString(),
  });
});

export default router;
