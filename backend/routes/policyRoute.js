/**
 * policyRoute.js — GET /policy
 * Returns the policy tier, Merkle root, and Merkle path for a client.
 * Client uses these to build circuit inputs and generate a proof.
 *
 * Query params:
 *   risk      - [0..1] risk score (optional; if omitted, computed server-side)
 *   policy    - specific policy value to get path for (required)
 *   hour      - hour of day [0..23] (optional, for server-side risk)
 *   device    - device trust: 0 or 1 (optional)
 *   region    - region flag: 0 or 1 (optional)
 */

import { Router } from "express";
import { evaluatePolicy } from "../policy.js";
import { buildProofInputs } from "../merkle.js";

const DEPTH = parseInt(process.env.MERKLE_DEPTH ?? "10", 10);
const router = Router();

router.get("/", async (req, res) => {
  try {
    const ctx = {
      hour:        parseInt(req.query.hour   ?? new Date().getHours(), 10),
      deviceTrust: parseInt(req.query.device ?? "1", 10),
      region:      parseInt(req.query.region ?? "0", 10),
    };

    const { risk, tier, policySet } = evaluatePolicy(ctx);

    // Pick the first policy in the set as the default (client can override)
    const targetPolicy = parseInt(req.query.policy ?? policySet[0], 10);

    if (!policySet.includes(targetPolicy)) {
      return res.status(400).json({
        error: `Policy ${targetPolicy} is not in the authorised set for tier ${tier}`,
        authorisedPolicies: policySet,
      });
    }

    const { merkleRoot, pathElements, pathIndices } =
      await buildProofInputs(policySet, targetPolicy, DEPTH);

    return res.json({
      risk,
      tier,
      policy:        targetPolicy,
      policySet,
      merkleDepth:   DEPTH,
      merkleRoot:    merkleRoot.toString(),
      pathElements:  pathElements.map(String),
      pathIndices,
    });
  } catch (err) {
    console.error("[policyRoute] Error:", err.message);
    return res.status(500).json({ error: err.message });
  }
});

export default router;
