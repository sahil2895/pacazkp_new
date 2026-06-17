#!/usr/bin/env node
/**
 * verify.js — CLI proof verifier for PA-CA-ZKP
 *
 * Usage:
 *   node zk/verify.js [proof.json] [public.json] [verification_key.json]
 *   (defaults to zk/proof.json, zk/public.json, zk/keys/verification_key_d10.json)
 */

import { groth16 } from "snarkjs";
import { readFileSync, existsSync } from "fs";
import { resolve, dirname } from "path";
import { fileURLToPath } from "url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ZK_DIR    = __dirname;

async function main() {
  const proofPath  = resolve(process.argv[2] ?? `${ZK_DIR}/proof.json`);
  const publicPath = resolve(process.argv[3] ?? `${ZK_DIR}/public.json`);
  const vkeyPath   = resolve(process.argv[4] ?? `${ZK_DIR}/keys/verification_key_d10.json`);

  for (const [label, p] of [["proof", proofPath], ["public signals", publicPath], ["verification key", vkeyPath]]) {
    if (!existsSync(p)) {
      console.error(`❌ ${label} not found: ${p}`);
      console.error(`   Run: node zk/prove.js  first`);
      process.exit(1);
    }
  }

  const proof         = JSON.parse(readFileSync(proofPath,  "utf8"));
  const publicSignals = JSON.parse(readFileSync(publicPath, "utf8"));
  const vKey          = JSON.parse(readFileSync(vkeyPath,   "utf8"));

  console.log(`\n🔎 PA-CA-ZKP Proof Verifier`);
  console.log(`   proof:    ${proofPath}`);
  console.log(`   public:   ${publicPath}`);
  console.log(`   vkey:     ${vkeyPath}\n`);

  console.time("⏱  Verification time");
  const valid = await groth16.verify(vKey, publicSignals, proof);
  console.timeEnd("⏱  Verification time");

  const access = BigInt(publicSignals[0]);

  if (valid && access > 0n) {
    console.log(`\n✅ PROOF VALID — ACCESS GRANTED`);
    console.log(`   access signal: ${access.toString()} (non-zero ✓)`);
    console.log(`   merkleRoot:    ${publicSignals[1]}`);
  } else if (valid && access === 0n) {
    console.log(`\n⚠️  PROOF VALID but access=0 — ACCESS DENIED`);
    console.log(`   Policy computation resulted in zero access credential.`);
  } else {
    console.log(`\n❌ INVALID PROOF — ACCESS DENIED`);
    process.exit(1);
  }
}

main().catch((e) => { console.error("❌ Error:", e.message); process.exit(1); });
