#!/usr/bin/env node
/**
 * prove.js — CLI proof generator for PA-CA-ZKP
 *
 * Usage:
 *   node zk/prove.js <input.json>            - Generate proof from input file
 *   node zk/prove.js --gen-sample            - Write a sample input_template.json
 *
 * Outputs:
 *   zk/proof.json      - The Groth16 proof
 *   zk/public.json     - Public signals (merkleRoot, access)
 *   zk/witness.wtns    - Witness (intermediate, can be deleted)
 */

import { groth16 } from "snarkjs";
import { readFileSync, writeFileSync, existsSync } from "fs";
import { resolve, dirname } from "path";
import { fileURLToPath } from "url";
import { buildProofInputs } from "./merkle_helper.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ZK_DIR    = __dirname;
const WASM      = resolve(ZK_DIR, "d10_js", "policy_adaptive.wasm");
const ZKEY      = resolve(ZK_DIR, "keys", "d10_final.zkey");

// --- Sample input generator ---
async function genSample() {
  const policySet = [1, 2, 3]; // LOW tier policies
  const targetPolicy = 1;
  const depth = 10;

  const { merkleRoot, pathElements, pathIndices } =
    await buildProofInputs(policySet, targetPolicy, depth);

  const sample = {
    _comment: "PA-CA-ZKP sample input. identity/device/time/region are private.",
    identity:      "42",
    device:        "1",
    time:          "1",
    region:        "0",
    policy:        String(targetPolicy),
    merkleRoot:    merkleRoot.toString(),
    pathElements:  pathElements.map(String),
    pathIndices:   pathIndices.map(String),
  };

  const out = resolve(ZK_DIR, "input_template.json");
  writeFileSync(out, JSON.stringify(sample, null, 2));
  console.log(`✅ Sample input written to: ${out}`);
}

// --- Main proof generation ---
async function main() {
  const arg = process.argv[2];

  if (arg === "--gen-sample") {
    await genSample();
    return;
  }

  const inputPath = arg ? resolve(arg) : resolve(ZK_DIR, "input_template.json");

  if (!existsSync(inputPath)) {
    console.error(`❌ Input file not found: ${inputPath}`);
    console.error(`   Run: node zk/prove.js --gen-sample  to create one`);
    process.exit(1);
  }

  if (!existsSync(WASM)) {
    console.error(`❌ WASM not found: ${WASM}`);
    console.error(`   Run: bash zk/setup.sh  first`);
    process.exit(1);
  }

  if (!existsSync(ZKEY)) {
    console.error(`❌ zkey not found: ${ZKEY}`);
    console.error(`   Run: bash zk/setup.sh  first`);
    process.exit(1);
  }

  const input = JSON.parse(readFileSync(inputPath, "utf8"));
  console.log(`\n🔐 PA-CA-ZKP Proof Generator`);
  console.log(`   Input:  ${inputPath}`);
  console.log(`   WASM:   ${WASM}`);
  console.log(`   zkey:   ${ZKEY}\n`);

  console.time("⏱  Proving time");
  const { proof, publicSignals } = await groth16.fullProve(input, WASM, ZKEY);
  console.timeEnd("⏱  Proving time");

  const proofPath  = resolve(ZK_DIR, "proof.json");
  const publicPath = resolve(ZK_DIR, "public.json");

  writeFileSync(proofPath,  JSON.stringify(proof,         null, 2));
  writeFileSync(publicPath, JSON.stringify(publicSignals, null, 2));

  console.log(`\n✅ Proof written to:   ${proofPath}`);
  console.log(`✅ Signals written to: ${publicPath}`);
  console.log(`\n   Public signals: [access, merkleRoot]`);
  console.log(`   access:      ${publicSignals[0]}  (non-zero = granted)`);
  console.log(`   merkleRoot:  ${publicSignals[1]}`);
}

main().catch((e) => { console.error("❌ Error:", e.message); process.exit(1); });
