/**
 * merkle.js — Server-side Merkle tree management
 * Mirrors zk/merkle_helper.js but runs in the backend.
 * Builds the authorised policy set as a Merkle tree,
 * returns the root (for publishing) and proofs (for clients).
 */

import { buildPoseidon } from "circomlibjs";

let poseidon = null;
let F = null;

async function getPoseidon() {
  if (!poseidon) { poseidon = await buildPoseidon(); F = poseidon.F; }
  return poseidon;
}

async function h2(a, b) {
  const p = await getPoseidon();
  return F.toObject(p([a, b]));
}

async function h1(a) {
  const p = await getPoseidon();
  return F.toObject(p([a]));
}

/**
 * Build a depth-`depth` Merkle tree from raw policy values.
 * Returns { layers, root }
 */
export async function buildTree(policyValues, depth) {
  const size = 1 << depth;
  const leaves = await Promise.all(policyValues.map((v) => h1(BigInt(v))));
  while (leaves.length < size) leaves.push(0n);

  const layers = [leaves];
  let cur = leaves;
  for (let i = 0; i < depth; i++) {
    const next = [];
    for (let j = 0; j < cur.length; j += 2) next.push(await h2(cur[j], cur[j + 1]));
    layers.push(next);
    cur = next;
  }
  return { layers, root: cur[0] };
}

/**
 * Generate Merkle proof for a policy value within a built tree.
 */
export function getProof(tree, leafIndex) {
  const { layers } = tree;
  const pathElements = [], pathIndices = [];
  let idx = leafIndex;
  for (let lvl = 0; lvl < layers.length - 1; lvl++) {
    const isRight = idx % 2 === 1;
    pathElements.push(layers[lvl][isRight ? idx - 1 : idx + 1] ?? 0n);
    pathIndices.push(isRight ? 1 : 0);
    idx = Math.floor(idx / 2);
  }
  return { pathElements, pathIndices };
}

/**
 * One-shot: build tree and return proof for targetPolicy.
 */
export async function buildProofInputs(policyValues, targetPolicy, depth) {
  const tree = await buildTree(policyValues.map(Number), depth);
  const leafIndex = policyValues.indexOf(Number(targetPolicy));
  if (leafIndex === -1) throw new Error(`Policy ${targetPolicy} not in authorised set`);
  const { pathElements, pathIndices } = getProof(tree, leafIndex);
  return { merkleRoot: tree.root, pathElements, pathIndices };
}
