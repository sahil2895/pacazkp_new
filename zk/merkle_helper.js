/**
 * merkle_helper.js
 * Builds a Poseidon-based Merkle tree and generates membership proofs.
 * Used by prove.js (CLI), backend/merkle.js, and experiments/benchmark.js.
 *
 * Requires: circomlibjs (for Poseidon), installed in backend/node_modules
 */

import { buildPoseidon } from "circomlibjs";

let poseidon = null;
let F = null;

/** Lazily initialise the Poseidon hash function */
async function getPoseidon() {
  if (!poseidon) {
    poseidon = await buildPoseidon();
    F = poseidon.F;
  }
  return poseidon;
}

/** Hash two field elements with Poseidon */
async function poseidonHash2(a, b) {
  const p = await getPoseidon();
  return F.toObject(p([a, b]));
}

/** Hash one field element with Poseidon (for leaf) */
async function poseidonHash1(a) {
  const p = await getPoseidon();
  return F.toObject(p([a]));
}

/**
 * Build a Merkle tree of given depth from an array of BigInt leaves.
 * Empty slots are filled with 0n.
 *
 * @param {BigInt[]} leaves  - Raw leaf values (will be hashed with Poseidon)
 * @param {number}   depth   - Tree depth (max 2^depth leaves)
 * @returns {{ layers: BigInt[][], root: BigInt }}
 */
export async function buildTree(leaves, depth) {
  const size = 1 << depth; // 2^depth

  // Hash each leaf: leaf_i = Poseidon(value_i)
  const hashedLeaves = await Promise.all(
    leaves.map((v) => poseidonHash1(BigInt(v)))
  );

  // Pad with zeros to fill the tree
  const layer0 = [...hashedLeaves];
  while (layer0.length < size) layer0.push(0n);

  const layers = [layer0];
  let current = layer0;

  for (let lvl = 0; lvl < depth; lvl++) {
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      const h = await poseidonHash2(current[i], current[i + 1]);
      next.push(h);
    }
    layers.push(next);
    current = next;
  }

  const root = current[0];
  return { layers, root };
}

/**
 * Generate a Merkle membership proof for a leaf at the given index.
 *
 * @param {{ layers: BigInt[][] }} tree - Built Merkle tree
 * @param {number} leafIndex            - Index of the leaf (0-based)
 * @returns {{ pathElements: BigInt[], pathIndices: number[] }}
 */
export function getProof(tree, leafIndex) {
  const { layers } = tree;
  const pathElements = [];
  const pathIndices = [];

  let idx = leafIndex;
  for (let lvl = 0; lvl < layers.length - 1; lvl++) {
    const layer = layers[lvl];
    const isRight = idx % 2 === 1;       // is current node a right child?
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    pathElements.push(layer[siblingIdx] ?? 0n);
    pathIndices.push(isRight ? 1 : 0);
    idx = Math.floor(idx / 2);
  }

  return { pathElements, pathIndices };
}

/**
 * Build tree + generate proof in one call.
 *
 * @param {number[]} policyValues - E.g. [1, 2, 3]
 * @param {number}   targetPolicy - The policy to prove membership for
 * @param {number}   depth        - Tree depth
 */
export async function buildProofInputs(policyValues, targetPolicy, depth) {
  const tree = await buildTree(policyValues.map(BigInt), depth);
  const leafIndex = policyValues.indexOf(targetPolicy);
  if (leafIndex === -1) throw new Error(`Policy ${targetPolicy} not found in set`);
  const { pathElements, pathIndices } = getProof(tree, leafIndex);
  return {
    merkleRoot: tree.root,
    pathElements,
    pathIndices,
    leafIndex,
  };
}

export { poseidonHash1, poseidonHash2 };
