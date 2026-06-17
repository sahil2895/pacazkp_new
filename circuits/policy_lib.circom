pragma circom 2.0.0;

include "./merkle_tree.circom";
include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";


// PolicyAdaptiveMerkle: Combines policy-based access control with
// a Merkle membership proof, proving the user's policy is in the
// authorized policy set without revealing the actual policy value.
//
// DEPTH: Merkle tree depth (2^DEPTH max policy leaves)
template PolicyAdaptiveMerkle(DEPTH) {

    // --- Private Inputs: User Context ---
    signal input identity;   // User identity (private, hashed)
    signal input device;     // Device trust: 1=trusted, 0=untrusted
    signal input time;       // Time window: 1=valid, 0=outside window
    signal input region;     // Region access: 1=allowed, 0=restricted
    signal input policy;     // Policy tier: 1=LOW, 2=MEDIUM, 3=HIGH

    // --- Private Inputs: Merkle Path ---
    signal input pathElements[DEPTH]; // Sibling node hashes
    signal input pathIndices[DEPTH];  // Path directions (0=left, 1=right)

    // --- Public Inputs ---
    signal input merkleRoot; // Publicly known Merkle root of authorized policies

    // --- Outputs ---
    signal output access;    // Computed access value (non-zero = access granted)

    // ================================================================
    // PART 1: Policy Adaptive Access Control
    // ================================================================

    signal id_dev;
    signal id_dev_time;
    signal low;
    signal medium;
    signal high;

    id_dev      <== identity * device;
    id_dev_time <== id_dev   * time;

    low    <== id_dev;           // Policy 1: identity x device
    medium <== id_dev_time;      // Policy 2: identity x device x time
    high   <== id_dev_time * region; // Policy 3: identity x device x time x region

    // Policy selector: enforce policy ∈ {1, 2, 3} using IsZero gadget
    // IsZero(x).out = 1 if x==0, else 0
    signal p1 <== policy - 1;
    signal p2 <== policy - 2;
    signal p3 <== policy - 3;

    component isZ1 = IsZero();
    component isZ2 = IsZero();
    component isZ3 = IsZero();
    isZ1.in <== p1;
    isZ2.in <== p2;
    isZ3.in <== p3;

    // b_i = 1 iff policy == i
    signal b1 <== isZ1.out;
    signal b2 <== isZ2.out;
    signal b3 <== isZ3.out;

    // Exactly one must be set (enforces policy ∈ {1,2,3})
    b1 + b2 + b3 === 1;

    // Weighted access credential — only the active tier contributes
    signal a1 <== b1 * low;
    signal a2 <== b2 * medium;
    signal a3 <== b3 * high;

    access <== a1 + a2 + a3;

    // ================================================================
    // PART 2: Compute Policy Leaf = Poseidon(policy)
    // ================================================================

    component leafHasher = Poseidon(1);
    leafHasher.inputs[0] <== policy;

    // ================================================================
    // PART 3: Verify Merkle Membership
    // ================================================================

    component merkle = MerkleProof(DEPTH);
    merkle.leaf <== leafHasher.out;

    for (var i = 0; i < DEPTH; i++) {
        merkle.pathElements[i] <== pathElements[i];
        merkle.pathIndices[i]  <== pathIndices[i];
    }

    // The circuit enforces: computed root === publicly known merkleRoot
    merkle.root === merkleRoot;
}
