pragma circom 2.0.0;

include "circomlib/circuits/poseidon.circom";

// MerkleProof: proves a leaf is a member of a Merkle tree
// levels: depth of the tree
template MerkleProof(levels) {
    signal input leaf;
    signal input pathElements[levels];  // sibling hashes at each level
    signal input pathIndices[levels];   // 0 = current node is left, 1 = right

    signal output root;

    signal hashes[levels + 1];
    signal lefts[levels];
    signal rights[levels];

    component hashers[levels];

    hashes[0] <== leaf;

    for (var i = 0; i < levels; i++) {
        // Enforce binary constraint on index
        pathIndices[i] * (pathIndices[i] - 1) === 0;

        // Mux: select left/right based on index bit
        lefts[i]  <== hashes[i]       + pathIndices[i] * (pathElements[i] - hashes[i]);
        rights[i] <== pathElements[i] + pathIndices[i] * (hashes[i] - pathElements[i]);

        hashers[i] = Poseidon(2);
        hashers[i].inputs[0] <== lefts[i];
        hashers[i].inputs[1] <== rights[i];
        hashes[i + 1] <== hashers[i].out;
    }

    root <== hashes[levels];
}
