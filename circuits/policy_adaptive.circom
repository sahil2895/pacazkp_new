pragma circom 2.0.0;

include "./policy_lib.circom";

// Production circuit: depth 10 supports up to 2^10 = 1024 distinct policies
// merkleRoot is a public signal (the CA publishes this)
component main { public [merkleRoot] } = PolicyAdaptiveMerkle(10);
