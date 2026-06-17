pragma circom 2.0.0;

include "./policy_lib.circom";

// Benchmark circuit: depth 30 supports up to 2^30 = 1B policies
component main { public [merkleRoot] } = PolicyAdaptiveMerkle(30);
