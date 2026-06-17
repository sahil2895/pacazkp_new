pragma circom 2.0.0;

include "./policy_lib.circom";

// Benchmark circuit: depth 20 supports up to 2^20 = 1M policies
component main { public [merkleRoot] } = PolicyAdaptiveMerkle(20);
