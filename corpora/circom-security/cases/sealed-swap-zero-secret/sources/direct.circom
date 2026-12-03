pragma circom 2.1.6;

// Equivalent, interface-preserving wrapper around the affected component.
include "contracts/circuits/sealedSwap/sealedSwap.circom";

component main = SealedSwap(20);
