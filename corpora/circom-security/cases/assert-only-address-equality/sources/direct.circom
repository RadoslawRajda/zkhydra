pragma circom 2.1.6;

// Equivalent, interface-preserving wrapper around the affected component.
include "circuit.circom";

component main { public [sameAddressButPublic] } = Whitelist();
