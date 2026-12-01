pragma circom 2.0.0;

// Equivalent, interface-preserving wrapper around the affected component.
include "circuits/compliance/non_membership.circom";

component main { public [sanctions_root, tk_commitment] } = NonMembership(32);
