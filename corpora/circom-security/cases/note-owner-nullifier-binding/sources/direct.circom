pragma circom 2.0.0;

// Equivalent, interface-preserving wrapper around the affected component.
include "circuits/unshield/unshield.circom";

component main { public [anchor, nullifier, pub_value, pub_asset_id, recipient_hash] }
  = Unshield(32);
