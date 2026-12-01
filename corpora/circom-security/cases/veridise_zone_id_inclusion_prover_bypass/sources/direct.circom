pragma circom 2.1.9;

include "circuits/circuits/templates/utils.circom";
include "circuits/circuits/templates/zoneIdInclusionProver.circom";

// Public direct component entrypoint.
template Wrapper() {
    signal input enabled;
    signal input zoneId;
    signal input zoneIds;
    signal input offset;

    component zoneIdTagged = Uint16Tag(Active());
    zoneIdTagged.in <== zoneId;

    component offsetTagged = Uint4Tag(Active());
    offsetTagged.in <== offset;

    component prover = ZoneIdInclusionProver();
    prover.enabled <== enabled;
    prover.zoneId <== zoneIdTagged.out;
    prover.zoneIds <== zoneIds;
    prover.offset <== offsetTagged.out;
}

component main {public [enabled, zoneId, zoneIds, offset]} = Wrapper();
