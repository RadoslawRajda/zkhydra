pragma circom 2.1.9;

include "circuits/circuits/templates/utils.circom";
include "circuits/circuits/templates/zAccountBlackListLeafInclusionProver.circom";

template BlacklistLeafCheck() {
    signal input zAccountId;
    signal input leaf;
    signal input merkleRoot;
    signal input pathElements[16];

    component tagged = Uint24Tag(1);
    tagged.in <== zAccountId;

    component checker = ZAccountBlackListLeafInclusionProver(16);
    checker.zAccountId <== tagged.out;
    checker.leaf <== leaf;
    checker.merkleRoot <== merkleRoot;
    for (var i = 0; i < 16; i++) {
        checker.pathElements[i] <== pathElements[i];
    }
}

component main = BlacklistLeafCheck();
