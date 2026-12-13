pragma circom 2.1.9;

include "circuits/circuits/templates/utils.circom";
include "circuits/circuits/templates/zAccountBlackListLeafInclusionProver.circom";

template Wrapper(depth) {
    signal input zAccountId;
    signal input leaf;
    signal input merkleRoot;
    signal input pathElements[depth];

    component tagged = Uint24Tag(Active());
    tagged.in <== zAccountId;

    component checker = ZAccountBlackListLeafInclusionProver(depth);
    checker.zAccountId <== tagged.out;
    checker.leaf <== leaf;
    checker.merkleRoot <== merkleRoot;
    for (var i = 0; i < depth; i++) {
        checker.pathElements[i] <== pathElements[i];
    }
}

component main {public [zAccountId, leaf, merkleRoot]} = Wrapper(16);
