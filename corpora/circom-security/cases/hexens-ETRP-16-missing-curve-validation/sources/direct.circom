pragma circom 2.1.9;

include "circomlib/babyjub.circom";
include "circomlib/escalarmulany.circom";

// This template body is copied verbatim from the pinned affected
// EncryptedERC circom/components.circom: BabyScalarMul().
template BabyScalarMul() {
    signal input  scalar;
    signal input point[2];
    signal output Ax;
    signal output Ay;

    component scalarBits = Num2Bits(253);
    scalarBits.in <== scalar;

    component mulAny = EscalarMulAny(253);
    mulAny.p[0] <== point[0];
    mulAny.p[1] <== point[1];

    var i;
    for (i=0; i<253; i++) {
        mulAny.e[i] <== scalarBits.out[i];
    }
    Ax  <== mulAny.out[0];
    Ay  <== mulAny.out[1];
}

component main = BabyScalarMul();
