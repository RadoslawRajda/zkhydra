pragma circom 2.1.5;

include "binary-merkle-root.circom";

component main {public [leaf, depth, indices, siblings]} = BinaryMerkleRoot(1);
