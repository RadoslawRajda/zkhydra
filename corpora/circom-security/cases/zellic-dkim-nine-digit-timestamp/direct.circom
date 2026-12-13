pragma circom 2.1.6;

include "digit2int.circom";
include "@zk-email/circuits/utils/bytes.circom";

component main {public [in]} = Digit2Int(10);
