pragma circom 2.2.2;
include "correct_sub_group.circom";
template DirectSubgroupCheck() {
    signal input x;
    signal input y;
    BabyJubJubPoint() p <== BabyJubJubCheck()(x, y);
    BabyJubJubCheckInCorrectSubgroup()(p);
}
component main {public [x,y]} = DirectSubgroupCheck();
