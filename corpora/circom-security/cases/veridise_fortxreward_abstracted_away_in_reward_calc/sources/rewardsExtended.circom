//SPDX-License-Identifier: ISC
pragma circom 2.1.9;

include "./utils.circom";

include "../../node_modules/circomlib/circuits/comparators.circom";
include "../../node_modules/circomlib/circuits/bitify.circom";

    
                    
                                                                        
                                                               
                     
                                           
                                                    
                            
                               
                
     
template RewardsExtended(nUtxoIn) {
    signal input {uint64}   depositScaledAmount;
    signal input {uint40}   forTxReward;
    signal input {uint40}   forUtxoReward;
    signal input {uint40}   forDepositReward;
    signal input {uint32}   spendTime;
    signal input {uint48}   assetWeight;
    signal input {uint64}   utxoInAmount[nUtxoIn];
    signal input {uint32}   utxoInCreateTime[nUtxoIn];

    signal output {uint196} amountPrp;

    signal S1;
    signal S2;
    signal S3;
    signal S4;
    signal S5;
    signal R;

    var prpScaleFactor = 60;
                                                                                                   
                                                                                                                                 
    S1 <== forTxReward;        
    S2 <== forDepositReward * depositScaledAmount;                          

    signal sum[nUtxoIn];
    component lessThen[nUtxoIn];
    signal mult[nUtxoIn];
    for (var i = 0; i < nUtxoIn; i++) {
                                                                   
                                  

        assert(0 <= utxoInCreateTime[i] < 2**32);
        lessThen[i] = LessThan(32);
        lessThen[i].in[0] <== utxoInCreateTime[i];
        lessThen[i].in[1] <== spendTime;
                            
        mult[i] <== lessThen[i].out * (spendTime - utxoInCreateTime[i]);        
        if( i == 0 ) {
            sum[i] <==  mult[i] * utxoInAmount[i];                      
        } else {
                             
            sum[i] <== sum[i-1] + mult[i] * utxoInAmount[i];                         
        }
    }
    S3 <== sum[nUtxoIn-1];           
    S4 <== forUtxoReward * S3;                        
    S5 <== (S4 + S2) * assetWeight;                        
    R <== S1 + S5;                                  

    component n2b = Num2Bits(253);
    n2b.in <== R;

    component b2n = Bits2Num(253-prpScaleFactor);
    for (var i = prpScaleFactor; i < 253; i++) {
        b2n.in[i-prpScaleFactor] <== n2b.out[i];
    }
                                   
    assert(253 - prpScaleFactor < 196);
    var ACTIVE = Active();
    amountPrp <== Uint196Tag(ACTIVE)(b2n.out);
}
