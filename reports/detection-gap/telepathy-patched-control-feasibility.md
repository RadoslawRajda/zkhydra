# Telepathy patched control feasibility

Decision: **not_run** for both cases and both direct/original views. No tool result or patched finding is claimed. A defensible same-harness pair is not available without redesign and review of the control. This assessment uses locally cached Git objects, not a network fetch. Base: zkhydra `0e2558224c3d7e861a93556e6093a76f118e730b`; isolated branch `research/phase1-patched-control-probe`.

The manifest and pinned zkbugs configs identify vulnerable revision `9c84fb0f38531718296d9b611f8bd6107f61a9b8` and reported fix `b0c839cef30c3c25ef41d1ad3000081784766934` for both cases. Both objects exist locally, in separate clean checkouts at `.local-corpus-backup-20261201/cache/blockchain-sources/external/telepathy-circuits-cb0059` and the same path suffixed `-fixed`. Source comparison was made across the two clean trees; these separate shallow repositories cannot directly diff both objects with a single `git diff`.

- ArrayXOR direct: pinned zkbugs wrapper `dataset/circom/succinctlabs/telepathy-circuits/veridise_arrayxor_is_under_constrained/circuit.circom` instantiates `ArrayXOR(4)`. The fix removes that template and substitutes `ByteArrayXOR`, with byte range constraints and a different implementation. The wrapper must change to build, so this is not the identical harness.
- Zero padding direct: pinned wrapper `dataset/circom/succinctlabs/telepathy-circuits/veridise_zero_padding_for_sha256_in_ExpandMessageXMD_is_vulnerable_to_an_overflow/circuit.circom` instantiates `I2OSP(64)`. The fix adds `assert(l < 31)` to `I2OSP` and replaces the production `I2OSP(64)` zero-padding use in `ExpandMessageXMD` with literal zeroes. The original wrapper is deliberately rejected by the patched template; substituting another length or template changes the measured instance.
- Original view: both cases use `circuits/step.circom`. The two revisions differ across 15 files under `circuits` (209 additions, 68 deletions); `step.circom` itself changes the input interface from `pubkeys` to `pubkeysX` and `pubkeysY`. Thus a whole-revision comparison would also change unrelated code and the interface, and cannot isolate either fix. No same-harness patched comparison is asserted.

Both direct wrappers include circomlib `bitify.circom` and `binsum.circom`, Telepathy `constants.circom`, pairing `bigint_func.circom`, `bigint.circom`, `field_elements_func.circom`, `fp.circom`, and `hash_to_field.circom`; the latter includes `sha256.circom`. The original entrypoint directly includes `inputs.circom`, `bls.circom`, `constants.circom`, `poseidon.circom`, `ssz.circom`, and `sync_committee.circom`. Manifest flags are `--O0 --r1cs --wasm --sym` and source compatibility profile is `zkbugs_telepathy_circom2`. No alternative wrapper, flags, parser, or existing raw output was changed.

SHA-256 of Git blob contents:

| Revision | Path | SHA-256 |
| --- | --- | --- |
| vulnerable | `circuits/hash_to_field.circom` | `41ea7ea1e5a4d0d34915091a38d02b5d79dd7b26673cb52fbd207269bac050e7` |
| fixed | `circuits/hash_to_field.circom` | `5edb2cdf74779ca5ec1fa763d3c2c8e6e4d8260a41b8ac77311e0f36ecfd9a87` |
| vulnerable | `circuits/step.circom` | `912b4005720288178b4b85138f98ebb15d9f9f2c123b901a88a06a636a80ffa7` |
| fixed | `circuits/step.circom` | `3ed64806db389d9df59b211e93f954d32bf41f173941c8431746770a30782dff` |

A future control would need a predeclared, reviewed mapping of changed interfaces and a matched vulnerable/fixed production-context harness, plus complete dependency and compiler provenance. Runtime cannot be estimated reliably before that design; no benchmark was launched.
