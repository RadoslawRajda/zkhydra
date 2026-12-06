# Patched-control pilot feasibility

Decision: **not_run** for both Privacy Pools candidates below; validated control subset size **0**. No analyzer, compiler, or witness tool was run, so there is no patched-tool result, false-alarm assessment, or negative finding. The map's `yes` means a reported fix reference, not a validated paired control. This bounded local review does not establish that other candidates are unavailable or that these fixes are ineffective.

## Candidate selection and provenance

Both cases use the locally cached Privacy Pools v1 affected revision `e221f0b88e52fb5c214726e765997ef4067793a9` and auditor-reported remediation revision [`8ab7132877325e27b22053e974b3310d70b860b5`](https://github.com/ProofOfInnocence/privacy-pools-v1/commit/8ab7132877325e27b22053e974b3310d70b860b5), as recorded in `data/patched_map.csv`. Clean local checkouts have those exact HEADs. Their locations, relative to the main workspace, are `.local-corpus-backup-20261201/cache/blockchain-sources/external/privacy-pools-v1-cb0071` and `privacy-pools-v1-cb0071-fixed`. The fix checkout's commit message identifies a merge of `circuit-fix`. These are separate checkouts; source files were compared directly, not assumed to be parent and child. No network fetch was performed.

| Case | Direct | Original | Decision |
| --- | --- | --- | --- |
| `oxor-C-01-isnum2bits-witness-malleability` | `IsNum2Bits(4)` no longer exists in fixed source. | Same `Step(23, 2, 2, ...)` entrypoint and public input, but the replacement changes the constraint relation and input domain. | `not_run`: wrapper is incompatible; expected behavior and equivalent interpretation of the original require validation. |
| `oxor-M-01-deposit-threshold-mismatch` | `IsNum2Bits(240)` no longer exists in fixed source. | Same full `Step` entrypoint, with the comparison changed to `getSign(248)`. | `not_run`: same incompatibility; the threshold change is material to the claimed behavior and needs an independent specification and boundary checks. |

The manifest direct wrappers respectively instantiate `IsNum2Bits(4)` and `IsNum2Bits(240)`, include the source after stripping its main, and map `../../circomlib/circuits` to the project dependency. Affected source gives bit witnesses with `<--`, constrains each bit, and compares their recomposition with the input through `IsEqual`. Fixed source removes `IsNum2Bits` and supplies `getSign(n)`, which constrains a sign bit and the recomposition of the signed magnitude; the full `Step` replaces `IsNum2Bits(240)` with `getSign(248)`. Its own comment permits either sign at zero and states an absolute-value bound. Thus a direct wrapper renamed to `getSign` would change the tested template and, for the first case, its output interface (`out[n]` was public output of the old template, whereas the fixed template has an internal bit array). It is not the same direct harness.

For original, `proofOfInnocence.circom` retains `component main{public [step_in]} = Step(23, 2, 2, ...)` and its Step signal declarations; the active change in that file includes the replacement above. A recursive comparison found no other differences under `membership-proof/circuits`, and no differences under the vendored `circomlib` directory. The fixed source removes two unused includes; the shared `merkleProof.circom` file has the same hash. This supports interface and local dependency comparison, not proof of semantic equivalence or bug remediation. The fixed relation permits a zero sign ambiguity by design and accepts a different range; the intended domain, malicious witness on the affected original, and rejection or permitted behavior on the fixed original have not been independently established. A sound comparison needs a specified domain and paired witness/boundary tests, including zero and values near the relevant range limits, before an analyzer run. No under-15-minute end-to-end estimate was established for that work, so it was not started under the pilot constraint.

SHA-256 of source bytes:

| Revision | `membership-proof/circuits/proofOfInnocence.circom` | `membership-proof/circuits/merkleProof.circom` |
| --- | --- | --- |
| affected | `16b82c06c936a73bfc9840569cf1c5d9a6f5f331e82c2d8dad20a4ec748b3124` | `56f8dd1ba7b01c3e638ff775932669c52a8faea70799782f608d408dac199c08` |
| reported fix | `63bf1673fb688425fcd0ca55424dbc5f143e910864e1f89d7b2a1942f065bf7b` | `56f8dd1ba7b01c3e638ff775932669c52a8faea70799782f608d408dac199c08` |

The previous [Telepathy feasibility review](telepathy-patched-control-feasibility.md) separately documented two cached candidates. A local recheck confirmed the direct wrappers instantiate `ArrayXOR(4)` and `I2OSP(64)`; the reported fix removes `ArrayXOR`, and adds `assert(l < 31)` to `I2OSP`. The full `step.circom` also changes `pubkeys` to `pubkeysX`/`pubkeysY`. Those prior `not_run` decisions remain in force.

## Scope and next step

No corpus, raw snapshot, baseline run, hypotheses, or map was altered, and no new run row or aggregate was created. To reconsider a Privacy Pools original control, first document the intended public-amount domain and expected values, demonstrate affected and fixed behavior with the same original entrypoint and dependencies using paired witnesses, and estimate the relevant tool's time. Record compiler, dependencies, immutable revisions and raw logs in a separate version if a later run is justified. A redesigned direct harness requires its own reviewed pairing and must not be presented as the existing direct control.
