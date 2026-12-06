# Independent review of the P5–P7 operational endpoints

**PASS. Zero discrepancies in the endpoint counts, bounds, decisions and evidence paths reviewed.** Both sides of P6 use 234 paired attempts. Both sides of P7 use the 117 symbolic pairs with affirmative analysis entry in both modes. Within those populations, the smallest possible original-minus-direct differences are six and eleven events, respectively. P5 has separate denominators for individual diagnostics and notes-only runs. [Frozen predictions](../hypotheses/hypotheses.yaml) · [Reviewed analysis](operability_endpoints.md)

| Frozen endpoint | Direct | Full-project original | Original minus direct |
| --- | ---: | ---: | ---: |
| P6, preparation, compilation or dependency failure | 19 positive, 210 negative, 5 unknown | 30 positive, 185 negative, 19 unknown | 6–30 of 234, +2.56 to +12.82 percentage points |
| P7, analysis timeout or explicit indeterminacy | 27 positive, 89 negative, 1 unknown | 39 positive, 67 negative, 11 unknown | 11–23 of 117, +9.40 to +19.66 percentage points |

## Independent reconstruction

The checker starts with the targets in the two raw summaries. It reads target identities, original entrypoint prefixes and per-tool records before comparing the reconstructed results with the derived CSV and JSON files. It imports no production classifier or normalization code. The run IDs share the timestamp `20261206T013713Z`. The two summaries record runner commit `2c632bd2075f5da0add93a98044295eadf9816ee`, the same image and manifest, and six tools. The reviewed analysis is from integration commit `24ecd5e0e7c320479e6ce901c83392f6faf3c6b4`. [Independent checker](../review/check_operability.py) · [Environment record](05_environment.md)

- **P5.** The 46 direct and 45 original attempts yielded 89 successful parses and two parse errors. For every successful parse, the checker consumed a native header and source position for each matching uniform rule, file, line and column. The recognized codes are `CS0001` through `CS0018` and `CA01`. All 275 eligible findings had a match. Eight successful runs had only recognized notes. All eight produced `bugs_found` and every emitted category on those runs was a warning. [Circomspect rule table](../zkhydra/tools/circomspect.py) · [Static audit](../results/operability/static_audit.csv)
- **P6.** The original summary has 39 nonlocal entrypoints, six local wrappers, and one additional case listed as unavailable. Pairing the 39 with their direct targets across six configured tools gives 234 attempts. Scope exclusions are 36 wrapper pairs and six unavailable pairs. Three original shared compilations affected nine artifact-consumer attempts. Two compilations timed out and one had a type error. Each of the nine has the target-level short-circuit reason and its own absent analyzer-output path. Twenty included pairs have an unknown stage on at least one side. [Paired ledger](../results/operability/paired_ledger.csv)
- **P7.** Four symbolic tools give 156 candidate pairs. At least one side definitely stopped before analysis in 27. Twelve further pairs have unknown entry, leaving 117. Thirteen symbolic pairs have an unknown stage somewhere, including one counted among the 27 definite exclusions. For the archived R1CS tools, a terminal analyzer verdict or a dedicated R1CS analyzer process after successful compilation establishes entry. This includes analyzer startup and loading. Template instantiation alone leaves entry unknown for CIVER. [Frozen endpoint definition](../hypotheses/hypotheses.yaml) · [Paired ledger](../results/operability/paired_ledger.csv)

For each pair the checker gives an unknown outcome either value zero or one and adds the possible signed differences across pairs. P6's endpoints are `30 − 24 = 6` and `49 − 19 = 30`. P7's are `39 − 28 = 11` and `50 − 27 = 23`. Dividing each difference by its common denominator reproduces the JSON proportions. The same check passed separately for each configured tool in each applicable endpoint. [Endpoint JSON](../results/operability/endpoints.json)

| Tool | P6 pairs | Direct / original P6 counts | P7 pairs | Direct / original P7 counts |
| --- | ---: | --- | ---: | --- |
| Circomspect | 39 | 1 / 0 | — | — |
| CIVER | 39 | 16–21 / 18–30 | 9 | 3 / 4 |
| ConsCS | 39 | 0 / 3 | 36 | 10–11 / 16–21 |
| Ecne | 39 | 0 / 3 | 36 | 5 / 14–16 |
| Picus | 39 | 0 / 3 | 36 | 9 / 5–9 |
| zkFuzz | 39 | 2 / 3–10 | — | — |

## Raw evidence checks

The following 17 case–mode–tool records were selected deliberately to cover distinct stage and verdict decisions. For each row the directory is `data/raw/output/circom-security-{mode}-20261206T013713Z/{case}/{mode}/`. Target-level evidence is in `target.json`, `run.log` and `scratch/compile.log`. Process status, command, stdout, stderr and message are in `{tool}/tool_output.json`. Parsed summaries are in `{tool}/parsed.json`. Circomspect's native diagnostics and uniform findings are in `circomspect/raw.txt` and `circomspect/results.json`. Rows describe the named side. P7 inclusion separately requires entry on the opposite side. [Paired ledger](../results/operability/paired_ledger.csv) · [Static audit](../results/operability/static_audit.csv)

| Case | Mode | Tool directory | Observation and decision |
| --- | --- | --- | --- |
| `Coda-LessThanPower-output-binding` | original | `conscs` | `[circom compile timed out]` in the shared compile log, shared compile error in the target, analyzer output absent. P6 positive, P7 excluded. |
| `matterlabs_emailauth_fails_with_overlapping_invitation_code_regex` | original | `conscs` | Compile log has `T2012` with seven parameters supplied and eight expected. Run log records compiler exit 1. Target short-circuited ConsCS. P6 positive, P7 excluded. |
| `Coda-LessThanPower-output-binding` | original | `circom_civer` | Source adapter ran after the shared compile timeout. Its stdout reached 318 template instances and the process exited with −9. Analysis entry and P6 remain unknown. |
| `openzeppelin_non_determinism_of_some_inputs` | direct | `circom_civer` | Shared compilation succeeded. CIVER printed 24 template instances and its run-log deadline was 600 s. No weak-safety result was saved. P6 and the terminating stage are unknown. |
| `Coda-LessThanPower-output-binding` | original | `zkfuzz` | The process logged trace/side-constraint gathering and an outer timeout. The last phase-specific message precedes search. P6 unknown. |
| `hexens-ETRP-16-missing-curve-validation` | direct | `picus` | Successful compile, `run-picus …/scratch/direct.r1cs`, empty stdout and stderr, 600 s Picus timeout in the run log. Analysis entry from the dedicated call, P7 positive. |
| `hexens-ETRP-16-missing-curve-validation` | direct | `conscs` | `parse done`, native `** result: NOT SURE`, process exit 0. P7 positive for explicit indeterminacy. |
| `least-authority-issue-c-babyjubjub-two-torsion` | original | `conscs` | Partial stdout gives 67,637 constraints and `parse done`. The ConsCS deadline appears in the run log. P7 positive for outer analysis timeout. |
| `least-authority-issue-d-quadratic-residue-zero` | original | `conscs` | Native result is `maximum recursion depth exceeded` despite exit 0. Analysis entry is documented. P7 verdict unknown. |
| `oxor-C-01-isnum2bits-witness-malleability` | direct | `picus` | Stdout explicitly says Picus cannot determine whether the circuit is properly constrained. Process exit 0. P7 positive for indeterminacy. |
| `oxor-C-01-isnum2bits-witness-malleability` | original | `circom_civer` | Native weak-safety summary records 140 verified components and one timeout. Process exit 0. P7 positive for component timeout. |
| `non-membership-adjacency` | direct | `circom_civer` | Summary records 76 verified components and zero timeouts. P7 negative. |
| `oxor-M-01-deposit-threshold-mismatch` | direct | `ecneproject` | Stdout says the R1CS has potentially unsound constraints, parsed status is `unsound`, and the process succeeded. P7 negative, with potential unsoundness recorded separately. |
| `trailofbits_incorrect_handling_of_point_doubling_can_allow_signature_forgery` | original | `picus` | `run-picus …/scratch/step.r1cs`, stderr reports a killed process, exit 137. Analysis entry is documented and the P7 verdict remains unknown. |
| `least-authority-issue-c-babyjubjub-two-torsion` | direct | `circomspect` | Native parser emitted `P1000` and parsed status is `error`. P6 frontend failure. Ineligible for both P5 clauses. |
| `veridise_incorrect_initialization_in_membership_circuits` | direct | `circomspect` | Five native `CS0004` notes and one `CS0003` note. The first is at `circuit.circom:18:18`. All six uniform findings are warnings and the status is `bugs_found`. |
| `assert-only-address-equality` | original | `circomspect` | Four notes and one `CS0005` warning in the native output. Five findings contribute to the diagnostic denominator. The run is outside the notes-only denominator. |

## Timing and provenance

**600 s is the nominal command timeout.** Both raw summaries have `run.timeout_seconds = 600`. The recorded runner passes the timeout to shared compilation and again to tool execution. In the Coda original `run.log`, the shared precompile times out at 14:20:52, CIVER exits at 14:22:43, and zkFuzz logs its own 600 s timeout at 14:32:44. The first and last of these messages are 712 s apart on the same target. The reviewed text limits its conclusions to the nominal budget. Component timeouts can occur on successful process exits, as the CIVER original above shows. [Runner](../zkhydra/corpus/run.py) · [Environment](05_environment.md) · [Endpoint interpretation](operability_endpoints.md)

The checker rebuilt the expected path from the run, case, mode, tool and artifact type for all 3,445 ledger path cells. It verified that the 186 blank cells correspond to absent files. All 1,621 distinct referenced files matched their entries in the raw SHA-256 manifest. The manifest's SHA-256 is `f44b87ab72774f3233b0dd9f27375196208c6a141fee87ec85760afb23877f16`.

## Reproduction

From the reviewed checkout with the immutable snapshot at `data/raw`, use Python 3.11 or later. For a snapshot in a different checkout, pass its `data/raw` directory to the independent checker with `--raw`. The existing endpoint tests expect the snapshot at the default location.

```sh
make prereg-check
python3 review/check_operability.py
python3 -m pytest -q tests/detection_gap/test_operability_endpoints.py
```

The preregistration gate verified the frozen hypotheses. The independent checker reproduced the totals above and verified the evidence hashes. All 16 existing endpoint tests passed. A separate run of the production script in a temporary output directory reproduced all three committed artifacts byte for byte.
