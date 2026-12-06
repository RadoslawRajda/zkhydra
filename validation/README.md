# Optional blind human validation

This pack is optional and nonblocking. It may be used after the main study for an independent human check; its absence must not delay or change the main study. No validation labels or validation findings are supplied here.

The sample contains 15 unique case IDs drawn from the 46-ID template: eight from the manifest's `manual` source stratum (16 cases) and seven from `zkbugs` (30 cases). The manual stratum is oversampled to include more locally authored/manual examples; source metadata alone does not establish authorship. This is a stratified validation sample, not a population-representative estimate. Do not infer vulnerability categories from source or case names.

## Reproduction

Run `python3 validation/sample_cases.py` from any directory to regenerate `human_sample_cases.txt`, or `python3 validation/sample_cases.py --check` to verify it. The script reads only `data/cases_manifest.csv` and `labels/human_labels.template.csv`. It sorts IDs within each source stratum, uses a local Python `random.Random(20261206)` generator, draws eight manual IDs then seven zkbugs IDs without replacement, and shuffles the combined list with the same generator. Unexpected populations or a mismatched template fail explicitly. The committed text file contains IDs only.

## Blind labeling procedure

1. Assign an independent reviewer who has not seen study labels, results, tool outputs, case metadata, hypotheses, summaries, or non-blind source-screening logs. Provide this sample, `labels/rater_protocol.md`, the permitted taxonomy files referenced there, and `labels/primary_source_index.csv` as the source index. Do not provide existing rater labels or outcome artifacts.
2. Follow the complete blind rater protocol and its direct-source access boundary. Apply it only to these 15 IDs, in sample order; its all-46 instruction applies to the main raters, while this optional check is restricted to the sample. Use the specified CSV columns in a separate validation response file. Do not edit the main rater files.
3. Open only permitted direct primary-source URLs from the source index. Do not search or follow links to prohibited metadata, results, or tool outputs. The index supplies candidate evidence, not proof. Verify authored status from permitted evidence and record unsupported fields as `UNVERIFIED` with a reason. Do not infer a fact from an ID.
4. If a primary document exposes analyzer or tool verification results, stop and disclose the exposure so the link can be quarantined before a fresh reviewer proceeds. Follow the protocol's PDF access restriction as well.
5. Keep the reviewer independent until their response is locked. Do not show existing labels or results, reconcile labels during review, or compute/view class aggregates. Record provenance and uncertainty in the response using the protocol's fields.

Any later comparison requires a separately specified analysis plan and an explicit record of timing and deviations. This pack alone authorizes no change to main labels, hypotheses, analysis, or conclusions. Removing or regenerating this optional pack does not modify the main study artifacts.
