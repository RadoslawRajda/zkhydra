# Independent blind labeling protocol

Apply these same rules independently to all 46 case IDs, in template order. Classify the root-cause mechanism from evidence, not the name of a tool or its performance. Do not compute or view class-level aggregates. Do not access results, tool outputs, summaries, run files, another rater's labels, or drafts. Do not consult zkbugs configurations or per-bug README files containing execution metadata, including on the web.

For historical cases, use only primary evidence publicly accessible via the web: official audit reports, issues, fix commits, and source code. Record direct URLs and precise locations (section, issue, commit, file or lines where available). Do not infer a fact from a case ID alone. If a primary source cannot be found or does not establish a field, enter `UNVERIFIED` for that field and explain why in `notes`. Do not invent evidence or citations.

For authored cases without an external source, use only the case code and its description at the public fork commit [2c632bd](https://github.com/RadoslawRajda/zkhydra/tree/2c632bd2075f5da0add93a98044295eadf9816ee), accessed via the web. Do not use configurations, execution metadata, or per-bug README files. Cite the exact public commit and relevant code or permitted description; set `label_source=authored_case`. If a description is available only in a prohibited README, rely on permitted code and mark unsupported claims `UNVERIFIED`. If authored status or evidence cannot be verified, record that uncertainty rather than guessing.

Use the exact SoK layer names and vulnerability type names in `taxonomy/sok_taxonomy.yaml`, including the given references. Choose the most directly supported vulnerability type for `sok_category`. Use the analyst-defined working families in `taxonomy/families.yaml`, distinguishing them from the SoK taxonomy. Select the single best-supported primary family A–F by root cause; do not mechanically assign a family from a mapping candidate. If the evidence does not support one, use `UNVERIFIED` and explain. Do not add a subclass without case-specific justification in the extensions process.

Create one CSV row per case, with columns in this order:

`case_id,layer,sok_category,family,impact,label_rationale,evidence_refs,confidence,notes,label_source,root_cause_summary`

Use the exact template IDs. `impact` describes only an evidenced consequence; `label_rationale` explains how the cited evidence supports the classifications; `evidence_refs` contains direct primary-source URLs and locations; `root_cause_summary` concisely states the mechanism. Use `high`, `medium`, `low`, or `UNVERIFIED` for confidence and explain uncertainty in notes. Set `label_source` to `authored_case` when established, `primary_source` for historical primary evidence, or `UNVERIFIED` with a reason when unknown. Separate multiple references with ` | `. Use `UNVERIFIED` with a reason for every unsupported field. Save only the assigned rater's CSV as directed. Do not consult or synchronize with the other rater.

## Direct-source access boundary

Use `labels/primary_source_index.csv` as the starting list for every case. Open the listed direct URLs only; do not use general web search, search-result snippets, previews, or search-engine caches. Do not follow links to zkbugs per-bug README files, configurations, evaluation pages, results, tool outputs, or summaries. The index is derived from the corpus manifest and identifies candidate primary evidence, not a verification that a page is accessible or proves a claim. A blank URL or an unsupported claim must remain `UNVERIFIED`; do not fill gaps by searching. Project source URLs identify the manifest-pinned original entrypoint unless the note identifies a local direct entrypoint. Local source presence at the base commit does not establish authorship; verify it from permitted evidence before using `authored_case`.

If any primary document includes an analyzer or tool verification result, stop immediately and disclose the exposure; the link must be quarantined before a fresh rater proceeds.

Do not download PDFs into the sparse worktree, including as temporary files; if a permitted document cannot be accessed without doing so, stop and disclose the access limitation. Do not open the non-blind source-screening log.
