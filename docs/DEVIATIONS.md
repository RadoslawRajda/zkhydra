# Deviations

## Discarded blind-rater and tool-documentation incidents

- **Rater A:** A general search for an official audit returned an unsolicited zkbugs evaluation snippet containing case identifiers, vulnerability classifications or root causes, and tool-result status. The evaluation page was not opened. Draft labels were uncommitted and discarded.
- **Rater B:** A general search preview showed a secondary article's aggregate detection mention and a link to a zkbugs tools-evaluation page. No page was opened, and no labels CSV or commit was produced. The attempt was discarded.
- **Tool-documentation agent:** An overly broad local read or search displayed case names and a fragment of an external result summary. Its document was committed at `analysis/tool-documentation-research@682c7fb`; the branch is quarantined, unmerged, and not used for hypotheses.

The corrective decision is to restart blind rating in fresh contexts using only the direct URLs in `labels/primary_source_index.csv`, with general search and snippets prohibited. Continuing the exposed contexts or reusing their work was rejected because exposure could influence later judgments. This may leave unsupported fields `UNVERIFIED`; it prevents these attempts from contributing labels or hypotheses. The record and quarantined branch remain available for audit, and any later change to source access can be documented and reversed without erasing this history.

## Rater A v2 primary-document exposure

Rater A v2 opened the permitted direct SignFp issue and disclosed that its body contained a CIVER verification result. The rater stopped without a labels CSV or commit; the attempt was discarded. The issue URL is quarantined in the source index and the safe source-code URL is retained. The protocol now requires a rater to stop and disclose any analyzer or tool verification result in a primary document, and to quarantine the link. This may leave evidence unverified; a future review can reconsider access with a documented decision, without erasing the incident.
