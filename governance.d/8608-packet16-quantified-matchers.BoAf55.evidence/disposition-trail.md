# Disposition trail — packet 1.6 (#8608), through pass 4 (c51f7d1cfc)

Ledger: ledger/8608-packet16-quantified-matchers.BoAf55.jsonl (164 rows, 115 findings).
Live view: live-view.tsv.
Lint: lint.txt (OK; park check 4).

## Live counts
| disposition | BLOCKING | SHOULD | NICE |
|---|---|---|---|
| fixed | 3 (K1, K3, R3-SG8-1) | 8 | 6 |
| rejected | 2 (K2, COMP-3; adjudicated, band kept HIGH) | — | — |
| refuted | 2 (UP-4, UP-5) | — | — |
| open | 3 (UP-2, UP5-LEGACY, P4-SPEC-1 [speculative → investigation]) | 37 | 54 |

## Signed rows (attestation fields; all asserted-independent)
| finding | act | signer | separation |
|---|---|---|---|
| K2 | rejected (inapplicable) | enterprise-architect aac5fb7604790d8bd (via fd5624ed) | Gate 7 rejected |
| COMP-3 | rejected (remainder) | enterprise-architect afc5650fa815312e0 (via fee4c06d) | Gate 7 rejected |
| UP-1 | HIGH → MEDIUM | afc5650fa815312e0 | de-escalation rule |
| UP-2 | upheld HIGH (attribution only) | afc5650fa815312e0 | — |
| UP-4, UP-5 | refuted (refuted_by + refuted_by_reporter) | afc5650fa815312e0 | refutation independence |
| CO9-1, CO9-2 | HIGH(unresolved) → NICE | afc5650fa815312e0 | de-escalation rule + sentinel release |

## Pass-4 new findings
- **P4-DOC-1** (SHOULD): scope-walking-design.md:319, the stale witnessed-match claim. 4 independent reporters.
- **P4-TXT-1** (SHOULD): the absence/all clause was dropped. 4 independent reporters.
- **SG9-1** (SHOULD by derivation; native NICE).
- **P4-DOC-3** (SHOULD by derivation; native LOW).
- **P4-TXT-2** (NICE).
- **P4-ADM-1** (NICE).
- **P4-3894-1** and **P4-3894-2** (NICE).
- **P4-NAME-1**, **P4-DOC-2**, **P4-DOC-4**, **P4-URL-1**, **P4-OPS-1**, **P4-TERM-1** (all NICE).
- **UP5-LEGACY** (BLOCKING, pre-existing).
- **P4-SPEC-1** (speculative).

Gate 6b flagged six possible cluster-boundary issues (roles/synthesis.md §C). These are recorded as flags and have
not been re-cut. The operator confirms equivalence.

## Issues filed or not filed
**None.** No GitHub access in this run, so no dedupe probe was possible. Every non-terminal row stays `open`. Filing
and parking per docs/agents/issue-standard.md is outstanding.
