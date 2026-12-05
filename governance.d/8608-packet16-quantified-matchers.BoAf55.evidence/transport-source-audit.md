# Synthesis: packet 1.6 (#8608) transport audit — P4-SPEC-1 and UP5-LEGACY

This is a source audit only. Nothing was executed and no code or git changes were made. No JSONL was written.

## Reports
| role | agent type | agent id | sha256 |
|---|---|---|---|
| transport-gateway | gateway-erlang | a5f3a2feb761bed16 | 27148cde63121d616adf38e4969f8a517255206b01fa15ce1743fe58227e2d19 |
| transport-agent | cpp-safety | a4b798a3aa7ae52b2 | 3afc35bc14df1ec671d3f401d286e63db7d251197e99f46c47d38038e8cb9df4 |
| ingest-server | architect | a15679c689592b11b | bba46e08b2a338ee50547d98520f53fdfe973714677d288c1e53be4b5139f3e2 |
| matcher-contract | consistency-auditor | a4b8a50f1485ac697 | 98bc943d467320f34b87ab154831d2270d0553b4fad1d36ee427b623cdd0f670 |
| transport-adjudicator | enterprise-architect (claude-fable-5-2) | a2343003d2e608fcd | 0f8e4c2d6f3866f495fc472d8b29eee7ed1f67fd3089b121bc9c94c528313b63 |

The shared brief is /private/tmp/gov-p16-transport/brief.md (sha256 6f060d64…c3167ca7).

## Disagreements and how the adjudicator resolved them
1. **Whether the balanced sequence is reachable.**
   - The gateway reviewer said it was "arithmetically possible" through the server's UNAVAILABLE re-dispatch and the gateway's `pending[CmdId]` overwrite.
   - The agent reviewer said a second run always re-emits its framing, which is MalformedValue.
   - Resolution: the adjudicator found a TWO-RUN SPLICE. The dedup store fails open, the same command_id is re-dispatched, and the second run's head frame is lost in the gateway gap with no flag. The stored answer then has a single head and a single tail, and `observed == total`.
   - The recorded mechanism is disproven: no single run ever duplicates a frame, and the drop-flag condition is irrelevant. The defect itself is upheld. P4-SPEC-1 is LIKELY, introduced, HIGH, BLOCKING.
2. **The agent reviewer's compound residual.** Ruled IN SCOPE of P4-SPEC-1 as a facet. Allocation drops are not required for it. The raw `counts.yes` lower bound at quantified_matcher.cpp:337-338 is its second shape.
3. **O1.** Raised as a new row, P16T-O1: introduced, I9 with E6 at HEAD, band INFO, not blocking.
4. **UP5-LEGACY provenance.** Split into two rows:
   - The mechanism, which the base reached on both producers, stays pre-existing.
   - The packet's explicit `echo_rows_ge n>1` on from-echo-query becomes a new row, UP5-LEGACY-ECHO. It is INTRODUCED by the SKILL.md:1747 default-on-contest rule, HIGH, BLOCKING, and can be fixed inside the packet.
   - The recorded restart sub-trigger is NOT ESTABLISHED: a post-restart terminal has no delivery path. The trigger is corrected to a restart-free path: a gateway stream fault, a retry, and the agent replaying its empty terminal.
5. **The 64 KiB head-in-frame defect.** New row LEG-FRAME-1: likely, pre-existing, HIGH. It also covers the in-flight marker being counted as a row by `echo_row_count`.
6. **Gating.** The SKILL text gates on the derived band only. It calls provenance band-neutral (:1611) and closes deferral, linking and parking to gating findings (:1237, :1305, :1362). So UP5-LEGACY and LEG-FRAME-1 gate as written. E7 does not apply: both conjuncts fail.
   - If that outcome is not intended, the change needs an interpretation or amendment of the skill by a non-author with authority over the skill. A per-finding waiver will not do (:1760-1765).

Independence is asserted, not enforced. No owner waiver is claimed. The adjudicator's verbatim rulings are in its report under "SIGNED RULINGS" (lines 173-370).
