# Mutant table - outbound close guard and send classifier (#9380)

Code under evidence: the close guard (`server/core/src/outbound_close_guard.hpp`) and the send classifier (`server/core/src/outbound_send_classify.hpp`, with `outbound_send_outcome.hpp`), first half of the outbound transport work. Header-only, no production includer yet. This file makes the test-efficacy claims retrievable by a reviewer: the run logs were written on the author's machine and are not in the repository.

**Every figure here is author-attested.** The suites were run by hand at `nice -n 19`, one C++ build at a time; no CI job or second party re-ran them. A reviewer can replay any row with the suite named below: each mutant is a text patch applied to a copy of the header, the copy of the unit test is built standalone and run, and the real header is never written (its SHA-256 is checked before and after).

## Which commit each result was run on

- Close guard suite (`tests/unit/server/mutants/outbound_close_guard_mutants.py`, Table 1): the table below was run on `d89f426a76` and **is to be rerun on the final commit**; since then Justin's rulings A-G1 to A-G3 changed the header and the suite (see "Changes after the recorded runs"); header SHA-256 at that run commit `8fc4d38a3e5e927013df5f69ad2ca6d0731a25cab985909b0b6a0f8dee2b78de` (the header has changed since: `tcp_state` now returns `std::expected` and comments were edited, so this is the run-commit value, not the current file's). Baseline passes; 40 mutants, 40 killed, 0 survived.
- Send classifier suite (`tests/unit/server/mutants/outbound_send_classify_mutants.py`, Table 2): run on `9d1158afcb`; SHA-256 at that run commit of `outbound_send_classify.hpp` `d1a07b4a80161e15c8ff6782e8d1b94e9effdbb465b53f738b1d137917736a88`, of `outbound_send_outcome.hpp` `5e93b8b4cf29391d68660d9bc7c8dfd06bc8e759df795bc68ad29f6630077f52`, of `test_outbound_send_outcome.cpp` `4fe16b46bcc09cc4d5abcdde5c524dd12065fe5331d55ce8b95cd4533873857e`. Baseline passes with 27 test cases; 22 mutants, 22 killed (18 by a failing case, 4 by a header static_assert), 0 survived, 0 errors.

**Both suites are to be rerun on the final commit of the branch and this file updated. No full close guard run exists for the current header.** The tree changed after those runs: the headers and tests gained comment-only edits (local references removed, the outbound transport PR named by #9380, a sentence on why the close guard keeps a raw descriptor, two comment fixes); the classify test gained the status-100 boundary (100 added to the exhaustive walk's statuses, the status -1 pin made exact); the classify suite gained mutant 23 (`f.status > 100`, expected to be killed by the new walk status, not yet run) and a harness fix (the child process group is killed on any abort); the close guard suite's origin labels were renamed; later, the close guard header's `tcp_state` became `std::expected`-returning (anchors re-checked by script: 40 of 40 match once each, no build) and the close guard test gained signal resets and RAII (no assertion changed). No mutant patch of either suite was edited except that addition, and every anchor was checked to match exactly once in the current headers.

## Changes after the recorded runs (A-G1 to A-G3)

- Removed from the close guard suite: `unreserved-waits` (the wait guard it mutated is dead code once a never-adopted guard stops at ABORT_NOT_ADOPTED), `unsettled-clean` (equivalent on reachable inputs: an unsettled reading comes with a failing SIOCINQ, so the verdict is the same ABORT_UNSETTLED; its only killer was the never-adopted child), `fallback-no-shutdown` and `fallback-not-recorded` (the shutdown fallback and `refused_by_shutdown` are gone). `refusal-inheritable` was re-anchored.
- Added: `not-adopted-clean` (A-G1), `cut-no-adopt-check`, `cut-after-close`, `cut-no-lock`, `close-no-lock` (A-G2; the last two are `tsan` mutants: built with `-fsanitize=thread`, run on the A-G2 cases, killed when ThreadSanitizer reports a race, after a TSan baseline row), `construction-failure-ignored`, `refusal-needs-new-fd` (A-G3).
- Observed by the builder with `--only` runs (one build per mutant, baseline passing each time) on the guard header at `d3c6f40cfd`: all nine added mutants killed; `adopt-fail-open`, `adopt-fail-judged` and `refusal-inheritable` killed. This is not the full run; the full rerun on the final commit is still to be done.
- Test file: three new A-G2 cases and three A-G3 children replace the shutdown-fallback case; the A-G1 cases replace the two that pinned CLEAN / ABORT_UNSETTLED for a never-adopted guard; helper leak fixes and `waitpid` handling.

## Method and limits

- A mutant is "killed" when at least one named case fails, or (classify, "compile") when the header's own static_asserts refuse it. The classify harness scores a timeout, a crash, unparsable output, a changed case count or a failure with no failing case as ERROR, never as a kill, and a partial run (`--only`) prints a PARTIAL headline.
- "Expect" is the author's prediction ("run" or "compile"); a mutant killed the other way is still killed.
- Linux, plain debug-style builds only (`-O1`); no sanitizer, no TSan, no Windows or macOS (the server is Linux-only, ADR-0035).
- Some close guard cases need the loopback TCP stack and the kernel's send-queue accounting (`SIOCOUTQ`); their results are specific to one kernel.
- The mutation suites are not meson tests (about 40 and 28 builds), so CI does not run them.

## Table 1 - close guard, the 40 mutants run on `d89f426a76` (superseded: the suite now differs as listed above; to be rerun on the final commit)

"Origin" names where the mutant came from: the pre-merge spike's S13 suite (`spike S13_MUTANT_*`, `spike review 3`), the outbound transport PR's requirements (`transport ...`) or the review of the first fix-up (`R-c-0.2a ...`). Rows with many failing cases show the count and the first case.

| Mutant | Origin | Expect | Result | Failing cases / note |
|---|---|---|---|---|
| uncond-fin | spike S13_MUTANT_UNCONDITIONAL_FIN | run | killed | close guard J.3: before our FIN every queued byte is payload (no FIN subtracted) |
| nonraii | spike S13_MUTANT_NONRAII | run | killed | 20 cases (first: close guard: past the hard end nothing is waited for) |
| redecide | spike S13_MUTANT_REDECIDE | run | killed | close guard J.7: decided ABORT, the queue then drains before release: still RST, close guard B2: ABORT first, the peer then reads, a second call still returns ABORT and the release is RST, close guard J.2-A1: a receive queue over 64 KiB gives ABORT_RECVQ_OVER_CAP, close guard J.2: send failed and body not handed are refused at once, with RST |
| timeout-clean | spike S13_MUTANT_TIMEOUT_CLEAN | run | killed | 9 cases (first: close guard J.2-A1: a queue that shrinks but is not empty at D_drain is ABORT then) |
| skip-recvq | spike S13_MUTANT_SKIP_RECVQ | run | killed | close guard J.2-A1: a receive queue over 64 KiB gives ABORT_RECVQ_OVER_CAP |
| rv-adopt-no-linger | spike review 3 | run | killed | close guard R-a: adopting a second socket releases the earlier attempt's dup with RST |
| rv-rearm-on-progress | spike review 3 | run | killed | close guard J.2-A1: the wait and the drain share one D_drain deadline, close guard J.2-A1: a queue that shrinks but is not empty at D_drain is ABORT then, close guard J.2-A1: bytes acked during the wait give CLEAN_AFTER_WAIT and a FIN |
| rv-wait-10x | spike review 3 | run | killed | close guard J.2-A1: a queue that shrinks but is not empty at D_drain is ABORT then, close guard J.2-A1: still unacked at D_drain gives ABORT_UNACKED_TIMEOUT, no later |
| rv-progress-clean | spike review 3 | run | killed | close guard J.2-A1: a queue that shrinks but is not empty at D_drain is ABORT then |
| rv-drain-redecide | spike review 3 | run | killed | close guard J.2-A1: the wait and the drain share one D_drain deadline, close guard: an RST after a CLEAN decision (SHUT_RDWR limit) is RST_AFTER_CLEAN, still CLEAN, close guard B2: CLEAN first, a second call changes nothing and re-arms no deadline, close guard J.2-A1: bytes acked during the wait give CLEAN_AFTER_WAIT and a FIN |
| rv-drain-fresh | spike review 3 | run | killed | close guard B2: CLEAN first, a second call changes nothing and re-arms no deadline, close guard J.2-A1: the wait and the drain share one D_drain deadline, close guard J.2-A1: bytes acked during the wait give CLEAN_AFTER_WAIT and a FIN |
| starts-clean | transport B1 | run | killed | 6 cases (first: close guard B4: released while the library still holds the fd: recorded, RST waits) |
| no-latch | transport B2 (review 3 S2) | run | killed | close guard B2: CLEAN first, a second call changes nothing and re-arms no deadline, close guard B2: mark_clean after the release returns the latched decision and changes nothing, close guard B2: ABORT first, the peer then reads, a second call still returns ABORT and the release is RST |
| latch-rearm | transport B2 (review 3 S2) | run | killed | close guard B2: CLEAN first, a second call changes nothing and re-arms no deadline |
| no-floor | transport B3 | run | killed | close guard: D_drain is floored and capped, then bounded by the hard end |
| no-ceiling | transport B3 | run | killed | close guard: D_drain is floored and capped, then bounded by the hard end |
| no-hard-end | transport R-a 4 | run | killed | close guard: D_drain is floored and capped, then bounded by the hard end, close guard: a CLEAN request 1 ms before D with an unacked peer returns by D + 500 ms, close guard: past the hard end nothing is waited for |
| negative-budget | transport R-a 4 | run | killed | close guard: D_drain is floored and capped, then bounded by the hard end, close guard: past the hard end nothing is waited for |
| rst-not-annotated | transport B3 (review 3 N1) | run | killed | close guard: an RST after a CLEAN decision (SHUT_RDWR limit) is RST_AFTER_CLEAN, still CLEAN |
| rst-redecides | transport B3 (review 3 N1) | run | killed | close guard: an RST after a CLEAN decision (SHUT_RDWR limit) is RST_AFTER_CLEAN, still CLEAN |
| lib-close-after-dup | transport B4 (J.5) | run | killed | close guard B4: release runs the library close first, then releases the dup |
| lib-close-skipped | transport B4 (J.5) | run | killed | close guard B4: release runs the library close first, then releases the dup |
| outcome-access | transport B5 | run | killed | close guard B5: the header names no outcome or library type |
| mark-clean-overload | transport B5 | compile | killed | build refused (STATIC_REQUIRE / API pin) |
| no-reservation | transport R-a 1 | run | killed | 31 cases (first: close guard B4: release runs the library close first, then releases the dup) |
| adopt-fail-open | transport R-a 1 | run | killed | close guard S3: the refusal's shutdown fallback sends no application byte, close guard R-a: no descriptor to reserve: reserved() is false and adopt refuses the connect |
| adopt-fail-judged | transport R-a 1 | run | killed | close guard S3: the refusal's shutdown fallback sends no application byte, close guard S2: a failed adopt is sticky: a later socket is refused too, close guard R-a: no descriptor to reserve: reserved() is false and adopt refuses the connect |
| adopt-after-fail-ok | R-c-0.2a S2 (spec A-S2) | run | killed | close guard S2: a failed adopt is sticky: a later socket is refused too |
| dup-inheritable | R-c-0.2a S8 | run | killed | close guard S8: the guard's dup is close-on-exec after every adopt |
| refusal-inheritable | R-c-0.2a S8 | run | killed | close guard R-a: no descriptor to reserve: reserved() is false and adopt refuses the connect |
| replaced-counted-early | R-c-0.2a N4 | run | killed | close guard S2: a failed replacement is not counted as a replaced attempt |
| fallback-no-shutdown | R-c-0.2a S3 | run | killed | close guard S3: the refusal's shutdown fallback sends no application byte |
| fallback-not-recorded | R-c-0.2a S3 | run | killed | close guard S3: the refusal's shutdown fallback sends no application byte |
| send-failed-unchecked | R-c-0.2a S5 (J.2) | run | killed | close guard J.2: send failed and body not handed are refused at once, with RST |
| body-not-handed-unchecked | R-c-0.2a S5 (J.2) | run | killed | close guard J.2: send failed and body not handed are refused at once, with RST |
| unsettled-clean | R-c-0.2a S5 (J.3) | run | killed | close guard S5: an unreserved guard that never adopted is ABORT_UNSETTLED, never CLEAN |
| unsettled-reads-zero | R-c-0.2a S5 (J.3) | run | killed | close guard S5: a reading that did not settle is never zero |
| recvq-failure-reads-zero | R-c-0.2a S5 (J.3) | run | killed | close guard S5: a failed SIOCINQ read is -1, never a quiet queue |
| mark-after-release | R-c-0.2a S5 (B2) | run | killed | close guard B2: mark_clean after the release returns the latched decision and changes nothing |
| unreserved-waits | R-c-0.2a N2 | run | killed | close guard S5: an unreserved guard that never adopted is ABORT_UNSETTLED, never CLEAN |

Survivors: none. Close guard result: ALL MUTANTS KILLED, baseline passes.

## Table 2 - send classifier: the 22 mutants run on `9d1158afcb` (the suite now has 23; mutant 23 was added after this run and is not in the table; baseline: 27 test cases pass)

| Mutant | Origin | Expect | Result | Killing cases / note |
|---|---|---|---|---|
| 01-step1-drop-send_ok | A row 1 | run | killed (run) | inconsistent inputs never give not_sent (A-NS7); exhaustive walk keeps the C5, C6 and K safety properties |
| 02-step1-drop-status0 | A row 2 | run | killed (run) | exhaustive walk keeps the C5, C6 and K safety properties; A-S4 rev 2 a send that returned true with status below 100 is not definite; inconsistent inputs never give not_sent (A-NS7) |
| 03-step1-drop-writer | A row 3 | run | killed (run) | exhaustive walk keeps the C5, C6 and K safety properties; T3/T9d/T1e(iii) a failure after the header writer is ambiguous |
| 04-step1-drop-reconnect-refused | A row 4 | run | killed (run) | inconsistent inputs never give not_sent (A-NS7); exhaustive walk keeps the C5, C6 and K safety properties |
| 05-swap-steps-5-7 | A row 5 | run | killed (compile) | header static_assert refused it; tests alone: a 2xx with an encoded body is effect_assumed even when the send succeeded; effect_assumed reasons follow the A-NS3 priority; a 2xx read before a refused reconnect is effect_assumed; a close-delimited body ended by our own cut is never definite; exhaustive walk keeps the C5, C6 and K safety properties; T4c/d a deadline after a 2xx with the body written is effect_assumed; A-S4 a 2xx that returned true with a body flag set is effect_assumed [expected run] |
| 06-swap-deadline-truncated | A row 6 | run | killed (run) | effect_assumed reasons follow the A-NS3 priority; A-S4 a 2xx that returned true with a body flag set is effect_assumed; T4c/d a deadline after a 2xx with the body written is effect_assumed |
| 07-complete-drop-A-NB1 | A row 7 | compile | killed (compile) | header static_assert refused it; tests alone: a close-delimited body ended by our own cut is never definite; exhaustive walk keeps the C5, C6 and K safety properties |
| 08-step5-drop-body_not_identity | A row 8 | run | killed (run) | exhaustive walk keeps the C5, C6 and K safety properties; a 2xx with an encoded body is effect_assumed even when the send succeeded |
| 09-step2-drop-error-Write | A row 9 | run | killed (run) | T9e a 2xx before any body byte left is ambiguous final_before_body; exhaustive walk keeps the C5, C6 and K safety properties |
| 10-delete-step3 | A row 10 | run | killed (run) | a 2xx with the body handed but no ack sample is ambiguous final_ack_unsampled; exhaustive walk keeps the C5, C6 and K safety properties |
| 11-delete-step4 | A row 11 | run | killed (run) | EF-200-fit/EF-204-fit a 2xx while the handed body is unacked is ambiguous final_mid_body; A-S4 a 2xx that returned true with a body flag set is effect_assumed; exhaustive walk keeps the C5, C6 and K safety properties |
| 12-swap-steps-7-8 | A row 12 | run | killed (run) | exhaustive walk keeps the C5, C6 and K safety properties; A-S4 a non-2xx that returned true with a body flag set is ambiguous; a close-delimited body ended by our own cut is never definite; A-S4 a send that returned true with no status is not definite; T4a/b/T4f/T5b a deadline before a 2xx status line is ambiguous; A-S4 rev 2 a send that returned true with status below 100 is not definite |
| 13-move-step6-before-5 | A row 13 | run | killed (run) | a 2xx read before a refused reconnect is effect_assumed; exhaustive walk keeps the C5, C6 and K safety properties |
| 14-complete-drop-status | A-S4 | compile | killed (compile) | header static_assert refused it; tests alone: A-S4 rev 2 a send that returned true with status below 100 is not definite; A-S4 a send that returned true with no status is not definite; exhaustive walk keeps the C5, C6 and K safety properties |
| 15-complete-drop-over_cap | A-S4 | compile | killed (compile) | header static_assert refused it; tests alone: A-S4 a 2xx that returned true with a body flag set is effect_assumed; A-S4 a non-2xx that returned true with a body flag set is ambiguous; exhaustive walk keeps the C5, C6 and K safety properties |
| 16-complete-drop-truncated | A-S4 | run | killed (run) | A-S4 a non-2xx that returned true with a body flag set is ambiguous; A-S4 a 2xx that returned true with a body flag set is effect_assumed; exhaustive walk keeps the C5, C6 and K safety properties |
| 17-complete-drop-read_failed | A-S4 | run | killed (run) | exhaustive walk keeps the C5, C6 and K safety properties; A-S4 a 2xx that returned true with a body flag set is effect_assumed; A-S4 a non-2xx that returned true with a body flag set is ambiguous |
| 18-step1-drop-upload_progress | unmutated (step 1) | run | killed (run) | inconsistent inputs never give not_sent (A-NS7); exhaustive walk keeps the C5, C6 and K safety properties |
| 19-step1-drop-allow-list | unmutated (step 1) | run | killed (run) | exhaustive walk keeps the C5, C6 and K safety properties; inconsistent inputs never give not_sent (A-NS7) |
| 20-complete-drop-send_ok | unmutated (complete) | run | killed (run) | exhaustive walk keeps the C5, C6 and K safety properties |
| 21-complete-drop-error-Success | unmutated (complete) | run | killed (run) | exhaustive walk keeps the C5, C6 and K safety properties |
| 22-complete-status-nonzero-only | A-S4 rev 2 | run | killed (run) | A-S4 rev 2 a send that returned true with status below 100 is not definite; exhaustive walk keeps the C5, C6 and K safety properties |

Survivors: none. Mutants 01-13 are the rows of the classifier's 13-row decision table, 14-17 are the A-S4 completeness terms, 18-21 are terms the table did not name, 22 is the A-S4 rev 2 status-below-100 term. Classifier result for these 22: ALL MUTANTS KILLED, baseline passes (27 test cases). Mutant 23 is not run (see "Not run").

## Not run

- Mutant 23 of the classifier suite (added after the runs above).
- Both suites on the final commit (see above).
- Any sanitizer run (ASan, UBSan, TSan) of the two new test tags, clang-tidy, per-case timing against the shard budget, and the shard partition check against a built binary: not run as of this fragment.
