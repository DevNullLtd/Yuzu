# Fill-pass concurrency and retry verification

On 5 December 2026 the local macOS PostgreSQL 16.16 fixture at runtime head `c204258208` passed 53 cases and 1,056 assertions. The run linked the packet matcher, response store, result-set store and production fill-pass implementation.

- A 100,000-agent execution with one full Echo response per agent selected exactly 100,000 members. Its read took 0.924 seconds. The caller completed 27 actual result-set GC sweeps while the fill ran. Polling a busy pass did not queue a second job.
- The scheduler joined the outstanding worker before releasing its scope. A cancelled read returned no membership.
- A temporary PostgreSQL read error recovered and yielded both expected members. An unavailable relation exhausted the worker’s retries and returned a failed result with zero members. A healthy two-frame Echo response with 10,000 distinct rows satisfied an exact-count matcher.
- The packet server and REST regression translation units compiled. The fixture directly invokes the production pass and read path. Full-daemon retention cadence, Linux platform execution and the Slice 2 response-provenance scenarios are separate gates.

The retained sources, log and JUnit report are under `/Users/nathan/Yuzu/.cache/instructions-ladder/evidence/8608/fill-pass-c204258208.*`. The combined validation branch preserves 1.7’s database keyset and fence, pass duration metric and one-second budget between sets. Its round of verification must use that combined checkout.
