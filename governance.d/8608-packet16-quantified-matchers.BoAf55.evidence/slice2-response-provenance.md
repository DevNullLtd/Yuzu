# Quantified coverage across response frames

ADR-0075 draft 8, R4 and R5.5, requires Full coverage to prove absence. Non-Full input gives COUNT WHERE an open upper bound. The Slice 2 programme packet requires a plugin declaration and verified gap-free persisted response before returning Full. A healthy multi-frame response, including 10,000 legitimate rows, must retain its Full result once that evidence exists.

The current terminal status and Echo row count distinguish an exact 10,000-row completion from overflow. They do not identify which dispatch attempt produced each saved frame. Normal gRPC delivery does not duplicate an individual frame. If a retry executes the same command twice after the agent’s local dedup store fails open, distinct attempts can contribute different rows. Loss before server ingest need not increment its dropped-response counter. An intact schema line and terminal total can then agree with an assembled row count from both attempts. No test of the resulting count can distinguish that sequence from a healthy answer. An explicit OK is necessary and the count alone cannot establish Full in that case.

The open dependency is evidence linking a persisted response to one attempt and verifying its complete ordered chunks (or an equivalently verified complete payload). Slice 2 owns the public production, ingest, persistence and consuming-read contract. Preserve the ability to evaluate full multi-frame results and do not infer duplicate rows from equal values, which can be legitimate query results.

Required regression cases include a healthy empty Full, a healthy 10,000-row multi-frame result with distinct and repeated values, overflow past 10,000, disjoint fragments from two attempts with a matching total, replayed chunks, a missing terminal or chunk, and legacy undeclared status. Exercise ANY, NONE, ALL and both equality and lower-bound COUNT WHERE. Only provable evidence may select a member. Cover REST and MCP after persistence.

The independent source audit and signed findings are retained locally at `/private/tmp/gov-p16-transport`. See P4-SPEC-1 in the packet ledger. This dependency remains open.
