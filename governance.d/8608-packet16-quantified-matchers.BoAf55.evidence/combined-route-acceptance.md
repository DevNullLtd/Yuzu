# Packet 1.6 REST and MCP acceptance

The combined validation checkout at `0d7c91f19c972c1f469a2119522d2726af82b26e` exercised the real in-process route handlers and PostgreSQL 16.16 stores on macOS. Two separately linked runs passed both packet 1.6 cases with zero skips. The detailed Catch2 report records 30 successful assertions for “from-echo-query: a row quantifier selects only definite matches” and 64 for “MCP Echo quantified sets select definite members after the fill”, including the packet 1.7 numeric assertions in those cases.

REST created a NONE result set and MCP created ALL and NONE result sets. The tests stored declared empty, missing-column and undeclared legacy Echo responses, materialized the definite members, and read their device IDs through the public handlers. Missing or unproven answers increased the failure count. Both routes also rejected malformed matchers before dispatch.

All nine selected combined cases passed 602 assertions. Other cases cover the capacity and numeric packets. Dispatch used capture callbacks, and the tests invoked the fill directly. The deployed Linux listener, maintenance thread and live endpoint transport need their own verification.

The retained local evidence is in `/Users/nathan/Yuzu/.cache/instructions-ladder/evidence/combined-validation`. The verification note is `mac-routes-0d7c91f19c-verification.md`. Both runnable manifests and the Catch2 reports are retained there. The detailed XML, `mac-routes-reuse-0d7c91f19c.xml`, has SHA-256 `287c4f3a445af2f6c61a60f0038e8a84749b02b69e70a4d83f1af9e9e90f7143`.
