# Resource Ledger: certificate protocols, stage B, round 5 (the post-merge fix round)

Range: `c99d38eb2d..HEAD` (branch `feat/cert-protocols-action`). Supersedes only the entries of `9309-cert-protocols-stage-b.hsvkPv.resource-ledger.md` named below; every entry it does not name is unchanged.

Recorded by: Doomgoose

## Summary

This round adds no fd, HANDLE, SOCKET, `FILE*`, `sqlite3_stmt*`, `sqlite3*`, BCrypt handle, mapped library, temp path, subprocess, plugin thread or OpenSSL object. `read_cert_object` (header-only) wraps the one existing certificate-file read and owns nothing: the caller's buffer is still wiped by the caller. `run_contained` still owns nothing; it now also passes `e.what()` to the log line.

## Table 1: entries corrected

| resource | correction |
|---|---|
| decoded object bytes `parsed.objects[].der` (round 2 summary and objects row) | The round-2 summary says "one hand wipe of a decoded buffer". It is a scope guard: `detail::WipeObjectsOnExit`, installed right after `parse_cert_file` at `protocols_action.hpp:334` (round 2 cites `:330`). |
| the same objects row, window before the guard | Between `parse_cert_file` building the objects and the guard, a `bad_alloc` frees the buffers uncleansed. The window is the twin of the one tracked in #9493; no hand cleanup closes it. |
| X509 object of the resolver's decode | The cite `protocols_action.hpp:330` is `:334` at this head. |
| round 3's "every line under agents/" | Overstated: the round also changed a README. The round changed no ownership under `agents/`. |

## Table 2: tests added

The two cases of `test_certificates_protocols_parsers_tls.cpp` that read the retained allocation observe the wipe of the whole capacity and the installed guard; they own no resource.
