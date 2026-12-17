# Resource Ledger: certificate protocols, stage B, round 3 (the recovery round)

Range: `857b4f155c..d4498dcab7` (branch `feat/cert-protocols-action`), as read at `d4498dcab7`. Supersedes nothing: the round-2 ledger (`9309-cert-protocols-stage-b.hsvkPv.resource-ledger.md`) and the round-1 ledger entries it does not name stand as written.

Recorded by: Doomgoose

## Summary

The recovery round adds no fd, HANDLE, SOCKET, `FILE*`, `sqlite3_stmt*`, `sqlite3*`, OpenSSL object, BCrypt handle, allocated C string, mapped library, temp path, subprocess, callback context or thread. Checked by diffing every added and removed line under `agents/` in the range: each is a `//` comment line. The three changed test files add only `std::string` values, a table of string pairs and the in-memory `Fake` boundary; they open no file, process or handle.

## Table 1: entries restated

None.
