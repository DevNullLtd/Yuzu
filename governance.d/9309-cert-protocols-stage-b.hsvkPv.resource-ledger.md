# Resource Ledger: certificate protocols, stage B, round 2 (the fix round)

Range: `87e4fa91bb..857b4f155c` (branch `feat/cert-protocols-action`), as read at `857b4f155c`. Supersedes the entries of `9309-cert-protocols-stage-b.eRlLra.resource-ledger.md` named below; every entry it does not name is unchanged by the fix round.

Recorded by: Doomgoose

## Summary

The fix round adds no fd, HANDLE, SOCKET, `FILE*`, `sqlite3_stmt*`, `sqlite3*`, BCrypt handle, mapped library, temp path, subprocess or plugin thread. It adds one OpenSSL object on the protocols path (the `X509Ptr` of the resolver's decode, RAII) and one hand wipe of a decoded buffer. Round 1's claim that the range adds no OpenSSL object is withdrawn.

## Table 1: entries restated

| resource | owner type | acquired | released | transfer | failure cleanup |
|---|---|---|---|---|---|
| system store handle and the found certificate context (Windows), restating round 1's first entry | `OpenStore` guard in `agents/core/src/win_cert_store_read.cpp`, sole owner, worker thread only | `CertOpenStore` (read-only, existing-only), `CertFindCertificateInStore` in `find_by_sha1_raw`; the 20-byte SHA-1 is now a worker-local non-const array (`:227`), no `const_cast` | guard destructor on every return | none: the caller gets a copied `CertStoreFind` (status, `open_error`, `find_error`, found, id, over_object_bound); `open_error` is read at `:224` and `find_error` at `:235`, each straight after its call | RAII on every return; a null store returns with `open_error`; a null find returns with `find_error` |
| pre-worker store-name refusal, new | none: no resource is acquired | `read_cert_store_item_by_sha1` checks `valid_cert_store_name` (`win_cert_store_read.cpp:295`) before `run_bounded_read` | n/a | a refused name answers Completed with `open_error` 123 and no slot, no worker, no open | n/a |
| X509 object of the resolver's decode, new (OpenSSL object) | `detail::X509Ptr` (`unique_ptr` with `X509Deleter`, `agents/shared/cert_x509.hpp:102`) inside `decode_x509`, a temporary of one call | `decode_x509(object.der, std::nullopt)` at `protocols_action.hpp:330` | end of that call's full expression | only `walked_as_certificate` is read from the result | RAII, including on a throw |
| decoded object bytes `parsed.objects[].der` of a presented certificate file, new owned secret-bearing buffers (a body framed as a certificate may be key bytes) | the `parsed` value of `parse_cert_file` in `resolve_binding` | built by `parse_cert_file` from the caller's wiped scratch | a `WipeObjectsOnExit` guard installed right after `parse_cert_file`, which wipes every object's `der` (through `wipe()`, spare capacity included) on every way out of the block, then the vector's destructor frees it | none: only `cert_id` (the SHA-256 of a walked object) and a count leave the loop | a throw from `decode_x509` or `object_id` mid-loop wipes every buffer through the guard (finding `g8-sg-2-cleanse-loop-not-exception-safe`, fixed); the decoded second copy inside the scan (`scan.blocks[].der`, a TRUSTED CERTIFICATE `block.der`) is not wiped, the same twin as discover (finding `g8-sg-3-decoded-block-copies-not-wiped`, linked to #9493) |
| certificate file bytes, restating round 1's third entry | `std::string scratch` of `run_protocols_slice`, `detail::WipeOnExit` per read | `make_cert_file_reader` moves the reader's text into the caller buffer | `detail::wipe` zero-fills the whole capacity (`protocols_model.hpp:341-343`: resize to capacity, then a volatile fill), so a failed read's cleared partial and a BOM-erased tail ARE covered | none | RAII wipe on every exit of the read; the stated residual is now only the growth-reallocation blocks the string grew out of and the reader's chunk copies (#9493) |
