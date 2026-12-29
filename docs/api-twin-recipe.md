# The REST + MCP Twin Recipe

**Status:** recipe (F3 of the API-parity programme, issue #3993). Read this before starting any
of the ~36 twin PRs enumerated by #2146.

## Why this document exists

ADR-1005 Decision 4 and `docs/adr/0031-presentation-core-engine-decomposition.md` migration step
3 require every dashboard capability to be reachable over versioned REST **and** MCP, discoverable
(A2), A4-enveloped, with a securable/operation pair and an audit verb. #2146 measured the gap at
roughly 40-60 missing capabilities — a programme, not a handful of one-off PRs. Without one written
recipe, each of those ~36 PRs re-derives the pattern independently, and the programme's two most
likely failure modes become near-certain instead of avoidable:

1. **JSON-shape drift.** The REST handler and the MCP handler each grow their own row-building
   lambda, and the two quietly diverge over time as one gets a bugfix the other doesn't.
2. **Fail-mode unification.** REST, the HTML dashboard fragment, and MCP have **deliberately
   different** audit-failure postures (below). A twin PR that "cleans this up" by picking one
   posture and applying it everywhere passes every test it writes and breaks a SOC 2 control.

This recipe is written once, from the two best-parity exemplars already in the tree
(`engine-principals`, `access-reviews`, and the `discover_routes.{hpp,cpp}` shared-builder family),
plus the real anti-pattern already on record (`network_routes.cpp`'s duplicated stat-row builders).
Every citation below was checked against `origin/dev` in the course of writing this doc; where a
line number in an earlier research note had drifted, the correction is noted inline.

Related reading: `docs/agentic-first-principle.md` (A1 dashboard parity, A2 discovery, A4 error
envelope), `docs/adr-1005-execution-plan.md`, `docs/mcp-server.md` (the pre-existing, narrower
tool-registration checklist this document supersets), issue #2146 (the sizing/enumeration issue
this recipe programme answers), issue #3991 (F1 — the per-domain conformance ledger a twin PR
updates; see checklist step 10).

---

## Table of contents

1. [The one rule: a shared builder, projected three ways](#1-the-one-rule-a-shared-builder-projected-three-ways)
2. [REST route recipe](#2-rest-route-recipe)
3. [MCP tool recipe](#3-mcp-tool-recipe)
4. [The per-surface audit fail-mode table](#4-the-per-surface-audit-fail-mode-table)
5. [Chokepoints to route through when relevant](#5-chokepoints-to-route-through-when-relevant)
6. [Test recipe](#6-test-recipe)
7. [The full checklist](#7-the-full-checklist)
8. [Worked example: `SoftwareDeployment` MCP twins](#8-worked-example-softwaredeployment-mcp-twins)

---

## 1. The one rule: a shared builder, projected three ways

**REST, MCP, and the HTML dashboard fragment must call the same function to build the response
body's data.** Not "call similar functions." Not "keep them in sync by convention." The *same*
function, in one translation unit, that each surface calls and then serializes/wraps differently.
This is the single highest-leverage rule in this recipe: it turns "did the JSON shapes drift" from
a review question into a compile-time impossibility.

### The exemplar: `discover_routes.{hpp,cpp}`

`server/core/src/discover_routes.hpp` declares six pure builder functions —
`build_permissions_catalog`, `build_instructions_catalog`, `build_routes_catalog`,
`scope_kinds_catalog`, `plugin_docs_catalog`, `build_plugins_catalog` — each taking only the
store/registry it needs and returning a `DiscoveryDoc { std::string json; std::string etag; }`.
`DiscoveryDoc` and the one builder declared outside `discover_routes.hpp`, `build_routes_catalog`,
are declared in `server/core/src/discover_catalog_types.hpp`, which `discover_routes.hpp`
re-includes; the other five stay in `discover_routes.hpp`. The file header states the intent explicitly:

> "The six builder functions (`build_*_catalog`) are pure — no I/O beyond reading the
> store/registry pointer passed in — and are declared here specifically so `mcp_server.cpp` can
> call the SAME functions for the mirrored `discover_*` MCP tools... REST and MCP therefore cannot
> drift from each other by construction."

`docs/agentic-first-principle.md` §A2 makes the same claim in the platform-invariant document:
"Each is mirrored as a **read-only MCP tool**... sharing the SAME builder functions as their REST
siblings — REST and MCP cannot drift from each other by construction."

`DiscoverRoutes` (same header) also demonstrates the REST registration half of this pattern: two
`register_routes` overloads, one taking `httplib::Server&` (production) and one taking
`HttpRouteSink&` (unit-testable, no socket) — see §2 below.

### The anti-pattern: `network_routes.cpp` / `mcp_server.cpp`'s duplicated stat builders

Contrast this with the network-quality surface. `rest_api_v1.cpp:11467` defines a local lambda:

```cpp
auto net_stat_json = [](const std::optional<NetPerfStat>& s) -> std::string { ... };
```

and `mcp_server.cpp:8093` defines **the same lambda body**, under the local name `stat_json`, for
the MCP `get_network_fleet` tool. (The DEX perf family repeats the pattern too:
`rest_api_v1.cpp:10698`'s `perf_stat_json` vs `mcp_server.cpp:7444`'s `stat_json`.) These are not
malicious — they're the natural result of writing the REST handler first, then copy-pasting into
the MCP handler because the two files don't share an obvious common home for a three-line
formatter. But it means a future bugfix to one (say, a NaN-handling fix) has to be remembered and
reapplied to the other by a human, forever. This is the failure mode Rule 1 exists to make
structurally impossible — **a twin PR must not add a second copy of a row-builder lambda.**

*(Correction to prior research: an earlier note cited these as `rest_api_v1.cpp:11468` /
`mcp_server.cpp:8091`; the verified lines against `origin/dev` are `11467` and `8093`. The DEX
`perf_stat_json`/`stat_json` pair is a second, independently-verified instance of the same
anti-pattern, not previously called out.)*

### The rule, stated for a twin PR

- Put the shared builder in a `*_model.cpp`/`*_model.hpp` pair (or, if the capability already has a
  dedicated `*_routes.{hpp,cpp}` module, colocate it there — see `discover_routes.hpp`'s own
  precedent of living beside its route class). It must not `#include` anything REST- or
  MCP-specific (no `httplib.h`, no `mcp_jsonrpc.hpp`) — the whole point is that both call it.
- The builder returns a value type (a `struct`, or a raw JSON string plus whatever
  ETag/pagination metadata the caller needs) — never an `httplib::Response&` or JSON-RPC response
  object. Each surface's thin wrapper does its own enveloping (A4 for REST/MCP errors, `ok_json`/
  `list_json` for REST success, `tool_result(...)` for MCP success).
- If the dashboard fragment renders HTML, its renderer should call the *same* builder for the
  underlying data and then format it as HTML — not re-derive the data. `network_routes.hpp`'s
  `render_network_overview_fragment(const NetPerfSnapshot& snap)` is that shape: it takes the
  already-built snapshot type, not a store handle it re-queries.

---

## 2. REST route recipe

### Where routes register

Two patterns coexist in the tree; either is acceptable for a new twin, but match the existing
convention for the domain you're extending:

- **Centralized**, inline in `server/core/src/rest_api_v1.cpp`'s big `register_routes` function —
  the majority of routes, including all four `software-deployments` handlers used as this
  document's worked example (§8).
- **Self-registering module**, a dedicated `<domain>_routes.{hpp,cpp}` pair with its own
  `RoutesClass` exposing `register_routes(...)`. `network_routes.hpp`/`.cpp`, `dex_routes.cpp`, and
  `discover_routes.hpp`/`.cpp` are this shape.

**Whichever you pick, ship the two-overload pattern** — a production overload taking
`httplib::Server&` and a testable overload taking `HttpRouteSink&`. `network_routes.hpp:74-84`:

```cpp
/// Register the /network routes. The page shell is auth-only static chrome;
/// the data-bearing fragments gate on GuaranteedState:Read.
void register_routes(httplib::Server& svr, AuthFn auth_fn, PermFn perm_fn, AuditFn audit_fn,
                     PerfFn perf_fn = {});

/// HttpRouteSink overload — same registration against the polymorphic seam
/// so the handlers are unit-testable in-process via TestRouteSink (no
/// httplib acceptor; the #438 TSan trap). The httplib::Server& overload
/// wraps + delegates.
void register_routes(HttpRouteSink& sink, AuthFn auth_fn, PermFn perm_fn, AuditFn audit_fn,
                     PerfFn perf_fn = {});
```

The `httplib::Server&` overload is a thin wrapper that constructs an `HttplibRouteSink` and
delegates — never register directly against raw `httplib::Server` in a way that bypasses the sink,
or the route becomes untestable via `TestRouteSink` (§6).

### The A4 envelope helpers

Two headers, split on whether they touch `httplib`:

- `server/core/src/rest_a4_envelope.hpp` — pure builders, no `httplib.h` include, so they're
  testable in isolation: `make_correlation_id()`, `error_json_a4(code, message, cid, ...)` (three
  overloads, the third taking the full `A4ErrorOpts` for `retry_after_ms`/`remediation`/
  `permission`/`approval_id`+`status_url`), and `make_event_envelope(...)` for SSE.
- `server/core/src/rest_a4_envelope_http.hpp` — the `httplib::Response&`-coupled wrappers:
  `ensure_correlation_id(res)` (mints or reuses `X-Correlation-Id`), `a4_denial(res, code, message,
  opts)` (caller sets `res.status`), and `a4_error(res, message, opts)` (derives `code` from the
  already-set `res.status`).

Every new REST error path goes through `detail::a4_error(res, "...")` or `detail::a4_denial(...)`
— never a hand-rolled `{"error": "..."}` body. The legacy bare `error_json()` helper is retired
(#1470; see the comment between `ok_json` and `list_json` in `rest_api_v1.cpp`).

### Success envelopes

`ok_json` and `list_json` in `rest_api_v1.cpp`, both near the top of the file:

```cpp
std::string ok_json(std::string_view data_json) {
    return JObj().raw("data", data_json).raw("meta", R"({"api_version":"v1"})").str();
}

std::string list_json(std::string_view data_json, int64_t total, int64_t start = 0,
                      int64_t page_size = 50) {
    auto pag = JObj().add("total", total).add("start", start).add("page_size", page_size).str();
    return JObj().raw("data", data_json).raw("pagination", pag)
        .raw("meta", R"({"api_version":"v1"})").str();
}
```

Use `ok_json` for a single object/scalar result, `list_json` for anything returning an array with a
total count. Both wrap the shared builder's output (§1) — they never build the `data` payload
themselves.

A checked list reader that caps its page reads one row past the cap and exposes `truncated`;
it never reports the page size as a `total` (see `GET /api/v1/deployments`).

### OpenAPI entry

`openapi_spec()` (in `rest_api_v1.cpp`) is a hand-maintained raw-string literal (split into
several `R"json(...)"` segments to stay under MSVC's ~16 KB per-literal cap — see the C2026 split
comment inside the chain), **not** generated from the live route table.
`docs/agentic-first-principle.md` §A2 flags this explicitly: `GET /api/v1/discover/routes` subsets
this same document and inherits its "can under-report" caveat. Add one
`"/<path>": { "get"/"post": {...} }` entry per route, following the density of an existing entry
in the same tag family — e.g. the `"/network/fleet"` path item for a short read, or the
`"/dex/devices/{id}/app-perf"` one for one that documents its audit/fail-closed posture inline.
Match that density: summary, tag, a description paragraph naming the required permission and any
audit verb, full `parameters`, and every realistic `responses` status (200/400/403/503, plus the
`Sec-Audit-Failed` header block on any audited route — see the `"/network/devices"` path item for
the header-documentation shape).

Three more things the entry must carry, because the served document is read by code generators
and by the `/swagger` page as well as by people:

- **`operationId`.** Every operation has one, unique across the document: the lower-case method,
  then the path (without the `/api/v1` base) in PascalCase, with each path parameter written as
  `By` plus its name. `GET /hardware/{id}` is `getHardwareById`, `POST /hardware/{id}/sync` is
  `postHardwareByIdSync`, `DELETE /upload-grants/{grant_id}` is `deleteUploadGrantsByGrantId`. A
  new operation follows the same rule. One test in `tests/unit/server/test_openapi_spec_completeness.cpp`
  checks presence, shape and uniqueness, in both forms of the document, and pins the whole set:
  `openapi documents: every operation has a unique, well-formed and pinned operationId in both forms`.
- **Group guides.** Prose for a group lives in the guide of the matching top-level `tags` entry
  under `x-yuzu-guide`, not inside an operation. `GET /api/v1/openapi.json` leaves the guides out
  and `?guides=true` includes them; the MCP resource `yuzu://openapi` and the discover tools serve
  only the form without them.
- **Unserved routes.** An operation that is documented but not registered on a running server,
  because the store behind it is not started, carries an `x-yuzu-unavailable` string on the
  operation saying so. The `/swagger` page labels such operations unavailable, and the route
  catalog (`GET /api/v1/discover/routes`, MCP `discover_routes`) repeats the string as an
  `unavailable` field on that row. A route that is registered must not carry it. When a store
  becomes wired in `server.cpp`, remove its markers in the same change:
  `tests/test_unavailable_store_wiring.py` fails if they disagree.

**Checklist for a new operation.** Steps 1 to 5 are checked by the server unit-test binary, so a
step skipped is found only after a full build, and not all at once: a missing `operationId` stops
the id test before it reports the checksum, which appears on the next run. Do all six before the
first build. The document is the template literal, not generated, so nothing below is done for you.

1. **Path item.** Add the entry, and declare its tag in the top-level `tags` list. A registered
   `/api/v1` route with no `paths` entry fails `RestApiV1::register_routes vs openapi_spec_json():
   every registered /api/v1 route has a matching OpenAPI paths entry`, and a tag that is not
   declared fails `openapi documents: every tag an operation uses is declared in the tag list`.
2. **`operationId`.** Give it one by the rule above. It must match `^[a-z][A-Za-z0-9]*$` and be
   unique. The id test stops at the first operation that has none, so it does not get as far as
   the checksum (step 5) until every operation has an id.
3. **Typed success response.** At least one `2xx` response must carry `content`, and a media type
   under it must carry a `schema` (a `$ref` counts). The test `openapi documents: all but two
   operations declare a typed success response` compares the set of operations without one to its
   `kUntyped` list, which holds the two that answer `204` with no body
   (`delete /upload-grants/{grant_id}` and `delete /uploads/{upload_id}`). Add a name to that list
   only for another operation that answers with no body, never to skip the schema. The comparison
   is for equality, so whoever gives a listed operation a body schema removes its name in the same
   change. A schema is checked against its handler only for the routes in the `ResponsePin` table
   in the same file, so write the schema from the handler, and add a row if the shape is easy to
   get wrong.
4. **Served text.** Every string in the document, in both forms, is checked by `openapi documents:
   no text cites an issue, an ADR, a build wave or the review process`. Describe behaviour, not
   where it came from: no `#1234` or `Issue 12`, ADR or SOC 2 references, `§` section marks,
   source file names such as `x.cpp`, `Class::member` or `name()` identifiers, `snake_case_fn`
   helper names, or gate and wave labels. A `summary` is held to a stricter list, which also
   rejects a bare `Gate` or `ADR`. The regular expressions are in that test case.
5. **Checksum.** The same id test as step 2 compares a hash of every `operationId method path`
   to `kOperationIdChecksum`, so adding any operation changes it. Run the test: its failure prints
   `sorted operationId pairs hash to "<hex>"`. Copy the value, quotes included, into
   `kOperationIdChecksum`. It is `content_etag` (FNV-1a 64, `content_etag.hpp`) over the lines
   `<id> <method> <path>`, one per operation with a lower-case method and the path without
   `/api/v1`, sorted by id, each ending in a newline. A rename must also be stated in the
   `operationId` note of `docs/user-manual/upgrading.md` and the changelog fragment, because it
   changes generated clients.
6. **Literal size.** MSVC rejects one string token over 16,380 bytes, and only the Windows leg
   compiles it. `tests/test_openapi_literal_segments.py` (meson `docs` suite, no build, run it with
   `python3 tests/test_openapi_literal_segments.py`) fails any raw-string piece of 15,000 bytes or
   more. When a piece nears that, split it at the end of a line after a comma or closing brace:
   close it with `)json"` and open the next piece with `R"json(` on the following line. A
   clean merge of `dev` into your branch can push a piece over the ceiling without a conflict, so
   run the script again after every merge.

One command checks steps 2, 3, 5 and 6 without a build (step 4, the wording rules, still needs the
C++ tests after a build): `python3 -I tests/test_openapi_operation_authoring.py` (meson `docs`
suite). The C++ cases carry the `[openapi]` tag and are in the `server` suite:
`meson test -C build-linux --suite server`, or run `build-linux/tests/yuzu_server_tests "[openapi]"`
alone. The script reads the served document and the constants out of
`test_openapi_spec_completeness.cpp`, checks the `operationId` shape and uniqueness, the typed
success response, the checksum pin and the segment ceiling in one run, and prints the checksum to
paste into `kOperationIdChecksum`. It does not replace the C++ tests after the build.

**The `ecosystem` tokens.** Three placeholders in the literal are expanded once, on first use, by
`expand_ecosystem_tokens()`: `"@@ECOSYSTEM_ENUM@@"` (the software routes),
`"@@ECOSYSTEM_ENUM_OR_EMPTY@@"` (routes where a present-empty value selects rows with no
ecosystem — the `/crypto` reads) and `@@ECOSYSTEM_LIST@@` (the `ecosystem (a|b|c)` prose). All
three are generated from `kEcosystemFamilies` (`software_catalog_rules.hpp`), so a new route with
an `ecosystem` query parameter uses the token, never a hand-typed array. The enum is written
`"enum": ["@@ECOSYSTEM_ENUM@@"]` (or the `_OR_EMPTY` token): the brackets are the author's, the
quotes belong to the token. Two gates hold that, and they guarantee different things:

- `tests/unit/server/test_openapi_spec_completeness.cpp` sweeps every `ecosystem` parameter in the
  served document (referenced parameters and schemas resolved) and fails one whose enum diverges
  from the table or the table-plus-empty form; the named route pins fix which routes get which
  form. That guarantees the **values**.
- `tests/test_software_vocabulary_consistency.py` fails any `ecosystem` enum in the unexpanded
  literal that is not one of the two tokens. That guarantees the **provenance**, which the served
  document cannot show: an array copied from the table is value-identical once served. The gate
  decodes the literal through `check-api-parity.py`'s lexer and checks, in the decoded document,
  every parameter named `ecosystem` (schema `$ref`s resolved) and every enum-bearing property keyed
  `ecosystem`, so spelling, key order and JSON escapes cannot matter, and a parameter with no enum
  fails too.

The template is `expand_ecosystem_tokens(<literal chain>)`. `scripts/ci/check-api-parity.py` lexes
this source and accepts exactly one wrapper call around the chain: no nested call, second argument
or non-literal. The initializer must then be followed by `return spec;` and the function's closing
`}`, so the document is retained once, never copied into a second static. Comments inside
`openapi_spec()`, between the chunks and before `return spec;`, are `//` line comments; a `/* */`
comment there fails the lexer with a named error rather than being read past.

### `docs/user-manual/rest-api.md` entry

Follow the existing per-route entry shape (e.g. `GET /api/v1/management-groups` at
`docs/user-manual/rest-api.md:334`): an `####` heading with the method+path, one-line summary,
**Permission:** line, and a fenced `json` **Response:** example built from realistic sample data —
not a schema dump. Add the route to the `## Table of Contents` (line 55) in its domain's existing
group, or start a new `###` group if the twin is the first route in a new domain.

---

## 3. MCP tool recipe

### Four tables plus a dispatch branch

Every legacy-path MCP tool touches five things in `server/core/src/mcp_server.cpp`, and all five must
agree or the server refuses to boot. (A tool moved onto the registry declares the first four as one
record instead, though its handler still repeats its own tier/permission pair and must keep it in step
with the record; see "The registry route" below.) (A destructive action-twin also has a sixth thing to decide, in
`mcp_policy.hpp` rather than `mcp_server.cpp` — `requires_approval()`, not boot-enforced; see
below.)

| Table | Line (verified `origin/dev`) | What it holds |
|---|---|---|
| `kTools[]` | 365 | `{name, description, input_schema_json, output_schema_json}` — the served tool |
| `kToolSecurityRows[]` | 1850 | `{name, {securable_type, operation, service_scope}}` — RBAC pair + confinement class |
| `kWriteToolsRaw[]` / `catalogue().writes` | 1750 / 1783 | raw array + derived set of every non-Read tool name (the `--mcp-read-only` guard keys on this) |
| `kToolAnnotation` | 2332 | `{effect (ReadOnly/Additive/Destructive), idempotent, title}` — served `annotations` |
| dispatch branch | wherever the tool's domain cluster lives | `if (tool_name == "...") { ... }` |

*(Correction to prior research: `kToolAnnotation` was cited at "~2338"; the verified line is
`2332`. `kToolSecurityRows[]` and `kTools[]` matched their cited lines, `1850` and `365`, exactly.)*

A served tool with no `kToolSecurityRows` row, a row naming no served tool, a non-Read tool missing
from the write set (`kWriteToolsRaw[]`), a Read tool wrongly present in it, an operation/securable outside the RBAC
catalogue, or a `global_safe` service-scope claim with no backing `kServiceScopeGlobalSafe` entry —
all of these are **boot failures**, not lint warnings. `validate_tool_security_registration`
(`mcp_server.cpp:2153`) collects every such offence into one deterministic, sorted message and
`throw`s `std::runtime_error` (`mcp_server.cpp:2286-2289`) from inside `McpServer::McpServer()`
(the ctor calls it at `mcp_server.cpp:2895`). There is no partial-boot fallback — get any one of the
four tables wrong and the server does not start. Treat that as the safety net it is, not an
obstacle: run the server locally after adding a tool and let it tell you what's missing.

### The registry route (alternative to the four tables)

A tool can instead be declared as one `ToolRecord` in its own file, `server/core/src/mcp_tools_<domain>.cpp`
(`server/core/src/mcp_tool_registry.hpp` defines the record and `ToolCallContext`). The record carries
what the first four rows above and the dispatch branch carry between them: name, description, input and
output schema, `securable` / `operation`, `ServiceScopeClass`, `ToolEffect` / `idempotent` / `title`, and a
`void handle_<name>(const ToolCallContext& ctx)` handler. There is no `kWriteToolsRaw[]` row to add:
write-set membership is derived from `operation != "Read"`. The record drives the generic tier,
approval, C7 and C8 gates, but a `perm_fn`-gated handler repeats its own `tier_allows` / `perm_fn` pair,
so the record is not a single point of truth: keep the two in step. (A confined read gated by
`fleet_read_fn` repeats neither.)

1. **Declare the accessor.** Add `std::span<const ToolRecord> <domain>_tool_records();` to
   `mcp_tool_registry.hpp`.
2. **Write the file.** `server/core/src/mcp_tools_<domain>.cpp` (the name must match
   `mcp_tools_[a-z0-9_]+\.cpp`), copying `mcp_tools_discovery.cpp`: `#include "mcp_tool_registry.hpp"`
   and `<span>`, an anonymous namespace holding the handler(s) and `constexpr ToolRecord kToolRecords[] =
   {...};` (the array name is the same in every domain file, one `    {"name",` line per record,
   positional initialisers, no preprocessor lines inside it), and the accessor returning
   `std::span<const ToolRecord>` over that array. The record name must match `^[a-z][a-z0-9_]*$`.
3. **Write the handler** as `void handle_<exact tool name>(const ToolCallContext& ctx)` in the same
   file; the parameter must be called `ctx`, because that is the shape `check-mcp-retry-hints.py`
   scans. Knownness, C7, C8, tier and approval have already run by the time it is called, **but the
   #2405 input-schema check runs only inside the approval-gated branch**: for a tool that is not
   approval-gated the handler receives `ctx.args` guaranteed to be a JSON object (the central check
   refuses anything else, so it does not test `is_object()`) but otherwise unvalidated, so it must
   validate its own keys, types and ranges (a tool that takes none, like `discover_routes`, has
   nothing to check). A handler gated by `ctx.perm_fn` then makes its own `tier_allows` and
   `ctx.perm_fn` calls; a confined read gated by `ctx.deps->fleet_read_fn` calls neither, because
   that gate is self-sufficient and stacking either is a blocking review defect (`authz_gates.hpp`).
   Either kind builds results with `ctx.tool_result`, errors with `ctx.a4_error` and audit rows with
   `ctx.audit`. Those are `std::function`s, so pass every argument: `-1` for `retry_after_ms` when
   there is none, and when it is not `-1` write the `/*retry_after_ms=*/` comment next to the value,
   because the gate matches that token. `answer_unwired` in `mcp_tool_helpers.hpp` is the shared
   unwired-provider answer: it hardwires a non-retryable `kInternalError` by design (the retry-hint
   gate scans a new or changed `mcp_tool*.hpp` too, as a tripwire for a retryable branch added to a
   helper), so a fault that is transient needs its own `ctx.a4_error` call with a
   hint, and it writes a domain audit row only when you pass one. The handler must complete synchronously and must never
   capture or store `ctx` (it borrows request-frame objects). A handler that returns without
   responding is turned into an A4 internal error (-32603) plus a `failure` audit row, never an
   empty 200.
4. **Register it.** Add the accessor to the initializer list in `registered_tool_records()` in
   `mcp_server.cpp`, and the file to `server/core/meson.build` (alphabetical position).
5. **Add the tool to a family** in `server/core/src/mcp_orientation.cpp`; the "tool families cover
   exactly the tools/list surface" test (staleness tether B, `test_mcp_server.cpp`) fails on a served
   tool that no family names.
6. **Regenerate the ledger block** (the MCP tool count changes): run
   `python3 scripts/ci/check-api-parity.py --render-doc` and splice its output between the BEGIN and END
   markers of `docs/api-parity-ledger.md` (see §7 step 12 for the full ledger procedure).
7. **Check `requires_approval()`.** It lives in `mcp_policy.hpp`, is NOT a `ToolRecord` field and is
   not boot-enforced; at the supervised tier a new non-read pair is ticketed by default, so a twin needs
   an edit only to be exempt (see "A fifth registration point" below).
8. **Complete the twin set.** A registry tool also needs a `kExpectedTwins[]` row (the
   twin-completeness test, `tests/unit/server/test_twin_completeness.cpp`, fails a registry record with
   no row or no ledger `mcp_twin`), and a domain test file `tests/unit/server/test_mcp_tools_<domain>.cpp`
   that names the tool, calls `schema_violation(` on a served body and asserts the audit row
   (string literals do not count as the call and a negative audit assertion such as
   `audit.empty()` does not count as the row; `check-api-parity.py` check 7 reads it and requires the file to be listed in `tests/meson.build`; the
   schema pair and the audit pair are each checked inside one `TEST_CASE`, and the two may sit in
   different cases; a tripwire, not a proof). A brand-new `mcp_tools_<domain>.cpp` also sets
   `MIN_REGISTRY_FILES` (an exact count) in `scripts/ci/check-api-parity.py` and `kRegistryDomainFiles`
   in `tests/unit/server/test_mcp_dispatch_coverage.cpp`, and a new `mcp_tool*.hpp` sets
   `kToolHeaderFiles` there, in the same change. The seam-closure CI gate
   (`scripts/ci/check-seam-closure.py`, "MCP registry lane") additionally include-closure-checks every
   `mcp_tools_*.cpp`, the three shared `mcp_tool*.hpp` headers and the nine store-free `*_types.hpp`
   headers against its store-header patterns, pins the file count (`MCP_REGISTRY_EXPECTED_TU_COUNT`, with
   `EXPECTED_MCP_REGISTRY_TU_COUNT` and `EXPECTED_MCP_REGISTRY_CPPS` in its self-test — and
   `MCP_REGISTRY_HEADERS` / `MCP_REGISTRY_TYPES_HEADERS` for a new shared or types header — which also
   cross-checks the count against `MIN_REGISTRY_FILES` and `kRegistryDomainFiles`), and checks that each
   `<domain>_tool_records()` accessor declared in `mcp_tool_registry.hpp` has its `mcp_tools_<domain>.cpp`.

What rejects a mistake: building the catalogue (first done in the `ServerImpl` constructor, so it
applies under `--mcp-disable` too) throws `std::logic_error` naming the record for a null handler, a
null string field, a name outside the grammar, or an `effect` / `operation` mismatch
(`ToolEffect::ReadOnly` with a non-`Read` operation, or the reverse). The boot validator, `tools/list`,
C7/C8 and test accessors then read the merged `catalogue()`: a registry name that is also a `kTools[]`
entry is a boot failure, as is a served tool with no annotation entry. In CI,
`tests/unit/server/test_mcp_dispatch_coverage.cpp` fails a leftover `tool_name == "..."` branch for a
moved tool and a `mcp_tools_*.cpp` file whose accessor is missing from `registered_tool_records()`, and
both lexical gates named in §7 (`scripts/ci/check-api-parity.py` reads the `kToolRecords[]` slice,
`scripts/ci/check-mcp-retry-hints.py` the `handle_<name>` block) fail closed on a registry file they
cannot scan, and the retry-hints check also fails closed on a missing `handle_<name>` for a new tool
(it runs over tools new in the compared range).

**Limits, stated plainly.** A handler gets no store, registry or agent access. What it can reach is
`ctx.deps`, a `ToolDeps` (`mcp_tool_deps.hpp`) of provider closures: the `fleet_read_fn` gate, the
domain-verb `audit_fn`, the same roster, CI-detail, DEX-score and quarantine-list closures the REST
`HardwareRoutes` receives (one instance wired into both in `server.cpp`), and the `/crypto` closures (five
forwards to the `CryptoApi` instance `CryptoRoutes` serves, `crypto_access_fn`, and `username_fn`, which
re-resolves the caller's username from the request because the registry path carries no session), so a
twin reuses the route's composition instead of re-deriving it from a store. `ctx.deps` is `nullptr` when unwired and each closure
may be empty: a handler checks both and answers an internal error, never an empty result. A tool that
needs a store, `AgentRegistry` or a write-capable callable (other than the audit-row writers `audit_fn` / `audit_as_session_fn` and a closure meeting the criterion in `mcp_tool_deps.hpp`, which admits two shapes and keeps the gate central in both: (i) a pure forward of the REST twin's own `*Api` method, with the handler writing "attempted" before the call and refusing to run without a sink; (ii) a pure forward of the REST twin's shared audit-first apply function, with the audit sink injected per request and the handler refusing to call the closure without one; a write tool that wants REST-parity attribution binds its DOMAIN audit rows through `ToolDeps::session_fn` plus `audit_as_session_fn` (see `writer_identity` in `mcp_tools_dex.cpp`), while the older registry write tools still use the per-row `audit_fn` pattern) still belongs on the legacy path, and a lexical
test fails an `mcp_tools_*.cpp` that includes a `*_store.hpp`, `agent_registry.hpp`, `mcp_server.hpp`,
`auth_db*` or `pg/` header. Tools are compiled in-tree with no runtime or plugin registration, and a fork adding a domain file must edit
`registered_tool_records()` itself. **Served order:** `tools/list` lists the merged legacy and registry
tools in tool-name order (sorted once in `build_catalogue`), so a migration does not move a tool; clients
key by name, and `tools/list` advertises `listChanged:false`. The legacy path above remains valid, and is
the only path for every tool not yet moved (`discover_routes`, in `mcp_tools_discovery.cpp`, was the first;
the seven `/crypto` tools, in `mcp_tools_crypto.cpp`, are the pilot carve of the multi-family
`mcp_server.cpp`); #2422 is not closed by this seam alone.

### Tier vs RBAC — and the lesson already paid for once

`server/core/src/mcp_policy.hpp`'s `tier_allows(mcp_tier, securable_type, operation)` runs
**before** RBAC (readonly / operator / supervised — see the file header comment,
`mcp_policy.hpp:7-14`). The critical property for a twin PR: **`tier_allows` is keyed on the
`(securable_type, operation)` pair, not on the tool or the route.** `auth_routes.cpp`'s
`require_permission`/`require_scoped_permission` consult this exact same function for **every**
transport (REST and MCP alike). That means widening a tool's tier requirement widens every other
route/tool sharing that same securable/operation pair too — REST included.

The file's own "ROUND-3 FINDING" comment (`mcp_policy.hpp:30-73`) is the fully-worked cautionary
tale, worth reading before touching this function: an early attempt admitted
`rotate_api_token`/`confirm_api_token_rotation` at the `operator` tier by adding `if
(securable_type == "ApiToken" && operation == "Write") return true;`. That silently widened
**every** `ApiToken:Write` surface — including `POST /api/v1/tokens` (plain token creation) — to
operator-tier tokens, on both REST and MCP, because the check has no notion of which *tool* is
calling. A second attempt tried a tool-scoped exception at the two call sites instead; that turned
out to be structurally unreachable, because `mcp_server.cpp`'s generic tier gate resolves admission
from the `(securable, operation)` pair for every tool **before** any per-tool handler code runs — a
call-site-local exception never executes.

**The actual fix, and the rule for a twin PR:** mint a **distinct operation string**,
`ApiToken:Rotate`, used only by the two rotation tools' `kToolSecurityRows` entries and the REST
rotate/confirm routes' `perm_fn` calls — never by the plain-create route, which keeps
`ApiToken:Write`. Two different strings cannot be conflated by a shared string-keyed lookup, so the
operator-tier allowance on `Rotate` cannot touch `Write` on any transport, by construction. **If a
twin PR finds that a securable/operation pair it wants to expose at a narrower tier is already used
by something broader, the fix is always a new operation string — never a tool-specific `if` inside
`tier_allows`.**

### A fifth registration point: `requires_approval()`

`tier_allows()` decides *whether* a supervised-tier token may call a tool at all; a separate
function, `requires_approval(mcp_tier, securable_type, operation)` (in `mcp_policy.hpp`), decides
*whether that call must go through the maker-checker approval workflow first* — checked, per its
own doc comment, "AFTER `tier_allows()` returns true." **At the supervised tier it is one rule keyed on the
`(securable_type, operation)` pair: every operation that is not `Read` needs a ticket, unless the pair is
on the closed exempt table `kApprovalExemptPairs` (`AccessReview:Attest` and `Approval:Approve`) or the tool
is on the closed list `kApprovalExemptTools`** (operator tier: `Tag:Delete` only; read
`requires_approval()` in `mcp_policy.hpp` for the current rule, which this paragraph can fall behind). A new
pair is therefore ticketed by default, and an unrecognised operation string is ticketed too (the rule fails
closed); a pair is exempt only through a row added to one of the two closed lists, which is a security
decision recorded where the row is declared. A pair is ticketed at the supervised tier like every non-read pair (see the supervised-rule bullet in
`docs/mcp-server.md`), and the REST mirror applies the same pair rule to a supervised token.

**This means a twin PR for a destructive action-twin must state in the tool description that its
`(securable_type, operation)` pair is ticketed at the supervised tier (the default), or add a row to one of
the two exempt lists with the reason**, not assume it inherits the REST route's own gate. A REST route's MFA step-up (`step_up_fn`) and MCP's
approval workflow are two different mechanisms answering the same "is this consequential enough to
need extra friction" question for two different callers (an interactive human vs. a non-interactive
token); one does not imply the other is wired. If the twin PR adds an exempt row,
say so explicitly and reference the existing rows' rationale style (each carries a short "why" comment,
and the `ApiToken:Rotate` operator-tier allowance in `tier_allows()` is the worked precedent for reasoning
through a tier decision). Treat this as a genuine fifth thing
to check alongside the four tables in §3's checklist — `docs/mcp-server.md:38`'s checklist does
not name it, and neither did the four-table framing this document opened with, which is itself a
correction worth carrying forward from writing this recipe.

When the decision is that ONE tool needs a ticket although its pair does not, or must not have one although its pair does, the
answer is a tool-name list, never a pair-level entry: `AuthRoutes::require_permission` mirrors the pair-keyed rule on every non-MCP
transport, so a pair entry also changes every REST route that shares the pair. `mcp_policy.hpp` has two such closed lists,
`kApprovalExemptTools` and `kApprovalForcedTools` (the latter holds `deploy_guardian_baseline`, whose ticket is waived per call when
every member Guard and, on a redeploy, every dropped previous member is in `audit` mode), both read only through `requires_approval_for_tool()`. Adding a name to either is a
security decision. A tool that needs a ticket also needs a gate that refuses what the operation would refuse anyway before it mints or
spends one (`mcp_baseline_lifecycle_gate.hpp` is the reference), so an approval is not used up by a call the gate refuses.

### Superseding, not duplicating, `docs/mcp-server.md`

`docs/mcp-server.md:38` already carries an "Adding a tool (checklist)" bullet covering the four
tables, the boot-failure behavior, and the `output_schema_json` CI-fatal (non-boot) completeness
gate (`kOutputSchemaExempt`, `test_mcp_server.cpp`'s `tools/list` contract test). That checklist is
correct and should stay — this document does not replace it, it wraps it in the REST + audit +
RBAC + test + docs steps a *twin* additionally needs (§7's full checklist folds it in as steps
5-6).

---

## 4. The per-surface audit fail-mode table

**This is the section most likely to be gotten wrong, and getting it wrong breaks a SOC 2 control
rather than failing a test.** `server/core/src/rest_audit.hpp:28-41` states the postures
explicitly:

> "HTTP routes wrap it with `emit_behavioral_audit`, which sets the `Sec-Audit-Failed: true`
> response header on failure. The caller then picks its posture from the returned bool — HTML
> dashboard fragments that render a lens PROCEED and render (a transient audit hiccup must not
> blank the operator's lens; the header carries the signal), REST JSON integrations FAIL CLOSED
> (503) so a downstream CMDB never records evidence-less PII as audited. A fragment that carries a
> REST route's whole JSON document in a script tag, rather than rendered HTML, takes the REST
> posture: the two viz topology fragments FAIL CLOSED (503, the same envelope as their REST
> routes). MCP wraps the kernel itself (JSON-RPC has no response-header channel) and surfaces the
> gap through its own body field, or, for the tools that take the fail-closed posture (the viz
> topology tools among them), answers a retryable error with no data."

| Surface | On audit-persist failure | Mechanism |
|---|---|---|
| **REST JSON** | Fails closed: `503` + `Sec-Audit-Failed: true` header, body never sent | `emit_behavioral_audit` return value checked; caller returns before reading the store |
| **HTML dashboard fragment** (renders a lens) | Proceeds anyway, renders the data | `emit_behavioral_audit` return value explicitly discarded with `(void)` |
| **Fragment that carries the REST route's whole JSON document** (the two viz topology fragments) | Fails closed like the REST route: `503` + `Sec-Audit-Failed: true`, JSON envelope, no data | `emit_behavioral_audit` return value checked before any body is set (see the exception paragraph below) |
| **MCP** | Proceeds anyway, flags the gap in the body (a behavioural-PII twin may fail closed: see the footnote) | `try_persist_audit` (the lower-level, header-free kernel) return value captured and surfaced as `"audit_persisted": false` in the JSON-RPC result payload |

**A twin PR must implement the posture of each of its own surfaces — never pick one and apply it to
the others.** Concretely: a REST route must check the bool and fail closed; the same data's MCP
twin must, by default, check the bool and add `audit_persisted:false` on failure rather than fail the
whole call (a behavioural-PII twin may fail closed instead: see the footnote beneath this paragraph); and
if a dashboard fragment that renders a lens already exists for the same data, its `(void)`-discard must
not be "fixed" to also fail closed (the two topology fragments, which carry the REST route's whole JSON
document and not rendered HTML, are the stated exception: see the paragraph after the footnote).

**Footnote: behavioural-PII MCP twins may fail closed.** The MCP row above is the default, not a
rule for every tool. A twin whose data is behavioural PII (ADR-0016: serial, system UUID and MAC)
and whose REST route already fails closed may do the same: it withholds the data when either audit
row drops and answers a retryable `kInternalError`, with no `audit_persisted` key.
`get_agent_app_usage`, `get_fleet_topology` and `get_host_topology` (the per-host process, user and connection data), the hardware CI twins (`list_hardware_ci`, `get_hardware_ci`, `list_hardware_ci_records`), `list_device_removals` (the removals feed; device identifiers tied to a decommission event) and `get_device_live` take this
posture (for the two topology tools the gating row is the success row; the cache-invalidate row of `fresh:true` does not gate); `get_device_live`, `get_dex_device_perf_live` and `get_dex_device_procperf_live` take a narrower form of it (only the `requested` row is fail-closed, so no probe is sent without durable evidence, while their generic row stays set-and-proceed and no audit row withholds an answer), and a twin that dispatches a command to a device and stores the result is labelled not read-only and not idempotent (through the closed `kDispatchProbeTools` override) even when its security row is a read. `get_execution_targets` takes the full posture by owner ruling: its page names the
devices an execution targeted, and its REST route fails closed on the same audit row. State the
choice explicitly in the PR, and do not copy it onto a tool whose data is not behavioural PII without
such a ruling.

**Exception: a fragment that carries the REST route's whole JSON document fails closed.** The two topology
fragments, `GET /fragments/viz/fleet/topology` and `GET /fragments/viz/host/{id}/topology`, are not a
rendered lens: each returns the same JSON document as its REST route inside a
`<script type="application/json">` tag, so a reader gets the full data from the fragment alone. They check the `emit_behavioral_audit` bool before any body is set and answer the REST route's
503 A4 envelope (`retry_after_ms`, `Sec-Audit-Failed: true`) with no topology, so a refused fragment
carries nothing a reader could use. A fragment that renders a lens and holds no copy of the REST body
keeps the `(void)`-discard row above.

### The two functions involved

`server/core/src/rest_audit.hpp` layers two functions:

- **`try_persist_audit`** (line 64) — the channel-agnostic kernel. Calls `audit_fn`, catches any
  throw (a `bad_alloc`-class failure is otherwise silent), logs the catch arm, returns the persist
  outcome. Templated on the specific route class's `AuditFn` alias so it binds without depending on
  any one of `RestApiV1::AuditFn` / `DexRoutes::AuditFn` / `mcp::McpServer::AuditFn`. This is what
  MCP calls directly, since it has no response-header channel to layer on top.
- **`emit_behavioral_audit`** (line 138) — the HTTP-specific wrapper: calls `try_persist_audit`,
  then sets `Sec-Audit-Failed: true` on `res` if it failed (idempotently — see the header-multimap
  comment at lines 144-149, since `httplib::Response::set_header` **appends**, not replaces). Marked
  `[[nodiscard]]` specifically so a REST route can't silently drop the bool and serve PII after a
  known audit-persist failure (line 133-136) — a fragment's legitimate `(void)`-discard is the one
  place that's meant to ignore it, and it does so explicitly.

A null/empty `audit_fn` (audit-off deployments) is **not** a persistence failure — both functions
return `true` and set no header in that case (line 38-41). Don't conflate "audit disabled" with
"audit failed."

### Worked example (real code, both halves you can copy)

**REST fail-closed**, `server/core/src/rest_api_v1.cpp:10253-10265` (`GET
/api/v1/dex/devices/{id}/app-perf`, verb `dex.device.app_perf.view`):

```cpp
if (!detail::emit_behavioral_audit(audit_fn, req, res, "dex.device.app_perf.view",
                                   "success", "Agent", agent_id,
                                   "REST per-device app-perf drill cid=" + cid)) {
    res.status = 503;
    res.set_content(
        detail::error_json_a4(503, "audit subsystem unavailable; refusing to serve "
                                   "device data without durable evidence",
                              cid, 5000, "retry the request"),
        "application/json");
    return;
}
```

**Fragment set-and-proceed**, `server/core/src/dex_routes.cpp:3462-3465` (`GET
/fragments/dex/device/app-perf`, same verb, same underlying data):

```cpp
(void)detail::emit_behavioral_audit(
    audit_fn_, req, res, "dex.device.app_perf.view", "success", "Agent", id,
    "device app-perf-over-time drill (B1 retained)");
const auto rows = app_perf_providers_.device(id);
// ... renders `rows` regardless of the audit outcome; the header alone carries the signal.
```

**MCP `audit_persisted:false`**, `server/core/src/mcp_server.cpp:8026-8051`
(`compare_app_perf_versions`, verb `dex.app_perf.compare`):

```cpp
// Set-and-proceed: capture the persist bool and surface `audit_persisted:false` in
// the body (MCP has no Sec-Audit-Failed header channel — the documented MCP posture).
const bool audit_ok = mcp_audit("success", "group=" + audit_token(group) + " app=" + ...);
JObj payload_obj;
payload_obj.add("app", app) /* ... */;
if (!audit_ok)
    payload_obj.add("audit_persisted", false);
```

**Honesty note on this example** — these three snippets are real, current code and correctly
demonstrate each posture. *(Correction, #4035:* the per-device drill's MCP gap this paragraph
originally described is now closed — `get_dex_device_app_perf` (`mcp_server.cpp`) is the MCP twin,
calling the shared `dex_device_app_perf_json` builder (`dex_read_model.hpp`) the REST route also
calls, per Rule 1. `dex.device.app_perf.view` is now a genuine REST+fragment+MCP triplet, one of the
first in the tree — but `compare_app_perf_versions` is still a *different*, fleet/cohort-scoped route
in the same DEX app-perf family, not a fourth surface of the same capability; see the correction
below about which posture it actually demonstrates.) A codebase-wide search for one *single* route
with a genuine REST+fragment+MCP triplet otherwise turned up none as clean as this recipe would
like; the `network`/`fleet`/`devices` and `engine-principals`/`access-reviews` families come closest
to full REST+MCP parity but predate the fragment layer or don't have one.

Also worth knowing: for MCP, the generic per-tool audit wrapper `mcp_audit` (`mcp_server.cpp:3959`)
stamps the audit action as `"mcp." + tool_name` by default; several tools call `try_persist_audit`
directly with the REST-side domain verb instead, so the audit trail reads the same regardless of
transport — `get_dex_signal_detail` and #4035's `get_dex_device_score`/`get_dex_device_app_perf` are
real examples of this. **Prefer the domain verb over the generic `mcp.<tool_name>` action** when a
REST twin with an established verb already exists — that keeps the audit log queryable by capability
rather than by transport. *(Correction, #4035: `compare_app_perf_versions` — cited above as an
example of this — does NOT actually do it. Re-reading its handler in full: the only audit call is
the generic `mcp_audit("success", ...)`, which persists `action="mcp.compare_app_perf_versions"`, not
the domain verb `dex.app_perf.compare` this paragraph claimed. Its DENIAL path
(`deny_fleet_wide_service_scoped`) does correctly use the domain verb, and
`docs/user-manual/rest-api.md`'s own MCP tool table already documents the success-path discrepancy
correctly — this recipe doc was the one that had it wrong. Treat `get_dex_signal_detail` as this
rule's verified worked example instead.)*

### One more asymmetry: read vs. mutate

The three-posture table above is written for **reads**. A **mutating** route (§8's action-twin) has
already committed its side effect by the time the audit call runs — you cannot "fail closed" after
the fact without either double-executing or leaving the system in an inconsistent state. The
`software_deployment.start`/`.rollback`/`.cancel` sites (`rest_api_v1.cpp:9041-9130`, and see the
comment at `:8965-8969`) show the resulting pattern: the store call runs first, `try_persist_audit`
runs second, and a failure only sets `Sec-Audit-Failed: true` — the mutation's success response
still ships. **Don't try to make a mutating twin "fail closed" on audit failure AFTER the side
effect has run** the way a read can; set the header (REST), surface `audit_persisted:false` (MCP),
and ship the result either way. A REST route may also add `data.audit_persisted:false` beside the
header, as the Guardian rule create, update and delete do and as the MCP twin does.

Some mutations deliberately audit **first** instead, where an owner or review decision chose it:
they write an `attempted` row before the store call and refuse if it cannot be stored, then write
the outcome row once the store answers. `PUT /api/config/{key}`, the plugin-config/secret/kill-switch
tools and upload-grant revoke (#6169) work this way. That needs the target id before the store call,
so a create whose id the store generates (`mint_upload_grant`) cannot. It is a per-surface decision,
not the default for every update by id. The refusal shapes are not yet uniform: REST answers `503`;
MCP `revoke_upload_grant` answers a retryable `kInternalError` with `retry_after_ms`, while the MCP
plugin-config tools still answer `503` with no hint (#6178).

The removals feed epoch bump (`POST /api/v1/inventory/removals/epoch-bump` and `bump_device_removals_epoch`)
audits first too, and its outcome row follows the rule above even though the mutation is NOT idempotent:
the epoch it replaces is read before the `attempted` row (a failed read is a `503` and no row; that read feeds only the `attempted` and `failure` rows, the `success` row and the result take the value read inside the bump transaction), an
`attempted` row that cannot be stored refuses the bump (REST `503` with `Sec-Audit-Failed`, MCP an error
carrying `audit_persisted:false`), and an outcome row that cannot be stored after the bump took effect
answers `200` / a success result with `audit_persisted:false`, never a `503` that would invite a repeat.
It is a legacy-path MCP tool (the registry record cannot reach `AuthDB` or `RbacStore`, which the
administrator predicate needs), and its `ToolDeps` closure is shape (i) of `mcp_tool_deps.hpp`.

---

## 5. Chokepoints to route through when relevant

Not every twin needs all five. Route through the ones that apply to your capability's shape.

**`authorize_list_read`** (`server/core/src/rbac_store.hpp:340`, impl `rbac_store.cpp:2531`) — the
ADR-0017 admit-then-filter chokepoint for any per-agent **list** read. A bare `require_permission`
is inert against management-group confinement: a global-permission holder sees the whole fleet
regardless of scope. Don't call `authorize_list_read` directly in a new route, though —
`AuthRoutes::require_fleet_read` (`server/core/src/authz_gates.hpp`/`.cpp:14`) is the composed,
self-sufficient gate a route should call instead; it decides the management-group axis on top of
`authorize_list_read` and must **replace** a `require_permission` call on the route it migrates
onto, never be paired with one (see the "SELF-SUFFICIENT" doc comment in `authz_gates.hpp`). The
real, already-migrated example: `GET /api/v1/inventory/software` and its MCP twin
`query_installed_software` both moved onto `require_fleet_read` together (`authz_gates.hpp:35-38`)
— a genuine same-capability, same-gate REST+MCP pair to model a new list-twin's authorization on.

**`deny_fleet_wide_service_scoped`** — a lambda, not a shared function (each transport defines its
own copy: `rest_api_v1.cpp:1541`, `mcp_server.cpp:4222`), because `require_permission`'s
service-scoped-token branch checks only the `ITServiceOwner` **role**, never the token's own
service-tag scope. For any fleet-wide read that names an `agent_id` with no single agent to confine
a service-scoped token's own tag against, call this **before** the permission check (it audits the
denial and writes the 403 itself, returning `true` when the caller must return immediately). Both
implementations carry the same rationale comment inline — read whichever transport you're touching
before wiring a new fleet-wide list route.

**`check_targeting_shape` + `classify_dispatch_arm`** (`server/core/src/dispatch_target_shape.hpp`)
— for any **dispatch** route (something that sends a command to agents), not every list/read route.
`check_targeting_shape` (line 237) validates the parsed request body's targeting shape before
`classify_dispatch_arm` (line 308) decides which of `agent_ids` vs. `scope` wins (an explicit
`agent_ids` list always beats a broadcast request) — omitted targeting means the whole fleet
(`kBroadcastScope`, `"__all__"`, line 82), and a targeting expression that resolves to nothing is an
error, never silently inferred as "everyone" or "no one." A twin PR adding a new dispatch surface
must call `check_targeting_shape` on the **parsed JSON body**, never on the output of a helper that
collapses "omitted," "empty," and "malformed" into the same `{}` — that collapse is exactly the
#2500/#2492 defect class this header exists to prevent.

**`on_behalf_guard.hpp`** — reserved on-behalf-of header/field names, rejected outright (not
ignored) at the pre-routing chokepoint shared by REST and MCP (same httplib instance) and by the
gRPC interceptor. This is background context for a twin PR, not usually something it touches
directly: no delegation mechanism exists yet (ADR-1005 Phase 5), so there is nothing for a new
route to opt into. Just don't invent a header that happens to collide with a reserved name.

**`StreamBudget`** (`server/core/src/stream_budget.hpp`) — the one shared admission budget for
every held-open SSE response on the httplib worker pool (MCP's `GET /mcp/v1/`, `/api/v1/events`,
the dashboard SSE drawer, legacy `/events`). Only relevant if your twin involves SSE or any other
held-open streaming response. If it does: lease from the existing `StreamBudget` instance, never a
parallel counter — httplib is thread-per-connection, so an unleased stream silently pins a worker
nobody is counting against the shared cap.

### Preconditions on writes

A twin whose write can lose to a concurrent write carries a version precondition. The Guardian
Baseline `PUT` and `update_guardian_baseline` are the reference (`guardian_baseline_ops.hpp`).

- **A stale precondition is `412`, never `409`.** `409` stays for name and state conflicts (a name
  already taken). A missing precondition that the route requires is `428`. Both use the A4
  envelope, and neither carries `retry_after_ms`: repeating the request as sent cannot succeed.
  The older DEX score-policy and instruction routes answer `409` for a stale token (and `428` when
  the header is missing); they predate this rule and are not changed here, so a client of both
  families handles the two codes.
- **When a write replaces a whole set (a member list), the precondition is REQUIRED**, an empty
  replacement included. Otherwise a caller that never read the set silently replaces what another
  client changed, and a required precondition cannot be added after release without breaking
  callers. For a write that touches only scalar fields it is optional, and the doc says that the last
  write wins when it is omitted. A create has no precondition and ignores the header.
- **The token is the row's `updated_at`**, advanced by at least one second on every write (so it is
  monotonic and can run slightly ahead of the wall clock), returned as the `ETag` header and in the
  response and read bodies. Treat the `ETag` as opaque: it comes from a read after the commit, so it
  can describe a later version than the write that returned it. The compare runs inside the SQL of
  the first write, not as a read followed by a compare.
- **MCP carries it as the string `if_match`.** A stale or missing value is `-32602`, so a caller
  tells it from a name conflict only by the message; there is no machine-readable reason code.
- **One shared operation** decides the precondition for REST, MCP and the dashboard, and a refusal
  made before the `attempted` audit row writes one `denied` closing row (`precondition failed`,
  `precondition required`) and spends no `attempted` row.
- **An optional precondition still compares.** The Baseline deploy and delete accept `If-Match` as optional, and
  without it they compare the token of the row they read themselves, inside the write, so a change made after that read is refused
  (`412`, MCP `-32602`) and nothing is written. The token covers only the row it is the version of: it does not move when a related
  row (a Guard) changes, so a doc says what it does not cover instead of implying it does.

---

## 6. Test recipe

### REST: `TestRouteSink`

`tests/unit/server/test_route_sink.hpp` is an in-process `HttpRouteSink` implementation that
exercises a route owner's `register_routes(HttpRouteSink&, ...)` overload with no socket, no
acceptor thread (the #438 TSan trap a live `httplib::Server` hit). Its header comment names what it
does and does **not** model (no percent-decoding, no multipart/chunked, none of the pre/post-routing
pipeline — so a gate that moves into pre-routing leaves every sink test green while the actual
protection is gone). Two invariants specific to fixture authors, both load-bearing:

1. **Declare the sink after the route owner it registers.** Handlers capture the owner's `this`;
   declaring the sink first and the owner second means the owner is destroyed while the captured
   handlers are still notionally reachable.
2. **Pass the content-type explicitly on a form-body POST.** `Post(path, body)` defaults to
   `application/json`, which does **not** populate `req.params` — a handler reading
   `req.has_param(...)` is then exercised through whatever fallback it has, not its production
   branch (the #1786 false-green, re-armable by omitting the content-type argument again).

### MCP: `mcp_server_testonly.hpp` + `test_operator_surface_twins.cpp`

`server/core/src/mcp_server_testonly.hpp` exposes copies of the TU-private tables so a separate test
TU can assert against them without duplicating the maps: `tool_security_rows_for_test()`,
`tool_annotation_names_for_test()`, `write_tool_names_for_test()`, `tool_names_for_test()`, plus
wrappers running the real C8 dispatch classifier/validator over synthetic tables.

The `kExpectedTwins[]` array in `tests/unit/server/test_expected_twins.hpp` (shared by
`test_operator_surface_twins.cpp` and `test_twin_completeness.cpp`) is the pattern to extend:

```cpp
constexpr TwinRow kExpectedTwins[] = {
    {"get_plugin_config", "PluginConfig", "Read", true},
    {"list_plugin_config", "PluginConfig", "Read", true},
    {"set_plugin_config", "PluginConfig", "Write", false},
    // ...
};
```

Each row is checked against the served `catalogue().security` / `.writes` / annotation / schema data
by three `TEST_CASE`s beneath it (lines 433, 447, 462) — securable/operation parity, write-tool
classification, and the full A5 annotation+schema contract. **Add one row per new tool your twin PR
ships.**

### MCP round-trip test

Beyond the `kExpectedTwins` table-parity check (which proves registration is internally
consistent), add or extend a `test_mcp_server.cpp`-style test that actually dispatches the new tool
through the JSON-RPC surface (a synthetic `tools/call` request) and asserts on the response shape —
the table check proves the tool is *registered* correctly, not that its *handler* does the right
thing.

---

## 7. The full checklist

Work through these in order. Steps marked "(if applicable)" depend on your capability's shape —
see §5 for which chokepoints apply.

1. **Shared builder function.** Write the pure `to_json`-shaped builder (§1) that both REST and MCP
   will call. No `httplib.h`, no MCP-specific includes.
2. **REST handler + A4 envelope.** Register via the two-overload `HttpRouteSink`/`httplib::Server`
   pattern (§2). Success via `ok_json`/`list_json`; every error via `detail::a4_error`/`a4_denial`.
3. **Chokepoints** (if applicable): `authorize_list_read`/`require_fleet_read` for a per-agent list,
   `deny_fleet_wide_service_scoped` before the permission check on a fleet-wide identity-linked
   list, `check_targeting_shape`+`classify_dispatch_arm` for a dispatch route (§5).
4. **RBAC securable/operation.** Check whether the pair already exists in the seed arrays
   (`server/core/src/rbac_store.cpp`'s `seed_defaults()`, the `types` array starting at line 559 and
   the `ops`/`roles`/`grant(...)` calls following it from line 532 onward — *correction: an earlier
   note cited "roughly lines 291-369," which is actually the Postgres migration DDL; the live seed
   function is `seed_defaults()`, starting at line 532*). If new, add the securable to `types[]`,
   grant it to the roles that need it via the `grant(role, securable, operation)` calls further
   down, and add a line to `docs/auth-architecture.md`'s RBAC section (the routed-concern doc for
   this area) — `docs/authz-model.md` (ADR-0033 §2's dispatch-visibility model) is a narrower,
   separate document and not the general permission reference.
5. **OpenAPI entry.** One `"/<path>"` object per route in `openapi_spec()` (`rest_api_v1.cpp`),
   matching an existing entry's density in the same tag family (§2). An `ecosystem` parameter's
   enum is `["@@ECOSYSTEM_ENUM@@"]` (§2, OpenAPI entry).
6. **MCP registration.** `kTools[]`, `kToolSecurityRows[]`, `kWriteToolsRaw[]` (if non-Read),
   `kToolAnnotation`, plus the `if (tool_name == "...")` dispatch branch (§3), all boot-enforced; or
   one `ToolRecord` (§3, "The registry route", which also lists the header declaration, the
   `registered_tool_records()` entry, the orientation family, the ledger block and the completeness
   inputs). Two lexical CI
   gates read the result: `scripts/ci/check-api-parity.py` (the tool name set, from `kTools[]` and
   every `kToolRecords[]` slice; its check 6, gate parity, also compares the REST route's first gate
   call with the tool's `"Securable", "Operation"` pair and confinement class for every ledger row that
   names both twins (a call to a helper on the closed, size-pinned `_FIXED_PAIR_GATES` list, today
   `admit_approval_read` (#4654, owner ruling 2026-12-13) and `refuse_owner_request` (#4654, owner ruling
   2026-12-14), carries no pair literal and is read as the gate
   the helper's own body makes, checked against that body, and also as a further gate the twin must match
   by calling the same helper; `refuse_owner_request` only refuses, so on its own it does not count as a
   route's gate), so a twin whose gate differs from its REST route fails unless the pair is
   listed with a reason in `GATE_PARITY_KNOWN_MISMATCHES`; a REST handler that refuses a service-scoped
   token before its gate reads as `refused`, an MCP handler whose own fleet read confines is read as
   confining, and every further REST gate call must agree or be matched, one to one, by a gate call the MCP
   handler makes, and in the other direction a gate call in a derived MCP handler for a pair other than
   the tool's declared one is a finding too (for rows with a REST object twin; an MCP-only tool or a
   handler that shares a dispatch branch is not held to it); a route whose gate the script cannot read
   fails closed unless it is in `GATE_PARITY_NO_GATE_ALLOWED`; that table and `GATE_PARITY_KNOWN_MISMATCHES` are each pinned to an exact size, `GATE_PARITY_NO_GATE_MAX` and `GATE_PARITY_KNOWN_MISMATCHES_MAX`: a pin is lowered in the change that retires an entry and raised only under a ruling recorded in ADR-1005) and `scripts/ci/check-mcp-retry-hints.py` (a new tool's handler
   block, and a new or changed `mcp_tool*.hpp`: a store/query-fault branch needs a retry hint or a
   `// retry-hint-exempt:` comment).
   For a destructive action-twin, also check `requires_approval()` (§3's "fifth registration
   point"): a new non-read pair is ticketed at the supervised tier by default, and only an exemption needs
   an edit, which is **not** boot-enforced. Run the server locally after wiring the four tables — `validate_tool_security_registration`
   will refuse to boot on any mismatch, which is the fastest way to find a missed table. A tool
   with an `ecosystem` enum writes the token, not an array, and joins the closed lists in
   `test_mcp_server.cpp` (`docs/mcp-server.md`, "Adding a tool (checklist)").
7. **Audit verb.** Pick (or reuse, if a REST/fragment twin already has one) a `noun.verb` action
   string per `docs/observability-conventions.md`'s audit envelope shape. Apply the correct posture
   per surface (§4) — fail-closed REST, set-and-proceed fragment (fail-closed when the fragment carries the
   REST route's whole JSON document), `audit_persisted:false` MCP (a behavioural-PII
   twin may fail closed), with the read-vs-mutate distinction from §4's closing note.
8. **`kExpectedTwins[]` test row.** Add one row per new tool (legacy or registry) to the shared table in
   `tests/unit/server/test_expected_twins.hpp` (§6); the twin-completeness test fails a registry tool
   that has no row or no ledger `mcp_twin`.
9. **Tests.** A `TestRouteSink` fixture for the REST handler (mind the two gotchas, §6) and an MCP
   round-trip test dispatching the new tool through the JSON-RPC surface.
10. **Docs.** `docs/user-manual/rest-api.md` entry (§2) + `docs/mcp-server.md` entry (following its
    own "Adding a tool" checklist, §3).
11. **Changelog fragment.** One file, `changelog.d/<PR#>-<slug>.added.md`, per
    `changelog.d/README.md`'s format — never a direct `CHANGELOG.md` edit.
12. **F1 ledger row flip.** The parity ledger (`docs/api-parity-ledger.md` plus the per-domain
    files at `scripts/ci/api-parity/<domain>.json`, gated by `scripts/ci/check-api-parity.py`) has
    one row per capability with a `status` of `twinned` (BOTH a REST v1 and an MCP twin; the
    `mcp_twin` may be `resource:<uri>` for a fixed `kResources[]` entry) / `twinned-rest-only` (for
    a NEW one, name the tracker for the missing side in an issue or an ADR-1005 entry) /
    `twinned-mcp-only` / `planned:#N` / `composed-of:<ids>` /
    `exception:#<issue> revisit:<YYYY-MM-DD> <reason>` / `retire`. A twin PR's last step is
    flipping its row to `twinned`, then lowering the baselines in the script to the values the
    checker prints: `BASELINE_UNTWINNED` always, `BASELINE_GENERIC_PLANNED` only if the flipped
    row was exactly `planned:#2146` (a row with a specific `planned:#N` lowers only
    `BASELINE_UNTWINNED`). Twinning or retiring a grandfathered (free-form) exception row removes
    its id from `GRANDFATHERED_LEGACY_EXCEPTIONS` and lowers `GRANDFATHERED_MAX`; converting one to
    the strict shape does the same. A new exception needs a recorded ruling named in ADR-1005, and every strict
    exception row needs its entry in `STRICT_EXCEPTION_PINS` (capability id -> issue, revisit date):
    adding, re-dating, relabelling, twinning or retiring one edits that table in the same change,
    and re-confirming a date edits the pin, the JSON row and the ADR date together.
    Re-tagging a `planned:#2146` row as a strict exception lowers `BASELINE_GENERIC_PLANNED` and
    leaves `BASELINE_UNTWINNED` unchanged; a NEW exception row (a new route) raises
    `BASELINE_UNTWINNED`.
    If the gate reports a preprocessor line in `kTools[]` or `kResources[]`, the scan does not model
    conditional compilation there: teach it that directive, or move the line out of the array (a line
    inside a raw-string schema that begins with `#` or `%:` is refused too, and so is one that
    follows a `*/`). A revisit-date notice also appears on the run's summary page when one is near.
    These scans are a text pre-check, not a C++ parser: an entry wrapped in a block comment inside
    `kTools[]` would still count as a tool, so confirm a new twin's tool or resource is really
    registered (`tools/list` or `resources/list` on a built server) when you add the ledger row.
    `kResources[]` is also scanned without recognising char literals (none occurs there today).
    A compiled Catch2 test, `tests/unit/server/test_api_parity_ledger_catalogue.cpp` (tag `[mcp][parity]`),
    closes the block-comment limit for ledger-claimed names: it checks every non-null `mcp_twin` against
    the compiled tool names and `kResources[]` URIs, where a commented-out entry does not exist. It runs in
    the unit suite, not in the merge-gating preflight, so the preflight scan still counts a commented-out
    tool and still refuses a `#`-leading line inside a raw-string schema (the test does not lift that
    refusal). The test is also stricter than the preflight on at least two points: it checks a claim on
    a row of any status (the preflight checks only `twinned*` rows), and it counts an empty-string claim
    on every row (the preflight treats it as no twin: it skips it on a non-twinned row, errors on
    `twinned` and `twinned-mcp-only`, and accepts it on `twinned-rest-only`). A `retire` or `exception`
    row that still names a removed tool must therefore null its `mcp_twin`. The test requires exactly
    `kLedgerFiles` ledger files (a constant in the test file, repeated in `test_twin_completeness.cpp`):
    when a domain is added to or removed from `DOMAINS`, move both constants with it (a new domain's
    file may start as `[]`). The test checks
    that each claimed name is in the compiled catalogue, which `tools/list` and `resources/list` return in
    full; the `--mcp-*` runtime gates act at call time. It is not evidence of handler, behaviour or
    authorization parity, and it does not check that a dispatch branch exists. It is the
    compiled-catalogue check for the block-comment limit.
    Then regenerate the doc block: run `python3 scripts/ci/check-api-parity.py --render-doc` and
    replace the region from the BEGIN line through the END line inclusive, in
    `docs/api-parity-ledger.md`, with its output. A PR that edits a `BASELINE_*` constant (raise or
    lower, `BASELINE_GENERIC_PLANNED` included) or the `GRANDFATHERED_MAX` / set-size pair should be
    rebased immediately before merge: two PRs that each change the same baseline by the same
    amount merge cleanly yet fail the ratchet on the merged tree, and two PRs that each remove a
    different grandfathered id and lower the max merge clean and leave the set one id smaller than
    the max. The fix is to set the constants to the values the checker prints, then re-run
    `--render-doc` and splice the block again. A route rename changes its derived
    `capability_id`: rename the id in the JSON (a grandfathered row that is renamed must be
    converted to the strict shape (and gain its `STRICT_EXCEPTION_PINS` entry), unless the set is
    edited, which is review-only, since the set is keyed by id; a renamed strict exception row
    needs its pin key renamed). `--render-doc` and `--baseline-inventory` exit 1 over a malformed
    ledger instead of printing counts; fix the ledger first. Pins are keyed, so two PRs that add
    different pins merge correctly (a textual conflict on adjacent lines is resolved by keeping
    both); the same-delta race above concerns the baseline and maximum constants only.
    Flipping a converted #520 row to twinned also needs the MCP tier decision amended
    (`mcp_policy.hpp` `tier_allows`, the ADR-1005 #4028 entry and the `docs/mcp-server.md` bullet
    "Server administration surfaces stay REST-only (#520)"), which the gate does not check.

---

## 8. Worked example: `SoftwareDeployment` MCP twins

### Why this domain

The recipe asks for a real, small, self-contained gap — not a hypothetical. `SoftwareDeployment` is
a clean fit: it already has a complete, small REST surface (5 routes, all inline in
`rest_api_v1.cpp`) with a fully-seeded RBAC pair (`SoftwareDeployment:Read`/`:Execute`, already
granted to `Operator` — `rbac_store.cpp:711-712`), but **zero** MCP presence — verified by grepping
`mcp_server.cpp` for `SoftwareDeployment`/`sw_deploy`; the only hit is the securable's own
name appearing in an unrelated RBAC-catalogue validation array (`mcp_server.cpp:2127`), not a tool.

This also happens to demonstrate both halves the acceptance criteria ask for from one small domain:
`GET /api/v1/software-deployments` (a **read-twin**) and `POST
/api/v1/software-deployments/{id}/start` (an **action-twin**, complete with an MFA step-up gate
that the MCP twin has to reason about explicitly — a live, non-hypothetical instance of the "MCP
has no interactive step-up" question raised in §3).

*(This section is a worked walkthrough for this recipe document, not a claim that the PR below has
been implemented — no source files change as part of #3993, which is docs-only.)*

### The existing REST surface (read for context)

```cpp
// rest_api_v1.cpp:8972 — list, gated SoftwareDeployment:Read
sink.Get("/api/v1/software-deployments", [perm_fn, sw_deploy_store](...) {
    if (!perm_fn(req, res, "SoftwareDeployment", "Read")) return;
    auto status = req.has_param("status") ? req.get_param_value("status") : std::string{};
    auto deps = sw_deploy_store->list_deployments(status);
    if (!deps) { /* a4_error, sw_deploy_error_status(deps.error()) */ }
    JArr arr;
    for (const auto& d : *deps)
        arr.add(JObj().add("id", d.id).add("package_id", d.package_id).add("status", d.status)
                    .add("created_by", d.created_by).add("created_at", d.created_at)
                    /* started_at, completed_at, agents_targeted/success/failure */);
    res.set_content(list_json(arr.str(), static_cast<int64_t>(deps->size())), "application/json");
});

// rest_api_v1.cpp:9042 — start, gated SoftwareDeployment:Execute + MFA step-up
sink.Post(R"(/api/v1/software-deployments/([a-f0-9]+)/start)", [...](...) {
    auto session = auth_fn(req, res); if (!session) return;
    if (!perm_fn(req, res, "SoftwareDeployment", "Execute")) return;
    if (step_up_fn && !step_up_fn(req, res, *session, "POST .../start")) return;
    auto result = sw_deploy_store->start_deployment(req.matches[1].str());
    if (result) {
        if (!detail::try_persist_audit(audit_fn, req, "software_deployment.start", "success",
                                       "SoftwareDeployment", id, ""))
            res.set_header("Sec-Audit-Failed", "true");
        res.set_content(ok_json(JObj().add("started", true).str()), "application/json");
    } else { /* a4_error */ }
});
```

Note the row-building loop in the list handler is inline, not factored into a named function yet
(this predates the twin PR) — step 1 below fixes that as part of adding the twin, per Rule 1.

### Step-by-step against the checklist

**1. Shared builder.** Factor the list handler's row-building loop into a pure function, e.g. in a
new `software_deployment_model.{hpp,cpp}` (or colocated in `software_deployment_store.hpp` beside
the `SoftwareDeployment` struct, whichever the reviewer prefers for this domain's size):

```cpp
// software_deployment_model.hpp
std::string software_deployment_row_json(const SoftwareDeployment& d) {
    return JObj().add("id", d.id).add("package_id", d.package_id).add("status", d.status)
        .add("created_by", d.created_by).add("created_at", d.created_at)
        .add("started_at", d.started_at).add("completed_at", d.completed_at)
        .add("agents_targeted", static_cast<int64_t>(d.agents_targeted))
        .add("agents_success", static_cast<int64_t>(d.agents_success))
        .add("agents_failure", static_cast<int64_t>(d.agents_failure)).str();
}
```

Update the existing REST handler to call it (a small, low-risk refactor bundled into the twin PR —
this is exactly the kind of pre-existing duplication-in-waiting Rule 1 exists to close off before a
second caller appears).

**2. REST handler.** Already exists (`list_deployments`/`start_deployment`); no new REST route
needed for this example. (A from-scratch twin PR would write this step against §2.)

**3. Chokepoints.** Not a per-agent list (it's per-deployment, not per-agent) and not a dispatch
route in the `dispatch_target_shape.hpp` sense (deployments target a `scope_expression`, resolved
inside `SoftwareDeploymentStore`, not through the shared dispatch chokepoint) — no chokepoint
applies here beyond the plain `perm_fn` check already in place.

**4. RBAC.** Already seeded — `SoftwareDeployment` is in `rbac_store.cpp`'s securable-types array
(line 565) with `Read`/`Execute` granted to `Operator` (lines 711-712) and to `Administrator`
generally. Nothing to add.

**5. OpenAPI.** Already documented for REST (not shown above; follows the same pattern as
`/network/fleet`). No change needed for the MCP twin itself — MCP tools are documented via
`kTools[]`'s description field and `docs/mcp-server.md`, not OpenAPI.

**6. MCP registration — the actual twin work.** Before any of the tables below: the dispatch
handler needs a `SoftwareDeploymentStore*` to call, which means threading one into `McpServer` the
same way every other store-backed tool family does — either a constructor parameter (see
`app_perf_providers` at `mcp_server.cpp:3092`, passed in alongside the other store pointers) or a
private member set at construction (see `upload_grant_store_`, referenced in the
`revoke_upload_grant` handler). REST already captures
`sw_deploy_store` by value in its route lambdas (`rest_api_v1.cpp:8972`); MCP needs the equivalent
plumbing on its own construction path — this is usually the first thing a twin author has to find,
before any of the table edits below.

Next, the decision §3's "fifth registration point"
calls out explicitly. `SoftwareDeployment:Execute` is ticketed at the supervised tier like every non-read
pair (the worked example below was written when a pair needed its own line in a list; it is kept for the
rationale, and no edit to `requires_approval()` is needed now; read the supervised branch of
`requires_approval()` in `mcp_policy.hpp` for the current rule). Starting a deployment pushes a package to live
endpoints — REST gates the equivalent action behind an MFA step-up (`step_up_fn`,
`rest_api_v1.cpp:9053`) precisely because it is consequential. The twin PR's job is to state that
call in the tool description: the supervised tier already tickets the pair, so the description records the
REST-parity rationale; this is
the MCP-native answer to a step-up gate MCP tokens cannot satisfy interactively (they're
non-interactive; see the engine-principal tools' "platform-wide MCP step-up exemption" note,
`mcp_server.cpp:970-975`, for the precedent of stating this reasoning explicitly rather than
leaving it implicit).

```cpp
// mcp_policy.hpp -- no edit: requires_approval() tickets every non-Read pair at the supervised tier.
// Deployment start pushes a package to live endpoints -- REST parity with its
// step_up_fn MFA gate (rest_api_v1.cpp POST .../start); MCP tokens are non-interactive,
// so maker-checker approval is the equivalent friction for this transport.

// kTools[] (mcp_server.cpp, near the other list-style read tools):
{"list_software_deployments",
 "List software deployments, optionally filtered by status. Requires SoftwareDeployment:Read.",
 R"({"type":"object","properties":{"status":{"type":"string","description":"Optional status filter"}}})",
 R"j({"type":"object","properties":{"deployments":{"type":"array","items":{"type":"object",
   "properties":{"id":{"type":"string"},"package_id":{"type":"string"},"status":{"type":"string"},
   "created_by":{"type":"string"},"created_at":{"type":"integer"},"started_at":{"type":"integer"},
   "completed_at":{"type":"integer"},"agents_targeted":{"type":"integer"},
   "agents_success":{"type":"integer"},"agents_failure":{"type":"integer"}},
   "required":["id","package_id","status","created_by","created_at"]}}},
   "required":["deployments"]})j"},

{"start_software_deployment",
 "Start a pending software deployment, pushing its package to the target scope. Requires "
 "SoftwareDeployment:Execute. Destructive/irreversible against live endpoints -- gated at the "
 "supervised MCP tier through maker-checker approval (the supervised tier's rule for every "
 "non-read pair, the MCP-native equivalent of REST's MFA step-up gate, which MCP tokens cannot satisfy "
 "interactively).",
 R"({"type":"object","properties":{"deployment_id":{"type":"string","minLength":1}},
     "required":["deployment_id"]})",
 R"j({"type":"object","properties":{"started":{"type":"boolean"}},"required":["started"]})j"},

// kToolSecurityRows[]:
{"list_software_deployments", {"SoftwareDeployment", "Read"}},
{"start_software_deployment", {"SoftwareDeployment", "Execute"}},

// kWriteToolsRaw[] (start_software_deployment only -- list_ stays out, it's Read):
"start_software_deployment",

// kToolAnnotation:
{"list_software_deployments", {ToolEffect::ReadOnly, true, "List software deployments"}},
{"start_software_deployment", {ToolEffect::Destructive, false, "Start software deployment"}},

// dispatch branch, shown mutate-then-audit (the default posture; see "read vs. mutate" in §4
// for when a mutation should audit first and refuse instead):
if (tool_name == "list_software_deployments") {
    if (!tier_allows(tier, "SoftwareDeployment", "Read")) { /* a4_error kTierDenied */ }
    if (!perm_fn(req, res, "SoftwareDeployment", "Read")) return;
    if (!sw_deploy_store_) { /* a4_error kInternalError, "store unavailable" */ }
    auto status = param_str(args, "status");
    auto deps = sw_deploy_store_->list_deployments(status);
    if (!deps) { /* a4_error kInternalError, sw_deploy_client_message(...) */ }
    JArr arr;
    for (const auto& d : *deps) arr.add_raw(software_deployment_row_json(d));  // SHARED builder
    res.set_content(success_response(id, tool_result(
        JObj().raw("deployments", arr.str()).str(), kObjectOutputSchema)), "application/json");
}
if (tool_name == "start_software_deployment") {
    if (!tier_allows(tier, "SoftwareDeployment", "Execute")) { /* a4_error kTierDenied */ }
    // requires_approval("supervised", "SoftwareDeployment", "Execute") gates this in the
    // approval workflow at the supervised tier by the one supervised rule -- the
    // MCP-native equivalent of REST's step_up_fn gate, not inherited from REST.
    if (!perm_fn(req, res, "SoftwareDeployment", "Execute")) return;
    auto dep_id = param_str(args, "deployment_id");
    if (dep_id.empty()) { /* a4_error kInvalidParams */ }
    auto result = sw_deploy_store_->start_deployment(dep_id);
    if (!result) { /* a4_error kInternalError, sw_deploy_client_message(...) */ }
    const bool audit_ok = try_persist_audit(audit_fn, req, "software_deployment.start", "success",
                                            "SoftwareDeployment", dep_id, "");
    JObj payload; payload.add("started", true);
    if (!audit_ok) payload.add("audit_persisted", false);   // MCP posture, per §4 -- NOT a 503
    res.set_content(success_response(id, tool_result(payload.str(), kObjectOutputSchema)),
                    "application/json");
}
```

This is the point where the shared-builder rule (§1) actually pays for itself:
`list_software_deployments`'s handler calls the exact same `software_deployment_row_json` the REST
handler was refactored to call in step 1 — a future field addition to one is a field addition to
both, not a two-file remember-to-update.

**7. Audit verb.** `start_software_deployment` reuses REST's existing `software_deployment.start`
verb (not a new `mcp.start_software_deployment` — see §4's note on preferring the domain verb).
Posture: MCP set-and-proceed with `audit_persisted:false`, matching §4's table — **not** a 503,
even though the analogous REST route can't fail closed either (the mutation already committed by
the time the audit call runs; see §4's read-vs-mutate closing note). `list_software_deployments` is
metadata about deployments, not per-agent behavioural PII, so it does not need
`emit_behavioral_audit`'s stricter posture at all — a plain success/failure log via `try_persist_audit`
(or no audit call, matching the REST list route's own unaudited posture) is proportionate.

**8. `kExpectedTwins[]` rows:**

```cpp
{"list_software_deployments", "SoftwareDeployment", "Read", true},
{"start_software_deployment", "SoftwareDeployment", "Execute", false},
```

**9. Tests.** A `TestRouteSink` fixture already likely exists for the REST list/start routes (or
should, if not) — the MCP twin needs its own dispatch-through-JSON-RPC test asserting the shared
builder's output appears verbatim in both surfaces' responses for the same store state, which is
the actual regression test for Rule 1 holding.

**10. Docs.** `docs/user-manual/rest-api.md` likely already documents the REST routes; add a
`docs/mcp-server.md` entry for the two new tools following its own tool-documentation convention.

**11. Changelog.** `changelog.d/<PR#>-software-deployment-mcp-twins.added.md`:
```markdown
- **MCP twins for software deployments.** `list_software_deployments` and
  `start_software_deployment` bring the `/api/v1/software-deployments` REST surface to REST+MCP
  parity (api-parity programme, #2146).
```

**12. Ledger.** Flip `software-deployments`' row from `planned:#<this-PR>` to `twinned`, naming
BOTH twins (a one-sided row is `twinned-rest-only` / `twinned-mcp-only`). Lower
`BASELINE_UNTWINNED` in `scripts/ci/check-api-parity.py` to the measured value (the row had a
specific `planned:#N`, so `BASELINE_GENERIC_PLANNED` is untouched), then regenerate the doc block
with `python3 scripts/ci/check-api-parity.py --render-doc` and splice it into
`docs/api-parity-ledger.md`.

</br>

This walkthrough deliberately used an existing, small, real REST surface rather than inventing a
capability — every line number and function signature above (aside from the new tool names
themselves) is real, current code, so the shape of a from-scratch twin PR should look identical to
this one with steps 1-2 done in full rather than "already existed."
