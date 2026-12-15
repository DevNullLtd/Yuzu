# Outbound delivery contract

Routed doc for the **outbound REST engine** row in `.claude/routed-concerns-security-posture.md`
(PR 1.1). Loaded by `security-guardian` + `architect` on the files that row names. This is the
stub that PR 1.1a creates; PR 1.1b (registry and definitions) and PR 1.1c extend it. Every bound
the engine enforces is listed here so the pack parser (PR 1.2) uses the same numbers and never
restates them.

## The rule

Every caller must pass a variable through the encoder for the position it lands in. No caller
exists in PR 1.1a and nothing enforces this yet. A variable must never reach the scheme, host,
port, a header name or the structure of a body: those are pack or connection constants, and the
encoders have no function for a variable in any of those places.

## Wire keys

- Charset `A-Za-z0-9-_` (`kWireKeyCharset`, `is_wire_key_byte`).
- Length 1 to 64 bytes (`kMaxWireKeyLen`, `is_wire_key`). Empty and 65 bytes are refused.
- Owner: `server/core/src/outbound_encoders.hpp`. Users include it and never redefine it.

## Strict JSON

Owner: `server/core/src/outbound_strict_json.hpp` (`parse_strict`, `pointer_get`).

- Maximum nesting depth 32 (`kMaxJsonDepth`, equal to `mcp::kMcpMaxJsonDepth`).
- Maximum structural values 100,000 (`kMaxJsonValues`, equal to `kJsonValuesDefault`).
- The caller supplies the byte cap. Checks run in this order: byte cap, value count, depth,
  UTF-8 (a raw NUL byte (0x00) anywhere in the text is refused, an escaped NUL (\u0000) in a
  string is refused, and unpaired surrogate escapes are refused), then one strict parse.
- A duplicate object key at any depth, a byte-order mark, comments, a trailing comma and
  trailing data are refused. Integers are held exactly in int64 or uint64, else refused;
  doubles are allowed and overflow is refused.

## Encoder rules

Owner: `server/core/src/outbound_encoders.hpp`.

- Path segment: unreserved bytes (RFC 3986 section 2.3) kept, every other byte `%HH` with
  uppercase hex. Refused: empty, `/`, `\`, `.`, any `..`, any input `%HH` triplet, C0 and DEL,
  malformed UTF-8.
- Query value: empty allowed; the same encoding, space is `%20` and never `+`; a pre-encoded
  `%41` becomes `%2541`; control bytes and malformed UTF-8 refused.
- Query name (a constant): non-empty, unreserved bytes only.
- Header value: every control byte including HTAB, every byte of 0x80 or above, and leading or
  trailing space are refused.
- Header name: `is_token`, an RFC 9110 token (tchar), 1 to 256 bytes. A request header name
  (a definition's header or the wire key header) may not contain `_`.
- Path join and prefix check: no decode rounds. Refused: empty segment (so a trailing `/`), raw
  or encoded dot segment, raw non-unreserved byte, malformed triplet, encoded `/` or `\`,
  encoded control byte, any `%25HH`, lowercase hex, a needlessly encoded unreserved byte. The
  prefix is compared segment by segment and case-sensitively.

## Registry

Owner: `server/core/src/outbound_registry.hpp`. Registry version 1 (`kOutboundRegistryVersion`).
Each enum is closed: a fixed number of enumerators, one stable snake_case `name()` each, and
`"unknown"` for anything else. A pack names an enumerator by that text. Adding an enumerator
raises the version and gives it an implementation and a contract row in the PR that adds it.

| Enum | Enumerator names |
|---|---|
| `Effect` | `read`, `mutation` |
| `HttpMethod` | `get`, `post`, `put`, `patch`, `delete`, `head` |
| `AuthScheme` | `none`, `basic`, `bearer_static`, `api_key_header` |
| `BodyEncoding` | `json` |
| `GuaranteeClass` | `receiver_dedup`, `none` |
| `KeyCarrier` | `header`, `body_pointer` |
| `DedupScope` | `credential`, `account`, `endpoint` |
| `SameKeyDifferentPayload` | `refused`, `returns_original`, `undocumented` |
| `RuleOutcome` | `delivered`, `rejected`, `auth_failed`, `throttled`, `ambiguous`, `effect_assumed` |
| `ExtractionSource` | `json_pointer`, `response_header` |
| `ThrottleSource` | `retry_after` |
| `EncoderPosition` | `path_segment`, `query_value`, `header_value`, `json_value` |
| `VariableType` | `string`, `integer`, `boolean` |
| `DataClass` | `operational`, `personal` |

`AuthScheme`, `BodyEncoding`, `EncoderPosition` and `ThrottleSource` are declarations only in
PR 1.1b: no code acts on them yet; the renderer and the response evaluator are later code.

Left out of the registry on purpose, because nothing in the first release calls them: a lookup
or probe read role, an equality filter dialect, a response-cardinality check, and the two
guarantee classes that resolve an uncertain send with a lookup or a probe. They arrive with
their caller, as new enumerators under a new registry version. So the first release has two
guarantee classes: `receiver_dedup` (the vendor deduplicates on a key we send) and `none` (an
uncertain send waits for an operator).

## Definition rules

Owner: `server/core/src/outbound_request_definition.{hpp,cpp}` (`validate_definition`,
`validate_definitions`). A definition that fails is refused whole; the fault names a place such
as `rules[3]`, and that place never holds a value from the pack. The fault also carries the
definition's id, but only when it is a valid identifier, and for a duplicate id that id.

- Id, variable names and extraction names: `[a-z][a-z0-9_]{0,63}`.
- Reads use GET or HEAD, carry no body, no guarantee and are not `repeat_safe`. Mutations use
  POST, PUT, PATCH or DELETE; only POST, PUT and PATCH take a body. A mutation names a
  guarantee class or says `repeat_safe`, never both and never neither.
- A variable lands in one of four places only: a whole path segment, a query value, part of a
  header value, or a whole JSON leaf of the body (`{"$var":"<name>"}`). Everything else
  (method, header names, query names, JSON keys, JSON structure) is a constant. Every variable
  is required. A variable whose data class is `personal` is refused (`BadVariable`) when a path
  segment or a query value uses it; a header value or a body leaf may carry it. The data class
  is the pack author's own declaration for each variable; validation cannot check that a
  variable declared `operational` holds no personal data.
- A constant is at most 256 bytes of text without control bytes: well-formed UTF-8 in a query
  value, the body or a rule's string literal, ASCII only in a header value. A path constant is
  unreserved bytes only, non-empty, and neither `.` nor `..`, so it needs no encoding. A
  constant is pack text and is not scanned for a secret; a definition has no credential field,
  and `Authorization` and `Cookie` are reserved.
- Query names: non-empty, unreserved bytes, at most 256 bytes, and no two names that are equal
  after ASCII case folding and after reading `.`, `-` and space as `_` (the refusal is
  `DuplicateQueryName`; a receiver may merge such names into one parameter). A space is already
  refused as a bad name, so in practice only `.`, `-` and `_` differ.
- Headers: a token name without `_`, at most 256 bytes (a receiver may read `_` as `-`, so
  `X_Api_Key` is refused as `BadHeaderName`; the same holds for the wire key carrier header);
  not on the reserved list (below); no repeat, ignoring case; no wire key. A header value's
  worst-case length, counting a String variable at
  its `max_len`, an Integer at 20 bytes and a Boolean at 5, is at most 4096 bytes, and a
  constant may not start or end the value with a space. Validation cannot see the connection's
  auth header name; the renderer (a later PR) is required to refuse a definition header that
  equals it.
- Body template: JSON; depth at most 32 (counted as for strict JSON) and at most 100,000 nodes
  (`kMaxJsonValues`; every value counts once); strings and keys are constants; no non-finite number; at most 256 KiB when serialised. A key beginning
  `$` is allowed only as a placeholder object with exactly that one key.
- JSON pointer text (a rule's, an extraction's or the wire key's) is at most 256 bytes. A response
  header name in an extraction spec is a token of 1 to 256 bytes (it may contain `_`); a wire
  key header is a request header name, so it may not.
- Bounds: 32 variables, 32 rules, 32 path segments, 32 query parameters, 32 headers, 16
  not-processed statuses, 16 extraction specs; a String variable's own bound is 1 to 4096 bytes.
- Reserved headers (any letter case, plus every name starting `Proxy-`): Host, Content-Length,
  Transfer-Encoding, Connection, Expect, Accept-Encoding, Authorization, Cookie, Content-Type,
  TE, Upgrade, Keep-Alive, Trailer, X-HTTP-Method-Override, Content-Encoding, Via, Forwarded,
  X-Api-Key.

### Outcome rules

Rules are ordered; a rule has a status range (100 to 599, inclusive), optionally a pointer into
the JSON body and a literal to compare, and an outcome. A literal needs a pointer. Rules are
matched in order and the first match wins (the response evaluator, a later PR, implements
this); the validator does not detect a rule that an earlier rule shadows.

| Rule | Refused when |
|---|---|
| `delivered` | the range is not wholly inside 200-299 |
| `rejected` | the range meets 200-299 and has no pointer, or its pointer is the empty root and it has no literal |
| `auth_failed`, `throttled` | the range meets 200-299 |
| `ambiguous` | on a read, or the range meets 200-299 |
| `effect_assumed` | on a read, or (mutation) the range is not wholly inside 300-399 |
| any outcome but `ambiguous` or `effect_assumed` | (mutation) the range meets 300-399 |
| any outcome but `ambiguous` | (mutation) the range holds a status in 100-199 or 400-599 that is not one of 400, 401, 403, 404, 405, 406, 410, 411, 412, 413, 414, 415, 422, 428, 429 and 431 |

On a mutation, the only statuses in 100-199 and 400-599 that a rule may map to an outcome other
than `ambiguous`, and the only ones the "not processed" list may hold, are 400, 401, 403, 404,
405, 406, 410, 411, 412, 413, 414, 415, 422, 428, 429 and 431. Every other status in those ranges
is ambiguous-only: an interim (1xx) status, a request timeout (408), a conflict (409), 425, 499 (a
status an intermediary may emit after the vendor has acted), any unlisted 4xx and any server error
(5xx). A redirect (3xx) is read as ambiguous or an assumed effect only. So `400-499 -> rejected`
is refused on a mutation, because the range holds 402, 407, 408, 409 and others; list the allowed
codes one by one (adjacent ones may share a range, such as `400-401` or `410-415`). A "not
processed" list (statuses that mean the vendor did not act) is for mutations only, holds only the
allow-listed statuses, and has at most 16 entries.

### Wire key placement

The wire key is the key a `receiver_dedup` mutation sends so the vendor can recognise a repeat.
It may appear only in a `receiver_dedup` mutation, and where it appears depends on the declared
carrier. With carrier `body_pointer` it may be a whole path segment and must appear once in the
body at exactly the declared pointer (placeholder `{"$wire_key":true}`). With carrier `header` the
renderer adds the header (the name must be a token, not reserved, and not among the definition's
headers) and the wire key may not appear anywhere in the definition, path included. Refusing a
wire key in the path of a header-carrier mutation is a deliberate fail-closed rule, kept until a
pack needs it. The refusal code is `WireKeyWithoutClass`.
A window of 1 second to 30 days is declared with it.

### Extraction

Mutations only. A spec reads a JSON pointer or a response header (kept as opaque text), has a
unique name, and at most one spec is the reference to the vendor's record. A response-header
extraction is refused (`ExtractionFault`, for every spec, not only the reference) when the
header is named, in any letter case, Set-Cookie, Set-Cookie2, Cookie, Authorization,
Proxy-Authorization, WWW-Authenticate or Proxy-Authenticate; a JSON-pointer extraction is
refused when its pointer text is empty (the root).

## Neutrality floor

Code and tests of the engine (`server/core/src/outbound_*`, `tests/unit/server/test_outbound_*`,
`tests/unit/server/outbound_*`) must hold none of the names or tokens listed here.
`tests/test_outbound_seam_lexical.py` (check 7) fails on any of them, case-insensitive,
comments and string literals included; it checks no other word:

- names (whole word): servicenow, service-now, salesforce, stripe, zendesk, okta, jira,
  atlassian, microsoft graph, msgraph, github, gitlab, pagerduty, twilio, datadog, splunk,
  sendgrid, hubspot, workday, freshdesk, opsgenie;
- tokens (substring): hooks.slack.com, sysparm_, /api/now, sys_id, /services/data, sobjects.

Not listed: bare "slack" and the word "vendor". One allow-listed hit: the word "microsoft graph"
in `server/core/src/outbound_http_client.hpp`. Vendor-shaped recordings belong under `content/`
and in the 1.11 contract suite, which are outside this floor.

## Files

- `server/core/src/outbound_encoders.hpp`
- `server/core/src/outbound_strict_json.hpp`, `server/core/src/outbound_strict_json.cpp`
- `server/core/src/outbound_registry.hpp`
- `server/core/src/outbound_request_definition.hpp`, `server/core/src/outbound_request_definition.cpp`
- `tests/unit/server/test_outbound_encoders.cpp`, `tests/unit/server/test_outbound_strict_json.cpp`
- `tests/unit/server/test_outbound_registry.cpp`, `tests/unit/server/test_outbound_definition_validate.cpp`
- `tests/test_outbound_seam_lexical.py`
