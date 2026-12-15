# Outbound delivery contract

Routed doc for the **outbound REST engine** row in `.claude/routed-concerns-security-posture.md`
(PR 1.1). Loaded by `security-guardian` + `architect` on the files that row names. This is the
stub that PR 1.1a creates; PR 1.1b (registry and definitions) and PR 1.1c (the renderer and
Retry-After in 1.1c-1; response evaluation and the rest in 1.1c-2) extend it. Every bound the
engine enforces is listed here so the pack parser (PR 1.2) uses the same numbers and never
restates them.

## The rule

Every caller must pass a variable through the encoder for the position it lands in. The renderer
(`render`, below) is the first caller: it passes every variable through `encode_for` for its
position, except an Integer or Boolean body value, which it writes as its canonical text
(checked before rendering), and its unit tests check each position. No lexical gate enforces the
rule for other callers. A variable must never reach the scheme, host, port, a header name or the
structure of a body: those are pack or connection constants, and the encoders have no function
for a variable in any of those places.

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

Owner: `server/core/src/outbound_registry.hpp`. Registry version 2 (`kOutboundRegistryVersion`).
Each enum is closed: a fixed number of enumerators, one stable snake_case `name()` each, and
`"unknown"` for anything else. A pack names an enumerator by that text. Adding an enumerator
raises the version and gives it an implementation (and a contract row where the enum has a
`kRows` table) in the PR that adds it.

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

Since PR 1.1c-1 the renderer acts on `EncoderPosition` and `BodyEncoding` and checks the auth
header name for `AuthScheme`, and the Retry-After reader acts on `ThrottleSource`. No code applies
a credential and no code evaluates a response yet; those are later PRs.

Registry version 2 (PR 1.1c-1) added three bounds (below) and widened what
`kMaxRequestBodyBytes` bounds, from the serialised body template to the rendered body as well.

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
  `X_Api_Key` is refused as `BadHeaderName`; the same holds for the wire key carrier header, and
  the renderer applies the rule to the connection's `ApiKeyHeader` name too, refusing `_` there
  as `BadAuthHeader`);
  not on the reserved list (below); no repeat, ignoring case; no wire key. A header value's
  worst-case length, counting a String variable at
  its `max_len`, an Integer at 20 bytes and a Boolean at 5, is at most 4096 bytes, and a
  constant may not start or end the value with a space. Validation cannot see the connection's
  auth header name; the renderer refuses a definition header that equals it, ignoring case
  (`AuthHeaderClash`).
- Body template: JSON; depth at most 32 (counted as for strict JSON) and at most 100,000 nodes
  (`kMaxJsonValues`; every value counts once); strings and keys are constants; no non-finite
  number; at most 256 KiB when serialised. A key beginning `$` is allowed only as a placeholder
  object with exactly that one key.
- JSON pointer text (a rule's, an extraction's or the wire key's) is at most 256 bytes. A response
  header name in an extraction spec is a token of 1 to 256 bytes (it may contain `_`); a wire
  key header is a request header name, so it may not.
- Bounds: 32 variables, 32 rules, 32 path segments, 32 query parameters, 32 headers, 16
  not-processed statuses, 16 extraction specs; a String variable's own bound is 1 to 4096 bytes.
  Added in registry version 2 (used by the renderer and the Retry-After reader, below): a
  rendered path and query of at most 8192 bytes (`kMaxPathAndQueryBytes`); a Retry-After delay
  held at 366 days (`kMaxRetryAfterSaturation`); a Retry-After horizon of at most 72 hours
  (`kRetryAfterHorizonCap`).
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
renderer adds the header (the name must be a token without `_`, not reserved, and not among the
definition's headers) and the wire key may not appear anywhere in the definition, path included.
Refusing a wire key in the path of a header-carrier mutation is a deliberate fail-closed rule,
kept until a pack needs it. The refusal code is `WireKeyWithoutClass`.
A window of 1 second to 30 days is declared with it.

### Extraction

Mutations only. A spec reads a JSON pointer or a response header (kept as opaque text), has a
unique name, and at most one spec is the reference to the vendor's record. A response-header
extraction is refused (`ExtractionFault`, for every spec, not only the reference) when the
header is named, in any letter case, Set-Cookie, Set-Cookie2, Cookie, Authorization,
Proxy-Authorization, WWW-Authenticate or Proxy-Authenticate; a JSON-pointer extraction is
refused when its pointer text is empty (the root).

## Rendering

Owner: `server/core/src/outbound_render.{hpp,cpp}` (`render`, `canonical_variable_bytes`,
`encode_for`). Pure: no I/O, no clock, no secret type. `render` does not validate the definition;
it is total on one that was never validated, and a definition it cannot render as written gives
`BadDefinition`, never a request. Faults are codes with fixed names and carry no input byte.

- Values: every declared variable has a value and no other name has one (`MissingVariable`,
  `UnknownVariable`). A String is well-formed UTF-8 without NUL and at most the smaller of its
  `max_len` and 4096 bytes. An Integer is canonical decimal only (`0` or `-?[1-9][0-9]*`), fits
  int64 and lies within its `min` and `max`; `+1`, `01`, `-0`, ` 1` and `1.0` are refused. A
  Boolean is exactly `true` or `false`. A refusal is `BadValue`. A control byte other than NUL in
  a String is refused where its position refuses it and is escaped in a JSON leaf.
- Path: a constant is used as is, a variable is one encoded segment and so is the wire key (where
  the definition allows it, below); then the segments are joined under the connection's prefix. A constant that is
  `.` or holds `..` gives `Path` (the join alone accepts `...` and `a..b`); a variable the
  encoder refuses gives `Encode`.
- Query: `name=value` joined by `&` after one `?`, in definition order; values are percent-encoded
  (space is `%20`, `%` is `%25`); an empty value gives `name=`; no query, no `?`. The path and
  query together are at most 8192 bytes (`PathAndQueryTooLong`).
- Headers: in definition order; the value is the parts joined, and the whole value is checked (no
  control byte, no byte of 0x80 or above, no leading or trailing space) and is at most 4096
  bytes (`HeaderValue`). An empty value is allowed. `Content-Type` is never a definition header:
  the renderer sets `content_type` for a body. A header name, and the carrier header's name, must
  be a token without `_` and not reserved (the validator's rule, `is_request_header_name` and
  `header_reserved`: the exact reserved names in any letter case, and the `Proxy-` prefix), else
  `BadDefinition`. A name that differs from a reserved one by a separator other than `_` is not
  refused.
- Body: present exactly when the definition has a body template; `{"$var":"<name>"}` is a JSON
  string, number or boolean by the variable's type, `{"$wire_key":true}` is the wire key as a
  string, every other part is copied, except that a number is written in the canonical form of the
  JSON library (`1.10` becomes `1.1`, `1e2` becomes `100.0`). Keys are sorted and the text is
  compact, so equal input gives equal bytes. A body that is one placeholder is allowed. The
  256 KiB bound is on the RENDERED bytes, escapes counted: the writer keeps a running size and
  stops with `BodyTooLarge` as soon as it passes the bound. Exactly 256 KiB is accepted.
- Wire key: used only by a definition with a `receiver_dedup` guarantee, which needs a key of 1
  to 64 bytes of `A-Za-z0-9-_` (`BadWireKey`). Any other definition ignores the key and never
  writes it. With the `header` carrier the renderer adds `<header>: <key>` after the definition's
  headers, once. A wire key where the validator would refuse one (a path segment of a
  header-carrier definition, a header or query value, `$wire_key` outside a body carrier) gives
  `BadDefinition`.
- Auth check: `None`, `Basic` and `BearerStatic` take no header name here (`BadAuthHeader` if one
  is given). `ApiKeyHeader` takes a token without `_` that is not reserved (`BadAuthHeader`: the
  header name rule of definition headers, `is_request_header_name` and `header_reserved`) and is
  not a header of the request or the carrier header, ignoring case (`AuthHeaderClash`). The
  check never applies a credential: `RenderedRequest` holds the scheme and the header name and
  no secret.
- Digest bytes: `canonical_variable_bytes` runs the value checks, then for each variable in name
  order writes `u32be(len) name`, `u32be(len) type-name` (`string`, `integer` or `boolean`) and
  `u32be(len) value`. The wire key, the auth, the definition id and the registry version are not
  in it.
- Which fault wins: the phases run in this order and the first failure is returned: variables
  (declared ones in declaration order, then undeclared names in name order), wire key, auth,
  path, query then its size, headers then the carrier header, body. Inside a phase the first
  failing part in template order wins.

## Retry-After

Owner: `server/core/src/outbound_retry_after.{hpp,cpp}` (`parse_retry_after`, `read_throttle`,
`retry_horizon`). It reports facts about one response: it never retries, waits or gives up, and
`now` is passed in, never read.

- One header value, SP and HTAB trimmed at both ends; empty, or over 128 bytes after the trim, is
  unreadable. Several values ("120, 130") are unreadable. A date holds a comma of its own, so a
  list is told from a date by whether the whole value parses.
- Delta-seconds: digits only, leading zeros allowed. A value over 366 days is held at 366 days,
  however many digits it has within the 128-byte limit above (a longer value is unreadable, not
  held).
- Dates, case-sensitive, zone the literal `GMT`: IMF-fixdate `Sun, 06 Nov 1994 08:49:37 GMT`,
  RFC 850 `Sunday, 06-Nov-94 08:49:37 GMT` (a two-digit year is the latest year with those two
  digits that is not more than 50 years after `now`, in whichever century that falls; when that
  year has no 29 Feb, a 29 Feb is unreadable, except that when that year is the year 50 years
  after `now` and `now` plus 50 years is before 1 March of it, that 29 Feb would be after the
  limit, so the search moves to the year 100 earlier, and the date is unreadable if that year has
  no 29 Feb either) and asctime
  `Sun Nov  6 08:49:37 1994`. The weekday must be a valid name but is not matched to the date.
  The date must exist; hour 0 to 23, minute and second 0 to 59 (a second of 60 is unreadable).
- A date at or before `now` is a delay of 0; a later date is the time to it rounded up to a whole
  second.
- The horizon is `expires_at - now` cut toward zero to whole seconds (never rounded up) and held
  between 0 and 72 hours. A delay is not cut to the horizon: `beyond_horizon` is `delay > horizon`
  and nothing more. A request at or past its expiry has horizon 0.
- `read_throttle` for `retry_after` reads every header named `Retry-After`, ignoring case, and
  returns the readable one with the largest delay; none readable is no result.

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
- `server/core/src/outbound_render.hpp`, `server/core/src/outbound_render.cpp`
- `server/core/src/outbound_retry_after.hpp`, `server/core/src/outbound_retry_after.cpp`
- `tests/unit/server/test_outbound_encoders.cpp`, `tests/unit/server/test_outbound_strict_json.cpp`
- `tests/unit/server/test_outbound_registry.cpp`, `tests/unit/server/test_outbound_definition_validate.cpp`
- `tests/unit/server/test_outbound_render.cpp`, `tests/unit/server/test_outbound_retry_after.cpp`,
  `tests/unit/server/outbound_sweep_support.hpp`
- `tests/test_outbound_seam_lexical.py`
