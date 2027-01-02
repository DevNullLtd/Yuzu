# Outbound delivery contract

Routed doc for the **outbound REST engine** row in `.claude/routed-concerns-security-posture.md`
(PR 1.1). Loaded by `security-guardian` + `architect` on the files that row names. This is the
stub that PR 1.1a creates; PR 1.1b (registry and definitions) and PR 1.1c (the renderer and
Retry-After in 1.1c-1; response evaluation and the rest in 1.1c-2) extend it, and PR 1.2 adds the
pack format ([`outbound-pack-format.md`](outbound-pack-format.md)). The bounds the engine
enforces are listed here and there; the pack parser uses the registry's constants.

## What the probe-and-reconcile class does

Guarantee class C is `probe_reconcile`. A class C mutation is for a vendor that keeps no idempotency
key but lets a client find a record by a value it chose: the mutation carries the wire key in its
body, and a separate read (the check request, or probe) filters on a field that holds that key.
The engine declares the class, validates it, renders both requests, reads the answer to a check
(`evaluate_probe`) and sends the check itself, as the automatic check below. A check request cannot
be submitted as a request of its own: the enqueue service refuses it (`DefinitionNotAllowed`), and
the sender refuses a queued one the same way. No shipped pack uses the class.

### The automatic check

When a class C mutation's send is unclear, the request waits in `needs_resolution` with an open
check. After the declaration's settle delay the sender sends the check request (a GET) and reads
the answer with `evaluate_probe`:

| The check finds | What happens | Reason stored |
|---|---|---|
| One row | the request is `delivered`; the reference is stored when the row's reference could be read | `probe_found`, or `probe_found_reference_unknown` when a reference was declared and could not be read |
| No row | the check ends; the request stays in `needs_resolution` for an operator | `probe_found_none` |
| More than one row | the check ends and `duplicate_found` is set; `send_again` and `replay` are refused; an operator decides | `probe_found_many` |
| No usable answer (a failed read, a refused credential, a throttle, an answer that is not a complete list) | the check asks again later, until its deadline | `probe_retry` |

The deadline is the settle delay plus one hour, fixed on the database clock when the unclear send is
recorded and never extended. At the deadline the check ends, whatever its last answer was, with the
reason `probe_timed_out`. A request that still owes its outcome audit row keeps the reason of the unclear send (`ambiguous_send`, `sender_exception`, `claim_lost_after_intent`); the check's own `probe_retry` and `probe_lost` become `probe_timed_out`.
A check that is already being sent at the deadline finishes: at most the 120 second claim.

Nothing in the check sends the mutation again. No path moves a request with an open check to
`pending`, `retry_wait` or `dead`, and `send_again` is refused while a check is open. After a check
found more than one row, `send_again` and `replay` are both refused (`duplicate_found`); a resend
accepted before that finding arrived is not withdrawn, and if it ends `dead` it is not replayed. A finding of `none` says only that the check did not find a
record this account can see; it never proves that no record exists (see "Probe evaluation" below).
An operator can still mark a request delivered or abandon it while its check waits, and either ends
the check. A finding of more than one row whose settle was stale or failed is kept as a late result
on the attempt and also sets `duplicate_found`; a late single match stays on the attempt only, and if that
late write fails nothing records the finding. See [outbound
sender](outbound-sender.md#the-automatic-check-of-a-class-c-request) for the steps and the limits.

### The duplicate look

A check covers one generation: the one that was unclear. An operator's `send_again` and `replay`
each raise the generation by one, and the wire key is derived from the request id and the
generation, so two sends of one request carry two different keys, and the vendor can hold a record
for each. After such a request is `delivered`, the sender reads once more, an hour after the
delivery, for every generation, with the same check request (a `GET` with no variables), each time
rendered with that generation's wire key. It only reads.

A request is looked at when it is `delivered`, its definition is class C, its mutation was sent more
than once, and no duplicate is recorded. A send that was settled as not sent does not count (one
whose not-sent result arrived after its claim was lost does, and costs at most one more look). An
automatic retry after an answer that had no effect does, so such a request is read too, for its one
generation. The rows of every generation are added up:

| The look finds | What happens |
|---|---|
| No row or one row in all generations together | the look ends as `clear`. It is not proof that no other record exists: the account may not see it |
| Two rows or more in all generations together | the look ends as `duplicate`, `duplicate_found` is set, one audit row and one error log line (ids only) record it, and the count `yuzu_server_outbound_duplicate_checks_total{result="duplicate"}` rises. The look stops at the second row |
| No usable answer (a failed read, a refused credential, a throttle, an answer that is not a complete list, a row without the key) | the look asks again later: after at least 15 minutes, and after a quarter of the time since the delivery once that is longer, never past the seven days |
| No usable answer for seven days after the delivery | the look ends as `not_checked` |

A look that cannot be made because the submitter is no longer permitted, the connection or the
definition is gone, the pack changed or the key cannot be derived ends as `not_checked` with the
refusal's name in its audit row. A hold (a paused connection, a quota, circuit or spacing wait, a
credential or token that is unavailable) only delays it.

Nothing in a look sends the mutation again, settles, releases or moves the request, or changes its
state, reason, reference, `updated_at` or `audit_owed`. It sets only `duplicate_found` and the look's
own columns. The answer's rows count only if every returned row carries exactly the generation's
key, as for a check; a vendor that ignores the filter and answers other rows gives no usable answer.

The look passes the same steps as a check (pacer, circuit breaker, submitter's permission, the
connection, the allow list, the pack digest, the quota group and the credential) and is counted in
the quota group's budget. The leader's sender makes at most one vendor read for looks every 10
seconds, and only on a pass that found no request to send or check.

Limits:

- `clear` and `not_checked` are not findings of no duplicate. Only requests sent more than once
  are looked at: a single send that the vendor itself turned into two records is not looked for (a
  check flags it if one ran).
- Only `delivered` requests are looked at. A request that ends `dead`, `abandoned` or in another
  state is not.
- There is one look for each request. A record that appears after it is not looked for.
- A server that is never idle never looks, and never ends a look either until it is idle: a look
  past seven days then ends as `not_checked` with no read.
- A read that hangs holds the housekeeping worker for up to the 30 second send deadline, as a send
  does. A request that arrives just after a look was chosen can overlap it by one read. On an OAuth
  connection a look can also wait for the token endpoint, which the 10 seconds do not count.
- A look's answer feeds the same holds as a check's: a refused credential holds the connection for 15
  minutes, and failed reads count toward its circuit breaker, so a look can delay the connection's
  sends.
- A look reads the connection as it is at that time. After a change of host or path prefix it asks
  the new one, and can end as `clear`.
- No shipped pack uses class C, so no look is made with a shipped pack.

See [outbound sender](outbound-sender.md#the-duplicate-look-of-a-delivered-class-c-request) for the
steps and [the runbook](outbound-runbook.md#a-delivered-request-is-flagged-as-a-possible-duplicate)
for what to do with a flagged request.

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
- A key filter field (the column a check request compares with the wire key) is
  `[A-Za-z][A-Za-z0-9_]{0,63}` (`kMaxKeyFilterFieldLen` 64, `is_key_filter_field`): a letter, then
  letters, digits and `_`. Anything else is `InvalidFilterField` (`invalid_filter_field`).
- `build_equality_filter(field, wire_key)` returns the text `field=key`, unencoded. It checks the
  field first (`InvalidFilterField`), then the key (`InvalidWireKey`, `invalid_wire_key`). The caller
  passes the text through the query value encoder, so the `=` reaches the wire as `%3D` inside one
  query value.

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
  (a definition's header or the wire key header) holds only ASCII letters, digits and `-`.
- Path join and prefix check: no decode rounds. Refused: empty segment (so a trailing `/`), raw
  or encoded dot segment, raw non-unreserved byte, malformed triplet, encoded `/` or `\`,
  encoded control byte, any `%25HH`, lowercase hex, a needlessly encoded unreserved byte. The
  prefix is compared segment by segment and case-sensitively.

## Registry

Owner: `server/core/src/outbound_registry.hpp`. Registry version 8 (`kOutboundRegistryVersion`);
a pack may state version 6, 7 or 8 (`kMinOutboundRegistryVersion`).
Each enum is closed: a fixed number of enumerators, one stable snake_case `name()` each, and
`"unknown"` for anything else. A pack names an enumerator by that text, except for `AuthScheme`,
which a pack never names. Adding an enumerator raises the version, unless it is an `AuthScheme`
enumerator, and gives it an implementation (and a contract row where the enum has a `kRows` table)
in the PR that adds it.

| Enum | Enumerator names |
|---|---|
| `Effect` | `read`, `mutation` |
| `HttpMethod` | `get`, `post`, `put`, `patch`, `delete`, `head` |
| `AuthScheme` | `none`, `basic`, `bearer_static`, `api_key_header`, `oauth2_client_credentials` |
| `BodyEncoding` | `json` |
| `GuaranteeClass` | `receiver_dedup`, `none`, `probe_reconcile` |
| `OnAbsent` | `hold` |
| `KeyCarrier` | `header`, `body_pointer` |
| `DedupScope` | `credential`, `account`, `endpoint` |
| `SameKeyDifferentPayload` | `refused`, `returns_original`, `undocumented` |
| `RuleOutcome` | `delivered`, `rejected`, `auth_failed`, `throttled`, `ambiguous`, `effect_assumed`, `job_started` |
| `ExtractionSource` | `json_pointer`, `response_header`, `first_element` |
| `ConditionOp` | `eq`, `ne`, `lt`, `le`, `gt`, `ge`, `in` |
| `ThrottleSource` | `retry_after` |
| `ResetForm` | `epoch_seconds`, `delta_seconds`, `http_date` |
| `ThrottleScope` | `group`, `definition` |
| `EncoderPosition` | `path_segment`, `query_value`, `header_value`, `json_value` |
| `VariableType` | `string`, `integer`, `boolean` |
| `DataClass` | `operational`, `personal` |
| `EvidenceSource` | `vendor_documentation`, `recorded_test` |

The renderer acts on `EncoderPosition` and `BodyEncoding` and checks the auth header name for
`AuthScheme`, and the Retry-After reader acts on `ThrottleSource` and, for a declared budget, on
`ResetForm`. The credential injector acts on `AuthScheme`, the response evaluator acts on
`RuleOutcome` and `ExtractionSource`, and the condition evaluator on `ConditionOp`.

Registry version 2 (PR 1.1c-1) added three bounds (below) and widened what
`kMaxRequestBodyBytes` bounds, from the serialised body template to the rendered body as well.
Registry version 3 (PR 1.1c-2) added two bounds (below): the response body the evaluator parses
and one extracted value. Registry version 4 (PR 1.2) added the pack bounds, `EvidenceSource`,
more reserved headers and the stricter definition rules below. Registry version 5 includes the
throttle declaration of a pack: `ResetForm`, `ThrottleScope` and two bounds (below). Registry
version 6 includes the guarantee class `probe_reconcile`, the `OnAbsent` enum and two settle-delay
bounds (below). Registry version 7 includes response conditions: `ConditionOp`, the extraction source
`first_element` and five bounds (below). Registry version 8 includes jobs: the rule outcome `job_started`,
the template part `job_ref`, the `job` block of a definition and five bounds (below). A change to the list of statuses that may be read as "the vendor did not act"
(`kNoEffectStatuses`) raises the version too, and the lowest accepted version with it, because it
judges differently what an accepted version allows.

Left out of the registry on purpose, because nothing calls them: a general lookup read role, a
general equality filter dialect (the only filter is the single key filter of a check request) and
the guarantee class that resolves an uncertain send by a unique key. They arrive with their caller,
as new enumerators under a new registry version. The registry has three guarantee classes:
`receiver_dedup` (class A: the vendor deduplicates on a key we send), `probe_reconcile` (class C:
the vendor can be asked for the record that carries the wire key) and `none` (class D: an uncertain
send waits for an operator). `OnAbsent` has one value, `hold`: when a check finds no record, the
request waits for an operator and is never sent again by itself. The sender does this: a check that
finds no record ends, and the request waits for an operator (`probe_found_none`).

## Definition rules

Owner: `server/core/src/outbound_request_definition.{hpp,cpp}` (`validate_definition`,
`validate_definitions`). A definition that fails is refused whole; the fault names a place such
as `rules[3]`, and that place never holds a value from the pack. The fault also carries the
definition's id, but only when it is a valid identifier, and for a duplicate id that id. The
pack parser is the production caller of `validate_definitions`, which refuses a set of more than
64 definitions before looking at any, and gives the index of the member at fault. Only the first
fault is reported.

- Id, variable names and extraction names: `[a-z][a-z0-9_]{0,63}`.
- Reads use GET or HEAD, carry no body, no guarantee and are not `repeat_safe`. Mutations use
  POST, PUT, PATCH or DELETE; only POST, PUT and PATCH take a body. A mutation names a
  guarantee class or says `repeat_safe`, never both and never neither.
- A read may declare `matches`, which makes it a check request (see "Class C" below). Only a GET
  read with no variables may (`ProbeMatchFault` otherwise); a mutation may not.
- A variable lands in one of four places only: a whole path segment, a query value, part of a
  header value, or a whole JSON leaf of the body (`{"$var":"<name>"}`). Everything else
  (method, header names, query names, JSON keys, JSON structure) is a constant. Every variable
  is required. A variable whose data class is `personal` is refused (`BadVariable`) when a path
  segment or a query value uses it; a header value or a body leaf may carry it. The data class
  is the pack author's own declaration for each variable; validation cannot check that a
  variable declared `operational` holds no personal data. A key filter is a fourth kind of
  template part, not a variable: it is allowed only as the whole value of one query parameter of a
  check request (see "Class C" below). A job reference is a fifth kind: it is allowed only as a whole
  path segment or a whole query value of a poll read (see "Jobs" below).
- A constant is at most 256 bytes of text without control bytes: well-formed UTF-8 in a query
  value, the body or a rule's string literal, ASCII only in a header value. A path constant is
  unreserved bytes only, non-empty, not `.` and not holding `..`, so it needs no encoding. A
  constant is pack text and is not scanned for a secret; a definition has no credential field,
  and `Authorization` and `Cookie` are reserved.
- Query names: non-empty, unreserved bytes, at most 256 bytes, and no two names that are equal
  after ASCII case folding and after reading `.`, `-` and space as `_` (the refusal is
  `DuplicateQueryName`; a receiver may merge such names into one parameter). A space is already
  refused as a bad name, so in practice only `.`, `-` and `_` differ.
- Headers: a name of letters, digits and `-`, at most 256 bytes (a receiver may read another
  byte as `-`, so `X_Api_Key` and `X.Api.Key` are refused as `BadHeaderName`; the same holds for
  the wire key carrier header, and the renderer applies the rule to the connection's
  `ApiKeyHeader` name too, refusing them there as `BadAuthHeader`);
  not on the reserved list (below); no repeat, ignoring case; no wire key. A header value's
  worst-case length, counting a String variable at
  its `max_len`, an Integer at 20 bytes and a Boolean at 5, is at most 4096 bytes, and a
  constant may not start or end the value with a space. Validation cannot see the connection's
  auth header name; the renderer refuses a definition header that equals it, ignoring case
  (`AuthHeaderClash`). A header value has at most 16 parts (`TooManyEntries`).
- Every declared variable is used by a path segment, a query value, a header value part or a body
  placeholder (`UnusedVariable`). No extraction shares a name with a variable
  (`ExtractionFault`).
- Body template: JSON; depth at most 32 (counted as for strict JSON) and at most 100,000 nodes
  (`kMaxJsonValues`; every value counts once); strings and keys are constants; no non-finite
  number; at most 256 KiB when serialised. A key beginning `$` is allowed only as a placeholder
  object with exactly that one key: `{"$var":"<name>"}`, `{"$wire_key":true}` or `{"$request_id":true}`.
  `$request_id` is a body leaf only and its value must be `true` (else `BadPlaceholder`); it needs no
  variable and no guarantee class. The walk keeps a lower bound of the serialised size and
  stops as soon as it passes the bound; the exact size is then checked for the rest.
- JSON pointer text must be well-formed UTF-8 without control bytes, NUL included
  (`BadPointer`).
- JSON pointer text (a rule's, an extraction's or the wire key's) is at most 256 bytes. A response
  header name in an extraction spec is a token of 1 to 256 bytes (it may contain `_`); a wire
  key header is a request header name, so it may not.
- Bounds: 32 variables, 32 rules, 32 path segments, 32 query parameters, 32 headers, 16
  not-processed statuses, 16 extraction specs; a String variable's own bound is 1 to 4096 bytes.
  Added in registry version 2 (used by the renderer and the Retry-After reader, below): a
  rendered path and query of at most 8192 bytes (`kMaxPathAndQueryBytes`); a Retry-After delay
  held at 366 days (`kMaxRetryAfterSaturation`); a Retry-After horizon of at most 72 hours
  (`kRetryAfterHorizonCap`). Added in registry version 3 (used by the evaluator, below): a
  response body of at most 1 MiB (`kMaxResponseBodyBytes`) and an extracted value of at most 1 KiB
  (`kMaxExtractedBytes`). Added in registry version 4: the pack bounds and the 16 parts of one
  header value ([`outbound-pack-format.md`](outbound-pack-format.md)). Registry version 5 holds, for
  the budget reader (below): a throttle header name of at most 64 bytes
  (`kMaxThrottleHeaderNameBytes`) and a declared limit or remaining count held at 1,000,000,000
  (`kMaxBudgetCount`). Registry version 6 holds, for class C, a settle delay of 1 second to 1 hour
  (`kMinProbeSettleDelay`, `kMaxProbeSettleDelay`). Registry version 7 holds, for conditions: 4 in a rule
  (`kMaxConditionsPerRule`), 32 literals in a set (`kMaxConditionSetLiterals`), 1,000 elements in a
  list that is read (`kMaxConditionListElements`), 10,000 elements visited for one response
  (`kMaxConditionVisits`) and 10 lists read by one definition (`kMaxConditionListsPerDefinition`). Registry
  version 8 holds, for jobs: a poll interval of 10 seconds to 1 hour (`kMinJobInterval`, `kMaxJobInterval`),
  a time limit of 1 minute to 7 days (`kMinJobMaxWait`, `kMaxJobMaxWait`) and a job reference of at
  most 256 bytes (`kMaxJobReferenceBytes`, equal to `kMaxExternalRefBytes`). A key filter field is at most 64 bytes
  (`kMaxKeyFilterFieldLen`, in the encoders).
- Reserved headers (any letter case, plus every name starting `Proxy-` or `X-Forwarded-`):
  Host, Content-Length, Transfer-Encoding, Connection, Expect, Accept-Encoding, Authorization,
  Cookie, Content-Type, TE, Upgrade, Keep-Alive, Trailer, X-HTTP-Method-Override,
  Content-Encoding, Via, Forwarded, X-Api-Key, X-HTTP-Method, X-Method-Override,
  X-Original-URL, X-Rewrite-URL, X-Original-Host, X-Real-IP, Proxy.
  One exception, for a connection only: its API-key header may be `X-Api-Key`
  (`connection_header_allowed`). A definition's headers and key carrier header may not.

### Outcome rules

Rules are ordered; a rule has a status range (100 to 599, inclusive), optionally a pointer into
the JSON body and a literal to compare, and an outcome. A literal needs a pointer. Rules are
matched in order and the first match wins (the response evaluator, below, implements this); the
validator does not detect a rule that an earlier rule shadows.

| Rule | Refused when |
|---|---|
| `delivered` | the range is not wholly inside 200-299; in a definition with a `job`, also when the range meets the range of any `job_started` rule and the rule names no value |
| `rejected` | the range meets 200-299 and the rule has neither a pointer (the empty root without a literal does not count) nor an `eq` or `in` condition on a pointer; in a definition with a `job`, also when the range meets 200-299 and the rule names no value |
| `auth_failed`, `throttled` | the range meets 200-299 |
| `ambiguous` | on a read, or the range meets 200-299 and the rule has no condition (`when`) |
| `effect_assumed` | on a read, or (mutation) the range is not wholly inside 300-399 |
| `job_started` | on a read, on a mutation without a `job`, or the range is not wholly inside 200-202 |
| any outcome but `ambiguous` or `effect_assumed` | (mutation) the range meets 300-399 |
| any outcome but `ambiguous` | (mutation) the range holds a status in 100-199 or 400-599 that is not one of 400, 401, 403, 404, 405, 406, 410, 411, 412, 413, 414, 415, 422, 428, 429 and 431 |

A rule **names a value** when it has a `literal` that is not null, or a `when` condition on a pointer
with `eq` or `in` whose value is not null. A bare `pointer`, a `ne`, a comparison of order, a `count`
and a null name none. The job conditions of the `delivered` and `rejected` rows (`RuleOutcomeNotAllowed`, place `rules[i]`) do
not depend on the order of the rules. They keep a start answer from being read by its status alone, or by
a value that is only present, as finished (`delivered`) or as refused (`rejected`, which ends the request
`dead`, and a `dead` request can be replayed, which starts a second job). They cannot tell whether a start
answer also holds the value a rule names, and the `delivered` row covers only the statuses that a
`job_started` rule names; the pack author answers for both (see [the pack
format](outbound-pack-format.md#jobs-a-mutation-that-starts-a-job)). A `delivered` rule on 200 beside a `job_started` rule on 202, a `delivered` rule on
202 with `state eq "done"` and a `rejected` rule on 422 are allowed. A definition without a `job` is not
affected.

On a mutation, the only statuses in 100-199 and 400-599 that a rule may map to an outcome other
than `ambiguous` are 400, 401, 403, 404, 405, 406, 410, 411, 412, 413, 414, 415, 422, 428, 429
and 431; the "not processed" list may hold the same ones except 401 and 429, which the status
table already reads as `auth_failed` and `throttled`, and lists each once. Every other status in those ranges
is ambiguous-only: an interim (1xx) status, a request timeout (408), a conflict (409), 425, 499 (a
status an intermediary may emit after the vendor has acted), any unlisted 4xx and any server error
(5xx). A redirect (3xx) is read as ambiguous or an assumed effect only. So `400-499 -> rejected`
is refused on a mutation, because the range holds 402, 407, 408, 409 and others; list the allowed
codes one by one (adjacent ones may share a range, such as `400-401` or `410-415`). A "not
processed" list (statuses that mean the vendor did not act) is for mutations only, holds only the
allow-listed statuses other than 401 and 429, with no repeat, and has at most 16 entries.

### Wire key placement

The wire key is the key a `receiver_dedup` mutation sends so the vendor can recognise a repeat. A
`probe_reconcile` mutation carries it too, so a later check can find the record. It may appear only
in a `receiver_dedup` or `probe_reconcile` mutation, and where it appears depends on the declared
carrier (a class C mutation always carries it in the body, as a `body_pointer` carrier does). With carrier `body_pointer` it may be a whole path segment and must appear once in the
body at exactly the declared pointer (placeholder `{"$wire_key":true}`); at most one path segment
may hold it. With carrier `header` the
renderer adds the header (the name must be letters, digits and `-`, not reserved, and not among the
definition's headers) and the wire key may not appear anywhere in the definition, path included.
Refusing a wire key in the path of a header-carrier mutation is a deliberate fail-closed rule,
kept until a pack needs it. The refusal code is `WireKeyWithoutClass`.
A window of 1 second to 30 days is declared with a `receiver_dedup` mutation. A check request is a
read, so it holds no wire key as a placeholder: the key reaches it only through its key filter.

### Class C: the mutation and its check request

A `probe_reconcile` mutation declares `body_pointer`, `probe`, `settle_delay` and `on_absent` (in a
pack: `body_pointer`, `probe`, `settle_delay_seconds`, `on_absent`;
[`outbound-pack-format.md`](outbound-pack-format.md)). It adds no request header. The validator
refuses:

- an `on_absent` outside the enum or a settle delay outside 1 second to 1 hour
  (`BoundOutOfRange`);
- a `body_pointer` that is not a well-formed pointer (`CarrierFault`) and a body that does not hold
  `{"$wire_key":true}` exactly once, at exactly that pointer (`KeyPointerFault`); the key may also be
  one whole path segment, at most one, as for a body-carried class A key;
- a `probe` that is not an identifier, or, in `validate_definitions` after every member passed on its
  own, that names no member of the set with `matches` (`ProbeReferenceFault`, place
  `guarantee.probe`, index of the mutation).

A **check request** is a GET read that declares `matches`: `result_pointer` (the array of rows in the
answer, root pointer allowed), `key_pointer` (the field of one row that holds the key) and an
optional `reference_pointer` (the vendor's record reference in one row). `key_pointer` and
`reference_pointer` may not be the root pointer; all three must be well-formed (`ProbeMatchFault`).
Its query holds exactly one key filter, `{"$key_filter":"<field>"}` in a pack, as the whole value of
one parameter: none or two is `KeyFilterFault`; a key filter in a path segment or a header, in a
definition without `matches`, or with a field that is not `is_key_filter_field`, is `KeyFilterFault`
too (a read has no body). The pointers of a row are relative to the row. The check request declares no
variables, so nothing a submitter supplied reaches it.

### Jobs

A mutation may carry a `job` (`JobDecl`; in a pack the `job` object, see
[`outbound-pack-format.md`](outbound-pack-format.md#jobs-a-mutation-that-starts-a-job)): it says that the
call only starts a job at the vendor. It holds the pointer to the job reference in the start answer
(`reference`, not the root), the id of the read that asks about the job (`poll`), the wait between two
asks (`interval`, 10 seconds to 1 hour), the longest total wait (`max_wait`, 1 minute to 7 days), the
statement `failed_has_no_effect` and four sets of conditions: `succeeded`, `failed` and `running`
(1 to 4 each) and `partial` (0 to 4). The validator refuses:

- a `job` on a read, on a `repeat_safe` mutation or on a class C mutation (`JobFault`, place `job`). Only class D (`none`) and class A (`receiver_dedup`) carry one: the
  check of class C proves that a record exists, which for a job says only that it started;
- a `reference` that is not a well-formed pointer or is the root pointer (`JobFault`, `job.reference`; in a
  pack the parser refuses a pointer that does not parse first, as `bad_pointer`) and a
  `poll` that is not an identifier (`JobFault`, `job.poll`);
- an `interval` or a `max_wait` outside its bounds, and an `interval` above the `max_wait`
  (`BoundOutOfRange`, `job.interval_seconds` or `job.max_wait_seconds`);
- a set with too many or too few conditions, or a condition the registry does not allow
  (`ConditionFault`, for example `job.succeeded[1]`);
- a `job` with no rule that says `job_started` (`JobFault`, place `rules`);
- a `job_started` rule on a read, on a mutation without a `job` or outside 200-202
  (`RuleOutcomeNotAllowed`);
- in a definition with a `job`, a `delivered` rule whose range meets that of a `job_started` rule, or a
  `rejected` rule whose range meets 200-299, that names no value (`RuleOutcomeNotAllowed`; a `rejected`
  rule with no pointer and no `eq` or `in` condition on a pointer is `RejectedOn2xxNeedsPointer`, as in
  any definition; see "Outcome rules" above);
- in `validate_definitions`, after every member passed on its own: a `poll` that names no member that
  is a job poll (`JobFault`, `job.poll`), and, for one job, the lists read by the poll's own rules and
  by the four sets together being more than `kMaxConditionListsPerDefinition` (`ConditionFault`, place
  `job`).

A **job poll** is a read that holds a job reference (`is_job_poll`: a path segment or a query value is a
`JobRef`). The validator refuses a `JobRef` anywhere but a whole path segment or a whole query value of
a GET read with no variables and no `matches`, and a second one in the same definition
(`JobRefFault`); a header part and a body leaf never hold one. A poll takes no variable, so nothing a
submitter supplied reaches it. The enqueue service refuses a submit of a job poll as
`definition_not_allowed`, as for a check request, and the sender refuses a stored request that names one
the same way, before the credential is opened.

### Extraction

Mutations only. A spec reads a JSON pointer, a response header (kept as opaque text) or a pointer
inside the first matching element of a list, has a
unique name, and at most one spec is the reference to the vendor's record. A response-header
extraction is refused (`ExtractionFault`, for every spec, not only the reference) when the
header is named, in any letter case, Set-Cookie, Set-Cookie2, Cookie, Authorization,
Proxy-Authorization, WWW-Authenticate or Proxy-Authenticate; a JSON-pointer extraction is
refused when its pointer text is empty (the root), and a first-element extraction when its `field` or
its `pointer` is.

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
  the definition allows it, below; a key filter in a path is `BadDefinition`); then the segments are joined under the connection's prefix. A constant that is
  `.` or holds `..` gives `Path` (the join alone accepts `...` and `a..b`); a variable the
  encoder refuses gives `Encode`.
- Query: `name=value` joined by `&` after one `?`, in definition order; values are percent-encoded
  (space is `%20`, `%` is `%25`); an empty value gives `name=`; no query, no `?`. The path and
  query together are at most 8192 bytes (`PathAndQueryTooLong`). A key filter value is built as
  `field=<wire key>` (`build_equality_filter`) and then encoded as one query value, so the check
  request of a class C mutation holds `name=field%3Dkey`. It renders only in a query value of a read
  with `matches`; anywhere else it is `BadDefinition`. A key the filter refuses is `BadWireKey`.
- Headers: in definition order; the value is the parts joined, and the whole value is checked (no
  control byte, no byte of 0x80 or above, no leading or trailing space) and is at most 4096
  bytes (`HeaderValue`). An empty value is allowed. `Content-Type` is never a definition header:
  the renderer sets `content_type` for a body. A header name, and the carrier header's name, must
  hold only letters, digits and `-` and not be reserved (the validator's rule,
  `is_request_header_name` and `header_reserved`: the exact reserved names in any letter case,
  and the `Proxy-` and `X-Forwarded-` prefixes), else `BadDefinition`.
- Body: present exactly when the definition has a body template; `{"$var":"<name>"}` is a JSON
  string, number or boolean by the variable's type, `{"$wire_key":true}` is the wire key as a
  string, `{"$request_id":true}` is the Yuzu request id as a string (a body leaf only; the id must
  pass the wire-key check, else `BadServerValue`), every other part is copied, except that a number is written in the canonical form of the
  JSON library (`1.10` becomes `1.1`, `1e2` becomes `100.0`). Keys are sorted and the text is
  compact, so equal input gives equal bytes. A body that is one placeholder is allowed. The
  256 KiB bound is on the RENDERED bytes, escapes counted: the writer keeps a running size and
  stops with `BodyTooLarge` as soon as it passes the bound. Exactly 256 KiB is accepted.
- Job reference: a definition with a `JobRef` in a path segment or a query value needs
  `RenderInput::job_ref` to pass `is_job_reference` (1 to 256 bytes, each 0x21 to 0x7E, none of `/ \ % ? #`,
  not `.` and no `..` anywhere in it), else `BadServerValue`, found where the part is met. The value is encoded as one path
  segment or one query value, like a variable, so it cannot add a segment, a query or a host. A
  definition without a job reference ignores `job_ref`. A job reference in a header value or a body is
  `BadDefinition`.
- Wire key: used only by a keyed definition: a mutation with a `receiver_dedup` or `probe_reconcile`
  guarantee, or a read with `matches`. A keyed definition needs a key of 1 to 64 bytes of
  `A-Za-z0-9-_` (`BadWireKey`). Any other definition ignores the key and never writes it. A class C
  mutation puts the key in the body, and in the path when the definition has a wire key segment,
  like a class A body carrier; it adds no header. A read with `matches` carries the key in its key
  filter only. With the class A `header` carrier the renderer adds `<header>: <key>` after the
  definition's headers, once. A wire key where the validator would refuse one (a path segment of a
  header-carrier definition, a header or query value, `$wire_key` outside a body carrier) gives
  `BadDefinition`. The request id is the server's own identifier of the request, given to the
  renderer with the wire key; it is written only where a definition has `{"$request_id":true}`, and
  an id that is not 1 to 64 bytes of `A-Za-z0-9-_` gives `BadServerValue`. The request id is not
  part of the digest bytes (below).
- Auth check: `None`, `Basic` and `BearerStatic` take no header name here (`BadAuthHeader` if one
  is given). `ApiKeyHeader` takes a name of letters, digits and `-` that is not reserved, or
  `X-Api-Key` (`connection_header_allowed`; otherwise `BadAuthHeader`) and is
  not a header of the request or the carrier header, ignoring case (`AuthHeaderClash`). The
  check never applies a credential: `RenderedRequest` holds the scheme and the header name and
  no secret.
- Digest bytes: `canonical_variable_bytes` runs the value checks, then for each variable in name
  order writes `u32be(len) name`, `u32be(len) type-name` (`string`, `integer` or `boolean`) and
  `u32be(len) value`. The wire key, the request id, the auth, the definition id and the registry version are not
  in it.
- Which fault wins: the phases run in this order and the first failure is returned: variables
  (declared ones in declaration order, then undeclared names in name order), wire key, auth,
  path, query then its size, headers then the carrier header, body. Inside a phase the first
  failing part in template order wins.

## Retry-After

Owner: `server/core/src/outbound_retry_after.{hpp,cpp}` (`parse_retry_after`, `read_throttle`,
`retry_horizon`). It reports facts about one response: it never retries, waits or gives up, and
`now` is passed in, never read.

The sender (`outbound_sender.cpp`, `docs/outbound-sender.md`) is its caller: it reads the stated delay
from every response and turns it into a wait (a floor under the backoff), a hold on the quota group, or an
end of the request with the reason `throttle_beyond_horizon`. At or past the request's expiry the
reader states a horizon of 0, so the sender checks the expiry itself.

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
  returns the readable one with the largest delay; none readable is no result. The evaluator
  (below) reads it from the headers of every response and never lets it change the outcome.

### Budget headers

`read_budget` reads the response headers a pack declares as its budget (`throttle`,
[`outbound-pack-format.md`](outbound-pack-format.md)): a limit, a remaining count and a reset. Like
the rest of this file it reports facts and never decides; the quota engine
([`outbound-quota-groups.md`](outbound-quota-groups.md)) acts on them.

- A declared name is found ignoring letter case. A name sent more than once makes that field
  unreadable: the reader never chooses between two values. SP and HTAB are trimmed at both ends; a
  value that is empty, over 128 bytes after the trim, or not of the declared form is unreadable.
  An unreadable field is left out of the reading, and the reading is empty when no declared field
  is readable.
- Limit and remaining: ASCII digits, leading zeros allowed, held at 1,000,000,000.
- Reset, by `ResetForm`: `delta_seconds` is digits, the seconds from now; `epoch_seconds` is digits,
  a Unix time, and the seconds from now are that time less `now` cut toward negative infinity to
  whole seconds (0 when not positive); `http_date` is one of the three date forms of Retry-After,
  read by the same code, so a date reads the same in both places. Every form is held at 366 days, as
  Retry-After is, so a reset further away than the horizon reads as further than it. The sender then
  ends the request exactly as it does for a Retry-After of that time; the quota engine holds a window
  at 72 hours.
- A reset is read against the server's clock, so a vendor clock a few seconds off moves the end of
  a window by that much.

## Response evaluation

Owner: `server/core/src/outbound_outcome_rules.{hpp,cpp}` (`evaluate_response`, `to_contract`) and,
for a rule's conditions, `server/core/src/outbound_conditions.{hpp,cpp}` (`conditions_hold`).
Pure: no I/O, no clock (`now` is passed in), no secret type; stateless, so safe to call from
several threads. `evaluate_response` runs `validate_definition` on the definition on every call
(see "Fail closed" below). The outcomes are
`delivered`, `rejected`, `auth_failed`, `throttled`, `ambiguous`, `effect_assumed`, `no_effect`,
`read_failed` and `job_started` (`ContractOutcome`); there is no conflict outcome.

The steps, in order:

0. Retry-After is read from the headers of every response (see Retry-After). It is a fact beside
   the outcome and never changes it.
   The sender reads `Extracted::reference` of a delivered response and stores it as the request's
   `external_ref` (at most 256 bytes; a longer one is not stored), and acts on the outcome as the
   table in `docs/outbound-sender.md` says.
1. The rules, in order. A rule is considered when its status range holds the status (both ends
   included). A rule with no pointer and no conditions matches. A rule with either needs the body as strict JSON
   (`parse_strict`, at most 1 MiB), read at most once; the rules read it only when such a rule is
   reached (extraction reads it too, when a spec reads a JSON pointer or a first element). With the body parsed, the
   value at the pointer is read with a const lookup (`pointer_get`): a missing value, `/-` and a
   non-canonical index such as `/01` read nothing and do not match. With no literal, the rule
   matches when the value is present and not null. With a literal: a string matches the same
   string; an integer literal matches a JSON integer of the same value (an unsigned value above
   `INT64_MAX` matches no literal, and a float never matches); a boolean matches the same boolean;
   the null literal matches a present JSON null. The first matching rule
   decides, with `by_rule` and `rule_index` set.
   If the body is not usable (empty, not identity-encoded, or refused by the parser: a duplicate
   key, too deep, too many values, not UTF-8, malformed, over 1 MiB), a pointer rule that is
   reached cannot be decided, and the evaluation stops there with `undecidable` set: a mutation
   with a 2xx status is `effect_assumed` (`ambiguous` when any rule for that status has conditions,
   whichever rule was reached first), a
   mutation with any other status is `ambiguous` (even
   when a status default such as 401 or 429 exists: no default is substituted), and a read is
   `read_failed`. A rule whose status range does not hold the status is skipped and never stops
   the evaluation, and a rule with neither a pointer nor conditions that comes before one still decides.
   Conditions (`when`) are read after the rule's pointer, and only when it matched or there is none.
   A false condition makes the rule not match, whatever the others are. Otherwise a condition in
   doubt stops the evaluation with `undecidable` set: no later
   rule, not-processed status or table row is consulted. A mutation is then `ambiguous`, on a 2xx
   status too, and a read is `read_failed`; an unusable body gives
   the same when a rule for the status has conditions. What is false and what is in doubt is in
   [`outbound-pack-format.md`](outbound-pack-format.md#conditions-when).
   Keep pointer rules, and rules with conditions, off statuses that carry no body: a 204, or a 3xx with an empty body, under such a
   rule is the case above.
2. On a mutation, a status in the definition's not-processed list is `no_effect`, with `by_rule`
   false. A rule that matched comes first, so a status that is both in the list and in a rule
   takes the rule's outcome. A read has no list.
3. Otherwise a table by status, with `by_rule` false. Only a rule can say `delivered` on a
   mutation.

| Status | Mutation | Read |
|---|---|---|
| 200-299 | `effect_assumed` | `delivered` (a read with `matches` or a job poll: `read_failed`, see below) |
| 300-399 | `effect_assumed` | `read_failed` |
| 401 | `auth_failed` | `auth_failed` |
| 408 | `ambiguous` | `read_failed` |
| 429 | `throttled` | `throttled` |
| 400, 403, 404, 405, 406, 410-415, 422, 428, 431 | `rejected` | `rejected` |
| any other 400-499 (407, 409, 425, 499, ...) | `ambiguous` | `rejected` |
| 500-599 | `ambiguous` | `read_failed` |
| below 200, or above 599 | `ambiguous` | `read_failed` |

   The mutation column uses the same list and predicate as the validator
   (`kNoEffectStatuses` and `is_ambiguous_only_status` in `outbound_request_definition.hpp`): a 1xx,
   4xx or 5xx status that is not on the no-effect list is never read as "it did not happen".
4. Extraction (below), only when the outcome is `delivered` and the definition is a mutation.
5. A rule that says `job_started` (only a mutation with a `job` has one) decides `job_started` when the
   job's reference can be read at the job's `reference` pointer by the rules for a reference (see
   "Extraction values") and passes `is_job_reference`. The reference is returned in
   `ResponseVerdict::job`, and no extraction of the definition runs. When the reference cannot be read,
   `job` is set with no reference and the outcome is `ambiguous` with `undecidable` set.
6. A definition with a `job` never answers `effect_assumed`. Where steps 1 to 4 would (a redirect, a 2xx
   that no rule matched, a 2xx whose body could not be read when no rule for the status has
   conditions, a `delivered` rule whose reference cannot be read), the outcome is `ambiguous`. A started
   job is an unclear send.

`by_rule` is what the sender reads on a `401` for an OAuth connection: a `401` that a rule decided
as `auth_failed` can end in an early retry with a new token, and one the status table decided keeps
the 15-minute hold ([outbound sender](outbound-sender.md#a-rejected-token)). The evaluator itself
does the same for both.

A read that declares `matches` is never `delivered` here: where the rules or the table would say
`delivered`, `evaluate_response` answers `read_failed`, `undecidable` set, `by_rule` false and no
`rule_index`, because the answer to such a read is a count of rows and means nothing until every row
has been checked (`evaluate_probe`, "Probe evaluation" below). Every other outcome (`auth_failed`,
`throttled`, `rejected`, the table's `read_failed`) is as for any read. `classify_send_result` reaches
this through `evaluate_response`, so it too never says `delivered` for a check request.

A job poll (a read that holds a job reference) is the same: where the rules or the table would say
`delivered`, `evaluate_response` answers `read_failed`, `undecidable` set, `by_rule` false and no
`rule_index`, because the answer means nothing until the four sets of the job have judged it
(`evaluate_job_poll`, "Job evaluation" below).

A rule may map a status range to `ambiguous` on a mutation, which overrides the status default (a
2xx status only when the rule has conditions). A
rule that yields `ambiguous` has `by_rule` set. What happens after an `ambiguous` (waiting for an
operator, a probe) is not decided here.

Fail closed on a definition that `validate_definition` refuses. `evaluate_response` validates the
definition itself, first (after reading Retry-After, which is kept). A refused definition decides
nothing: `ambiguous` on a mutation and `read_failed` on a read, with `undecidable` set, `by_rule`
false and no `rule_index`; an effect outside the enum gives `ambiguous`. The rules, the
not-processed list and the table are not consulted and nothing is extracted. Every refusal of the
validator does this, among them: a not-processed status outside 400-599 or ambiguous-only; a 2xx
rule that says `auth_failed` or `throttled`; a 2xx rule that says `rejected` with no pointer and no
`eq` or `in` condition on a pointer, or `ambiguous` with no condition; `delivered` outside 2xx; a
rule whose range reaches outside 100-599; a no-effect outcome on an ambiguous-only status or a
3xx; `effect_assumed` outside 3xx; a rule outcome outside the enum; `ambiguous` or
`effect_assumed` in a read; a not-processed list or an extraction on a read; a pointer whose
parsed and text halves disagree. For a definition that passes validation none of this applies and
the steps above are as written. These functions do not throw a JSON error; an allocation failure
(`std::bad_alloc`) is not caught, and `pointer_get` is not `noexcept`.

An exception that leaves `evaluate_response` or `classify_send_result` after the request was sent
says nothing about what the vendor did: a caller that catches it records the mutation as
`ambiguous` and never retries it.

## Probe evaluation

Owner: `server/core/src/outbound_outcome_rules.{hpp,cpp}` (`evaluate_probe`). It reads the answer to
a check request and says how many rows carry the request's wire key. It sends nothing: it is given a
response the caller already holds. The sender is that caller for the automatic check
(`classify_probe_result` in `outbound_prepare.hpp` lets only a complete, consistent transport answer
reach it; every other result is a failed read with no finding).

`evaluate_probe(def, wire_key, response, ctx)` returns a `ProbeVerdict`: an `Evaluation` like
`evaluate_response`'s, and a `finding` of `none`, `one` or `many` that is set exactly when the
evaluation is `delivered`. Retry-After is read from every response. The answer is a finding only
when all of these hold:

- the definition passes `validate_definition`, declares `matches`, and the wire key is a valid wire
  key;
- the read's own rules and status table say `delivered`; any other outcome (`auth_failed`,
  `throttled`, `rejected`, `read_failed`) is passed through unchanged, with no finding;
- the status is exactly 200: another 2xx, 206 included, is not a complete list;
- the body is usable (identity-encoded, non-empty, strict JSON) and `result_pointer` holds an array;
- **every** element of the array is an object whose `key_pointer` is a string equal to the wire key,
  byte for byte. A vendor that ignores a filter it does not know answers rows of other requests, and
  those must never read as "none", "one" or "many".

When the definition or key is invalid, or the rules and table say `delivered` but the status is not
200 or the body or rows fail their conditions, the verdict is `read_failed`, `undecidable`, `by_rule`
false, no `rule_index` and no finding. An empty array is `none`, one element `one`, more than one
`many`. For
`one`, a declared `reference_pointer` is read from that row by the rules for a reference (a
non-empty string or integer of at most 1 KiB, without control bytes); a reference that cannot be read leaves the
finding `one` with no reference and the fault in `reference_fault`.

## Job evaluation

Owner: `server/core/src/outbound_outcome_rules.{hpp,cpp}` (`evaluate_job_poll`). It reads the answer to
the poll of a job and says what the answer says about the job. It sends nothing: it is given a response
the caller already holds. Nothing in the server calls it, because nothing sends the poll.

`evaluate_job_poll(start, poll, response, ctx)` returns a `JobVerdict`: an `Evaluation` like
`evaluate_response`'s and a `finding` (`succeeded`, `partial`, `failed`, `running` or `unclear`) that is set
exactly when the evaluation is `delivered`. Retry-After is read from every response. The answer is a
finding only when all of these hold:

- `start` and `poll` both pass `validate_definition`, `start` declares a `job`, that job's `poll` is
  `poll.id`, and `poll` is a job poll. Otherwise the verdict is `read_failed`, `undecidable`, with no
  finding;
- the poll's own rules and status table say `delivered`; any other outcome (`auth_failed`, `throttled`,
  `rejected`, `read_failed`) keeps its own outcome, with no finding;
- the status is 200, 201 or 202 and the body is usable (identity-encoded, non-empty, strict JSON).
  Otherwise the verdict is `read_failed`, `undecidable`, with no finding.

Then all four sets of the job are judged on every call, with one visit budget shared with the poll's rules,
by `conditions_hold` and nothing else. A set that is absent counts as false (an empty set holds, so the
function is never called on one).

| What holds | Finding |
|---|---|
| exactly one set is true and every other declared set is false | that set: `succeeded`, `partial`, `failed` or `running` |
| no set is true | `unclear` |
| two or more sets are true | `unclear` |
| any set is in doubt (a wrong type, an unreadable list, a spent budget) | `unclear` |

The order the sets are written in decides nothing. `unclear` is neither done nor failed. `succeeded`
is a statement about the vendor's job, not a delivery: the verdict carries no extracted value and does
not move a request to a state.

## Extraction values

Owner: `server/core/src/outbound_outcome_rules.{hpp,cpp}` (`extract_one` and the last step of
`evaluate_response`). The specs are those validated above.

- Only a `delivered` mutation extracts. A read never does, and neither does any other outcome.
- A JSON pointer spec reads the parsed body: a string as it is, an integer as decimal, a boolean
  as `true` or `false`. An object, an array, a float or null is `NotScalar`; a missing value is
  `Absent`. If the body is not usable, every pointer and first-element spec is `Absent`. A
  first-element spec finds the first matching element of its list (`first_match`) and reads its
  pointer there by the same rules; no match, and a match in doubt, are `Absent`. A response header spec
  reads the headers whatever the state of the body: the first header of that name, ignoring
  case, kept as opaque text (never parsed as a URL or a date); none is `Absent`. A header
  reference therefore survives an unusable body.
- A value is then refused when it is longer than 1 KiB (`TooLong`), holds a byte below 0x20 or DEL
  (`ControlByte`), or is not well-formed UTF-8 (`NotUtf8`), checked in that order.
- The spec marked as the reference is also refused when it is a JSON boolean (`NotScalar`) or when
  its text is empty, from a JSON string or a header (`Absent`): neither names a record. Any other
  spec keeps an empty or boolean value as it is.
- The value of the spec marked as the reference goes to `reference`; the others go to `values`,
  in definition order. A spec that could not be read goes to `faults` as its name and a code,
  never a value.
- A kept value, the reference included, is vendor text: the checks above leave quotes, `<`, `&`
  and bidirectional controls in place. Any consumer that shows a value must escape it.
- A reference that could not be read turns `delivered` into `effect_assumed` (a success whose
  record cannot be named), or into `ambiguous` in a definition with a `job`; `by_rule` and `rule_index` stay as they were. Any other spec that could
  not be read is a fault and the outcome stays `delivered`.

## Transport adapter

Owner: `server/core/src/outbound_prepare.hpp` (header only). With the credential injector it is
the only 1.1 code that includes the transport header (`outbound_transport.hpp`).

- `to_prepared_request` makes the transport's request from a rendered one. The URL is the scheme,
  `://`, the host and port, then the rendered path and query unchanged; the transport sends that
  target byte for byte. The method is the upper-case name. A method outside the enum is
  `BadMethod`, a scheme other than exactly `http` or `https` is `BadScheme`, and a host and port
  that is empty or holds a byte of 0x20 or below, DEL, 0x80 or above, or one of `/ ? # @ \` is
  `BadHostPort`, checked in that order; the input is moved from only when all three pass. The
  transport checks the request again when it sends; this check is not the only one. The auth
  record is returned beside the request.
- `classify_send_result` maps the transport's result on its outcome, after checking that the
  outcome is the one its reason implies; a result that disagrees with itself is `ambiguous` on a
  mutation and `read_failed` on a read, undecidable. A complete response (`Definite`) goes through
  `evaluate_response`, which validates the definition (a refused one is `ambiguous` on a mutation
  and `read_failed` on a read, undecidable). On a mutation, `NotSent` is `no_effect`, `Ambiguous` is `ambiguous` and
  `EffectAssumed` is `effect_assumed`, except that a definition with a `job` is never `effect_assumed`: for
  it a transport `EffectAssumed` is `ambiguous`; on a read each of these is `read_failed`. Only a complete
  response carries a Retry-After fact or extracted values. The transport's reason is returned for
  logs and takes no part in the verdict.
- The response body bound of the evaluator (1 MiB) is tied to `OutboundBodyCap::StatusOnly` by a
  unit test, because the registry header cannot include the header that defines the latter.

## Credential injection

Owner: `server/core/src/outbound_credential_injection.hpp` (header only). The renderer holds no
secret; this is the one place a credential is put into a request.

- The header is `Authorization` for `basic`, `bearer_static` and `oauth2_client_credentials`, and the connection's header name
  for `api_key_header`, which must pass `connection_header_allowed`: a request header name
  (letters, digits and `-`) that is not reserved, or `X-Api-Key` (`BadHeaderName`). `none` adds nothing. A header of that name already on the request,
  in any letter case, is `HeaderPresent`; an existing header is never edited.
- `basic`: `Basic ` and the base64 of the user, `:` and the secret (RFC 7617). The user may be
  empty and may hold any byte but `:` (`BasicUserColon`); the secret must not be empty
  (`BadCredentialBytes`). `bearer_static`: `Bearer ` and the secret. `api_key_header`: the secret.
  For the last two the secret must be non-empty with every byte in 0x21 to 0x7E
  (`BadCredentialBytes`). `oauth2_client_credentials`: `Bearer ` and the access token the token source
  fetched, exactly as `bearer_static` does, with an empty user; the token is 1 to 4089 bytes of
  0x21 to 0x7E, which the token parser checks as well. A header value over 4096 bytes (`kMaxHeaderValueBytes`) is
  `BadCredentialBytes` too; the connection rules refuse such a credential when it is written.
- All or nothing: a fault leaves the request unchanged. A fault is a one-byte code and carries no
  credential byte. The two strings made from the credential (the `user:secret` text for `basic`,
  and the header value) are each reserved to their final size and filled by pointer and size
  (never by iterator pair, which makes a hidden third string), so no fill reallocates and no
  hidden copy is made; a unit test scans every heap block freed during a call for the credential
  bytes, with a credential longer than the small-string buffer (libstdc++ on Linux). The `user:secret` text is zeroed with `yuzu::secure_zero` when it
  goes out of scope. The header value is zeroed when the function ends by a fault or an exception; on success
  it is moved into the request, and the guard zeroes only what the moved-from string still holds
  (see "Known limits"). After success the request holds the secret in its header; the caller wipes
  it after the send returns, and the copies the HTTP library makes are not reachable from here.
- The function does not look at the URL: a credential is attached to an `http` request as readily
  as to an `https` one. A connection has no scheme field and is `https` by rule
  (`docs/outbound-connections.md`); a sender must build its URL that way, and nothing enforces
  that: the sender builds every URL `https` (`outbound_sender.cpp`). The sender is reached only
  through the submit surface: data leaves only when an account holding `OutboundConnection:Write` creates a connection that
  allows a definition from a loaded pack and a local account holding `OutboundRequest:Execute`
  (an Administrator by default) submits a request for it.

## Known limits

- Credential injection leaves the header value's bytes in the moved-from string when the value is
  short enough for the library's small-string buffer (15 characters in libstdc++: a `bearer_static`
  secret of 8 bytes or fewer, an `api_key_header` secret of 15 bytes or fewer, or a `basic` user,
  `:` and secret of 6 bytes or fewer together). `yuzu::secure_zero` wipes the string's current
  length, and a moved-from string's length is 0. A longer value moves by taking over its heap
  block, which the header then owns. The copies the HTTP library makes are also not wiped.
- `evaluate_response` and `classify_send_result` catch no exception (an allocation failure, for
  example while parsing a large body, can escape). After the request was sent, a caller that maps
  an exception to "failed" and retries could send a mutation twice: it records `ambiguous`
  instead (see "Response evaluation").
- A definition can pass validation and still be refused when it is rendered: the path and query
  bound (8192 bytes) and the rendered body bound (256 KiB) depend on the values. A sender treats
  that fault as final.
- Constants are not scanned for a secret. A path constant holds unreserved bytes only, so a path
  such as `/jobs:cancel` or `$metadata` cannot be written.
- The evaluator reads the parsed half of a rule's or
  an extraction's pointer, never its text; a hand-built pair whose two halves disagree is refused
  by validation, and `evaluate_response` runs validation, so such a definition is undecidable
  there. `extract_one`, which is handed one spec, does not validate and reads the parsed half.
- `evaluate_response` runs `validate_definition` on every call, so a caller that validated at
  load pays for the check again on each response. `classify_send_result` reaches it only for a
  complete response (`Definite`); a result that is not one never reads the definition but for its
  effect and whether it declares a job.
- `Definite` from the transport means a complete response was read, not that the server acted on
  the request body.
- A class C pack should ask the vendor for at least two rows: with a limit of one, a duplicate is
  hidden and the answer reads as `one`. The engine does not enforce this, because the limit
  parameter is vendor-specific. The key column must also hold the whole key (up to 64 bytes): a
  vendor that truncates it makes the rows differ from the key, and the answer is undecidable. The
  engine does not check this either.
- An error field beside an empty array reads as `none` unless the read has a `rejected` rule with the
  `pointer` of that field, and only the one answer is read: no next-page signal is looked for. Both
  are for the pack author (see [Class C](outbound-pack-format.md#class-c-probe_reconcile-and-its-check-request)).
- A finding of `none` says that the check did not find a record this account can see. It is not proof
  that no record exists: an account that cannot read the record gets the same empty list, above all
  after the connection's credential changed between the send and the check, and a vendor that
  indexes slowly, or that lists a record only after the check, answers the same way. The sender
  holds such a request for an operator and sends nothing again.
- The sender sends the check after an unclear send and asks again, until the deadline, only for an
  answer that decided nothing. A check covers the generation of the request it belongs to; a later
  record of an earlier generation is looked for only by the duplicate look of a delivered request
  (see "The duplicate look" above). A finding of `none` is final for that check; a later `one` does
  not replace it.
- A paged answer is read as one page. An empty first page with a next-page link, a filter the vendor
  ignored that happens to show no visible rows, and an error field beside an empty list all read
  as `none` unless the pack's rules say otherwise; none of them sends anything again.
- The same record listed twice is counted as two rows, so a vendor that repeats a row makes the
  check find more than one row. The sender words it as "the check found more than one row".
- The server does not poll. An answer that a `job_started` rule decides, and one whose job reference
  cannot be read, end the send as an unclear one: the request waits in `needs_resolution` with the reason
  `ambiguous_send`, and it is never `delivered`. The sender stores no job reference, so the operator
  looks for the job at the vendor by what identifies the request. Nothing sends the poll read, so
  `evaluate_job_poll` has no caller in the server, and the server acts on none of `interval`,
  `max_wait` and `failed_has_no_effect`.
- A started job is found by its reference alone. A vendor that returns only a link, and no separate
  reference, is not supported: the server never follows an address from an answer, never follows a
  `Location` header and never takes a job reference from one, and refuses redirects. The poll goes to
  the pack's own path on the same connection.
- The sets of a job are judged on one answer. A vendor that pages the answer, or whose states overlap,
  gives `unclear`, which is neither done nor failed.
- `evaluate_job_poll` judges the answer it is given. It does not check that the answer is about the job
  that was asked for: that is the caller's to make sure of.
- A poll that ends `rejected` or `read_failed` says nothing about how the job ended.
- The evaluator reports facts. It does not retry, wait, probe or give up, and it does not check a
  request's expiry itself; the sender passes a check's deadline as the expiry.
- The evaluator and the renderer hold no retention rule and no queue cap. The request store keeps
  both ([outbound requests](outbound-requests.md#retention)).
- The evaluator and the renderer hold no ordering rule either. A request that carries an ordering key is
  sent only after every earlier request of its key (same connection, same submitter) has ended, and the
  claim in the request store decides that ([outbound sender](outbound-sender.md#ordering-within-a-key)).
  An answer the evaluator reads as ambiguous moves the request to `needs_resolution`,
  which holds its key until an operator resolves it (or, for a class C request, until its check marks it `delivered`). The key orders when Yuzu starts sends. It does not
  promise the vendor receives or finishes the calls in that order while an earlier attempt may still be
  in flight.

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
- `server/core/src/outbound_outcome_rules.hpp`, `server/core/src/outbound_outcome_rules.cpp`
- `server/core/src/outbound_conditions.hpp`, `server/core/src/outbound_conditions.cpp`
- `server/core/src/outbound_prepare.hpp`, `server/core/src/outbound_credential_injection.hpp`
- `tests/unit/server/test_outbound_encoders.cpp`, `tests/unit/server/test_outbound_strict_json.cpp`
- `tests/unit/server/test_outbound_registry.cpp`, `tests/unit/server/test_outbound_definition_validate.cpp`
- `tests/unit/server/test_outbound_render.cpp`, `tests/unit/server/test_outbound_retry_after.cpp`,
  `tests/unit/server/outbound_sweep_support.hpp`
- `tests/unit/server/test_outbound_conditions.cpp`, `tests/unit/server/test_outbound_outcome_rules.cpp`,
  `tests/unit/server/test_outbound_extraction.cpp`, `tests/unit/server/test_outbound_prepare.cpp`,
  `tests/unit/server/test_outbound_injection.cpp`
- `tests/unit/fixtures/outbound-contract/fixture_job_api.json` (an invented vendor whose start answers 202 and
  whose jobs end succeeded, partly done, failed or running)
- `tests/test_outbound_seam_lexical.py`
