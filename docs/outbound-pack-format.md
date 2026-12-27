# Outbound pack format v1

An **outbound pack** is one JSON document holding request definitions for the outbound REST engine,
and an evidence note for each guarantee class that needs one. It is not a product pack: a product
pack is YAML instruction content in `content/packs/`.

Owner: `server/core/src/outbound_pack.{hpp,cpp}` (`parse_pack`, `load_packs`). What a definition
may hold is judged by `validate_definitions`; the rules are in
[`outbound-delivery-contract.md`](outbound-delivery-contract.md).

One pack ships, [`servicenow_table`](outbound-servicenow-pack.md). A request is sent only when an
administrator has created a connection that allows one of its definitions and has submitted a request
for it.

## Adding a pack

1. Put the file at `content/packs/<name>.json` (any `*.json` under `content/packs/` is an outbound
   pack).
2. Rebuild the server. `server/core/scripts/embed_content.py` embeds the file's bytes unchanged
   (`kBundledOutboundPacks`). The build fails on a file that holds a non-ASCII byte, a NUL, a CR or
   the sequence `)BCT"` (write non-ASCII text as `\uXXXX`), and on two files with the same name.
3. Start the server. It parses and validates every shipped pack.

The build checks bytes only. The server's C++ parser is the one reader of the content.

## Boot refusal

Any fault in any shipped pack refuses the server start. There is no partial load and no mode with
the outbound engine disabled. The log line is:

```
[Outbound] Refusing to start: shipped outbound pack <file> is invalid: <fault> at <place> (definition <id>, detail <detail>) - fail-closed
```

`<fault>` is a `PackFaultCode` name, `<place>` a path of key or member names and array indexes, `<id>` the definition id when it is a valid identifier (else empty), and `<detail>` the
JSON fault or definition fault name when there is one (else `none`). Apart from that id, no value
and no unknown key from the pack is logged. On success the server logs how many shipped
packs were validated.

## Schema

Apart from the placeholder keys `$var`, `$wire_key` and `$request_id`, the keys inside a definition are the member
names of the definition model, except `window_seconds` (the member is `window`) and
`guarantee.class` (the model holds the class as the declaration's type). Enumerator values
are the registry names, exact case. Every object refuses a key that is not listed for it. Nothing
is defaulted except the keys marked optional. JSON `null` is accepted only for `rules[].literal`
and inside a body template (not as the whole template).

### Root object

| Key | Type | Required | Rule |
|---|---|---|---|
| `pack_format` | integer | yes | exactly 1 |
| `registry_version` | integer | yes | exactly the server's registry version (5) |
| `name` | string | yes | `[a-z][a-z0-9_]{0,63}`, unique among the shipped packs |
| `version` | integer | yes | 1 to 4294967295; the pack author's revision number |
| `throttle` | object | optional | the response headers that carry a request budget; see Throttle declaration |
| `evidence` | object | see Evidence | only key: `receiver_dedup` |
| `definitions` | array of objects | yes | 1 to 64 |

### Definition object

| Key | Type | Required | Notes |
|---|---|---|---|
| `id` | string | yes | identifier, unique in the pack |
| `effect` | string | yes | `read`, `mutation` |
| `method` | string | yes | `get`, `post`, `put`, `patch`, `delete`, `head` |
| `repeat_safe` | boolean | optional (false) | mutations only |
| `path_segments` | array of Part | optional | at most 32 |
| `query` | array of `{name, value: Part}` | optional | at most 32 |
| `headers` | array of `{name, value: array of Part}` | optional | at most 32 headers, 16 parts each, worst-case value 4,096 bytes; `value` may be empty |
| `body_template` | any JSON but a root `null` | optional | placeholders `{"$var":"<name>"}`, `{"$wire_key":true}` and `{"$request_id":true}` (the last in a body leaf only); at most 256 KiB serialised |
| `variables` | array of Variable | optional | at most 32; each must be used |
| `rules` | array of Rule | optional | at most 32 |
| `not_processed` | array of integers | optional | at most 16, mutation only; allow-listed 4xx except 401 and 429; no repeats |
| `extraction` | array of Extraction | optional | at most 16, mutations only; no name shared with a variable |
| `guarantee` | object | optional | a mutation has exactly one of `guarantee` and `repeat_safe: true` |

**Part** (a path segment, a query value, an element of a header value): a JSON string is a constant
(at most 256 bytes); an object with exactly one key is a placeholder, `{"$var":"<name>"}` or
`{"$wire_key":true}`. `{"$request_id":true}` is not a Part placeholder: it is accepted only as a whole
leaf of the body template, where the renderer writes the Yuzu request id as a string, for the
vendor to store as a trace. Its value must be `true`. It needs no variable, no guarantee class and
no `pack_format` or registry change.

**Variable**: `name`, `type` (`string`, `integer`, `boolean`) and `data_class` (`operational`,
`personal`) are required. A `string` also requires `max_len` (1 to 4096); an `integer` requires
`min` and `max` (int64, `min` not above `max`); a `boolean` takes no bound. A bound key of another
type is refused. A variable whose value holds a comma, semicolon or quote is passed into a header
as it is: the pack author chooses which variables a header carries.

**Rule**: `status_lo` and `status_hi` (100 to 599) and `outcome` (`delivered`, `rejected`,
`auth_failed`, `throttled`, `ambiguous`, `effect_assumed`) are required; `pointer` (a JSON pointer
string) is optional; `literal` is optional: `null`, a string, a boolean or an integer that fits
int64. No `literal` key means no literal; `"literal": null` compares with JSON null.

**Extraction**: `name` and `source` (`json_pointer`, `response_header`) are required;
`json_pointer` requires `pointer` and refuses `header`; `response_header` requires `header` and
refuses `pointer`; `is_reference` (boolean) is optional.

**Guarantee**: `class` (`receiver_dedup`, `none`) is required. `none` takes no other key.
`receiver_dedup` requires `carrier` (`header`, `body_pointer`), `scope` (`credential`, `account`,
`endpoint`), `same_key_diff` (`refused`, `returns_original`, `undocumented`) and `window_seconds`
(1 to 2,592,000), plus `header` for the `header` carrier or `body_pointer` for the
`body_pointer` carrier.

## Throttle declaration

A pack may say which response headers carry the vendor's request budget. The key belongs to the
API's header convention, so it sits at the root of the pack, not in a definition. A pack without it
declares no budget headers: a throttle answer (a `Retry-After` header, which every response is read
for) still holds the whole quota group, but no budget is learned from other headers.

| Key | Type | Required | Rule |
|---|---|---|---|
| `limit` | string | at least one of `limit` and `remaining` | a response header name: the most requests the vendor allows in a window |
| `remaining` | string | see `limit` | a response header name: the requests left in the window |
| `reset` | object | yes, with `limit` or `remaining` | only keys: `header` and `form`, both required |
| `reset.header` | string | yes | a response header name: when the window ends |
| `reset.form` | string | yes | `epoch_seconds` (a Unix time in whole seconds), `delta_seconds` (whole seconds from now) or `http_date` (one of the three date forms of `Retry-After`) |
| `scope` | string | optional (`group`) | `group` keeps one budget for the quota group; `definition` keeps one for each request definition in it |

A header name is 1 to 64 bytes of letters, digits and hyphens. It may not be a reserved request
header, nor start `Proxy-` or `X-Forwarded-`, nor contain `authorization`, `password`, `secret`,
`token` or `bearer` in any letter case. The given names (`limit`, `remaining`, `reset.header`) must
differ from each other, ignoring letter case. A reset or a scope with neither count declares
nothing and is refused. A fault in a declaration is `throttle`, with the place of the key (for
example `throttle.reset.header`); a wrong JSON type, a missing key, an unknown key and an unknown
spelling use the codes of any other object.

How a response is read, for each declared header: the name is found without regard to letter case;
a header sent more than once, a value that is empty, over 128 bytes or not of the declared form is
ignored, as if the vendor had not sent it. A count is held at 1,000,000,000. A reset is read as a
Retry-After is: one further away than the request's life (at most 72 hours) ends a throttled request
`dead` with the reason `throttle_beyond_horizon`, and a learned window or a group hold is held at 72
hours from now, so no header holds a group for longer than that. A reset is read against
the server's clock: a vendor clock a few seconds off moves the end of a window by that much.

```json
"throttle": {
  "limit": "X-RateLimit-Limit",
  "remaining": "X-RateLimit-Remaining",
  "reset": {"header": "X-RateLimit-Reset", "form": "epoch_seconds"},
  "scope": "group"
}
```

## Evidence

A pack with a definition of class `receiver_dedup` must have `evidence.receiver_dedup`:

| Key | Rule |
|---|---|
| `source` | `vendor_documentation` or `recorded_test` |
| `reference` | 1 to 256 bytes of UTF-8 without control bytes |
| `note` | 1 to 1,024 bytes of UTF-8 without control bytes |

A note for a class no definition claims is refused. Class `none` needs no note. The parser checks
that a note is present and well formed; whether it is true is a matter for review.

## Caps and versions

| Cap | Value |
|---|---|
| Pack size | 1 MiB (`kMaxPackBytes`) |
| Structural values in a pack | 100,000 (`kMaxJsonValues`) |
| Nesting depth in a pack | 32 (`kMaxJsonDepth`), counted from the root, so a body template may be 29 deep |
| Definitions in a pack | 64 (`kMaxDefinitionsPerPack`) |
| Parts in one header value | 16 (`kMaxHeaderValueParts`) |
| Evidence reference, note | 256 and 1,024 bytes |

`registry_version` must equal the server's `kOutboundRegistryVersion`: a higher one is
`registry_version_too_new`, a lower one `registry_version_too_old` (the pack must be revised for
the new registry). A change to any registry enum or bound, or to the list of statuses that may be
read as "the vendor did not act", raises the version. The one exception is `AuthScheme`: a pack has
no key that names an authentication scheme, so an `AuthScheme` enumerator does not raise it. `pack_format` and `registry_version` are
judged before the unknown-key check, so a later format reports its version, not a key.

A pack never carries an authentication scheme, a token URL or a credential: the connection holds
them. A pack whose vendor uses OAuth access tokens
([connections](outbound-connections.md#oauth-20-client-credentials)) declares its `401` answer as
`auth_failed` with a rule (a rule with `status_lo` and `status_hi` 401), so the sender can tell a
token the vendor stopped accepting from an answer the status table decided; see
[outbound sender](outbound-sender.md#a-rejected-token). Without such a rule an OAuth connection's
`401` keeps the 15-minute hold.

A definition is identified by its pack's name and its id: ids are unique within a pack only.

A definition that loads can still be refused when a request is rendered (the rendered path and
query are at most 8,192 bytes, the rendered body at most 256 KiB): those bounds depend on the
values.

## Faults

`parse_pack` stops at the first fault: the strict JSON parse; the root's type, `pack_format`,
`registry_version`, unknown keys, required keys, `name`, `version`; the throttle declaration; the
definitions in array order
(within one object: type, unknown keys, required keys, values; a variable, an extraction and a
guarantee then check which keys their type, source, class or carrier takes); `validate_definitions` over all of
them; then the evidence. An exception raised while parsing is returned as `internal`.

## Example

```json
{
  "pack_format": 1, "registry_version": 5, "name": "example_api", "version": 1,
  "evidence": {"receiver_dedup": {"source": "vendor_documentation",
      "reference": "Example API guide, section 4", "note": "One effect per key for 24 hours."}},
  "definitions": [{
    "id": "create_record", "effect": "mutation", "method": "post",
    "path_segments": ["api", "records"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 200}],
    "body_template": {"title": {"$var": "title"}},
    "rules": [{"status_lo": 201, "status_hi": 201, "pointer": "/id", "outcome": "delivered"},
              {"status_lo": 400, "status_hi": 401, "outcome": "rejected"}],
    "extraction": [{"name": "ref", "source": "json_pointer", "pointer": "/id", "is_reference": true}],
    "guarantee": {"class": "receiver_dedup", "carrier": "header", "header": "Idempotency-Key",
                  "scope": "account", "same_key_diff": "refused", "window_seconds": 86400}
  }]
}
```
