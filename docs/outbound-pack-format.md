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

The format can declare the guarantee class `probe_reconcile` (class C) and the check request it
needs ([Class C](#class-c-probe_reconcile-and-its-check-request)). The server parses and validates
the declaration, renders both requests, sends the check request itself after an unclear send and
reads the answer, and it refuses the direct submission of a check request. A class C mutation whose
outcome is unclear waits in `needs_resolution` with an open check ([outbound
sender](outbound-sender.md#the-automatic-check-of-a-class-c-request)); a check that finds no record
leaves the request for an operator, and nothing sends the mutation again by itself. The same check
request is sent once more, for every generation, after a request that was sent more than once is
`delivered` ([the duplicate
look](outbound-sender.md#the-duplicate-look-of-a-delivered-class-c-request)). No shipped pack uses
the class.

The format can also declare that a mutation only starts a job at the vendor ([Jobs](#jobs-a-mutation-that-starts-a-job)):
where the job reference sits in the answer, which read of the pack asks about the job, and how to read
that read's answer. The server does not poll. A request whose answer says a job was started waits for an
operator.

## Adding a pack

1. Put the file at `content/packs/<name>.json` (any `*.json` under `content/packs/` is an outbound
   pack).
2. Rebuild the server. `server/core/scripts/embed_content.py` embeds the file's bytes unchanged
   (`kBundledOutboundPacks`). The build fails on a file that holds a non-ASCII byte, a NUL, a CR or
   the sequence `)BCT"` (write non-ASCII text as `\uXXXX`), and on two files with the same name.
3. Add an entry for the file to `tests/outbound_pack_digests.json` (see "The digest list" below).
4. Start the server. It parses and validates every shipped pack, then records each one in the
   database (see "Stored copies" below).

The build checks bytes only. The server's C++ parser is the one reader of the content.

## The digest list

`tests/outbound_pack_digests.json` lists every `*.json` file under `content/packs/`, in any
subfolder, with the pack's `name`, its `version` and the SHA-256 of the file's bytes:

```json
{"format": 1, "packs": [{"name": "example_api", "version": 1, "sha256": "<64 lower-case hex digits>"}]}
```

A pack with other bytes is a new version. If you change a pack file in any way, raise its `version`
and add a new entry; never edit the digest of an entry that exists, and keep the old entry. The
gate `tests/test_outbound_pack_digests.py` fails when:

- a shipped pack's name, version and digest are not listed;
- a name and version, or a digest, is listed twice;
- the list is malformed (an unknown key, a version below 1, a digest that is not 64 lower-case hex
  digits).

In CI the gate also reads the list at the first parent of the merge commit that the job
`docs-lint-changelog-docs` checked out, and fails when an entry there is changed or missing. The run
prints how many entries it compared, or that the base has no list. To get the digest of a file, run
`sha256sum content/packs/<name>.json`.

## Stored copies

At every start the server records each shipped pack in its database (ADR-0082). It looks up the
stored row of the pack's name and version. A name and version that is not stored is added with its
exact bytes and digest. One that is stored is compared with the server's copy: if the stored row
holds other bytes, or the server's bytes are stored under another entry, the server logs an error
that names the pack, the version and both digests, raises `yuzu_server_outbound_stored_pack_mismatch`
and starts. A start whose packs are all stored writes nothing. Sends, connection checks and the
replay preview use the packs in the server, never the stored copy, so the stored row changes no
send. A stored version cannot be changed or removed through the server.

### Reading the stored copies

An operator with `OutboundPack:Read` can list the stored versions and open one: `GET /api/v1/outbound/packs`,
`GET /api/v1/outbound/packs/{id}` and, for the exact bytes as an attachment,
`GET /api/v1/outbound/packs/{id}/content`; the MCP tools `list_outbound_packs` and `get_outbound_pack` give the
list and one version without the request path of a definition, the source reference and the recording
account. A version's answer shows each definition's id, effect, guarantee class, method and variables,
so a pack's definition ids can be read without SQL. The `source` column has the values `shipped` and
`imported`; this server records only shipped packs. An answer is built from the stored bytes, which the
server parses with the same parser as at start. When the bytes parse, the answer checks the
stored name, version, pack format and registry version and the stored definition rows against the pack's: a difference in
name, version, pack format, registry version, count, order, id, effect or class, bytes that
do not match the stored digest, or a stored value that this store never writes, is a `damaged` answer (`500`),
never a partial one. When the bytes do not
parse, the answer is `200` with `readable` `false` and the parser's fault. The parser accepts the registry
versions listed under [Caps and versions](#caps-and-versions): when a stored version states a number below the lowest accepted one, that
version reads `readable` `false` with the fault `registry_version_too_old`, which is expected, and none of its
name, version, pack format, registry version or definition rows is compared then. An answer that is not an error
is not proof that a row is unaltered; the runbook lists [what no read check
shows](outbound-runbook.md#a-stored-pack-reads-as-damaged). See the [REST
reference](user-manual/rest-api.md#outbound-packs) and the [runbook](outbound-runbook.md#a-stored-pack-reads-as-damaged).

The comparison covers the bytes and digest of the versions this server ships, and nothing else.

A pack whose bytes change under the same `version` is a different pack to the sender: a request
records the pack's digest when it is queued, and a request whose pack has another digest when it is
about to be sent ends `dead` with `pack_changed` and is not sent. This is why the digest list requires a
new `version` for changed bytes, and why the requests queued for a pack should finish before a
build that changes it is installed.

The server does not start when the pack store cannot be created or checked, or when a shipped pack
cannot be recorded or read back. The log lines are `[PG] Refusing to start: outbound pack store
migration/open failed` and `[PG] Refusing to start: a shipped outbound pack could not be recorded`;
the `OutboundPackStore:` and `PgMigrationRunner:` lines before them name the cause (see the [outbound
runbook](outbound-runbook.md#the-server-refuses-to-start-on-the-pack-store)).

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

Apart from the placeholder keys `$var`, `$wire_key`, `$key_filter`, `$job_ref` and `$request_id`, the keys inside a definition are the member
names of the definition model, except `window_seconds`, `settle_delay_seconds`, `interval_seconds` and
`max_wait_seconds` (the members are `window`, `settle_delay`, `interval` and `max_wait`) and
`guarantee.class` (the model holds the class as the declaration's type). Enumerator values
are the registry names, exact case. Every object refuses a key that is not listed for it. Nothing
is defaulted except the keys marked optional. JSON `null` is accepted only for a literal
(`rules[].literal`, a condition's `value`, an `equals`) and inside a body template (not as the whole
template).

### Root object

| Key | Type | Required | Rule |
|---|---|---|---|
| `pack_format` | integer | yes | exactly 1 |
| `registry_version` | integer | yes | 6, 7 or 8; what the pack may use depends on it, see [Caps and versions](#caps-and-versions) |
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
| `matches` | object | optional | a read only, and only a GET read with no variables; see Matches |
| `job` | object | optional | a mutation of class `none` or `receiver_dedup` only, for registry version 8; see [Jobs](#jobs-a-mutation-that-starts-a-job) |

**Part** (a path segment, a query value, an element of a header value): a JSON string is a constant
(at most 256 bytes); an object with exactly one key is a placeholder, `{"$var":"<name>"}`,
`{"$wire_key":true}` or `{"$key_filter":"<field>"}`. `{"$request_id":true}` is not a Part placeholder: it is accepted only as a whole
leaf of the body template, where the renderer writes the Yuzu request id as a string, for the
vendor to store as a trace. Its value must be `true`. It needs no variable, no guarantee class and
no `pack_format` or registry change. `{"$key_filter":"<field>"}` is accepted only as the whole value
of one query parameter of a check request (a read with `matches`); `<field>` is `[A-Za-z][A-Za-z0-9_]{0,63}`. The pack parser only reads the shape; the definition
rules refuse it in a path segment, a header or a definition without `matches`, or with another field,
as `key_filter_fault`, and in a body template as `bad_placeholder`. `{"$job_ref":true}`, for registry
version 8, stands for the reference of a started job. It is accepted only as a whole path segment or a whole
query value of a poll read (see [Jobs](#jobs-a-mutation-that-starts-a-job)), and its value must be `true`. The
definition rules refuse it anywhere else, a header part and the body template of a POST, PUT or PATCH
included, as `job_ref_fault` (any body template on a GET is `body_not_allowed`).

**Variable**: `name`, `type` (`string`, `integer`, `boolean`) and `data_class` (`operational`,
`personal`) are required. A `string` also requires `max_len` (1 to 4096); an `integer` requires
`min` and `max` (int64, `min` not above `max`); a `boolean` takes no bound. A bound key of another
type is refused. A variable whose value holds a comma, semicolon or quote is passed into a header
as it is: the pack author chooses which variables a header carries.

**Rule**: `status_lo` and `status_hi` (100 to 599) and `outcome` (`delivered`, `rejected`,
`auth_failed`, `throttled`, `ambiguous`, `effect_assumed`, and for registry version 8 `job_started`) are required; `pointer` (a JSON pointer
string) is optional; `literal` is optional: `null`, a string, a boolean or an integer that fits
int64. No `literal` key means no literal; `"literal": null` compares with JSON null. `when` is an
optional array of 1 to 4 conditions, for registry version 7 or 8: see [Conditions](#conditions-when).

**Extraction**: `name` and `source` (`json_pointer`, `response_header`, `first_element`) are required;
`json_pointer` requires `pointer` and refuses `header`; `response_header` requires `header` and
refuses `pointer`; `first_element`, for registry version 7 or 8, requires `list`, `field`, `equals` and
`pointer` and refuses `header`: see [First element](#first-element-of-a-list). `is_reference`
(boolean) is optional.

**Guarantee**: `class` (`receiver_dedup`, `none`, `probe_reconcile`) is required. `none` takes no
other key. `receiver_dedup` requires `carrier` (`header`, `body_pointer`), `scope` (`credential`,
`account`, `endpoint`), `same_key_diff` (`refused`, `returns_original`, `undocumented`) and
`window_seconds` (1 to 2,592,000), plus `header` for the `header` carrier or `body_pointer` for the
`body_pointer` carrier, and refuses the keys of `probe_reconcile` that no other class takes
(`probe`, `settle_delay_seconds`, `on_absent`). `probe_reconcile` requires `body_pointer`, `probe`,
`settle_delay_seconds` and `on_absent`, and refuses `carrier`, `scope`, `same_key_diff`,
`window_seconds` and `header`; see Class C.

**Matches**: `result_pointer` and `key_pointer` (JSON pointer strings) are required;
`reference_pointer` is optional. No other key.

## Conditions: `when`

A rule may carry conditions on the response body. All of them must hold, and so must the rule's own
`pointer` when it has one. A pack that uses them states registry version 7 or 8. The four sets of a
[job](#jobs-a-mutation-that-starts-a-job) are lists of the same conditions.

| Key | Required | Rule |
|---|---|---|
| `pointer` | exactly one of `pointer` and `count` | a JSON pointer to the value to compare |
| `count` | see `pointer` | an object with exactly `list`, `field` and `equals`: the number of elements of the array at `list` whose value at `field` equals `equals`. `list` may be `""` (the body is the array); `field` may not |
| `op` | yes | `eq`, `ne`, `lt`, `le`, `gt`, `ge`, `in` |
| `value` | yes, except with `in` | one literal: any type for `eq` and `ne`, an integer for the other four and for every `count` |
| `values` | yes, with `in` | an array of 1 to 32 literals of one type, not null; not with `count` |

A string literal is at most 256 bytes. A definition may read at most 10 lists, its `count` conditions
and its `first_element` extractions together. A `rejected` rule for a 2xx status needs a `pointer`
of its own (not `""` without a `literal`) or a condition with `pointer` and `eq` or `in`: "is not",
"more than" and a count do not name what the vendor said. A definition with a `job` asks more of a
`rejected` rule for a 2xx status and of some `delivered` rules: see [Jobs](#jobs-a-mutation-that-starts-a-job).

A missing key, or one the condition does not take, is refused as elsewhere in a pack. A float, an
array or an object as a literal is `wrong_type`. Literals the operator does not take, too many or too
few of them, and a `field` of `""` are refused as `condition_fault`, at a place such as
`rules[1].when[0]`; too many conditions in a rule at `rules[1].when`; too many lists at `rules`, or at
`extraction` when the rules alone are within the limit. An empty `when` is `missing_key`. In a pack that
states `registry_version` 6, `when` is `unknown_key` and `first_element` is `unknown_name`: state 7 or 8.

A condition is true, false or in doubt:

| What the response holds | Condition |
|---|---|
| a value of the literal's type | the comparison decides |
| no value at the pointer, or null | false for every `op`, `ne` included. Compared with `null` itself, a null value makes `eq` true and any other value makes `ne` true |
| a value of another type (a float is not an integer), or a pointer that steps into a string, a number or a boolean, or into an array by anything but an index (`-` and `01` are not indexes) | in doubt |
| `count`: no list, or null | false. It is not a count of zero; an empty array is |
| `count`: an element whose `field` is null | the element does not match, unless `equals` is null. An item with a null state is therefore not counted as failed |
| `count`: not an array, more than 1,000 elements, an element that is not an object, has no `field` or has one of another type | in doubt |

When every condition is true the rule matches. When one is false it does not match, and the next rule
is tried. Otherwise one is in doubt, and no later rule, not-processed status or status default is
used: a mutation is `ambiguous`, whatever the status, and a read is `read_failed`. A body that cannot be read as JSON
does the same when a rule for that status has `when`, even if a rule with only a `pointer` is reached
first. When no rule for the status has `when`, a mutation whose 2xx body cannot be read is
`effect_assumed` (`ambiguous` for a mutation with a `job`). A rule with neither `pointer` nor `when` does not need the body: when it comes
first, it decides.

An `ambiguous` mutation waits for an operator, or for its check request when it is class C, and is not
sent again by itself. For class C the check then decides: it can end the request `delivered` when the
vendor has the record, whatever the answer said of the items.
A read that failed is asked again after the backoff.

The rules judge only an answer the transport read as complete. When the whole request was written, a
2xx answer the transport saw cut short, over the size cap or not identity-encoded ends the mutation
`delivered` with the reason `delivered_reference_unknown`, whatever conditions the pack has. A mutation
with a `job` is the exception: that answer is `ambiguous`. An
answer that states no length and is ended early by a clean close looks complete, so the rules judge it.

A rule with `when` may say `ambiguous` for a 2xx status, for an answer that says the work was only
partly done. Without `when` that is refused as `rule_outcome_not_allowed`.

**A 2xx answer that no rule matches is not a refusal.** On a mutation it is `effect_assumed`, and the
request ends `delivered` with the reason `delivered_reference_unknown`; for a mutation with a `job` it is
`ambiguous`. So a condition on the
`delivered` rule alone does not hold a request back: name the other answers too. Put the refusals
first, then what is unclear, then `delivered`:

```json
[{"status_lo": 200, "status_hi": 200, "outcome": "rejected",
  "when": [{"pointer": "/state", "op": "eq", "value": "failed"}]},
 {"status_lo": 200, "status_hi": 200, "outcome": "ambiguous",
  "when": [{"count": {"list": "/items", "field": "/state", "equals": "failed"},
            "op": "gt", "value": 0}]},
 {"status_lo": 200, "status_hi": 200, "outcome": "delivered",
  "when": [{"pointer": "/state", "op": "in", "values": ["done", "closed"]},
           {"count": {"list": "/items", "field": "/state", "equals": "failed"},
            "op": "eq", "value": 0}]}]
```

A failed batch is refused even when its list cannot be read, because that rule comes first. A batch
with a failed item, or with an item that cannot be read, is `ambiguous`. A state that no rule names
in a batch with no failed item, and an answer without `items` whose state is not `failed`, match no
rule, so the request ends `delivered` (`delivered_reference_unknown`): add a rule for each other
answer the vendor can give.

On a read, a 2xx answer that no rule matches is `delivered`, so a condition on a `delivered` rule
guards nothing there. Refuse the rest with a second rule. This check request counts the rows only when
the vendor says the list is complete; any other answer that has a list is refused or in doubt, and the
check is asked again:

```json
[{"status_lo": 200, "status_hi": 200, "outcome": "delivered",
  "when": [{"pointer": "/complete", "op": "eq", "value": true}]},
 {"status_lo": 200, "status_hi": 200, "outcome": "rejected", "pointer": "/result"}]
```

More limits to plan for:

- On a 401 or a 429, a condition in doubt also replaces the status default. The request is then
  `ambiguous` (a read is `read_failed`), and the status alone does not hold the connection or the
  quota group (budget headers the pack declares are read on every complete answer). Leave conditions off those two statuses unless the vendor's answer needs them.
- A list that grows past 1,000 elements is in doubt, however its elements read.
- When the vendor changes the type of a value a condition reads, every mutation whose answer that
  condition judges waits for an operator, or for its check, and the queue can fill. Pause the
  connection while you correct the pack. For other pack changes the queue should finish first (see
  [Stored copies](#stored-copies)); here do not wait for it, because each further send adds a waiting
  request. The corrected pack needs a higher `version` and a new entry in
  [the digest list](#the-digest-list), and the server must be rebuilt with it. The requests that are
  still to be sent under the old one then end `dead`, reason `pack_changed`.
- An answer with no body, such as a 204, cannot be read. Leave conditions off such a status, or every
  such answer to a mutation waits, unless a rule with neither `pointer` nor `when` comes first.
- A `literal` beside a rule's `pointer` works another way: a value of another type does not match, and
  the next rule is tried. Use `when` where a changed type must not fall through to `delivered`.
- The record of the request does not say which rule decided, or that a condition was in doubt.
- A count sees the one answer only. If the vendor pages the list, it counts the first page.

## First element of a list

A pack that uses it states registry version 7 or 8. An extraction with `source` `first_element` reads the
array at `list`, takes the first element whose value at `field` equals `equals`, and reads `pointer` inside that element. `field` and `pointer` may
not be `""`.

```json
{"name": "ref", "source": "first_element", "list": "/items", "field": "/state",
 "equals": "created", "pointer": "/id", "is_reference": true}
```

The value is `absent` when no element matches, when the array is missing, null, not an array or
longer than 1,000 elements, and when an element before the first match cannot be compared (it is not
an object, or has no `field` or one of another type): that element could have been the first. A
reference that cannot be read makes a `delivered` answer `effect_assumed`, as for every source (a
mutation with a `job` is `ambiguous` instead).

## Jobs: a mutation that starts a job

For a vendor whose answer to a mutation says only that a job was started, and that reports how the job
ended when it is asked about it with a read. A pack that uses jobs states registry version 8.

**The server does not poll.** It sends no poll read. An answer that a `job_started` rule decides is
treated as an unclear send: the request waits in `needs_resolution` for an operator and is never
`delivered`. The format declares the job, the load checks it, and the server can judge the answer to a
poll (see [`outbound-delivery-contract.md`](outbound-delivery-contract.md#job-evaluation)); nothing sends
the poll. `interval_seconds` and `max_wait_seconds` are checked and kept, and nothing acts on them:
neither ends a waiting request. The server keeps no job reference, so put a value that the vendor can
search for into the start request (a variable, or `{"$request_id":true}`): an operator finds the job at
the vendor by it.

A mutation may carry a `job` object:

| Key | Required | Rule |
|---|---|---|
| `reference` | yes | a JSON pointer to the job reference in the answer to the start; not the root pointer |
| `poll` | yes | the id of a read of the same pack that holds `{"$job_ref":true}` |
| `interval_seconds` | yes | 10 to 3,600; not above `max_wait_seconds`. Kept with the definition; nothing acts on it |
| `max_wait_seconds` | yes | 60 to 604,800 (7 days). Kept with the definition; nothing acts on it, and it ends no waiting request |
| `succeeded`, `failed`, `running` | yes | each an array of 1 to 4 conditions, as for `when` |
| `partial` | optional | an array of 1 to 4 conditions; an empty array is `missing_key` |
| `failed_has_no_effect` | optional (false) | boolean: the pack author's statement that a failed job changed nothing at the vendor. The server keeps it with the definition and does not act on it |

Each of `succeeded`, `failed`, `running` and `partial` is a set of conditions that all must hold. An empty
array is `missing_key`, as for `when`. A missing key, an unknown key and a wrong type are refused as
elsewhere in a pack. The definition rules refuse a bound as `bound_out_of_range` (place
`job.interval_seconds` or `job.max_wait_seconds`; an interval above the time limit is refused at
`job.interval_seconds`), a condition that the registry does not allow as `condition_fault` (place
`job.succeeded[1]`), and a root `reference` or a `job` where it may not stand as `job_fault`. A `reference`
that is not a well-formed pointer is `bad_pointer`, as for every pointer of a pack.

**The start.** Only a mutation of class `none` or `receiver_dedup` may carry a `job`. With `repeat_safe` or
class `probe_reconcile` it is `job_fault` at `job`: the check of class C proves that a record exists,
which for a job says only that it started. A definition with a `job` needs at least one rule with the
outcome `job_started` (`job_fault` at `rules`). That outcome is allowed only on a mutation with a `job`
and only for a status range wholly inside 200 to 202; anywhere else it is `rule_outcome_not_allowed`. A
`delivered` rule may stand beside it, for a vendor that sometimes finishes at once: on another status (a
`delivered` rule on 200 beside a `job_started` rule on 202), or on the same status when it names a
value, as the next paragraph says.

**Rules that name a value.** In a definition with a `job`, two kinds of rule must name a value the vendor
sent:

- a `delivered` rule whose status range meets the range of any `job_started` rule of the definition;
- a `rejected` rule whose status range meets 200 to 299.

A rule names a value when it has a `literal` that is not null, or a `when` condition on a `pointer` with
`eq` or `in` whose value is not null. A bare `pointer`, a `ne`, a comparison of order (`lt`, `le`, `gt`,
`ge`), a `count` and a null name none. The order of the rules does not matter. A rule of these two kinds
that names no value is `rule_outcome_not_allowed`, at `rules[<i>]` (a `rejected` rule with no pointer and no `eq` or `in` condition on a pointer is `rejected_on_2xx_needs_pointer`, as in any definition).
The check cannot know what the vendor sends, so two things are for the author. Name a value that a start
answer never holds: a value that a start answer holds too passes the check and is still read as finished or
refused. Let the `job_started` rules cover every status on which the vendor can start a job: a `delivered`
rule on a success status that no `job_started` rule covers is not checked.
Without this check a `delivered` rule could
read an answer that only says a job was started as finished, and a `rejected` rule could read it as
refused: the request would end `dead`, and a `dead` request can be replayed, which starts a second job.
Allowed, for example: a `delivered` rule on 200 beside a `job_started` rule on 202; a `delivered` rule on
202 with `{"pointer": "/state", "op": "eq", "value": "done"}`; a `rejected` rule on 422. A definition
without a `job` is not affected.

When a `job_started` rule decides, the server reads the job reference at `reference`, by the rules for a
reference ([extraction values](outbound-delivery-contract.md#extraction-values)). The reference must be 1
to 256 bytes of visible ASCII (0x21 to 0x7E) without `/`, `\`, `%`, `?` or `#`, not `.`, and with no `..`
anywhere in it. A reference that cannot be read or does not fit is not used, and the answer is `ambiguous`. In both cases
the request waits for an operator. The reference is not stored on the request.

A definition with a `job` never assumes an effect. Where the rules say `effect_assumed` for any other
mutation (a redirect, a cut-off success, no rule that matches, a success with a reference that cannot
be read), a definition with a `job` is `ambiguous`.

**The poll** is a read of the same pack named by `poll`: a GET with no variables, no `matches` and
exactly one `{"$job_ref":true}`, as a whole path segment or a whole query value. The renderer encodes the
reference for that place, as it encodes a variable, so the reference cannot add a segment, a query or a
host. A header and a body never hold it. A `$job_ref` in any other place, or twice in one definition, is
`job_ref_fault`. A `poll` that names no read of the pack, or a read without one, is `job_fault` at
`job.poll`. The lists read by the poll's own rules and by the four sets of the job together may not
exceed 10 (`condition_fault` at `job`). A poll read cannot be submitted: the submit refuses it as
`definition_not_allowed`, whatever the connection allows, and the sender refuses a stored request that
names one the same way, before it opens the credential. The server never follows an address that the vendor returns, never
follows a `Location` header and never takes a job reference from one, and refuses redirects; a vendor
that gives a link and no separate reference is not supported.

**Judging the answer to a poll.** The poll's own rules and the status table decide first, as for any read:
a refused credential, a throttle, a refusal and a failed read keep their own outcome. Only a status of 200,
201 or 202 with a body that can be read as JSON is judged further; any other answer is a failed read. All
four sets are judged on every answer, with one shared budget, so the order they are written in decides
nothing. A set that is left out counts as false.

| What holds | Finding |
|---|---|
| exactly one of `succeeded`, `partial`, `failed`, `running` is true and the others are false | that one |
| none is true, or more than one, or any of them is in doubt | `unclear` |

`unclear` is never done and never failed. A condition is true, false or in doubt as in
[Conditions](#conditions-when). Write the sets so that at most one can hold for any answer: two true sets
give `unclear`. The load does not detect a set that can never hold.

```json
{
  "pack_format": 1, "registry_version": 8, "name": "example_job_api", "version": 1,
  "definitions": [{
    "id": "start_export", "effect": "mutation", "method": "post",
    "path_segments": ["exports"],
    "rules": [{"status_lo": 202, "status_hi": 202, "outcome": "job_started"},
              {"status_lo": 400, "status_hi": 401, "outcome": "rejected"}],
    "guarantee": {"class": "none"},
    "job": {"reference": "/job/id", "poll": "check_export",
            "interval_seconds": 30, "max_wait_seconds": 3600,
            "succeeded": [{"pointer": "/state", "op": "eq", "value": "done"}],
            "partial": [{"pointer": "/state", "op": "eq", "value": "done_with_errors"}],
            "failed": [{"pointer": "/state", "op": "eq", "value": "failed"}],
            "running": [{"pointer": "/state", "op": "in", "values": ["queued", "running"]}]}
  }, {
    "id": "check_export", "effect": "read", "method": "get",
    "path_segments": ["exports", {"$job_ref": true}]
  }]
}
```

The start renders `POST /exports`. The poll renders `GET /exports/<reference>`.

## Class C: `probe_reconcile` and its check request

For a vendor that keeps no idempotency key but can be asked for a record by a value of the caller's
choice. The mutation carries the wire key (`{"$wire_key":true}`) once in its body, at the pointer
`body_pointer` names (and, as for a body-carried dedup key, may also use it as one whole path
segment). The `probe` is the id of another definition of the same pack: a GET read that declares
`matches` and puts the key in a filter.

| Key | Where | Rule |
|---|---|---|
| `body_pointer` | `guarantee` | a JSON pointer; the key must be in the body exactly once, there |
| `probe` | `guarantee` | the id of a read in the same pack that has `matches` |
| `settle_delay_seconds` | `guarantee` | integer, 1 to 3,600: the wait before the first check of an unclear send. The check's time limit is this delay plus one hour, fixed when the unclear send is recorded |
| `on_absent` | `guarantee` | `hold`, the only value: a check that finds nothing leaves the request for an operator and never sends it again by itself |
| `result_pointer` | `matches` | where the answer holds the array of rows; the root pointer is allowed |
| `key_pointer` | `matches` | where one row holds the key, as a string; not the root pointer |
| `reference_pointer` | `matches` | optional; where one row holds the vendor's record reference; not the root pointer |
| `{"$key_filter":"<field>"}` | one query value of the read | rendered `field=<wire key>`, then encoded as one value (`field%3Dkey`) |

All four `guarantee` keys and the class are required, and no other key is allowed. The check
request is a GET read with no variables and exactly one key filter in its query; `key_pointer` and
`reference_pointer` are read against one row. A class C pack needs no evidence note.

How the answer is read (`evaluate_probe`): a record count of none, one or many is stated only for a
status of exactly 200 whose body holds an array at `result_pointer` in which **every** row is an
object with our exact key at `key_pointer`. No other answer gives a record count. Another 2xx, an
unusable body, or a row without the key or with another one is a failed read; a refused credential, a
throttle or another refusal keeps its own outcome, as for any read. Details:
[`outbound-delivery-contract.md`](outbound-delivery-contract.md#probe-evaluation).

Five limits are documented and not enforced, because they depend on the vendor:

- The check request's list limit (the vendor's limit parameter, spelled as the vendor spells it) must
  be at least two: with a limit of one a duplicate is hidden, and the answer reads as one record.
- The key column must hold the whole key (up to 64 bytes). A vendor that truncates it gives rows that
  differ from the key, and the answer is undecidable.
- An empty list means the check did not find a record this account can see, not that no record
  exists. An account without read access to the record gets the same answer, so give the account that
  sends the request read access to what it creates. The sender holds the request for an operator
  and never sends it again by itself.
- A vendor may answer `200` with an error field beside an empty list. Give the read a `rejected`
  rule with the `pointer` of that field; without one the answer reads as no record.
- Only the one answer is read. A vendor that pages first and filters afterwards can answer an empty
  first page while the record is on a later one, and no next-page signal is read. Use the class only
  for a vendor that filters the whole table before it pages.

A check request cannot be submitted (the submit refuses it as `definition_not_allowed`, whatever the
connection allows), and a queued one is refused the same way when the sender reaches it. The sender
sends it only as the check of its mutation and as the read of the duplicate look of a delivered
request (each with the wire key of one generation). The check is a read with no variables, sent on
the same connection. A connection that allows the mutation authorises its check: the allow check is
made on the mutation's definition, and the connection's list need not name the `probe`. How the
check settles is in the [sender](outbound-sender.md#the-automatic-check-of-a-class-c-request). A
read that declares `matches` and that no class C mutation names is accepted by the pack parser; it
can never be submitted and is never sent.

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

A note for a class no definition claims is refused. Classes `none` and `probe_reconcile` need no note. The parser checks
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
| Conditions in one rule | 4 (`kMaxConditionsPerRule`) |
| Literals in one `in` set | 32 (`kMaxConditionSetLiterals`) |
| Lists one definition reads | 10 (`kMaxConditionListsPerDefinition`) |
| Elements of a list that is read | 1,000 (`kMaxConditionListElements`); 10,000 for one response (`kMaxConditionVisits`) |
| Job poll interval | 10 seconds to 1 hour (`kMinJobInterval`, `kMaxJobInterval`) |
| Job time limit | 1 minute to 7 days (`kMinJobMaxWait`, `kMaxJobMaxWait`) |
| Job reference | 256 bytes (`kMaxJobReferenceBytes`) |

The server accepts packs that state registry version 6, 7 or 8 (`kMinOutboundRegistryVersion` to
`kOutboundRegistryVersion`): a higher one is `registry_version_too_new`, a lower one
`registry_version_too_old` (the pack must be revised). A pack may use only what its stated version
has: `when` in a version 6 pack is `unknown_key`, and `first_element` is `unknown_name`. In a pack that
states version 6 or 7, `job` is `unknown_key`, `{"$job_ref":true}` in a path segment, a query value or a
header part is `bad_part`, and the outcome `job_started` is `unknown_name`: state 8. A `$job_ref` in the
body template of a POST, PUT or PATCH is `job_ref_fault` whatever version the pack states. The stated
version is part of the pack's bytes and of its digest, so do not raise it in a pack that uses nothing
new: requests queued under the other bytes would end `dead`, reason `pack_changed`, and a caller that
repeats a submit with the same key gets `key_conflict`.

A new version that only adds keeps the lowest accepted version. A change that refuses something an
accepted version allows, or renders or judges it differently, raises the lowest accepted version.
A change to any registry enum or bound, or to the list of statuses that may be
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
  "pack_format": 1, "registry_version": 6, "name": "example_api", "version": 1,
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

A class C pack (the example is made up; no shipped pack declares the class):

```json
{
  "pack_format": 1, "registry_version": 6, "name": "example_probe_api", "version": 1,
  "definitions": [{
    "id": "create_record", "effect": "mutation", "method": "post",
    "path_segments": ["records"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 200}],
    "body_template": {"ref": {"$wire_key": true}, "title": {"$var": "title"}},
    "rules": [{"status_lo": 201, "status_hi": 201, "outcome": "delivered"}],
    "guarantee": {"class": "probe_reconcile", "body_pointer": "/ref", "probe": "find_record",
                  "settle_delay_seconds": 30, "on_absent": "hold"}
  }, {
    "id": "find_record", "effect": "read", "method": "get",
    "path_segments": ["records"],
    "query": [{"name": "filter", "value": {"$key_filter": "ref"}},
              {"name": "limit", "value": "2"}],
    "matches": {"result_pointer": "/result", "key_pointer": "/ref", "reference_pointer": "/id"}
  }]
}
```

The check request renders its query as `?filter=ref%3D<key>&limit=2`.
