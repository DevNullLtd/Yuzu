# Response Store and Data Export

The response store persists every instruction result returned by agents. It
provides filtering, aggregation, and export capabilities so operators can
analyze fleet-wide data without an external database.

## Storage

Responses are stored in the server's PostgreSQL substrate (schema
`response_store`, ADR-0039 — see the "Storage substrate (PostgreSQL)" section
below for the migration and retention details). Each response is recorded as a
`StoredResponse` containing the agent identity, instruction metadata, execution
status, result payload, and timing information.

| Setting | Default | Description |
|---|---|---|
| Retention period | 90 days | Responses older than this are deleted by the clock-guarded retention reap (`--response-retention-days` / `YUZU_RESPONSE_RETENTION_DAYS`; a value of 0 or less disables the reap, so responses never expire) |
| Reap cadence | ~1 hour | How often the shared maintenance thread runs the expired-response reap |

## Response structure

Every stored response contains:

| Field | Type | Description |
|---|---|---|
| `id` | integer | Unique identifier for the response |
| `instruction_id` | string | Identifier of the instruction that was executed |
| `agent_id` | string | Agent that produced the response |
| `timestamp` | integer | Unix timestamp when the server recorded the response |
| `status` | integer | CommandResponse::Status enum value (0 = success, etc.) |
| `output` | string | Command output text |
| `error_detail` | string | Error message if the execution failed |

## Typed result schemas

Every instruction definition declares a result schema specifying column names
and types. This enables structured querying and ensures clean export to
downstream analytics platforms.

| Type | Description | Example value |
|---|---|---|
| `bool` | Boolean | `true` |
| `int32` | 32-bit signed integer | `42` |
| `int64` | 64-bit signed integer | `1099511627776` |
| `string` | UTF-8 text | `"Windows 11 Pro"` |
| `datetime` | ISO 8601 timestamp | `"2024-03-19T14:30:00Z"` |
| `guid` | UUID | `"550e8400-e29b-41d4-a716-446655440000"` |
| `clob` | Large text (configurable truncation) | Full file contents, log output |

Typed schemas make it straightforward to create ClickHouse tables, Splunk
sourcetypes, or Excel pivot tables from exported data.

## REST API

### GET /api/responses/{instruction_id}

Retrieve responses for a specific instruction execution with optional
filtering and pagination.

**Forensics-tier rows are served only to a caller who holds `Forensics:Read`.** The rows of
`app_usage`, `browser_inventory`, `certificates`, `execution_artifacts`, `interaction`, `privacy_permissions`,
`process_introspect` and `remote_access_audit` are absent, with no marker, for any other caller, and counts and truncation
flags cover only the rows that caller may read, so an empty result does not prove that no data
exists. A stored response is labelled with the plugin the server recorded when it dispatched the command; one whose command id has no server record is stored as `~unverified`, which is served under the same tier. See "Forensics-tier rows" in the REST API guide. The dashboard's create-group-from-results action reads facets through the same tier; when the server cannot determine the caller's authority it creates nothing, answers HTTP `200`, and shows an error toast ("The permission check for this action could not be completed. Nothing was created. Retry shortly.") through an `HX-Trigger` `showToast` header, because the create-group form swaps no response body into the page; its store-degraded case answers `503` with its own error toast on the same channel and also creates nothing. Its other refusals travel on the same toast channel: the `422` for no matching agent or for a result set cut by the read cap, the `400` for a duplicate group name, and, for a request carrying a Search term, the `Response:Read` gate's refusal (`403`, or `503` when the permission cannot be checked), which creates nothing. The `500` for a failed group creation shows its own error toast ("The group could not be created. Nothing was created. Retry shortly."); the empty-name `400`, the server-not-configured `500` and the partial-membership `500` show no toast. The action writes `group.create_from_results` but no `response.forensics.read` row, even when the matching agents come from Forensics-tier rows (a documented gap in audit coverage; see the audit log guide).

**Path parameters:**

| Parameter | Type | Description |
|---|---|---|
| `instruction_id` | string | The instruction execution to query |

**Query parameters:**

| Parameter | Type | Description |
|---|---|---|
| `agent_id` | string | Filter by agent |
| `status` | integer | Filter by status (integer enum value) |
| `since` | integer | Only responses at or after this Unix timestamp (inclusive); omit for no lower bound, `0` is accepted and matches the same rows |
| `until` | integer | Only responses at or before this Unix timestamp (inclusive); omit for no upper bound, must be `1` or more (`0` is `400`) |
| `limit` | integer | Number of responses to return (default 100, at most 1000; zero or below means the default). Asking for more than 1000 and getting a full page sets `result_truncated_by_cap` in the envelope |
| `offset` | integer | Offset for pagination (default 0) |

**Response envelope:**

```json
{
  "responses": [ ... ],
  "count": 42
}
```

When the caller asked for more than 1000 rows and the page came back full (exactly 1000 rows), the
envelope also carries `"result_truncated_by_cap": true`: more rows may exist past the ceiling. The
field is absent otherwise.

**Example --- fetch all responses for an instruction:**

```bash
curl -s -b cookies.txt \
  'http://localhost:8080/api/responses/instr-20240319-001' | jq .
```

**Example --- filter by agent and status:**

```bash
curl -s -b cookies.txt \
  'http://localhost:8080/api/responses/instr-20240319-001?agent_id=agent-007&status=0' | jq .
```

**Example --- paginate through large result sets:**

```bash
# Page 1 (first 100)
curl -s -b cookies.txt \
  'http://localhost:8080/api/responses/instr-20240319-001?limit=100&offset=0' | jq .

# Page 2 (next 100)
curl -s -b cookies.txt \
  'http://localhost:8080/api/responses/instr-20240319-001?limit=100&offset=100' | jq .
```

**Example --- find all failures:**

```bash
curl -s -b cookies.txt \
  'http://localhost:8080/api/responses/instr-20240319-001?status=1' | jq '.responses[] | {agent_id, error_detail}'
```

## Aggregation

### GET /api/responses/{instruction_id}/aggregate

The response store supports server-side aggregation so operators can compute
fleet-wide statistics without downloading every row.

**Query parameters:**

| Parameter | Type | Description |
|---|---|---|
| `group_by` | string | Column to group by (default: `status`). Common values: `status`, `agent_id` |
| `op` | string | Aggregation function: `count` (default), `sum`, `avg`, `min`, `max` |
| `op_column` | string | Column for sum/avg/min/max operations |
| `agent_id` | string | Filter by agent |
| `status` | integer | Filter by status |
| `since` | integer | Only responses at or after this Unix timestamp (inclusive); omit for no lower bound, `0` is accepted and matches the same rows |
| `until` | integer | Only responses at or before this Unix timestamp (inclusive); omit for no upper bound, must be `1` or more (`0` is `400`) |

**Response:**

```json
{
  "instruction_id": "instr-20240319-001",
  "groups": [
    { "group_value": "0", "count": 35, "aggregate_value": 0.0 },
    { "group_value": "1", "count": 7, "aggregate_value": 0.0 }
  ],
  "total_groups": 2,
  "total_rows": 42
}
```

### Supported functions

| Function | `op` value | Description |
|---|---|---|
| Count | `count` | Number of matching responses (default) |
| Sum | `sum` | Sum of a numeric column |
| Average | `avg` | Average of a numeric column |
| Minimum | `min` | Minimum value of a column |
| Maximum | `max` | Maximum value of a column |

### Drill-down

Operators can click an aggregate row in the dashboard to drill down into the
individual responses that compose it. The dashboard passes the group key as
filter parameters to the response query endpoint.

## Data export

### GET /api/responses/{instruction_id}/export

The dedicated export endpoint supports both CSV and JSON formats with the same
filter parameters as the query endpoint. It defaults to a higher limit
(10,000 rows) for bulk exports. Numeric parameters must be one whole base-10 integer
(`since=1e9`, `limit=100abc`, `status=0x1` and `since=1.5` are `400`, not a different
filter); omitting `since` or `until` means no bound on that side, `since=0` is accepted and matches the same rows as omitting it, and `until=0` or a negative
value is `400`.

**Query parameters:**

| Parameter | Type | Description |
|---|---|---|
| `format` | string | Export format: `csv` or `json` (default: `json`) |
| `agent_id` | string | Filter by agent |
| `status` | integer | Filter by status |
| `since` | integer | Only responses at or after this Unix timestamp (inclusive); omit for no lower bound, `0` is accepted and matches the same rows |
| `until` | integer | Only responses at or before this Unix timestamp (inclusive); omit for no upper bound, must be `1` or more (`0` is `400`) |
| `limit` | integer | Number of responses to export (default and maximum 10,000; zero or below serves one row) |

**Example --- export instruction responses as CSV:**

```bash
curl -s -b cookies.txt \
  'http://localhost:8080/api/responses/instr-20240319-001/export?format=csv' \
  -o responses.csv
```

**Example --- export as JSON:**

```bash
curl -s -b cookies.txt \
  'http://localhost:8080/api/responses/instr-20240319-001/export?format=json' \
  -o responses.json
```

The CSV format includes the columns:
`id`, `instruction_id`, `agent_id`, `timestamp`, `status`, `output`, `error_detail`.

**An export omits the Forensics-tier rows a caller may not read.** For a caller without
`Forensics:Read`, the rows of the Forensics-tier plugins (named under
`GET /api/responses/{instruction_id}` above) are left out of the file without a
marker, so such an export can under-report and is not evidence that a plugin returned nothing. An
export that does serve such rows writes a `response.forensics.read` audit row (see the Audit log
guide).

**A bounded export can be cut.** Besides the row limit, an export stops once the rows served
carry 50 MiB of `output` plus `error_detail` (always on whole rows, and at least one row is
served; the last row kept can run past the cap by up to its own size: about 4 MiB for text output,
up to about 12 MiB for output dense in invalid bytes or NULs, because each field is cut to 2 MiB at
ingest before invalid bytes and NULs are replaced by the 3-byte U+FFFD; this includes the `error_detail` written when a terminal frame closes a running row). The cap is not
configurable. A cut export, whether by the row limit with more matching rows left, or by the byte
cap, is marked, so check for it before trusting a bulk pull: the JSON envelope has a top-level
`"result_truncated_by_cap": true`, and a CSV file ends with one extra trailer record,
`# result_truncated_by_cap cause=row_cap` (or `byte_cap`) padded with empty fields to the header's
width. The trailer is the signal that reaches every consumer. Agent output is arbitrary, so a
quoted cell can contain text that looks like the trailer: parse the file as CSV and read the final
record, do not regex-match lines. Two out-of-body signals accompany
it: a CSV response carries an `X-Result-Truncated-By-Cap: true` header, and the download is named
`responses-<instruction_id>-truncated.<json|csv>` instead of `responses-<instruction_id>.<json|csv>`.
A plain `curl -o responses.csv ...` keeps neither (curl picks the file name and drops the headers);
`curl -OJ` keeps the name, and `curl -sS -D - -o responses.csv ...` prints the headers. An uncut
export carries none of these. To read past a cap there is no cursor: pull once per `agent_id`, or
set `until` to the oldest `timestamp` received (inclusive, so rows tied at that second return
again: de-duplicate on `id`). In the JSON envelope, `count` is the number of rows served. The
REST v1 twin (`GET /api/v1/responses/{id}/export`) marks a cut the same way, with the JSON flag
under `pagination` and a 10-field CSV trailer.

### Generic JSON-to-CSV export

**POST /api/export/json-to-csv**

A generic endpoint that accepts any JSON array in the request body and returns
a CSV file. This can be used with data from any Yuzu API. The request is limited
to 16 MiB of JSON and 1,000,000 values, and the CSV to 16 MiB; a larger export
answers `413`, so split it into several requests (limits and errors:
[REST API](rest-api.md)).

```bash
curl -s -b cookies.txt \
  'http://localhost:8080/api/v1/audit?limit=1000' \
  | jq -c '.data' \
  | curl -s -b cookies.txt \
      -H "Origin: http://localhost:8080" \
      -X POST \
      -H 'Content-Type: application/json' \
      -d @- \
      'http://localhost:8080/api/export/json-to-csv' -o audit.csv
```

### Exportable data sources

The JSON-to-CSV endpoint accepts data from any Yuzu API. Common sources:

| Source | How to fetch |
|---|---|
| Instruction responses | `GET /api/responses/{instruction_id}` |
| Audit events | `GET /api/v1/audit` (use `.data` from the envelope) |
| Inventory data | Per-plugin structured blobs via the REST API |

## Analytics integration

### ClickHouse

Create a ClickHouse table matching the instruction's typed result schema, then
periodically load exported CSV or JSON files:

```sql
CREATE TABLE yuzu_disk_usage (
    agent_id    String,
    drive       String,
    total_gb    Int64,
    free_gb     Int64,
    collected   DateTime
) ENGINE = MergeTree()
ORDER BY (agent_id, collected);
```

```bash
# Export and load
curl -s -b cookies.txt \
  'http://localhost:8080/api/responses/disk-usage-001' \
  | curl -s -b cookies.txt \
      -H "Origin: http://localhost:8080" \
      -X POST -H 'Content-Type: application/json' -d @- \
      'http://localhost:8080/api/export/json-to-csv' \
  | clickhouse-client --query "INSERT INTO yuzu_disk_usage FORMAT CSV"
```

### Splunk

Forward response data to Splunk via HEC:

```bash
curl -s -b cookies.txt \
  'http://localhost:8080/api/responses/instr-20240319-001' \
  | jq -c '.responses[]' \
  | while read -r row; do
      curl -s -X POST \
        -H "Authorization: Splunk YOUR-HEC-TOKEN" \
        -d "{\"sourcetype\": \"yuzu:response\", \"event\": ${row}}" \
        https://splunk.example.com:8088/services/collector/event
    done
```

## Storage substrate (PostgreSQL, ADR-0039)

Since the Postgres migration (ADR-0006/0039), responses live in the server's
PostgreSQL database (schema `response_store`), not a local `responses.db`. Three
operator-visible notes:

- **History reset on cutover.** The legacy SQLite `responses.db` is **not**
  migrated — response history is operational, TTL'd telemetry (skippable
  backfill, ADR-0009), so on the upgrade to the Postgres substrate the
  response history starts empty and refills as new commands run. The server
  logs a one-time `response history reset on Postgres cutover` warning at
  first boot. Executions-drawer and Echo views for commands issued before the
  cutover will be empty; commands issued after are unaffected.
- **Non-UTF-8 plugin output is sanitised.** A plugin can emit non-UTF-8 bytes
  in its output/error; PostgreSQL `TEXT` requires valid UTF-8, so such bytes
  are replaced with the Unicode replacement character (U+FFFD) at ingest. The
  response row is still stored and still renders (defanged) — it is not
  dropped or turned into a 500.
- **Rows per agent are bounded.** The store keeps at most `--response-max-rows-per-agent` rows
  (default 256, range 1-65536) for one command on one device. A row is one streamed output frame or
  the final status frame; the agent sends a frame once its buffer reaches about 64 KiB (and a frame
  can be larger), so 256 rows is roughly 16 MiB of streamed output, an illustration and not a byte
  guarantee.
  - **What is kept.** The first rows are kept and the **newest** frames past the cap are dropped, so
    a command that streams more than about 16 MiB to one device loses the tail of its output. The
    row just before the dropped frames ends with a `...[rows past per-agent cap dropped]` marker,
    so a reader can tell a capped stream from a complete one. A terminal frame with output admitted
    afterwards lands after it and is marked itself only if frames are refused after it, so a capped
    pair can carry two marked rows. The marker is one extra line in the stored output, so a
    line-counting reader (the `echo_rows_ge` matcher's fallback) counts it, as it already does the
    byte-cap marker. Raise the flag for such commands.
  - **Certificate answers.** One slice of a `certificates` answer (`discover`, `scan`, `walk` or
    `protocols`) is at most 8 MiB of rows, so it stores up to 128 frames of at least 64 KiB, one
    frame for the remainder and the terminal frame: 130 rows. Below 130 the newest frames of a slice
    are refused, and the last of them carry its cursor row and its coverage trailer, so the stored
    answer has no trailer and cannot be told from a truncated one. The server logs a warning at
    startup when the flag is below 130 and leaves the value as given. The default of 256 holds a
    whole slice.
  - **Terminal frame.** The cap bounds total rows. At the cap, one extra terminal-status row is still
    admitted, and only while no terminal row exists for that command and device, so a capped command
    still shows its outcome. A terminal frame with no output instead finalizes the retained rows in
    place (no new row), after which a further terminal frame at the cap is refused as a replay. A
    redelivered terminal frame on a command and device already at the cap is refused the same way, so
    it also counts as a cap drop and marks the row.
  - **Refused before the database.** The same bound is applied, per command and device, before an
    answer frame takes its place in the ingest queue (the agent's frame budget, see "command answers
    wait for the database" in [upgrading.md](upgrading.md)): output frames past it are dropped
    without any database work, so a capped stream no longer costs a database write per extra frame.
    Such a frame leaves no marker on the stored rows; the execution reports the device's answer as
    not fully stored instead. The store's own check still runs for the frames admitted, which
    matters when a direct stream and a gateway forward write for the same pair.
  - **Counting.** Each refused frame counts on
    `yuzu_server_response_ingest_dropped_total{reason="per_agent_cap"}` (see [metrics.md](metrics.md))
    and logs a rate-limited warning. To find the command and device, grep the server log for
    `per-agent row cap (` — one line carries the cap, the command and the device (the warning is
    rate-limited, the counter is exact).
  - **Concurrency.** There is no lock around the count and the insert, so two writers for the same
    command and device at once (a direct stream and a gateway forward) can overshoot the cap by the
    number of concurrent writers.
- **Facets are bounded.** Each response keeps the distinct (column, value) pairs of its output as
  facets, which drive the facet filter, group-from-results and the agent-count preview.
  - **`bitlocker`'s status row.** The leading `status|state|<level>|<reasons>` row is indexed on its
    first column only, so a filter on Volume, State or Method does not match a device by that row.
  - **Long values.** A value over 2048 bytes (measured on the value as stored, after invalid UTF-8
    and NUL bytes are rewritten) is left out of the response's facets. It is excluded, never
    truncated, because a prefix would be a different value than the one the agent reported. The
    response row, its output and every other facet still persist. Before this limit, one such value
    made the whole facet insert fail and the response lost ALL of its facets. The limit exists
    because the value is part of two database indexes, which refuse an entry over about 2.7 KB.
  - **Older rows.** Older servers indexed values that fit the database index limit (about 2.7 KB
    for an incompressible value, minus the instruction id length; a compressible value could be
    larger). Rows already stored by an older server stay readable until retention removes them.
    Values over 2048 bytes in newly ingested responses are not indexed, so the facet filter, the
    dropdowns and the group-from-results count show nothing or "0 agents" for such a value; this
    includes values between 2049 bytes and about 2.6 KB that older servers indexed. The results
    page shows a hint when a filter value is over 2048 bytes, the REST and MCP agent-count previews
    name such a filter in `unindexed_filter_keys`, and the create-group form's hint says the count may be
    wrong (the group-from-results `422` body carries the same caveat, but the form swaps no body, so
    its toast stays one fixed sentence).
  - **Search term.** On the results page the Search term is part of the group-from-results definition
    and of the "N agents" count (distinct agents with a matching line); the facet-index caveats on
    this page apply to the column filters only. A set whose read was cut by the read cap is partial
    and is refused rather than made into a smaller group. A Search term also needs `Response:Read`
    on the create-group form and the group-from-results action (a substring match over stored
    output is a content read), in addition to `ManagementGroup:Write`.
  - **Cap.** At most 5,000 facets are kept per response, chosen by most lines first, then column
    index ascending, then value ascending, so the same output always keeps the same facets. A rare
    value (one line, such as a single package on one host) sorts late and is the first to be cut.
    The symptom is an agent missing from a facet filter or preview while its response still shows in
    the results. Before, which 5,000 survived was whichever the server held first, so a rare value
    could be cut and the choice was not repeatable.
  - **Lost facets are not recoverable.** A response whose facets were lost (`batch_failed`, or cut
    by `cap`) has no facets re-derived afterwards, and nothing marks such a response as affected
    (#5630). For `batch_failed` (a refused facet insert) run the command again and recreate any static
    group built from the affected response from the NEW run, because running the command again does
    not repair a group that already exists. For `cap` a re-run of the same output cuts the same
    facets, so use a command or filter that returns fewer distinct values. For `value_too_long`
    there is nothing to re-run. A `cap` or `batch_failed` response logs a warning naming its
    `response_id` ("facet count (N) exceeds the per-response cap" and "facet batch insert failed");
    a `value_too_long` exclusion logs only at debug level, so at the default level only the counter
    shows it.
  - **Counting.** Every facet that did not persist is counted in
    `yuzu_server_response_facets_dropped_total{reason}` (`value_too_long`, `cap`, `batch_failed`);
    see [metrics.md](metrics.md).
  - **Retention.** Facet rows are removed with their response by the existing reaper
    (`--response-retention-days`, default 90); there is no separate facet retention.

## Retention and cleanup

Responses are retained for 90 days by default. The server reaps responses
whose TTL has expired on a periodic guarded sweep (clock-guarded and capped,
so a skewed clock or a large backlog cannot mass-delete or stall — the same
retention-guard shape the audit log uses). Deletion is permanent. The one shorter lifetime is the
quarantine reconciler's recurring status replies, which are kept 24 hours unless they changed what the
server holds about the device; with retention set to 0 (keep forever) they are kept like every other
response.

To preserve data beyond the retention window, set up periodic exports using
cron or a scheduled task:

```bash
#!/bin/bash
# /etc/cron.daily/yuzu-response-export
DATE=$(date +%Y-%m-%d)
for INSTR_ID in $(curl -s -b /opt/yuzu/cookies.txt \
  'http://localhost:8080/api/v1/instructions' | jq -r '.[].id'); do
    curl -s -b /opt/yuzu/cookies.txt \
      "http://localhost:8080/api/responses/${INSTR_ID}" \
      > "/var/log/yuzu/responses-${INSTR_ID}-${DATE}.json"
done
```

## Planned features

| Feature | Roadmap | Description |
|---|---|---|
| Response templates | Planned | Pre-defined views with saved filters and column selections |
| Response offloading | Planned | Forward response data to external HTTP endpoints automatically |
