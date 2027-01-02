# API parity ledger

**What this is.** ADR-0031 INV-31-4
(`docs/adr/0031-presentation-core-engine-decomposition.md`) requires that
every capability the dashboard exposes is also reachable through the
versioned REST API - "there is no private core API." Per ADR-1005, the same
capability should also be reachable via MCP. Nobody has ever verified this
mechanically: `openapi_spec()` (`server/core/src/rest_api_v1.cpp`) is a
hand-typed literal whose own source comment admits it "is NOT generated from
the live route table and can under-report a route that exists." This ledger
+ `scripts/ci/check-api-parity.py` is the machine-checked backstop the ADR
calls "a deliverable of migration step 3" - and the foundation (#3991, "F1")
of the ~36-PR #2146 programme closing the gap the rest of this table
quantifies.

**How to read the table below.** One row per **domain** (a
`scripts/ci/api-parity/<domain>.json` file). Each domain file holds one row
per `/fragments/*` or unversioned legacy `/api/*` route registered anywhere
under `server/core/src/*.cpp`, keyed by `(method, canonical path)` - never
`file:line`, so moving a route between owner files (the concurrent
#2542/#2557 `HttpRouteSink` migration campaign is doing exactly that) never
churns the ledger. Each row records:

- `capability_id` - an id DERIVED from the method and path (it changes if a
  route is renamed, and the gate requires it to match).
- `rest_v1_twin` - the `/api/vN/*` route that serves the same capability, if
  one exists.
- `mcp_twin` - the MCP tool name that serves the same capability, if one
  exists.
- `status` - one of `twinned` (BOTH a REST v1 and an MCP twin exist and are
  verified against the current source; the `mcp_twin` is a tool name, or
  `resource:<uri>` for a fixed `kResources[]` entry; the gate cannot verify a
  resource-template twin yet, so such a row is ledgered `twinned-rest-only`,
  which overstates the gap relative to ADR-1005's 2026-09-14 addendum until
  the gate can verify templates - a temporary limitation, not a rule),
  `twinned-rest-only` / `twinned-mcp-only` (exactly one machine twin exists;
  counts as untwinned, because ADR-1005 expects both; for a NEW one-sided
  row, name the tracker for the missing side in an issue or an ADR-1005
  entry - the existing ones are tracked by #5963), `planned:#N` (tracked, not yet built -
  `#2146` is the generic placeholder used when no more specific tracking
  issue exists yet, and its row count may only shrink),
  `composed-of:<capability-ids>` (this row's capability is covered by the
  union of other ledgered capabilities, not a 1:1 twin),
  `exception:#<issue> revisit:<YYYY-MM-DD> <reason>` (a deliberate, reviewed
  exception with a tracking issue and a revisit date - an ADR-1005 ledger
  entry, not a free pass; the `<issue>` may be the originating or decision
  issue and need not be open, e.g. #520 and #2102 are closed as of
  2026-10-17; a few rows with no machine-checked dated revisit are
  grandfathered by `capability_id` in a size-pinned set in the script, named
  in ADR-1005's 2026-10-15 entry - extending it, swapping an id or rebinding
  an id to another row is caught only in review), or `retire` (no twin will be built:
  the route is gone and the row is kept for history, or it is still registered
  and a tracking issue named in its ADR-1005 entry owns its removal; the gate
  does not require the route to be absent).

One further row shape exists (#5342): a row keyed on a registered
`/api/v1/*` route, legal ONLY with an `exception:` status. It records a
REST v1 capability that deliberately has no MCP twin - ADR-1005 expects one
by default, so the reviewed reason lives here instead of being implicit.
The two password routes (`POST /api/v1/users/me/password`,
`POST /api/v1/users/{name}/password`) are the first such rows (in
`scripts/ci/api-parity/rbac.json`): the self-service change is excluded
permanently (an MCP caller is a token, not the human), and the admin reset is
deferred to #5357, an MCP tool that takes no password argument (a
server-generated temporary password) because an approval ticket would store
and display one. Both are also recorded in ADR-1005's exception ledger
(`docs/adr/1005-headless-platform-use-case-engines.md`, "Grandfathered
surfaces" item 3). Every other v1 route stays out of the
ledger and is held to the OpenAPI check instead.

The legacy approval pair `POST /api/approvals/{id}/approve` and `POST /api/approvals/{id}/reject`
(`scripts/ci/api-parity/other.json`) carries `exception:#6061 revisit:2027-01-18`: approving is a
human-session act (an interactive cookie session plus an enrolled MFA factor with a fresh proof, #6079), so neither has a REST v1 or MCP twin (the MCP tools `approve_request` /
`reject_request` stay registered and always refuse). The reasoning is the
2026-10-18 entry in ADR-1005's exception ledger (its pass-through note is superseded by #6079).

**What populated this first PR.** Every row was extracted mechanically by
`check-api-parity.py`'s lexical scanner (verified self-consistent against
this session's fresh measurement, AT THAT TIME: 173 registered `/api/v1/*`
routes, 133 OpenAPI path+method entries, 91 MCP tools, 278 fragment/legacy
routes, 40 routes registered but undocumented in OpenAPI - all seeded into
this PR's `ALLOWLIST_OPENAPI_MISSING`). Those OpenAPI/allowlist counts are
historical - #3992 backfilled 39 of the 40 shortly after, and this branch's
own allowlist was reconciled to match (commit `3871688f6`); do not hand-edit
this paragraph's numbers again to "fix" them, since they will drift the
same way on the next such change - the summary table below is the
generated, self-updating source of current counts. An initial version of the extractor matched
only dot-notation verb calls (`receiver.Get(...)`) and missed the ~107
arrow-notation registrations `server.cpp` makes directly on `web_server_`
(`web_server_->Get(...)`, the same false-negative class `docs/architecture.md`
"Route Registration" already documents from #2542) - undercounting the
fragment/legacy universe by 76 routes (202 vs the true 278) until fixed in
this same PR before push; see that section for the receiver-agnostic
extraction pattern this scanner now uses. Most rows default to `status: "planned:#2146"`
per #3991's own scoping - this PR's job was to build the machine-checked
scaffolding honestly, not to hunt down a precise tracking issue or verify
every capability's twin status by hand. **13 rows were hand-verified against
source** (the handler code, a same-store call, or an explicit "REST
sibling"/"mirrors POST ..." comment) and marked `twinned` - see the git
history of `scripts/ci/api-parity/*.json` for which, and `check-api-parity.py`'s
module docstring for the mechanical checks every other row is still held to.
The follow-on programme (#2146) files precise per-domain issues from the
`planned:#2146` rows this ledger now makes enumerable for the first time.

**What this is not.** A proof. `check-api-parity.py`'s own docstring says so
directly: it is a **lexical tripwire** (regex extraction, not a C++ parser),
the same general regex-extraction-plus-ratchet-baseline technique issue
#2557's in-progress inline-route gate uses for a different question
(inline-vs-sink route registration style, not REST/MCP/OpenAPI/fragment
parity) - as of this writing that gate lives only on the unmerged
`ci/inline-route-gate` branch, not `dev`, so treat it as a sibling *design*,
not a shipped file to depend on. A fully
general version needs a type-aware/clang-based approach - see #2572. This
ledger and its gate are also a deliberate **stopgap**: ADR-0032 interlock
(j) / issue #2678 will eventually generate the capability projection this
script hand-extracts today, and when that lands this ledger becomes (or is
superseded by) the diff harness comparing the generated projection against
the served surface - it does not compete with that work.

**Keeping it honest.** `scripts/ci/check-api-parity.py` runs as a CI
preflight step (no build required - pure source-tree lexical analysis) and
fails on: an extracted `/fragments/*` or legacy `/api/*` route with no
ledger row; a ledger row still claiming a route that no longer exists
(other than `status: "retire"`); a `twinned` row that lacks either twin, or a
`twinned*` row whose claimed REST or MCP twin does not actually exist in the
current extraction (a `resource:<uri>` twin must be a registered MCP
resource; an object-form `rest_v1_twin` is verified on a row of any
status); a duplicate `capability_id`; an `exception:` row without an issue,
a real revisit date and a reason (outside the grandfathered set); a
`capability_id` that is not the one derived from the row's method and path; a
grandfathered set whose size is not its pinned maximum, or that holds a stale
entry (a row gone, converted, or already in the strict shape - an extension
paired with a maximum raise, a swap of one id for another and a rebind keep
the size and are caught only in review); a registered
`/api/v1/*` route missing from OpenAPI and not in the allowlist; the total
untwinned-row count, or the generic `planned:#2146` row count, moving off its
own baseline recorded in the script (the generic count never rises; the
untwinned baseline shrinks as F2+ wires real twins, and rises only when a
change raises it with a stated reviewed reason - a newly-discovered fragment
route, or extraction-completeness catching up to a route that already
existed); this document's generated block going stale relative to a
fresh render; a twinned row whose REST route and MCP tool disagree on securable,
operation or confinement kind (check 6, gate parity: the REST gate is compared with the tool's
declared pair, and for a compared row a derived MCP handler's own gate calls are held to that
pair too, a label-and-call-site tripwire
with a size-pinned allowlist, `GATE_PARITY_KNOWN_MISMATCHES` (its cap, `GATE_PARITY_KNOWN_MISMATCHES_MAX`,
is a pin that the script holds equal to the entry count: an entry that goes stale must be removed with the cap
lowered, and a new entry needs the cap raised in the same change with a stated reviewed reason; it went from 6 to
7 for `POST /api/v1/commands` / `execute_instruction` by owner ruling of 2026-10-31), plus
`GATE_PARITY_NO_GATE_ALLOWED` for routes whose gate it cannot read); a registry
tool whose test file does not name it, assert a schema refusal and an audit row, or
appear in `tests/meson.build` (check 7); a registry file count that is not
`MIN_REGISTRY_FILES`; a dated exception row that is not pinned, or is pinned to a
different issue or revisit date (`STRICT_EXCEPTION_PINS` in the script keys
every dated exception row by `capability_id` to its issue and date, and a pin
whose row was twinned or retired is stale); and, as a warning only, a revisit
date at or before today plus 14 days (one aggregated message, never a
failure). Review-only, never checked by the gate: an issue's existence,
state or content; whether a revisit was actually done (a date that has
passed only produces the warning); a rewritten reason under an unchanged
pin, or a different route whose derived capability id collides with it;
extending the grandfather set together with its maximum, swapping an id, or
rebinding an id to a row with the same slug. A NEW exception row needs its own pin in the
same change, which makes it visible in review; the pin is not a ruling, so
the recorded ruling named in ADR-1005 is still required. Twelve single-twin
rows were examined when the gate began requiring both twins on plain
`twinned`: eleven were reclassified (eight `twinned-rest-only`, three
`exception:#520`) and one, satisfied by an MCP resource twin, stays
`twinned`, moving the untwinned baseline from 216 to 227 without changing any
capability. See
`tests/unit/server/test_openapi_spec_completeness.cpp` for the in-process
unit-test half (RestApiV1's own `register_routes()` vs `openapi_spec()`,
plus `$ref` validity) - the #842 companion to this whole-tree script.

**REST-only exports (deliberate).** The software catalogue's exports - `format=csv` on
`GET /api/v1/inventory/software/catalogue` and `format=csv|json` on
`GET /api/v1/inventory/software` - have no MCP tool. An agent reads the same data page by page
through the cursor on `query_software_catalogue` / `query_installed_software`; a bulk file
download is a human/automation convenience, so the ledger rows for those routes are `twinned` on
the paged shape and the export mode is recorded here rather than as a separate row. Tracked by `#5699` (revisit by 2026-11-07); the exception is recorded in `docs/adr/1005-headless-platform-use-case-engines.md`.

**Raw-route pair filters.** `query_installed_software` takes the `q`, `kind`, `ecosystem` and `source` filters of `GET /api/v1/inventory/software`, as it takes the SAM-17 lookup filters below; only the `format` export stays REST-only (above). The earlier asymmetry tracked by `#5699` is closed (SAM-21).

**Lookup fields and filters (SAM-17, SAM-21).** The eight lookup fields of `GET /api/v1/inventory/software` rows (`hostname`, `last_seen`, `status`, `last_confirmed_at`, `install_type`, `install_scope`, `install_location`, `instance_key`), its `match`, `version_min`, `version_max` and `status` filters and its `totals` block are served by `query_installed_software`, which calls the same lookup core as the route (`software_list::lookup_installs`), so the structured result is the REST `data` object. `content[0].text` stays the bare rows array and `devices_omitted`, `next_cursor`, `result_truncated_by_cap` and `audit_persisted` stay at the result's top level. The MCP tool is strict where REST clamps: a wrongly typed argument is refused. Tracked by issue #7396, closed by SAM-21; the exception entry of 2026-11-09 in `docs/adr/1005-headless-platform-use-case-engines.md` is retired.

**Known asymmetry on purl and vers (SAM-43).** The `purl` and `vers` filters of `GET /api/v1/inventory/software` and the `vers` filter of `GET /api/v1/inventory/software/components` (and the 23rd CSV column) are REST-only until SAM-44: `query_installed_software` accepts no `purl` or `vers` argument and `query_software_components` accepts no `vers`. The `purl` row field is returned by `query_installed_software`, because both surfaces use one row builder. The row stays `twinned` on the paged shape; the gap is recorded here so it is not silent. Tracked by issue #7749 (revisit by 2026-12-31); the exception is recorded as the 2026-11-14 entry of the exception ledger in `docs/adr/1005-headless-platform-use-case-engines.md`.

**Known asymmetry on the component coverage filter.** The `component_coverage` and `component_kind` filters of `GET /api/v1/inventory/software/hosts` (the devices whose component inventory is incomplete) are REST-only: `list_software_hosts` accepts neither parameter and refuses them as unknown arguments. The row stays `twinned` on the paged shape; the gap is recorded here so it is not silent. Tracked by issue #8793 (revisit by 2027-01-31); the exception is recorded as the 2026-11-29 entry of the exception ledger in `docs/adr/1005-headless-platform-use-case-engines.md`.

**Components lookup (SAM-17, SAM-21).** `GET /api/v1/inventory/software/components` (components found inside applications: instances, devices, last poll, status) has the MCP twin `query_software_components`, which calls the same lookup core as the route (`software_list::lookup_components`), so the MCP result is the REST `data` object. The ledger keys no row on it: only legacy and fragment routes carry rows, and a REST v1 route is tracked by the OpenAPI check (it is in `paths`). The tool is strict where REST clamps (an unknown argument or an out-of-range value is refused) and takes no `format` argument: the CSV export stays on REST.

**On-demand sync status (SAM-20, SAM-21).** `GET /api/v1/hardware/sync/{execution_id}` (how an on-demand software sync run is going: the frames accepted, the agents that armed it or failed, the spread and an estimated completion) has the MCP twin `get_software_sync_status`, and `sync_hardware_software` advertises `confirm`, `last_synced_before` and the five result fields of `POST /api/v1/hardware/sync`. The ledger keys no row on the route: only legacy and fragment routes carry rows, and a REST v1 route is tracked by the OpenAPI check (it is in `paths`). The status tool and the route call one function (`software_sync::sync_status`) for the visibility rule and the body. Two differences are by design. The status tool's security row is `Execution:Read` and its handler enforces `Execution:Execute` through the permission gate, so a supervised-tier MCP token reads a run's status without an approval ticket where the REST route refuses that token. A whole-fleet run launched over MCP writes its pre-dispatch audit row under `software_estate.sync.fleet_wide`, as REST does, so one audit query finds a run from either surface.

**OS declared support-end sync (AM-48).** `os_support` is a source of the single-device sync `POST /api/v1/hardware/{id}/sync`; the MCP tool `sync_hardware_software` accepts `installed_software` and `protection` only. ADR-1005 exception: the source has no MCP sync twin while nothing reads what it reports on any plane; that read surface is #8357.

**Find software panel (SAM-18).** `GET /fragments/inventory/software/find` (the Find software panel on `/software`) runs the model of `GET /api/v1/inventory/software` call for call, so the row is `twinned` on that route and `query_installed_software` like the devices fragment. Its Java, Python and Node chips answer from `GET /api/v1/inventory/software/components` (`query_software_components`, above). The panel adds no REST or MCP route.

**Installed-software read model and collection settings (SAM-35).** `GET /api/v1/inventory/software/hosts`, `GET /api/v1/inventory/software/hosts/{agent_id}`, `GET /api/v1/inventory/software/changes`, `GET /api/v1/inventory/software/summary` and `GET /api/v1/inventory/software/plugin-health` have the MCP twins `list_software_hosts`, `get_software_host`, `list_software_changes`, `get_software_summary` and `get_software_plugin_health`; the four collection-settings routes (`GET /api/v1/inventory/software/collection-settings`, `GET`/`PUT .../collection-settings/{group_id}` and `GET .../hosts/{agent_id}/collection-settings`) have `list_software_collection_settings`, `get_software_collection_settings`, `set_software_collection_settings` and `get_software_host_collection_settings`. Each pair calls one shared function, so the MCP result is the REST `data` object. The ledger keys no row on them: only legacy and fragment routes carry rows, and a REST v1 route is tracked by the OpenAPI check (each is in `paths`). The MCP tools are strict where the REST routes clamp: an unknown argument or an out-of-range value is refused.

**Lifecycle rules and normalisation curation (SAM-29).** `POST`, `GET` and `DELETE /api/v1/inventory/software/lifecycle/rules` have the MCP twins `import_software_lifecycle_rules`, `list_software_lifecycle_rules` and `delete_software_lifecycle_rules`; the five `/api/v1/inventory/software/normalization/` routes (`GET status`, `GET queue`, `POST aliases`, `POST queue/{key}/reject`, `POST pack`) have `get_software_normalization_status`, `list_software_curation_queue`, `curate_software_alias`, `reject_software_curation` and `replace_software_normalization_pack`. Each pair calls one shared function (`software_lifecycle_api.cpp`, `software_curation_api.cpp`), so the MCP result is the REST `data` object and the gate, limits, refusals and audit rows are the same, except that the REST curation `requested` row's detail also carries the request's correlation id (`; cid=<id>`), which the MCP row omits (see [audit-log.md](user-manual/audit-log.md)); the ledger keys no row on them, as for SAM-35. The tools are strict where REST clamps (an unknown argument or an out-of-range value is refused), and they refuse a service-scoped token at the generic gate where the lifecycle routes refuse it only through the missing global grant. Over MCP the whole JSON-RPC request is capped at 4 MiB before routing, so an import file or a pack whose JSON-escaped form plus the envelope passes that cap is refused by the transport where REST accepts the raw body (up to 4 MiB for an import, 1 MiB for a pack); the cap is not raised. The catalogue identity and `package_id` half of the lifecycle surface is held with #8357 and has no twin yet.

**Catalogue product governance status (AM-40).** `GET /api/v1/inventory/software/normalization/products` and `PUT /api/v1/inventory/software/normalization/products/governance-status` (list the catalogue products with their `governance_status` and `managed` flag, and set both on one product) have the MCP twins `list_software_products` and `set_software_product_governance`. Each pair calls one function in `software_curation_api.cpp`, under the same global `Inventory:Read` / `Inventory:Write` grant and, for the write, the same audit-before-write row; the write is ticketed at the supervised tier and its step-up class mirrors the REST row. The ledger keys no row on them, as for SAM-29.

**Streamed file export with no MCP twin by design (SAM-36).** `GET /api/v1/inventory/software/export` (installed software streamed as JSONL or CSV, or built as an XLSX workbook, up to a configurable size limit) is a REST v1 capability that has no MCP twin and is not expected to get one: a chunked or sized file download has no JSON-RPC result to carry it, and `query_installed_software` already returns the same rows page by page. It is the one row of this shape in the ledger: `scripts/ci/api-parity/inventory.json` keys an `exception:#7955 revisit:2027-05-31` row on the route (the v1-keyed shape described above), pinned in `STRICT_EXCEPTION_PINS`, and the exception is recorded in `docs/adr/1005-headless-platform-use-case-engines.md`. The row counts untwinned, which is why the baseline above rose from 195 to 196: a reviewed decision, not a missing twin.

**Fleet application usage twin (`get_dex_apps_usage`).** `GET /api/v1/dex/apps/usage` (for each application on the Apps list: the devices that ran it, its run time and launches over a 30-day basis and its crashes and hangs per hour of use, in the cells of a chosen slice) has the MCP twin `get_dex_apps_usage`. Both call one `DexApi::apps_usage` read and one serializer (`dex_apps_usage_json`), so the body is the same. A row keyed on a `/api/v1` route may only be an `exception:` row, which would be false for a route that has a twin, so the earlier `exception:#8096` row and its pin in `STRICT_EXCEPTION_PINS` are removed. The pair is ledgered through the Apps tab Usage view row, `get.fragments-dex-apps-usage` (`GET /fragments/dex/apps/usage`), whose REST twin is the route and whose MCP twin is the tool. Its permission shape differs from a single-gate tool: the declared pair is `GuaranteedState:Read` (the REST route's first gate, which the generic tier, approval and service-scope checks act on) and the handler then also requires `Forensics:Read`, as the route does; see the 2026-11-21 entry of `docs/adr/1005-headless-platform-use-case-engines.md`.

**Known asymmetry on the generic inventory reads.** `GET /api/v1/inventory/tables` (`list_inventory_tables`), `GET /api/v1/inventory/{agent_id}/{plugin}` (`get_agent_inventory`) and `POST /api/v1/inventory/query` (`query_inventory`) read one store through one shared model and gate, but the surfaces differ in four recorded ways. The MCP result carries `scope_basis` `authority_scoped` for a management-group-confined caller and the REST bodies do not; the MCP results are one object (`results` or `tables`) where the REST bodies are the A4 envelope with `data` and `pagination`; `get_agent_inventory` pages the rows of one device (all its plugins, or one with `plugin`) where the REST route returns the single record of one device and plugin, and a device outside the caller's scope is an empty `results` on MCP and `404` on REST; and a permission lookup that cannot be read is the gate's own `503` with `retry_after_ms` on both, while a degraded store read is a JSON-RPC `-32603` with `retry_after_ms` on MCP and `503` with `retry_after_ms` on REST. `POST /api/v1/inventory/evaluate` has no MCP twin of its own (the MCP tool `create_result_set_from_inventory_query` runs the same evaluator). The legacy `/api/inventory/*` routes keep their frozen shapes and take no `offset`. The rows stay as they are; the gap is recorded here and tracked by `#2146` (revisit by 2027-03-31, a placeholder date, not a decision).

**Known asymmetry on the audit pair.** `GET /api/v1/audit` and `query_audit_log` share one row set, but the MCP tool also publishes `has_more` and refuses a string filter over 1024 characters; the REST route does neither (a short page is its last page, and its filters are unbounded). The row stays `twinned`; the gap is recorded here and tracked by `#5887` (revisit by 2026-11-15).

**Known asymmetry on the dashboard API-token pair.** `POST /api/settings/api-tokens` and `DELETE /api/settings/api-tokens/{id}` apply the same permission, MFA step-up, store-availability, tier/TTL and ownership rules as `POST /api/v1/tokens` and `DELETE /api/v1/tokens/{id}`. They differ in being narrower or in shape: the form has no `scope_service` (no service-scoped minting) and takes `ttl_hours` where the REST route takes `expires_at`; its audit rows are written through `AuditStore::log` and carry no user-agent, principal-class or session-id stamp; and MCP `create_api_token` has no step-up, by design (an MCP-tier token is required, with approval at the supervised tier). The rows stay `twinned`. The Settings page cannot yet prompt for the step-up code, so an MFA-enrolled operator whose proof has expired is refused, sees only the error toast "MFA step-up required" (no prompt) and must re-authenticate.

**Known asymmetry on the discovered-devices pair.** The legacy `GET /api/discovery/results` row is
`twinned` to `GET /api/v1/network/discovered-devices` / `list_discovered_devices`, but the raw route is
not retired and is not equivalent: it is unbounded (no `limit`, no `truncated`), returns the
`managed` and `agent_id` columns (the new twin deliberately omits them: nothing maintains the
flag yet), uses the `{devices,total}` shape, writes no `network.discovered.view` audit row and has
no explicit service-scoped denial of its own (it relies on the `Infrastructure:Read` gate). The
bounded, audited twin is the supported read for agents and integrations; hardening or retiring the
raw route is tracked by `#5856` (revisit by 2026-11-14).

**Known asymmetry on the management-group members pair.** `GET /fragments/groups/members` is `twinned` to `GET /api/v1/management-groups/{id}` / `get_management_group`, but the twins are not equivalent: the fragment narrows its rows to the caller's scope, while the REST read and the MCP tool return the whole member list under the global `ManagementGroup:Read` permission. No confined principal reaches the unfiltered twins today (a caller whose only grant is management-group-scoped, or a service-scoped token, is refused). The row stays `twinned`; narrowing the twins to match, or untwinning the row, is tracked by `#6722` (revisit by 2026-11-12).

**Policy fragment re-approve with its twins pending (WP06 F4).** `POST /api/policy-fragments/{id}/reapprove` (replace the record of the `plugin.action` each of a fragment's instructions is approved for) is a legacy route with no v1 or MCP twin. `scripts/ci/api-parity/compliance-policy.json` carries an `exception:#4334 revisit:2027-03-31` row for it, pinned in `STRICT_EXCEPTION_PINS`; its twins follow the policy-family twin work in #4334. The row counts untwinned (the baseline rose from 195 to 196); the exception is the 2026-12-02 entry of the exception ledger in `docs/adr/1005-headless-platform-use-case-engines.md`.

**File search job routes and their MCP twins.** `POST /api/v1/file-search/jobs`, `GET /api/v1/file-search/jobs/{id}`, `POST /api/v1/file-search/jobs/{id}/cancel` and `GET /api/v1/file-search/jobs/{id}/results` are twinned by the MCP tools `create_file_search_job`, `get_file_search_job`, `cancel_file_search_job` and `get_file_search_job_results`, which call the same ports as the routes (#10065). A create on either surface names its devices by `agent_ids`, `scope` or `scope_expression`, resolved by one step of the shared create sequence. The 2026-12-11 entry of `docs/adr/1005-headless-platform-use-case-engines.md` removes their four exception rows and records where the tools' gates differ from the routes'.

**File search start-token retry.** A first step of `files.search`, `files.search_dir` or `files.find_by_hash` that is `busy` or `failed` answers a start token only when MCP `execute_instruction` dispatched it under an approval. It has no REST twin: the REST route to an approved `files.search` is the file search job, and the job runs `search` only. The 2026-12-13 entry of `docs/adr/1005-headless-platform-use-case-engines.md` records the exception.

**Execution target list route and its MCP twin.** `GET /api/v1/executions/{id}/targets` (one page of a run's recorded target list, including the devices the dispatch never reached) is twinned by the MCP tool `get_execution_targets`, which reads through `ExecutionTracker::get_targets_checked`, admits through `execution_targets_visible` and builds its body with the route's builder. A twinned v1 route carries no ledger row. The 2026-12-15 entry of `docs/adr/1005-headless-platform-use-case-engines.md` removes its exception row and records where the tool differs from the route.

**Stored outbound pack routes and their MCP twins.** `GET /api/v1/outbound/packs` and `GET /api/v1/outbound/packs/{id}` are read by the MCP tools `list_outbound_packs` and `get_outbound_pack`; both surfaces use the securable `OutboundPack:Read` and the same view functions, and MCP leaves out each definition's request path, `source_ref` and `recorded_by` and names them in `omitted_fields`. `GET /api/v1/outbound/packs/{id}/content` (the exact stored bytes, as an attachment) has no MCP twin: it is one v1-keyed `exception:#10490 revisit:2027-03-31` row (ADR-1005, 2026-12-31 entry; ADR-owner acceptance pending), and the untwinned baseline counts it (193).

## Summary

<!-- BEGIN GENERATED: check-api-parity.py - do not hand-edit; regenerate with `python3 scripts/ci/check-api-parity.py --render-doc` and splice between these markers -->

| Domain | Rows | Twinned | Untwinned |
|---|---:|---:|---:|
| devices | 24 | 16 | 8 |
| inventory | 6 | 5 | 1 |
| dex | 32 | 25 | 7 |
| guardian | 18 | 16 | 2 |
| echo | 12 | 3 | 9 |
| auto-preflight | 4 | 1 | 3 |
| auto-deploy | 6 | 3 | 3 |
| auto-verify | 3 | 1 | 2 |
| network | 3 | 2 | 1 |
| viz | 2 | 2 | 0 |
| executions | 6 | 0 | 6 |
| scope-result-sets | 1 | 0 | 1 |
| instructions | 27 | 22 | 5 |
| compliance-policy | 23 | 5 | 18 |
| settings | 31 | 12 | 19 |
| rbac | 17 | 6 | 11 |
| auth-mfa | 7 | 0 | 7 |
| engine-principals | 3 | 1 | 2 |
| access-reviews | 5 | 3 | 2 |
| ca-pki | 3 | 2 | 1 |
| ota | 15 | 1 | 14 |
| enrollment | 21 | 4 | 17 |
| crypto | 5 | 5 | 0 |
| other | 92 | 38 | 54 |
| **Total** | **366** | **173** | **193** |

Registered `/api/vN/*` routes: 351. OpenAPI `paths` entries: 350. Missing from OpenAPI: 1 (1 carried in `check-api-parity.py`'s `ALLOWLIST_OPENAPI_MISSING` pending F2, 0 unallowlisted). MCP tools: 282.

Ratchet baseline (untwinned rows; shrinks as routes are twinned, or rises only with a reviewed reason stated in the change that raises it): 193. Generic `planned:#2146` placeholder baseline (shrinks only; a new row names a specific issue): 57.

<!-- END GENERATED -->

## See also

- `docs/adr/0031-presentation-core-engine-decomposition.md` - INV-31-4, the
  invariant this ledger enforces.
- `docs/adr-1005-execution-plan.md` - the programme this PR (#3991, F1) is
  Phase 0 of; #2146 tracks the full ~36-PR closure plan.
- `docs/adr/0032-*.md` interlock (j) / issue #2678 - the generated-projection
  work this ledger is a stopgap for.
- `scripts/ci/check-capability-matrix.sh` - the ratchet-gate shape this
  script's baseline/allowlist mechanics are modeled on.
- Issue #2557's in-progress inline-route gate (unmerged `ci/inline-route-gate`
  branch, not yet on `dev`) - sibling lexical-gate design (different
  question, same general technique), owned by the concurrent #2542/#2557
  `HttpRouteSink` migration campaign.
- `docs/architecture.md` "Route Registration" - the receiver-agnostic
  `(\.|->)` extraction pattern this scanner uses, and the #2542 false
  negative it exists to avoid repeating.
