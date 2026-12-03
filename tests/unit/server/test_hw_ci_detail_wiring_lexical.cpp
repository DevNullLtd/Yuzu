/**
 * test_hw_ci_detail_wiring_lexical.cpp -- #7163 (part 3): a LEXICAL pin of the `hw_ci_detail_fn`
 * closure in server.cpp.
 *
 * WHAT THIS IS, AND IS NOT. This is a source-text scan (the test_store_wiring_order.cpp style), NOT
 * a behavioural test. ServerImpl is not unit-constructible, so nothing here executes the closure,
 * reaches a store, or proves that a request through the running server returns the right record;
 * the route and MCP tests use a fake `ci_detail_fn`, and the real mapping
 * (`apply_ci_with_sections_read`, `record_section_integrity`) is covered by its own unit tests.
 * It also pins the guard and arguments of the count call and the boot registration of the metric.
 * What this pins is the wiring those tests cannot see, by reading the stripped server.cpp text at
 * test run time (YUZU_SERVER_SRC_DIR):
 *   1. the closure is defined once and is the very one assigned to BOTH the REST routes' deps
 *      (`.ci_detail_fn = hw_ci_detail_fn`) and the MCP tools (`tool_deps.ci_detail_fn =
 *      hw_ci_detail_fn`), and no third `ci_detail_fn` composition exists in the file;
 *   2. inside its body, `CiRead::WithSections` selects `get_device_ci_with_sections` (and the
 *      integrity count after it), and every other read mode selects `get_device_ci`;
 *   3. an unwired `device_inventory_store_`, or a collation gate that is not Trusted
 *      (`device_ci_read_gate::refuses(&collation_gate_)`), degrades `ci` before either store method
 *      is named;
 *   4. the keyset page reader behind the bulk CI read (`hw_ci_page_reader`) is defined once,
 *      captures only `this` and reads `device_inventory_store_` when it is CALLED (a store pointer
 *      snapshotted at construction would dangle or be null), degrades an unwired store to nullopt
 *      (never an empty page), and is the very closure assigned to BOTH `HardwareRoutes::Deps`
 *      (`.ci_page_reader`) and `ToolDeps` (`tool_deps.ci_page_reader`), and to nothing else.
 * It matches identifiers with whitespace removed, so a reformat does not turn it red; a rename of
 * `hw_ci_detail_fn` or a restructuring that keeps the behaviour does, and the fix is to update the
 * names here. Comments are stripped first, so commented-out code cannot satisfy it. Limits: it
 * cannot tell that the branch is reachable or that the arguments are right.
 */

#include "device_inventory_store.hpp"
#include "source_scan.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>
#include <utility>

namespace {

using yuzu::test::source_scan::comment_free_source;
using yuzu::test::source_scan::count_occurrences;

/// `text` with every whitespace byte removed, so a needle matches whatever the line breaks are.
std::string squeeze(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (const char c : text)
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r')
            out.push_back(c);
    return out;
}

/// The squeezed body of the lambda `auto hw_ci_detail_fn = [...](...) -> HardwareCiDetail { ... };`
/// (everything between its outermost braces). Empty when it cannot be found or the braces do not
/// balance. The body holds no brace inside a string literal, so a plain depth count is enough.
std::string closure_body(const std::string& src) {
    const std::size_t def = src.find("auto hw_ci_detail_fn");
    if (def == std::string::npos)
        return {};
    const std::size_t ret = src.find("-> HardwareCiDetail", def);
    if (ret == std::string::npos)
        return {};
    const std::size_t open = src.find('{', ret);
    if (open == std::string::npos)
        return {};
    int depth = 0;
    for (std::size_t i = open; i < src.size(); ++i) {
        if (src[i] == '{')
            ++depth;
        else if (src[i] == '}' && --depth == 0)
            return squeeze(std::string_view(src).substr(open + 1, i - open - 1));
    }
    return {};
}

/// The squeezed body of the lambda that starts at `auto <name>` and whose return type ends with
/// `ret_end` (everything between its outermost braces). Empty when not found or unbalanced.
std::string lambda_body(const std::string& src, std::string_view name, std::string_view ret_end) {
    const std::size_t def = src.find(std::string("auto ") + std::string(name));
    if (def == std::string::npos)
        return {};
    const std::size_t ret = src.find(ret_end, def);
    if (ret == std::string::npos)
        return {};
    const std::size_t open = src.find('{', ret);
    if (open == std::string::npos)
        return {};
    int depth = 0;
    for (std::size_t i = open; i < src.size(); ++i) {
        if (src[i] == '{')
            ++depth;
        else if (src[i] == '}' && --depth == 0)
            return squeeze(std::string_view(src).substr(open + 1, i - open - 1));
    }
    return {};
}

} // namespace

// #5712 (issue acceptance criterion 2): `hw_identity_fn` must not depend on the roster scan. A scan
// of the capped roster reads an enrolled offline device older than the newest 100,000 as "not
// found" (REST 404), which is the harm this change exists to remove. The unit tests use fake
// `identity_fn`s and the store test proves `find_within` is exact, so nothing else notices if the
// closure in server.cpp is rewritten back to a scan: this pin does.
TEST_CASE("hw_identity_fn wiring (LEXICAL pin, not behaviour): the offline fallback is the exact "
          "point read, never a roster scan",
          "[hardware][wiring][lexical][roster_truncated]") {
    const std::string body =
        lambda_body(comment_free_source("server.cpp"), "hw_identity_fn", "PresenceReadError>");
    REQUIRE_FALSE(body.empty());

    // The offline fallback is the point read, named exactly once, with the roster's own window.
    // #7551: ...and it is asked whether the device is live on ANOTHER replica (the session ttl), so a
    // device connected elsewhere is not hard-coded offline.
    CHECK(count_occurrences(body,
                            "offline_endpoint_store_->find_within(agent_id,kHardwareRosterWindow,cfg_.session_timeout)") == 1);
    // ... and the roster scan is not named anywhere in the closure.
    CHECK(count_occurrences(body, "query_stale_within(") == 0);
    CHECK(count_occurrences(body, "offline_endpoint_store_->") == 1);
    // The live-session short-circuit still comes first, so a connected device needs no store read.
    const auto live = body.find("registry_.get_session(agent_id)");
    const auto point = body.find("find_within(");
    REQUIRE(live != std::string::npos);
    REQUIRE(point != std::string::npos);
    CHECK(live < point);
    // The result goes through the typed mapper that keeps "unknown" distinct from "absent".
    CHECK(count_occurrences(body, "returnoffline_identity_row(ep,now_ms,inv_human_age);") == 1);
}

// The roster builder reads the capped roster ONCE and routes the typed read through
// `apply_roster_read`, the only place the truncation flag reaches `InventoryDevicesResult`. A
// rewrite that iterated the read directly would drop the flag with every unit test still green.
TEST_CASE("build_hw_roster wiring (LEXICAL pin, not behaviour): the roster read feeds "
          "apply_roster_read",
          "[hardware][wiring][lexical][roster_truncated]") {
    const std::string roster_body =
        lambda_body(comment_free_source("server.cpp"), "build_hw_roster", "-> InventoryDevicesResult");
    REQUIRE_FALSE(roster_body.empty());
    const auto read = roster_body.find(
        "offline_endpoint_store_->query_stale_within(kHardwareRosterWindow,cfg_.session_timeout)");
    const auto apply = roster_body.find("apply_roster_read(result,eps)");
    REQUIRE(read != std::string::npos);
    REQUIRE(apply != std::string::npos);
    CHECK(read < apply);
    CHECK(count_occurrences(roster_body, "query_stale_within(") == 1);
    CHECK(count_occurrences(roster_body, "apply_roster_read(") == 1);
    // #7566: "online" is the roster row's own `live` flag OR a session held on THIS replica. The
    // registry's presence-merged `all_ids()` (a second read that can fail or be truncated on its own
    // and silently read connected devices as Offline) must not come back into this closure, and the
    // TTL must be the session timeout (the presence window the registry itself uses).
    CHECK(count_occurrences(roster_body, "registry_.all_ids()") == 0);
    CHECK(count_occurrences(roster_body, "registry_.local_ids()") == 1);
    // The composition itself is `roster_row_online` (behaviourally tested in test_hardware_list_model);
    // this pins that the closure calls it, and that nothing else assigns `online` afterwards.
    CHECK(count_occurrences(roster_body, "r.online=roster_row_online(e,online);") == 1);
    CHECK(count_occurrences(roster_body, "r.online=") == 1);
    // The rows come from the served partial's `.rows`, not from a re-read.
    CHECK(count_occurrences(roster_body, "eps->rows") >= 1);
}

// #7549: the CI join is driven by `apply_ci_read`, keyed by the roster's own ids. Every behavioural
// test calls that helper directly or feeds a hand-built roster, so deleting the call (or wiring it
// to an empty reader) would leave the Hardware list with blank CI and `ci_degraded=false` - the
// exact symptom the issue reports - with every unit test green. This pin is what notices.
TEST_CASE("build_hw_roster wiring (LEXICAL pin, not behaviour): the CI join is the roster-keyed "
          "apply_ci_read, after the roster read",
          "[hardware][wiring][lexical][ci_join]") {
    const std::string roster_body =
        lambda_body(comment_free_source("server.cpp"), "build_hw_roster", "-> InventoryDevicesResult");
    REQUIRE_FALSE(roster_body.empty());

    // The one call, with the real store behind the reader and an unwired store as an empty reader.
    CHECK(count_occurrences(roster_body, "apply_ci_read(") == 1);
    CHECK(count_occurrences(roster_body, "apply_ci_read(result,device_inventory_store_?CiKeyedReadFn{") == 1);
    CHECK(count_occurrences(roster_body, ":CiKeyedReadFn{});") == 1);
    // The reader asks the store for exactly the ids it was handed; the whole-table read is gone.
    CHECK(count_occurrences(roster_body, "device_inventory_store_->list_device_ci_for(ids)") == 1);
    // ... and only after the collation gate, which must be the production gate (never null).
    const auto roster_gate = roster_body.find("if(device_ci_read_gate::refuses(&collation_gate_))returnstd::nullopt;");
    const auto roster_read = roster_body.find("device_inventory_store_->list_device_ci_for(ids)");
    REQUIRE(roster_gate != std::string::npos);
    CHECK(roster_gate < roster_read);
    CHECK(count_occurrences(roster_body, "device_ci_read_gate::") == 1);
    CHECK(count_occurrences(roster_body, "list_device_ci(") == 0);
    // It runs on the rows the roster read produced, so it comes after `apply_roster_read`.
    const auto roster = roster_body.find("apply_roster_read(result,eps)");
    const auto join = roster_body.find("apply_ci_read(");
    REQUIRE(roster != std::string::npos);
    REQUIRE(join != std::string::npos);
    CHECK(roster < join);
}

TEST_CASE("hw_ci_detail_fn wiring (LEXICAL pin, not behaviour): one closure feeds REST and MCP",
          "[hardware][wiring][lexical]") {
    const std::string& src = comment_free_source("server.cpp");
    const std::string flat = squeeze(src);

    // The closure is defined exactly once, with the named read mode as its second parameter.
    REQUIRE(count_occurrences(flat, "autohw_ci_detail_fn=[") == 1);
    CHECK(count_occurrences(flat, "conststd::string&agent_id,CiReadci_read)->HardwareCiDetail{") ==
          1);

    // It is the one handed to BOTH consumers, and to nothing else: a second `ci_detail_fn =`
    // composition (or a consumer wired to a different closure) would let the transports diverge.
    CHECK(count_occurrences(flat, ".ci_detail_fn=hw_ci_detail_fn,") == 1);
    CHECK(count_occurrences(flat, "tool_deps.ci_detail_fn=hw_ci_detail_fn;") == 1);
    // The member is only ever assigned in those two places (`.ci_detail_fn=` is the member access;
    // the closure's own definition `hw_ci_detail_fn=` has no leading dot).
    CHECK(count_occurrences(flat, ".ci_detail_fn=") == 2);
}

TEST_CASE(
    "hw_ci_detail_fn wiring (LEXICAL pin, not behaviour): the read mode selects the store method",
    "[hardware][wiring][lexical]") {
    const std::string body = closure_body(comment_free_source("server.cpp"));
    REQUIRE_FALSE(body.empty());

    const auto pos = [&](std::string_view needle) {
        return body.find(needle);
    };
    const auto npos = std::string::npos;

    // An unwired store or an untrusted collation gate degrades `ci` first, before either store
    // method is named.
    const auto unwired = pos("if(!device_inventory_store_||device_ci_read_gate::refuses(&collation_gate_)){"
                             "detail.ci=std::unexpected(CiReadError::kDegraded);}");
    REQUIRE(unwired != npos);

    // The WithSections arm reads the record and sections together (one snapshot), then counts.
    const auto with_arm = pos("elseif(ci_read==CiRead::WithSections){");
    REQUIRE(with_arm != npos);
    CHECK(with_arm > unwired);
    const auto with_read = pos("apply_ci_with_sections_read(detail,device_inventory_store_->get_"
                               "device_ci_with_sections(agent_id));");
    REQUIRE(with_read != npos);
    CHECK(with_read > with_arm);
    // The count: guarded by the sections actually being present, passing the registry (not
    // nullptr), and directly after the sections read - not in a dead branch.
    const std::string guarded_call =
        "if(detail.ci_sections&&*detail.ci_sections)"
        "record_section_integrity(**detail.ci_sections,agent_id,&metrics_);";
    const auto counted = pos(guarded_call);
    REQUIRE(counted != npos);
    CHECK(counted > with_read);
    CHECK(counted == with_read + std::string_view("apply_ci_with_sections_read(detail,device_"
                                                  "inventory_store_->get_device_ci_with_sections("
                                                  "agent_id));")
                                     .size()); // adjacent: nothing wedged between read and count
    CHECK(count_occurrences(body, "&metrics_") == 1); // the registry is passed, once
    CHECK(count_occurrences(body, "nullptr") == 0);
    for (const std::string_view dead : {"if(false)", "if(0)", "if(!true)", "#if0", "#ifdef"})
        CHECK(body.find(dead) == npos);

    // Every other read mode (the dashboard and the actions lens: RecordOnly) takes the record-only
    // read, after the WithSections arm closes; the sections method is named exactly once.
    const auto else_arm = pos("}else{detail.ci=device_inventory_store_->get_device_ci(agent_id);}");
    REQUIRE(else_arm != npos);
    CHECK(else_arm > counted);
    CHECK(count_occurrences(body, "get_device_ci_with_sections(") == 1);
    CHECK(count_occurrences(body, "get_device_ci(") == 1);
    CHECK(count_occurrences(body, "record_section_integrity(") == 1);
}

TEST_CASE("hw_ci_detail_fn wiring (LEXICAL pin, not behaviour): the integrity metric is registered "
          "at boot",
          "[hardware][wiring][lexical]") {
    // The describe + the three pre-seeded series live in register_section_integrity_metrics; if
    // ServerImpl stops calling it the series appear only after a first fault.
    const std::string flat = squeeze(comment_free_source("server.cpp"));
    CHECK(count_occurrences(flat, "register_section_integrity_metrics(metrics_);") == 1);
    CHECK(count_occurrences(flat, "yuzu_hardware_section_integrity_total") ==
          0); // one home for the name
}

// The bulk CI read (GET /api/v1/hardware-ci and the MCP list_hardware_ci_records) takes its store
// read from ONE closure in server.cpp. The route and MCP tests use a fake reader, and ServerImpl
// is not unit-constructible, so nothing else notices if the closure is dropped from one transport
// (that transport would answer "unavailable" for every call), duplicated with a different body, or
// rewritten to capture the store pointer at construction.
TEST_CASE("hw_ci_page_reader wiring (LEXICAL pin, not behaviour): one closure feeds REST and MCP, "
          "reads the store at call time and never answers an empty page for an unwired store",
          "[hardware][wiring][lexical][ci_page]") {
    const std::string& src = comment_free_source("server.cpp");
    const std::string flat = squeeze(src);

    // Defined exactly once, capturing `this` only (so `device_inventory_store_` is read when the
    // closure runs, after construction order has settled), taking the keyset query.
    REQUIRE(count_occurrences(flat, "autohw_ci_page_reader=") == 1);
    CHECK(count_occurrences(flat, "autohw_ci_page_reader=[this](constDeviceCiKeysetQuery&q)->std::"
                                  "expected<std::vector<DeviceCiRecord>,CiReadError>{") == 1);

    // Its body: an unwired store is a degrade (kDegraded), then the one store method, called on the
    // member through `this`, and nothing else.
    const std::string body =
        lambda_body(src, "hw_ci_page_reader", "std::expected<std::vector<DeviceCiRecord>, CiReadError>");
    REQUIRE_FALSE(body.empty());
    const auto unwired = body.find("if(!device_inventory_store_)returnstd::unexpected(CiReadError::kDegraded);");
    const auto call = body.find("returndevice_inventory_store_->list_device_ci_after(q);");
    REQUIRE(unwired != std::string::npos);
    REQUIRE(call != std::string::npos);
    CHECK(unwired < call);
    CHECK(count_occurrences(body, "device_inventory_store_") == 2); // the guard and the call
    CHECK(count_occurrences(body, "list_device_ci_after(") == 1);
    CHECK(count_occurrences(body, "std::vector<DeviceCiRecord>{}") == 0); // never an empty page
    CHECK(count_occurrences(body, "get_device_ci") == 0);                 // not the per-id read
    // the closure is not a store-pointer snapshot: no by-value or by-reference capture of it
    CHECK(count_occurrences(flat, "hw_ci_page_reader=[=]") == 0);
    CHECK(count_occurrences(flat, "hw_ci_page_reader=[&") == 0);
    CHECK(count_occurrences(flat, "hw_ci_page_reader=[store") == 0);

    // The one closure is handed to BOTH consumers and to nothing else: a second composition (or a
    // consumer wired to a different closure) would let the transports page different tables.
    CHECK(count_occurrences(flat, ".ci_page_reader=hw_ci_page_reader,") == 1);
    CHECK(count_occurrences(flat, "tool_deps.ci_page_reader=hw_ci_page_reader;") == 1);
    CHECK(count_occurrences(flat, ".ci_page_reader=") == 2);
    CHECK(count_occurrences(flat, "ci_page_reader=nullptr") == 0);
    CHECK(count_occurrences(flat, "ci_page_reader={}") == 0);
}

// #7730: the collation read gate (device_ci_read_gate.hpp). Every device_ci read that can answer
// wrongly while the gate is not Trusted asks it, and a NULL gate means "no gate wired" and serves,
// so a closure that silently defaulted to null would serve wrong answers with every unit test green
// (the tests build their deps by hand). This pins the production wiring: BOTH bulk-read consumers
// are handed `&collation_gate_` (never null), and each transport passes its deps' gate to
// `read_page`. The per-id and roster closures are pinned in the two cases above.
TEST_CASE("collation read gate wiring (LEXICAL pin, not behaviour): both bulk-read consumers are "
          "handed the production gate and pass it to read_page",
          "[hardware][wiring][lexical][collation_gate]") {
    const std::string flat = squeeze(comment_free_source("server.cpp"));

    CHECK(count_occurrences(flat, ".ci_collation_gate=&collation_gate_,") == 1);
    CHECK(count_occurrences(flat, "tool_deps.ci_collation_gate=&collation_gate_;") == 1);
    // The member is assigned in those two places only, and never to null or an empty value.
    CHECK(count_occurrences(flat, "ci_collation_gate=") == 2);
    CHECK(count_occurrences(flat, "ci_collation_gate=nullptr") == 0);
    CHECK(count_occurrences(flat, "ci_collation_gate={}") == 0);

    // Each transport's one `read_page` call passes the gate its deps carry.
    const std::string rest = squeeze(comment_free_source("hardware_routes.cpp"));
    CHECK(count_occurrences(rest, "hardware_ci_page::read_page(") == 1);
    CHECK(count_occurrences(rest, "hardware_ci_page::read_page(deps_.ci_page_reader,rq,gate.scope,"
                                  "deps_.ci_collation_gate,deps_.ci_read_slots,hardware_ci_page::kRestRowBudgetBytes)") == 1);
    const std::string mcp = squeeze(comment_free_source("mcp_tools_hardware.cpp"));
    CHECK(count_occurrences(mcp, "hardware_ci_page::read_page(") == 1);
    CHECK(count_occurrences(mcp, "hardware_ci_page::read_page(deps->ci_page_reader,*rq,gate.scope,"
                                 "deps->ci_collation_gate,deps->ci_read_slots,hardware_ci_page::kMcpRowBudgetBytes)") == 1);
}

// #7949/#7951: the bulk-read concurrency cap (bulk_read_slots.hpp). A NULL slots pointer means "no
// cap" and serves, so a deps field that silently defaulted to null would leave the pool unbounded
// with every unit test green (the tests build their deps by hand). This pins the production
// wiring: BOTH bulk-read consumers are handed the ONE `hardware_ci_read_slots_` (never null, never
// a second instance), and each transport passes its deps' slots to `read_page`. The same pins on
// server.cpp live in tests/test_pg_collation_check_wiring_lexical.py.
TEST_CASE("bulk read cap wiring (LEXICAL pin, not behaviour): both bulk-read consumers share the "
          "one production slots object and pass it to read_page",
          "[hardware][wiring][lexical][bulk_read_slots]") {
    const std::string flat = squeeze(comment_free_source("server.cpp"));

    CHECK(count_occurrences(flat, ".ci_read_slots=hardware_ci_read_slots_.get(),") == 1);
    CHECK(count_occurrences(flat, "tool_deps.ci_read_slots=hardware_ci_read_slots_.get();") == 1);
    CHECK(count_occurrences(flat, "ci_read_slots=") == 2);
    CHECK(count_occurrences(flat, "ci_read_slots=nullptr") == 0);
    CHECK(count_occurrences(flat, "ci_read_slots={}") == 0);
    // One instance: constructed in the two arms of the boot resolution and nowhere else.
    CHECK(count_occurrences(flat, "BulkReadSlots>(") == 2);

    // The transports pass the slots their deps carry right after the gate (the gate before it is
    // pinned above; the surface's byte budget follows), so a point-read exemption or a null cannot
    // be hardcoded.
    const std::string rest = squeeze(comment_free_source("hardware_routes.cpp"));
    CHECK(count_occurrences(rest, "deps_.ci_collation_gate,deps_.ci_read_slots,") == 1);
    const std::string mcp = squeeze(comment_free_source("mcp_tools_hardware.cpp"));
    CHECK(count_occurrences(mcp, "deps->ci_collation_gate,deps->ci_read_slots,") == 1);
}

// The `changed_since` watermark (`next_changed_since`). An EMPTY provider fails every FIRST page
// (no cursor, no agent_id) closed (`with_watermark`), so a deps field that silently stayed empty in
// production would 503 every walk at its first page; a transport that stopped wrapping its `read_page` in `with_watermark` would serve pages
// WITHOUT the watermark (a delta client would then keep a stale or zero value). This pins the
// production wiring: both bulk-read consumers are handed the ONE `hw_ci_watermark_fn` closure, which
// binds `DeviceInventoryStore::device_ci_watermark` and answers nullopt for an unwired store, and
// each transport's one `read_page` call sits inside `with_watermark` with the request it answered
// (the first-page-only rule reads it) and its deps' provider.
TEST_CASE("changed_since watermark wiring (LEXICAL pin, not behaviour): both bulk-read consumers are handed the "
          "one production provider and wrap read_page in with_watermark",
          "[hardware][wiring][lexical][changed_since]") {
    const std::string flat = squeeze(comment_free_source("server.cpp"));

    REQUIRE(count_occurrences(flat, "autohw_ci_watermark_fn=") == 1);
    CHECK(count_occurrences(flat, ".ci_watermark_fn=hw_ci_watermark_fn,") == 1);
    CHECK(count_occurrences(flat, "tool_deps.ci_watermark_fn=hw_ci_watermark_fn;") == 1);
    CHECK(count_occurrences(flat, ".ci_watermark_fn=") == 2); // the two assignments; the definition is `auto hw_ci_watermark_fn=`
    CHECK(count_occurrences(flat, "ci_watermark_fn=nullptr") == 0);
    CHECK(count_occurrences(flat, "ci_watermark_fn={}") == 0);
    // The closure reads the store's database-clock watermark and degrades to nullopt, never a value
    // of its own (no clock call in its body).
    const std::string body = lambda_body(comment_free_source("server.cpp"), "hw_ci_watermark_fn",
                                         "std::optional<std::int64_t>");
    REQUIRE_FALSE(body.empty());
    const std::string flat_body = squeeze(body);
    CHECK(count_occurrences(flat_body, "device_inventory_store_->device_ci_watermark()") == 1);
    CHECK(count_occurrences(flat_body, "returnstd::nullopt;") == 1);
    CHECK(count_occurrences(flat_body, "chrono") == 0);
    CHECK(count_occurrences(flat_body, "time(") == 0);

    // Each transport's ONE read_page call is the argument of with_watermark, with its deps' provider.
    const std::string rest = squeeze(comment_free_source("hardware_routes.cpp"));
    CHECK(count_occurrences(rest, "hardware_ci_page::with_watermark(") == 1);
    CHECK(count_occurrences(rest, "hardware_ci_page::with_watermark(hardware_ci_page::read_page(") == 1);
    CHECK(count_occurrences(rest, "hardware_ci_page::kRestRowBudgetBytes),rq,deps_.ci_watermark_fn)") == 1);
    const std::string mcp = squeeze(comment_free_source("mcp_tools_hardware.cpp"));
    CHECK(count_occurrences(mcp, "hardware_ci_page::with_watermark(") == 1);
    CHECK(count_occurrences(mcp, "hardware_ci_page::with_watermark(hardware_ci_page::read_page(") == 1);
    CHECK(count_occurrences(mcp, "hardware_ci_page::kMcpRowBudgetBytes),*rq,deps->ci_watermark_fn)") == 1);
}

// The device removals feed (GET /api/v1/inventory/removals and list_device_removals). An empty provider
// answers 503 on every request (never an empty page), so a deps field that silently stayed empty in
// production would take the feed down with no test noticing; a transport that grew its own bulk-read
// cap, or took the device-CI collation gate it deliberately does not need (it never orders by
// agent_id), would change the recorded design. This pins the production wiring: both transports are
// handed the ONE closure per provider, each closure binds the store read and degrades to nullopt for
// an unwired store, and each transport's one `read_page` call takes all four providers (the rows,
// the watermark, complete_since and the database epoch, read in the order the page model fixes: epoch,
// rows, watermark, complete_since) and the SHARED bulk-read slots, and no gate.
TEST_CASE("device removals feed wiring (LEXICAL pin, not behaviour): both transports are handed the one "
          "production closure per provider, share the bulk-read slots and take no collation gate",
          "[hardware][wiring][lexical][removals]") {
    const std::string src = comment_free_source("server.cpp");
    const std::string flat = squeeze(src);
    for (const char* name :
         {"removals_reader", "removals_complete_since_fn", "removals_watermark_fn", "removals_epoch_fn"}) {
        INFO(name);
        const std::string closure = std::string("dev_") + name;
        REQUIRE(count_occurrences(flat, "auto" + closure + "=") == 1);
        CHECK(count_occurrences(flat, "." + std::string(name) + "=" + closure + ",") == 1);
        CHECK(count_occurrences(flat, "tool_deps." + std::string(name) + "=" + closure + ";") == 1);
        CHECK(count_occurrences(flat, "." + std::string(name) + "=") == 2); // the two assignments
        CHECK(count_occurrences(flat, std::string(name) + "=nullptr") == 0);
        CHECK(count_occurrences(flat, std::string(name) + "={}") == 0);
    }
    // Each closure reads the store and answers nullopt for an unwired one, never a value of its own.
    const auto body_of = [&](std::string_view name, std::string_view ret) {
        return squeeze(lambda_body(src, name, ret));
    };
    const std::string reader = body_of("dev_removals_reader", "std::optional<std::vector<DeviceRemovalRow>>");
    REQUIRE_FALSE(reader.empty());
    CHECK(count_occurrences(reader, "device_inventory_store_->list_device_removals(q)") == 1);
    CHECK(count_occurrences(reader, "returnstd::nullopt;") == 1);
    for (const auto& [name, call] : {std::pair<const char*, const char*>{
                                          "dev_removals_complete_since_fn",
                                          "device_inventory_store_->removals_complete_since()"},
                                      {"dev_removals_watermark_fn", "device_inventory_store_->removals_watermark()"}}) {
        INFO(name);
        const std::string body = body_of(name, "std::optional<std::int64_t>");
        REQUIRE_FALSE(body.empty());
        CHECK(count_occurrences(body, call) == 1);
        CHECK(count_occurrences(body, "returnstd::nullopt;") == 1);
        CHECK(count_occurrences(body, "chrono") == 0);
    }
    // The epoch closure reads the store's database epoch and answers nullopt for an unwired store.
    {
        const std::string body = body_of("dev_removals_epoch_fn", "std::optional<std::string>");
        REQUIRE_FALSE(body.empty());
        CHECK(count_occurrences(body, "device_inventory_store_->database_epoch()") == 1);
        CHECK(count_occurrences(body, "returnstd::nullopt;") == 1);
        CHECK(count_occurrences(body, "chrono") == 0);
    }
    // Each transport's ONE read_page call: the shared slots (the same instance the bulk CI read
    // uses), no collation gate, with its deps' four providers.
    const std::string rest = squeeze(comment_free_source("hardware_routes.cpp"));
    CHECK(count_occurrences(rest, "device_removals_page::read_page(deps_.removals_reader,"
                                  "deps_.removals_complete_since_fn,deps_.removals_watermark_fn,"
                                  "deps_.removals_epoch_fn,rq,gate.scope,deps_.ci_read_slots,device_removals_page::kRestRowBudgetBytes)") == 1);
    CHECK(count_occurrences(rest, "device_removals_page::read_page(") == 1);
    // The watermark rides inside read_page now (rows, watermark, complete_since LAST): no wrapper.
    CHECK(count_occurrences(rest, "device_removals_page::with_watermark") == 0);
    const std::string mcp = squeeze(comment_free_source("mcp_tools_hardware.cpp"));
    CHECK(count_occurrences(mcp, "drp::read_page(deps->removals_reader,deps->removals_complete_since_fn,"
                                 "deps->removals_watermark_fn,deps->removals_epoch_fn,*rq,gate.scope,"
                                 "deps->ci_read_slots,"
                                 "drp::kMcpRowBudgetBytes)") == 1);
    CHECK(count_occurrences(mcp, "drp::read_page(") == 1);
    CHECK(count_occurrences(mcp, "drp::with_watermark") == 0);
    // The feed's own source never names the collation gate (a decision recorded in the model header).
    const std::string model_hpp = squeeze(comment_free_source("device_removals_page_model.hpp"));
    const std::string model_cpp = squeeze(comment_free_source("device_removals_page_model.cpp"));
    CHECK(count_occurrences(model_hpp, "CollationGate") == 0);
    CHECK(count_occurrences(model_cpp, "device_ci_read_gate") == 0);
    CHECK(count_occurrences(model_cpp, "refuses(") == 0);
}

// The watermark statement cap (governance round 2): a first bulk page takes a SECOND lease for
// `device_ci_watermark()`, and the pool's own statement_timeout is 30 s, so the read must run in
// a transaction whose first statement is `SET LOCAL statement_timeout = '<kDeviceCiWatermark
// StatementTimeout>'` (the keyset read's idiom). The statement reads no table, so its stall cannot
// be provoked on a live database; this pins the source instead. Kills: dropping the SET LOCAL (a
// plain lease again), a non-local `SET`, a different constant, or the SELECT moving ahead of it.
TEST_CASE("device_ci_watermark runs under a transaction-local statement_timeout (LEXICAL pin, not behaviour)",
          "[device_ci][changed_since][watermark][wiring][lexical]") {
    CHECK(std::string_view(yuzu::server::kDeviceCiWatermarkStatementTimeout) == "5s");
    const std::string src = comment_free_source("device_inventory_store.cpp");
    const std::size_t def = src.find("DeviceInventoryStore::device_ci_watermark()");
    REQUIRE(def != std::string::npos);
    const std::size_t open = src.find('{', def);
    REQUIRE(open != std::string::npos);
    int depth = 0;
    std::size_t close = std::string::npos;
    for (std::size_t i = open; i < src.size(); ++i) {
        if (src[i] == '{')
            ++depth;
        else if (src[i] == '}' && --depth == 0) {
            close = i;
            break;
        }
    }
    REQUIRE(close != std::string::npos);
    const std::string body = squeeze(std::string_view(src).substr(open, close - open + 1));
    CHECK(count_occurrences(body, "pool_.try_acquire_for(kQueryAcquireTimeout)") == 1); // bounded acquire
    CHECK(count_occurrences(body, "pool_.with_txn_on(std::move(lease),") == 1);          // inside a transaction
    CHECK(count_occurrences(body, "PQexec") == 0); // no statement outside the transaction
    const std::size_t set_local = body.find("\"SETLOCALstatement_timeout='\")+kDeviceCiWatermarkStatementTimeout+\"'\"");
    const std::size_t select = body.find("exec_params(c,sql.c_str(),");
    REQUIRE(set_local != std::string::npos);
    REQUIRE(select != std::string::npos);
    CHECK(set_local < select);
}

// The removals claim row is defended against a hand edit or a lost write (owner ruling, fix round 4):
// every cast of its stored text is behind the regex CASE (a CASE, never an OR: Postgres does not
// guarantee OR short-circuit evaluation), the guard's every-pass statement repairs it, and the reader
// never casts an unguarded value. The behaviour is proved in test_device_inventory_store.cpp against a
// real database; this pins the SQL text and the one wiring site so a later edit cannot quietly
// reintroduce `retention_meta.value::bigint` on a raw value.
TEST_CASE("the removals claim statements guard every cast with the regex CASE (LEXICAL pin, not behaviour)",
          "[device_ci][removals][retention][defensive][wiring][lexical]") {
    std::string flat = squeeze(comment_free_source("device_inventory_store.cpp"));
    flat.erase(std::remove(flat.begin(), flat.end(), '"'), flat.end()); // join adjacent string literals
    // The hook: a garbled stored value counts as 0.
    CHECK(count_occurrences(flat, squeeze("GREATEST(CASE WHEN retention_meta.value ~ '^[1-9][0-9]{9,17}$' THEN "
                                          "retention_meta.value::bigint ELSE 0 END, excluded.value::bigint)::text")) == 1);
    // The every-pass repair: clock_timestamp() floored at the pass's reading (decision 15(g), never now - 300), only when the stored value is missing or does not match the 10 to 18 digit regex with no leading zero (which also covers every value before epoch second 1,000,000,000).
    // One MERGE: its MATCHED arm acts only on a damaged value, so a healthy row is never locked.
    CHECK(count_occurrences(flat, squeeze("MERGE INTO device_inventory_store.retention_meta AS t USING (SELECT "
                                          "'removals_complete_since'::text AS key, GREATEST($1::bigint, "
                                          "EXTRACT(EPOCH FROM clock_timestamp())::bigint)::text AS value) AS src "
                                          "ON t.key = src.key WHEN MATCHED AND t.value !~ '^[1-9][0-9]{9,17}$' "
                                          "THEN UPDATE SET value = src.value WHEN NOT MATCHED THEN INSERT "
                                          "(key, value) VALUES (src.key, src.value)")) == 1);
    // The reader: the regex decides before any cast, and no raw cast of the stored text remains.
    CHECK(count_occurrences(flat, squeeze("SELECT CASE WHEN value ~ '^[1-9][0-9]{9,17}$' THEN value::bigint END FROM "
                                          "device_inventory_store.retention_meta WHERE key = $1")) == 1);
    // The only cast of the stored claim is the hook's, inside the regex CASE; the repair tests the regex alone.
    CHECK(count_occurrences(flat, "retention_meta.value::bigint") == 1);
    CHECK(count_occurrences(flat, squeeze("SELECT value::bigint FROM")) == 0);
    // No OR in place of the CASE (the evaluation order of OR is not guaranteed).
    CHECK(count_occurrences(flat, "ORretention_meta.value") == 0);
    // The repair is wired into the removals prune, once.
    CHECK(count_occurrences(flat, ".every_pass_sql=kRemovalsRepairClaimSql,") == 1);
    CHECK(count_occurrences(flat, ".after_delete_sql=kRemovalsRaiseClaimSql,") == 1);
    CHECK(count_occurrences(flat, "every_pass_sql") == 1);
}
