#include "device_removals_page_model.hpp"

#include "list_keyset.hpp"         // the strict base64url codec shared by every cursor
#include "model_param_helpers.hpp" // shared param/cursor helpers (one copy across models)

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <format>
#include <system_error>
#include <utility>

namespace yuzu::server::device_removals_page {

namespace {

using model_detail::fnv1a_hex16;
using model_detail::is_lower_hex16;
using model_detail::length_prefixed;
using model_detail::parse_nonneg;
using model_detail::read_length_prefixed;
using model_detail::valid_text;

constexpr std::string_view kCursorPrefix = "r1";

std::vector<std::string_view> split_colon(std::string_view s) {
    return model_detail::split(s, ':');
}

// REST `limit`: an optional leading '-' and decimal digits only; anything else is "invalid limit
// (expected integer)". A value of that shape is judged against [1, kPageMax] and refused outside it
// (a zero, a negative, one above kPageMax, one too large for 64 bits): the same rule and the same
// text as the MCP twin, never a clamp. The two refusals are told apart by the caller via the
// returned status.
enum class RestLimit { kOk, kNotInteger, kOutOfRange };
RestLimit parse_rest_limit(std::string_view s, int& out) {
    const bool negative = !s.empty() && s.front() == '-';
    const std::string_view digits = negative ? s.substr(1) : s;
    if (digits.empty() ||
        !std::ranges::all_of(digits, [](char c) { return c >= '0' && c <= '9'; }))
        return RestLimit::kNotInteger;
    std::int64_t v = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec == std::errc::result_out_of_range)
        return RestLimit::kOutOfRange;
    if (ec != std::errc{} || ptr != s.data() + s.size())
        return RestLimit::kNotInteger;
    if (v < 1 || v > static_cast<std::int64_t>(kPageMax))
        return RestLimit::kOutOfRange;
    out = static_cast<int>(v);
    return RestLimit::kOk;
}

// True when `v` is past `now_secs + kRemovedSinceFutureSkewSecs`. The sum saturates at INT64_MAX
// instead of overflowing, so the bound is never below the true one.
bool removed_since_is_future(std::int64_t v, std::int64_t now_secs) {
    const std::int64_t bound = now_secs > INT64_MAX - kRemovedSinceFutureSkewSecs
                                   ? INT64_MAX
                                   : now_secs + kRemovedSinceFutureSkewSecs;
    return v > bound;
}

// A cursor that is not valid text or is over-long gets the SAME message and fault as every other
// refused cursor.
bool cursor_unusable(const std::string& cursor) {
    return !valid_text(cursor) || cursor.size() > kCursorMaxBytes;
}

} // namespace

bool is_epoch_token(std::string_view s) {
    // `e1:` + 16 lowercase hex digits, exactly 19 bytes.
    return s.size() == 19 && s.starts_with("e1:") && is_lower_hex16(s.substr(3));
}

// -- Parameters ---------------------------------------------------------------

std::expected<Request, std::string> parse_params(const Params& p) {
    return parse_params(p, hardware_ci_page::wall_clock_secs());
}

std::expected<Request, std::string> parse_params(const Params& p, std::int64_t now_secs) {
    const auto first = [&](const char* key) -> std::string {
        const auto it = p.lower_bound(key);
        return it != p.end() && it->first == key ? it->second : std::string{};
    };
    Request r;
    r.cursor = first("cursor");
    if (cursor_unusable(r.cursor))
        return std::unexpected(std::string(cursor_error_message(CursorError::kMalformed)));
    // removed_since is REQUIRED: a missing value is a 400, never a read of the whole feed (an empty
    // value is the same as missing, so a client that interpolates an empty variable is told).
    const std::string since = first("removed_since");
    if (since.empty())
        return std::unexpected(std::string(kRemovedSinceMissingMessage));
    const auto v = parse_nonneg(since);
    if (!v)
        return std::unexpected(std::string(kRemovedSinceInvalidMessage));
    if (removed_since_is_future(*v, now_secs))
        return std::unexpected(std::string(kRemovedSinceFutureMessage));
    r.removed_since = *v;
    if (const std::string limit = first("limit"); !limit.empty()) {
        int n = 0;
        switch (parse_rest_limit(limit, n)) {
        case RestLimit::kOk:
            r.limit = n;
            break;
        case RestLimit::kNotInteger:
            return std::unexpected(std::string("invalid limit (expected integer)"));
        case RestLimit::kOutOfRange:
            return std::unexpected("limit must be between 1 and " + std::to_string(kPageMax));
        }
    }
    // epoch is OPTIONAL, but a key that is present must carry a well-formed token: an empty value (a
    // client that interpolated an empty variable) is refused, never read as "send no epoch", so a
    // consumer that meant to be protected is told rather than silently left unprotected.
    if (const auto it = p.lower_bound("epoch"); it != p.end() && it->first == "epoch") {
        if (!is_epoch_token(it->second))
            return std::unexpected(std::string(kEpochInvalidMessage));
        r.epoch = it->second;
    }
    return r;
}

std::expected<Request, ArgError> request_from_args(const nlohmann::json& args) {
    return request_from_args(args, hardware_ci_page::wall_clock_secs());
}

std::expected<Request, ArgError> request_from_args(const nlohmann::json& args, std::int64_t now_secs) {
    Request r;
    r.limit = static_cast<int>(kMcpDefaultLimit);
    // Anything but an object (null included) has no removed_since, which is required.
    if (!args.is_object())
        return std::unexpected(ArgError{args.is_null() ? std::string(kRemovedSinceMissingMessage)
                                                       : std::string("arguments must be a JSON object")});
    if (args.contains("cursor") && !args["cursor"].is_string())
        return std::unexpected(ArgError{"cursor must be a JSON string"});
    if (args.contains("cursor"))
        r.cursor = args["cursor"].get<std::string>();
    if (cursor_unusable(r.cursor))
        return std::unexpected(ArgError{std::string(cursor_error_message(CursorError::kMalformed)),
                                        ArgFault::kCursorRefused});
    if (!args.contains("removed_since"))
        return std::unexpected(ArgError{std::string(kRemovedSinceMissingMessage)});
    {
        const auto& s = args["removed_since"];
        // A strict JSON integer: a string, float, boolean or null is refused, never coerced
        // (nlohmann stores every non-negative integer as unsigned, so refuse above INT64_MAX before
        // get<int64_t>() could wrap).
        if (!s.is_number_integer() ||
            (s.is_number_unsigned() && s.get<std::uint64_t>() > static_cast<std::uint64_t>(INT64_MAX)))
            return std::unexpected(ArgError{std::string(kRemovedSinceInvalidMessage)});
        const auto v = s.get<std::int64_t>();
        if (v < 0)
            return std::unexpected(ArgError{std::string(kRemovedSinceInvalidMessage)});
        if (removed_since_is_future(v, now_secs))
            return std::unexpected(ArgError{std::string(kRemovedSinceFutureMessage)});
        r.removed_since = v;
    }
    if (args.contains("limit")) {
        const auto& l = args["limit"];
        if (!l.is_number_integer() ||
            (l.is_number_unsigned() &&
             l.get<std::uint64_t>() > static_cast<std::uint64_t>(INT64_MAX)))
            return std::unexpected(ArgError{"limit must be a JSON integer"});
        const auto n = l.get<std::int64_t>();
        if (n < 1 || n > kPageMax)
            return std::unexpected(ArgError{"limit must be between 1 and " + std::to_string(kPageMax)});
        r.limit = static_cast<int>(n);
    }
    if (args.contains("epoch")) {
        const auto& e = args["epoch"];
        if (!e.is_string() || !is_epoch_token(e.get_ref<const std::string&>()))
            return std::unexpected(ArgError{std::string(kEpochInvalidMessage)});
        r.epoch = e.get<std::string>();
    }
    return r;
}

// -- Cursors ------------------------------------------------------------------

std::string_view cursor_error_message(CursorError e) {
    switch (e) {
    case CursorError::kMalformed:
    case CursorError::kFilterMismatch:
        return "invalid cursor; restart from the first page";
    }
    return "invalid cursor; restart from the first page";
}

std::string filter_fingerprint(const Request& rq) {
    return fnv1a_hex16(std::format("removed_since={}", rq.removed_since));
}

std::string encode_cursor(const Position& at, std::string_view fp) {
    std::string out(kCursorPrefix);
    out += ':';
    out += fp;
    out += ':';
    const std::string seq = std::to_string(at.after_seq);
    out += keyset::b64url_encode(length_prefixed({&seq, &at.epoch}));
    return out;
}

std::expected<Position, CursorError> decode_cursor(std::string_view token, std::string_view fp) {
    // Defence in depth: bounds the work done on hostile oversized input.
    if (token.size() > kCursorMaxBytes)
        return std::unexpected(CursorError::kMalformed);
    const auto parts = split_colon(token);
    if (parts.size() != 3 || parts[0] != kCursorPrefix || !is_lower_hex16(parts[1]))
        return std::unexpected(CursorError::kMalformed);
    const auto payload = keyset::b64url_decode(parts[2]);
    if (!payload)
        return std::unexpected(CursorError::kMalformed);
    // Exactly two fields: the last served seq, as decimal digits, and the epoch it was served under.
    const auto fields = read_length_prefixed(*payload, 2);
    if (!fields)
        return std::unexpected(CursorError::kMalformed);
    const auto seq = parse_nonneg((*fields)[0]);
    // A token is only minted after a served row, so the position is always positive: zero would be a
    // second spelling of the first page.
    if (!seq || *seq <= 0)
        return std::unexpected(CursorError::kMalformed);
    // The epoch field is a well-formed token or the cursor is malformed (a token that names no epoch
    // this feed can issue is not a cursor). Whether it is the CURRENT epoch is `read_page`'s call.
    if (!is_epoch_token((*fields)[1]))
        return std::unexpected(CursorError::kMalformed);
    const Position pos{*seq, std::string((*fields)[1])};
    // One spelling per position: a token that does not re-encode to itself (leading zeros,
    // non-canonical base64url tail bits) is malformed.
    if (encode_cursor(pos, parts[1]) != token)
        return std::unexpected(CursorError::kMalformed);
    if (parts[1] != fp)
        return std::unexpected(CursorError::kFilterMismatch);
    return pos;
}

// -- One page -----------------------------------------------------------------

std::string removed_since_too_old_message(std::int64_t complete_since) {
    std::string out(kRemovedSinceTooOldPrefix);
    out += std::to_string(complete_since);
    out += kRemovedSinceTooOldSuffix;
    return out;
}

std::string read_error_message(ReadError e, std::int64_t complete_since) {
    switch (e) {
    case ReadError::kDegraded:
        return "device removals unavailable";
    case ReadError::kCursorMalformed:
        return std::string(cursor_error_message(CursorError::kMalformed));
    case ReadError::kCursorFilterMismatch:
        return std::string(cursor_error_message(CursorError::kFilterMismatch));
    case ReadError::kBusy:
        // Generic: this replica is at its bulk-read cap, nothing about the pool or the cap's value.
        return "device removals bulk read capacity in use; retry after the hint";
    case ReadError::kNeedsGlobalRead:
        // Names no device, count or scope: the caller learns only that its credential cannot read
        // the feed, which it already knows from holding a scoped credential.
        return "the device removals feed needs a credential with global read; a scope-confined "
               "credential cannot read it";
    case ReadError::kTooOld:
        return removed_since_too_old_message(complete_since);
    case ReadError::kEpochMismatch:
        return std::string(kEpochMismatchMessage);
    case ReadError::kClaimWarming:
        return "the device removals feed is refreshing its completeness record after a repair; "
               "retry after the hint";
    case ReadError::kCount: // a sentinel, not an error: answered like an out-of-range value
        break;
    }
    return "invalid request";
}

ReadFailure describe_read_error(const ReadFault& fault, Surface surface) {
    const ReadError e = fault.kind;
    const std::string_view name = surface == Surface::kRest ? "REST" : "MCP";
    ReadFailure f;
    f.message = read_error_message(e, fault.complete_since);
    switch (e) {
    case ReadError::kDegraded:
        // A failed store read is never an empty page.
        f.unavailable = true;
        f.retry_after_ms = 5000;
        f.domain_audit_row = true;
        f.audit_outcome = "failure";
        f.audit_detail = audit_detail_store_unreadable(name);
        return f;
    case ReadError::kCursorMalformed:
    case ReadError::kCursorFilterMismatch:
        // The same refusal as an over-long or non-text cursor, decided on the argument alone before
        // the slot and before any store read (read_page decodes the cursor first). An argument
        // refusal writes NO audit row on either surface (the -32602 or 400 answer is its evidence);
        // MCP also carries the remediation, REST sends no hint.
        f.audit_outcome = "denied";
        if (surface == Surface::kMcp)
            f.remediation = hardware_ci_page::kCursorRefusedRemediation;
        return f;
    case ReadError::kBusy:
        // The store is fine and nothing was read or served: NO audit row on either transport (a
        // refusal holds no slot, so a row here would be an audit writer outside the cap, #7951).
        f.unavailable = true;
        f.retry_after_ms = hardware_ci_page::kBusyRetryAfterMs;
        f.retry_after_header = true;
        f.remediation = hardware_ci_page::kBusyRemediation;
        return f;
    case ReadError::kNeedsGlobalRead:
        // TERMINAL: the caller's own credential is the cause and no read ran. Audited as a refusal
        // like the hardware CI delta's scope refusal (best effort on REST; MCP also writes its
        // generic row), with no count and no device.
        f.remediation = kNeedsGlobalReadRemediation;
        f.domain_audit_row = true;
        f.audit_outcome = "denied";
        f.audit_detail = std::format("device removals ({}) state=needs global read", name);
        return f;
    case ReadError::kTooOld:
        // TERMINAL: restarting with the same value cannot succeed. Treated as a refused argument.
        f.remediation = kRemovedSinceTooOldRemediation;
        f.audit_outcome = "denied";
        f.audit_detail = "invalid arguments: removed_since older than complete_since";
        return f;
    case ReadError::kEpochMismatch:
        // TERMINAL: the request was issued under another database epoch, so repeating it cannot
        // succeed. Treated as a refused argument like kTooOld: no domain row, and on MCP only the
        // generic `denied` row (no count, no device).
        f.remediation = kEpochMismatchRemediation;
        f.audit_outcome = "denied";
        f.audit_detail = "invalid arguments: epoch mismatch";
        return f;
    case ReadError::kClaimWarming:
        // RETRYABLE: the store is fine and nothing is served. A 503 with a Retry-After of the seconds
        // until the claim is 300 s old (at least 1, at most 600). No domain audit row on either
        // transport: REST writes no row, MCP writes its generic call row (outcome `failure`), like the
        // too-old refusal.
        f.unavailable = true;
        f.retry_after_ms = std::clamp<std::int64_t>(fault.wait_s, 1, 600) * 1000;
        f.retry_after_header = true;
        f.remediation = kClaimWarmingRemediation;
        f.audit_outcome = "failure"; // read by MCP only (its generic call row); REST writes no row
        f.audit_detail = std::format("device removals ({}) state=completeness record repaired within 300 s", name);
        return f;
    case ReadError::kCount: // a sentinel, not an error: answered like an out-of-range value
        break;
    }
    f.audit_outcome = "denied";
    return f;
}

std::expected<Page, ReadFault> read_page(const Reader& read, const CompleteSince& complete_since,
                                         const Watermark& watermark, const EpochProvider& epoch,
                                         const Request& rq,
                                         const authz::VisibleSet& scope, BulkReadSlots* slots,
                                         std::size_t row_budget_bytes) {
    // FIRST STATEMENT: a confined caller (a present set, even one that covers the whole fleet) is
    // refused before the cursor, the slot and any store read, so its answer cannot vary with a cursor
    // or a store state. A removed device has left every group; no scope can be applied to its
    // tombstone. (Argument parsing in the transport comes before this call.)
    if (scope.has_value())
        return std::unexpected(ReadFault{ReadError::kNeedsGlobalRead});
    const std::string fp = filter_fingerprint(rq);
    Position incoming; // the head: nothing served yet
    if (!rq.cursor.empty()) {
        auto cur = decode_cursor(rq.cursor, fp);
        if (!cur)
            return std::unexpected(ReadFault{cur.error() == CursorError::kMalformed
                                                 ? ReadError::kCursorMalformed
                                                 : ReadError::kCursorFilterMismatch});
        incoming = *cur;
    }

    // The concurrency cap, taken after every refusal above (they take no slot) and held across every
    // store read, then handed to the caller in `Page::hold` to be kept through its audit write.
    std::optional<BulkReadSlots::Slot> slot;
    if (slots != nullptr) {
        slot = slots->try_acquire();
        if (!slot)
            return std::unexpected(ReadFault{ReadError::kBusy});
    }

    // The database epoch, read AFTER the slot and BEFORE any row: a request or cursor issued under
    // another epoch is refused with nothing read and nothing discarded, and every cursor this page
    // mints carries the epoch it was read under. An unwired provider and a failed read are the same
    // answer: no page, never a page without an epoch.
    const auto current_epoch = epoch ? epoch() : std::nullopt;
    if (!current_epoch)
        return std::unexpected(ReadFault{ReadError::kDegraded}); // `slot` is released on this return
    if ((rq.epoch && *rq.epoch != *current_epoch) ||
        (!rq.cursor.empty() && incoming.epoch != *current_epoch))
        return std::unexpected(ReadFault{ReadError::kEpochMismatch});

    DeviceRemovalQuery q;
    q.removed_since = rq.removed_since;
    q.after_seq = incoming.after_seq;
    // `rq.limit` is clamped so a hand-built Request cannot reach `limit + 1` overflow or a zero
    // store limit (which the store reads as its whole row ceiling).
    const int want = std::clamp(rq.limit, 1, static_cast<int>(kPageMax));
    q.limit = want + 1; // one extra row tells whether this is the last page
    auto rows = read ? read(q) : std::nullopt;
    if (!rows)
        return std::unexpected(ReadFault{ReadError::kDegraded}); // `slot` is released on this return

    // ORDER: rows, then (first page) the watermark, then `complete_since` LAST. The prune raises
    // `complete_since` in the same transaction as its delete, so a delete this page's rows could have
    // missed has committed together with its claim by the time the claim is read: the request is then
    // refused and the rows discarded, never served short. An unwired provider and a failed read are
    // the same answer: no page, never a guessed value.
    std::optional<std::int64_t> next_removed_since;
    if (rq.cursor.empty()) {
        // The watermark is stamped on a FIRST page only; a cursor page never calls the provider (no
        // second lease, no new 503 dependency).
        next_removed_since = watermark ? watermark() : std::nullopt;
        if (!next_removed_since)
            return std::unexpected(ReadFault{ReadError::kDegraded});
    }
    const auto since = complete_since ? complete_since() : std::nullopt;
    if (!since)
        return std::unexpected(ReadFault{ReadError::kDegraded});
    if (rq.removed_since < *since)
        return std::unexpected(ReadFault{ReadError::kTooOld, *since}); // the rows are dropped
    // A first page's watermark (the database clock minus 300 s) is never below the stored claim in
    // normal operation: the seed is creation time minus 300 s and a prune only raises the claim to a
    // cutoff about 90 days back. The claim IS the clock for the 300 s after a repair (decision 15(g)
    // of the review record), and a watermark handed out then would have to be the claim itself,
    // which shrinks the late-commit margin below 300 s: a tombstone stamped before the repair and
    // committed after a consumer's walk read its device would never be served. So the first page is
    // refused as retryable until the claim is at least 300 s old, and the value handed out is
    // always the clock term (a consumer that keeps it is accepted by its next pull).
    if (next_removed_since && *next_removed_since < *since)
        return std::unexpected(
            ReadFault{ReadError::kClaimWarming, *since, *since - *next_removed_since + 1});

    Page out;
    out.complete_since = *since;
    out.epoch = *current_epoch;
    out.next_removed_since = next_removed_since;
    out.hold = std::move(slot);
    const auto limit = static_cast<std::size_t>(want);
    bool more = false;
    if (rows->size() > limit) {
        rows->resize(limit);
        more = true;
    }
    // The byte cut: the first row is always kept and a row is never truncated.
    std::size_t kept = 0;
    std::size_t used = 0;
    for (; kept < rows->size(); ++kept) {
        const std::size_t w = row_wire_bytes((*rows)[kept]);
        if (kept > 0 && used + w > row_budget_bytes)
            break;
        used += w;
    }
    if (kept < rows->size()) {
        rows->resize(kept);
        out.byte_capped = true;
        more = true;
    }
    if (more)
        out.next_cursor = encode_cursor({rows->back().seq, *current_epoch}, fp);
    out.rows = std::move(*rows);
    return out;
}

// -- JSON ---------------------------------------------------------------------

nlohmann::json row_json(const DeviceRemovalRow& row) {
    nlohmann::json out = nlohmann::json::object();
    out["agent_id"] = row.agent_id;
    out["removed_at"] = row.removed_at;
    return out;
}

std::size_t row_wire_bytes(const DeviceRemovalRow& row) {
    // The same dump both surfaces make of the page (compact, error_handler_t::replace), so the
    // measure cannot drift from what is served.
    return row_json(row).dump(-1, ' ', false, nlohmann::json::error_handler_t::replace).size();
}

nlohmann::json page_json(const Page& page) {
    auto removals = nlohmann::json::array();
    for (const auto& r : page.rows)
        removals.push_back(row_json(r));
    nlohmann::json out = nlohmann::json::object();
    out["removals"] = std::move(removals);
    out["next_cursor"] = page.next_cursor.empty() ? nlohmann::json(nullptr)
                                                  : nlohmann::json(page.next_cursor);
    out["complete_since"] = page.complete_since;
    // On every page: the consumer keeps it with next_removed_since and sends it back as `epoch`.
    out["epoch"] = page.epoch;
    // Present only on a first page: absent (not null, not 0) on a cursor page.
    if (page.next_removed_since)
        out["next_removed_since"] = *page.next_removed_since;
    if (page.byte_capped)
        out["page_bytes_capped"] = true;
    return out;
}

// -- Audit text ---------------------------------------------------------------

std::string audit_detail(const Page& page, const Request& rq, std::string_view surface) {
    std::string out = std::format("device removals ({}): rows={}", surface, page.rows.size());
    if (!rq.cursor.empty())
        out += " page=continuation";
    return out;
}

std::string audit_detail_store_unreadable(std::string_view surface) {
    return std::format("device removals ({}) state=store unreadable", surface);
}

} // namespace yuzu::server::device_removals_page
