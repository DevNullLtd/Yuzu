/**
 * file_search_start.hpp -- the start token: a refused or failed first step of an approved search answers a
 * one-use token that runs the same search again under the same approval. Pure: the standard library,
 * sealed_token.hpp and the search types; no OS, no clock.
 *
 * WHY. The server spends the approval before the device answers, and a busy or failed first step answers
 * no resume cursor, so the caller would need a new approval to try again. The server adds the reserved
 * parameter `approval_binding` (a digest of the approval id and the approved principal) to a first step it
 * dispatches under an approval. Only the device can say that a first step failed, so the device answers
 * the start token for it.
 *
 * THE TOKEN `fss1.<sealed body>.<mac>` is sealed_token::seal over the body
 *   <failed>.<serial>.<32 hex query hash>.<64 hex binding>
 * under the per-process cursor key and its own label: it opens only on this agent process, for this query
 * and this binding. `failed` is the number of failed first steps already spent (0 to 2); `serial` names the
 * one token the ledger holds for the binding.
 */
#pragma once

#include <file_search_cursor.hpp>
#include <sealed_token.hpp>

#include "file_search_driver.hpp"
#include "file_search_request.hpp"
#include "file_search_rows.hpp"
#include "file_search_volumes.hpp"

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace yuzu::file_search {

inline constexpr std::string_view kStartTokenPrefix = "fss1";
inline constexpr std::string_view kStartSealLabel = "yuzu.file_search.start.seal";

/// The failed first steps one approval is given on this device, the first included.
inline constexpr unsigned kMaxFailedFirstSteps = 3;

/// The longest start token decoded: the body is at most 120 bytes, so a token is under 200.
inline constexpr std::size_t kMaxStartTokenBytes = 256;

/// A binding as the server sends it: exactly 64 lowercase hex. Anything else reads as no binding.
[[nodiscard]] inline bool valid_approval_binding(std::string_view binding) noexcept {
    return detail::is_lower_hex(binding, 64);
}

struct StartToken {
    unsigned failed{0};
    std::uint64_t serial{0};
    bool operator==(const StartToken&) const = default;
};

namespace start_detail {

[[nodiscard]] inline std::string hash_hex(const fsr::QueryHash& h) {
    constexpr std::string_view kDigits = "0123456789abcdef";
    std::string out;
    for (const std::uint8_t byte : h) {
        out += kDigits[byte >> 4];
        out += kDigits[byte & 0xf];
    }
    return out;
}

template <class T> [[nodiscard]] std::optional<T> parse_decimal(std::string_view s) {
    T value{};
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), value);
    if (ec != std::errc{} || end != s.data() + s.size())
        return std::nullopt;
    return value;
}

} // namespace start_detail

/// The sealed token, or empty when the key is unset, the binding is malformed, the serial is 0 or
/// `failed` has reached kMaxFailedFirstSteps.
[[nodiscard]] inline std::string encode_start_token(const StartToken& t, const fsr::QueryHash& qh,
                                                    std::string_view binding, const CursorKey& key) {
    if (t.serial == 0 || t.failed >= kMaxFailedFirstSteps || !valid_approval_binding(binding))
        return {};
    return yuzu::shared::sealed_token::seal(kStartTokenPrefix, kStartSealLabel,
                                            std::to_string(t.failed) + "." + std::to_string(t.serial) + "." +
                                                start_detail::hash_hex(qh) + "." + std::string(binding),
                                            key);
}

/// The token's fields for exactly this query and binding under this key, else nullopt. The mac is checked
/// first; the query hash and binding are then compared again without an early exit, and the result must
/// re-encode to the very text given, which refuses every non-canonical spelling of a number.
[[nodiscard]] inline std::optional<StartToken> decode_start_token(std::string_view text, const fsr::QueryHash& qh,
                                                                  std::string_view binding, const CursorKey& key) {
    namespace st = yuzu::shared::sealed_token;
    if (!valid_approval_binding(binding))
        return std::nullopt;
    const auto body = st::open(kStartTokenPrefix, kStartSealLabel, text, key, kMaxStartTokenBytes);
    if (!body)
        return std::nullopt;
    std::string_view f[4];
    std::string_view rest = *body;
    for (std::size_t i = 0; i < 3; ++i) {
        const auto dot = rest.find('.');
        if (dot == std::string_view::npos)
            return std::nullopt;
        f[i] = rest.substr(0, dot);
        rest = rest.substr(dot + 1);
    }
    f[3] = rest;
    const auto failed = start_detail::parse_decimal<unsigned>(f[0]);
    const auto serial = start_detail::parse_decimal<std::uint64_t>(f[1]);
    if (!failed || !serial || *failed >= kMaxFailedFirstSteps || *serial == 0 ||
        !st::mac_equal(f[2], start_detail::hash_hex(qh)) || !st::mac_equal(f[3], binding))
        return std::nullopt;
    const StartToken token{*failed, *serial};
    if (encode_start_token(token, qh, binding, key) != text)
        return std::nullopt;
    return token;
}

/// The most approval bindings the ledger remembers at once; the oldest is dropped for the 257th.
inline constexpr std::size_t kMaxStartBindings = 256;

/// One entry per approval binding: the binding has begun a chain, and holds at most one outstanding token.
/// Entries are added only for first calls that carry a binding, and a binding is made only by the server
/// for a call a human approved, so the ledger cannot be flooded. Nothing is durable: a restart forgets it,
/// and every token with it (the token's own key is per process as well).
///
/// ponytail: a linear scan of at most 256 short strings. An evicted binding's token is refused and costs
/// that caller a new approval; an evicted binding can begin again only if the agent is handed its first
/// command a second time. Raise kMaxStartBindings if either is ever seen.
class StartLedger {
public:
    /// True once per binding: the call that begins its chain. False for a binding that has begun.
    [[nodiscard]] bool begin(std::string_view binding) {
        const std::lock_guard<std::mutex> lock(mu_);
        if (find(binding) != entries_.end())
            return false;
        if (entries_.size() >= kMaxStartBindings)
            entries_.pop_front();
        entries_.push_back({std::string(binding), 0});
        return true;
    }

    /// The serial of a new outstanding token for a begun binding (replacing any other), 0 when it has none.
    [[nodiscard]] std::uint64_t issue(std::string_view binding) {
        const std::lock_guard<std::mutex> lock(mu_);
        const auto it = find(binding);
        if (it == entries_.end())
            return 0;
        it->serial = next_++;
        return it->serial;
    }

    /// True only for the binding's outstanding serial, and clears it: a token redeems once.
    [[nodiscard]] bool take(std::string_view binding, std::uint64_t serial) {
        const std::lock_guard<std::mutex> lock(mu_);
        const auto it = find(binding);
        if (serial == 0 || it == entries_.end() || it->serial != serial)
            return false;
        it->serial = 0;
        return true;
    }

private:
    struct Entry {
        std::string binding;
        std::uint64_t serial; // 0: no token outstanding
    };

    [[nodiscard]] std::deque<Entry>::iterator find(std::string_view binding) {
        return std::ranges::find_if(entries_, [&](const Entry& e) { return e.binding == binding; });
    }

    std::mutex mu_;
    std::deque<Entry> entries_;
    std::uint64_t next_{1};
};

/// The one-row answer this wrapper writes itself: the trailer row alone, as the execute seam writes it.
[[nodiscard]] inline SliceResult wrapper_answer(Status status, std::string reason) {
    SliceResult out;
    out.status = status;
    out.reason = std::move(reason);
    out.rows = {format_search_row({.status = out.status, .reason = out.reason})};
    return out;
}

/// One call of the search, with the start-token rule around the untouched `run` (run_slice in production).
///
/// A CHAIN is the run of calls one approval binding spends on its first step:
///   * no cursor and a well-formed binding: `begin` is true once per binding, and that call starts the chain;
///   * a cursor that opens as a start token for THIS query and THIS binding and is the binding's outstanding
///     serial: it is redeemed (once) and runs as a first step, with its failed count carried on;
///   * no cursor under a binding that has begun: the first command handed over again. It is not run and
///     answers invalid/bad_cursor with no token, so it cannot add a failed first step the count would
///     miss; the binding's own token still redeems;
///   * anything else is passed through unchanged and is outside a chain: `run` refuses a start token it was
///     handed as a cursor with bad_cursor, before the slot.
/// A chain call that answered no cursor of its own gets a token: busy keeps the count (it is free), failed
/// adds one, and none is issued once the count reaches kMaxFailedFirstSteps, or for ok and invalid. The token
/// is one `cursor` row before the trailer. A chain call whose `run` throws is answered as failed/internal_error
/// (the trailer row the execute seam writes; the typed status provenance is `file_search:internal_error`, not
/// the per-OS exception literal, and the after hook runs) and counted as failed; a throw outside a chain
/// propagates. A throw while that answer or the token is being built is not caught: the seam answers, with no
/// token. The slot and the search state are never touched here.
[[nodiscard]] inline SliceResult run_search_call(const Request& req, const CursorKey& key, StartLedger& ledger,
                                                 const std::function<SliceResult(const Request&)>& run) {
    const std::string_view binding =
        valid_approval_binding(req.approval_binding) ? std::string_view(req.approval_binding) : std::string_view{};
    const fsr::QueryHash qh = fsr::query_hash(req.query);

    bool chain = false;
    unsigned failed = 0;
    std::optional<Request> redeemed;
    if (!binding.empty()) {
        if (req.cursor.empty()) {
            chain = ledger.begin(binding);
            if (!chain)
                return wrapper_answer(Status::invalid, to_token(RequestError::bad_cursor));
        } else if (req.cursor.starts_with(kStartTokenPrefix)) {
            const auto token = decode_start_token(req.cursor, qh, binding, key);
            if (token && ledger.take(binding, token->serial)) {
                redeemed = req;
                redeemed->cursor.clear();
                failed = token->failed;
                chain = true;
            }
        }
    }

    SliceResult out;
    try {
        out = run(redeemed ? *redeemed : req);
    } catch (...) {
        if (!chain)
            throw; // the execute seam answers exactly as for any throw
        // A first step that throws is a failed one: the seam's `internal_error` trailer row, counted, with its token
        // (its typed status provenance is `file_search:internal_error`, as for any answer this wrapper writes).
        out = wrapper_answer(Status::failed, to_token(Fault::internal_error));
    }
    if (!chain || !out.cursor.empty() || out.rows.empty())
        return out;
    unsigned spent = 0;
    if (out.status == Status::busy)
        spent = failed;
    else if (out.status == Status::failed)
        spent = failed + 1;
    else
        return out;
    if (spent >= kMaxFailedFirstSteps)
        return out;
    const std::uint64_t serial = ledger.issue(binding);
    const std::string token = serial == 0 ? std::string{} : encode_start_token({spent, serial}, qh, binding, key);
    if (token.empty())
        return out;
    out.rows.insert(out.rows.end() - 1, format_cursor_row(token));
    out.cursor = token;
    return out;
}

} // namespace yuzu::file_search
