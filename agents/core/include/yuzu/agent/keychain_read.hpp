#pragma once

/**
 * keychain_read.hpp -- bounded, raw SecItem keychain read for the agent
 * (#3246, #2318a).
 *
 * WHY THIS LIVES IN AGENT-CORE AND NOT IN THE PLUGIN THAT NEEDS IT
 * ---------------------------------------------------------------
 * The only consumer today is the macOS `certificates` plugin, which reads a
 * keychain's certificates via SecItemCopyMatching. The obvious implementation
 * -- call `yuzu::shared::bounded_call()` straight from the plugin -- is
 * UNSAFE, and the tree already says so in as many words. `bounded_call` runs
 * its callable on a DETACHED thread and abandons it at the deadline; if that
 * callable's code lives in a plugin's shared object, the agent can
 * `dlclose()` the plugin while the detached thread is still executing inside
 * it, and the process dies on unmapped text. See
 * agents/core/include/yuzu/agent/passwd_lookup.hpp:8-24 for the identical
 * argument made in full for the sibling seam this file mirrors.
 *
 * So the bounded read lives here, in agent-core, for exactly the same reason
 * passwd_lookup's does: agent-core is never unloaded, so a late-arriving
 * result from an abandoned thread is simply discarded instead of racing an
 * unload.
 *
 * THE OUTSTANDING-CALL CEILING IS PER IMAGE, NOT PER PROCESS
 * ------------------------------------------------------------
 * `bounded_call_ex` claims a slot on bounded_wait.hpp's 64-slot
 * `kMaxOutstandingBoundedCalls` ceiling. That counter is an `inline`
 * variable compiled under `-fvisibility=hidden` (root meson.build), so each
 * linked image holds its own copy -- it is NOT coalesced across a dylib/
 * executable boundary. Agent-core's copy is shared by this seam,
 * passwd_lookup's own getpwnam_r resolution, and server_address_resolver's
 * reconnect-time getaddrinfo; every plugin `.so`/`.dylib` carries its own,
 * separate copy. A sustained black hole in one consumer can therefore starve
 * the others IN THE SAME IMAGE, which degrade to their own Rejected/nullopt
 * rather than a wrong answer. Note a wedged securityd now costs up to TWO
 * agent-core slots per certificates action: this seam's own keychain read,
 * plus the console-user passwd resolution the plugin performs alongside it.
 * passwd_lookup.hpp:126-137 makes the same overclaim about this ceiling's
 * reach; that predates this observation and is corrected separately.
 *
 * `KeychainReadStatus::Rejected` is kept distinct from `TimedOut` rather than
 * folded together (unlike passwd_lookup's single `kTimeout`) because it is
 * the cross-subsystem exhaustion signal: Rejected means this call's `fn` was
 * NEVER invoked and no thread was ever created, whereas TimedOut means a
 * detached thread may still be running against the keychain. A caller (or an
 * operator reading logs) that cannot tell those apart cannot tell "securityd
 * itself is wedged" from "the agent's whole bounded-call budget is currently
 * spent on something else".
 *
 * OPEN RISK, NOT RULED OUT: A WEDGED securityd COULD SERIALIZE FUTURE CALLS
 * ---------------------------------------------------------------------------
 * The outstanding-call ceiling bounds how many concurrent detached threads
 * this seam will start; it does NOT bound what those threads do once
 * running. If SecItemCopyMatching/SecKeychainOpen internally hold a
 * process-wide Security-framework or securityd XPC connection lock, a
 * wedged call could serialize -- not just occupy a slot from -- every
 * subsequent keychain read in this agent process, long after the bounded
 * wrapper has "returned" TimedOut to its own caller. This has not been
 * measured (the BR-01 probe below exercises single, sequential calls, never
 * a wedge concurrent with a fresh read) and is not ruled out by anything in
 * this file. Treat it as an accepted, disclosed risk pending that
 * measurement, not as a closed question.
 */

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <bounded_wait.hpp> // yuzu::shared::bounded_call_ex (agents/shared) -- detail::bounded_keychain_call below is built on it
#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/agent/cert_page_budget.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent {

/// Hard cap on how many certificates a single bounded keychain read will
/// convert to DER before the result is reported Truncated rather than
/// Completed.
inline constexpr std::size_t kMaxKeychainReadCerts = 2000;

/// Why a bounded keychain read did not produce a complete, usable result.
enum class KeychainReadStatus {
    Completed,   ///< the read finished and every found item converted to DER
    Truncated,   ///< the read finished but hit kMaxKeychainReadCerts or a
                 ///< per-item conversion failure -- certs_der holds what
                 ///< DID convert
    NotReadable, ///< the keychain query came back empty AND the keychain's
                 ///< own status bits say it is not readable -- #2318a: this
                 ///< is what disambiguates an empty errSecItemNotFound
                 ///< answer from a genuinely-empty, readable keychain
    OpenFailed,  ///< SecKeychainOpen/SecKeychainGetStatus or a CoreFoundation
                 ///< allocation failed outright
    TimedOut,    ///< the read did not ARRIVE within the budget; a detached
                 ///< thread may still be running against the keychain
    Rejected,    ///< this image's outstanding-call ceiling refused the call;
                 ///< the read was NEVER started
};

struct KeychainReadResult {
    KeychainReadStatus status = KeychainReadStatus::OpenFailed;
    std::vector<std::vector<unsigned char>> certs_der;
    std::string detail;

    bool ok() const {
        return status == KeychainReadStatus::Completed || status == KeychainReadStatus::Truncated;
    }
};

/// The raw read, exposed so tests can inject one that fails, times out, or
/// never returns at all.
using KeychainReadFn = std::function<KeychainReadResult(const std::string& keychain_path)>;

/// == kSecReadPermStatus (SecKeychainGetStatus's readable-permission bit).
/// Named locally rather than pulled from Security.h so the pure helpers
/// below compile on every platform, including where Security.h does not
/// exist; the .cpp asserts the two stay equal under the Apple guard.
inline constexpr std::uint32_t kKeychainReadPermBit = 2;

/// PURE -- no syscall, no state -- so the readability check is unit-testable
/// without a real keychain to provoke it.
inline bool keychain_status_readable(std::uint32_t bits) {
    return (bits & kKeychainReadPermBit) != 0;
}

/// #2318a: SecItemCopyMatching's errSecItemNotFound is ambiguous on its own
/// -- it is the answer for both a genuinely empty keychain AND one this
/// process cannot read. The keychain's own status bits are what disambiguate
/// it; they are consulted ONLY for this ambiguous empty-query answer, never
/// for a populated read.
inline KeychainReadStatus classify_empty_query(bool readable) {
    return readable ? KeychainReadStatus::Completed : KeychainReadStatus::NotReadable;
}

/// Fold a read's item count against the conversion cap into a status:
/// Completed iff every found item is within the cap AND converted; Truncated
/// if the cap was exceeded or any item failed to convert.
inline KeychainReadStatus fold_read_cap(std::size_t found, std::size_t converted, std::size_t cap) {
    return (found <= cap && converted == found) ? KeychainReadStatus::Completed
                                                 : KeychainReadStatus::Truncated;
}

namespace detail {

/// Status-mapping core of read_keychain_bounded / _for_test. Header-only so a
/// unit test can instantiate it IN ITS OWN IMAGE and saturate the ceiling that
/// instantiation consults (see "THE OUTSTANDING-CALL CEILING IS PER IMAGE").
/// Production instantiates it in keychain_read.cpp with a TU-local lambda, so
/// every byte the detached thread runs is still agent-core text.
///
/// DO NOT call this template from a plugin .cpp. Being header-only, it would
/// compile Fn's call and the detached-thread machinery around it directly
/// into the plugin's own .dylib -- reintroducing, for whatever Fn a plugin
/// author supplied, the exact dlclose()-during-a-wedged-call hazard this
/// whole seam exists to keep out of plugin code (see the module banner
/// above). A plugin wanting a keychain read calls the exported
/// read_keychain_bounded / read_keychain_bounded_for_test below instead,
/// which stay resident in agent-core no matter who links against them.
template <typename Fn>
KeychainReadResult bounded_keychain_call(std::chrono::milliseconds timeout, Fn fn) {
    KeychainReadResult timed_out;
    timed_out.status = KeychainReadStatus::TimedOut;
    if (timeout <= std::chrono::milliseconds::zero())
        return timed_out; // budget already spent -- don't start what we can't wait for

    auto r = yuzu::shared::bounded_call_ex(timeout, std::move(fn));
    switch (r.status) {
    case yuzu::shared::BoundedCallStatus::Completed:
        return *r.value;
    case yuzu::shared::BoundedCallStatus::TimedOut:
        return timed_out;
    case yuzu::shared::BoundedCallStatus::Rejected:
        break;
    }
    KeychainReadResult rejected;
    rejected.status = KeychainReadStatus::Rejected;
    return rejected;
}

} // namespace detail

/// Declared here; DEFINED OUT-OF-LINE in keychain_read.cpp so the body --
/// and in particular the detached thread detail::bounded_keychain_call's
/// TU-local lambda runs on -- compiles only into the pinned agent-core
/// image, never into a dlclose()-able plugin. Same reason passwd_lookup.cpp
/// keeps its body out of line (passwd_lookup.hpp:107-114).
///
/// The real SecItemCopyMatching-backed read. Synchronous and potentially
/// blocking -- call it through read_keychain_bounded() rather than directly.
YUZU_EXPORT KeychainReadResult secitem_keychain_read(const std::string& keychain_path);

/**
 * Read `keychain_path`'s certificates, giving up after `timeout`.
 *
 * On timeout the underlying read is ABANDONED, not cancelled (there is no
 * portable way to cancel a SecItemCopyMatching call) -- it finishes on its
 * own detached thread and its result is discarded. See passwd_lookup.hpp:
 * 116-137 for the full argument, including the per-image outstanding-call
 * ceiling (see above) this shares with every other bounded_call_ex consumer
 * in the same image.
 */
YUZU_EXPORT KeychainReadResult read_keychain_bounded(const std::string& keychain_path,
                                                     std::chrono::milliseconds timeout);

/// Injectable variant, FOR TESTS ONLY. NOTE THE MISSING DEFAULT ARGUMENT,
/// which is load-bearing rather than stylistic -- see passwd_lookup.hpp:
/// 143-168 for the full argument. Production callers must use the
/// two-argument overload.
YUZU_EXPORT KeychainReadResult read_keychain_bounded_for_test(const std::string& keychain_path,
                                                               std::chrono::milliseconds timeout,
                                                               const KeychainReadFn& read);

// =====================================================================================================
// The reads of the certificates plugin's `discover` action (ADR-3010): a keychain page, the keychain
// search list and the trust settings of a domain. They are NOT built on read_keychain_bounded or
// bounded_call_ex: each is one exported function on detail::bounded_single_flight with a slot and a
// deadline of its own (ADR-3008 D1, D2), through the shell bounded_run.hpp provides, so at most one
// worker of each is ever abandoned and none takes a slot of the shared bounded_call ceiling. The worker owns
// every CoreFoundation object; the caller gets copies. Every field of a result but `status` is meaningful
// only when status == Completed. The reads above, their driver and their 2000 cap are not touched.
// =====================================================================================================

inline constexpr std::chrono::milliseconds kKeychainPageDeadline{15000};
inline constexpr std::chrono::milliseconds kKeychainListDeadline{5000};
inline constexpr std::chrono::milliseconds kTrustSettingsDeadline{15000};

/// The most certificates one page read looks at in a keychain or a trust domain; past it the read says so.
inline constexpr std::size_t kMaxKeychainPageCerts = 20000;
/// The most bytes one text read from a keychain has inline in its row (kMaxPropBytes of the row layer); a longer text is
/// a long property (keychain_text_kept), kept whole while the long texts of one certificate stay within
/// kMaxKeychainPiecedPropBytes.
inline constexpr std::size_t kMaxTrustConstraintBytes = 64u * 1024;
/// The most the long texts (each over kMaxTrustConstraintBytes) of one certificate hold in total: the row layer's
/// kMaxPiecedPropBytes, pinned by certificates_discover.hpp. A single text over it is refused whole with its length; a
/// trust-constraint text is cut at it.
inline constexpr std::size_t kMaxKeychainPiecedPropBytes = 4u * 1024 * 1024;

/// Whether a text of `len` bytes is kept, when the long texts of the certificate already kept hold `long_kept` bytes: one
/// of at most kMaxTrustConstraintBytes always; a longer one while it fits kMaxKeychainPiecedPropBytes with them. The row
/// layer's prop_fit states the same rule, pinned by certificates_discover.hpp. Pure.
[[nodiscard]] constexpr bool keychain_text_kept(std::uint64_t len, std::uint64_t long_kept) noexcept {
    return len <= kMaxTrustConstraintBytes ||
           (long_kept <= kMaxKeychainPiecedPropBytes && len <= kMaxKeychainPiecedPropBytes - long_kept);
}
/// The most keychains the search-list read names.
inline constexpr std::size_t kMaxKeychainListPaths = 64;
/// An object over this many bytes is returned as one window of it, or with its id and length and no bytes when it is also
/// over kMaxKeychainPiecedBytes (kMaxObjectBytes).
inline constexpr std::size_t kMaxKeychainObjectBytes = 4u * 1024 * 1024;
/// The most one certificate delivered in pieces is, and the bytes of one piece (85 rows of 48 KiB): the row layer's
/// kMaxPiecedObjectBytes and kPieceBytes, pinned by certificates_discover.hpp.
inline constexpr std::size_t kMaxKeychainPiecedBytes = 16u * 1024 * 1024;
inline constexpr std::size_t kKeychainPieceBytes = 85u * 48 * 1024;

/// The bytes of an object of `size` that one item carries, and where they start: the whole object up to
/// kMaxKeychainObjectBytes; over it and up to kMaxKeychainPiecedBytes the piece of kKeychainPieceBytes at `asked`, or at 0
/// when `asked` is not the start of a piece inside the object; none past kMaxKeychainPiecedBytes. Pure.
struct KeychainWindow {
    std::size_t offset = 0;
    std::size_t length = 0;
};
[[nodiscard]] constexpr KeychainWindow keychain_window(std::size_t size, std::size_t asked) noexcept {
    if (size <= kMaxKeychainObjectBytes)
        return {0, size};
    if (size > kMaxKeychainPiecedBytes)
        return {0, 0};
    const std::size_t at = asked < size && asked % kKeychainPieceBytes == 0 ? asked : 0;
    return {at, (std::min)(kKeychainPieceBytes, size - at)};
}

/// Whether a private key with the certificate's public key hash is in the keychain, read from attributes
/// only: the key itself is never read.
enum class KeychainKeyAssociation { present, none, unknown };

struct KeychainItem {
    std::string id;                     ///< SHA-256 of the DER, 64 lowercase hex digits
    std::vector<unsigned char> der;     ///< the DER, or the window of it at piece_offset; empty when over_object_bound
    std::uint64_t der_len = 0;          ///< the whole DER's length
    std::uint64_t piece_offset = 0;     ///< where `der` starts: 0, or the start of a piece of an object over kMaxKeychainObjectBytes
    bool over_object_bound = false;     ///< der_len is over kMaxKeychainPiecedBytes: not copied
    std::uint32_t dup_index = 0;        ///< among items of the same id in the keychain, in result order
    std::string label;                  ///< kSecAttrLabel, UTF-8; empty when over_bound
    std::uint64_t label_length = 0;     ///< the label's length in UTF-8 octets (0: no label)
    bool label_over_bound = false;      ///< the label was over kMaxKeychainPiecedPropBytes: refused whole, its length kept, no value
    std::optional<std::int64_t> created;  ///< kSecAttrCreationDate, Unix seconds
    std::optional<std::int64_t> modified; ///< kSecAttrModificationDate, Unix seconds
    KeychainKeyAssociation key_association = KeychainKeyAssociation::unknown;
};

struct KeychainPage {
    BoundedStatus status = BoundedStatus::Rejected;
    /// How the keychain itself answered when the call completed: Completed (readable, items follow),
    /// NotReadable, or OpenFailed. Truncated is not used: see `capped`.
    KeychainReadStatus keychain = KeychainReadStatus::OpenFailed;
    std::string detail;
    bool more = false;   ///< certificates remain above this page
    bool capped = false; ///< the keychain holds more than kMaxKeychainPageCerts; the rest were not looked at
    bool changed = false; ///< a certificate the plan chose could not be copied again: it is left out of `items`
    std::vector<KeychainItem> items; ///< in id order, a run of identical ids in dup_index order
};

struct KeychainList {
    BoundedStatus status = BoundedStatus::Rejected;
    std::int32_t os_status = 0;   ///< a failed domain read
    bool truncated = false;       ///< stopped at kMaxKeychainListPaths
    std::vector<std::string> paths; ///< the system and common domains' keychains, each once, in order
};

enum class TrustDomain { System, Admin };

[[nodiscard]] constexpr const char* trust_domain_name(TrustDomain d) noexcept {
    return d == TrustDomain::System ? "system" : "admin";
}

struct TrustSettingsItem {
    std::string id;
    std::vector<unsigned char> der;     ///< the DER, or the window of it at piece_offset; empty when over_object_bound
    std::uint64_t der_len = 0;
    std::uint64_t piece_offset = 0;
    bool over_object_bound = false;
    std::uint32_t dup_index = 0;
    /// One canonical `key=value;...` text per constraint dictionary; an empty settings array is the single
    /// text `trusted_for_all`.
    std::vector<std::string> constraints;
    bool settings_unreadable = false; ///< the settings of this certificate could not be copied
    bool constraint_over_bound = false; ///< a constraint text was cut or left out past kMaxKeychainPiecedPropBytes
};

struct TrustSettingsRead {
    BoundedStatus status = BoundedStatus::Rejected;
    std::int32_t os_status = 0;  ///< a failed read of the domain's certificates (not "no trust settings")
    std::string detail;
    bool more = false;
    bool capped = false;
    bool changed = false; ///< a certificate the plan chose could not be copied again: it is left out of `items`
    std::vector<TrustSettingsItem> items;
};

/// One page of `keychain_path`'s certificates (attributes included) with ids above `floor_id` (empty: from
/// the start), at most `max_items` and, past the first, about `max_bytes` of certificate windows and labels (the one page
/// rule, cert_page_budget.hpp: whole runs of one id, the copies at most `max_bytes` (or the first item when it alone is
/// more) and one place beyond it, a label never cut to fit). `max_items` of 0 reads one.
/// `piece_id` and `piece_offset` name the window of a certificate over kMaxKeychainObjectBytes that the caller goes on
/// from: the window at `piece_offset` is copied only for a certificate whose RECOMPUTED id is `piece_id`, and the window at
/// offset 0 for any other (empty and 0: none). Off macOS, or without the Security framework: Completed with keychain
/// OpenFailed.
YUZU_EXPORT KeychainPage read_keychain_page_bounded(const std::string& keychain_path, const std::string& floor_id,
                                                    std::size_t max_items, std::size_t max_bytes,
                                                    const std::string& piece_id, std::size_t piece_offset,
                                                    std::chrono::milliseconds deadline);

/// The keychains of the system and common search-list domains.
YUZU_EXPORT KeychainList read_keychain_search_list_bounded(std::chrono::milliseconds deadline);

/// One page of the certificates that carry trust settings in `domain`, each with its constraints: at most
/// `max_items` and, past the first, about `max_bytes` of certificate windows and constraint texts (the same page rule as
/// the keychain page, and the same `piece_id` and `piece_offset`).
YUZU_EXPORT TrustSettingsRead read_trust_settings_page_bounded(TrustDomain domain, const std::string& floor_id,
                                                               std::size_t max_items, std::size_t max_bytes,
                                                               const std::string& piece_id, std::size_t piece_offset,
                                                               std::chrono::milliseconds deadline);

/// Test seams: same driver and process-wide slot of the read, injected reader. The reader must own
/// everything it touches. No default arguments (see above).
YUZU_EXPORT KeychainPage read_keychain_page_bounded_for_test(std::chrono::milliseconds deadline,
                                                             const std::function<KeychainPage()>& reader);
YUZU_EXPORT KeychainList read_keychain_search_list_bounded_for_test(std::chrono::milliseconds deadline,
                                                                    const std::function<KeychainList()>& reader);
YUZU_EXPORT TrustSettingsRead read_trust_settings_page_bounded_for_test(
    std::chrono::milliseconds deadline, const std::function<TrustSettingsRead()>& reader);

namespace detail {

/// One certificate as the page plan sees it: its id, its DER length and where it sits in the result.
struct PageCandidate {
    std::string id;
    std::uint64_t der_len = 0;
    std::size_t index = 0;
};

/// The page of a snapshot: the indexes (into the candidates' `index`) of the certificates above `floor_id`
/// in id order, whole runs of equal ids only, at most `max_items` of them and, past the first run, about
/// `max_bytes`. `dup[i]` is the position of selected[i] in its run. `more` is set when a candidate above the
/// floor was left for the next page. A run longer than `max_items`, or of several certificates whose windows alone are
/// over `max_bytes` (the one page rule, cert_page_budget.hpp), yields an empty page with `more` set (the caller reports
/// duplicate_run_over_page). A run is counted by the bytes its items carry as windows: the whole of a certificate up to
/// kMaxKeychainObjectBytes, the window of one over it at `piece_offset` for the id `piece_id` and at 0 for any other; the
/// copy adds the values (PageTally). Pure.
struct PagePlan {
    std::vector<std::size_t> selected;
    std::vector<std::uint32_t> dup;
    bool more = false;
};

[[nodiscard]] inline PagePlan plan_page(std::vector<PageCandidate> candidates, const std::string& floor_id,
                                        std::size_t max_items, std::size_t max_bytes, const std::string& piece_id,
                                        std::size_t piece_offset) {
    PagePlan plan;
    if (max_items == 0)
        max_items = 1;
    std::ranges::sort(candidates, [](const PageCandidate& a, const PageCandidate& b) {
        return a.id != b.id ? a.id < b.id : a.index < b.index;
    });
    std::size_t at = 0;
    while (at < candidates.size() && candidates[at].id <= floor_id)
        ++at;
    PageHold planned;
    while (at < candidates.size()) {
        std::size_t end = at, run_bytes = 0;
        const std::size_t window_asked = candidates[at].id == piece_id ? piece_offset : 0;
        while (end < candidates.size() && candidates[end].id == candidates[at].id) {
            run_bytes += keychain_window(static_cast<std::size_t>(candidates[end].der_len), window_asked).length;
            ++end;
        }
        const std::size_t run = end - at;
        if (plan.selected.size() + run > max_items || !page_run_held(planned, run, run_bytes, max_bytes)) {
            plan.more = true;
            break;
        }
        for (std::size_t k = at; k < end; ++k) {
            plan.selected.push_back(candidates[k].index);
            plan.dup.push_back(static_cast<std::uint32_t>(k - at));
        }
        planned.items += run;
        planned.bytes += run_bytes;
        at = end;
    }
    return plan;
}

/// The tally of a page copied in id order, one item at a time: the runs it holds and the run being copied. The plan chose
/// the page by the windows alone; the copy adds every value an item carries (a label, a constraint text), so the page is
/// charged what it holds by the same rule (page_run_held). `add` says whether the page still holds the open run: when it
/// does not, the caller drops the run's items (from `run_from`) and ends the page with `more` set. A run only grows, so a
/// run not held after an item is not held after the next. Pure.
class PageTally {
public:
    explicit PageTally(std::uint64_t budget) noexcept : budget_(budget) {}

    /// The next certificate's run begins: the open run is held. `items_so_far` is the page's item count, where the run starts.
    void next_run(std::size_t items_so_far) noexcept {
        held_.items += run_items_;
        held_.bytes += run_bytes_;
        run_items_ = 0;
        run_bytes_ = 0;
        run_from_ = items_so_far;
    }

    /// One more item of `bytes` in the open run; whether the page holds the run as it is.
    [[nodiscard]] bool add(std::uint64_t bytes) noexcept {
        ++run_items_;
        run_bytes_ += bytes;
        return page_run_held(held_, run_items_, run_bytes_, budget_);
    }

    /// Where the open run starts among the page's items.
    [[nodiscard]] std::size_t run_from() const noexcept { return run_from_; }

private:
    std::uint64_t budget_;
    PageHold held_;
    std::size_t run_items_ = 0;
    std::uint64_t run_bytes_ = 0;
    std::size_t run_from_ = 0;
};

/// The bytes a keychain item charges its page: its window and its label. Pure.
[[nodiscard]] inline std::uint64_t keychain_item_bytes(const KeychainItem& item) noexcept {
    return item.der.size() + item.label.size();
}

/// The bytes a trust-settings item charges its page: its window and every constraint text. Pure.
[[nodiscard]] inline std::uint64_t trust_item_bytes(const TrustSettingsItem& item) noexcept {
    std::uint64_t n = item.der.size();
    for (const std::string& text : item.constraints)
        n += text.size();
    return n;
}

/// A selected certificate's second copy of its DER, filled into its item (KeychainItem or TrustSettingsItem). `bytes` is
/// nullopt when the copy failed or answered nothing: the item is left untouched and the answer is false, because the plan
/// chose the certificate under an id these bytes do not carry, and the caller leaves the item out and reports its page
/// changed. `id` is the SHA-256 of `bytes` as 64 lowercase hex digits. A certificate over kMaxKeychainObjectBytes is copied
/// as one window (keychain_window): the one at `piece_offset` when `id` is `piece_id`, the one at 0 for any other id. One
/// over kMaxKeychainPiecedBytes is measured and named, never copied. Pure.
template <class Item>
[[nodiscard]] bool take_certificate_copy(Item& item, const std::optional<std::span<const unsigned char>>& bytes,
                                         std::string id, std::uint32_t dup_index, const std::string& piece_id,
                                         std::size_t piece_offset) {
    if (!bytes)
        return false;
    const KeychainWindow window = keychain_window(bytes->size(), id == piece_id ? piece_offset : 0);
    item.id = std::move(id);
    item.der_len = bytes->size();
    item.dup_index = dup_index;
    item.piece_offset = window.offset;
    if (bytes->size() > kMaxKeychainPiecedBytes)
        item.over_object_bound = true;
    else
        item.der.assign(bytes->begin() + static_cast<std::ptrdiff_t>(window.offset),
                        bytes->begin() + static_cast<std::ptrdiff_t>(window.offset + window.length));
    return true;
}

/// A trust-constraint value with the three separators escaped (`%`, `;`, `=`), so one `key=value;...` text
/// reads back unambiguously.
[[nodiscard]] inline std::string escape_trust_value(const std::string& v) {
    std::string out;
    for (const char c : v) {
        if (c == '%')
            out += "%25";
        else if (c == ';')
            out += "%3B";
        else if (c == '=')
            out += "%3D";
        else
            out += c;
    }
    return out;
}

/// Whether a text of `count` code units or bytes fits the field bound. A UTF-16 unit is at least one UTF-8 byte, so a
/// string longer than the bound in units is over it in bytes: the length is judged before any buffer is built. Pure.
[[nodiscard]] constexpr bool fits_field_bound(std::uint64_t count) noexcept {
    return count <= kMaxKeychainPiecedPropBytes;
}

/// A text read from a CoreFoundation string: not a string at all, the whole UTF-8 text, or a text over the field bound,
/// which is refused whole and keeps only its length in UTF-8 octets.
struct FieldText {
    enum class State { absent, whole, over_bound } state = State::absent;
    std::string text;           ///< the text, when whole
    std::uint64_t length = 0;   ///< its UTF-8 length, when whole or over the bound
};

/// A policy string or a policy OID of one trust constraint, added to the constraint's `key=value` pairs when it is whole
/// and non-empty; true when it was over the field bound, which makes the constraint cut. A policy too long to keep must
/// never read as a constraint with no policy. Pure.
[[nodiscard]] inline bool add_constraint_text(std::vector<std::pair<std::string, std::string>>& kv, std::string key,
                                              FieldText text) {
    if (text.state == FieldText::State::whole && !text.text.empty())
        kv.emplace_back(std::move(key), std::move(text.text));
    return text.state == FieldText::State::over_bound;
}

/// What the list of private keys answered: it could not be read, it was read and cut at the page bound, or it was read
/// whole.
enum class KeyListAnswer { failed, cut, whole };

/// The association of a certificate with a private key, from what the key list answered. A public key hash the list
/// holds is `present`. One it does not hold is `none` only when the list was read whole: a failed or a cut list says
/// nothing about the keys it did not reach, so the answer is `unknown`, never `none`. A certificate with no public key
/// hash cannot be matched and is `unknown`. Pure.
[[nodiscard]] constexpr KeychainKeyAssociation key_association_of(KeyListAnswer list, bool hash_known,
                                                                  bool hash_held) noexcept {
    if (!hash_known)
        return KeychainKeyAssociation::unknown;
    if (hash_held)
        return KeychainKeyAssociation::present;
    return list == KeyListAnswer::whole ? KeychainKeyAssociation::none : KeychainKeyAssociation::unknown;
}

/// A list the OS answered with `found` entries after being asked for `cap + 1`: the entries a reader uses (never more than
/// `cap`) and whether the list held more than `cap`. An entry past `cap` is never looked at, and the cut is told to the
/// caller, who never reads a cut list as a whole one. Pure.
struct ListCut {
    std::size_t used = 0;
    bool cut = false;
};

[[nodiscard]] constexpr ListCut cut_list(std::size_t found, std::size_t cap) noexcept {
    return found > cap ? ListCut{cap, true} : ListCut{found, false};
}

/// One constraint dictionary as canonical text: its keys in alphabetical order, `key=value` joined by `;`,
/// at most kMaxKeychainPiecedPropBytes (cut at a pair boundary; `cut` says so). A pair is charged its own bytes and the
/// `;` before it, which the first pair has none of: a text of exactly the ceiling is whole.
[[nodiscard]] inline std::string flatten_trust_constraint(std::vector<std::pair<std::string, std::string>> kv,
                                                          bool* cut = nullptr) {
    std::ranges::sort(kv, [](const auto& a, const auto& b) { return a.first < b.first; });
    std::string out;
    for (const auto& [k, v] : kv) {
        const std::string pair = k + "=" + escape_trust_value(v);
        if (out.size() + pair.size() + (out.empty() ? 0 : 1) > kMaxKeychainPiecedPropBytes) {
            if (cut)
                *cut = true;
            break;
        }
        if (!out.empty())
            out += ';';
        out += pair;
    }
    return out;
}

/// The constraint texts of one certificate's settings array: one per dictionary, an empty array is
/// `trusted_for_all`. A text over kMaxTrustConstraintBytes is kept while the long texts kept hold at most
/// kMaxKeychainPiecedPropBytes (keychain_text_kept); one that does not fit is left out and `cut` says so.
[[nodiscard]] inline std::vector<std::string>
flatten_trust_settings(const std::vector<std::vector<std::pair<std::string, std::string>>>& dictionaries,
                       bool* cut = nullptr) {
    if (dictionaries.empty())
        return {"trusted_for_all"};
    std::vector<std::string> out;
    std::uint64_t long_kept = 0;
    for (const auto& d : dictionaries) {
        std::string text = flatten_trust_constraint(d, cut);
        if (!keychain_text_kept(text.size(), long_kept)) {
            if (cut)
                *cut = true;
            continue;
        }
        if (text.size() > kMaxTrustConstraintBytes)
            long_kept += text.size();
        out.push_back(std::move(text));
    }
    return out;
}

} // namespace detail

} // namespace yuzu::agent
