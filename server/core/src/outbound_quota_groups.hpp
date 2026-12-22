#pragma once

/// @file outbound_quota_groups.hpp
/// The quota groups of the outbound sender (PR 2.1): one in-memory object that keeps, per quota
/// group, until when the whole group is held after a vendor's throttle answer, and, for a pack that
/// declares budget headers, a budget per bucket (a group, or a group and one definition) learned
/// from the answers. It reduces load on a vendor; it is not a safety control. The database state
/// is the truth for what was sent. The state here is lost on a restart or a change of leader,
/// which only means the first answers learn each window again and one more send may meet a
/// throttle answer.
///
/// A group key is `ConnectionSpec::quota_group`, or `c:<connection id>` for a connection that
/// states none (a colon is not in an identifier, so the two never collide).
///
/// Admission. `admit` answers one of: go (a QuotaTicket is returned), or wait with a reason.
///   - GroupHeld: a throttle answer holds the group. The hold only ever extends and is held at
///     kRetryAfterHorizonCap. It applies to every scope of the group.
///   - Learning: the bucket has learned nothing yet (or its window just ended), so one send at a
///     time goes until its answer is read. Wait 1 second.
///   - BudgetExhausted: the learned window has no send left. Wait until the window ends, at least
///     1 second. A window is held at kRetryAfterHorizonCap from its answer, however far the
///     vendor's reset is.
/// A call with `budgeted` false (a pack that declares no budget headers) draws on the group hold
/// only and makes no bucket.
///
/// A QuotaTicket stands for one admitted send. It is move-only. Reserved (admitted, not yet sent):
/// the destructor gives the unit back. Sent (mark_sent, just before the transport call): the unit
/// is not given back; a ticket that is destroyed unobserved is an ambiguous send. Observed: done.
/// The engine must outlive its tickets.
///
/// observe(ticket, reading, reached_vendor, now), after the send, for an answer or a send that
/// never left:
///   - reached_vendor false: the send never reached the vendor; the unit is given back and the
///     reading is not applied.
///   - reached_vendor true: an answer was read. No reading (nullopt), or a reading with no field at
///     all, means the answer carried no budget header: the bucket is unlimited. A reading with a
///     count (limit or remaining) and a reset sets the budget. Anything in between (a field read
///     but no usable budget) is ignored.
///   - An answer older (by admission order) than the last one applied is not applied, and neither
///     is an answer from a window that has ended.
/// A send that may have reached the vendor but was not answered (an ambiguous send) is not
/// observed: its Sent ticket is destroyed. Its unit stays counted against the window until a newer
/// answer covers it, and the bucket learns nothing from it.
///
/// Pure of I/O and of any clock: `now` is passed in. Thread-safe: one mutex, held only for map
/// lookups and integer updates, never across a call out. Bounded: at most kMaxGroups held groups
/// and kMaxBuckets buckets are tracked; when a table is full of live entries a key not yet tracked
/// is not tracked (its sends are not held or budgeted).

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "outbound_retry_after.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::outbound {

struct ConnectionSpec;

/// Why an admission waits. `kCount` is the number of values, not a value.
enum class QuotaWhy : std::uint8_t { None, GroupHeld, BudgetExhausted, Learning, kCount };

/// The `reason` label of quota_deferred_total for a waiting admission; "-" for None.
[[nodiscard]] std::string_view quota_why_name(QuotaWhy why) noexcept;

class OutboundQuotaGroups;

/// One admitted send. Move-only; see the file comment for its states.
class QuotaTicket {
public:
    enum class State : std::uint8_t { Empty, Reserved, Sent, Observed };

    QuotaTicket() noexcept = default;
    QuotaTicket(QuotaTicket&& other) noexcept;
    QuotaTicket& operator=(QuotaTicket&& other) noexcept;
    QuotaTicket(const QuotaTicket&) = delete;
    QuotaTicket& operator=(const QuotaTicket&) = delete;
    ~QuotaTicket();

    [[nodiscard]] State state() const noexcept { return state_; }

private:
    friend class OutboundQuotaGroups;
    void release() noexcept;

    OutboundQuotaGroups* owner_ = nullptr;
    State state_ = State::Empty;
    std::string group_;
    std::string scope_;
    std::uint64_t seq_ = 0;        ///< admission order, engine wide
    std::uint64_t generation_ = 0; ///< the window of the bucket it was admitted in
};

/// The answer of admit. `wait` is zero and `why` None when the send may go.
struct QuotaAdmission {
    std::chrono::milliseconds wait{0};
    QuotaWhy why = QuotaWhy::None;
    QuotaTicket ticket;
    [[nodiscard]] bool admitted() const noexcept { return why == QuotaWhy::None; }
};

class OutboundQuotaGroups {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr std::size_t kMaxGroups = 1024;
    static constexpr std::size_t kMaxBuckets = 4096;
    /// The names of the quota counters. The sender counts them; none carries a group, connection,
    /// pack or definition label. `seed_metrics` creates every series.
    static constexpr const char* kDeferredMetric = "yuzu_server_outbound_quota_deferred_total";
    static constexpr const char* kObservationsMetric =
        "yuzu_server_outbound_quota_observations_total";
    static constexpr const char* kGroupHoldsMetric = "yuzu_server_outbound_quota_group_holds_total";

    OutboundQuotaGroups() = default;
    OutboundQuotaGroups(const OutboundQuotaGroups&) = delete;
    OutboundQuotaGroups& operator=(const OutboundQuotaGroups&) = delete;

    /// May one send go, from `now`? `scope` picks the bucket inside the group: the definition id
    /// for a pack whose budget is per definition, the empty text for one budget per group, or the
    /// text a later caller chooses for itself. `budgeted` is whether the pack declared budget
    /// headers.
    [[nodiscard]] QuotaAdmission admit(std::string_view group, std::string_view scope,
                                       bool budgeted, Clock::time_point now);
    /// The send starts now. From here the ticket's destructor does not give the unit back.
    void mark_sent(QuotaTicket& ticket);
    /// The send is over; apply what was read (see the file comment). Ends the ticket.
    void observe(QuotaTicket& ticket, const std::optional<BudgetReading>& reading,
                 bool reached_vendor, Clock::time_point now);
    /// Hold the whole group for `duration` from `now`. A hold only ever extends: a shorter one than
    /// the one in force changes nothing. A duration over kRetryAfterHorizonCap is held at it.
    void hold_group(std::string_view group, std::chrono::seconds duration, Clock::time_point now);

    /// Is the group held by a throttle answer at `now`? The same test `admit` makes first.
    [[nodiscard]] bool held(std::string_view group, Clock::time_point now) const;

    /// Groups held plus buckets tracked now (for tests and the bounds).
    [[nodiscard]] std::size_t tracked() const;

    /// Describes the three counters and creates every series the sender counts, so each is
    /// exported at 0.
    static void seed_metrics(yuzu::MetricsRegistry& metrics);

private:
    friend class QuotaTicket;

    enum class BucketState : std::uint8_t { Unknown, Unlimited, Budgeted };
    enum class Reading : std::uint8_t { Budget, None, Unreadable };
    struct Bucket {
        BucketState state = BucketState::Unknown;
        Clock::time_point reset_at{};   ///< Budgeted: the end of the learned window
        std::int64_t avail = 0;         ///< Budgeted: sends still allowed in the window
        std::int64_t sent = 0;          ///< Budgeted: admissions in the window, net of refunds
        std::int64_t kept = 0;          ///< ambiguous sends no applied answer covers yet
        std::uint64_t kept_max_seq = 0; ///< the newest of them
        std::uint32_t outstanding = 0;  ///< tickets admitted and not yet finished
        std::uint64_t applied_seq = 0;  ///< the admission order of the last answer applied
        std::uint64_t generation = 0;   ///< names the window; a new one when it ends
    };
    using Key = std::pair<std::string, std::string>;

    static Reading classify(const BudgetReading& reading);
    void decide_locked(QuotaAdmission& out, std::string_view group, std::string_view scope,
                       bool budgeted, Clock::time_point now);
    bool bucket_room_locked(Clock::time_point now);
    bool group_room_locked(Clock::time_point now);
    void new_window_locked(Bucket& bucket);
    /// A ticket leaves the bucket: it gives its unit back (`refund`) or is kept as ambiguous.
    void retire_locked(Bucket& bucket, const QuotaTicket& ticket, bool refund, bool keep);
    void apply_locked(Bucket& bucket, const QuotaTicket& ticket,
                      const std::optional<BudgetReading>& reading, bool reached_vendor,
                      Clock::time_point now);
    void abandon(QuotaTicket& ticket);

    mutable std::mutex mutex_;
    std::map<std::string, Clock::time_point, std::less<>> holds_;
    std::map<Key, Bucket> buckets_;
    std::uint64_t seq_ = 0;
    std::uint64_t generations_ = 0;
};

/// The group key of a connection: `spec.quota_group`, or `c:<connection_id>` when it is empty.
[[nodiscard]] std::string quota_group_key(const ConnectionSpec& spec, std::int64_t connection_id);

} // namespace yuzu::server::outbound
