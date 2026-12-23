#include "outbound_quota_groups.hpp"

#include "outbound_connection.hpp"

#include <yuzu/metrics.hpp>

#include <algorithm>
#include <array>
#include <format>

namespace yuzu::server::outbound {

namespace {

constexpr std::chrono::milliseconds kMinWait{1000};
constexpr std::array<std::string_view, 3> kReadingNames{"budget", "none", "unreadable"};

} // namespace

std::string_view quota_why_name(QuotaWhy why) noexcept {
    switch (why) {
    case QuotaWhy::GroupHeld:
        return "group_held";
    case QuotaWhy::BudgetExhausted:
        return "budget_exhausted";
    case QuotaWhy::Learning:
        return "learning";
    case QuotaWhy::None:
    case QuotaWhy::kCount:
        break;
    }
    return "-";
}

std::string quota_group_key(const ConnectionSpec& spec, std::int64_t connection_id) {
    if (!spec.quota_group.empty())
        return spec.quota_group;
    return std::format("c:{}", connection_id);
}

// --- QuotaTicket ---------------------------------------------------------------------------------

QuotaTicket::QuotaTicket(QuotaTicket&& other) noexcept
    : owner_(other.owner_), state_(other.state_), group_(std::move(other.group_)),
      scope_(std::move(other.scope_)), seq_(other.seq_), generation_(other.generation_) {
    other.owner_ = nullptr;
    other.state_ = State::Empty;
}

QuotaTicket& QuotaTicket::operator=(QuotaTicket&& other) noexcept {
    if (this != &other) {
        release();
        owner_ = other.owner_;
        state_ = other.state_;
        group_ = std::move(other.group_);
        scope_ = std::move(other.scope_);
        seq_ = other.seq_;
        generation_ = other.generation_;
        other.owner_ = nullptr;
        other.state_ = State::Empty;
    }
    return *this;
}

QuotaTicket::~QuotaTicket() {
    release();
}

void QuotaTicket::release() noexcept {
    if (owner_ != nullptr && (state_ == State::Reserved || state_ == State::Sent))
        owner_->abandon(*this);
    owner_ = nullptr;
    state_ = State::Empty;
}

// --- OutboundQuotaGroups -------------------------------------------------------------------------

QuotaAdmission OutboundQuotaGroups::admit(std::string_view group, std::string_view scope,
                                          bool budgeted, Clock::time_point now) {
    QuotaAdmission out;
    {
        const std::lock_guard<std::mutex> lock{mutex_};
        decide_locked(out, group, scope, budgeted, now);
    }
    return out;
}

void OutboundQuotaGroups::decide_locked(QuotaAdmission& out, std::string_view group,
                                        std::string_view scope, bool budgeted,
                                        Clock::time_point now) {
    if (const auto held = holds_.find(group); held != holds_.end()) {
        if (held->second > now) {
            out.why = QuotaWhy::GroupHeld;
            out.wait = std::chrono::ceil<std::chrono::milliseconds>(held->second - now);
            return;
        }
        holds_.erase(held);
    }
    if (!budgeted)
        return;
    auto found = buckets_.find(Key{std::string{group}, std::string{scope}});
    if (found == buckets_.end()) {
        if (!bucket_room_locked(now))
            return; // full of live buckets: this send is not budgeted
        found = buckets_.emplace(Key{std::string{group}, std::string{scope}}, Bucket{}).first;
        found->second.generation = ++generations_;
    }
    Bucket& bucket = found->second;
    if (bucket.state == BucketState::Budgeted && now >= bucket.reset_at)
        new_window_locked(bucket);
    if (bucket.state == BucketState::Unknown && bucket.outstanding > 0) {
        out.why = QuotaWhy::Learning;
        out.wait = kMinWait;
        return;
    }
    if (bucket.state == BucketState::Budgeted) {
        if (bucket.avail < 1) {
            out.why = QuotaWhy::BudgetExhausted;
            out.wait = std::max(
                kMinWait, std::chrono::ceil<std::chrono::milliseconds>(bucket.reset_at - now));
            return;
        }
    }
    // The key copies can throw (allocation), so they are made before the charge: a throw leaves no
    // unit charged (avail, sent and outstanding unchanged) and the ticket empty. After the charge,
    // only steps that cannot throw run, and the ticket becomes live (owner_, state_) last.
    std::string ticket_group = found->first.first;
    std::string ticket_scope = found->first.second;
    if (bucket.state == BucketState::Budgeted) {
        --bucket.avail;
        ++bucket.sent;
    }
    ++bucket.outstanding;
    out.ticket.group_ = std::move(ticket_group);
    out.ticket.scope_ = std::move(ticket_scope);
    out.ticket.seq_ = ++seq_;
    out.ticket.generation_ = bucket.generation;
    out.ticket.owner_ = this;
    out.ticket.state_ = QuotaTicket::State::Reserved;
}

void OutboundQuotaGroups::mark_sent(QuotaTicket& ticket) {
    if (ticket.owner_ == this && ticket.state_ == QuotaTicket::State::Reserved)
        ticket.state_ = QuotaTicket::State::Sent;
}

void OutboundQuotaGroups::observe(QuotaTicket& ticket, const std::optional<BudgetReading>& reading,
                                  bool reached_vendor, Clock::time_point now) {
    if (ticket.owner_ != this || (ticket.state_ != QuotaTicket::State::Reserved &&
                                  ticket.state_ != QuotaTicket::State::Sent))
        return;
    {
        const std::lock_guard<std::mutex> lock{mutex_};
        const auto found = buckets_.find(Key{ticket.group_, ticket.scope_});
        if (found != buckets_.end())
            apply_locked(found->second, ticket, reading, reached_vendor, now);
    }
    ticket.state_ = QuotaTicket::State::Observed;
}

void OutboundQuotaGroups::hold_group(std::string_view group, std::chrono::seconds duration,
                                     Clock::time_point now) {
    if (duration <= std::chrono::seconds{0})
        return;
    duration = std::min(duration, kRetryAfterHorizonCap);
    const std::lock_guard<std::mutex> lock{mutex_};
    auto found = holds_.find(group);
    if (found == holds_.end()) {
        if (!group_room_locked(now))
            return; // not tracked: this group is not held
        found = holds_.emplace(std::string{group}, Clock::time_point{}).first;
    }
    const Clock::time_point until = now + duration;
    if (until > found->second)
        found->second = until;
}

bool OutboundQuotaGroups::held(std::string_view group, Clock::time_point now) const {
    const std::lock_guard<std::mutex> lock{mutex_};
    const auto found = holds_.find(group);
    return found != holds_.end() && found->second > now;
}

std::size_t OutboundQuotaGroups::tracked() const {
    const std::lock_guard<std::mutex> lock{mutex_};
    return holds_.size() + buckets_.size();
}

bool OutboundQuotaGroups::bucket_room_locked(Clock::time_point now) {
    if (buckets_.size() < kMaxBuckets)
        return true;
    std::erase_if(buckets_, [&](const auto& kv) {
        const Bucket& b = kv.second;
        return b.outstanding == 0 && !(b.state == BucketState::Budgeted && now < b.reset_at);
    });
    return buckets_.size() < kMaxBuckets;
}

bool OutboundQuotaGroups::group_room_locked(Clock::time_point now) {
    if (holds_.size() < kMaxGroups)
        return true;
    std::erase_if(holds_, [&](const auto& kv) { return kv.second <= now; });
    return holds_.size() < kMaxGroups;
}

void OutboundQuotaGroups::new_window_locked(Bucket& bucket) {
    bucket.state = BucketState::Unknown;
    bucket.avail = 0;
    bucket.sent = 0;
    bucket.kept = 0;
    bucket.generation = ++generations_;
}

void OutboundQuotaGroups::retire_locked(Bucket& bucket, const QuotaTicket& ticket, bool refund,
                                        bool keep) {
    if (bucket.outstanding > 0)
        --bucket.outstanding;
    if (ticket.generation_ != bucket.generation)
        return; // its window has ended: nothing to give back or to keep
    if (refund && bucket.state == BucketState::Budgeted) {
        ++bucket.avail;
        if (bucket.sent > 0)
            --bucket.sent;
    }
    if (keep) {
        ++bucket.kept;
        bucket.kept_max_seq = std::max(bucket.kept_max_seq, ticket.seq_);
    }
}

// A reading with a count and a reset is a budget; one with no field at all is an answer that
// carried no budget header; anything between is unreadable.
OutboundQuotaGroups::Reading OutboundQuotaGroups::classify(const BudgetReading& r) {
    if ((r.limit || r.remaining) && r.reset_in)
        return Reading::Budget;
    if (!r.limit && !r.remaining && !r.reset_in)
        return Reading::None;
    return Reading::Unreadable;
}

void OutboundQuotaGroups::apply_locked(Bucket& bucket, const QuotaTicket& ticket,
                                       const std::optional<BudgetReading>& reading,
                                       bool reached_vendor, Clock::time_point now) {
    if (!reached_vendor) {
        retire_locked(bucket, ticket, /*refund=*/true, /*keep=*/false);
        return;
    }
    const BudgetReading no_header{};
    const Reading seen = classify(reading ? *reading : no_header);
    retire_locked(bucket, ticket, /*refund=*/false, /*keep=*/false);
    if (ticket.generation_ != bucket.generation || ticket.seq_ <= bucket.applied_seq)
        return; // an older answer, or one of a window that has ended: not applied
    switch (seen) {
    case Reading::None:
        bucket.applied_seq = ticket.seq_;
        bucket.state = BucketState::Unlimited;
        bucket.kept = 0;
        break;
    case Reading::Unreadable:
        break;
    case Reading::Budget: {
        bucket.applied_seq = ticket.seq_;
        const std::int64_t others = bucket.outstanding;
        if (bucket.state != BucketState::Budgeted)
            bucket.sent = others + bucket.kept + 1;
        const bool covered = bucket.kept_max_seq < ticket.seq_;
        const std::int64_t unsettled = others + (covered ? 0 : bucket.kept);
        if (covered)
            bucket.kept = 0;
        bucket.avail = reading->remaining
                           ? std::max<std::int64_t>(0, *reading->remaining - unsettled)
                           : std::max<std::int64_t>(0, *reading->limit - bucket.sent);
        bucket.reset_at = now + std::min(*reading->reset_in, kRetryAfterHorizonCap);
        bucket.state = BucketState::Budgeted;
        break;
    }
    }
}

void OutboundQuotaGroups::abandon(QuotaTicket& ticket) {
    const std::lock_guard<std::mutex> lock{mutex_};
    const auto found = buckets_.find(Key{ticket.group_, ticket.scope_});
    if (found != buckets_.end())
        retire_locked(found->second, ticket,
                      /*refund=*/ticket.state_ == QuotaTicket::State::Reserved,
                      /*keep=*/ticket.state_ == QuotaTicket::State::Sent);
}

void OutboundQuotaGroups::seed_metrics(yuzu::MetricsRegistry& metrics) {
    metrics.describe(kDeferredMetric,
                     "Outbound claims given back unsent by the quota engine, by reason", "counter");
    metrics.describe(kObservationsMetric,
                     "Outbound responses read for a declared budget, by result", "counter");
    metrics.describe(kGroupHoldsMetric,
                     "Outbound throttle answers that called for a quota group hold", "counter");
    for (const auto why : {QuotaWhy::GroupHeld, QuotaWhy::BudgetExhausted, QuotaWhy::Learning})
        metrics.counter(kDeferredMetric, {{"reason", std::string{quota_why_name(why)}}});
    for (const auto name : kReadingNames)
        metrics.counter(kObservationsMetric, {{"result", std::string{name}}});
    metrics.counter(kGroupHoldsMetric);
}

} // namespace yuzu::server::outbound
