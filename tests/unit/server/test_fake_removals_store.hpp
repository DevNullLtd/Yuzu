#pragma once

/// @file test_fake_removals_store.hpp
/// An in-memory stand-in for `DeviceInventoryStore::list_device_removals` (plus the three scalar
/// reads `removals_complete_since`, `removals_watermark` and `database_epoch`), shared by the model, route and MCP
/// tests of the device removals feed. Same keyset semantics as the SQL: `removed_at >= removed_since
/// AND seq > after_seq`, ordered by `seq` ascending, then up to `limit` rows; a `limit` of zero or
/// below, or above `kStoreRowCeiling`, reads the ceiling, as the store does. `degraded` makes every
/// page read fail (nullopt), as a closed store or a query error does. It records every query so a
/// test can assert that a refusal made no read.

#include "device_inventory_types.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace yuzu::server::test {

/// The store's own row ceiling for the removals read (100000 rows).
inline constexpr int kRemovalsStoreRowCeiling = 100000;

struct FakeRemovalsStore {
    std::vector<DeviceRemovalRow> rows; // append order == seq order
    bool degraded = false;
    int reads = 0;
    std::vector<DeviceRemovalQuery> queries;
    /// `removals_complete_since` and `removals_watermark` answers; nullopt = the read failed.
    std::optional<std::int64_t> complete_since{0};
    std::optional<std::int64_t> watermark{1'699'999'700};
    int complete_since_calls = 0;
    int watermark_calls = 0;
    /// The `database_epoch` answer; nullopt = the read failed. A test models a restore by assigning
    /// another token.
    std::optional<std::string> epoch{"e1:0123456789abcdef"};
    int epoch_calls = 0;
    /// Runs inside `read`, after the page rows were computed and before they are returned: lets a
    /// test model a prune that commits (and raises `complete_since`) DURING the page read.
    std::function<void(FakeRemovalsStore&)> during_read;

    /// Appends one tombstone with the next sequence number (as the store's identity column does).
    void add(std::string agent_id, std::int64_t removed_at) {
        rows.push_back({next_seq_++, std::move(agent_id), removed_at});
    }

    std::optional<std::vector<DeviceRemovalRow>> read(const DeviceRemovalQuery& q) {
        ++reads;
        queries.push_back(q);
        if (degraded)
            return std::nullopt;
        struct AfterRead {
            FakeRemovalsStore& s;
            ~AfterRead() {
                if (s.during_read)
                    s.during_read(s);
            }
        } after_read{*this};
        const int eff = q.limit > 0 && q.limit < kRemovalsStoreRowCeiling ? q.limit
                                                                           : kRemovalsStoreRowCeiling;
        std::vector<DeviceRemovalRow> out;
        for (const auto& r : rows) {
            if (r.seq <= q.after_seq || r.removed_at < q.removed_since)
                continue;
            if (static_cast<int>(out.size()) >= eff)
                break;
            out.push_back(r);
        }
        return out;
    }

    /// The provider closures. Capture `this`: the store must outlive the closures' use.
    std::function<std::optional<std::vector<DeviceRemovalRow>>(const DeviceRemovalQuery&)> reader() {
        return [this](const DeviceRemovalQuery& q) { return read(q); };
    }
    std::function<std::optional<std::int64_t>()> complete_since_fn() {
        return [this]() {
            ++complete_since_calls;
            return complete_since;
        };
    }
    std::function<std::optional<std::int64_t>()> watermark_fn() {
        return [this]() {
            ++watermark_calls;
            return watermark;
        };
    }
    std::function<std::optional<std::string>()> epoch_fn() {
        return [this]() {
            ++epoch_calls;
            return epoch;
        };
    }

  private:
    std::int64_t next_seq_ = 1;
};

} // namespace yuzu::server::test
