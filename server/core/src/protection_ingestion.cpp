#include "protection_ingestion.hpp"

#include "agent.pb.h"
#include "protection_store.hpp"
#include "sha256_hex.hpp"
#include "utf8_sanitize.hpp"

#include <yuzu/metrics.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <set>
#include <utility>

namespace yuzu::server {

namespace {

namespace pb = ::yuzu::agent::v1;

constexpr const char* kSource = "protection";
// Report-level source-count cap, defence in depth like the sibling seams.
constexpr int kMaxSources = 64;

constexpr char kUnit = '\x1f';
constexpr char kRecord = '\x1e';

constexpr std::array<std::string_view, 6> kLevels = {"ok",          "constrained", "unsupported",
                                                     "unavailable", "permission_denied",
                                                     "disabled"};
constexpr std::array<std::string_view, 5> kProductStates = {"active", "snoozed", "inactive",
                                                            "installed", "unknown"};
constexpr std::array<std::string_view, 3> kRealtimeStates = {"enabled", "disabled", "unknown"};
constexpr std::array<std::string_view, 6> kEncryptionStates = {
    "encrypted", "suspended", "encrypting", "decrypting", "not_encrypted", "unknown"};
constexpr std::array<std::string_view, 3> kServiceStates = {"running", "stopped", "not_found"};

template <std::size_t N>
bool in(const std::array<std::string_view, N>& vocabulary, std::string_view v) {
    return std::ranges::find(vocabulary, v) != vocabulary.end();
}

bool alnum(char c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

// The same grammars as agents/shared/protection_row_schema.hpp.
bool volume_ok(std::string_view v) {
    if (v.size() == 2 && v[1] == ':' && alnum(v[0]) && !(v[0] >= '0' && v[0] <= '9'))
        return true;
    if (v.empty() || v.size() > kProtectionMaxVolumeBytes || !alnum(v[0]))
        return false;
    return std::ranges::all_of(v, [](char c) { return alnum(c) || c == '.' || c == '_' || c == '-'; });
}

bool method_ok(std::string_view v) {
    if (v == "-")
        return true;
    if (v.empty() || v.size() > kProtectionMaxMethodBytes)
        return false;
    return std::ranges::all_of(
        v, [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'; });
}

bool reason_ok(std::string_view v) {
    if (v.empty() || v.size() > kProtectionMaxReasonBytes)
        return false;
    return std::ranges::all_of(v, [](char c) {
        return alnum(c) || c == '_' || c == '.' || c == ':' || c == '=' || c == ',' || c == '-';
    });
}

bool digits(std::string_view s) {
    return std::ranges::all_of(s, [](char c) { return c >= '0' && c <= '9'; });
}

bool date_ok(std::string_view v) {
    if (v.size() != 10 || v[4] != '-' || v[7] != '-' || !digits(v.substr(0, 4)) ||
        !digits(v.substr(5, 2)) || !digits(v.substr(8, 2)))
        return false;
    int y = 0;
    unsigned m = 0;
    unsigned d = 0;
    std::from_chars(v.data(), v.data() + 4, y);
    std::from_chars(v.data() + 5, v.data() + 7, m);
    std::from_chars(v.data() + 8, v.data() + 10, d);
    using namespace std::chrono;
    return y >= 1970 && year_month_day{year{y}, month{m}, day{d}}.ok();
}

// A product name: scrubbed to valid UTF-8 first (U+FFFD is three bytes, so the scrub can grow the
// field), then cut on a codepoint boundary, then stripped of the framing bytes.
std::string clamp_name(std::string_view raw) {
    std::string f = sanitize_utf8_strict(raw);
    if (f.size() > kProtectionMaxNameBytes) {
        std::size_t end = kProtectionMaxNameBytes;
        while (end > 0 && (static_cast<unsigned char>(f[end]) & 0xC0) == 0x80)
            --end;
        f.resize(end);
    }
    std::erase_if(f, [](char c) { return c == kUnit || c == kRecord || c == '\0'; });
    return f;
}

std::vector<std::string_view> fields_of(std::string_view rec) {
    std::vector<std::string_view> out;
    std::size_t p = 0;
    for (;;) {
        const std::size_t e = rec.find(kUnit, p);
        out.push_back(rec.substr(p, e == std::string_view::npos ? e : e - p));
        if (e == std::string_view::npos)
            return out;
        p = e + 1;
    }
}

} // namespace

std::string protection_raw_hash(std::string_view blob) {
    return sha256_hex(blob).value_or(std::string{});
}

std::expected<ProtectionReport, std::string> parse_protection_blob(std::string_view blob) {
    const auto refuse = [](const char* token) {
        return std::unexpected<std::string>{token};
    };
    if (blob.size() > kProtectionMaxBlobBytes)
        return refuse("blob_cap");

    std::vector<std::string_view> records;
    for (std::size_t p = 0; p < blob.size();) {
        const std::size_t e = blob.find(kRecord, p);
        const std::string_view rec = blob.substr(p, e == std::string_view::npos ? e : e - p);
        if (rec.empty())
            return refuse("empty_record");
        records.push_back(rec);
        if (records.size() > kProtectionMaxRecords)
            return refuse("record_cap");
        if (e == std::string_view::npos)
            break;
        p = e + 1;
    }

    if (records.empty())
        return refuse("bad_cfg");
    const auto cfg = fields_of(records[0]);
    if (cfg.size() != 3 || cfg[0] != "cfg" || cfg[1] != "schema")
        return refuse("bad_cfg");
    if (cfg[2] != std::to_string(kProtectionSchemaVersion))
        return refuse("bad_version");

    ProtectionReport out;
    std::size_t section = 0; // sections whose status record has been read
    std::set<std::string> seen;
    for (std::size_t i = 1; i < records.size(); ++i) {
        const auto f = fields_of(records[i]);
        if (f[0] == "st") {
            if (f.size() != 4)
                return refuse("bad_status");
            if (section >= kProtectionSectionNames.size() || f[1] != kProtectionSectionNames[section])
                return refuse("status_order");
            if (!in(kLevels, f[2]))
                return refuse("bad_level");
            if (!reason_ok(f[3]))
                return refuse("bad_reason");
            out.sections[section] = {std::string(f[2]), f[3] == "-" ? std::string{} : std::string(f[3])};
            ++section;
            seen.clear();
            continue;
        }
        // A row belongs to the section whose status record was read last.
        if (section == 0 || f[0] != kProtectionSectionNames[section - 1])
            return refuse("bad_row");
        if (out.sections[section - 1].level != "ok")
            return refuse("rows_under_non_ok");
        if (section == 1) { // av_product|<name>|<state>
            if (f.size() != 3 || !in(kProductStates, f[2]))
                return refuse("bad_row");
            std::string name = clamp_name(f[1]);
            if (name.empty())
                return refuse("bad_row");
            if (!seen.insert(name).second)
                return refuse("duplicate_row");
            if (out.av_products.size() >= kProtectionMaxAvProducts)
                return refuse("row_cap");
            out.av_products.push_back({std::move(name), std::string(f[2])});
        } else if (section == 2) { // av_status|<realtime>|<date or ->
            if (f.size() != 3 || !in(kRealtimeStates, f[1]) || (f[2] != "-" && !date_ok(f[2])))
                return refuse("bad_row");
            if (out.av_status)
                return refuse("duplicate_row");
            out.av_status = ProtectionAvStatus{std::string(f[1]),
                                               f[2] == "-" ? std::string{} : std::string(f[2])};
        } else if (section == 3) { // encryption|<volume>|<state>|<method>
            if (f.size() != 4 || !volume_ok(f[1]) || !in(kEncryptionStates, f[2]) || !method_ok(f[3]))
                return refuse("bad_row");
            if (!seen.insert(std::string(f[1])).second)
                return refuse("duplicate_row");
            if (out.volumes.size() >= kProtectionMaxVolumes)
                return refuse("row_cap");
            out.volumes.push_back({std::string(f[1]), std::string(f[2]),
                                   f[3] == "-" ? std::string{} : std::string(f[3])});
        } else { // service|<name>|<state>
            if (f.size() != 3 || !collection_settings::service_name_ok(f[1]) ||
                !in(kServiceStates, f[2]))
                return refuse("bad_row");
            if (!seen.insert(std::string(f[1])).second)
                return refuse("duplicate_row");
            if (out.services.size() >= collection_settings::kMaxWatchedServices)
                return refuse("row_cap");
            out.services.push_back({std::string(f[1]), std::string(f[2])});
        }
    }
    if (section != kProtectionSectionNames.size())
        return refuse("status_order");
    return out;
}

namespace {

// A claimed hash is 64 lowercase hex digits; anything else cannot match a stored hash.
bool claim_shape_ok(std::string_view h) {
    return h.size() == 64 && std::ranges::all_of(h, [](char c) {
               return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
           });
}

} // namespace

void ingest_protection_report(ProtectionStore& store, const std::string& agent_id,
                              const pb::InventoryReport& report, pb::InventoryAck& ack,
                              ::yuzu::MetricsRegistry* metrics) {
    const auto emit = [&](const char* outcome) {
        if (metrics)
            metrics->counter("yuzu_inventory_ingest_total",
                             {{"source", kSource}, {"outcome", outcome}})
                .increment();
    };
    const auto observe = [&](const char* phase, std::chrono::steady_clock::time_point t0) {
        if (metrics)
            metrics
                ->histogram("yuzu_inventory_ingest_duration_seconds",
                            {{"source", kSource}, {"phase", phase}},
                            yuzu::Histogram::seconds_buckets_60s())
                .observe(std::chrono::duration<double>(std::chrono::steady_clock::now() - t0)
                             .count());
    };
    if (agent_id.empty())
        return;
    if (report.content_hashes_size() > kMaxSources || report.plugin_data_size() > kMaxSources) {
        spdlog::warn("protection: report from agent={} carries too many sources (hashes={}, "
                     "blobs={}, cap={}) — skipping protection",
                     agent_id, report.content_hashes_size(), report.plugin_data_size(),
                     kMaxSources);
        emit("rejected");
        ack.add_need_full(kSource); // every drop path nacks, so the agent resends next cycle
        return;
    }
    const auto hit = report.content_hashes().find(kSource);
    if (hit == report.content_hashes().end())
        return; // protection not due this cycle
    const std::string& claimed_hash = hit->second;

    const auto bit = report.plugin_data().find(kSource);
    if (bit == report.plugin_data().end()) {
        // Hash-only: one statement moves last_seen and the ok sections' confirmation if, and only
        // if, the stored hash is the claim.
        if (!claim_shape_ok(claimed_hash)) {
            emit("need_full");
            ack.add_need_full(kSource);
            return;
        }
        const auto t0 = std::chrono::steady_clock::now();
        const ProtectionTouch touch = store.touch_if_current(agent_id, claimed_hash);
        observe("hash_only", t0);
        switch (touch) {
        case ProtectionTouch::touched:
            emit("touched");
            return;
        case ProtectionTouch::no_match:
            emit("need_full");
            break;
        case ProtectionTouch::degraded:
            emit("error");
            break;
        }
        ack.add_need_full(kSource);
        return;
    }

    // Full payload.
    const std::string& blob = bit->second;
    if (blob.size() > kProtectionMaxBlobBytes) {
        spdlog::warn("protection: oversized blob from agent={} ({} B > {} B) — dropping + nacking",
                     agent_id, blob.size(), kProtectionMaxBlobBytes);
        emit("dropped");
        ack.add_need_full(kSource);
        return;
    }
    // The raw-byte hash first: SHA-256 over exactly the received bytes, never the agent's claim.
    const std::string raw_hash = protection_raw_hash(blob);
    if (raw_hash.empty()) {
        spdlog::warn("protection: SHA-256 digest failed for agent={} — nacking", agent_id);
        emit("error");
        ack.add_need_full(kSource);
        return;
    }
    auto parsed = parse_protection_blob(blob);
    if (!parsed) {
        // The refusal is a closed token, never report content.
        spdlog::warn("protection: report from agent={} refused ({}) — dropping + nacking",
                     agent_id, parsed.error());
        emit("dropped");
        ack.add_need_full(kSource);
        return;
    }
    const auto t0 = std::chrono::steady_clock::now();
    const bool ok = store.replace_report(agent_id, raw_hash, *parsed);
    observe("full", t0);
    if (!ok) {
        emit("error"); // fail-soft: nack, the agent resends next cycle
        ack.add_need_full(kSource);
        return;
    }
    emit("stored");
}

} // namespace yuzu::server
