#pragma once

// certificates_delete.hpp -- the `delete` action (ADR-3010 D2): one certificate occurrence, named by the `occ_id` column of a
// `discover` row, removed from the place it sits, and nothing else.
//
// The core is pure. Every boundary it touches (a read of a source, a bounded file read, the unlink, the keychain command,
// the system-store delete) is handed in, so a unit test feeds scripted answers on every OS and no test of it opens a
// file, a store or a process.
//
// WHAT IT READS. `delete` reads the places itself, in the call, from the first position of each source it may act on
// (`DeleteTarget`): it never uses a cursor, a carry or any answer `discover` kept. The identity of an occurrence is the
// one `discover` computes (sc::occ_id of the object id and the place), recomputed here for every item the read delivers, so
// a match is the same bytes at the same place, read now.
//
// WHAT IT ANSWERS. One trailer row of kind `delete` per call. Statuses: `ok` (the occurrence was removed), `refused`
// (nothing changed), `failed` (the delete call answered an error or could not be verified), `invalid`, `busy`,
// `internal_error`. The reasons are closed (`kDeleteReasons`). Exit code 0 is `ok` alone.

#include "certificates_discover.hpp"

#include <cert_rows.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::certificates_delete {

namespace cd = ::yuzu::certificates_discover;
namespace sc = ::yuzu::shared::cert;

// ---- vocabulary ----

/// The reasons the trailer of a `delete` answer carries with a status other than `ok`, in the order the definition lists
/// them. `busy` carries the governor's two admission reasons and is not listed here.
inline constexpr std::array<std::string_view, 13> kDeleteReasons = {
    "bad_occurrence",
    "no_deletable_occurrence",
    "lookup_incomplete",
    "not_a_certificate",
    "multiple_objects",
    "other_content",
    "place_unreadable",
    "place_changed",
    "deadline_exceeded",
    "delete_failed",
    "delete_unverified",
    "still_present",
    "capture_orphaned",
};

/// What an act answers: a trailer status and reason, both fixed literals.
struct Answer {
    std::string_view status;
    std::string_view reason;
};

inline constexpr Answer kDeleted{"ok", ""};

// ---- the request ----

struct Request {
    std::string occurrence; ///< 32 lowercase hex digits: the `occ_id` column of a `discover` row
    std::string invalid;    ///< a closed token; empty when the request is valid
};

[[nodiscard]] inline Request parse_delete_request(const cd::ParamFn& param) {
    Request req;
    req.occurrence = param("occurrence");
    const bool hex = req.occurrence.size() == 32 &&
                     std::ranges::all_of(req.occurrence, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
    if (!hex)
        req.invalid = "bad_occurrence";
    return req;
}

// ---- the lookup ----

/// One place `delete` may act on: the source that reads it and what removes one object of it.
struct DeleteTarget {
    cd::Source source;
    /// Removes `item` from the place, or answers why it did not. Run only for an item of this target's own source, after the
    /// action's stop was checked.
    std::function<Answer(const cd::Item&, const std::function<bool()>& stop)> act;
};

/// What a source may be asked for before the lookup gives it up as incomplete: reads of one source, and reads of one
/// position in a row that moved nothing. The action's own stop bounds the lookup in time.
inline constexpr std::size_t kLookupReadsPerSource = 4096;
inline constexpr std::size_t kLookupSamePositionRepeats = 3;

struct Lookup {
    std::optional<cd::Item> item; ///< the item whose occurrence id was asked, read in this call
    std::size_t target = 0;       ///< the index of the target that holds it (meaningful with `item`)
    bool whole = true;            ///< every source read so far was read to its end
    std::uint32_t incomplete_sources = 0;
};

/// Reads each target's source from its first position and returns the item whose `occ_id` is `occ`, recomputed here from
/// the item's own object id and place. A source is incomplete when a read of it was interrupted, did not answer, named a
/// gap, failed with a state other than `complete` (a store or location that is not there answers `complete`, and is whole),
/// or ran past the caps above; a source the action's stop reached before it was read is incomplete too.
[[nodiscard]] inline Lookup find_occurrence(std::span<const DeleteTarget> targets, std::string_view occ,
                                            const std::function<bool()>& stop) {
    Lookup out;
    for (std::size_t t = 0; t < targets.size(); ++t) {
        if (stop && stop()) { // no source from here on is read
            out.incomplete_sources += static_cast<std::uint32_t>(targets.size() - t);
            out.whole = false;
            return out;
        }
        bool incomplete = false;
        std::string position;
        std::size_t reads = 0;
        std::size_t repeats = 0; // reads in a row that ended where they began
        for (;;) {
            if ((stop && stop()) || reads == kLookupReadsPerSource) {
                incomplete = true;
                break;
            }
            ++reads;
            cd::Chunk chunk = targets[t].source.read(position, cd::kChunkItems, cd::kChunkBytes);
            if (!chunk.ok) { // the source did not answer: a state of `complete` is a place that is not there
                incomplete = chunk.failure.state != sc::CoverageState::complete;
                break;
            }
            incomplete = incomplete || chunk.interrupted || !chunk.unanswered.empty() || !chunk.gaps.empty();
            for (cd::Item& item : chunk.items) {
                if (item.row.empty() && sc::occ_id(item.id, item.occ) == occ) {
                    out.item = std::move(item);
                    out.target = t;
                    out.whole = out.incomplete_sources == 0 && !incomplete;
                    return out;
                }
            }
            if (chunk.interrupted || !chunk.unanswered.empty() || chunk.finished)
                break;
            repeats = chunk.end_position == position ? repeats + 1 : 0;
            if (repeats >= kLookupSamePositionRepeats) { // a read that never advances
                incomplete = true;
                break;
            }
            position = std::move(chunk.end_position);
        }
        if (incomplete) {
            ++out.incomplete_sources;
            out.whole = false;
        }
    }
    return out;
}

} // namespace yuzu::certificates_delete
