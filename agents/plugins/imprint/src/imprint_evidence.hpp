/**
 * imprint_evidence.hpp -- the one decision that a file is unchanged since the index last saw it (ADR-3019 D6
 * and D7). Pure: two evidence values in, one answer out. The walk judges each entry it lists and the digest
 * batch judges the file it is about to hash by this same function, so the two cannot disagree about what
 * "unchanged" means.
 *
 * What a value holds: the device the file was read from, its file id, its incarnation when the filesystem
 * reports one (the birth time in seconds), and the continuity blob (the size, the modification time and the
 * change time, in the layout `continuity_of` writes). Evidence is the operating system's own statement about
 * one file; a change-journal record (Windows) only makes a directory be listed again, so nothing else can say
 * a file is unchanged.
 */
#pragma once

#include "imprint_db.hpp"

#include <cstdint>
#include <optional>
#include <vector>

namespace yuzu::imprint {

/// What is known of one file at one moment, on the stored side or the seen side.
struct Evidence {
    std::uint64_t dev{0};                  ///< the device the file was read from
    FileId file_id{};                      ///< all zero: the stamp carried no identity
    std::optional<std::int64_t> incarnation; ///< the birth time in seconds, when the filesystem reports one
    std::vector<std::uint8_t> continuity;  ///< size, modification time and change time; empty: none stored
};

/// What the comparison found. `same` is the only answer that lets a row stand; every other one means the row
/// describes something the file is not now.
enum class Unchanged {
    same,         ///< nothing the evidence covers differs
    changed,      ///< the same object with other size or times, or a stored row with no continuity
    other_object, ///< another file id, or another incarnation of the id
    other_volume, ///< the device differs: the file was read from a different volume than the row's
    no_evidence,  ///< the seen side carries no file identity: it can neither match nor mismatch
};

/// What `same` rested on. `incarnation`: both sides carried one and they agree. `times_only`: no incarnation to
/// compare, so only the id, the size and the times back the answer, and a file replaced by another that took the
/// same id, size and times is not told apart.
enum class EvidenceBasis { incarnation, times_only };

struct Judgement {
    Unchanged result{Unchanged::no_evidence};
    EvidenceBasis basis{EvidenceBasis::times_only};
};

[[nodiscard]] inline bool has_identity(const FileId& id) noexcept {
    for (const auto byte : id)
        if (byte != 0)
            return true;
    return false;
}

/// Judges `seen` against `stored`, strongest evidence first. A stored incarnation unknown while the seen one is
/// known is `changed`: the row is stamped again and from then on carries one.
[[nodiscard]] inline Judgement judge_unchanged(const Evidence& stored, const Evidence& seen) noexcept {
    if (!has_identity(seen.file_id))
        return {Unchanged::no_evidence, EvidenceBasis::times_only};
    const bool compared = stored.incarnation && seen.incarnation;
    const EvidenceBasis basis = compared ? EvidenceBasis::incarnation : EvidenceBasis::times_only;
    if (stored.dev != seen.dev)
        return {Unchanged::other_volume, basis};
    if (stored.file_id != seen.file_id || (compared && *stored.incarnation != *seen.incarnation))
        return {Unchanged::other_object, basis};
    if (stored.continuity.empty() || stored.continuity != seen.continuity || (!stored.incarnation && seen.incarnation))
        return {Unchanged::changed, basis};
    return {Unchanged::same, basis};
}

} // namespace yuzu::imprint
