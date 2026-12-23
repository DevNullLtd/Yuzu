// certificates_carry.hpp -- the tail of a read a slice ended inside of, kept for the slice that continues it.
//
// A slice that fills inside a chunk (the budget, the stop) ends at an item of it and its cursor names that item's
// position. Without more, the next slice asks the source for the position again and the source reads, parses and
// derives what it just read. The carry is that tail, items and all, kept in agent memory under the digest of the cursor
// token the answer ended with: a slice resumed with exactly that token is served the tail as its first read; any other
// call finds a different digest and reads the source, so the carry only ever saves work and the cursor stays the one
// authority for where the scan stands.
//
// A carried read keeps what the driver needs to go on as the read itself would have: the items from the one the cursor
// names, where the source goes on, whether it is finished, and the gaps and tally the read met (the slice that serves
// it adds them to its own source tally again, as a read from the cursor would, but writes no gap row for them: that row
// was written when the read was made, so a carried gap holds its state and reason and no place). The tail is bounded by
// items and by bytes of what it holds (carry_charge of every item and one entry for every gap), a run that does not fit
// ends at the first item left out and the source goes on from that item's position. What the bytes leave out is fixed in
// size: the end position of the read and a tally of at most CoverageTally::kMaxTallyReasons closed tokens.
//
// Included by certificates_discover.hpp after `Chunk`; it is not a header of its own.
#pragma once

namespace yuzu::certificates_discover {

/// The most items a carry holds: the most one source can give (kMaxCertsPerSource) and a chunk of other items before it
/// (a batch of files ends at the first whole file that gives max_items, and that file may give a source's most).
inline constexpr std::size_t kMaxCarryItems = sc::kMaxCertsPerSource + kChunkItems;
/// The most bytes a carry holds, as carry_charge counts them: two chunks of the bytes a read delivers.
inline constexpr std::size_t kMaxCarryBytes = 2 * kChunkBytes;

/// What one carried item holds: the object's buffer, the capacity of every string it owns, its occurrence and the properties
/// of it, and the structs they live in. Capacity, not length: it is what stays allocated while the item is carried, and a
/// run of items with no bytes and a long path still reaches the bound.
[[nodiscard]] inline std::size_t carry_charge(const Item& item) {
    std::size_t n = sizeof(Item) + item.id.capacity() + item.bytes.capacity() + item.position_before.capacity() + item.row.capacity();
    const sc::Occurrence& o = item.occ;
    n += o.source_kind.capacity() + o.source_id.capacity() + o.store_id.capacity() + o.store_or_path.capacity() + o.user.capacity() +
         o.container.capacity() + o.alias.capacity() + o.discriminator.capacity();
    n += o.props.capacity() * sizeof(sc::Prop);
    for (const sc::Prop& p : o.props)
        n += p.key.capacity() + p.value.capacity();
    if (item.gap)
        n += item.gap->at.capacity();
    return n;
}

/// The tail of a read: what a slice that ended inside the chunk leaves for the one that continues it. A read the clock cut or
/// a call that did not answer is not carried as such: the tail ends where that read says the source goes on, and the slice
/// that serves the tail reads on from there.
struct CarriedChunk {
    std::vector<Item> items; ///< from the item the cursor names; never empty in a carry that is kept
    std::string end_position;
    bool finished = true;
    Reason complete_reason;
    std::vector<SourceStatus> gaps;
    sc::CoverageTally tally;
};

/// How many of the items of `items` from `first` fit a carry: the leading run, at most kMaxCarryItems and
/// kMaxCarryBytes of carry_charge, with the `gaps` entries the carry holds counted first.
[[nodiscard]] inline std::size_t carry_run(const std::vector<Item>& items, std::size_t first, std::size_t gaps = 0) {
    std::size_t n = 0;
    std::size_t bytes = gaps * sizeof(SourceStatus);
    if (bytes > kMaxCarryBytes)
        return 0;
    for (std::size_t i = first; i < items.size() && n < kMaxCarryItems; ++i) {
        const std::size_t c = carry_charge(items[i]);
        if (c > kMaxCarryBytes - bytes)
            break;
        bytes += c;
        ++n;
    }
    return n;
}

/// The carry of `chunk` from its item `first` on, the items moved out of it; nullopt when no item fits (nothing to
/// keep: the next read asks the source). A tail that does not all fit is cut at the first item left out: the source
/// goes on from that item's position, not from the chunk's end, and is not finished.
[[nodiscard]] inline std::optional<CarriedChunk> carry_of(Chunk& chunk, std::size_t first) {
    const std::size_t n = carry_run(chunk.items, first, chunk.gaps.size());
    if (n == 0)
        return std::nullopt;
    CarriedChunk c;
    c.items.reserve(n);
    for (std::size_t i = first; i < first + n; ++i)
        c.items.push_back(std::move(chunk.items[i]));
    c.gaps.reserve(chunk.gaps.size());
    for (const SourceStatus& g : chunk.gaps) // state and reason: the slice that serves the tail reads no place
        c.gaps.push_back({g.state, g.reason, {}});
    c.tally = chunk.tally;
    if (first + n < chunk.items.size()) {
        c.end_position = chunk.items[first + n].position_before;
        c.finished = false;
    } else {
        c.end_position = chunk.end_position;
        c.finished = chunk.finished;
        c.complete_reason = chunk.complete_reason;
    }
    return c;
}

/// The read a carry stands for, as the chunk a source would have returned for the cursor's position.
[[nodiscard]] inline Chunk chunk_from_carry(CarriedChunk&& c) {
    Chunk chunk;
    chunk.items = std::move(c.items);
    chunk.end_position = std::move(c.end_position);
    chunk.finished = c.finished;
    chunk.complete_reason = c.complete_reason;
    chunk.gaps = std::move(c.gaps);
    chunk.tally = std::move(c.tally);
    return chunk;
}

/// The key a carry is kept under: the SHA-256 of the cursor token the answer ended with (32 raw bytes). A call holds the
/// carry only by presenting that token, so a replayed older cursor, a cursor of another action or any other call finds a
/// different key.
[[nodiscard]] inline std::string carry_key(std::string_view token) {
    ::yuzu::shared::Sha256 h;
    h.update(token.data(), token.size());
    const auto digest = h.raw_digest();
    return std::string(reinterpret_cast<const char*>(digest.data()), digest.size());
}

/// The holder of a carry between two slices (certificates_file_leg.hpp keeps it between two dispatches). `take` hands over
/// the carry kept under `key` and forgets it; every other key finds nothing and forgets what was kept. A slice that has no
/// holder (SliceEnv::carry null) always reads the source.
struct CarrySlot {
    virtual ~CarrySlot() = default;
    [[nodiscard]] virtual std::optional<CarriedChunk> take(const std::string& key) = 0;
    virtual void keep(const std::string& key, CarriedChunk&& carried) = 0;
};

} // namespace yuzu::certificates_discover
