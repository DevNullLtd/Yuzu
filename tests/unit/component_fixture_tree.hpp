#pragma once

/**
 * component_fixture_tree.hpp -- test fixtures for the components scan.
 *
 *   build_zip   a ZIP archive as bytes (stored or deflated entries, optional prepended bytes such as
 *               an executable jar's launch script), so no fixture is ever captured from a host.
 *   MemTree     the in-memory FsOps with a fake clock (fs_walk_fixture_tree.hpp), re-exported here.
 *
 * Header-only and portable: it uses no OS header, so every test that includes it builds on all three
 * hosts.
 */

#include "component_walk.hpp"
#include "fs_walk_fixture_tree.hpp"

#include <zlib.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::components::fixture {

// ---- ZIP archives ----

struct Entry {
    std::string name;
    std::uint16_t method{0};      // 0 stored, 8 deflate
    std::string bytes;            // as stored in the archive
    std::uint32_t uncomp_size{0}; // as declared in the directory
};

inline void put16(std::string& b, std::uint16_t v) {
    b.push_back(static_cast<char>(v & 0xFF));
    b.push_back(static_cast<char>(v >> 8));
}
inline void put32(std::string& b, std::uint32_t v) {
    put16(b, static_cast<std::uint16_t>(v & 0xFFFF));
    put16(b, static_cast<std::uint16_t>(v >> 16));
}
inline void patch32(std::string& b, std::size_t at, std::uint32_t v) {
    for (int i = 0; i < 4; ++i)
        b[at + static_cast<std::size_t>(i)] = static_cast<char>((v >> (8 * i)) & 0xFF);
}

[[nodiscard]] inline std::string deflate_raw(std::string_view in) {
    z_stream zs{};
    deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
    std::string out(deflateBound(&zs, static_cast<uLong>(in.size())), '\0');
    zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(in.data()));
    zs.avail_in = static_cast<uInt>(in.size());
    zs.next_out = reinterpret_cast<Bytef*>(out.data());
    zs.avail_out = static_cast<uInt>(out.size());
    deflate(&zs, Z_FINISH);
    out.resize(zs.total_out);
    deflateEnd(&zs);
    return out;
}

[[nodiscard]] inline Entry stored(std::string name, std::string data) {
    const auto n = static_cast<std::uint32_t>(data.size());
    return {std::move(name), 0, std::move(data), n};
}

[[nodiscard]] inline Entry deflated(std::string name, std::string_view data) {
    return {std::move(name), 8, deflate_raw(data), static_cast<std::uint32_t>(data.size())};
}

/// A nested library entry: junk bytes (never a real archive, so inflating or reading it would show)
/// with the uncompressed size the directory declares.
[[nodiscard]] inline Entry nested_lib(std::string name, std::uint32_t declared_size) {
    return {std::move(name), 0, "NOT-A-JAR", declared_size};
}

struct Zip {
    std::string bytes;
    std::size_t prefix{0};
    std::size_t cd_off{0}; // relative to the archive start, as the end record records it
    std::size_t cd_size{0};
    [[nodiscard]] std::size_t cd_abs() const { return prefix + cd_off; }
    [[nodiscard]] std::size_t eocd_abs() const { return cd_abs() + cd_size; }
};

/// `prefix` bytes of a launch script go in front; every offset inside stays relative to the archive
/// start, as in a real executable jar.
[[nodiscard]] inline Zip build_zip(const std::vector<Entry>& entries, std::size_t prefix = 0) {
    Zip z;
    z.prefix = prefix;
    std::string body;
    std::string cd;
    for (const auto& e : entries) {
        const auto off = static_cast<std::uint32_t>(body.size());
        put32(body, 0x04034b50U);
        put16(body, 20);
        put16(body, 0);
        put16(body, e.method);
        put32(body, 0);
        put32(body, 0);
        put32(body, static_cast<std::uint32_t>(e.bytes.size()));
        put32(body, e.uncomp_size);
        put16(body, static_cast<std::uint16_t>(e.name.size()));
        put16(body, 0);
        body += e.name;
        body += e.bytes;

        put32(cd, 0x02014b50U);
        put16(cd, 20);
        put16(cd, 20);
        put16(cd, 0);
        put16(cd, e.method);
        put32(cd, 0);
        put32(cd, 0);
        put32(cd, static_cast<std::uint32_t>(e.bytes.size()));
        put32(cd, e.uncomp_size);
        put16(cd, static_cast<std::uint16_t>(e.name.size()));
        put16(cd, 0);
        put16(cd, 0);
        put16(cd, 0);
        put16(cd, 0);
        put32(cd, 0);
        put32(cd, off);
        cd += e.name;
    }
    z.cd_off = body.size();
    z.cd_size = cd.size();
    std::string launcher = "#!/bin/sh\nexec java -jar \"$0\" \"$@\"\n";
    launcher.resize(prefix, '#');
    z.bytes = launcher + body + cd;
    put32(z.bytes, 0x06054b50U);
    put16(z.bytes, 0);
    put16(z.bytes, 0);
    put16(z.bytes, static_cast<std::uint16_t>(entries.size()));
    put16(z.bytes, static_cast<std::uint16_t>(entries.size()));
    put32(z.bytes, static_cast<std::uint32_t>(cd.size()));
    put32(z.bytes, static_cast<std::uint32_t>(z.cd_off));
    put16(z.bytes, 0);
    return z;
}

// ---- in-memory filesystem and fake clock ----

using yuzu::shared::fs_walk::fixture::MemTree;

} // namespace yuzu::components::fixture

namespace yuzu::components {

/// What a one-kind walk gives the walk tests: the candidates in the order the sink got them.
struct WalkResult {
    std::vector<Candidate> candidates;
    WalkStats stats;
    Stop stop{Stop::complete};
};

/// walk_kinds() with one kind, collecting its candidates: the walk tests' entry point. A root is depth 0;
/// a root under another one of the list is listed once, as part of the walk above it.
[[nodiscard]] inline WalkResult walk(std::span<const std::string> roots, const WalkLimits& limits,
                                     const FsOps& fs, std::chrono::steady_clock::time_point deadline,
                                     const WalkPolicy& policy = {}) {
    WalkResult out;
    const KindWalk one{roots, policy, limits.max_depth, limits.max_rows_per_anchor, limits.max_rows,
                       limits.local_mounts};
    // No root order: top-level roots then start in list order, without a search of it per root.
    const SharedWalkResult r = walk_kinds({&one, 1}, {}, limits.max_entries, limits.max_dir_entries, fs,
                                          deadline, [&out](std::size_t, Candidate&& c) {
                                              out.candidates.push_back(std::move(c));
                                              return SinkVerdict::more;
                                          });
    out.stats = r.kinds[0].stats;
    out.stop = r.kinds[0].stop;
    return out;
}

} // namespace yuzu::components
