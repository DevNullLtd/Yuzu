// libFuzzer harness for agents/shared/binary_version.hpp - the version and product an executable's own
// header declares (the file_search version and product filters). Every byte of a name-matched file is
// attacker-chosen, so extract_binary_version and extract_if_unchanged must be total: no crash, no read
// outside the file, and an answer inside the adapter's own bounds. The header readers have their own fuzz
// targets; this one covers what the adapter adds.
//
// The whole input is the file, so a capture is a seed. As in agents/core/src/binary_version_read.cpp, the
// Source has the file's size, a read is exact (short only at the end) or nullopt (the deadline passed), and
// the production call keeps the default limits and ReadBudget.
//
// Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh - keep the two in sync when
// adding sources.

#include "../../agents/shared/binary_version.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <span>
#include <string>

namespace bv = yuzu::shared::binary_version;
namespace bh = yuzu::shared::binary_header;

namespace {

void require(bool ok) {
    if (!ok)
        std::abort();
}

void check(const bv::BinaryVersionFacts& f) {
    require(f.version.size() <= bv::kMaxVersionComponents);
    require(f.product_version.size() <= bv::kMaxVersionComponents);
    require(f.product_name.size() <= bv::kMaxProductNameBytes);
    require(f.product_version.empty() || !f.version.empty());
    require((f.source == bv::VersionSource::none) == (f.version.empty() && f.product_name.empty()));
    require(f.outcome == bv::Outcome::ok || f.source == bv::VersionSource::none); // a failure declares nothing
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const bh::Source file = bh::span_source({reinterpret_cast<const std::byte*>(data), size});
    // A request outside the file aborts the run, which is the bug.
    const bh::Source steady{[&](std::uint64_t off, std::size_t len) {
                                require(off <= size && len <= size - off);
                                return file.read_at(off, len);
                            },
                            file.size};

    // 1. The production call over a steady file.
    check(bv::extract_if_unchanged(steady, [] { return true; }));
    // 2. A starved budget: its exits are reachable on small inputs.
    check(bv::extract_binary_version(steady, bh::ReadBudget{512, 8}));

    // 3. The production call over a file that, from some read on, stops answering (the deadline passed) or
    //    is rewritten. The last byte says how many reads stay honest; the one before it is XORed into the
    //    first byte of every later read, and 0 means no answer. Both come from the end of the file, so they
    //    vary without breaking the magic.
    if (size < 2)
        return 0;
    std::size_t honest_reads = data[size - 1];
    const auto flip = static_cast<char>(data[size - 2]);
    const bh::Source torn{[&](std::uint64_t off, std::size_t len) -> std::optional<std::string> {
                              auto got = steady.read_at(off, len);
                              if (honest_reads != 0) {
                                  --honest_reads;
                                  return got;
                              }
                              if (flip == 0)
                                  return std::nullopt;
                              if (!got->empty())
                                  got->front() = static_cast<char>(got->front() ^ flip);
                              return got;
                          },
                          steady.size};
    check(bv::extract_if_unchanged(torn, [] { return true; }));
    return 0;
}
