/**
 * test_binary_version.cpp -- agents/shared/binary_version.hpp, the pure adapter that turns the PE, ELF and
 * Mach-O header readers' answers into the version and product a file declares. Pure logic over the committed
 * real captures under tests/unit/fixtures/binary_headers/ (YUZU_TEST_FIXTURE_DIR), patched in memory where a
 * case needs a file the captures are not (no fixed block, a zero version, an unnumbered SONAME), and over
 * hand-made reader answers for the caps. No file, process or clock.
 */

#include <catch2/catch_test_macros.hpp>

#include "binary_header_test_util.hpp"

#include <binary_version.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

using namespace yuzu::shared::binary_version;
namespace bh = yuzu::shared::binary_header;

namespace {

using Version = std::vector<std::uint32_t>;

BinaryVersionFacts extract(const std::string& bytes, bh::ReadBudget budget = {}) {
    const bh::Source src = bh::span_source({reinterpret_cast<const std::byte*>(bytes.data()), bytes.size()});
    return extract_binary_version(src, budget);
}

std::size_t find_or_fail(const std::string& bytes, std::string_view needle) {
    const std::size_t at = bytes.find(needle);
    REQUIRE(at != std::string::npos);
    return at;
}

std::string utf16(std::u16string_view s) {
    std::string out;
    for (const char16_t c : s) {
        out.push_back(static_cast<char>(c & 0xFF));
        out.push_back(static_cast<char>(c >> 8));
    }
    return out;
}

void put_le(std::string& bytes, std::size_t at, std::uint64_t v, std::size_t width) {
    for (std::size_t i = 0; i < width; ++i)
        bytes[at + i] = static_cast<char>((v >> (8 * i)) & 0xFF);
}

// The root VS_VERSION_INFO node of the capture, and the 52-byte fixed block that follows its 40-byte head.
struct PeRoot {
    std::size_t node{0};
    std::size_t fixed() const { return node + 40; }
};

PeRoot pe_root(const std::string& bytes) {
    return {find_or_fail(bytes, utf16(u"VS_VERSION_INFO")) - 6};
}

} // namespace

TEST_CASE("binary_version: pe_version.bin declares its file version, product version and ProductName",
          "[binary_version]") {
    const auto f = extract(bhtest::load_fixture("pe_version.bin"));
    CHECK(f.outcome == Outcome::ok);
    CHECK(f.source == VersionSource::pe_fixed);
    CHECK(f.version == Version{1, 2, 3, 4});
    CHECK(f.product_version == Version{5, 6, 7, 8});
    CHECK(f.product_name == "Yuzu Fixture");
}

TEST_CASE("binary_version: a PE whose version resource has no fixed block keeps its ProductName",
          "[binary_version]") {
    // Drop the fixed block in place: wValueLength 0, and the 52 bytes it held become one empty-keyed child.
    std::string bytes = bhtest::load_fixture("pe_version.bin");
    const PeRoot root = pe_root(bytes);
    put_le(bytes, root.node + 2, 0, 2);
    std::fill_n(bytes.begin() + static_cast<std::ptrdiff_t>(root.fixed()), 52, '\0');
    put_le(bytes, root.fixed(), 52, 2);
    const auto f = extract(bytes);
    CHECK(f.outcome == Outcome::ok);
    CHECK(f.source == VersionSource::pe_strings);
    CHECK(f.version.empty());
    CHECK(f.product_version.empty());
    CHECK(f.product_name == "Yuzu Fixture");
}

TEST_CASE("binary_version: a fixed block of 0.0.0.0 declares no version but keeps the product",
          "[binary_version]") {
    std::string bytes = bhtest::load_fixture("pe_version.bin");
    const PeRoot root = pe_root(bytes);
    for (const std::size_t field : {8u, 12u, 16u, 20u}) // file and product version words
        put_le(bytes, root.fixed() + field, 0, 4);
    const auto f = extract(bytes);
    CHECK(f.outcome == Outcome::ok);
    CHECK(f.source == VersionSource::pe_strings);
    CHECK(f.version.empty());
    CHECK(f.product_version.empty());
    CHECK(f.product_name == "Yuzu Fixture");
}

TEST_CASE("binary_version: a PE with a product version but no file version reports neither version",
          "[binary_version]") {
    std::string bytes = bhtest::load_fixture("pe_version.bin");
    const PeRoot root = pe_root(bytes);
    for (const std::size_t field : {8u, 12u}) // the file version words only: the product version stays 5.6.7.8
        put_le(bytes, root.fixed() + field, 0, 4);
    const auto f = extract(bytes);
    CHECK(f.outcome == Outcome::ok);
    CHECK(f.source == VersionSource::pe_strings);
    CHECK(f.version.empty());
    CHECK(f.product_version.empty());
    CHECK(f.product_name == "Yuzu Fixture");
}

TEST_CASE("binary_version: a PE with no version resource is ok and declares neither", "[binary_version]") {
    std::string pe(184, '\0'); // MZ, e_lfanew 0x40, "PE\0\0", an optional header with no data directories
    pe[0] = 'M';
    pe[1] = 'Z';
    put_le(pe, 0x3C, 0x40, 4);
    pe.replace(0x40, 2, "PE");
    put_le(pe, 0x44, 0x8664, 2);
    put_le(pe, 0x54, 96, 2); // SizeOfOptionalHeader
    put_le(pe, 0x58, 0x10b, 2);
    const auto f = extract(pe);
    CHECK(f.outcome == Outcome::ok);
    CHECK(f.source == VersionSource::none);
    CHECK(f.version.empty());
    CHECK(f.product_name.empty());
}

TEST_CASE("binary_version: a truncated PE is malformed, never ok", "[binary_version]") {
    const std::string whole = bhtest::load_fixture("pe_version.bin");
    CHECK(extract(whole.substr(0, 70)).outcome == Outcome::malformed);
    CHECK(extract(whole.substr(0, 2000)).outcome == Outcome::malformed);
}

TEST_CASE("binary_version: a product name with control and bidirectional characters is returned raw",
          "[binary_version]") {
    std::string bytes = bhtest::load_fixture("pe_version.bin");
    const std::u16string name = u"Yu\u0001zu\u202eFix\u2067ur"; // 12 units, the length of the real name
    REQUIRE(name.size() == 12);
    bytes.replace(find_or_fail(bytes, utf16(u"Yuzu Fixture") + std::string(2, '\0')), 24, utf16(name));
    const auto f = extract(bytes);
    REQUIRE(f.outcome == Outcome::ok);
    CHECK(f.product_name == "Yu\x01zu\xE2\x80\xAE" "Fix\xE2\x81\xA7" "ur"); // the bytes, unsanitised
}

TEST_CASE("binary_version: a product name over the cap is not kept, at the cap it is", "[binary_version]") {
    const auto with_name = [](std::size_t bytes) {
        bh::PeVersionInfo pe;
        pe.string_tables.push_back({0x409, 1200, {{"CompanyName", "x"}, {"ProductName", std::string(bytes, 'p')}}});
        pe.string_tables.push_back({0x407, 1252, {{"ProductName", "second table"}}});
        BinaryVersionFacts f;
        detail::from_pe(pe, f);
        return f;
    };
    CHECK(with_name(kMaxProductNameBytes).product_name.size() == kMaxProductNameBytes);
    CHECK(with_name(kMaxProductNameBytes).source == VersionSource::pe_strings);
    CHECK(with_name(kMaxProductNameBytes + 1).product_name.empty()); // and never the second table's
    CHECK(with_name(kMaxProductNameBytes + 1).source == VersionSource::none);
    // The over-long name is recorded, so a caller matching a product pattern can tell it from a file with none.
    CHECK_FALSE(with_name(kMaxProductNameBytes - 1).product_name_over);
    CHECK_FALSE(with_name(kMaxProductNameBytes).product_name_over);
    CHECK(with_name(kMaxProductNameBytes + 1).product_name_over);
    BinaryVersionFacts none;
    detail::from_pe(bh::PeVersionInfo{}, none);
    CHECK_FALSE(none.product_name_over);
}

TEST_CASE("binary_version: elf_shared.bin declares the numeric tail of its SONAME", "[binary_version]") {
    const auto f = extract(bhtest::load_fixture("elf_shared.bin"));
    CHECK(f.outcome == Outcome::ok);
    CHECK(f.source == VersionSource::elf_soname);
    CHECK(f.version == Version{1});
    CHECK(f.product_name.empty());
}

TEST_CASE("binary_version: an ELF SONAME tail of 0 is the version 0, not none", "[binary_version]") {
    std::string bytes = bhtest::load_fixture("elf_shared.bin");
    const std::size_t at = find_or_fail(bytes, "libyuzu_fixture.so.1");
    bytes[at + std::string_view("libyuzu_fixture.so.1").size() - 1] = '0';
    const auto f = extract(bytes);
    CHECK(f.outcome == Outcome::ok);
    CHECK(f.source == VersionSource::elf_soname);
    CHECK(f.version == Version{0});
}

TEST_CASE("binary_version: an ELF with no numeric SONAME tail is ok with no version", "[binary_version]") {
    std::string bytes = bhtest::load_fixture("elf_shared.bin");
    const std::size_t at = find_or_fail(bytes, "libyuzu_fixture.so.1");
    bytes[at + std::string_view("libyuzu_fixture.so.1").size() - 1] = 'x';
    const auto f = extract(bytes);
    CHECK(f.outcome == Outcome::ok);
    CHECK(f.source == VersionSource::none);
    CHECK(f.version.empty());
}

TEST_CASE("binary_version: the SONAME tail grammar", "[binary_version]") {
    CHECK(detail::soname_version("libssl.so.3") == Version{3});
    CHECK(detail::soname_version("libfoo.so.1.2.3") == Version{1, 2, 3});
    CHECK(detail::soname_version("libfoo.so.1.2.3.4.5") == Version{1, 2, 3, 4, 5});
    CHECK(detail::soname_version("libfoo.so.0").size() == 1); // the zero tail is kept: ELF has no zero rule
    for (const std::string_view none : {"libfoo.so", "libfoo.so.", "libfoo.so.x", "libfoo.so.1.x", "libfoo.so.1..2",
                                        "libfoo.so..1", "libfoo.so.1.", "libfoo.so.1.2.3.4.5.6",
                                        "libfoo.so.1234567890", "libfoo-1.2.dylib", ""})
        CHECK(detail::soname_version(none).empty());
}

TEST_CASE("binary_version: the Mach-O captures declare the dylib current version", "[binary_version]") {
    for (const char* name : {"macho_thin.bin", "macho_fat.bin"}) {
        const auto f = extract(bhtest::load_fixture(name));
        INFO(name);
        CHECK(f.outcome == Outcome::ok);
        CHECK(f.source == VersionSource::macho_dylib);
        CHECK(f.version == Version{1, 2, 3});
        CHECK(f.product_name.empty());
    }
}

TEST_CASE("binary_version: a Mach-O with no dylib version falls back to its source version, then to none",
          "[binary_version]") {
    std::string bytes = bhtest::load_fixture("macho_thin.bin"); // 64-bit little-endian: 32-byte header
    std::size_t id_dylib = 0, source = 0, at = 32;
    const auto ncmds = static_cast<std::uint8_t>(bytes[16]);
    for (std::uint8_t i = 0; i < ncmds; ++i) {
        const auto cmd = static_cast<std::uint8_t>(bytes[at]);
        if (cmd == 0x0D)
            id_dylib = at;
        else if (cmd == 0x2A)
            source = at;
        at += static_cast<std::uint8_t>(bytes[at + 4]) + (static_cast<std::uint8_t>(bytes[at + 5]) << 8);
    }
    REQUIRE(id_dylib != 0);
    REQUIRE(source != 0);
    put_le(bytes, id_dylib + 16, 0, 4); // current_version 0.0.0: undeclared
    auto f = extract(bytes);
    CHECK(f.outcome == Outcome::ok);
    CHECK(f.source == VersionSource::none); // the capture's source version is 0.0 too
    CHECK(f.version.empty());

    put_le(bytes, source + 8, (7ull << 40) | (8ull << 30) | (9ull << 20) | (1ull << 10) | 2ull, 8);
    f = extract(bytes);
    CHECK(f.outcome == Outcome::ok);
    CHECK(f.source == VersionSource::macho_source);
    CHECK(f.version == Version{7, 8, 9, 1, 2});
}

TEST_CASE("binary_version: a universal file whose every slice failed is malformed", "[binary_version]") {
    std::string bytes = bhtest::load_fixture("macho_fat.bin"); // big-endian fat_arch entries from byte 8
    for (const std::size_t entry : {8u, 28u})
        for (std::size_t i = 0; i < 4; ++i)
            bytes[entry + 8 + i] = static_cast<char>(i == 0 ? 0x7F : 0xFF); // offset far past the end
    CHECK(extract(bytes).outcome == Outcome::malformed);
}

TEST_CASE("binary_version: a text file, a Java class and a DOS stub are not binaries", "[binary_version]") {
    CHECK(extract("hello, world\n").outcome == Outcome::not_binary);
    CHECK(extract("x").outcome == Outcome::not_binary);
    CHECK(extract("").outcome == Outcome::not_binary);
    // CAFEBABE with a class-file version word where a universal file keeps its architecture count
    CHECK(extract(std::string("\xCA\xFE\xBA\xBE\x00\x00\x00\x34 more", 14)).outcome == Outcome::not_binary);
    CHECK(extract(std::string("MZ") + std::string(100, '\0')).outcome == Outcome::not_binary);
    CHECK(extract("hello, world\n").version.empty());
}

TEST_CASE("binary_version: a source that fails, throws or runs out of reads is never read as no version",
          "[binary_version]") {
    const std::string pe = bhtest::load_fixture("pe_version.bin");
    CHECK(extract_binary_version({[](std::uint64_t, std::size_t) -> std::optional<std::string> { return std::nullopt; },
                                  4096})
              .outcome == Outcome::unreadable);
    CHECK(extract_binary_version({[](std::uint64_t, std::size_t) -> std::optional<std::string> {
                                      throw std::runtime_error("read_at");
                                  },
                                  4096})
              .outcome == Outcome::unreadable);
    // fail the second read: the magic answered, the reader's first read did not
    int calls = 0;
    const bh::Source late{[&](std::uint64_t off, std::size_t len) -> std::optional<std::string> {
                              if (++calls == 2)
                                  return std::nullopt;
                              return pe.substr(static_cast<std::size_t>(off), len);
                          },
                          pe.size()};
    const auto f = extract_binary_version(late);
    CHECK(f.outcome == Outcome::unreadable);
    CHECK(f.version.empty()); // nothing declared is kept from a failed parse
    CHECK(f.product_name.empty());

    const auto spent = extract(pe, bh::ReadBudget{4ull * 1024 * 1024, 1});
    CHECK(spent.outcome == Outcome::limit_exceeded);
    CHECK(spent.version.empty());
}

// A Source over `bytes` that counts its reads in `calls`. From read number `after` + 1 on it answers as `later`
// says: the same bytes, the same bytes with the first byte of each non-empty range flipped, or nullopt.
enum class Later { same, flip, fail };

bh::Source counting(const std::string& bytes, int& calls, int after, Later later) {
    return {[&bytes, &calls, after, later](std::uint64_t off, std::size_t len) -> std::optional<std::string> {
                std::string got =
                    off >= bytes.size() ? std::string{} : bytes.substr(static_cast<std::size_t>(off), len);
                if (++calls <= after || later == Later::same)
                    return got;
                if (later == Later::fail)
                    return std::nullopt;
                if (!got.empty())
                    got[0] = static_cast<char>(got[0] ^ 1);
                return got;
            },
            bytes.size()};
}

int reads_of_one_parse(const std::string& bytes) {
    int calls = 0;
    (void)extract_binary_version(counting(bytes, calls, 0, Later::same));
    return calls;
}

TEST_CASE("binary_version: a file that changed while it was read declares nothing (#8264)", "[binary_version]") {
    const std::string pe = bhtest::load_fixture("pe_version.bin");
    const bh::Source src = bh::span_source({reinterpret_cast<const std::byte*>(pe.data()), pe.size()});
    int asked = 0;

    const auto torn = extract_if_unchanged(src, [&] {
        ++asked;
        return false;
    });
    CHECK(asked == 1);
    CHECK(torn.outcome == Outcome::changed);
    CHECK(torn.version.empty());
    CHECK(torn.product_name.empty());

    const auto steady = extract_if_unchanged(src, [&] {
        ++asked;
        return true;
    });
    CHECK(asked == 2);
    CHECK(steady.outcome == Outcome::ok);
    CHECK(steady.version == Version{1, 2, 3, 4});

    const auto threw = extract_if_unchanged(src, []() -> bool { throw std::runtime_error("stamp"); });
    CHECK(threw.outcome == Outcome::unreadable);
    CHECK(threw.version.empty());

    // The question is asked whatever the parse said: a copy cut short fails its parse (malformed), and a file
    // rewritten under it is `changed`, not `malformed`.
    const std::string cut = pe.substr(0, 200);
    const bh::Source cut_src = bh::span_source({reinterpret_cast<const std::byte*>(cut.data()), cut.size()});
    CHECK(extract_if_unchanged(cut_src, [] { return true; }).outcome == Outcome::malformed);
    CHECK(extract_if_unchanged(cut_src, [] { return false; }).outcome == Outcome::changed);
}

TEST_CASE("binary_version: every range the parse read is read again and must match (#8264)", "[binary_version]") {
    const std::string pe = bhtest::load_fixture("pe_version.bin");
    const int once = reads_of_one_parse(pe);
    REQUIRE(once > 1);

    // steady bytes: each range is read twice, and the answer is the plain parse's
    int steady_reads = 0;
    const auto steady = extract_if_unchanged(counting(pe, steady_reads, 0, Later::same), [] { return true; });
    CHECK(steady_reads == 2 * once);
    CHECK(steady.outcome == Outcome::ok);
    CHECK(steady.version == Version{1, 2, 3, 4});
    CHECK(steady.product_name == "Yuzu Fixture");

    // bytes that differ on the second pass: nothing is declared, though the stamp question was never needed
    int torn_reads = 0;
    const auto torn = extract_if_unchanged(counting(pe, torn_reads, once, Later::flip), [] { return true; });
    CHECK(torn.outcome == Outcome::changed);
    CHECK(torn.version.empty());
    CHECK(torn.product_name.empty());

    // a second read that fails is unreadable, never "unchanged"
    int failed_reads = 0;
    const auto failed = extract_if_unchanged(counting(pe, failed_reads, once, Later::fail), [] { return true; });
    CHECK(failed.outcome == Outcome::unreadable);
    CHECK(failed.version.empty());

    // the second pass runs whatever the parse said: a torn magic reads as not_binary, never a clean skip
    const std::string text = "hello, world\n";
    int text_reads = 0;
    CHECK(extract_if_unchanged(counting(text, text_reads, reads_of_one_parse(text), Later::flip), [] { return true; })
              .outcome == Outcome::changed);
    int text_steady = 0;
    CHECK(extract_if_unchanged(counting(text, text_steady, 0, Later::same), [] { return true; }).outcome ==
          Outcome::not_binary);
}
