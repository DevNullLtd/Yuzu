/**
 * test_fs_walk_win.cpp -- tests for the shared Windows leg of the walker seam (agents/shared/fs_walk_win.hpp).
 *
 * TWO LAYERS.
 *   - Every OS: the pure decisions of fs_walk_win.hpp over plain values: the lossless name conversion, the path
 *     forms, the fixed-volume rule, the record-type rule, the directory-record parser and the listing built
 *     from it (cap, truncation, order, a malformed batch), the FILETIME conversion and the ranged-read
 *     loop, the bare-drive-root rule and the choice of open a listing takes. No Windows header, no filesystem,
 *     no clock.
 *   - Windows only: the real leg over a real salted temporary tree (a junction, a symbolic link,
 *     non-ASCII and unpaired-surrogate names, a capped listing, ranged reads, change detection), and the root
 *     of the temporary directory's own drive. The listing cases only list it (one listing per hop); the
 *     root-handle and not-a-file cases also open it, and try file opens on it. Nothing is created at a
 *     root. The no-reparse guarantee is a property of the kernel's name resolution, so it can only be
 *     shown against a real junction; every race is staged in explicit steps (list, then replace, then the
 *     second call), never by timing.
 *
 * PROVENANCE. SYNTHETIC: the fixtures in this file are built here, and no test loads a capture. Every
 * directory batch below is built in the test to the documented FILE_ID_BOTH_DIR_INFO layout (the offsets
 * are the ones fs_walk_win.hpp names; its Windows shell static_asserts them against the SDK struct on the
 * host that compiles it, so a wrong offset is a build failure there, not a silent misread here). The
 * attribute values are the documented FILE_ATTRIBUTE_* constants.
 *
 * MUTATION NOTES (each assertion below FAILS if the named wiring is removed):
 *  - typing a reparse point from FILE_ATTRIBUTE_DIRECTORY before FILE_ATTRIBUTE_REPARSE_POINT (a junction
 *    carries both) fails the attribute table: a junction would be listed through.
 *  - replacing WTF-8 with a lossy conversion fails the unpaired-surrogate cases: the listed name would
 *    not open the file it came from.
 *  - treating a failed or malformed batch as the end of the directory fails the error cases: a
 *    half-read directory would read as a whole one.
 *  - dropping the cut at max_dir_entries, or setting `truncated` without a further record, fails the
 *    cap cases.
 *  - counting a volume whose type cannot be told (UNKNOWN, NO_ROOT_DIR) as a skipped network drive, or
 *    folding the three DriveClass answers into a bool, fails the volume-rule cases.
 *  - dropping the volume_is_fixed test before an open (in either shell function), or testing it once at
 *    planning only, fails the per-open case on Windows (the staged fixed-then-not-fixed step) and, on
 *    every OS, the volume_is_fixed truth table the shell is a one-line call of.
 *  - opening a file by its joined path (a path-resolving open) fails the junction cases on Windows: the
 *    junction would be followed and the secret under its target opened.
 *  - dropping the size or last-write comparison from unchanged() fails the resize and rewrite cases.
 *  - skipping the volume_is_fixed gate on the root branch of a listing fails the which-open truth table on
 *    every OS and the root case on Windows (a not-fixed or unknown drive must refuse its root).
 *  - refusing a bare root in a listing fails the root-listing and root-page cases; opening a root by the
 *    below-root route (the relative open) fails the same cases, since that open refuses a root.
 *  - treating a bare root as a file fails the root-is-not-a-file case: the three file opens must refuse it.
 *  - spelling the device of a stamp (content_stamp) differently from the listing's (win_detail::device_of) fails the
 *    same-spelling case: a file's stamp and its directory's listing would name one volume with two values.
 *  - deleting any one of the three checks on the bare root's own handle (the query succeeded, it is a
 *    directory, it is not a reparse point) from root_attributes_accepted fails the case that names it: a
 *    root that is a reparse point or a plain file would be listed, or a failed query would be trusted.
 */
#include <catch2/catch_test_macros.hpp>

#include "secret_wipe_probe.hpp"

#include <fs_walk_win.hpp>
#include <win_no_reparse_open.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "test_helpers.hpp"              // yuzu::test::TempDir
#include "win_junction_test_support.hpp"  // yuzu::test::create_junction / JunctionCleanup

#include <filesystem>
#include <fstream>
#endif

using namespace yuzu::shared::fs_walk;
namespace fs_read = yuzu::shared::fs_read;
using yuzu::test::WipeProbe;
using Type = DirEntry::Type;

namespace {

// ---- byte helpers (SYNTHETIC records in the FILE_ID_BOTH_DIR_INFO layout) ----

constexpr std::uint32_t kAttrNormal = 0x00000080;
constexpr std::uint32_t kAttrArchive = 0x00000020;

struct Rec {
    std::u16string name;
    std::uint32_t attrs{kAttrArchive};
    std::uint64_t id{0};
    std::uint32_t tag{0}; // the reparse tag the record keeps in EaSize
};

void set32(std::string& b, std::size_t at, std::uint32_t v) {
    std::memcpy(b.data() + at, &v, sizeof(v)); // the host is little-endian, as is every Windows target
}

void set64(std::string& b, std::size_t at, std::uint64_t v) {
    std::memcpy(b.data() + at, &v, sizeof(v));
}

/// One record: the fixed part of 104 bytes, the name, padded to 8. `last` writes NextEntryOffset 0.
[[nodiscard]] std::string record(const Rec& r, bool last) {
    const std::size_t name_bytes = r.name.size() * sizeof(char16_t);
    const std::size_t padded = (kDirInfoFileName + name_bytes + 7) & ~std::size_t{7};
    std::string b(padded, '\0');
    set32(b, kDirInfoNextEntryOffset, last ? 0 : static_cast<std::uint32_t>(padded));
    set32(b, kDirInfoFileAttributes, r.attrs);
    set32(b, kDirInfoFileNameLength, static_cast<std::uint32_t>(name_bytes));
    set32(b, kDirInfoEaSize, r.tag);
    set64(b, kDirInfoFileId, r.id);
    if (name_bytes != 0)
        std::memcpy(b.data() + kDirInfoFileName, r.name.data(), name_bytes);
    return b;
}

[[nodiscard]] std::string batch(const std::vector<Rec>& recs) {
    std::string out;
    for (std::size_t i = 0; i < recs.size(); ++i)
        out += record(recs[i], i + 1 == recs.size());
    return out;
}

[[nodiscard]] std::span<const std::byte> bytes_of(const std::string& s) {
    return std::as_bytes(std::span<const char>{s.data(), s.size()});
}

/// A batch source that serves `batches` in order, then the end of the directory; `fail_at` makes that
/// call fail instead.
[[nodiscard]] DirBatchSource serve(std::vector<std::string> batches, std::optional<std::size_t> fail_at = {}) {
    struct State {
        std::vector<std::string> batches;
        std::size_t next{0};
        std::optional<std::size_t> fail_at;
    };
    auto st = std::make_shared<State>();
    st->batches = std::move(batches);
    st->fail_at = fail_at;
    return [st]() -> std::optional<std::span<const std::byte>> {
        const std::size_t n = st->next++;
        if (st->fail_at && *st->fail_at == n)
            return std::nullopt;
        if (n >= st->batches.size())
            return std::span<const std::byte>{};
        return bytes_of(st->batches[n]);
    };
}

[[nodiscard]] Rec dot(std::u16string_view n) {
    return Rec{std::u16string(n), 0x10, 1};
}

[[nodiscard]] std::vector<std::string> names_of(const ListResult& r) {
    std::vector<std::string> out;
    for (const auto& e : r.entries)
        out.push_back(e.name);
    return out;
}

[[nodiscard]] std::map<std::string, Type> by_name(const ListResult& r) {
    std::map<std::string, Type> m;
    for (const auto& e : r.entries)
        m[e.name] = e.type;
    return m;
}

} // namespace

TEST_CASE("fs_walk_win decoder: WTF-8 round-trips every UTF-16 sequence, unpaired surrogates included",
          "[fs_walk][fs_win]") {
    const std::vector<std::u16string> units = {
        u"",
        u"plain.jar",
        u"pr\u00F6gram",                  // two-byte
        u"\u65E5\u672C.jar",              // three-byte
        u"x\U0001F600y",                  // a surrogate pair: one four-byte sequence
        std::u16string{u"lone"} + static_cast<char16_t>(0xD800) + u".jar", // unpaired high
        std::u16string{u"lone"} + static_cast<char16_t>(0xDFFF) + u".jar", // unpaired low
        std::u16string{static_cast<char16_t>(0xDC00), static_cast<char16_t>(0xD800)}, // low then high: no pair
        std::u16string{static_cast<char16_t>(0xD800), static_cast<char16_t>(0xD800), static_cast<char16_t>(0xDC00)},
    };
    for (const auto& u : units) {
        const std::string w = wtf8_from_utf16(u);
        const auto back = utf16_from_wtf8(w);
        REQUIRE(back.has_value());
        CHECK(*back == u);
    }
    // Well-formed text is plain UTF-8, byte for byte.
    CHECK(wtf8_from_utf16(u"pr\u00F6gram") == "pr\xC3\xB6gram");
    CHECK(wtf8_from_utf16(u"\U0001F600") == "\xF0\x9F\x98\x80");
    // An unpaired surrogate is its own three-byte sequence, never U+FFFD.
    CHECK(wtf8_from_utf16(std::u16string{static_cast<char16_t>(0xD800)}) == "\xED\xA0\x80");
}

TEST_CASE("fs_walk_win decoder: WTF-8 decoding refuses what the encoder cannot have written",
          "[fs_walk][fs_win]") {
    for (const std::string_view bad : {
             std::string_view{"\x80"},                          // a stray continuation byte
             std::string_view{"\xC3"},                          // a truncated two-byte sequence
             std::string_view{"\xE6\x97"},                      // a truncated three-byte sequence
             std::string_view{"\xF0\x9F\x98"},                  // a truncated four-byte sequence
             std::string_view{"\xC0\x80"},                      // overlong NUL
             std::string_view{"\xC1\xBF"},                      // overlong
             std::string_view{"\xE0\x80\x80"},                  // overlong three-byte
             std::string_view{"\xF0\x80\x80\x80"},              // overlong four-byte
             std::string_view{"\xF4\x90\x80\x80"},              // past U+10FFFF
             std::string_view{"\xF8\x88\x80\x80\x80"},          // a five-byte form
             std::string_view{"\xFF"},                          // never a UTF-8 byte
             std::string_view{"\xED\xA0\x80\xED\xB0\x80"},      // a surrogate pair written as two three-byte forms
             std::string_view{"a\xC3(b"},                       // a sequence cut by a non-continuation byte
         }) {
        INFO(std::string(bad));
        CHECK_FALSE(utf16_from_wtf8(bad).has_value());
    }
    // Two lone high surrogates in a row are two lone units, not a pair, and decode.
    CHECK(utf16_from_wtf8("\xED\xA0\x80\xED\xA0\x80").has_value());
}

TEST_CASE("fs_walk_win decoder: a native path becomes the walk's form and back", "[fs_walk][fs_win]") {
    CHECK(walk_path_from_native("C:\\Program Files\\") == "C:/Program Files");
    CHECK(walk_path_from_native("C:\\Program Files\\\\") == "C:/Program Files");
    CHECK(walk_path_from_native("d:/Program Files (x86)") == "d:/Program Files (x86)");
    CHECK(walk_path_from_native("C:\\") == "C:/"); // a bare root keeps its one separator

    const auto wide = native_path_from_walk("C:/Program Files/app/lib.dll");
    REQUIRE(wide.has_value());
    CHECK(*wide == u"C:\\Program Files\\app\\lib.dll");

    // Only `X:/` plus something is a walk path; the open refuses the finer cases itself.
    for (const std::string_view bad : {std::string_view{""}, std::string_view{"C:"}, std::string_view{"C:/"},
                                       std::string_view{"/opt/app"}, std::string_view{"app/lib.dll"},
                                       std::string_view{"//server/share/x"}, std::string_view{"C:\\x"},
                                       std::string_view{"1:/x"}, std::string_view{"C:/a\0b", 6}})
        CHECK_FALSE(native_path_from_walk(bad).has_value());
    CHECK_FALSE(native_path_from_walk("C:/x\xFF").has_value()); // not WTF-8
}

TEST_CASE("fs_walk_win decoder: paths with non-ASCII and unpaired-surrogate names round-trip",
          "[fs_walk][fs_win]") {
    const std::u16string lone = std::u16string{u"dir"} + static_cast<char16_t>(0xD800);
    for (const std::u16string& name : {std::u16string{u"pr\u00F6gram"}, std::u16string{u"\u65E5\u672C"},
                                       std::u16string{u"\U0001F600"}, lone}) {
        const std::string walk = "C:/Program Files/" + wtf8_from_utf16(name) + "/lib.dll";
        const auto wide = native_path_from_walk(walk);
        REQUIRE(wide.has_value());
        CHECK(*wide == u"C:\\Program Files\\" + name + u"\\lib.dll");
        // And back: the name the walk lists is the name the open will be given.
        const std::string again = walk_path_from_native(wtf8_from_utf16(*wide));
        CHECK(again == walk);
    }
}

TEST_CASE("fs_walk_win decoder: GetDriveTypeW's answer is fixed, not fixed, or unknown, and unknown is never not-fixed",
          "[fs_walk][fs_win]") {
    CHECK(drive_class_from_type(kDriveFixed) == DriveClass::fixed);
    for (const std::uint32_t t : {kDriveRemovable, kDriveRemote, kDriveCdrom, kDriveRamdisk}) {
        INFO("drive type " << t);
        CHECK(drive_class_from_type(t) == DriveClass::not_fixed);
    }
    // DRIVE_UNKNOWN (0), DRIVE_NO_ROOT_DIR (1) and anything undocumented cannot be told: they constrain.
    for (const std::uint32_t t : {std::uint32_t{0}, std::uint32_t{1}, std::uint32_t{7}, std::uint32_t{0xFFFFFFFFu}}) {
        INFO("drive type " << t);
        CHECK(drive_class_from_type(t) == DriveClass::unknown);
    }
}

// `C:/` followed by a NUL byte: four bytes, built with an explicit length, outside any macro argument.
constexpr char kRootWithNulBytes[] = {'C', ':', '/', '\0'};
constexpr std::string_view kRootWithNul{kRootWithNulBytes, sizeof kRootWithNulBytes};

TEST_CASE("fs_walk_win decoder: the drive of a walk path and the per-open fixed-volume gate",
          "[fs_walk][fs_win]") {
    CHECK(drive_of_walk_path("C:/Program Files") == 'C');
    CHECK(drive_of_walk_path("e:/Apps/lib.dll") == 'E'); // upper case: the shell asks about `E:\`
    CHECK(drive_of_walk_path("C:/") == 'C');             // a bare root names its drive, so the gate judges it
    CHECK(drive_of_walk_path("c:/") == 'C');
    for (const char* none : {"", "C:", "/opt/app", "app", "//srv/share/x", "C:\\Program Files"}) {
        INFO("path: " << none);
        CHECK_FALSE(drive_of_walk_path(none).has_value());
    }
    CHECK_FALSE(drive_of_walk_path(kRootWithNul).has_value());

    // The gate the shell runs before every directory open and every file open: only `fixed` passes, and
    // it asks about the path's own drive, every time it is called.
    std::vector<char> asked;
    DriveClass answer = DriveClass::fixed;
    const DriveClassTest test = [&](char d) {
        asked.push_back(d);
        return answer;
    };
    CHECK(volume_is_fixed("c:/Program Files/App", test));
    CHECK(asked == std::vector<char>{'C'});
    answer = DriveClass::not_fixed;
    CHECK_FALSE(volume_is_fixed("c:/Program Files/App", test)); // the drive stopped being fixed between two opens
    answer = DriveClass::unknown;
    CHECK_FALSE(volume_is_fixed("c:/Program Files/App", test)); // an unreadable type is a refusal, not a pass
    CHECK(asked == std::vector<char>{'C', 'C', 'C'});           // asked again at each call, never cached

    // A path that names no drive is refused without asking.
    asked.clear();
    answer = DriveClass::fixed;
    CHECK_FALSE(volume_is_fixed("//srv/share/x", test));
    CHECK_FALSE(volume_is_fixed("relative/path", test));
    CHECK(asked.empty());
}

TEST_CASE("fs_walk_win decoder: a reparse point is a link whatever else its attributes say",
          "[fs_walk][fs_win]") {
    constexpr std::uint32_t kHidden = 0x2, kSystem = 0x4, kReadOnly = 0x1, kOffline = 0x1000;
    CHECK(entry_type_from_attributes(kAttrReparsePoint) == Type::link);                     // a file symlink
    CHECK(entry_type_from_attributes(kAttrReparsePoint | kAttrDirectory) == Type::link);    // a junction, a dir symlink
    CHECK(entry_type_from_attributes(kAttrReparsePoint | kAttrDirectory | kHidden | kSystem) == Type::link);
    CHECK(entry_type_from_attributes(kAttrReparsePoint | kOffline) == Type::link);          // a cloud stub
    CHECK(entry_type_from_attributes(kAttrDirectory) == Type::dir);
    CHECK(entry_type_from_attributes(kAttrDirectory | kHidden | kSystem) == Type::dir);
    CHECK(entry_type_from_attributes(kAttrArchive) == Type::file);
    CHECK(entry_type_from_attributes(kAttrNormal) == Type::file);
    CHECK(entry_type_from_attributes(kReadOnly | kHidden) == Type::file);
    CHECK(entry_type_from_attributes(0) == Type::file);
    CHECK(entry_type_from_attributes(kAttrDevice) == Type::other);
}

TEST_CASE("fs_walk_win decoder: a batch gives name, type and file id, skips dot entries and sorts the listing",
          "[fs_walk][fs_win]") {
    const std::u16string lone = std::u16string{u"z"} + static_cast<char16_t>(0xD800) + u".jar";
    const std::string b = batch({
        dot(u"."),
        dot(u".."),
        Rec{u"b.jar", kAttrArchive, 22},
        Rec{u"lib", 0x10, 33},
        Rec{u"a.DLL", kAttrNormal, 11},
        Rec{u"junction", 0x10 | kAttrReparsePoint, 44},
        Rec{u"pr\u00F6gram.jar", kAttrArchive, 55},
        Rec{lone, kAttrArchive, 66},
    });
    const ListResult r = list_from_batches(serve({b}), 100);
    REQUIRE_FALSE(r.error);
    CHECK_FALSE(r.truncated);
    // Sorted by name bytes: upper case before lower, so a.DLL < b.jar < junction < lib < pr... < z...
    CHECK(names_of(r) == std::vector<std::string>{"a.DLL", "b.jar", "junction", "lib", "pr\xC3\xB6gram.jar",
                                                  wtf8_from_utf16(lone)});
    const auto types = by_name(r);
    CHECK(types.at("a.DLL") == Type::file);
    CHECK(types.at("junction") == Type::link);
    CHECK(types.at("lib") == Type::dir);
    std::map<std::string, std::uint64_t> ids;
    for (const auto& e : r.entries)
        ids[e.name] = e.file_id;
    CHECK(ids.at("a.DLL") == 11);
    CHECK(ids.at("b.jar") == 22);
    CHECK(ids.at("lib") == 33);
    CHECK(ids.at("junction") == 44);
    // The identity of the listed directory is not reported by this binding.
    CHECK(r.dev == 0);
    CHECK(r.file_id == 0);
}

TEST_CASE("fs_walk_win decoder: an empty directory and one with only dot entries are clean and empty",
          "[fs_walk][fs_win]") {
    const ListResult none = list_from_batches(serve({}), 10);
    CHECK_FALSE(none.error);
    CHECK(none.entries.empty());
    const ListResult dots = list_from_batches(serve({batch({dot(u"."), dot(u"..")})}), 10);
    CHECK_FALSE(dots.error);
    CHECK_FALSE(dots.truncated);
    CHECK(dots.entries.empty());
}

TEST_CASE("fs_walk_win decoder: records across several batches are one listing", "[fs_walk][fs_win]") {
    const ListResult r = list_from_batches(
        serve({batch({dot(u"."), Rec{u"c.jar"}}), batch({Rec{u"a.jar"}, Rec{u"b.jar"}}), batch({Rec{u"d.jar"}})}), 10);
    REQUIRE_FALSE(r.error);
    CHECK(names_of(r) == std::vector<std::string>{"a.jar", "b.jar", "c.jar", "d.jar"});
}

TEST_CASE("fs_walk_win decoder: the per-directory cap cuts the listing and says so only when a record remained",
          "[fs_walk][fs_win]") {
    const std::string five = batch({Rec{u"a"}, Rec{u"b"}, Rec{u"c"}, Rec{u"d"}, Rec{u"e"}});

    const ListResult cut = list_from_batches(serve({five}), 3);
    CHECK_FALSE(cut.error);
    CHECK(cut.truncated);
    CHECK(cut.entries.size() == 3);

    const ListResult exact = list_from_batches(serve({five}), 5);
    CHECK_FALSE(exact.truncated); // exactly the cap, nothing past it
    CHECK(exact.entries.size() == 5);

    const ListResult roomy = list_from_batches(serve({five}), 50000);
    CHECK_FALSE(roomy.truncated);

    // The cap met at the end of a batch: a further real record in the next batch is a truncation, a
    // batch that holds only dot entries (or no further batch) is not.
    const std::string two = batch({Rec{u"a"}, Rec{u"b"}});
    const ListResult more = list_from_batches(serve({two, batch({Rec{u"c"}})}), 2);
    CHECK(more.truncated);
    CHECK(more.entries.size() == 2);
    const ListResult dots_after = list_from_batches(serve({two, batch({dot(u"."), dot(u"..")})}), 2);
    CHECK_FALSE(dots_after.truncated);
    CHECK(dots_after.entries.size() == 2);
    const ListResult ends = list_from_batches(serve({two}), 2);
    CHECK_FALSE(ends.truncated);

    // Dot entries are never counted against the cap.
    const ListResult dotted = list_from_batches(serve({batch({dot(u"."), dot(u".."), Rec{u"a"}, Rec{u"b"}})}), 2);
    CHECK_FALSE(dotted.truncated);
    CHECK(dotted.entries.size() == 2);
}

TEST_CASE("fs_walk_win decoder: a failed or malformed batch is an error with no entries, never a short listing",
          "[fs_walk][fs_win]") {
    const auto is_error = [](const ListResult& r) {
        return r.error && r.entries.empty() && !r.truncated;
    };

    // The OS failing at the first call, and after a good batch.
    CHECK(is_error(list_from_batches(serve({}, 0), 10)));
    CHECK(is_error(list_from_batches(serve({batch({Rec{u"a.jar"}}), batch({Rec{u"b.jar"}})}, 1), 10)));

    const std::string good = batch({Rec{u"a.jar"}, Rec{u"b.jar"}});
    // A name length that is odd, zero, or runs past the batch.
    for (const std::uint32_t name_bytes : {std::uint32_t{3}, std::uint32_t{0}, std::uint32_t{4000}}) {
        std::string b = good;
        set32(b, kDirInfoFileNameLength, name_bytes);
        INFO("name length " << name_bytes);
        CHECK(is_error(list_from_batches(serve({b}), 10)));
    }
    // A next-entry offset that points past the batch, or back inside the record it belongs to.
    for (const std::uint32_t next : {std::uint32_t{100000}, std::uint32_t{8}, std::uint32_t{kDirInfoFileName - 1}}) {
        std::string b = good;
        set32(b, kDirInfoNextEntryOffset, next);
        INFO("next entry offset " << next);
        CHECK(is_error(list_from_batches(serve({b}), 10)));
    }
    // A batch too short to hold the fixed part of a record at all, and a chain whose next record is cut.
    CHECK(is_error(list_from_batches(serve({std::string(40, '\0')}), 10)));
    std::string cut = good;
    cut.resize(cut.size() - 8);
    CHECK(is_error(list_from_batches(serve({cut}), 10)));

    // No bad record is read past the batch: nothing before the error survives either.
    const ListResult r = list_from_batches(serve({good, std::string(40, '\0')}), 10);
    CHECK(is_error(r));
}

TEST_CASE("fs_walk_win decoder: a FILETIME is Unix seconds, rounded toward the past", "[fs_walk][fs_win]") {
    CHECK(unix_seconds_from_filetime(116444736000000000ULL) == 0);
    CHECK(unix_seconds_from_filetime(116444736000000000ULL + 9999999) == 0); // not yet the next second
    CHECK(unix_seconds_from_filetime(116444736000000000ULL + 10000000) == 1);
    CHECK(unix_seconds_from_filetime(116444736000000000ULL + 17000000000000000ULL) == 1700000000);
    CHECK(unix_seconds_from_filetime(0) == -11644473600); // 1601-01-01, before the Unix epoch
}

TEST_CASE("fs_walk_win decoder: read_range serves exact ranges and a short answer only at end of file",
          "[fs_walk][fs_win]") {
    std::string file(100, '\0');
    for (std::size_t i = 0; i < file.size(); ++i)
        file[i] = static_cast<char>('a' + i % 26);
    std::size_t calls = 0;
    const auto reader = [&](std::size_t chunk) -> ReadOnce {
        return [&file, &calls, chunk](std::uint64_t off, char* buf, std::size_t len) -> std::optional<std::size_t> {
            ++calls;
            if (off >= file.size())
                return std::size_t{0};
            const std::size_t n = std::min({len, chunk, file.size() - static_cast<std::size_t>(off)});
            std::memcpy(buf, file.data() + off, n);
            return n;
        };
    };

    // Whatever size the OS answers in, the range is exact.
    for (const std::size_t chunk : {std::size_t{1}, std::size_t{7}, std::size_t{4096}}) {
        calls = 0;
        const auto head = read_range(0, 10, reader(chunk));
        REQUIRE(head.has_value());
        CHECK(*head == file.substr(0, 10));
        const auto mid = read_range(40, 25, reader(chunk));
        REQUIRE(mid.has_value());
        CHECK(*mid == file.substr(40, 25));
    }
    // A short read only at the end of the file; at or past it, an empty answer (not an error).
    const auto tail = read_range(95, 10, reader(4096));
    REQUIRE(tail.has_value());
    CHECK(*tail == file.substr(95));
    const auto at_end = read_range(100, 10, reader(4096));
    REQUIRE(at_end.has_value());
    CHECK(at_end->empty());
    const auto past = read_range(5000, 1, reader(4096));
    REQUIRE(past.has_value());
    CHECK(past->empty());
    calls = 0;
    const auto none = read_range(10, 0, reader(4096));
    REQUIRE(none.has_value());
    CHECK(none->empty());
    CHECK(calls == 0); // nothing asked, nothing read

    // An I/O error is an error, also after part of the range was read.
    const ReadOnce fails_at_once = [](std::uint64_t, char*, std::size_t) { return std::optional<std::size_t>{}; };
    CHECK_FALSE(read_range(0, 10, fails_at_once).has_value());
    std::size_t n = 0;
    const ReadOnce fails_second = [&n](std::uint64_t, char* buf, std::size_t len) -> std::optional<std::size_t> {
        if (n++ == 0) {
            std::memset(buf, 'x', 1);
            return std::size_t{1};
        }
        (void)len;
        return std::nullopt;
    };
    CHECK_FALSE(read_range(0, 10, fails_second).has_value());
}

TEST_CASE("fs_walk_win decoder: every exit of read_range<SecretBytes> wipes the buffer it filled",
          "[fs_walk][fs_win][wipe]") {
    using yuzu::shared::SecretBytes;
    const std::string file = "0123456789abcdefghij";
    WipeProbe probe;
    const void* block = nullptr;
    // Four bytes a call; `fail_at` > 0 fails the read at that offset, `throw_at` > 0 throws there.
    const auto reader = [&](std::uint64_t fail_at, std::uint64_t throw_at) -> ReadOnce {
        return [&file, &block, fail_at, throw_at](std::uint64_t off, char* buf, std::size_t len) -> std::optional<std::size_t> {
            if (block == nullptr)
                block = buf;
            if (throw_at > 0 && off >= throw_at)
                throw std::runtime_error("read");
            if (fail_at > 0 && off >= fail_at)
                return std::nullopt;
            if (off >= file.size())
                return std::size_t{0};
            const std::size_t n = std::min({std::size_t{4}, len, file.size() - static_cast<std::size_t>(off)});
            std::memcpy(buf, file.data() + off, n);
            return n;
        };
    };
    SECTION("an exact range is wiped when its owner ends") {
        {
            const auto got = read_range<SecretBytes>(0, 20, reader(0, 0));
            REQUIRE(got.has_value());
            CHECK(*got == file);
            CHECK(WipeProbe::count() == 0);
        }
        CHECK(WipeProbe::wiped_once(block, 20));
    }
    SECTION("a short answer at end of file wipes the whole capacity it asked for") {
        {
            const auto got = read_range<SecretBytes>(15, 100, reader(0, 0));
            REQUIRE(got.has_value());
            CHECK(*got == file.substr(15));
        }
        CHECK(WipeProbe::wiped_once(block, 100));
    }
    SECTION("an OS failure after partial bytes answers nothing and wipes what it held") {
        CHECK_FALSE(read_range<SecretBytes>(0, 20, reader(8, 0)).has_value());
        CHECK(WipeProbe::wiped_once(block, 20));
    }
    SECTION("a read that throws wipes what it held") {
        CHECK_THROWS(read_range<SecretBytes>(0, 20, reader(0, 8)));
        CHECK(WipeProbe::wiped_once(block, 20));
    }
}

TEST_CASE("fs_walk_win decoder: read_range refuses what it cannot serve whole instead of cutting it",
          "[fs_walk][fs_win]") {
    bool asked = false;
    const ReadOnce any = [&asked](std::uint64_t, char*, std::size_t) -> std::optional<std::size_t> {
        asked = true;
        return std::size_t{0};
    };
    CHECK_FALSE(read_range(0, kMaxReadAt + 1, any).has_value());                       // over the per-call bound
    CHECK(read_range(0, kMaxReadAt, any).has_value());                                 // exactly the bound is served
    asked = false;
    CHECK_FALSE(read_range(static_cast<std::uint64_t>(INT64_MAX) + 1, 1, any).has_value()); // past a signed offset
    CHECK_FALSE(read_range(static_cast<std::uint64_t>(INT64_MAX), 1, any).has_value());     // offset + len overflows it
    CHECK_FALSE(asked);                                                                // refused before any read
}

TEST_CASE("fs_walk_win: content_read_refusal decides in a fixed precedence (P3)", "[fs_walk][fs_win]") {
    using S = fs_read::ReadStatus;
    CHECK(content_read_refusal(0x20) == S::ok);   // archive
    CHECK(content_read_refusal(0x80) == S::ok);   // normal
    // A directory or a device wins over every other bit, a recall bit included.
    for (const std::uint32_t attributes : {0x10u, 0x40u, 0x400010u}) {
        INFO("attributes " << attributes);
        CHECK(content_read_refusal(attributes) == S::not_regular);
    }
    // A recall or offline bit wins over the reparse bit: the measured unhydrated cloud files carry both.
    for (const std::uint32_t attributes : {0x400020u, 0x401620u, 0x481620u, 0x501620u, 0x40020u, 0x1020u}) {
        INFO("attributes " << attributes);
        CHECK(content_read_refusal(attributes) == S::placeholder);
    }
    CHECK(content_read_refusal(0x420) == S::link); // a reparse point that is none of those
}

TEST_CASE("fs_walk_win: content_open_reason answers each NTSTATUS row of the table, and any other status is refused",
          "[fs_walk][fs_win]") {
    using S = fs_read::ReadStatus;
    struct Row {
        std::uint32_t nt;
        S want;
    };
    // Written out here, not read back from kContentOpenRows: dropping or changing a row fails its case.
    const Row rows[] = {
        {0xC0000034u, S::not_found},         // STATUS_OBJECT_NAME_NOT_FOUND
        {0xC000003Au, S::not_found},         // STATUS_OBJECT_PATH_NOT_FOUND
        {0xC0000022u, S::permission_denied}, // STATUS_ACCESS_DENIED
        {0xC0000043u, S::busy},              // STATUS_SHARING_VIOLATION
        {0xC0000056u, S::busy},              // STATUS_DELETE_PENDING
        {0xC00000A3u, S::busy},              // STATUS_DEVICE_NOT_READY
        {0xC000050Bu, S::refused},           // STATUS_REPARSE_POINT_ENCOUNTERED: a link at an ancestor
        {0xC00000BAu, S::refused},           // STATUS_FILE_IS_A_DIRECTORY: a directory leaf
        {0xC000000Du, S::refused},           // STATUS_INVALID_PARAMETER
        {0u, S::refused},                    // no NtCreateFile call was made
    };
    for (const auto& row : rows) {
        INFO("NTSTATUS " << std::hex << row.nt);
        CHECK(content_open_reason(row.nt) == row.want);
    }
    static_assert(content_open_reason(0xC0000043u) == S::busy); // a constant expression, as the tables are
}

TEST_CASE("fs_walk_win: content_read_failure is busy for a lock violation and io for every other error",
          "[fs_walk][fs_win]") {
    using S = fs_read::ReadStatus;
    CHECK(content_read_failure(33) == S::busy);  // ERROR_LOCK_VIOLATION
    CHECK(content_read_failure(5) == S::io);     // ERROR_ACCESS_DENIED on a handle that was already opened
    CHECK(content_read_failure(21) == S::io);    // ERROR_NOT_READY
    CHECK(content_read_failure(1117) == S::io);  // ERROR_IO_DEVICE
    CHECK(content_read_failure(0) == S::io);
}

namespace {
/// The page a pass over `source` serves above `floor`: the pass fills a PageSet that covers the floor, which is sealed
/// and asked for `cap` entries. `end` receives how the pass ended.
[[nodiscard]] ListResult page_over(const DirBatchSource& source, const ListFloor& floor, std::size_t cap,
                                   PassEnd* end = nullptr) {
    PageSet set(floor, kPageSetBytes);
    const PassEnd ended = fill_page_set(source, set, {}, [](DirEntry&) {});
    if (end != nullptr)
        *end = ended;
    if (ended != PassEnd::done)
        return {};
    set.seal();
    return set.page(floor, cap);
}
} // namespace

TEST_CASE("fs_walk_win: a pass over records across batches serves a sorted page above a floor",
          "[fs_walk][fs_win]") {
    const auto source = [] {
        return serve({batch({Rec{u"b"}, Rec{u"d"}, dot(u".")}), batch({Rec{u"a"}, Rec{u"c"}, Rec{u"e"}, dot(u"..")})});
    };
    const auto names = [](const ListResult& r) { return names_of(r); };

    const ListResult capped = page_over(source(), {}, 3);
    CHECK_FALSE(capped.error);
    CHECK(names(capped) == std::vector<std::string>{"a", "b", "c"});
    CHECK(capped.truncated);
    CHECK(capped.dev == 0); // the identity is the leg's to fill
    CHECK(capped.file_id == 0);

    const ListResult all = page_over(source(), {}, 5);
    CHECK(names(all) == std::vector<std::string>{"a", "b", "c", "d", "e"});
    CHECK_FALSE(all.truncated); // exactly full is not a cut

    CHECK(names(page_over(source(), {"b", false}, 9)) == std::vector<std::string>{"c", "d", "e"});
    CHECK(names(page_over(source(), {"b", true}, 9)) == std::vector<std::string>{"b", "c", "d", "e"});
    const ListResult cut = page_over(source(), {"b", true}, 2);
    CHECK(names(cut) == std::vector<std::string>{"b", "c"});
    CHECK(cut.truncated);
    // Unpaired-surrogate names are listed as WTF-8, as list() lists them.
    CHECK(names(page_over(serve({batch({Rec{std::u16string{u'x', char16_t{0xD800}}}})}), {}, 4)) ==
          std::vector<std::string>{wtf8_from_utf16(std::u16string{u'x', char16_t{0xD800}})});
}

namespace {
// A UTF-16 string from raw units: a surrogate cannot be spelled in a literal.
[[nodiscard]] std::u16string units16(std::initializer_list<char16_t> list) {
    return std::u16string(list);
}
} // namespace

TEST_CASE("fs_walk_win: the UTF-16 floor compare is the byte order of the WTF-8 spelling", "[fs_walk][fs_win]") {
    const std::vector<std::u16string> names{
        u"",
        u"a",
        u"ab",
        u"b",
        u"\u00e9",
        u"\uffff",
        units16({0xD83D, 0xDE00}),         // a supplementary character: one four-byte code point
        units16({0xD83D}),                 // a lone high surrogate: the three-byte form ED A0 BD
        units16({0xDE00}),                 // a lone low surrogate
        units16({u'a', 0xD800}),
        units16({u'a', 0xD800, u'b'}),
        units16({0xDE00, 0xD83D}),         // low before high: two lone surrogates, never a pair
        u"\ud7ff",
        u"\ue000"};
    for (const auto& a : names) {
        for (const auto& b : names) {
            const std::string wa = wtf8_from_utf16(a);
            const std::string wb = wtf8_from_utf16(b);
            INFO("a=" << wa.size() << " bytes, b=" << wb.size() << " bytes");
            CHECK(compare_utf16_to_wtf8(a, wb) == (std::string_view{wa} <=> std::string_view{wb}));
            for (const bool inclusive : {false, true}) {
                const ListFloor floor{wb, inclusive};
                const bool by_string = wb.empty() || !(wa < wb || (wa == wb && !inclusive));
                CHECK(utf16_clears_floor(a, floor) == by_string);
            }
        }
    }
}

TEST_CASE("fs_walk_win: the decoder skips a name below the floor before it builds any string", "[fs_walk][fs_win]") {
    const std::u16string pair = units16({0xD83D, 0xDE00});
    const std::u16string lone = units16({u'b', 0xD800});
    const std::string b = batch({Rec{u"a"}, Rec{u"b"}, Rec{pair}, Rec{lone}});
    const ListFloor floor{"b", false};
    std::vector<std::string> asked;
    std::vector<std::string> built;
    CHECK(decode_dir_batch(
              bytes_of(b),
              [&built](DirEntry&& e) {
                  built.push_back(e.name);
                  return true;
              },
              [&asked](std::string_view name) {
                  asked.emplace_back(name);
                  return true;
              },
              [&floor](std::u16string_view units) { return utf16_clears_floor(units, floor); }) == BatchResult::more);
    // "a" and "b" never reach the string predicate: the floor refused them on their UTF-16 units alone.
    CHECK(asked == std::vector<std::string>{wtf8_from_utf16(pair), wtf8_from_utf16(lone)});
    CHECK(built == asked);
}

TEST_CASE("fs_walk_win: the decoder carries the attributes and the reparse tag, and a gap for a name no UTF-8 can spell",
          "[fs_walk][fs_win]") {
    constexpr std::uint32_t kReparse = 0x400;
    constexpr std::uint32_t kJunctionTag = 0xA0000003;
    const std::u16string lone = units16({u'x', 0xD800});
    const std::string b = batch({Rec{u"plain", kAttrArchive, 1, 0xDEAD}, // a tag with no reparse attribute is not read
                                 Rec{u"junction", 0x10 | kReparse, 2, kJunctionTag},
                                 Rec{u"cloud", 0x20 | kReparse | 0x400000, 3, 0x9000601A},
                                 Rec{lone, kAttrArchive, 4}, Rec{units16({0xD83D, 0xDE00}), kAttrArchive, 5}});
    ListResult out;
    REQUIRE(append_dir_batch(bytes_of(b), 16, out) == BatchResult::more);
    REQUIRE(out.entries.size() == 5);
    const auto hint = [](std::uint32_t attrs, std::uint32_t tag) { return (std::uint64_t{attrs} << 32) | tag; };
    CHECK(out.entries[0].leg_hint == hint(kAttrArchive, 0));
    CHECK(out.entries[1].leg_hint == hint(0x10 | kReparse, kJunctionTag));
    CHECK(out.entries[2].leg_hint == hint(0x20 | kReparse | 0x400000, 0x9000601A));
    CHECK(out.entries[3].leg_hint == hint(kAttrArchive, 0));
    CHECK(out.entries[3].gap == yuzu::shared::file_search::GapCause::name_too_long);
    // a valid supplementary pair is a name like any other
    CHECK_FALSE(out.entries[4].gap);
    for (std::size_t i : {0u, 1u, 2u})
        CHECK_FALSE(out.entries[i].gap);
    CHECK(has_unpaired_surrogate(lone));
    CHECK_FALSE(has_unpaired_surrogate(units16({0xD83D, 0xDE00})));
    CHECK(has_unpaired_surrogate(units16({0xDE00, 0xD83D})));
    CHECK_FALSE(has_unpaired_surrogate(u"plain"));
}

TEST_CASE("fs_walk_win: a name a page cannot take is not built into an entry; a name it can take is",
          "[fs_walk][fs_win][interrupted]") {
    const std::string b = batch({Rec{u"a"}, dot(u"."), Rec{u"b"}, Rec{u"c"}, Rec{u"d"}, Rec{u"e"}});
    const auto decode = [&b](const PageSelector& page, std::vector<std::string>& built) {
        return decode_dir_batch(
            bytes_of(b),
            [&built](DirEntry&& e) {
                built.push_back(e.name);
                return true;
            },
            [&page](std::string_view name) { return page.wants(name); });
    };

    // Floor "c", exclusive: a, b and c are not decoded into entries; d and e are. The chain is followed to its end
    // past the refused records.
    std::vector<std::string> built;
    CHECK(decode(PageSelector({"c", false}, 4), built) == BatchResult::more);
    CHECK(built == std::vector<std::string>{"d", "e"});

    // Positive control: with no floor every name is built, the dot entry still is not.
    built.clear();
    CHECK(decode(PageSelector({}, 9), built) == BatchResult::more);
    CHECK(built == std::vector<std::string>{"a", "b", "c", "d", "e"});

    // A full page (cap 2, three kept) refuses names above its largest kept one: d and e are refused, a to c are not.
    // A malformed record after refused ones is still malformed.
    PageSelector full({}, 2);
    for (const char* n : {"a", "b", "c"})
        full.add(DirEntry{n, Type::file});
    built.clear();
    CHECK(decode(full, built) == BatchResult::more);
    CHECK(built == std::vector<std::string>{"a", "b", "c"});
    std::string torn = b;
    torn.resize(torn.size() - 8);
    CHECK(decode_dir_batch(bytes_of(torn), [](DirEntry&&) { return true; },
                           [](std::string_view) { return false; }) == BatchResult::malformed);
}

TEST_CASE("fs_walk_win: a pass asks the stop hook before every batch and a true answer abandons it",
          "[fs_walk][fs_win][interrupted]") {
    const auto source = [] { return serve({batch({Rec{u"a"}}), batch({Rec{u"b"}}), batch({Rec{u"c"}})}); };
    const auto fill = [&source](const std::function<bool()>& stop, PageSet& set) {
        return fill_page_set(source(), set, stop, [](DirEntry&) {});
    };
    int asked = 0;
    // Positive control: a hook that never fires leaves the pass whole; it is asked before each of three batches and
    // before the end-of-directory answer.
    PageSet whole(ListFloor{}, kPageSetBytes);
    CHECK(fill([&asked] {
              ++asked;
              return false;
          },
              whole) == PassEnd::done);
    whole.seal();
    CHECK(names_of(whole.page({}, 9)) == std::vector<std::string>{"a", "b", "c"});
    CHECK(asked == 4);

    // Firing on the third ask abandons the pass after two batches.
    asked = 0;
    PageSet cut(ListFloor{}, kPageSetBytes);
    CHECK(fill([&asked] { return ++asked == 3; }, cut) == PassEnd::interrupted);
    CHECK(asked == 3);
    PageSet unasked(ListFloor{}, kPageSetBytes);
    CHECK(fill({}, unasked) == PassEnd::done); // an empty hook is never asked, so its pass is never interrupted
}

TEST_CASE("fs_walk_win: a cut pass continues at the next batch and fills the same set as one uninterrupted pass",
          "[fs_walk][fs_win][kept]") {
    const auto batches = [] {
        return std::vector<std::string>{batch({Rec{u"b"}, Rec{u"d"}}), batch({Rec{u"a"}, Rec{u"c"}}), batch({Rec{u"e"}})};
    };
    // One source and one set carried over every call, as the leg carries a Scan and a PageSet: a hook that is true on
    // every second ask cuts the pass before batches 2, 3 and the end-of-directory answer.
    const DirBatchSource source = serve(batches());
    PageSet set(ListFloor{}, kPageSetBytes);
    int asked = 0;
    const auto stop = [&asked] { return ++asked % 2 == 0; };
    std::size_t cuts = 0;
    PassEnd end = PassEnd::interrupted;
    while (end == PassEnd::interrupted) {
        end = fill_page_set(source, set, stop, [](DirEntry&) {});
        cuts += end == PassEnd::interrupted ? 1 : 0;
        REQUIRE(cuts < 10);
    }
    CHECK(end == PassEnd::done);
    CHECK(cuts == 3);
    set.seal();
    PageSet whole(ListFloor{}, kPageSetBytes);
    REQUIRE(fill_page_set(serve(batches()), whole, {}, [](DirEntry&) {}) == PassEnd::done);
    whole.seal();
    CHECK(names_of(set.page({}, 9)) == std::vector<std::string>{"a", "b", "c", "d", "e"});
    CHECK(names_of(set.page({}, 9)) == names_of(whole.page({}, 9)));
}

TEST_CASE("fs_walk_win: a malformed batch or a failed source is a failed pass, never a short page",
          "[fs_walk][fs_win]") {
    PassEnd end = PassEnd::done;
    CHECK(page_over(serve({batch({Rec{u"a"}}), std::string(10, 'x')}), {}, 8, &end).entries.empty());
    CHECK(end == PassEnd::failed);
    end = PassEnd::done;
    CHECK(page_over(serve({batch({Rec{u"a"}}), batch({Rec{u"b"}})}, 1), {}, 8, &end).entries.empty());
    CHECK(end == PassEnd::failed);
}

TEST_CASE("fs_walk_win: the no-reparse opener's drive letter is an ASCII letter", "[fs_walk][fs_win]") {
    for (const wchar_t c : {L'A', L'Z', L'a', L'z'}) {
        INFO("letter " << static_cast<unsigned>(c));
        CHECK(yuzu::win::is_drive_letter(c));
    }
    // The characters just outside each range, a digit, the separators, NUL and two letters that only look
    // like ASCII ones (Cyrillic A, fullwidth A).
    for (const wchar_t c : {L'@', L'[', L'`', L'{', L'1', L'/', L':', L'\0', wchar_t{0x0410}, wchar_t{0xFF21}}) {
        INFO("non-letter " << static_cast<unsigned>(c));
        CHECK_FALSE(yuzu::win::is_drive_letter(c));
    }
}

TEST_CASE("fs_walk_win: the walk's drive paths take the one drive-letter rule", "[fs_walk][fs_win]") {
    CHECK(is_drive_root_walk_path("c:/"));
    CHECK_FALSE(is_drive_root_walk_path("1:/"));
    CHECK_FALSE(is_drive_root_walk_path("\xC3:/")); // a high byte is no letter
    CHECK(win_detail::is_drive_relative_walk_path("Z:/x"));
    CHECK_FALSE(win_detail::is_drive_relative_walk_path("@:/x"));
}

TEST_CASE("fs_walk_win: a path that names a data stream is invalid for a content read and refused for a listing",
          "[fs_walk][fs_win]") {
    using fs_read::ReadStatus;
    for (const std::string_view p : {"C:/dir/file.txt:stream", "C:/file:s:$DATA", "C:/dir::$INDEX_ALLOCATION", "C:/a:b/c"}) {
        INFO(p);
        CHECK(names_data_stream(p));
        CHECK(content_path_status(p) == ReadStatus::invalid);
        CHECK_FALSE(native_path_from_walk(p));
        int asked = 0;
        CHECK(dir_open_of(p, [&](char) { ++asked; return DriveClass::fixed; }) == DirOpen::refused);
        CHECK(asked == 0); // refused before the drive type is asked
    }
    for (const std::string_view p : {"C:/", "C:/dir/file.txt", "c:/a b/c"}) {
        INFO(p);
        CHECK_FALSE(names_data_stream(p));
        CHECK(content_path_status(p) == ReadStatus::ok);
    }
}

TEST_CASE("fs_walk_win: a volume root's own handle is accepted only as a directory that is not a reparse point",
          "[fs_walk][fs_win]") {
    using yuzu::win::root_attributes_accepted;
    constexpr std::uint32_t kDirectory = 0x10;    // FILE_ATTRIBUTE_DIRECTORY
    constexpr std::uint32_t kReparsePoint = 0x400; // FILE_ATTRIBUTE_REPARSE_POINT
    constexpr std::uint32_t kArchive = 0x20;      // FILE_ATTRIBUTE_ARCHIVE, a plain file
    CHECK(root_attributes_accepted(true, kDirectory));
    CHECK_FALSE(root_attributes_accepted(true, kDirectory | kReparsePoint)); // a junction or mount point
    CHECK_FALSE(root_attributes_accepted(true, kArchive));                   // not a directory
    CHECK_FALSE(root_attributes_accepted(true, 0));
    CHECK_FALSE(root_attributes_accepted(false, kDirectory)); // the attribute query failed
}

TEST_CASE("fs_walk_win: a bare drive root is exactly X:/", "[fs_walk][fs_win]") {
    static_assert(is_drive_root_walk_path("C:/"));
    static_assert(!is_drive_root_walk_path("C:/x"));
    for (const std::string_view root : {std::string_view{"C:/"}, std::string_view{"c:/"}, std::string_view{"Z:/"}}) {
        INFO("root: " << root);
        CHECK(is_drive_root_walk_path(root));
    }
    const std::string_view not_roots[] = {
        "", "C:", "C:/x", "/", "C:\\", "1:/", "C://", ":/", "C:/Program Files", "//srv/share", kRootWithNul};
    for (const std::string_view p : not_roots) {
        INFO("path of " << p.size() << " bytes: " << p);
        CHECK_FALSE(is_drive_root_walk_path(p));
    }
}

TEST_CASE("fs_walk_win: the per-open gate asks about a bare root's own drive on every call", "[fs_walk][fs_win]") {
    std::vector<char> asked;
    DriveClass answer = DriveClass::fixed;
    const DriveClassTest test = [&](char d) {
        asked.push_back(d);
        return answer;
    };
    CHECK(volume_is_fixed("c:/", test));
    answer = DriveClass::not_fixed;
    CHECK_FALSE(volume_is_fixed("c:/", test));
    answer = DriveClass::unknown;
    CHECK_FALSE(volume_is_fixed("c:/", test));
    CHECK(asked == std::vector<char>{'C', 'C', 'C'});

    asked.clear();
    CHECK_FALSE(volume_is_fixed(kRootWithNul, test)); // not a root: refused without asking
    CHECK(asked.empty());
}

TEST_CASE("fs_walk_win: the walker joins a name under a drive root with one separator", "[fs_walk][fs_win]") {
    CHECK(walk_detail::join("C:/", "Users") == "C:/Users");
    CHECK(walk_detail::join("C:/Users", "Public") == "C:/Users/Public");
}

TEST_CASE("fs_walk_win: which open a listing takes", "[fs_walk][fs_win]") {
    std::vector<char> asked;
    DriveClass answer = DriveClass::fixed;
    const DriveClassTest test = [&](char d) {
        asked.push_back(d);
        return answer;
    };

    // A fixed drive: a bare root is opened as the root, anything below it relative to it; the drive asked
    // about is the path's own, once per call.
    CHECK(dir_open_of("C:/", test) == DirOpen::volume_root);
    CHECK(dir_open_of("c:/", test) == DirOpen::volume_root);
    CHECK(asked == std::vector<char>{'C', 'C'});
    asked.clear();
    CHECK(dir_open_of("C:/Program Files", test) == DirOpen::below_root);
    CHECK(asked == std::vector<char>{'C'});

    // A drive that is not fixed, or whose type cannot be told, refuses a root and a path below it alike,
    // after asking once.
    for (const DriveClass c : {DriveClass::not_fixed, DriveClass::unknown}) {
        answer = c;
        for (const char* path : {"C:/", "C:/Program Files"}) {
            asked.clear();
            INFO("path: " << path);
            CHECK(dir_open_of(path, test) == DirOpen::refused);
            CHECK(asked == std::vector<char>{'C'});
        }
    }

    // A spelling that is neither a root nor a path below one is refused without asking.
    answer = DriveClass::fixed;
    asked.clear();
    for (const std::string_view path : {std::string_view{""}, std::string_view{"C:"}, std::string_view{"/"},
                                        std::string_view{"//srv/share/x"}, std::string_view{"C:\\x"},
                                        std::string_view{"C:/x\xFF"}, kRootWithNul}) {
        INFO("path of " << path.size() << " bytes");
        CHECK(dir_open_of(path, test) == DirOpen::refused);
    }
    CHECK(asked.empty());
}

TEST_CASE("fs_walk_win: a leg that refuses reparse directories types every reparse entry a link", "[fs_walk][fs_win]") {
    namespace wr = win_rules;
    namespace cfs = yuzu::agent::confined_fs;
    constexpr std::uint32_t kDir = 0x10, kReparse = 0x400, kRecall = 0x40000;
    constexpr std::uint32_t kCloudDir = 0x9000001A; // a cloud-family tag (the mask, never one value)

    // Under `refuse`, the reparse attribute alone decides: a junction, a symlink, a cloud folder and an unknown tag
    // are all links, and none is a gap (the walk counts a link and never opens it).
    for (const std::uint32_t tag : {wr::kTagMountPoint, wr::kTagSymlink, kCloudDir, 0x12345678u}) {
        INFO("tag " << tag);
        const wr::Listed l = wr::classify_for(cfs::ReparseDirs::refuse, kDir | kReparse, tag);
        CHECK(l.type == DirEntry::Type::link);
        CHECK_FALSE(l.gap.has_value());
    }
    // Without the reparse attribute the two policies agree, a placeholder directory's gap included.
    for (const cfs::ReparseDirs policy : {cfs::ReparseDirs::refuse, cfs::ReparseDirs::allow_populated_cloud}) {
        CHECK(wr::classify_for(policy, kDir, 0).type == DirEntry::Type::dir);
        CHECK(wr::classify_for(policy, 0, 0).type == DirEntry::Type::file);
        CHECK(wr::classify_for(policy, kDir | kRecall, 0).gap == yuzu::shared::file_search::GapCause::dataless);
    }
    // A leg that admits populated cloud directories reads the tag: the same cloud entry is a directory to enter.
    CHECK(wr::classify_for(cfs::ReparseDirs::allow_populated_cloud, kDir | kReparse, kCloudDir).type ==
          DirEntry::Type::dir);
    CHECK(wr::classify_for(cfs::ReparseDirs::allow_populated_cloud, kDir | kReparse, wr::kTagMountPoint).type ==
          DirEntry::Type::link);
    // A name no UTF-8 can spell is a gap whatever the policy says about the entry.
    CHECK(wr::classify_for(cfs::ReparseDirs::refuse, kDir | kReparse, wr::kTagMountPoint, true).gap ==
          yuzu::shared::file_search::GapCause::name_too_long);
    CHECK(wr::classify_for(cfs::ReparseDirs::allow_populated_cloud, 0, 0, true).gap ==
          yuzu::shared::file_search::GapCause::name_too_long);
}

TEST_CASE("fs_walk_win: a failed open reads in the walk's two vocabularies", "[fs_walk][fs_win]") {
    namespace wr = win_rules;
    namespace cfs = yuzu::agent::confined_fs;
    const auto f = wr::failure_of(cfs::Reason::OsError, 2, 0); // ERROR_FILE_NOT_FOUND
    CHECK(f.root == RootState::not_found);
    CHECK(f.list == ListError::unreadable);
    CHECK(wr::failure_of(cfs::Reason::OsError, 5, 0).list == ListError::permission_denied);
    CHECK(wr::failure_of(cfs::Reason::ReparseRejected, 0, wr::kTagMountPoint).root == RootState::is_link);
    CHECK(wr::dataless_failure().list == ListError::dataless);
    CHECK(wr::dataless_failure().root == RootState::other);
}

TEST_CASE("fs_walk_win: the components of a walk path below its drive", "[fs_walk][fs_win]") {
    using V = std::vector<std::string>;
    CHECK(walk_components("C:/") == V{});
    CHECK(walk_components("c:/Program Files") == V{"Program Files"});
    CHECK(walk_components("C:/a/b/c") == V{"a", "b", "c"});
    CHECK(walk_components("C:/a/b/") == V{"a", "b"}); // a trailing separator adds no segment
    // The opener refuses these; the split keeps them.
    CHECK(walk_components("C://a") == V{"", "a"});
    CHECK(walk_components("C:/a/../b") == V{"a", "..", "b"});
    for (const std::string_view path : {std::string_view{""}, std::string_view{"C:"}, std::string_view{"/"},
                                        std::string_view{"//srv/share/x"}, std::string_view{"C:\\x"},
                                        std::string_view{"C:/x:stream"}, std::string_view{"1:/x"}, kRootWithNul}) {
        INFO("path of " << path.size() << " bytes");
        CHECK_FALSE(walk_components(path).has_value());
    }
}

TEST_CASE("fs_walk_win: the components of a walk path are WTF-8 or there are none", "[fs_walk][fs_win]") {
    using V = std::vector<std::string>;
    for (const std::string_view path :
         {std::string_view{"C:/a/\x80"}, std::string_view{"C:/\xC0\xAF"}, std::string_view{"C:/a\xE2\x82"},
          std::string_view{"C:/\xF4\x90\x80\x80"}, std::string_view{"C:/\xED\xA0\x80\xED\xB0\x80"},
          std::string_view{"C:/\xFF"}}) {
        INFO("path of " << path.size() << " bytes");
        CHECK_FALSE(walk_components(path).has_value());
    }
    CHECK(walk_components("C:/caf\xC3\xA9/x") == V{"caf\xC3\xA9", "x"});
    CHECK(walk_components("C:/\xF0\x9F\x98\x80/x") == V{"\xF0\x9F\x98\x80", "x"}); // a 4-byte sequence
    CHECK(walk_components("C:/\xED\xA0\x80") == V{"\xED\xA0\x80"});                  // an unpaired surrogate is WTF-8
}

TEST_CASE("fs_walk_win: the creation time of a directory is the microseconds its identity carries",
          "[fs_walk][fs_win]") {
    constexpr std::uint64_t kEpoch = 116444736000000000; // 1970-01-01 in FILETIME ticks
    CHECK(birth_micros_from_filetime(0) == 0);           // a volume that keeps none
    CHECK(birth_micros_from_filetime(1) == 0);           // 1601: before the epoch
    CHECK(birth_micros_from_filetime(kEpoch) == 0);      // the epoch itself is the OS saying it does not know
    CHECK(birth_micros_from_filetime(kEpoch + 10'000'000) == 1'000'000);
    CHECK(birth_micros_from_filetime(kEpoch + 10'000'000 + 19) == 1'000'001); // below a microsecond is cut
    CHECK(birth_micros_from_filetime(kEpoch + 800'000'000'000'000'000ULL) == 0); // past kBirthMicrosMax
}

TEST_CASE("fs_walk_win: a pass over a directory fills the page set and says how it ended", "[fs_walk][fs_win]") {
    const auto source = [] {
        return serve({batch({Rec{u"b"}, Rec{u"d"}, dot(u".")}), batch({Rec{u"a"}, Rec{u"c"}, Rec{u"e"}, dot(u"..")})});
    };
    const auto names = [](const ListResult& r) { return names_of(r); };
    int typed = 0;
    const auto finish = [&typed](DirEntry& e) {
        ++typed;
        e.file_id = 7;
    };

    PageSet set(ListFloor{}, kPageSetBytes);
    CHECK(fill_page_set(source(), set, {}, finish) == PassEnd::done);
    set.seal();
    CHECK(typed == 5); // every real entry, no dot entry
    const ListResult all = set.page({}, 9);
    CHECK(names(all) == std::vector<std::string>{"a", "b", "c", "d", "e"});
    CHECK(all.entries.front().file_id == 7);
    CHECK(names(set.page({"b", false}, 2)) == std::vector<std::string>{"c", "d"});

    // A floor: a name at or below it is never typed.
    typed = 0;
    PageSet above(ListFloor{"c", false}, kPageSetBytes);
    CHECK(fill_page_set(source(), above, {}, finish) == PassEnd::done);
    CHECK(typed == 2);
    above.seal();
    CHECK(names(above.page({"c", false}, 9)) == std::vector<std::string>{"d", "e"});

    // The stop hook is asked before every batch: three asks for two batches and the end, and a true answer on the
    // second abandons the pass after one batch.
    int asked = 0;
    PageSet whole(ListFloor{}, kPageSetBytes);
    CHECK(fill_page_set(source(), whole, [&asked] { return ++asked < 0; }, finish) == PassEnd::done);
    CHECK(asked == 3);
    asked = 0;
    PageSet cut(ListFloor{}, kPageSetBytes);
    CHECK(fill_page_set(source(), cut, [&asked] { return ++asked == 2; }, finish) == PassEnd::interrupted);
    CHECK(asked == 2);

    // A failed source and a malformed batch are a failed pass, never a short page.
    PageSet failed(ListFloor{}, kPageSetBytes);
    CHECK(fill_page_set(serve({batch({Rec{u"a"}})}, 1), failed, {}, finish) == PassEnd::failed);
    PageSet bad(ListFloor{}, kPageSetBytes);
    CHECK(fill_page_set(serve({batch({Rec{u"a"}}), std::string(10, 'x')}), bad, {}, finish) == PassEnd::failed);
}

// ---- Windows only: the real leg over a real tree ----

#if defined(_WIN32)

namespace fs = std::filesystem;

namespace {

void write_file(const fs::path& p, const std::string& body) {
    std::ofstream f(p, std::ios::binary);
    f << body;
}

/// A salted scratch tree. `root` is canonical, so no component of it is a reparse point: the system
/// temp directory can itself be reached through one, and a leg that follows none would otherwise refuse
/// the test's own root.
struct WinTree {
    yuzu::test::TempDir tmp{"yuzu_test_cfw_"};
    fs::path root;

    WinTree() {
        REQUIRE(fs::create_directory(tmp.path));
        root = fs::canonical(tmp.path);
    }
};

[[nodiscard]] std::string walk_of(const fs::path& p) {
    return walk_path_from_native(wtf8_from_utf16(p.generic_u16string()));
}

/// The real leg over the real tree, with the volume test fixed to `fixed` so these cases do not depend
/// on the type of the drive the runner's temp directory happens to sit on; the live GetDriveTypeW wiring
/// has its own case below.
[[nodiscard]] FsOps real_ops() {
    return make_fs_ops([](char) { return DriveClass::fixed; });
}

/// A WinDirLeg over the drive of `any`, whose walk paths are `X:/...` and whose frame 0 is the volume root, with the
/// drive judged fixed (the drive class is the volume rule's own case).
[[nodiscard]] std::unique_ptr<WinDirLeg> leg_over(const fs::path& any, WinDirLegOptions options = {}) {
    const auto drive = drive_of_walk_path(walk_of(any));
    REQUIRE(drive.has_value());
    return std::make_unique<WinDirLeg>(
        std::string{*drive, ':', '\\'}, std::vector<std::string>{},
        [](const std::string& dir) { return walk_components(dir); }, std::move(options));
}

/// What the volume itself says about a directory, read through a handle the test opened on its own: the identity a
/// listing of it reports (device and file id as the one id policy gives them, creation stamp in microseconds).
struct VolumeSays {
    std::uint64_t dev{0};
    std::uint64_t file_id{0}; // 0 where the filesystem's ids are not stable
    std::uint64_t birth{0};
    bool stable{false};
};

[[nodiscard]] VolumeSays volume_says(const fs::path& dir) {
    const yuzu::win::NoReparseHandle h{::CreateFileW(dir.c_str(), FILE_READ_ATTRIBUTES,
                                                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                                     OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr)};
    REQUIRE(h.get() != INVALID_HANDLE_VALUE);
    FILE_ID_INFO id{};
    REQUIRE(::GetFileInformationByHandleEx(h.get(), FileIdInfo, &id, sizeof(id)));
    FILE_BASIC_INFO basic{};
    REQUIRE(::GetFileInformationByHandleEx(h.get(), FileBasicInfo, &basic, sizeof(basic)));
    wchar_t fs_name[MAX_PATH + 1] = {};
    REQUIRE(::GetVolumeInformationByHandleW(h.get(), nullptr, 0, nullptr, nullptr, nullptr, fs_name, MAX_PATH + 1));
    VolumeSays out;
    out.stable = std::wstring_view{fs_name} == L"NTFS";
    out.dev = id.VolumeSerialNumber;
    std::uint64_t low = 0, high = 0;
    std::memcpy(&low, id.FileId.Identifier, sizeof(low));
    std::memcpy(&high, id.FileId.Identifier + 8, sizeof(high));
    out.file_id = win_rules::stable_id(out.stable, low, high);
    out.birth = birth_micros_from_filetime(static_cast<std::uint64_t>(basic.CreationTime.QuadPart));
    return out;
}

/// Nothing when `ec` is clear, SKIP when only a missing privilege stopped a symbolic link (no
/// developer mode on the runner), FAIL for anything else: a set-up defect must not read as a skip.
void require_link_or_skip(const std::error_code& ec) {
    if (!ec)
        return;
    if (ec.value() == static_cast<int>(ERROR_PRIVILEGE_NOT_HELD))
        SKIP("creating a symbolic link needs a privilege this account does not hold");
    FAIL("could not create a symbolic link: " << ec.message());
}

} // namespace

TEST_CASE("fs_walk_win leg: a symbolic link inside the tree is reported as a link and never entered or opened",
          "[runtime][fs_walk][fs_win]") {
    WinTree t;
    const fs::path target = t.root / "target";
    REQUIRE(fs::create_directory(target));
    write_file(target / "secret.jar", "secret");
    write_file(t.root / "real.jar", "real");

    std::error_code ec;
    fs::create_directory_symlink(target, t.root / "dlink", ec);
    require_link_or_skip(ec);
    fs::create_symlink(t.root / "real.jar", t.root / "flink.jar", ec);
    require_link_or_skip(ec);

    const FsOps ops = real_ops();
    const ListResult top = ops.list(walk_of(t.root), 100);
    REQUIRE_FALSE(top.error);
    const auto types = by_name(top);
    CHECK(types.at("dlink") == Type::link);
    CHECK(types.at("flink.jar") == Type::link);
    CHECK(types.at("real.jar") == Type::file);

    CHECK(ops.list(walk_of(t.root / "dlink"), 100).error);
    CHECK_FALSE(ops.open_file(walk_of(t.root / "dlink" / "secret.jar")).has_value());
    CHECK_FALSE(ops.open_file(walk_of(t.root / "flink.jar")).has_value()); // a link leaf is never opened
    CHECK(ops.open_file(walk_of(t.root / "real.jar")).has_value());        // the control
}

TEST_CASE("fs_walk_win leg: a file reached only through a junction is never opened",
          "[runtime][fs_walk][fs_win]") {
    WinTree t;
    const fs::path target = t.root / "target";
    REQUIRE(fs::create_directory(target));
    write_file(target / "secret.jar", "secret");
    const fs::path link = t.root / "link";
    REQUIRE(yuzu::test::create_junction(link, target));
    yuzu::test::JunctionCleanup cleanup{link};

    const FsOps ops = real_ops();
    CHECK_FALSE(ops.open_file(walk_of(link / "secret.jar")).has_value()); // through the junction: refused
    const auto direct = ops.open_file(walk_of(target / "secret.jar"));     // the same bytes by their real path
    REQUIRE(direct.has_value());
    CHECK(direct->size == 6);
    CHECK_FALSE(ops.open_file(walk_of(t.root / "absent.jar")).has_value());
    CHECK_FALSE(ops.open_file(walk_of(target)).has_value()); // a directory is not a file
}

TEST_CASE("fs_walk_win leg: a directory swapped for a junction after its listing is never listed through it",
          "[runtime][fs_walk][fs_win]") {
    WinTree t;
    const fs::path dir = t.root / "dir";
    REQUIRE(fs::create_directory(dir));
    write_file(dir / "inside.jar", "inside");
    const fs::path victim = t.root / "victim";
    REQUIRE(fs::create_directory(victim));
    write_file(victim / "secret.jar", "secret");

    const FsOps ops = real_ops();
    const ListResult before = ops.list(walk_of(dir), 100);
    REQUIRE_FALSE(before.error);
    CHECK(names_of(before) == std::vector<std::string>{"inside.jar"});

    // The planter's step: the listed directory is moved away and a junction to the victim takes its name. The leg
    // opened the directory with FILE_SHARE_DELETE, so the move is expected to succeed under its held handle.
    std::error_code ec;
    fs::rename(dir, t.root / "dir_old", ec);
    REQUIRE_FALSE(ec);
    REQUIRE(yuzu::test::create_junction(dir, victim));
    yuzu::test::JunctionCleanup cleanup{dir};

    // The leg that listed `dir` holds the directory it opened: it never lists the junction's target.
    const std::vector<std::string> held = names_of(ops.list(walk_of(dir), 100));
    CHECK(std::ranges::find(held, "secret.jar") == held.end());

    // The next leg meets the junction, and refuses it.
    const FsOps next = real_ops();
    const ListResult after = next.list(walk_of(dir), 100);
    CHECK(after.error);
    CHECK(after.entries.empty());
    CHECK_FALSE(next.open_file(walk_of(dir / "secret.jar")).has_value());
}

TEST_CASE("fs_walk_win leg: list honours the per-directory cap and reports truncation",
          "[runtime][fs_walk][fs_win]") {
    WinTree t;
    for (const char* name : {"a.jar", "b.jar", "c.jar", "d.jar", "e.jar"})
        write_file(t.root / name, "x");
    const FsOps ops = real_ops();

    const ListResult cut = ops.list(walk_of(t.root), 3);
    CHECK_FALSE(cut.error);
    CHECK(cut.truncated);
    CHECK(cut.entries.size() == 3);

    const ListResult exact = ops.list(walk_of(t.root), 5);
    CHECK_FALSE(exact.truncated);
    CHECK(names_of(exact) == std::vector<std::string>{"a.jar", "b.jar", "c.jar", "d.jar", "e.jar"});

    CHECK_FALSE(ops.list(walk_of(t.root), 50000).truncated);
    // A directory that is not there, and one that is a file, are errors.
    CHECK(ops.list(walk_of(t.root / "absent"), 10).error);
    CHECK(ops.list(walk_of(t.root / "a.jar"), 10).error);
}

TEST_CASE("fs_walk_win leg: read_at returns exact ranges and a short read only at end of file",
          "[runtime][fs_walk][fs_win]") {
    WinTree t;
    std::string body(100, '\0');
    for (std::size_t i = 0; i < body.size(); ++i)
        body[i] = static_cast<char>('a' + i % 26);
    write_file(t.root / "lib.dll", body);

    const FsOps ops = real_ops();
    const auto view = ops.open_file(walk_of(t.root / "lib.dll"));
    REQUIRE(view.has_value());
    CHECK(view->size == 100);
    CHECK(view->mtime > 1600000000); // a real, recent last-write time as Unix seconds

    const auto head = view->read_at(0, 10);
    REQUIRE(head.has_value());
    CHECK(*head == body.substr(0, 10));
    const auto mid = view->read_at(37, 41);
    REQUIRE(mid.has_value());
    CHECK(*mid == body.substr(37, 41));
    const auto all = view->read_at(0, 100);
    REQUIRE(all.has_value());
    CHECK(*all == body);
    const auto tail = view->read_at(95, 10);
    REQUIRE(tail.has_value());
    CHECK(*tail == body.substr(95)); // five bytes: a short read only because the file ended
    const auto at_end = view->read_at(100, 10);
    REQUIRE(at_end.has_value());
    CHECK(at_end->empty());
    const auto past = view->read_at(1000000, 1);
    REQUIRE(past.has_value());
    CHECK(past->empty());
    const auto again = view->read_at(0, 10); // the positioned read leaves nothing behind
    REQUIRE(again.has_value());
    CHECK(*again == body.substr(0, 10));

    // A request over the per-call bound is refused, never cut.
    CHECK_FALSE(view->read_at(0, kMaxReadAt + 1).has_value());

    // An empty file is a view of size 0 that reads empty.
    write_file(t.root / "empty.dll", "");
    const auto empty = ops.open_file(walk_of(t.root / "empty.dll"));
    REQUIRE(empty.has_value());
    CHECK(empty->size == 0);
    const auto nothing = empty->read_at(0, 8);
    REQUIRE(nothing.has_value());
    CHECK(nothing->empty());
}

TEST_CASE("fs_walk_win leg: unchanged() turns false after the file is rewritten or resized",
          "[runtime][fs_walk][fs_win]") {
    WinTree t;
    const fs::path p = t.root / "lib.dll";
    const FsOps ops = real_ops();

    { // resized: a longer file
        write_file(p, "0123456789");
        const auto view = ops.open_file(walk_of(p));
        REQUIRE(view.has_value());
        CHECK(view->unchanged());
        {
            std::ofstream f(p, std::ios::binary | std::ios::app);
            f << "more";
        }
        CHECK_FALSE(view->unchanged());
    }
    { // resized: a shorter file
        write_file(p, "0123456789");
        const auto view = ops.open_file(walk_of(p));
        REQUIRE(view.has_value());
        fs::resize_file(p, 5);
        CHECK_FALSE(view->unchanged());
    }
    { // rewritten in place at the same size: only the last-write time tells. It is set outright rather
      // than waited for, so the case does not depend on the clock's tick.
        write_file(p, "0123456789");
        const auto view = ops.open_file(walk_of(p));
        REQUIRE(view.has_value());
        CHECK(view->unchanged());
        const auto before = fs::last_write_time(p);
        write_file(p, "ABCDEFGHIJ");
        fs::last_write_time(p, before + std::chrono::seconds(2));
        CHECK_FALSE(view->unchanged());
    }
    { // not touched: still unchanged however often it is asked
        write_file(p, "0123456789");
        const auto view = ops.open_file(walk_of(p));
        REQUIRE(view.has_value());
        CHECK(view->unchanged());
        CHECK(view->unchanged());
    }
}

TEST_CASE("fs_walk_win leg: paths with non-ASCII and unpaired-surrogate names round-trip",
          "[runtime][fs_walk][fs_win]") {
    WinTree t;
    const std::vector<std::u16string> dirs = {
        u"pr\u00F6gram",
        u"\u65E5\u672C",
        u"\U0001F600",
        std::u16string{u"lone"} + static_cast<char16_t>(0xD800), // an unpaired surrogate: NTFS allows it
        std::u16string{u"lone"} + static_cast<char16_t>(0xDFFF),
    };
    for (const auto& d : dirs) {
        const fs::path dir = t.root / std::wstring(d.begin(), d.end());
        REQUIRE(fs::create_directory(dir));
        write_file(dir / "lib.dll", "payload-" + wtf8_from_utf16(d).substr(0, 4));
    }

    const FsOps ops = real_ops();
    const ListResult top = ops.list(walk_of(t.root), 100);
    REQUIRE_FALSE(top.error);
    REQUIRE(top.entries.size() == dirs.size());
    for (const auto& d : dirs) {
        const std::string name = wtf8_from_utf16(d);
        const auto types = by_name(top);
        REQUIRE(types.contains(name)); // the listed name is the directory's own, not a lossy one
        CHECK(types.at(name) == Type::dir);

        // The name that was listed opens the directory it came from, and the file in it.
        const std::string dir_walk = walk_of(t.root) + "/" + name;
        const ListResult inside = ops.list(dir_walk, 100);
        REQUIRE_FALSE(inside.error);
        CHECK(names_of(inside) == std::vector<std::string>{"lib.dll"});
        const auto view = ops.open_file(dir_walk + "/lib.dll");
        REQUIRE(view.has_value());
        const auto bytes = view->read_at(0, 64);
        REQUIRE(bytes.has_value());
        CHECK(*bytes == "payload-" + name.substr(0, 4));
    }
}

TEST_CASE("fs_walk_win leg: a volume that is not fixed is refused when its root opens, and a file open asks again",
          "[runtime][fs_walk][fs_win]") {
    WinTree t;
    write_file(t.root / "a.jar", "x");
    const std::string dir = walk_of(t.root);
    const std::string file = walk_of(t.root / "a.jar");
    const char drive = static_cast<char>(std::toupper(static_cast<unsigned char>(dir[0])));

    // A volume that is not fixed, or whose type cannot be told, refuses the listing and the file open
    // alike; the drive it is asked about is the path's own, once for the leg's root and once per file open.
    for (const DriveClass c : {DriveClass::not_fixed, DriveClass::unknown}) {
        std::vector<char> asked;
        const FsOps ops = make_fs_ops([&](char d) {
            asked.push_back(d);
            return c;
        });
        const ListResult listing = ops.list(dir, 100);
        CHECK(listing.error);
        CHECK(listing.entries.empty());
        CHECK_FALSE(ops.open_file(file).has_value());
        CHECK(asked == std::vector<char>{drive, drive});
    }

    // The staged step: the same leg, fixed when its root opened and used, then the drive stops being fixed
    // (SUBST, a disk swap). A listing goes on from the root handle the leg holds, which no drive letter can move,
    // and the drive is not asked again for it; a file open resolves the drive letter again, so it is asked and refused.
    std::size_t asked_now = 0;
    DriveClass now = DriveClass::fixed;
    const FsOps ops = make_fs_ops([&](char) {
        ++asked_now;
        return now;
    });
    REQUIRE_FALSE(ops.list(dir, 100).error);
    REQUIRE(ops.open_file(file).has_value());
    CHECK(asked_now == 2); // once for the leg's root, once for the file
    now = DriveClass::not_fixed;
    CHECK_FALSE(ops.list(dir, 100).error);
    CHECK(asked_now == 2);
    CHECK_FALSE(ops.open_file(file).has_value());
    CHECK(asked_now == 3);

    // The live wiring (GetDriveTypeW through drive_class_from_type) opens this tree when its drive is fixed.
    const wchar_t root[] = {static_cast<wchar_t>(drive), L':', L'\\', L'\0'};
    if (GetDriveTypeW(root) != DRIVE_FIXED)
        SKIP("the temporary directory is not on a fixed drive");
    const FsOps live = make_fs_ops(live_drive_class);
    CHECK_FALSE(live.list(dir, 100).error);
    CHECK(live.open_file(file).has_value());
}

TEST_CASE("fs_walk_win: an attribute-only handle carries no data right, and the default open still reads (P8)",
          "[fs_walk][fs_win]") {
    WinTree t;
    write_file(t.root / "a.bin", "abcdef");
    const auto wide = native_path_from_walk(walk_of(t.root / "a.bin"));
    REQUIRE(wide.has_value());
    const std::wstring path = win_detail::to_wstring(*wide);

    const auto probe = yuzu::win::open_file_no_reparse(path, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                                       FILE_READ_ATTRIBUTES | SYNCHRONIZE);
    REQUIRE(probe.status == yuzu::win::NoReparseOpen::ok);
    char buf[16] = {};
    DWORD got = 0;
    CHECK_FALSE(ReadFile(probe.file.get(), buf, sizeof buf, &got, nullptr));
    CHECK(GetLastError() == ERROR_ACCESS_DENIED); // no data right was asked for
    CHECK(content_stamp(probe.file.get()).has_value()); // the attributes are still readable

    // The opener adds SYNCHRONIZE itself: an attribute-only mask without it is not `unsupported`.
    const auto bare = yuzu::win::open_file_no_reparse(path, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                                      FILE_READ_ATTRIBUTES);
    CHECK(bare.status == yuzu::win::NoReparseOpen::ok);

    const auto data = yuzu::win::open_file_no_reparse(path); // the existing two-argument form
    REQUIRE(data.status == yuzu::win::NoReparseOpen::ok);
    REQUIRE(ReadFile(data.file.get(), buf, sizeof buf, &got, nullptr));
    CHECK(got == 6);
}

TEST_CASE("fs_walk_win: open_for_content says why a file did not open, and open_regular_file answers as before (P3)",
          "[fs_walk][fs_win]") {
    using fs_read::ReadStatus;
    WinTree t;
    const fs::path target = t.root / "target";
    REQUIRE(fs::create_directory(target));
    write_file(target / "secret.txt", "secret");
    write_file(t.root / "plain.txt", "plain");
    const fs::path link = t.root / "link";
    REQUIRE(yuzu::test::create_junction(link, target));
    yuzu::test::JunctionCleanup cleanup{link};

    const DriveClassTest fixed = [](char) { return DriveClass::fixed; };
    const auto reason = [&](const std::string& walk_path) {
        const auto opened = open_for_content(walk_path, fixed);
        return opened ? ReadStatus::ok : opened.error();
    };

    {
        const auto plain = open_for_content(walk_of(t.root / "plain.txt"), fixed);
        REQUIRE(plain.has_value());
        const auto stamp = content_stamp(plain->get());
        REQUIRE(stamp.has_value());
        CHECK(stamp->size == 5);
        CHECK(stamp->mtime_s > 1600000000); // a real, recent last-write time as Unix seconds

        // The change time is FileBasicInfo.ChangeTime of the same handle, converted as the last-write time is.
        FILE_BASIC_INFO basic{};
        REQUIRE(GetFileInformationByHandleEx(plain->get(), FileBasicInfo, &basic, sizeof basic));
        const auto change = static_cast<std::uint64_t>(basic.ChangeTime.QuadPart);
        CHECK(stamp->ctime_s == unix_seconds_from_filetime(change));
        CHECK(stamp->ctime_ns == static_cast<std::int64_t>(change % 10000000u) * 100);
        CHECK(content_stamp(plain->get()) == stamp); // two stamps of an untouched file agree
    }
    CHECK(reason(walk_of(link / "secret.txt")) == ReadStatus::refused); // a junction at an ancestor
    CHECK(reason(walk_of(link)) == ReadStatus::refused);                // a junction as the leaf: a directory to the kernel
    CHECK(reason(walk_of(target)) == ReadStatus::refused);              // a directory leaf: refused by the kernel
    CHECK(reason(walk_of(t.root / "absent.txt")) == ReadStatus::not_found);
    CHECK(reason("relative\\path") == ReadStatus::refused);              // not a walk path
    const auto not_fixed = open_for_content(walk_of(t.root / "plain.txt"), [](char) { return DriveClass::not_fixed; });
    REQUIRE_FALSE(not_fixed.has_value());
    CHECK(not_fixed.error() == ReadStatus::mount_refused);

    // open_regular_file keeps its single open: the same files open and refuse as before.
    CHECK(open_regular_file(walk_of(t.root / "plain.txt"), fixed).has_value());
    CHECK_FALSE(open_regular_file(walk_of(link / "secret.txt"), fixed).has_value());
    CHECK_FALSE(open_regular_file(walk_of(target), fixed).has_value());
    CHECK_FALSE(open_regular_file(walk_of(t.root / "absent.txt"), fixed).has_value());
}

TEST_CASE("fs_walk_win: list and list_page report the identity of the held directory, the same on every page (P2)",
          "[fs_walk][fs_win]") {
    WinTree t;
    REQUIRE(fs::create_directory(t.root / "d"));
    for (int i = 0; i < 30; ++i) {
        char name[16];
        std::snprintf(name, sizeof name, "n%06d", i);
        write_file(t.root / "d" / name, "");
    }
    const FsOps ops = real_ops();
    const std::string dir = walk_of(t.root / "d");
    const VolumeSays says = volume_says(t.root / "d");
    const ListResult whole = ops.list(dir, 1000);
    REQUIRE_FALSE(whole.error);
    CHECK(whole.dev != 0);
    CHECK(whole.dev == says.dev);
    CHECK(whole.file_id == says.file_id);
    CHECK(whole.birth == says.birth);

    std::vector<std::string> joined;
    ListFloor floor;
    for (std::size_t pages = 0;; ++pages) {
        REQUIRE(pages < 10);
        const ListResult page = ops.list_page(dir, floor, 8, {});
        REQUIRE_FALSE(page.error);
        CHECK(page.dev != 0);
        CHECK(page.dev == says.dev);
        CHECK(page.file_id == says.file_id);
        CHECK(page.birth == says.birth); // the same creation stamp on every page
        for (const auto& e : page.entries)
            joined.push_back(e.name);
        if (!page.truncated)
            break;
        REQUIRE_FALSE(page.entries.empty());
        floor = {page.entries.back().name, false};
    }
    CHECK(joined == names_of(whole)); // the pages together equal list()

    // The stop hook through the real seam: a hook that is already true is asked before the first batch, so the page
    // is an interrupted one: an error with that cause, no entries and no identity.
    const FsOps fresh = real_ops(); // a leg that holds no page set, so the pass is made and asks the hook
    const ListResult cut = fresh.list_page(dir, {}, 8, [] { return true; });
    CHECK(cut.cause == ListError::interrupted);
    CHECK(cut.error);
    CHECK(cut.entries.empty());
    CHECK(cut.dev == 0);
    CHECK(cut.file_id == 0);
}

TEST_CASE("fs_walk_win: a file's stamp and its directory's listing name the device in one spelling, whole or paged",
          "[fs_walk][fs_win]") {
    WinTree t;
    write_file(t.root / "a.txt", "alpha");
    write_file(t.root / "b.txt", "bravo");
    const auto wide = native_path_from_walk(walk_of(t.root / "a.txt"));
    REQUIRE(wide.has_value());
    // an attribute-only handle, the way the walk's stamp opens a file
    const auto probe = yuzu::win::open_file_no_reparse(win_detail::to_wstring(*wide),
                                                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                                       FILE_READ_ATTRIBUTES | SYNCHRONIZE);
    REQUIRE(probe.status == yuzu::win::NoReparseOpen::ok);
    const auto stamp = content_stamp(probe.file.get());
    REQUIRE(stamp.has_value());
    CHECK(stamp->dev != 0);

    const FsOps ops = real_ops();
    const std::string dir = walk_of(t.root);
    const ListResult whole = ops.list(dir, 1000);
    REQUIRE_FALSE(whole.error);
    CHECK(whole.dev == stamp->dev);
    const ListResult page = ops.list_page(dir, {}, 1, {});
    REQUIRE_FALSE(page.error);
    CHECK(page.dev == stamp->dev);
}

namespace {
/// FsOps over ONE Windows leg, as the walker uses a leg: list, list_page and the clock. Nothing is opened as a file.
[[nodiscard]] FsOps ops_over(std::shared_ptr<WinDirLeg> leg) {
    FsOps ops;
    ops.list = [leg](const std::string& dir, std::size_t cap) { return leg->list(dir, cap); };
    ops.list_page = [leg](const std::string& dir, const ListFloor& floor, std::size_t cap,
                          const std::function<bool()>& stop) { return leg->list_page(dir, floor, cap, stop); };
    ops.now = [] { return std::chrono::steady_clock::now(); };
    return ops;
}

/// The paged-replacement walk (P2): the first slice of a 30-entry directory stops at its row cap with 8 visits; the
/// directory is then replaced by another with the same name, and the second slice, on the FsOps of a new leg, walks
/// it again from its start (restarted, 30 visits). `make_ops` builds the FsOps of one slice; the first slice's leg is
/// gone before the directory is replaced. `real_ids` asks that the first position carries the volume's own file id.
void check_paged_walk_restarts_on_replacement(WinTree& t, const std::function<FsOps()>& make_ops, bool real_ids) {
    const auto make = [&](const char* prefix) {
        REQUIRE(fs::create_directory(t.root / "d"));
        for (int i = 0; i < 30; ++i) {
            char name[16];
            std::snprintf(name, sizeof name, "%s%06d", prefix, i);
            write_file(t.root / "d" / name, "");
        }
    };
    make("n");
    const std::string root = walk_of(t.root / "d");
    std::vector<std::string> visits;
    const OrderedVisit visit = [&](const std::string& dir, const DirEntry& e, std::uint64_t) {
        visits.push_back(walk_detail::join(dir, e.name));
        return true;
    };
    WalkLimits lim;
    lim.paged_dirs = true;
    lim.max_dir_entries = 8;
    lim.max_rows = 8;
    const auto first = [&] {
        const FsOps ops = make_ops();
        return walk_ordered(root, {}, lim, ops, std::chrono::steady_clock::now() + std::chrono::hours{1}, visit);
    }();
    REQUIRE(first.stop == Stop::section_rows);
    REQUIRE(visits.size() == 8);
    if (real_ids)
        REQUIRE(first.position.root_file_id != 0); // the real shell reports the identity, not an injected one

    fs::rename(t.root / "d", t.root / "d_old");
    make("a"); // every name sorts below the stale floor
    visits.clear();
    lim.max_rows = 1000;
    // The second slice is a new walk, so it builds a new leg and meets the newcomer, whose identity is not the
    // position's.
    const FsOps next = make_ops();
    const auto second = walk_ordered(root, first.position, lim, next, std::chrono::steady_clock::now() + std::chrono::hours{1}, visit);
    CHECK(second.stop == Stop::complete);
    CHECK(second.restarted);
    CHECK(visits.size() == 30);
}
} // namespace

TEST_CASE("fs_walk_win: a directory replaced between two slices of a paged walk is walked again from its start (P2)",
          "[fs_walk][fs_win]") {
    WinTree t;
    // The walker pages only a directory whose volume reports stable ids (NTFS: win_rules::fs_has_stable_ids); on any
    // other filesystem a truncated page is skipped as dir_truncated and the slice ends complete, so there is no
    // row-cap stop to observe. The next case runs the same walk on every volume.
    if (!volume_says(t.root).stable)
        SKIP("the temporary directory is not on a volume with stable listing ids (not NTFS)");
    check_paged_walk_restarts_on_replacement(t, [] { return real_ops(); }, true);
}

TEST_CASE("fs_walk_win: the paged walk reaches its row cap and restarts on a replaced directory on any volume (P2)",
          "[fs_walk][fs_win]") {
    WinTree t;
    int built = 0;
    check_paged_walk_restarts_on_replacement(
        t,
        [&] {
            const std::uint64_t id = 7 + static_cast<std::uint64_t>(built++); // the replaced directory has another id
            WinDirLegOptions options;
            options.fs_name = "NTFS"; // the name decides that ids are stable, on whatever volume the test drive is
            options.identity = [id](const std::string&, const ListedIdentity& read) {
                return ListedIdentity{read.dev, id, read.birth};
            };
            return ops_over(std::shared_ptr<WinDirLeg>(leg_over(t.root, std::move(options))));
        },
        false);
}

namespace {
/// The size of the real-host big-directory run: YUZU_TEST_BIGDIR_ENTRIES, or 50,001 (one past the 50,000 mark the
/// paged walk is measured against). A value that is not a positive number is the default.
[[nodiscard]] std::size_t bigdir_entries() {
    constexpr std::size_t kDefault = 50001;
    char* owned = nullptr;
    std::size_t owned_size = 0;
    if (_dupenv_s(&owned, &owned_size, "YUZU_TEST_BIGDIR_ENTRIES") != 0)
        return kDefault;
    const std::unique_ptr<char, decltype(&std::free)> holder(owned, &std::free);
    const char* raw = holder.get();
    if (raw == nullptr || *raw == '\0')
        return kDefault;
    char* end = nullptr;
    const unsigned long long n = std::strtoull(raw, &end, 10);
    return (*end == '\0' && n > 0) ? static_cast<std::size_t>(n) : kDefault;
}
} // namespace

// The real-host run: `yuzu_agent_tests "[.fs_walk_bigdir]"` on a Windows host, with the size in
// YUZU_TEST_BIGDIR_ENTRIES (the #9610 and #9607 measurements read the time it reports).
TEST_CASE("fs_walk_win: a big directory is walked completely across slices (real host)", "[.fs_walk_bigdir]") {
    const std::size_t count = bigdir_entries();
    WinTree t;
    if (!volume_says(t.root).stable)
        SKIP("the temporary directory is not on a volume with stable listing ids (not NTFS)");
    REQUIRE(fs::create_directory(t.root / "big"));
    for (std::size_t i = 0; i < count; ++i) {
        char name[16];
        std::snprintf(name, sizeof name, "n%06zu", i);
        write_file(t.root / "big" / name, "");
    }
    const FsOps ops = real_ops();
    const std::string root = walk_of(t.root / "big");
    std::vector<std::string> visits;
    const OrderedVisit visit = [&](const std::string& dir, const DirEntry& e, std::uint64_t) {
        visits.push_back(walk_detail::join(dir, e.name));
        return true;
    };
    WalkLimits lim;
    lim.paged_dirs = true;
    lim.max_rows = count * 2;
    lim.max_entries = 20000;
    yuzu::shared::file_search::Position pos;
    std::size_t slices = 0;
    const auto began = std::chrono::steady_clock::now();
    for (;; ++slices) {
        REQUIRE(slices < count / lim.max_entries + 4);
        const auto res = walk_ordered(root, pos, lim, ops, std::chrono::steady_clock::now() + std::chrono::minutes{10}, visit);
        if (res.stop == Stop::complete)
            break;
        REQUIRE(res.advanced);
        CHECK_FALSE(res.restarted);
        pos = res.position;
    }
    WARN(count << " entries, " << slices + 1 << " slices, "
                << std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - began).count()
                << " ms for the whole walk");
    CHECK(visits.size() == count);
    CHECK(std::set<std::string>(visits.begin(), visits.end()).size() == count); // every name once
}

TEST_CASE("fs_walk_win: the volume root opens as a checked directory handle and a non-letter is refused",
          "[fs_walk][fs_win]") {
    WinTree t;
    const auto drive = drive_of_walk_path(walk_of(t.root));
    if (!drive)
        SKIP("the temporary directory is not on a lettered drive");
    const auto upper = static_cast<wchar_t>(*drive);
    const auto lower = static_cast<wchar_t>(upper - L'A' + L'a');

    for (const wchar_t letter : {upper, lower}) {
        INFO("letter " << static_cast<char>(letter));
        const auto root = yuzu::win::open_drive_root_no_reparse(letter);
        REQUIRE(root.status == yuzu::win::NoReparseOpen::ok);
        REQUIRE(root.file.get() != INVALID_HANDLE_VALUE);
        CHECK(root.nt_status == 0);
        BY_HANDLE_FILE_INFORMATION info{};
        REQUIRE(GetFileInformationByHandle(root.file.get(), &info));
        CHECK((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0);
        CHECK((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0);
    }

    // Not a letter: refused with no handle (and no OS call).
    for (const wchar_t letter : {L'1', L'/', L'\0'}) {
        INFO("non-letter " << static_cast<unsigned>(letter));
        const auto root = yuzu::win::open_drive_root_no_reparse(letter);
        CHECK(root.status == yuzu::win::NoReparseOpen::refused);
        CHECK(root.file.get() == INVALID_HANDLE_VALUE);
    }
}

TEST_CASE("fs_walk_win: a drive letter that names no mounted drive is refused with no handle",
          "[fs_walk][fs_win]") {
    const DWORD mounted = GetLogicalDrives();
    wchar_t unmounted = L'\0';
    for (wchar_t c = L'A'; c <= L'Z' && unmounted == L'\0'; ++c)
        if ((mounted & (DWORD{1} << (c - L'A'))) == 0)
            unmounted = c;
    if (unmounted == L'\0')
        SKIP("all 26 drive letters are mounted: there is no unmounted letter to refuse");
    const auto root = yuzu::win::open_drive_root_no_reparse(unmounted);
    CHECK(root.status == yuzu::win::NoReparseOpen::refused);
    CHECK(root.file.get() == INVALID_HANDLE_VALUE);
}

namespace {

/// `X:/` of the drive the temp directory is on, as the walk spells it; nullopt when it is not lettered.
[[nodiscard]] std::optional<std::string> root_walk_of(const fs::path& p) {
    const std::string walk = walk_of(p);
    if (!drive_of_walk_path(walk))
        return std::nullopt;
    return walk.substr(0, 3);
}

[[nodiscard]] bool ascii_ieq(const std::string& a, const std::string& b) {
    return std::ranges::equal(a, b, [](char x, char y) { return win_detail::ascii_upper(x) == win_detail::ascii_upper(y); });
}

/// The entry of `r` named `name`, ignoring ASCII case, or nullptr.
[[nodiscard]] const DirEntry* find_ieq(const ListResult& r, const std::string& name) {
    const auto it = std::ranges::find_if(r.entries, [&](const DirEntry& e) { return ascii_ieq(e.name, name); });
    return it == r.entries.end() ? nullptr : &*it;
}

} // namespace

TEST_CASE("fs_walk_win: the leg lists the root of a fixed drive, and each hop from it reaches a seeded file",
          "[fs_walk][fs_win]") {
    WinTree t;
    write_file(t.root / "seed.txt", "seed");
    const auto root = root_walk_of(t.root);
    if (!root)
        SKIP("the temporary directory is not on a lettered drive");
    const FsOps ops = real_ops();

    // One listing per hop, from the root down the temp path's own components: each listing holds the next
    // component as a directory. No walk from the root, and nothing is created at a root.
    std::string dir = *root;
    std::size_t hops = 0;
    for (const fs::path& part : t.root.relative_path()) {
        const ListResult listing = ops.list(dir, 1'000'000);
        REQUIRE_FALSE(listing.error);
        REQUIRE_FALSE(listing.truncated);
        const DirEntry* next = find_ieq(listing, wtf8_from_utf16(part.generic_u16string()));
        REQUIRE(next != nullptr);
        CHECK(next->type == Type::dir);
        dir = walk_detail::join(dir, next->name);
        ++hops;
    }
    CHECK(hops > 0);
    const ListResult last = ops.list(dir, 1'000'000);
    REQUIRE_FALSE(last.error);
    const auto seeded = by_name(last);
    REQUIRE(seeded.contains("seed.txt"));
    CHECK(seeded.at("seed.txt") == Type::file);
}

TEST_CASE("fs_walk_win: list_page of a drive root reports the identity of the root", "[fs_walk][fs_win]") {
    WinTree t;
    const auto root = root_walk_of(t.root);
    if (!root)
        SKIP("the temporary directory is not on a lettered drive");
    const FsOps ops = real_ops();

    // The first component of the temp path, as the root lists it, is the floor of a one-entry page.
    const ListResult whole = ops.list(*root, 1'000'000);
    REQUIRE_FALSE(whole.error);
    const DirEntry* first = find_ieq(whole, wtf8_from_utf16(t.root.relative_path().begin()->generic_u16string()));
    REQUIRE(first != nullptr);
    const ListFloor floor{first->name, true};
    const ListResult page = ops.list_page(*root, floor, 1, {});
    REQUIRE_FALSE(page.error);
    REQUIRE(page.entries.size() == 1);
    CHECK(page.entries.front().name == first->name);

    // The identity the volume itself gives its root, read through a handle the test opened on its own.
    const VolumeSays says = volume_says(fs::path{std::wstring{static_cast<wchar_t>((*root)[0]), L':', L'\\'}});
    CHECK(page.dev != 0);
    CHECK(page.dev == says.dev);
    CHECK(page.file_id == says.file_id);
    CHECK(page.birth == says.birth);
}

TEST_CASE("fs_walk_win: a drive root is listed only on a fixed drive", "[fs_walk][fs_win]") {
    WinTree t;
    const auto root = root_walk_of(t.root);
    if (!root)
        SKIP("the temporary directory is not on a lettered drive");
    const char drive = win_detail::ascii_upper((*root)[0]);

    for (const DriveClass c : {DriveClass::not_fixed, DriveClass::unknown}) {
        std::vector<char> asked;
        const FsOps ops = make_fs_ops([&](char d) {
            asked.push_back(d);
            return c;
        });
        const ListResult listing = ops.list(*root, 100);
        CHECK(listing.error);
        CHECK(listing.entries.empty());
        const ListResult page = ops.list_page(*root, {}, 100, {});
        CHECK(page.error);
        CHECK(page.entries.empty());
        CHECK(asked == std::vector<char>{drive}); // judged once, when the leg's root was asked for
    }
    // Control: the same root lists when the drive is fixed.
    const ListResult listing = real_ops().list(*root, 1'000'000);
    CHECK_FALSE(listing.error);
    CHECK_FALSE(listing.entries.empty());
}

TEST_CASE("fs_walk_win: a drive root is not a file", "[fs_walk][fs_win]") {
    WinTree t;
    write_file(t.root / "seed.txt", "seed");
    const auto root = root_walk_of(t.root);
    if (!root)
        SKIP("the temporary directory is not on a lettered drive");
    const DriveClassTest fixed = [](char) { return DriveClass::fixed; };
    const FsOps ops = real_ops();

    CHECK_FALSE(ops.open_file(*root).has_value());
    CHECK_FALSE(open_regular_file(*root, fixed).has_value());
    const auto content = open_for_content(*root, fixed);
    REQUIRE_FALSE(content.has_value());
    CHECK(content.error() == fs_read::ReadStatus::refused);

    // Control: the seeded file opens through all three.
    const std::string seed = walk_of(t.root / "seed.txt");
    CHECK(ops.open_file(seed).has_value());
    CHECK(open_regular_file(seed, fixed).has_value());
    CHECK(open_for_content(seed, fixed).has_value());
}

TEST_CASE("fs_walk_win leg: WinDirLeg lists a temp tree sorted, typed, with the identity of the held directory",
          "[fs_walk][fs_win][leg]") {
    WinTree t;
    write_file(t.root / "b.txt", "x");
    write_file(t.root / "a.txt", "x");
    REQUIRE(fs::create_directory(t.root / "c"));
    const auto leg = leg_over(t.root);
    const ListResult r = leg->list(walk_of(t.root), 100);
    REQUIRE_FALSE(r.error);
    CHECK(names_of(r) == std::vector<std::string>{"a.txt", "b.txt", "c"});
    CHECK(by_name(r).at("a.txt") == Type::file);
    CHECK(by_name(r).at("c") == Type::dir);
    const VolumeSays says = volume_says(t.root);
    CHECK(r.dev == says.dev);
    CHECK(r.file_id == says.file_id);
    CHECK(r.birth == says.birth);
    CHECK(leg->stable_ids() == says.stable);
    if (says.stable) { // NTFS: every entry carries the id the volume gives it, and the directory's is the id it reports
        for (const DirEntry& e : r.entries)
            CHECK(e.file_id != 0);
    }
    const ListResult capped = leg->list(walk_of(t.root), 2);
    CHECK(capped.truncated);
    CHECK(capped.entries.size() == 2);
    CHECK(leg->list(walk_of(t.root / "absent"), 10).error);
    CHECK(leg->list(walk_of(t.root / "a.txt"), 10).error); // a file is no directory
    CHECK(leg->list("C:/x:stream", 10).error);              // a data stream is no directory
}

TEST_CASE("fs_walk_win leg: a junction is typed link, never entered, and a leg that refuses reparse dirs says so",
          "[fs_walk][fs_win][leg]") {
    WinTree t;
    const fs::path target = t.root / "target";
    REQUIRE(fs::create_directory(target));
    write_file(target / "secret.jar", "secret");
    const fs::path link = t.root / "link";
    REQUIRE(yuzu::test::create_junction(link, target));
    yuzu::test::JunctionCleanup cleanup{link};

    const auto leg = leg_over(t.root);
    const ListResult top = leg->list(walk_of(t.root), 100);
    REQUIRE_FALSE(top.error);
    CHECK(by_name(top).at("link") == Type::link);
    CHECK(by_name(top).at("target") == Type::dir);
    const ListResult through = leg->list(walk_of(link), 100);
    CHECK(through.error);
    CHECK(through.entries.empty());
    // Reached through a hop of the path: refused as well, the target's own listing being the control.
    CHECK(leg->list(walk_of(link / "x"), 100).error);
    CHECK_FALSE(leg->list(walk_of(target), 100).error);
    // The root state of the junction is a link, of an absent directory not_found.
    CHECK(leg->acquire(walk_of(link)).failure.value().root == RootState::is_link);
    CHECK(leg->acquire(walk_of(t.root / "absent")).failure.value().root == RootState::not_found);
    CHECK_FALSE(leg->acquire(walk_of(target)).failure.has_value());
}

TEST_CASE("fs_walk_win leg: the pages of a directory are one enumeration per page set, counted at the batch source",
          "[fs_walk][fs_win][leg]") {
    WinTree t;
    REQUIRE(fs::create_directory(t.root / "d"));
    for (int i = 0; i < 30; ++i) {
        char name[16];
        std::snprintf(name, sizeof name, "n%06d", i);
        write_file(t.root / "d" / name, "");
    }
    const std::string dir = walk_of(t.root / "d");
    const auto read_all = [&](WinDirLeg& leg, std::size_t cap) {
        std::vector<std::string> joined;
        ListFloor floor;
        for (std::size_t pages = 0;; ++pages) {
            REQUIRE(pages < 40);
            const ListResult page = leg.list_page(dir, floor, cap, {});
            REQUIRE_FALSE(page.error);
            for (const DirEntry& e : page.entries)
                joined.push_back(e.name);
            if (!page.truncated)
                break;
            REQUIRE_FALSE(page.entries.empty());
            floor = {page.entries.back().name, false};
        }
        return joined;
    };

    // A set that holds the directory: four pages, one pass.
    int passes = 0;
    WinDirLegOptions whole;
    whole.batch_source = [&passes](HANDLE h, win_detail::Scan& scan) {
        ++passes;
        return win_detail::batch_source(h, scan);
    };
    const auto leg = leg_over(t.root, std::move(whole));
    const std::vector<std::string> all = read_all(*leg, 8);
    CHECK(all.size() == 30);
    CHECK(std::set<std::string>(all.begin(), all.end()).size() == 30); // every name once
    CHECK(passes == 1);
    CHECK(read_all(*leg, 5) == all); // another page size over the same set: still no second pass
    CHECK(passes == 1);

    // A set of room for a few names: every refill is one more pass, and the pages still add up.
    int small_passes = 0;
    WinDirLegOptions small;
    small.page_set_bytes = 4 * (sizeof(DirEntry) + 8);
    small.batch_source = [&small_passes](HANDLE h, win_detail::Scan& scan) {
        ++small_passes;
        return win_detail::batch_source(h, scan);
    };
    const auto cut = leg_over(t.root, std::move(small));
    CHECK(read_all(*cut, 3) == all);
    CHECK(small_passes > 1);
}

TEST_CASE("fs_walk_win leg: a held page set answers only the identity it was recorded under (identity seam)",
          "[fs_walk][fs_win][leg]") {
    WinTree t;
    REQUIRE(fs::create_directory(t.root / "d"));
    constexpr std::size_t kFiles = 10;
    for (int i = 0; i < 10; ++i) {
        char name[16];
        std::snprintf(name, sizeof name, "n%06d", i);
        write_file(t.root / "d" / name, "");
    }
    const std::string dir = walk_of(t.root / "d");
    std::uint64_t file_id = 7;
    std::uint64_t birth = 100;
    int passes = 0;
    WinDirLegOptions options;
    options.fs_name = "NTFS"; // the name decides that ids are stable, on whatever volume the test drive is
    options.batch_source = [&passes](HANDLE h, win_detail::Scan& scan) {
        ++passes;
        return win_detail::batch_source(h, scan);
    };
    options.identity = [&](const std::string&, const ListedIdentity& read) {
        return ListedIdentity{read.dev, file_id, birth};
    };
    const auto leg = leg_over(t.root, std::move(options));
    const auto names_of = [](const ListResult& page) {
        std::vector<std::string> names;
        for (const DirEntry& e : page.entries)
            names.push_back(e.name);
        return names;
    };
    const ListResult first = leg->list_page(dir, {}, 4, {});
    REQUIRE_FALSE(first.error);
    REQUIRE(first.entries.size() == 4);
    CHECK(first.file_id == 7);
    CHECK(first.birth == 100);
    CHECK(passes == 1);
    write_file(t.root / "d" / "zzz", ""); // not in the set recorded by the first pass
    const ListFloor after_first{first.entries.back().name, false};

    SECTION("the same identity: the next page is served from the held set") {
        const ListResult second = leg->list_page(dir, after_first, 100, {});
        REQUIRE_FALSE(second.error);
        CHECK(passes == 1);
        CHECK(second.entries.size() == kFiles - 4); // the set, without the file added since
    }
    SECTION("the same file id and a new creation stamp: a new pass, the directory as it is on disk") {
        birth = 200;
        const ListResult second = leg->list_page(dir, after_first, 100, {});
        REQUIRE_FALSE(second.error);
        CHECK(passes == 2);
        CHECK(second.entries.size() == kFiles - 4 + 1);
        CHECK(second.entries.back().name == "zzz");
    }
    SECTION("a creation stamp that becomes unknown, and then known again, is a miss each time") {
        birth = 0;
        const ListResult second = leg->list_page(dir, after_first, 4, {});
        REQUIRE_FALSE(second.error);
        CHECK(passes == 2);
        REQUIRE(second.entries.size() == 4);
        birth = 100;
        const ListResult third = leg->list_page(dir, {second.entries.back().name, false}, 100, {});
        REQUIRE_FALSE(third.error);
        CHECK(passes == 3);
        std::vector<std::string> joined = names_of(first);
        for (const auto& n : names_of(second))
            joined.push_back(n);
        for (const auto& n : names_of(third))
            joined.push_back(n);
        CHECK(std::set<std::string>(joined.begin(), joined.end()).size() == joined.size()); // every name once
        CHECK(joined.size() == kFiles + 1);
    }
}

TEST_CASE("fs_walk_win leg: a filesystem without stable ids reports id 0 and the directory is not paged",
          "[fs_walk][fs_win][leg]") {
    WinTree t;
    write_file(t.root / "a.txt", "x");
    WinDirLegOptions options;
    options.fs_name = "FAT32"; // the name decides, whatever the test drive is
    const auto leg = leg_over(t.root, std::move(options));
    const ListResult r = leg->list(walk_of(t.root), 100);
    REQUIRE_FALSE(r.error);
    CHECK(r.dev != 0);    // the device is still the volume's
    CHECK(r.file_id == 0); // the walker never pages a directory it cannot tell
    CHECK(r.entries.front().file_id == 0);
    CHECK_FALSE(leg->stable_ids());
    CHECK(leg->list_page(walk_of(t.root), {}, 10, {}).file_id == 0);
}

TEST_CASE("fs_walk_win leg: the drive rule is asked once, and a refusal is kept for every call",
          "[fs_walk][fs_win][leg]") {
    WinTree t;
    int asked = 0;
    WinDirLegOptions options;
    options.admit = [&asked] {
        ++asked;
        return false;
    };
    const auto leg = leg_over(t.root, std::move(options));
    CHECK(leg->root_state() == RootState::other);
    CHECK(leg->list(walk_of(t.root), 10).error);
    CHECK(leg->list_page(walk_of(t.root), {}, 10, {}).error);
    CHECK(leg->acquire(walk_of(t.root)).failure.has_value());
    CHECK(asked == 1);
}

TEST_CASE("fs_walk_win leg: a failed root open is tried again by the next call", "[fs_walk][fs_win][leg]") {
    WinTree t;
    // leg_over fixes the walk root at the volume root, so the leg is built here with a walk root that is not there yet.
    const std::string dir = walk_of(t.root / "later");
    const auto drive = drive_of_walk_path(dir);
    REQUIRE(drive.has_value());
    const auto hops = walk_components(dir);
    REQUIRE(hops.has_value());
    int asked = 0;
    WinDirLegOptions options;
    options.admit = [&asked] {
        ++asked;
        return true;
    };
    WinDirLeg leg(
        std::string{*drive, ':', '\\'}, *hops, [](const std::string&) { return std::vector<std::string>{}; },
        std::move(options));
    CHECK(leg.root_state() == RootState::not_found); // attempt 1
    CHECK(asked == 1);
    CHECK(leg.list(dir, 10).error); // attempt 2: the failure was not kept
    CHECK(asked == 2);

    REQUIRE(fs::create_directory(t.root / "later"));
    write_file(t.root / "later" / "f.txt", "x");
    const ListResult listed = leg.list(dir, 10); // attempt 3
    REQUIRE_FALSE(listed.error);
    REQUIRE(listed.entries.size() == 1);
    CHECK(listed.entries.front().name == "f.txt");
    CHECK(asked == 3);
    CHECK_FALSE(leg.list(dir, 10).error); // the open is kept: nothing is asked again
    CHECK(leg.root_state() == RootState::ok);
    CHECK(asked == 3);
}

TEST_CASE("fs_walk_win leg: a directory cannot be renamed while the leg holds a handle below it", "[fs_walk][fs_win][leg]") {
    WinTree t;
    REQUIRE(fs::create_directories(t.root / "d" / "sub"));
    REQUIRE(fs::create_directory(t.root / "s"));
    const auto leg = leg_over(t.root);
    REQUIRE_FALSE(leg->list(walk_of(t.root / "d" / "sub"), 10).error);
    std::error_code ec;
    fs::rename(t.root / "d", t.root / "d2", ec);
    CHECK(ec); // the leg holds d and d/sub

    // Control: a call that moves off the path releases the frames below the common prefix, with the leg still alive.
    REQUIRE_FALSE(leg->list(walk_of(t.root / "s"), 10).error);
    ec.clear();
    fs::rename(t.root / "d", t.root / "d2", ec);
    REQUIRE_FALSE(ec);
    CHECK(fs::exists(t.root / "d2" / "sub"));
}

TEST_CASE("fs_walk_win leg: a spelling the leg does not serve opens nothing and asks nothing",
          "[fs_walk][fs_win][leg]") {
    WinTree t;
    int asked = 0;
    WinDirLegOptions options;
    options.admit = [&asked] {
        ++asked;
        return true;
    };
    const auto leg = leg_over(t.root, std::move(options));
    const std::string bad = std::string{*drive_of_walk_path(walk_of(t.root)), ':', '/', '\xFF'}; // not WTF-8
    const ListResult listed = leg->list(bad, 10);
    CHECK(listed.error);
    CHECK(listed.cause == ListError::unreadable);
    CHECK(leg->list_page(bad, {}, 10, {}).error);
    CHECK(leg->acquire(bad).failure.has_value());
    CHECK(asked == 0); // admit is asked before the root open, so no open was attempted
    CHECK_FALSE(leg->list(walk_of(t.root), 10).error); // control: a served path opens the root
    CHECK(asked == 1);
}

TEST_CASE("fs_walk_win leg: a directory renamed away and replaced after the first page goes on being listed from the "
          "held handle",
          "[fs_walk][fs_win][leg]") {
    WinTree t;
    REQUIRE(fs::create_directory(t.root / "d"));
    std::vector<std::string> original;
    for (int i = 0; i < 12; ++i) {
        char name[16];
        std::snprintf(name, sizeof name, "o%06d", i);
        write_file(t.root / "d" / name, "");
        original.emplace_back(name);
    }
    const std::string dir = walk_of(t.root / "d");
    WinDirLegOptions options;
    options.page_set_bytes = 2 * (sizeof(DirEntry) + 8); // a page set of about one page: every refill is a pass
    const auto leg = leg_over(t.root, std::move(options));

    std::vector<std::string> joined;
    ListFloor floor;
    const ListResult first = leg->list_page(dir, floor, 4, {});
    REQUIRE_FALSE(first.error);
    REQUIRE(first.truncated);
    const std::uint64_t dev = first.dev, id = first.file_id, birth = first.birth;
    for (const DirEntry& e : first.entries)
        joined.push_back(e.name);
    floor = {first.entries.back().name, false};

    // The planter's step: the directory is renamed away and another one takes its name. The leg holds a handle
    // opened with FILE_SHARE_DELETE, so the rename is expected to succeed under it; what the host shows is asserted.
    std::error_code ec;
    fs::rename(t.root / "d", t.root / "d_old", ec);
    REQUIRE_FALSE(ec);
    REQUIRE(fs::create_directory(t.root / "d"));
    for (int i = 0; i < 12; ++i) {
        char name[16];
        std::snprintf(name, sizeof name, "z%06d", i);
        write_file(t.root / "d" / name, "");
    }

    for (std::size_t pages = 0;; ++pages) {
        REQUIRE(pages < 20);
        const ListResult page = leg->list_page(dir, floor, 4, {});
        REQUIRE_FALSE(page.error);
        CHECK(page.dev == dev); // the held handle's identity, on every page: no restart
        CHECK(page.file_id == id);
        CHECK(page.birth == birth);
        for (const DirEntry& e : page.entries)
            joined.push_back(e.name);
        if (!page.truncated)
            break;
        REQUIRE_FALSE(page.entries.empty());
        floor = {page.entries.back().name, false};
    }
    CHECK(joined == original); // every original entry once, none of the newcomer's

    // The next leg meets the newcomer: another directory, another identity.
    const auto next = leg_over(t.root);
    const ListResult met = next->list_page(dir, {}, 4, {});
    REQUIRE_FALSE(met.error);
    CHECK(met.entries.front().name == "z000000");
    if (volume_says(t.root / "d").stable)
        CHECK(met.file_id != id);
}

namespace {

/// Leg options whose batch source is the OS call over a small buffer: about eight records a batch, so a directory of
/// 60 entries is several batches and a pass cut between two of them has read part of it. `batches` counts the calls of
/// the source, the end of the directory included.
[[nodiscard]] WinDirLegOptions small_batches(std::size_t& batches) {
    WinDirLegOptions options;
    options.batch_source = [&batches](HANDLE h, win_detail::Scan& scan) -> DirBatchSource {
        return [h, &scan, &batches]() -> std::optional<std::span<const std::byte>> {
            constexpr DWORD kSmall = 1024;
            const auto cls = scan.restart ? FileIdBothDirectoryRestartInfo : FileIdBothDirectoryInfo;
            scan.restart = false;
            ++batches;
            if (GetFileInformationByHandleEx(h, cls, scan.buffer.data(), kSmall))
                return std::span<const std::byte>{reinterpret_cast<const std::byte*>(scan.buffer.data()), kSmall};
            scan.error = GetLastError();
            if (scan.error == ERROR_NO_MORE_FILES)
                return std::span<const std::byte>{};
            return std::nullopt;
        };
    };
    return options;
}

} // namespace

TEST_CASE("fs_walk_win leg: a pass the stop hook cut goes on from the handle it owns after a listing above it closed "
          "the frame it was reading",
          "[fs_walk][fs_win][leg][kept]") {
    WinTree t;
    REQUIRE(fs::create_directory(t.root / "d"));
    for (int i = 0; i < 60; ++i) {
        char name[16];
        std::snprintf(name, sizeof name, "n%06d", i);
        write_file(t.root / "d" / name, "");
    }
    const std::string dir = walk_of(t.root / "d");

    // The OS call over a small buffer: about eight records a batch, so the directory is several batches and a pass cut
    // between two of them has read part of it. `batches` counts the calls of the source, the end of the directory
    // included.
    std::size_t batches = 0;
    const WinDirLegOptions options = small_batches(batches);

    // Control: one pass over the whole directory.
    const auto control = leg_over(t.root, options);
    const ListResult once = control->list_page(dir, {}, 100, {});
    REQUIRE_FALSE(once.error);
    REQUIRE(once.entries.size() == 60);
    const std::size_t whole = batches;
    REQUIRE(whole > 4);

    // Cut after two batches. The listing of the directory above closes the frame the pass was reading (a walk that
    // resumes inside a directory lists every directory above it first). The next call for the cut directory goes on
    // from the batch after the second: it makes the remaining calls of the source and no more, and the page it
    // gives is the control's.
    batches = 0;
    const auto leg = leg_over(t.root, options);
    int asked = 0;
    const ListResult cut = leg->list_page(dir, {}, 100, [&asked] { return ++asked == 3; });
    CHECK(cut.cause == ListError::interrupted);
    REQUIRE(batches == 2);
    REQUIRE_FALSE(leg->list_page(walk_of(t.root), {}, 10, {}).error);
    batches = 0;
    const ListResult done = leg->list_page(dir, {}, 100, {});
    REQUIRE_FALSE(done.error);
    CHECK(batches == whole - 2);
    CHECK(names_of(done) == names_of(once));
    CHECK(done.file_id == once.file_id);
}

TEST_CASE("fs_walk_win leg: a directory replaced between the two calls of a cut pass is never listed under the "
          "identity of the one it replaced",
          "[fs_walk][fs_win][leg][kept]") {
    // `above` lists the parent between the calls, as a resumed walk does: that closes the leg's frame on the
    // directory, so the second call opens the name again. Without it the leg still holds the directory.
    for (const bool above : {false, true}) {
        INFO((above ? "the parent is listed between the calls" : "nothing else is listed"));
        WinTree t;
        if (!volume_says(t.root).stable)
            SKIP("the temporary directory is not on a volume with stable listing ids (not NTFS)");
        const auto fill = [&t](char prefix) {
            REQUIRE(fs::create_directory(t.root / "d"));
            for (int i = 0; i < 60; ++i) {
                char name[16];
                std::snprintf(name, sizeof name, "%c%06d", prefix, i);
                write_file(t.root / "d" / name, "");
            }
        };
        fill('o');
        const std::string dir = walk_of(t.root / "d");
        const std::uint64_t original = volume_says(t.root / "d").file_id;

        std::size_t batches = 0;
        const auto leg = leg_over(t.root, small_batches(batches));
        int asked = 0;
        const ListResult cut = leg->list_page(dir, {}, 100, [&asked] { return ++asked == 3; });
        REQUIRE(cut.cause == ListError::interrupted);
        REQUIRE(batches == 2); // part of the original has been read and is kept

        std::error_code ec;
        fs::rename(t.root / "d", t.root / "d_old", ec);
        REQUIRE_FALSE(ec);
        fill('z');
        if (above)
            REQUIRE_FALSE(leg->list_page(walk_of(t.root), {}, 10, {}).error);

        const ListResult done = leg->list_page(dir, {}, 100, {});
        REQUIRE_FALSE(done.error);
        REQUIRE(done.entries.size() == 60);
        // One directory's names under that directory's identity, never a mix and never the newcomer as the original.
        const char served = above ? 'z' : 'o';
        CHECK(std::ranges::all_of(done.entries, [served](const DirEntry& e) { return e.name.front() == served; }));
        CHECK((done.file_id == original) == !above);
    }
}

#endif // _WIN32
