// Portable tests of every pure Windows decision of the files plugin (file_search_win_rules.hpp): the
// root normaliser and label, the entry classifier with the MEASURED attribute and tag values, the extents
// decision and the readings of the two ioctls, the one id policy, the volume tokens and the refusal maps.
// No OS header, no filesystem: this file runs on every OS.

#include "file_search_win_rules.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

using namespace yuzu::file_search;
using namespace yuzu::file_search::win_rules;
namespace cfs = yuzu::agent::confined_fs;
namespace fsr = yuzu::shared::file_search;
using Type = yuzu::shared::fs_walk::DirEntry::Type;

namespace {

constexpr const char* kGuid = "0f1E2d3c-1111-2222-3333-44445555aaBB";
constexpr const char* kGuidLower = "0f1e2d3c-1111-2222-3333-44445555aabb";

std::string ok(std::string_view raw) {
    const auto r = normalise_windows_root(raw);
    REQUIRE(r.has_value());
    return *r;
}

RequestError err(std::string_view raw) {
    const auto r = normalise_windows_root(raw);
    REQUIRE_FALSE(r.has_value());
    return r.error();
}

} // namespace

// ---- the root ----

TEST_CASE("windows root: accepted forms are canonicalised to the label", "[file_search][win_rules]") {
    CHECK(ok("C:\\") == "/C:");
    CHECK(ok("c:\\Users\\x\\") == "/C:/Users/x");
    CHECK(ok("C:/Users/x") == "/C:/Users/x");
    CHECK(ok("C:\\Users/x") == "/C:/Users/x");
    CHECK(ok("z:/Mixed Case/Dir") == "/Z:/Mixed Case/Dir"); // components keep their case and their spaces
    CHECK(ok(std::string("\\\\?\\Volume{") + kGuid + "}\\") == std::string("/Volume{") + kGuidLower + "}");
    CHECK(ok(std::string("\\\\?\\volume{") + kGuid + "}\\dir") == std::string("/Volume{") + kGuidLower + "}/dir");
    CHECK(ok(std::string("\\\\?\\VOLUME{") + kGuid + "}") == std::string("/Volume{") + kGuidLower + "}");
    CHECK(ok("C:\\caf\xc3\xa9\\") == "/C:/caf\xc3\xa9");
    CHECK(ok("C:\\\xef\xbf\xbd") == "/C:/\xef\xbf\xbd"); // a literal U+FFFD component is well-formed UTF-8
}

TEST_CASE("windows root: the label's own slash spelling is accepted and equals the form the drive gives",
          "[file_search][win_rules]") {
    CHECK(ok("/C:/dir") == "/C:/dir");
    CHECK(ok("/c:/dir") == "/C:/dir");
    CHECK(ok("/C:") == "/C:");
    CHECK(ok("/C:/") == "/C:");
    CHECK(ok("/C:/Users/x/") == "/C:/Users/x");
    CHECK(ok(std::string("/Volume{") + kGuid + "}") == std::string("/Volume{") + kGuidLower + "}");
    CHECK(ok(std::string("/Volume{") + kGuid + "}/dir") == std::string("/Volume{") + kGuidLower + "}/dir");
    CHECK(ok(std::string("/volume{") + kGuid + "}/") == std::string("/Volume{") + kGuidLower + "}");
    // the same label as the drive form and the volume GUID path form give, so the query hash is the same
    CHECK(ok("/C:/Users/x") == ok("C:\\Users\\x"));
    CHECK(ok(std::string("/Volume{") + kGuid + "}/dir") == ok(std::string("\\\\?\\Volume{") + kGuid + "}\\dir"));
}

TEST_CASE("windows root: a near miss of the slash spelling stays root_not_absolute, a bad component stays refused",
          "[file_search][win_rules]") {
    for (const std::string raw : {std::string("/foo"), std::string("/C"), std::string("/C:foo"), std::string("/1:/x"),
                                  std::string("/Volume{") + kGuid, std::string("/Volume") + kGuid,
                                  std::string("/") + kGuid, std::string("/Volume{") + kGuid + "}x",
                                  std::string("/Volume{not-a-guid}/x")})
        CHECK(err(raw) == RequestError::root_not_absolute);
    for (const std::string raw : {std::string("/C:/a/../b"), std::string("/C:/."), std::string("/C:/a/./b"),
                                  std::string("/C:/a//b"), std::string("/C:/a*"), std::string("/C:/a:b"),
                                  std::string("/Volume{") + kGuid + "}/.."})
        CHECK(err(raw) == RequestError::root_bad_component);
    // a backslash anywhere in the label's own spelling is refused, never read as a separator
    for (const std::string raw : {std::string("/C:\\Users"), std::string("/C:/a\\b"), std::string("/C:/a\\"),
                                  std::string("/Volume{") + kGuid + "}\\dir"})
        CHECK(err(raw) == RequestError::root_bad_component);
    CHECK(err("//C:/x") == RequestError::root_unc); // two slashes are the UNC refusal
}

TEST_CASE("windows root: a UNC or network root is root_unc", "[file_search][win_rules]") {
    CHECK(err("\\\\srv\\share") == RequestError::root_unc);
    CHECK(err("//srv/share") == RequestError::root_unc);
    CHECK(err("\\\\?\\UNC\\srv\\share") == RequestError::root_unc);
    CHECK(err("\\\\?\\unc\\srv\\share") == RequestError::root_unc);
    CHECK(err("\\\\srv") == RequestError::root_unc);
}

TEST_CASE("windows root: any other device or NT-namespace form is root_device_path", "[file_search][win_rules]") {
    CHECK(err("\\\\.\\C:\\") == RequestError::root_device_path);
    CHECK(err("\\\\?\\C:\\x") == RequestError::root_device_path);
    CHECK(err("\\\\?\\GLOBALROOT\\x") == RequestError::root_device_path);
    CHECK(err("\\??\\C:\\") == RequestError::root_device_path);
    CHECK(err("\\\\?\\Volume{not-a-guid}\\") == RequestError::root_device_path);
    CHECK(err("\\\\?\\Volume{0f1e2d3c-1111-2222-3333-44445555aabg}\\") == RequestError::root_device_path); // not hex
    CHECK(err(std::string("\\\\?\\Volume{") + kGuid + "}x") == RequestError::root_device_path); // glued suffix
    // The forward-slash and mixed-separator spellings are device paths, not a UNC root; only the exact
    // backslash `\\?\Volume{guid}\` form is accepted.
    CHECK(err(std::string("//?/Volume{") + kGuid + "}/x") == RequestError::root_device_path);
    CHECK(err("//./C:/x") == RequestError::root_device_path);
    CHECK(err(std::string("\\\\?/Volume{") + kGuid + "}\\x") == RequestError::root_device_path);
    CHECK(err("/\\.\\C:\\x") == RequestError::root_device_path);
}

TEST_CASE("windows root: anything not absolute is root_not_absolute", "[file_search][win_rules]") {
    for (const char* raw : {"C:", "C:foo", "\\foo", "/foo", "foo", "1:\\x", "Users\\x"})
        CHECK(err(raw) == RequestError::root_not_absolute);
    CHECK(err("") == RequestError::missing_root);
}

TEST_CASE("windows root: a component the OS could misread is root_bad_component", "[file_search][win_rules]") {
    for (const char* raw : {"C:\\a\\..\\b", "C:\\..", "C:\\.", "C:\\a\\\\b", "C:\\\\", "C:\\a.", "C:\\a ", "C:\\a:b",
                            "C:\\x::$DATA", "C:\\a*", "C:\\a?b", "C:\\a<b", "C:\\a>b", "C:\\a|b", "C:\\a\"b",
                            "C:\\a\x01"})
        CHECK(err(raw) == RequestError::root_bad_component);
    CHECK(err(std::string("C:\\a\0b", 6)) == RequestError::root_bad_component);
    CHECK(err(std::string("\\\\?\\Volume{") + kGuid + "}\\a\\\\b") == RequestError::root_bad_component);
    CHECK(err("C:" + std::string(kMaxRootBytes, 'a')) == RequestError::root_too_long);
}

TEST_CASE("windows root: bytes that are not well-formed UTF-8 are refused", "[file_search][win_rules]") {
    for (const std::string& bad : {std::string("C:\\a\x80"),                  // a stray continuation byte
                                   std::string("C:\\a\xc3"),                  // a truncated sequence
                                   std::string("C:\\a\xc0\xaf"),              // an overlong form
                                   std::string("C:\\a\xed\xa0\x80"),          // an encoded surrogate
                                   std::string("C:\\a\xf4\x90\x80\x80")})     // above U+10FFFF
        CHECK(err(bad) == RequestError::root_bad_component);
}

TEST_CASE("windows root: label split, volume root path and profile root labels", "[file_search][win_rules]") {
    const auto drive = split_label("/C:/Users/x");
    REQUIRE(drive.has_value());
    CHECK(drive->volume == "C:");
    CHECK(drive->components == std::vector<std::string>{"Users", "x"});
    const auto guid = split_label(std::string("/Volume{") + kGuidLower + "}");
    REQUIRE(guid.has_value());
    CHECK(guid->volume == std::string("Volume{") + kGuidLower + "}");
    CHECK(guid->components.empty());
    CHECK_FALSE(split_label("C:/x").has_value());
    CHECK_FALSE(split_label("/").has_value());
    CHECK_FALSE(split_label("/C:/").has_value());
    CHECK_FALSE(split_label("/C://x").has_value());

    CHECK(volume_root_path("C:") == "C:\\");
    CHECK(volume_root_path(std::string("Volume{") + kGuidLower + "}") ==
          std::string("\\\\?\\Volume{") + kGuidLower + "}\\");
    CHECK(volume_root_path("nonsense").empty());
    CHECK(volume_root_path("\xC3:").empty()); // a non-ASCII byte before the colon is no drive letter

    CHECK(profile_root_label("/C:", "C:\\", "C:\\Users\\alice") == "/C:/Users/alice");
    CHECK(profile_root_label("/C:", "C:\\", "C:\\Users/alice\\") == "/C:/Users/alice");
    const std::string vol = std::string("/Volume{") + kGuidLower + "}";
    CHECK(profile_root_label(vol, "C:\\", "C:\\Users\\alice") == vol + "/Users/alice");
    CHECK(profile_root_label("/D:", "D:\\data\\", "D:\\data\\Users\\bob") == "/D:/Users/bob"); // a mounted volume
    CHECK_FALSE(profile_root_label("/C:", "C:\\", "C:\\Users\\..\\x").has_value()); // a refused component gives none
    CHECK_FALSE(profile_root_label("/C:", "C:\\", "C:\\Users\\alice:b").has_value());
    CHECK_FALSE(profile_root_label("/C:", "C:\\", "C:\\").has_value()); // never the whole volume
    CHECK_FALSE(profile_root_label("/C:", "C:\\", "C:").has_value());
    CHECK_FALSE(profile_root_label("/C:", "C:\\", "").has_value());
}

TEST_CASE("profile_root_label: the mount root must be the path's own prefix", "[file_search][win_rules]") {
    // the root is the prefix: the label is built from what follows it
    CHECK(profile_root_label("/C:", "C:\\", "C:\\Users\\alice") == "/C:/Users/alice");
    // a different drive (a profile path that crosses a junction is answered with the other volume's root):
    // skipped, never labelled from the wrong components
    CHECK_FALSE(profile_root_label("/D:", "D:\\", "C:\\Users\\alice").has_value());
    CHECK_FALSE(profile_root_label("/C:", "D:\\", "C:\\Users\\alice").has_value());
    // a root longer than the path
    CHECK_FALSE(profile_root_label("/C:", "C:\\Users\\alice\\", "C:\\Users").has_value());
    // a prefix that differs only in letter case still matches (ASCII, as the system treats a drive letter)
    CHECK(profile_root_label("/C:", "c:\\", "C:\\Users\\alice") == "/C:/Users/alice");
    CHECK(profile_root_label("/C:", "C:\\USERS\\", "c:\\users\\Alice") == "/C:/Alice");
}

// ---- the classifier, with the measured values ----

TEST_CASE("classify: links, special files, plain entries", "[file_search][win_rules]") {
    const auto at = [](std::uint32_t attrs, std::uint32_t tag) { return classify(attrs, tag); };
    for (const std::uint32_t tag : {kTagSymlink, kTagMountPoint, kTagLxSymlink}) {
        CHECK(at(0x410, tag).type == Type::link);
        CHECK(at(0x420, tag).type == Type::link);
        CHECK_FALSE(at(0x410, tag).gap.has_value());
    }
    for (const std::uint32_t tag : {kTagAfUnix, kTagLxFifo, kTagLxChr, kTagLxBlk})
        CHECK(at(0x420, tag).type == Type::other);
    CHECK(at(0x20, 0).type == Type::file);
    CHECK(at(0x10, 0).type == Type::dir);
    CHECK_FALSE(at(0x10, 0).gap.has_value());
    CHECK(at(0x20, 0).family == TagFamily::none);
}

TEST_CASE("classify: a name that cannot round-trip UTF-8 is a name_too_long gap and keeps its type",
          "[file_search][win_rules]") {
    // the default is searchable, exactly as before
    CHECK_FALSE(classify(0x20, 0).gap.has_value());
    CHECK_FALSE(classify(0x20, 0, false).gap.has_value());
    for (const auto& [attrs, tag, type] : {std::tuple<std::uint32_t, std::uint32_t, Type>{0x20, 0, Type::file},
                                           {0x10, 0, Type::dir},
                                           {0x410, 0x9000601A, Type::dir},
                                           {0x420, kTagSymlink, Type::link},
                                           {0x420, kTagAfUnix, Type::other},
                                           {0x420, 0x80000099, Type::file}}) {
        const Listed l = classify(attrs, tag, true);
        CHECK(l.type == type); // the type stays what the attributes say
        REQUIRE(l.gap.has_value());
        CHECK(*l.gap == fsr::GapCause::name_too_long);
    }
    // it replaces the entry's own gap (an unknown tag, a recall-marked directory): today's behaviour exactly
    CHECK(classify(0x420, 0x80000099).gap == fsr::GapCause::reparse_unknown);
    CHECK(classify(0x420, 0x80000099, true).gap == fsr::GapCause::name_too_long);
    CHECK(classify(0x10 | 0x40000u, 0).gap == fsr::GapCause::dataless);
    CHECK(classify(0x10 | 0x40000u, 0, true).gap == fsr::GapCause::name_too_long);
    // the family is untouched
    CHECK(classify(0x420, 0x9000601A, true).family == TagFamily::cloud);
}

TEST_CASE("classify: WOF, dedup and app-exec files are files with their family; directories and unknown tags are gaps",
          "[file_search][win_rules]") {
    CHECK(classify(0x420, kTagWof).type == Type::file);
    CHECK(classify(0x420, kTagWof).family == TagFamily::wof);
    CHECK(classify(0x420, kTagDedup).family == TagFamily::dedup);
    CHECK(classify(0x420, kTagAppExecLink).family == TagFamily::app_exec); // measured: 0x420 with 0x8000001B
    for (const std::uint32_t tag : {kTagWof, kTagDedup, kTagAppExecLink}) {
        const Listed d = classify(0x410, tag);
        CHECK(d.type == Type::dir);
        REQUIRE(d.gap.has_value());
        CHECK(*d.gap == fsr::GapCause::reparse_unknown);
    }
    const Listed unknown_file = classify(0x420, 0x80000099);
    REQUIRE(unknown_file.gap.has_value());
    CHECK(*unknown_file.gap == fsr::GapCause::reparse_unknown);
    CHECK(classify(0x410, 0x12345678).gap == fsr::GapCause::reparse_unknown);
}

TEST_CASE("classify: an untagged directory or file with a recall or offline bit", "[file_search][win_rules]") {
    for (const std::uint32_t bit : {0x40000u, 0x400000u, 0x1000u}) {
        const Listed d = classify(0x10 | bit, 0);
        CHECK(d.type == Type::dir);
        REQUIRE(d.gap.has_value());
        CHECK(*d.gap == fsr::GapCause::dataless); // never opened
        const Listed f = classify(0x20 | bit, 0);
        CHECK(f.type == Type::file); // a file is a file; extents_decision keeps it unopened
        CHECK_FALSE(f.gap.has_value());
    }
}

TEST_CASE("classify: cloud directories with the measured values", "[file_search][win_rules]") {
    // populated folders: no gap, family cloud, entered
    for (const auto& [attrs, tag] : {std::pair<std::uint32_t, std::uint32_t>{0x410, 0x9000601A},
                                     {0x410, 0x9000201A},
                                     {0x430, 0x9000701A}}) {
        const Listed d = classify(attrs, tag);
        CHECK(d.type == Type::dir);
        CHECK(d.family == TagFamily::cloud);
        CHECK_FALSE(d.gap.has_value());
    }
    // not populated: dataless gap
    for (const std::uint32_t tag : {0x9000001Au, 0x9000401Au}) {
        const Listed d = classify(0x401410, tag);
        CHECK(d.type == Type::dir);
        CHECK(d.family == TagFamily::cloud);
        REQUIRE(d.gap.has_value());
        CHECK(*d.gap == fsr::GapCause::dataless);
    }
    // each recall or offline bit alone on a cloud directory is a dataless gap
    for (const std::uint32_t bit : {0x40000u, 0x400000u, 0x1000u}) {
        const Listed d = classify(0x410 | bit, 0x9000601A);
        REQUIRE(d.gap.has_value());
        CHECK(*d.gap == fsr::GapCause::dataless);
    }
    // a cloud file is a file of that family, whatever its state (the extents decision opens or not)
    CHECK(classify(0x420, 0x9000601A).type == Type::file);
    CHECK(classify(0x420, 0x9000601A).family == TagFamily::cloud);
    CHECK(classify(0x401620, 0x9000001A).family == TagFamily::cloud);
    // the family is the mask: every state nibble, and the neighbours are not
    for (std::uint32_t nibble = 0; nibble < 16; ++nibble)
        CHECK(classify(0x420, 0x9000001A | (nibble << 12)).family == TagFamily::cloud);
    for (const std::uint32_t tag : {0x9000001Bu, 0x8000001Au, 0x9001001Au}) {
        const Listed d = classify(0x410, tag);
        REQUIRE(d.gap.has_value());
        CHECK(*d.gap == fsr::GapCause::reparse_unknown);
    }
}

// ---- extents ----

TEST_CASE("extents_decision: placeholders are never opened, families say why they are not asked",
          "[file_search][win_rules]") {
    // each recall or offline bit, with and without a visible tag; the measured unhydrated values among them
    for (const std::uint32_t attrs : {0x401620u, 0x481620u, 0x501620u, 0x40000u | 0x20u, 0x400000u | 0x20u, 0x1000u | 0x20u}) {
        for (const TagFamily family : {TagFamily::none, TagFamily::cloud}) {
            const ExtentsDecision d = extents_decision(attrs, family);
            CHECK_FALSE(d.open);
            CHECK_FALSE(d.ioctl);
            CHECK(d.note == "placeholder");
        }
    }
    const auto wof = extents_decision(0x20, TagFamily::wof);
    CHECK(wof.open);
    CHECK_FALSE(wof.ioctl);
    CHECK(wof.note == "wof_external_backing");
    CHECK(wof.note == kNoteWofBacking); // the one spelling the shell also uses when the backing ioctl answers
    CHECK(extents_decision(0x20, TagFamily::dedup).note == "dedup_external_backing");
    const auto alias = extents_decision(0x420, TagFamily::app_exec);
    CHECK(alias.open);
    CHECK_FALSE(alias.ioctl);
    CHECK(alias.note == "app_exec_alias");
    const auto cloud = extents_decision(0x420, TagFamily::cloud); // a fully local cloud file (measured 0x420)
    CHECK(cloud.open);
    CHECK(cloud.ioctl);
    CHECK(cloud.note == "cloud");
    const auto plain = extents_decision(0x20, TagFamily::none);
    CHECK(plain.open);
    CHECK(plain.ioctl);
    CHECK(plain.note.empty());
}

TEST_CASE("handle_decision: the entry is judged again from its opened handle", "[file_search][win_rules]") {
    CHECK(handle_decision(0x20, 0)->ioctl);
    CHECK(handle_decision(0x420, 0x9000601A)->note == "cloud");
    CHECK_FALSE(handle_decision(0x401620, 0x9000001A)->open);       // became a placeholder
    CHECK_FALSE(handle_decision(0x420, kTagMountPoint).has_value()); // became a link
    CHECK_FALSE(handle_decision(0x410, kTagSymlink).has_value());
    CHECK_FALSE(handle_decision(0x10, 0).has_value());               // became a directory
    CHECK_FALSE(handle_decision(0x420, 0x80000099).has_value());     // an unknown tag
}

TEST_CASE("opened_facts: an unknown write time stays unknown and is never defaulted to the epoch",
          "[file_search][win_rules]") {
    struct Opened { // what the shell's open result carries: a size and a time that may be unknown
        std::uint64_t size;
        std::optional<std::int64_t> mtime;
    };
    const auto unknown = opened_facts(Opened{3, std::nullopt});
    CHECK(unknown.opened);
    CHECK(unknown.size == 3);
    CHECK_FALSE(unknown.mtime.has_value()); // the row prints `-`
    const auto epoch = opened_facts(Opened{3, 0});
    CHECK(epoch.opened);
    REQUIRE(epoch.mtime.has_value()); // 0 is a real time and prints `0`
    CHECK(*epoch.mtime == 0);
    CHECK(*opened_facts(Opened{0, 1700000000}).mtime == 1700000000);
}

TEST_CASE("external_backing_of reads the answer of FSCTL_GET_EXTERNAL_BACKING", "[file_search][win_rules]") {
    CHECK(external_backing_of(0) == Backing::backed);
    for (const std::uint32_t code : {342u, 1u, 50u, 87u})
        CHECK(external_backing_of(code) == Backing::not_backed);
    for (const std::uint32_t code : {5u, 122u, 234u, 6u, 999u})
        CHECK(external_backing_of(code) == Backing::unknown);
}

TEST_CASE("retrieval_runs_to_read: a read of the kernel's buffer never leaves the bytes it returned",
          "[file_search][win_rules]") {
    constexpr std::size_t kHeader = 16, kRun = 16, kCap = 32;
    // the stated count is honoured when the bytes hold it
    CHECK(retrieval_runs_to_read(kHeader + 3 * kRun, kHeader, kRun, 3, kCap) == 3);
    CHECK(retrieval_runs_to_read(kHeader + 2 * kRun, kHeader, kRun, 2, kCap) == 2); // an exact fit
    // a stated count above what the bytes hold (a crafted or torn answer): only what fits
    CHECK(retrieval_runs_to_read(kHeader + 3 * kRun, kHeader, kRun, 100, kCap) == 3);
    CHECK(retrieval_runs_to_read(kHeader + 3 * kRun + kRun - 1, kHeader, kRun, 100, kCap) == 3); // a partial run is not one
    CHECK(retrieval_runs_to_read(kHeader + 3 * kRun, kHeader, kRun, 0xFFFFFFFFull, kCap) == 3);
    CHECK(retrieval_runs_to_read(kHeader + 3 * kRun, kHeader, kRun, ~std::uint64_t{0}, kCap) == 3);
    // above the cap with room for more
    CHECK(retrieval_runs_to_read(kHeader + 100 * kRun, kHeader, kRun, 1000, kCap) == kCap);
    CHECK(retrieval_runs_to_read(kHeader + 100 * kRun, kHeader, kRun, kCap + 1, kCap) == kCap);
    // an answer shorter than its header, or none, reads nothing
    CHECK(retrieval_runs_to_read(kHeader - 1, kHeader, kRun, 5, kCap) == 0);
    CHECK(retrieval_runs_to_read(0, kHeader, kRun, 5, kCap) == 0);
    CHECK(retrieval_runs_to_read(kHeader, kHeader, kRun, 5, kCap) == 0); // the header and no run
    // no count, and a run size of zero (a mis-bound structure), read nothing
    CHECK(retrieval_runs_to_read(kHeader + 3 * kRun, kHeader, kRun, 0, kCap) == 0);
    CHECK(retrieval_runs_to_read(kHeader + 3 * kRun, kHeader, 0, 5, kCap) == 0);
}

namespace {

constexpr std::uint64_t kCluster = 4096;

FileExtents map(std::uint32_t err, std::vector<Run> runs, std::uint64_t size = 100000, std::uint32_t attrs = 0x20,
                std::uint64_t cluster = kCluster, std::uint64_t start = 0, std::string_view note = {}) {
    return map_retrieval_pointers({err, start, runs, cluster, size, attrs, note});
}

} // namespace

TEST_CASE("map_retrieval_pointers: runs, holes, compression, encryption", "[file_search][win_rules]") {
    const auto one = map(0, {{8, 100}});
    CHECK(one.state == ExtentsState::ok);
    REQUIRE(one.extents.size() == 1);
    CHECK(one.extents[0] == Extent{0, 100 * kCluster, 8 * kCluster, 0});
    CHECK(one.total == 1);
    CHECK(one.total_exact);

    const auto two = map(0, {{4, 100}, {10, 500}});
    REQUIRE(two.extents.size() == 2);
    CHECK(two.extents[1] == Extent{4 * kCluster, 500 * kCluster, 6 * kCluster, 0});

    const auto hole = map(0, {{4, 100}, {8, -1}, {12, 300}});
    REQUIRE(hole.extents.size() == 3);
    CHECK(hole.extents[1].flags == kUnallocated);
    CHECK(hole.extents[1].physical == 0);
    CHECK(hole.extents[2].physical == 300 * kCluster);

    const auto compressed = map(0, {{4, 100}}, 100000, 0x820);
    CHECK(compressed.extents[0].flags == kCompressed);
    const auto encrypted = map(0, {{4, 100}}, 100000, 0x4020); // unit level only: no real EFS file was measured
    CHECK(encrypted.extents[0].flags == kEncrypted);
}

TEST_CASE("map_retrieval_pointers: the measured shapes", "[file_search][win_rules]") {
    // a wholly sparse file answers success with ONE lcn -1 run: one unallocated extent, not resident
    const auto sparse = map(0, {{16, -1}}, 65536);
    CHECK(sparse.state == ExtentsState::ok);
    REQUIRE(sparse.extents.size() == 1);
    CHECK(sparse.extents[0].flags == kUnallocated);
    CHECK(sparse.extents[0].flags != kResident);
    // the LZNT1 shape: data runs alternating with lcn -1 runs under attribute 0x820
    const auto lznt = map(0, {{4, 100}, {16, -1}, {20, 300}, {32, -1}}, 131072, 0x820);
    REQUIRE(lznt.extents.size() == 4);
    CHECK(lznt.extents[0].flags == kCompressed);
    CHECK(lznt.extents[1].flags == (kCompressed | kUnallocated));
    CHECK(lznt.extents[2].flags == kCompressed);
    CHECK(lznt.extents[3].flags == (kCompressed | kUnallocated));
}

TEST_CASE("map_retrieval_pointers: end of file, unsupported codes and every failure", "[file_search][win_rules]") {
    // ERROR_HANDLE_EOF: a resident file, a 0-byte file
    const auto resident = map(38, {}, 500);
    CHECK(resident.state == ExtentsState::ok);
    REQUIRE(resident.extents.size() == 1);
    CHECK(resident.extents[0] == Extent{0, 0, 500, kResident});
    const auto empty = map(38, {}, 0);
    CHECK(empty.state == ExtentsState::ok);
    CHECK(empty.extents.empty());
    CHECK(empty.total == 0);
    // the three unsupported codes
    for (const std::uint32_t code : {1u, 50u, 87u})
        CHECK(map(code, {}).state == ExtentsState::unsupported);
    // everything else fails, ERROR_INSUFFICIENT_BUFFER among it
    for (const std::uint32_t code : {5u, 122u, 6u, 4390u})
        CHECK(map(code, {{4, 100}}).state == ExtentsState::failed);
    CHECK(map(0, {}).state == ExtentsState::failed);                     // success with no run
    CHECK(map(234, {}).state == ExtentsState::failed);                   // more data with no run
    CHECK(map(0, {{4, 100}}, 1000, 0x20, 0).state == ExtentsState::failed); // a zero cluster size
    CHECK(map(38, {}, 500, 0x20, 0).state == ExtentsState::failed);
    CHECK(map(0, {{4, 100}, {4, 200}}).state == ExtentsState::failed);   // a non-increasing vcn
    CHECK(map(0, {{4, 100}, {2, 200}}).state == ExtentsState::failed);
    CHECK(map(0, {{4, 100}}, 1000, 0x20, kCluster, 4).state == ExtentsState::failed); // not past the starting vcn
    CHECK(map(0, {{4, -2}}).state == ExtentsState::failed);              // not a hole, not a cluster
    // overflow: a vcn or an lcn that cannot be multiplied by the cluster size
    CHECK(map(0, {{~std::uint64_t{0} / 2, 100}}).state == ExtentsState::failed);
    CHECK(map(0, {{4, std::int64_t{0x7fffffffffffffff}}}).state == ExtentsState::failed);
}

TEST_CASE("map_retrieval_pointers: a full buffer is exact, more data is a lower bound", "[file_search][win_rules]") {
    std::vector<Run> runs;
    for (std::uint64_t i = 0; i < kMaxExtents; ++i)
        runs.push_back({(i + 1) * 4, static_cast<std::int64_t>(1000 + i * 10)});
    const auto exact = map(0, runs);
    CHECK(exact.state == ExtentsState::ok);
    CHECK(exact.extents.size() == kMaxExtents);
    CHECK(exact.total == kMaxExtents);
    CHECK(exact.total_exact);
    const auto more = map(234, runs); // ERROR_MORE_DATA: the buffer was filled and the file has more
    CHECK(more.state == ExtentsState::ok);
    CHECK(more.extents.size() == kMaxExtents);
    CHECK(more.total == kMaxExtents + 1);
    CHECK_FALSE(more.total_exact);
    FileExtents shown = more;
    CHECK(format_extents_row({1, 2}, shown).find("|>=33|") != std::string::npos);
}

TEST_CASE("format_extents_row prints the note after the state and leaves existing rows byte-identical",
          "[file_search][win_rules]") {
    FileExtents placeholder;
    placeholder.state = ExtentsState::unsupported;
    placeholder.note = "placeholder";
    CHECK(format_extents_row({1, 2}, placeholder) == "extents|0000000000000001:0000000000000002|unsupported:placeholder|0|-");
    FileExtents cloud;
    cloud.state = ExtentsState::ok;
    cloud.note = "cloud";
    cloud.add({0, 4096, 4096, 0});
    CHECK(format_extents_row({1, 2}, cloud) == "extents|0000000000000001:0000000000000002|ok:cloud|1|0:4096:4096:-");
    FileExtents plain = cloud;
    plain.note = {};
    CHECK(format_extents_row({1, 2}, plain) == "extents|0000000000000001:0000000000000002|ok|1|0:4096:4096:-");
    FileExtents failed;
    failed.state = ExtentsState::failed;
    CHECK(format_extents_row({1, 2}, failed) == "extents|0000000000000001:0000000000000002|failed|0|-");
}

TEST_CASE("map_retrieval_pointers: the note rides an answered list only", "[file_search][win_rules]") {
    constexpr std::uint32_t kAttrs = 0x20;
    for (const std::uint32_t code : {0u, 234u}) // success, and more data (a partial answer is an answer)
        CHECK(map(code, {{8, 100}}, 100000, kAttrs, kCluster, 0, "cloud").note == "cloud");
    CHECK(map(38, {}, 500, kAttrs, kCluster, 0, "cloud").note == "cloud"); // end of file: resident
    CHECK(map(38, {}, 0, kAttrs, kCluster, 0, "cloud").note == "cloud");   // end of file: empty
    // a failed or unsupported answer carries none
    const auto failed = map(1117, {}, 100000, kAttrs, kCluster, 0, "cloud"); // an I/O error
    CHECK(failed.state == ExtentsState::failed);
    CHECK(failed.note.empty());
    const auto unsupported = map(1, {}, 100000, kAttrs, kCluster, 0, "cloud");
    CHECK(unsupported.state == ExtentsState::unsupported);
    CHECK(unsupported.note.empty());
    CHECK(map(0, {{8, 100}}, 100000, kAttrs, 0, 0, "cloud").note.empty()); // a zero cluster size
    CHECK(map(0, {{8, 100}}).note.empty());                                // no note given
}

// ---- identity ----

TEST_CASE("ids: NTFS only, by name, and an id that is not a stable 64-bit value reads 0", "[file_search][win_rules]") {
    CHECK(fs_has_stable_ids("NTFS"));
    for (const char* name : {"ReFS", "FAT", "FAT32", "exFAT", "ntfs", "", "unreadable"})
        CHECK_FALSE(fs_has_stable_ids(name));
    // the measured NON-ZERO FAT listing ids are never reported
    for (const std::uint64_t fat_id : {0x400080ULL, 0x3b0a0ULL, 0x33140ULL})
        for (const char* name : {"FAT", "FAT32", "exFAT", "ReFS"})
            CHECK(stable_id(fs_has_stable_ids(name), fat_id, 0) == 0);
    CHECK(stable_id(true, 0x0003000000001234ULL, 0) == 0x0003000000001234ULL);
    CHECK(stable_id(true, 0x1234, 1) == 0);                // a non-zero high half
    CHECK(stable_id(true, 0, 0) == 0);                     // zero
    CHECK(stable_id(true, ~std::uint64_t{0}, 0) == 0);     // all ones
    CHECK(stable_id(false, 0x1234, 0) == 0);
}

// ---- volumes ----

TEST_CASE("fstype_token: the allow-list holds the filesystems and no drive-type token", "[file_search][win_rules]") {
    CHECK(fstype_token(kDriveFixed, "NTFS", true, true) == "NTFS");
    CHECK(fstype_token(kDriveFixed, "ReFS", true, true) == "ReFS");
    CHECK(fstype_token(kDriveFixed, "exFAT", true, true) == "exFAT");
    CHECK(fstype_token(kDriveFixed, "", true, false) == "unreadable");
    CHECK(fstype_token(kDriveFixed, "NTFS", false, true) == "not_a_volume"); // a SUBST drive
    CHECK(fstype_token(kDriveRemovable, "NTFS", true, true) == "removable");
    CHECK(fstype_token(kDriveCdrom, "CDFS", true, true) == "cdrom");
    CHECK(fstype_token(kDriveRamdisk, "NTFS", true, true) == "ramdisk");
    CHECK(fstype_token(kDriveRemote, "NTFS", false, false) == kWindowsRemoteDrive);
    CHECK(fstype_token(kDriveNoRootDir, "", false, false) == "no_volume");
    CHECK(fstype_token(kDriveUnknown, "", false, false) == "unknown");
    CHECK(fstype_token(99, "", false, false) == "unknown");
    for (const char* ok_name : {"NTFS", "ReFS", "FAT", "FAT32", "exFAT"})
        CHECK(yuzu::shared::is_searchable_local_fstype(ok_name));
    for (const char* token : {"unreadable", "not_a_volume", "removable", "cdrom", "ramdisk", "remote", "no_volume", "unknown"})
        CHECK_FALSE(yuzu::shared::is_searchable_local_fstype(token));
}

// ---- the source of a unit ----

namespace {

/// The facts that select the NTFS source on a fixed NTFS volume root: elevated, solid state, NVMe.
yuzu::agent::win::NtfsVolume nvme_facts(std::uint32_t bus = 17) {
    yuzu::agent::win::NtfsVolume v;
    v.status = yuzu::agent::BoundedStatus::Completed;
    v.ntfs = true;
    v.seek_penalty = yuzu::agent::win::SeekPenalty::none;
    v.bus_type = bus;
    return v;
}

} // namespace

TEST_CASE("enum_source_token: every refusal selects the walk, a fixed NTFS root on a solid-state fixed bus does not",
          "[file_search][win_rules]") {
    using yuzu::agent::BoundedStatus;
    using yuzu::agent::win::NtfsVolume;
    using yuzu::agent::win::SeekPenalty;
    CHECK(enum_source_token(kDriveFixed, "NTFS", true, false, nvme_facts()) == kNtfsEnumSource);
    CHECK(enum_source_token(kDriveFixed, "NTFS", true, false, nvme_facts(11)) == kNtfsEnumSource); // SATA

    CHECK(enum_source_token(kDriveFixed, "NTFS", false, false, nvme_facts()).empty()); // not the volume root
    for (const std::uint32_t drive : {kDriveUnknown, kDriveNoRootDir, kDriveRemovable, kDriveRemote, kDriveCdrom,
                                      kDriveRamdisk})
        CHECK(enum_source_token(drive, "NTFS", true, false, nvme_facts()).empty());
    for (const char* fs_name : {"", "ReFS", "FAT32", "exFAT", "ntfs"})
        CHECK(enum_source_token(kDriveFixed, fs_name, true, false, nvme_facts()).empty());
    for (const BoundedStatus status :
         {BoundedStatus::TimedOut, BoundedStatus::Busy, BoundedStatus::Abandoned, BoundedStatus::Rejected}) {
        NtfsVolume v = nvme_facts();
        v.status = status;
        CHECK(enum_source_token(kDriveFixed, "NTFS", true, false, v).empty());
    }
    for (const std::uint32_t error : {5u /*not elevated*/, 87u, 1005u}) {
        NtfsVolume v = nvme_facts();
        v.win_error = error;
        CHECK(enum_source_token(kDriveFixed, "NTFS", true, false, v).empty());
    }
    NtfsVolume not_ntfs = nvme_facts();
    not_ntfs.ntfs = false;
    CHECK(enum_source_token(kDriveFixed, "NTFS", true, false, not_ntfs).empty());
    for (const SeekPenalty penalty : {SeekPenalty::incurs, SeekPenalty::unknown}) {
        NtfsVolume v = nvme_facts();
        v.seek_penalty = penalty;
        CHECK(enum_source_token(kDriveFixed, "NTFS", true, false, v).empty());
    }
    for (const std::uint32_t bus : {0u /*unknown*/, 4u /*1394*/, 7u /*USB*/, 12u /*SD*/, 13u /*MMC*/}) {
        INFO(bus);
        CHECK(enum_source_token(kDriveFixed, "NTFS", true, false, nvme_facts(bus)).empty());
    }
    CHECK(enum_source_token(kDriveFixed, "NTFS", true, false, NtfsVolume{}).empty()); // never asked

    // the facts are asked only where they can matter
    CHECK(ntfs_source_candidate(kDriveFixed, "NTFS", true, false));
    CHECK_FALSE(ntfs_source_candidate(kDriveFixed, "NTFS", false, false));
    CHECK_FALSE(ntfs_source_candidate(kDriveRemovable, "NTFS", true, false));
    CHECK_FALSE(ntfs_source_candidate(kDriveFixed, "ReFS", true, false));
}

TEST_CASE("enum_source_token: a USB disk that reports a fixed drive and no seek penalty is walked",
          "[file_search][win_rules]") {
    CHECK(enum_source_token(kDriveFixed, "NTFS", true, false, nvme_facts(7)).empty());
}

TEST_CASE("enum_source_token: a depth-limited request answers the walk for a volume the records would serve",
          "[file_search][win_rules]") {
    CHECK(enum_source_token(kDriveFixed, "NTFS", true, false, nvme_facts()) == kNtfsEnumSource);
    CHECK(enum_source_token(kDriveFixed, "NTFS", true, true, nvme_facts()).empty());
    CHECK_FALSE(ntfs_source_candidate(kDriveFixed, "NTFS", true, true)); // so its facts are not read
}

TEST_CASE("ntfs_volume_name: the reads are bound to the volume GUID name, never a letter", "[file_search][win_rules]") {
    const std::string guid = std::string("Volume{") + kGuidLower + "}";
    CHECK(ntfs_volume_name("\\\\?\\" + guid + "\\") == guid);
    for (const std::string& bad : {std::string("C:\\"), std::string("\\\\?\\C:\\"), guid, "\\\\?\\" + guid,
                                   std::string("-"), std::string(), std::string("\\\\?\\Volume{x}\\")})
        CHECK(ntfs_volume_name(bad).empty());
}

// ---- the volumes of an all-volumes search ----

namespace {

using std::chrono_literals::operator""ms;
using std::chrono_literals::operator""s;
using yuzu::agent::BoundedStatus;
using yuzu::agent::win::VolumeEnumEnd;
using yuzu::agent::win::Volumes;

/// `\\?\Volume{...}\` for volume number `n`; the GUID is upper case, the label is lower.
std::string volume_name(unsigned n) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string tail(12, '0');
    for (int i = 11; i >= 0 && n != 0; --i, n /= 16)
        tail[static_cast<std::size_t>(i)] = kHex[n % 16];
    return "\\\\?\\Volume{0000AAAA-0000-0000-0000-" + tail + "}\\";
}

std::string label_guid(unsigned n) {
    auto g = volume_name(n).substr(4, 7 + 36 + 1); // Volume{guid}
    for (std::size_t i = 7; i < g.size(); ++i)
        g[i] = static_cast<char>(g[i] >= 'A' && g[i] <= 'F' ? g[i] - 'A' + 'a' : g[i]);
    return g;
}

/// The spelling a volume is asked about: the GUID the listing named, upper case as listed.
std::string asked_guid(unsigned n) { return ntfs_volume_name(volume_name(n)); }

Volumes listing_of(const std::vector<std::vector<std::string>>& mounts_per_volume) {
    Volumes v;
    v.status = BoundedStatus::Completed;
    for (std::size_t i = 0; i < mounts_per_volume.size(); ++i) {
        yuzu::agent::win::VolumeFacts f;
        f.name = volume_name(static_cast<unsigned>(i));
        f.mount_points = mounts_per_volume[i];
        v.volumes.push_back(std::move(f));
    }
    return v;
}

/// A fake clock and an `ask` over it: each volume takes `takes` (default 10 ms) and answers a fixed NTFS volume; a
/// volume in `blocked` answers at once as still blocked; a query that takes longer than its allowance is blocked
/// when the allowance ends. Every allowance and every ask is recorded.
struct FakeVolumes {
    Clock::time_point t{Clock::time_point{} + 1000s};
    Clock::time_point start{t};
    std::chrono::milliseconds takes{10ms};
    std::set<std::string> blocked;
    /// A volume named here answers, but its information cannot be read.
    std::set<std::string> unhealthy;
    /// A volume named here answers this drive type and filesystem instead of a fixed NTFS volume.
    std::map<std::string, std::pair<unsigned, std::string>> kinds;
    bool not_asked{false};
    std::vector<std::string> asked;
    std::vector<std::chrono::milliseconds> allowances;
    std::function<void(std::size_t asks)> after_ask;

    VolumeAsk ask() {
        return [this](const std::string& volume, std::chrono::milliseconds allowance) {
            asked.push_back(volume);
            allowances.push_back(allowance);
            Asked a;
            if (not_asked)
                return a;
            if (blocked.contains(volume)) {
                a.status = AskStatus::blocked;
            } else if (takes > allowance) {
                t += allowance;
                a.status = AskStatus::blocked;
            } else {
                t += takes;
                a.status = AskStatus::answered;
                a.facts.has_guid = true;
                a.facts.guid_path = "\\\\?\\" + (volume.starts_with("Volume{") ? volume : "Volume{" + volume + "}") + "\\";
                a.facts.drive_type = kDriveFixed;
                a.facts.fs_name = "NTFS";
                if (const auto k = kinds.find(volume); k != kinds.end()) {
                    a.facts.drive_type = k->second.first;
                    a.facts.fs_name = k->second.second;
                }
                a.facts.info_ok = !unhealthy.contains(volume);
                a.facts.serial = 7;
            }
            if (after_ask)
                after_ask(asked.size());
            return a;
        };
    }
    std::optional<yuzu::shared::MountTable> table(const Volumes& listing, std::chrono::milliseconds budget = 10s,
                                                  const std::function<bool()>& stop = [] { return false; }) {
        return windows_mount_table(listing, ask(), 5s, [this] { return t; }, start + budget, stop);
    }
};

std::vector<std::string> mount_points_of(const std::optional<yuzu::shared::MountTable>& table) {
    std::vector<std::string> out;
    REQUIRE(table.has_value());
    for (const auto& e : table->entries)
        out.push_back(e.mount_point);
    return out;
}

} // namespace

TEST_CASE("volume_label: the lowest drive letter, else the lower-cased GUID, never a folder mount, nullopt for a bad name",
          "[file_search][win_rules]") {
    const auto label = [](const std::string& name, std::vector<std::string> mounts) {
        return volume_label(name, mounts);
    };
    CHECK(label(volume_name(1), {"C:\\"}) == "C:");
    CHECK(label(volume_name(1), {"E:\\", "d:\\", "Z:\\"}) == "D:");
    CHECK(label(volume_name(1), {}) == label_guid(1)); // no mount point: the GUID, lower-cased
    CHECK(label(volume_name(1), {"C:\\mnt\\disk\\", "D:\\data\\"}) == label_guid(1)); // folder mounts name nothing
    CHECK(label(volume_name(1), {"C:", "C:\\\\", "1:\\"}) == label_guid(1));           // not a drive-letter root
    CHECK(label(volume_name(1), {"C:\\mnt\\", "F:\\"}) == "F:");
    for (const char* bad : {"", "C:\\", "\\\\?\\C:\\", "Volume{0000AAAA-0000-0000-0000-000000000001}\\",
                            "\\\\?\\Volume{x}\\", "\\\\?\\Volume{0000AAAA-0000-0000-0000-000000000001}"})
        CHECK_FALSE(label(bad, {"C:\\"}).has_value());
}

TEST_CASE("windows_mount_table: lettered, drive-less, folder-mounted and double-lettered volumes each get one entry",
          "[file_search][win_rules]") {
    FakeVolumes world;
    const Volumes listing = listing_of({{"C:\\"}, {}, {"E:\\mnt\\"}, {"G:\\", "F:\\"}});
    const auto table = world.table(listing);
    REQUIRE(table.has_value());
    CHECK(mount_points_of(table) == std::vector<std::string>{"/C:", "/" + label_guid(1), "/" + label_guid(2), "/F:"});
    // every volume is asked by the GUID it was listed with, a lettered one included
    CHECK(world.asked == std::vector<std::string>{asked_guid(0), asked_guid(1), asked_guid(2), asked_guid(3)});
    for (const auto& e : table->entries) {
        CHECK(e.fstype == "NTFS");
        CHECK(e.dev_minor == 7);
    }
    // the plan reads each entry as a unit of its own, walked from its label, with none containing another
    const VolumePlan plan = build_plan(*table, std::string(fsr::kAllVolumesRoot), Os::windows);
    REQUIRE(plan.valid);
    CHECK(plan.units.size() == 4);
    CHECK(plan.refused.empty());
}

TEST_CASE("windows_mount_table: a removable or optical volume is a refused entry and the fixed one is still walked",
          "[file_search][win_rules]") {
    FakeVolumes world;
    world.kinds[asked_guid(1)] = {kDriveRemovable, "NTFS"};
    world.kinds[asked_guid(2)] = {kDriveCdrom, "CDFS"};
    const auto table = world.table(listing_of({{"C:\\"}, {"E:\\"}, {"F:\\"}}));
    REQUIRE(table.has_value());
    REQUIRE(table->entries.size() == 3);
    CHECK(table->entries[0].fstype == "NTFS");
    CHECK(table->entries[1].fstype == "removable");
    CHECK(table->entries[2].fstype == "cdrom");
    const VolumePlan plan = build_plan(*table, std::string(fsr::kAllVolumesRoot), Os::windows);
    REQUIRE(plan.valid);
    REQUIRE(plan.units.size() == 1);
    CHECK(plan.units[0].walk_root == "/C:");
    CHECK(plan.refused.size() == 2);
}

TEST_CASE("windows_mount_table: a listing that did not complete is never a table", "[file_search][win_rules]") {
    FakeVolumes world;
    for (const VolumeEnumEnd end : {VolumeEnumEnd::Capped, VolumeEnumEnd::FirstFailed, VolumeEnumEnd::NextFailed,
                                    VolumeEnumEnd::Threw}) {
        Volumes listing = listing_of({{"C:\\"}, {"D:\\"}});
        listing.enum_end = end;
        CHECK_FALSE(world.table(listing).has_value());
    }
    for (const BoundedStatus status : {BoundedStatus::TimedOut, BoundedStatus::Busy, BoundedStatus::Abandoned,
                                       BoundedStatus::Rejected}) {
        Volumes listing = listing_of({{"C:\\"}});
        listing.status = status;
        CHECK_FALSE(world.table(listing).has_value());
    }
    CHECK(world.asked.empty());
}

TEST_CASE("windows_mount_table: a blocked volume is reported unreadable and the answered ones are kept",
          "[file_search][win_rules]") {
    FakeVolumes world;
    world.blocked = {asked_guid(1)};
    const auto table = world.table(listing_of({{"C:\\"}, {"D:\\"}, {"E:\\"}}));
    REQUIRE(table.has_value());
    REQUIRE(table->entries.size() == 3);
    CHECK(table->entries[0].fstype == "NTFS");
    CHECK(table->entries[1].mount_point == "/D:");
    CHECK(table->entries[1].fstype == std::string(fsr::kUnreadableVolume));
    CHECK(table->entries[2].fstype == "NTFS");

    // a volume whose mount points could not be read is reported by its GUID, never asked, never silently lost
    Volumes unread = listing_of({{"C:\\"}, {"D:\\"}});
    unread.volumes[1].mounts_error = 5;
    FakeVolumes other;
    const auto partial = other.table(unread);
    REQUIRE(partial.has_value());
    REQUIRE(partial->entries.size() == 2);
    CHECK(partial->entries[1].mount_point == "/" + label_guid(1));
    CHECK(partial->entries[1].fstype == std::string(fsr::kUnreadableVolume));
    CHECK(other.asked == std::vector<std::string>{asked_guid(0)});
}

TEST_CASE("windows_mount_table: a volume whose information cannot be read is unreadable and the healthy ones are kept",
          "[file_search][win_rules]") {
    FakeVolumes world;
    world.unhealthy = {asked_guid(1)};
    const auto table = world.table(listing_of({{"C:\\"}, {"D:\\"}, {"E:\\"}}));
    REQUIRE(table.has_value());
    REQUIRE(table->entries.size() == 3);
    CHECK(table->entries[0].fstype == "NTFS");
    CHECK(table->entries[1].fstype == std::string(fsr::kUnreadableVolume));
    CHECK(table->entries[2].fstype == "NTFS");
}

TEST_CASE("windows_mount_table: a listed volume that answers with no root is unreadable, not a refused drive type",
          "[file_search][win_rules]") {
    for (const std::uint32_t drive : {kDriveNoRootDir, kDriveUnknown}) {
        CAPTURE(drive);
        FakeVolumes world;
        world.kinds[asked_guid(1)] = {drive, ""};
        const auto table = world.table(listing_of({{"C:\\"}, {"D:\\"}}));
        REQUIRE(table.has_value());
        REQUIRE(table->entries.size() == 2);
        CHECK(table->entries[0].fstype == "NTFS");
        CHECK(table->entries[1].fstype == std::string(fsr::kUnreadableVolume));
    }
}

TEST_CASE("windows_mount_table: no worker to ask, a malformed name or a label shared by two volumes is no table",
          "[file_search][win_rules]") {
    FakeVolumes none;
    none.not_asked = true;
    CHECK_FALSE(none.table(listing_of({{"C:\\"}, {"D:\\"}})).has_value());
    CHECK(none.asked.size() == 1); // the first ask found no worker: the rest are not tried

    Volumes malformed = listing_of({{"C:\\"}, {"D:\\"}});
    malformed.volumes[1].name = "\\\\?\\NotAVolume\\";
    FakeVolumes bad;
    CHECK_FALSE(bad.table(malformed).has_value());

    // two volumes that both claim drive C: would be one label
    FakeVolumes twins;
    CHECK_FALSE(twins.table(listing_of({{"C:\\"}, {"C:\\"}})).has_value());
}

TEST_CASE("windows_mount_table: 64 and 256 volumes that answer in 4 s end inside one 10 s budget with three asks at most",
          "[file_search][win_rules]") {
    for (const std::size_t count : {std::size_t{64}, std::size_t{256}}) {
        INFO(count);
        FakeVolumes world;
        world.takes = 4s;
        const auto table = world.table(listing_of(std::vector<std::vector<std::string>>(count)));
        CHECK_FALSE(table.has_value());
        CHECK(world.asked.size() <= 3);
        CHECK(world.t - world.start <= 10s); // the budget, whatever the volume count
        // each allowance is min(the per-volume bound, the time left)
        std::chrono::milliseconds spent{0};
        for (const auto allowance : world.allowances) {
            CHECK(allowance == (std::min)(std::chrono::milliseconds{5s}, std::chrono::milliseconds{10s} - spent));
            spent += (std::min)(allowance, std::chrono::milliseconds{4s});
        }
    }
}

TEST_CASE("windows_mount_table: a stop after the second ask makes no third ask", "[file_search][win_rules]") {
    FakeVolumes world;
    std::size_t asks = 0;
    world.after_ask = [&asks](std::size_t n) { asks = n; };
    const auto table = world.table(listing_of(std::vector<std::vector<std::string>>(10)), 10s, [&asks] { return asks >= 2; });
    CHECK_FALSE(table.has_value());
    CHECK(world.asked.size() == 2);
    // a stop that is set before the first ask makes none
    FakeVolumes early;
    CHECK_FALSE(early.table(listing_of({{"C:\\"}}), 10s, [] { return true; }).has_value());
    CHECK(early.asked.empty());
}

TEST_CASE("windows_mount_table: a blocked query keeps its own outcome when it ends the budget, a volume left to ask drops the table",
          "[file_search][win_rules]") {
    FakeVolumes spent; // both volumes take longer than their allowance; the second one's is the whole budget left
    spent.takes = 6s;
    const auto last = spent.table(listing_of({{"C:\\"}, {"D:\\"}}), 8s);
    REQUIRE(last.has_value());
    REQUIRE(last->entries.size() == 2);
    CHECK(last->entries[1].fstype == std::string(fsr::kUnreadableVolume));
    FakeVolumes more;
    more.takes = 6s;
    CHECK_FALSE(more.table(listing_of({{"C:\\"}, {"D:\\"}, {"E:\\"}}), 8s).has_value()); // E: has no time left

    FakeVolumes inside;
    inside.takes = 6s;
    const auto table = inside.table(listing_of({{"C:\\"}}), 20s);
    REQUIRE(table.has_value()); // 6 s is over the 5 s bound but the budget is not spent: the volume is unreadable
    CHECK(table->entries.at(0).fstype == std::string(fsr::kUnreadableVolume));
    CHECK(inside.allowances == std::vector<std::chrono::milliseconds>{5s});
}

TEST_CASE("named_root_mount_table: one entry, and the stop flag is asked before and after the volume query",
          "[file_search][win_rules]") {
    FakeVolumes world;
    const auto ask = [inner = world.ask()](const Label& label) { return inner(label.volume, 5s); };
    const auto table = named_root_mount_table("/C:", ask, [] { return false; });
    REQUIRE(table.has_value());
    REQUIRE(table->entries.size() == 1);
    VolumeFacts facts;
    facts.has_guid = true;
    facts.guid_path = "\\\\?\\Volume{C:}\\";
    const auto want = mount_entry_of("C:", facts);
    CHECK(table->entries[0].mount_point == want.mount_point);
    CHECK(table->entries[0].root == want.root);
    CHECK(table->entries[0].fstype == "NTFS");
    CHECK(world.asked == std::vector<std::string>{"C:"});

    world.asked.clear();
    CHECK_FALSE(named_root_mount_table("/C:", ask, [] { return true; }).has_value());
    CHECK(world.asked.empty());

    // the flag is set while the query runs: the answer is not used
    CHECK_FALSE(named_root_mount_table("/C:", ask, [&world] { return !world.asked.empty(); }).has_value());
    CHECK(world.asked.size() == 1);

    CHECK_FALSE(named_root_mount_table("C:", ask, [] { return false; }).has_value()); // malformed: no ask
    CHECK(world.asked.size() == 1);

    for (const bool refused : {false, true}) {
        FakeVolumes silent;
        silent.blocked = {"C:"};
        silent.not_asked = refused;
        CHECK_FALSE(named_root_mount_table(
                        "/C:", [inner = silent.ask()](const Label& label) { return inner(label.volume, 5s); },
                        [] { return false; })
                        .has_value());
    }
}

// ---- the refusal maps ----

TEST_CASE("root_state_of and list_error_of read the primitive's refusals", "[file_search][win_rules]") {
    using R = cfs::Reason;
    using S = yuzu::shared::fs_walk::RootState;
    using L = yuzu::shared::fs_walk::ListError;
    // a cloud-family tag is no link; a link tag, or no tag, is
    CHECK(root_state_of(R::ReparseRejected, 0, 0x9000701A) == S::other);
    CHECK(root_state_of(R::ReparseRejected, 0, 0x9000201A) == S::other);
    CHECK(root_state_of(R::ReparseRejected, 0, kTagMountPoint) == S::is_link);
    CHECK(root_state_of(R::ReparseRejected, 0, kTagSymlink) == S::is_link);
    CHECK(root_state_of(R::ReparseRejected, 0, 0) == S::is_link);
    CHECK(root_state_of(R::OsError, 2, 0) == S::not_found);
    CHECK(root_state_of(R::OsError, 3, 0) == S::not_found);
    CHECK(root_state_of(R::OsError, 267, 0) == S::not_a_directory);
    CHECK(root_state_of(R::OsError, 5, 0) == S::other);
    CHECK(root_state_of(R::DeviceBoundary, 0, 0) == S::other);
    CHECK(root_state_of(R::Unsupported, 0, 0) == S::other);
    CHECK(root_state_of(R::None, 0, 0) == S::ok);

    CHECK(list_error_of(R::ReparseRejected, 0, 0x9000701A) == L::dataless);
    CHECK(list_error_of(R::ReparseRejected, 0, kTagMountPoint) == L::unreadable);
    CHECK(list_error_of(R::ReparseRejected, 0, 0) == L::unreadable);
    CHECK(list_error_of(R::OsError, 362, 0) == L::dataless); // the provider is not running
    CHECK(list_error_of(R::OsError, 5, 0) == L::permission_denied);
    CHECK(list_error_of(R::OsError, 2, 0) == L::unreadable);
    CHECK(list_error_of(R::DeviceBoundary, 0, 0) == L::unreadable);
}

TEST_CASE("windows user profile rule in both label forms", "[file_search][win_rules]") {
    const std::string vol = std::string("/Volume{") + kGuidLower + "}";
    for (const std::string& base : {std::string("/C:"), vol}) {
        INFO(base);
        CHECK(is_user_profile_path(base + "/Users/alice", Os::windows));
        CHECK(is_user_profile_path(base + "/Users/alice/Documents/x.txt", Os::windows));
        CHECK(is_user_profile_path(base + "/users/ALICE", Os::windows));
        for (const char* shared : {"Public", "Default", "Default User", "All Users", "public", "ALL USERS"})
            CHECK_FALSE(is_user_profile_path(base + "/Users/" + shared, Os::windows));
        CHECK_FALSE(is_user_profile_path(base + "/Users", Os::windows));
        CHECK_FALSE(is_user_profile_path(base + "/Windows/System32", Os::windows));
        CHECK_FALSE(is_user_profile_path(base + "/Usersx/alice", Os::windows));
    }
    CHECK(is_user_profile_path("/c:/users/ALICE", Os::windows));
    CHECK_FALSE(is_user_profile_path("/Users/alice", Os::windows)); // no volume component: not a label
    CHECK_FALSE(is_user_profile_path("/C:", Os::windows));
}

TEST_CASE("windows digest identity: a file that is not the listed one is changed", "[file_search][win_rules]") {
    using yuzu::shared::fs_read::FileStamp;
    using End = yuzu::shared::fs_read::StreamEnd;
    FileStamp stamp;
    stamp.id = 7;
    CHECK(digest_end(End::ok, true, 7, stamp) == End::ok);
    CHECK(digest_end(End::ok, true, 8, stamp) == End::changed);
    CHECK(digest_end(End::ok, true, 0, stamp) == End::ok);  // the listing gave no id
    CHECK(digest_end(End::ok, false, 8, stamp) == End::ok); // ids that are not stable compare nothing
    CHECK(digest_end(End::ok, true, 8, std::nullopt) == End::ok);
    CHECK(digest_end(End::too_large, true, 8, stamp) == End::too_large);
    CHECK(digest_end(End::busy, true, 8, stamp) == End::busy);
}
