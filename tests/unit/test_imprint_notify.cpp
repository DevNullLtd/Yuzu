/**
 * test_imprint_notify.cpp -- imprint_notify.hpp: the stored journal position, the directory a journal
 * record asks to be listed again and how far the position may move. Pure: the records are built here,
 * so no volume, no store and no clock is involved.
 */

#include <catch2/catch_test_macros.hpp>

#include "imprint_notify.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

using namespace yuzu::imprint;
namespace ntfs = yuzu::shared::ntfs;

namespace {

constexpr std::uint32_t kFile = 0x20;
constexpr std::uint32_t kDir = kNotifyDirectoryAttribute;

ntfs::UsnJournalRecord record(std::uint64_t frn, std::uint64_t parent, std::u16string name,
                              std::uint32_t reason, std::uint32_t attributes = kFile) {
    ntfs::UsnJournalRecord r;
    r.frn_lo = frn;
    r.parent_lo = parent;
    r.name = std::move(name);
    r.reason = reason;
    r.attributes = attributes;
    return r;
}

} // namespace

TEST_CASE("notify: a stored position round-trips and another source or length is lost", "[imprint][notify]") {
    const NotifyPosition at{0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL};
    const std::string blob = encode_notify_position(at);
    REQUIRE(blob.size() == kNotifyPositionBytes);
    CHECK(blob[0] == kNotifySourceNtfsJournal);
    CHECK(static_cast<unsigned char>(blob[1]) == 0x88); // little-endian
    CHECK(decode_notify_position(blob) == at);
    CHECK(decode_notify_position(encode_notify_position({7, 0})) == NotifyPosition{7, 0});

    std::string other_source = blob;
    other_source[0] = 2;
    CHECK_FALSE(decode_notify_position(other_source));
    CHECK_FALSE(decode_notify_position(blob.substr(0, kNotifyPositionBytes - 1)));
    CHECK_FALSE(decode_notify_position(blob + '\0'));
    CHECK_FALSE(decode_notify_position(""));
}

TEST_CASE("notify: a directory from the names read is spelled below the volume root", "[imprint][notify]") {
    CHECK(notify_dir_of(u"\\") == "");
    CHECK(notify_dir_of(u"\\Users\\sam") == "Users/sam");
    CHECK(notify_path_of("", u"a.txt") == "a.txt");
    CHECK(notify_path_of("Users/sam", u"a.txt") == "Users/sam/a.txt");
}

TEST_CASE("notify: a created or renamed-in directory is a subtree scope, all else its parent", "[imprint][notify]") {
    const NotifyScope parent{"p", false};
    CHECK(notify_scope_of(record(2, 1, u"d", ntfs::kUsnReasonFileCreate, kDir), "p") == NotifyScope{"p/d", true});
    CHECK(notify_scope_of(record(2, 1, u"d", ntfs::kUsnReasonRenameNewName, kDir), "") == NotifyScope{"d", true});
    CHECK(notify_scope_of(record(2, 1, u"f", ntfs::kUsnReasonFileCreate), "p") == parent);
    CHECK(notify_scope_of(record(2, 1, u"d", ntfs::kUsnReasonFileDelete, kDir), "p") == parent);
    CHECK(notify_scope_of(record(2, 1, u"d", ntfs::kUsnReasonFileCreate | ntfs::kUsnReasonFileDelete, kDir), "p") ==
          parent);
    CHECK(notify_scope_of(record(2, 1, u"d", 0x8000 /* BASIC_INFO_CHANGE */, kDir), "p") == parent);
}
