/**
 * test_mapped_files_win.cpp -- the Windows side of the mapped-file read: the local-disk name
 * predicate and the returned-length name decode
 * (agents/shared/mapped_files_win.hpp). Fixtures only, so it runs on every host.
 */

#include <catch2/catch_test_macros.hpp>

#include <mapped_files_win.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

using namespace yuzu::shared;

TEST_CASE("Windows mapped: only a HarddiskVolume name is on a local disk", "[mapped_files][agent]") {
    static_assert(nt_name_on_local_disk("\\Device\\HarddiskVolume3\\Windows\\a.dll"));
    static_assert(nt_name_on_local_disk("\\DEVICE\\harddiskvolume12\\a"));
    static_assert(!nt_name_on_local_disk("\\Device\\HarddiskVolume\\a"));
    static_assert(!nt_name_on_local_disk("\\Device\\HarddiskVolume3"));
    static_assert(!nt_name_on_local_disk("\\Device\\HarddiskVolume3x\\a"));
    static_assert(!nt_name_on_local_disk("\\Device\\Mup\\server\\share\\a.dll"));
    static_assert(!nt_name_on_local_disk("C:\\Windows\\a.dll"));
    static_assert(!nt_name_on_local_disk(""));
}

TEST_CASE("Windows mapped: a name is decoded by the returned length", "[mapped_files][agent]") {
    const std::u16string buffer{u"\\a\u00e9\0zz", 6};
    CHECK(decode_mapped_name(buffer, 3) == "\\a\xc3\xa9");
    CHECK_FALSE(decode_mapped_name(buffer, 0));             // the call failed
    CHECK_FALSE(decode_mapped_name(buffer, buffer.size())); // full: maybe cut
    CHECK_FALSE(decode_mapped_name(buffer, 100));           // more than the buffer holds
    CHECK_FALSE(decode_mapped_name(buffer, 4));             // an embedded NUL
    const char16_t lone[] = {u'a', char16_t{0xD800}, u'b', u'c'};
    CHECK_FALSE(decode_mapped_name(std::u16string_view{lone, 4}, 3));
}
