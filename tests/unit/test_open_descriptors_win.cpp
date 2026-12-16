/**
 * test_open_descriptors_win.cpp -- the Windows side of the open descriptor listing over fixture
 * buffers and plain mirrors: the handle snapshot, the facts of one File handle, the owner-pid
 * tables and the assembly of one process. No Windows header, so it runs on every host.
 */

#include <catch2/catch_test_macros.hpp>

#include <open_descriptors_win.hpp>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <utility>
#include <vector>

using namespace yuzu::shared;

namespace {

constexpr std::uint16_t kFileType = 37, kEventType = 16;
constexpr std::uint32_t kOwnPid = 1000, kPid = 4242;
constexpr std::uint64_t kNulHandle = 0x44, kObjectAddress = 0xFFFF'A801'2345'6780;

template <typename T> void put(std::vector<unsigned char>& buf, std::size_t off, T value) {
    std::memcpy(buf.data() + off, &value, sizeof value);
}

struct Handle {
    std::uint64_t pid{kPid};
    std::uint64_t value{4};
    std::uint16_t type{kFileType};
    std::uint64_t object{kObjectAddress};
};

/// SYSTEM_HANDLE_INFORMATION_EX bytes. `count` overrides the header's entry count.
std::vector<unsigned char> handle_snapshot(const std::vector<Handle>& handles,
                                           std::optional<std::uint64_t> count = std::nullopt) {
    std::vector<unsigned char> buf(syshandle::kHeaderSize + handles.size() * syshandle::kEntrySize);
    put<std::uint64_t>(buf, 0, count.value_or(handles.size()));
    for (std::size_t i = 0; i < handles.size(); ++i) {
        const std::size_t at = syshandle::kHeaderSize + i * syshandle::kEntrySize;
        put<std::uint64_t>(buf, at + syshandle::kObject, handles[i].object);
        put<std::uint64_t>(buf, at + syshandle::kUniqueProcessId, handles[i].pid);
        put<std::uint64_t>(buf, at + syshandle::kHandleValue, handles[i].value);
        put<std::uint16_t>(buf, at + syshandle::kObjectTypeIndex, handles[i].type);
    }
    return buf;
}

HandleWalkEnd walk(const std::vector<unsigned char>& buf, std::vector<WinHandleEntry>& out) {
    return walk_handle_snapshot(buf, [&out](const WinHandleEntry& e) { out.push_back(e); });
}

} // namespace

// ── the handle snapshot ─────────────────────────────────────────────────────

TEST_CASE("handle snapshot: every entry's pid, value, type and object address are passed on",
          "[open_descriptors][agent]") {
    std::vector<WinHandleEntry> seen;
    REQUIRE(walk(handle_snapshot(
                     {{.pid = 4, .value = 8, .type = kEventType, .object = 0}, {.value = 12}}),
                 seen) == HandleWalkEnd::complete);
    REQUIRE(seen.size() == 2);
    CHECK(seen[0].pid == 4);
    CHECK(seen[0].value == 8);
    CHECK(seen[0].type == kEventType);
    CHECK(seen[0].object == 0);
    CHECK(seen[1].pid == kPid);
    CHECK(seen[1].value == 12);
    CHECK(seen[1].type == kFileType);
    CHECK(seen[1].object == kObjectAddress);
}

TEST_CASE("handle snapshot: the three ends", "[open_descriptors][agent]") {
    std::vector<WinHandleEntry> seen;
    CHECK(walk(handle_snapshot({}), seen) == HandleWalkEnd::empty); // the header and a zero count
    CHECK(walk({}, seen) == HandleWalkEnd::malformed);
    CHECK(walk(std::vector<unsigned char>(syshandle::kHeaderSize - 1), seen) ==
          HandleWalkEnd::malformed);
    CHECK(walk(handle_snapshot({}, 1), seen) == HandleWalkEnd::malformed); // header only, count 1
    CHECK(walk(handle_snapshot({{}, {}}, 3), seen) == HandleWalkEnd::malformed); // one too many
    CHECK(walk(handle_snapshot({{}}, ~std::uint64_t{0}), seen) == HandleWalkEnd::malformed);
    CHECK(seen.empty());
    CHECK(walk(handle_snapshot({{}, {.pid = std::uint64_t{1} << 32}}), seen) ==
          HandleWalkEnd::malformed);
    CHECK(walk(handle_snapshot({{.pid = 0xFFFF'FFFF}}), seen) == HandleWalkEnd::complete);
}

TEST_CASE("file type index: the type of this process's probe handle, or nothing",
          "[open_descriptors][agent]") {
    const std::vector<Handle> handles{{.pid = kPid, .value = kNulHandle, .type = kEventType},
                                      {.pid = kOwnPid, .value = kNulHandle, .type = kFileType},
                                      {.pid = kOwnPid, .value = 8, .type = kEventType}};
    CHECK(file_type_index(handle_snapshot(handles), kOwnPid, kNulHandle) == kFileType);
    CHECK(file_type_index(handle_snapshot(handles), kOwnPid, 12) == std::nullopt);
    CHECK(file_type_index(handle_snapshot(handles), 9, kNulHandle) == std::nullopt);
    // A snapshot that is not a listing names no type, even with the handle in it.
    CHECK(file_type_index(handle_snapshot(handles, 4), kOwnPid, kNulHandle) == std::nullopt);
    CHECK(file_type_index(handle_snapshot({}), kOwnPid, kNulHandle) == std::nullopt);
}

// ── the File handles of each pid ────────────────────────────────────────────

TEST_CASE("collection keeps only the File type, sorted by pid then value",
          "[open_descriptors][agent]") {
    const auto files =
        collect_file_handles(handle_snapshot({{.pid = 9, .value = 8},
                                              {.pid = kOwnPid, .value = kNulHandle},
                                              {.pid = 9, .value = 4},
                                              {.pid = 7, .value = 16},
                                              {.pid = 9, .value = 12, .type = kEventType}}),
                             kOwnPid, kNulHandle);
    REQUIRE(files.listed);
    std::vector<std::pair<std::uint32_t, std::uint64_t>> got;
    for (const auto& e : files.entries)
        got.emplace_back(e.pid, e.value);
    CHECK(got == std::vector<std::pair<std::uint32_t, std::uint64_t>>{
                     {7, 16}, {9, 4}, {9, 8}, {kOwnPid, kNulHandle}});
}

TEST_CASE("collection refuses values no handle table holds", "[open_descriptors][agent]") {
    static_assert(!handle_value_is_plain(0));
    static_assert(!handle_value_is_plain(5));
    static_assert(!handle_value_is_plain(6));
    static_assert(!handle_value_is_plain(~std::uint64_t{0}));     // the current-process handle
    static_assert(!handle_value_is_plain(~std::uint64_t{0} - 1)); // the current-thread handle
    static_assert(handle_value_is_plain(4));
    const auto files = collect_file_handles(handle_snapshot({{.pid = kOwnPid, .value = kNulHandle},
                                                             {.value = 0},
                                                             {.value = 6},
                                                             {.value = ~std::uint64_t{0}},
                                                             {.value = 8}}),
                                            kOwnPid, kNulHandle);
    REQUIRE(files.listed);
    const auto mine = handles_of(files, kPid, 10);
    REQUIRE(mine.handles.size() == 1);
    CHECK(mine.handles[0].value == 8);
}

TEST_CASE("collection without the probe handle is not a listing", "[open_descriptors][agent]") {
    const auto files = collect_file_handles(handle_snapshot({{}}), kOwnPid, kNulHandle);
    CHECK_FALSE(files.listed);
    CHECK(files.entries.empty());
    CHECK_FALSE(collect_file_handles({}, kOwnPid, kNulHandle).listed);
}

TEST_CASE("the per-process cap: at the cap nothing is missing, one past it says more",
          "[open_descriptors][agent]") {
    const auto files = collect_file_handles(
        handle_snapshot(
            {{.pid = kOwnPid, .value = kNulHandle}, {.value = 4}, {.value = 8}, {.value = 12}}),
        kOwnPid, kNulHandle);
    const auto at_cap = handles_of(files, kPid, 3);
    CHECK(at_cap.handles.size() == 3);
    CHECK_FALSE(at_cap.more);
    const auto past_cap = handles_of(files, kPid, 2);
    REQUIRE(past_cap.handles.size() == 2);
    CHECK(past_cap.handles[1].value == 8);
    CHECK(past_cap.more);
    const auto none = handles_of(files, 1, 2); // a pid with no File handle
    CHECK(none.handles.empty());
    CHECK_FALSE(none.more);
}
