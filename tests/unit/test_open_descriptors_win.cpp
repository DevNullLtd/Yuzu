/**
 * test_open_descriptors_win.cpp -- the Windows side of the open descriptor listing over fixture
 * buffers and plain mirrors: the handle snapshot, the facts of one File handle, the owner-pid
 * tables and the assembly of one process. It calls no Windows function, so it runs on every host.
 */

#include <catch2/catch_test_macros.hpp>

#include <open_descriptors_win.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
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

// ── one File handle's facts ─────────────────────────────────────────────────

namespace {

/// Every query answered, one link, the name given.
WinFileFacts facts_of(std::uint32_t device, std::uint32_t standard = 0,
                      std::u16string name = u"\\Device\\HarddiskVolume3\\a.txt") {
    WinFileFacts f;
    f.device_status = 0;
    f.device_type = device;
    f.standard_status = standard;
    f.links = 1;
    f.name_status = 0;
    f.name = std::move(name);
    return f;
}

struct Settled {
    OpenDescriptor row;
    bool name_cap{false};
};

Settled settle(const WinFileFacts& facts) {
    DescriptorBudget budget;
    detail::RowAccount account{budget};
    Settled out;
    out.row = settle_windows_row(8, facts, account);
    out.name_cap = account.name_cap;
    return out;
}

} // namespace

TEST_CASE("kind table: each kind from numeric facts", "[open_descriptors][agent]") {
    using enum DescriptorKind;
    CHECK(win_kind_of(facts_of(kWinDevDisk)) == file);
    auto folder = facts_of(kWinDevDisk);
    folder.directory = true;
    CHECK(win_kind_of(folder) == directory);
    CHECK(win_kind_of(facts_of(kWinDevNamedPipe)) == pipe);
    CHECK(win_kind_of(facts_of(kWinDevNamedPipe, kNtNotImplemented)) == socket);
    CHECK(win_kind_of(facts_of(0x15)) == device);                          // NUL
    CHECK(win_kind_of(facts_of(0x50, kNtInvalidDeviceRequest)) == device); // console
    CHECK(win_kind_of(facts_of(kWinDevMailslot)) == other);
    CHECK(win_kind_of(facts_of(kWinDevUnknown)) == other);
    CHECK(win_kind_of(facts_of(kWinDevNetworkFs)) == file);
}

TEST_CASE("kind table: what is not a socket and what is not a file", "[open_descriptors][agent]") {
    using enum DescriptorKind;
    CHECK(win_kind_of(facts_of(kWinDevNamedPipe, kNtInvalidDeviceRequest)) == other);
    CHECK(win_kind_of(facts_of(0x12, kNtNotImplemented)) == device); // network device, no socket
    CHECK(win_kind_of(facts_of(kWinDevDisk, kNtInvalidDeviceRequest)) == device); // a volume
    CHECK(win_kind_of(facts_of(kWinDevDisk, kNtInvalidParameter)) == device);     // a raw disk
    CHECK(win_kind_of(facts_of(kWinDevDisk, 0xC00000BB)) == other);
}

TEST_CASE("a type query that failed gives no kind and no name", "[open_descriptors][agent]") {
    auto f = facts_of(kWinDevDisk);
    f.device_status = kNtNotImplemented;
    const auto got = settle(f);
    CHECK(got.row.kind == DescriptorKind::other);
    CHECK(got.row.name.error() == FieldCause::unreadable);
    CHECK(got.row.link_state == LinkState::unknown);
    // Facts nobody filled read as nothing answered.
    CHECK(settle(WinFileFacts{}).row.kind == DescriptorKind::other);
    CHECK(settle(WinFileFacts{}).row.name.error() == FieldCause::unreadable);
}

TEST_CASE("a disk file whose name says NamedPipe or Afd stays a file",
          "[open_descriptors][agent]") {
    for (const char16_t* name : {u"\\Device\\HarddiskVolume3\\NamedPipe\\x", u"\\Device\\Afd"}) {
        const auto got = settle(facts_of(kWinDevDisk, 0, name));
        CHECK(got.row.kind == DescriptorKind::file);
    }
}

TEST_CASE("name: the cap, a buffer that overflowed and an unpaired surrogate",
          "[open_descriptors][agent]") {
    const auto at_cap = settle(facts_of(kWinDevDisk, 0, std::u16string(kDescriptorNameCap, u'a')));
    CHECK((at_cap.row.name.value() == std::string(kDescriptorNameCap, 'a')));
    CHECK_FALSE(at_cap.name_cap);
    const auto past =
        settle(facts_of(kWinDevDisk, 0, std::u16string(kDescriptorNameCap + 1, u'a')));
    CHECK(past.row.name.error() == FieldCause::oversized);
    CHECK(past.name_cap);
    for (const std::uint32_t status :
         {kNtBufferOverflow, kNtBufferTooSmall, kNtInfoLengthMismatch}) {
        auto f = facts_of(kWinDevDisk);
        f.name_status = status;
        CHECK(settle(f).row.name.error() == FieldCause::oversized);
        CHECK(settle(f).name_cap);
    }
    const std::u16string lone{u'a', char16_t{0xD800}, u'b'};
    CHECK((settle(facts_of(kWinDevDisk, 0, lone)).row.name.value() == std::string{"a\xEF\xBF\xBD"
                                                                          "b"}));
}

TEST_CASE("name: a pipe whose name query finds no path reads empty, any other failure has a cause",
          "[open_descriptors][agent]") {
    auto f = facts_of(kWinDevNamedPipe, 0, u"");
    f.name_status = kNtObjectPathInvalid;
    CHECK((settle(f).row.name.value() == std::string{}));
    f.device_type = kWinDevDisk;
    CHECK(settle(f).row.name.error() == FieldCause::unreadable);
    f.name_status = 0xC0000022;
    f.name_win32 = kWinAccessDenied;
    CHECK(settle(f).row.name.error() == FieldCause::permission_denied);
}

// ── the object name answer ──────────────────────────────────────────────────

namespace {

constexpr std::uint64_t kAnswerBase = 0x0000'7000'1000'0000;

/// An ObjectNameInformation answer: the 16-byte string header, then `text` as UTF-16. `length`
/// and `pointer` override the header's fields.
std::vector<unsigned char> name_answer(std::u16string_view text,
                                       std::optional<std::uint16_t> length = std::nullopt,
                                       std::optional<std::uint64_t> pointer = std::nullopt) {
    std::vector<unsigned char> buf(unicode_string::kSize + text.size() * sizeof(char16_t));
    put<std::uint16_t>(buf, unicode_string::kLength,
                       length.value_or(static_cast<std::uint16_t>(text.size() * sizeof(char16_t))));
    put<std::uint64_t>(buf, unicode_string::kBuffer,
                       pointer.value_or(kAnswerBase + unicode_string::kSize));
    std::memcpy(buf.data() + unicode_string::kSize, text.data(), text.size() * sizeof(char16_t));
    return buf;
}

} // namespace

TEST_CASE("object name: the text after the header is copied, an empty name is empty",
          "[open_descriptors][agent]") {
    std::u16string out = u"stale";
    REQUIRE(copy_object_name(name_answer(u"\\Device\\HarddiskVolume3\\a"), kAnswerBase, out));
    CHECK(out == u"\\Device\\HarddiskVolume3\\a");
    REQUIRE(copy_object_name(name_answer(u""), kAnswerBase, out)); // an object with no name
    CHECK(out.empty());
}

TEST_CASE("object name: only the returned bytes are read, never what the buffer held before",
          "[open_descriptors][agent]") {
    // The buffer once held a longer name; the call returned only the header and 4 bytes of text.
    auto buffer = name_answer(u"\\Device\\Stale\\Name");
    put<std::uint16_t>(buffer, unicode_string::kLength, 4);
    std::u16string out;
    CHECK(copy_object_name(std::span{buffer}.first(unicode_string::kSize + 4), kAnswerBase, out));
    CHECK(out == u"\\D");
    // A length that reaches past the returned bytes is a failure, not a shorter name.
    put<std::uint16_t>(buffer, unicode_string::kLength, 6);
    out = u"kept";
    CHECK_FALSE(copy_object_name(std::span{buffer}.first(unicode_string::kSize + 4), kAnswerBase, out));
    CHECK(out == u"kept");
    // Nothing is decoded from fewer bytes than the header.
    CHECK_FALSE(copy_object_name(std::span{buffer}.first(unicode_string::kSize - 1), kAnswerBase, out));
    CHECK_FALSE(copy_object_name({}, kAnswerBase, out));
}

TEST_CASE("file index: the 8 returned bytes are the index, anything else is none",
          "[open_descriptors][agent]") {
    std::vector<unsigned char> answer(file_internal_information::kSize);
    put<std::uint64_t>(answer, file_internal_information::kIndexNumber, 0x0001000000001234ull);
    CHECK(decode_file_index(answer) == 0x0001000000001234ull);
    // Only the returned bytes count: a buffer that held more is not read past the returned length, and a short
    // answer is not a record.
    std::vector<unsigned char> buffer(32, 0xFF);
    std::memcpy(buffer.data(), answer.data(), answer.size());
    CHECK(decode_file_index(std::span{buffer}.first(file_internal_information::kSize)) == 0x0001000000001234ull);
    CHECK(decode_file_index(std::span{buffer}.first(file_internal_information::kSize - 1)) == 0);
    CHECK(decode_file_index(std::span{buffer}.first(file_internal_information::kSize + 1)) == 0);
    CHECK(decode_file_index({}) == 0);
    // An index of 0 is the same as none.
    std::vector<unsigned char> zero(file_internal_information::kSize);
    CHECK(decode_file_index(zero) == 0);
}

TEST_CASE("volume serial: the 4 bytes after the creation time, from the returned bytes only",
          "[open_descriptors][agent]") {
    std::vector<unsigned char> buffer(64, 0);
    put<std::uint32_t>(buffer, file_fs_volume_information::kSerial, 0xA1B2C3D4u);
    CHECK(decode_volume_serial(std::span{buffer}.first(file_fs_volume_information::kFixedSize)) == std::optional<std::uint64_t>{0xA1B2C3D4u});
    CHECK(decode_volume_serial(buffer) == std::optional<std::uint64_t>{0xA1B2C3D4u}); // a label after the fixed part
    CHECK(!decode_volume_serial(std::span{buffer}.first(file_fs_volume_information::kFixedSize - 1)));
    CHECK(!decode_volume_serial({}));
}

TEST_CASE("object name: a string that does not lie inside the answer is rejected",
          "[open_descriptors][agent]") {
    std::u16string out = u"kept";
    const auto at = [](std::uint64_t offset) { return kAnswerBase + offset; };
    const std::u16string_view text = u"abcd";
    CHECK_FALSE(copy_object_name(name_answer(text, 3), kAnswerBase, out));    // odd length
    CHECK_FALSE(copy_object_name(name_answer(text, 1), kAnswerBase, out));
    CHECK_FALSE(copy_object_name(name_answer(text, 10), kAnswerBase, out)); // past the answer
    CHECK_FALSE(copy_object_name(name_answer(text, 65534), kAnswerBase, out));
    CHECK_FALSE(copy_object_name(name_answer(text, 8, at(0)), kAnswerBase, out)); // over the header
    CHECK_FALSE(copy_object_name(name_answer(text, 8, at(15)), kAnswerBase, out));
    CHECK_FALSE(copy_object_name(name_answer(text, 8, at(17)), kAnswerBase, out)); // 1 byte past
    CHECK_FALSE(copy_object_name(name_answer(text, 8, at(24)), kAnswerBase, out));
    CHECK_FALSE(copy_object_name(name_answer(text, 8, kAnswerBase - 1), kAnswerBase, out));
    CHECK_FALSE(copy_object_name(name_answer(text, 8, 0), kAnswerBase, out));
    CHECK_FALSE(copy_object_name(name_answer(text, 8, ~std::uint64_t{0}), kAnswerBase, out));
    CHECK(out == u"kept");
    CHECK(copy_object_name(name_answer(text, 8, at(16)), kAnswerBase, out)); // the exact fit
    CHECK(out == text);
    CHECK(copy_object_name(name_answer(text, 4, at(20)), kAnswerBase, out)); // the last two units
    CHECK(out == u"cd");
}

TEST_CASE("handle snapshot: only the returned bytes are walked", "[open_descriptors][agent]") {
    // Two entries in the buffer, one in what the call returned: the second is not read.
    const auto buffer = handle_snapshot({{.value = 4}, {.value = 8}}, 1);
    std::vector<WinHandleEntry> seen;
    CHECK(walk_handle_snapshot(std::span{buffer}.first(syshandle::kHeaderSize + syshandle::kEntrySize),
                               [&seen](const WinHandleEntry& e) { seen.push_back(e); }) ==
          HandleWalkEnd::complete);
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].value == 4);
    // A count the returned bytes cannot hold is malformed, even where the buffer held the entries.
    const auto counted = handle_snapshot({{.value = 4}, {.value = 8}});
    seen.clear();
    CHECK(walk_handle_snapshot(
              std::span{counted}.first(syshandle::kHeaderSize + syshandle::kEntrySize),
              [&seen](const WinHandleEntry& e) { seen.push_back(e); }) == HandleWalkEnd::malformed);
    CHECK(seen.empty());
}

TEST_CASE("link state is a file's or a directory's, and the object id is a disk file's index only",
          "[open_descriptors][agent]") {
    auto f = facts_of(kWinDevDisk);
    CHECK(settle(f).row.link_state == LinkState::linked);
    f.delete_pending = true;
    CHECK(settle(f).row.link_state == LinkState::unlinked);
    f.delete_pending = false;
    f.links = 0;
    CHECK(settle(f).row.link_state == LinkState::unlinked);
    for (const auto& g : {facts_of(kWinDevNamedPipe), facts_of(kWinDevNamedPipe, kNtNotImplemented),
                          facts_of(0x15)}) {
        const auto got = settle(g);
        CHECK(got.row.link_state == LinkState::unknown);
        CHECK(got.row.object_id == 0);
    }
    CHECK(settle(f).row.number == 8);
    CHECK(settle(f).row.object_id == 0); // no index answered

    f.file_id = 0x0001000000001234ull;
    f.volume_serial = 0xA1B2C3D4u;
    CHECK(settle(f).row.object_id == 0x0001000000001234ull);
    CHECK(settle(f).row.object_dev == 0xA1B2C3D4u);
    // The index is a regular file's alone: a directory, a pipe, a socket and a device carry none even when facts
    // hold one.
    auto directory = facts_of(kWinDevDisk);
    directory.directory = true;
    auto pipe = facts_of(kWinDevNamedPipe);
    auto sock = facts_of(kWinDevNamedPipe, kNtNotImplemented);
    auto device = facts_of(kWinDevDisk, kNtInvalidDeviceRequest);
    for (auto* other : {&directory, &pipe, &sock, &device}) {
        other->file_id = 0x0001000000001234ull;
        other->volume_serial = 0xA1B2C3D4u;
        CHECK(settle(*other).row.object_id == 0);
        CHECK(settle(*other).row.object_dev == 0);
    }
}

// ── the owner-pid TCP and UDP tables ────────────────────────────────────────

namespace {

/// One table: the row count, then rows of `size` bytes filled by the callers below.
struct Table {
    std::size_t size;
    std::vector<unsigned char> bytes = std::vector<unsigned char>(4, 0);

    /// Appends a row and returns where it starts.
    std::size_t add() {
        const std::size_t at = bytes.size();
        bytes.resize(at + size, 0);
        put<std::uint32_t>(bytes, 0, static_cast<std::uint32_t>((bytes.size() - 4) / size));
        return at;
    }
};

void port_at(std::vector<unsigned char>& b, std::size_t off, std::uint16_t port) {
    b[off] = static_cast<unsigned char>(port >> 8);
    b[off + 1] = static_cast<unsigned char>(port & 0xFF);
}

struct Tables {
    Table tcp{24}, tcp6{56}, udp{12}, udp6{28};

    void add_tcp(std::uint32_t pid, std::uint16_t port, std::uint32_t state = 5) {
        const std::size_t at = tcp.add();
        put<std::uint32_t>(tcp.bytes, at, state);
        tcp.bytes[at + 4] = 10;
        port_at(tcp.bytes, at + 8, port);
        tcp.bytes[at + 12] = 20;
        port_at(tcp.bytes, at + 16, 443);
        put<std::uint32_t>(tcp.bytes, at + 20, pid);
    }
    void add_tcp6(std::uint32_t pid, std::uint16_t port, std::uint32_t state = 2,
                  std::uint32_t local_scope = 0, std::uint32_t remote_scope = 0) {
        const std::size_t at = tcp6.add();
        tcp6.bytes[at] = 30;
        put<std::uint32_t>(tcp6.bytes, at + 16, local_scope);
        port_at(tcp6.bytes, at + 20, port);
        tcp6.bytes[at + 24] = 40;
        put<std::uint32_t>(tcp6.bytes, at + 40, remote_scope);
        port_at(tcp6.bytes, at + 44, 8443);
        put<std::uint32_t>(tcp6.bytes, at + 48, state);
        put<std::uint32_t>(tcp6.bytes, at + 52, pid);
    }
    void add_udp(std::uint32_t pid, std::uint16_t port) {
        const std::size_t at = udp.add();
        udp.bytes[at] = 50;
        port_at(udp.bytes, at + 4, port);
        put<std::uint32_t>(udp.bytes, at + 8, pid);
    }
    void add_udp6(std::uint32_t pid, std::uint16_t port, std::uint32_t local_scope = 0) {
        const std::size_t at = udp6.add();
        udp6.bytes[at] = 60;
        put<std::uint32_t>(udp6.bytes, at + 16, local_scope);
        port_at(udp6.bytes, at + 20, port);
        put<std::uint32_t>(udp6.bytes, at + 24, pid);
    }

    std::array<std::span<const unsigned char>, 4> spans() const {
        return {tcp.bytes, tcp6.bytes, udp.bytes, udp6.bytes};
    }
};

/// "<bytes>:<first byte>"
std::string address_text(std::span<const unsigned char> b) {
    return std::to_string(b.size()) + ":" + std::to_string(b[0]);
}

} // namespace

TEST_CASE("endpoint tables: each of the four layouts", "[open_descriptors][agent]") {
    Tables t;
    t.add_tcp(1, 0x1234);
    t.add_tcp6(2, 8080);
    t.add_udp(3, 53);
    t.add_udp6(4, 5353);
    t.add_tcp(5, 80, 2);    // a listener
    t.add_tcp6(6, 8081, 5); // a connected socket
    const auto got = parse_win_endpoint_tables(t.spans(), address_text);
    REQUIRE(got.complete);
    REQUIRE(got.rows.size() == 6);
    const auto& v4 = got.rows[0].endpoint;
    CHECK(v4.proto == "tcp");
    CHECK(v4.local_addr == "4:10");
    CHECK(v4.local_port == 0x1234);
    CHECK(v4.remote_addr == "4:20");
    CHECK(v4.remote_port == 443);
    CHECK(v4.state == "ESTABLISHED");
    const auto& v6 = got.rows[1].endpoint;
    CHECK(v6.proto == "tcp6");
    CHECK(v6.local_addr == "16:30");
    CHECK(v6.local_port == 8080);
    CHECK(v6.state == "LISTEN");
    // A listener reports the zero address and port 0, though its row holds others.
    CHECK(v6.remote_addr == "16:0");
    CHECK(v6.remote_port == 0);
    const auto& listener = got.rows[4].endpoint;
    CHECK(listener.state == "LISTEN");
    CHECK(listener.remote_addr == "4:0");
    CHECK(listener.remote_port == 0);
    const auto& connected = got.rows[5].endpoint;
    CHECK(connected.state == "ESTABLISHED");
    CHECK(connected.remote_addr == "16:40");
    CHECK(connected.remote_port == 8443);
    for (const std::size_t i : {std::size_t{2}, std::size_t{3}}) {
        const auto& udp = got.rows[i].endpoint;
        CHECK(udp.proto == (i == 2 ? "udp" : "udp6"));
        CHECK(udp.local_addr == (i == 2 ? "4:50" : "16:60"));
        CHECK(udp.local_port == (i == 2 ? 53 : 5353));
        CHECK(udp.remote_addr.empty());
        CHECK(udp.remote_port == 0);
        CHECK(udp.state.empty());
    }
}

TEST_CASE("endpoint tables: an IPv6 zone id follows its address, so two interfaces differ",
          "[open_descriptors][agent]") {
    Tables t;
    t.add_tcp6(1, 80, 5, 12, 7); // a link-local pair: both addresses carry their zone
    t.add_tcp6(1, 80, 5, 13, 7); // the same address and port on another interface
    t.add_tcp6(2, 80, 5);        // a global address: scope 0, no zone
    t.add_tcp6(3, 80, 2, 12, 9); // a listener: the zero peer takes no zone
    t.add_udp6(4, 53, 12);
    t.add_udp6(4, 53, 0);
    t.add_tcp(5, 80);            // IPv4 has no zone
    const auto got = parse_win_endpoint_tables(t.spans(), address_text);
    REQUIRE(got.rows.size() == 7);
    CHECK(got.endpoints_of(1)[0].endpoint.local_addr == "16:30%12");
    CHECK(got.endpoints_of(1)[0].endpoint.remote_addr == "16:40%7");
    CHECK(got.endpoints_of(1)[1].endpoint.local_addr == "16:30%13");
    CHECK(got.endpoints_of(1)[0].endpoint.local_addr != got.endpoints_of(1)[1].endpoint.local_addr);
    CHECK(got.endpoints_of(2)[0].endpoint.local_addr == "16:30");
    CHECK(got.endpoints_of(2)[0].endpoint.remote_addr == "16:40");
    CHECK(got.endpoints_of(3)[0].endpoint.local_addr == "16:30%12");
    CHECK(got.endpoints_of(3)[0].endpoint.remote_addr == "16:0");
    CHECK(got.endpoints_of(4)[0].endpoint.local_addr == "16:60%12");
    CHECK(got.endpoints_of(4)[1].endpoint.local_addr == "16:60");
    CHECK(got.endpoints_of(5)[0].endpoint.local_addr == "4:10");
    CHECK(got.endpoints_of(5)[0].endpoint.remote_addr == "4:20");
}

TEST_CASE("endpoint zone: a scope adds %<id> to the text and zero adds nothing",
          "[open_descriptors][agent]") {
    CHECK(win_zoned_address("fe80::1", 12) == "fe80::1%12");
    CHECK(win_zoned_address("fe80::1", 4294967295U) == "fe80::1%4294967295");
    CHECK(win_zoned_address("::ffff:10.0.0.1", 0) == "::ffff:10.0.0.1"); // v4-mapped, no zone
    CHECK(win_zoned_address("2001:db8::2", 0) == "2001:db8::2");
}

TEST_CASE("endpoint tables: one pid keeps every endpoint it owns, and only its own",
          "[open_descriptors][agent]") {
    Tables t;
    t.add_tcp(kPid, 1);
    t.add_tcp(7, 90);
    t.add_tcp(kPid, 1); // equal addresses, another socket: still its own endpoint
    t.add_tcp6(kPid, 3);
    t.add_udp(kPid, 4);
    t.add_udp(kPid, 5);
    t.add_udp6(kPid, 6);
    const auto got = parse_win_endpoint_tables(t.spans(), address_text);
    const auto mine = got.endpoints_of(kPid);
    REQUIRE(mine.size() == 6);
    const std::array<std::uint16_t, 6> ports{1, 1, 3, 4, 5, 6};
    for (std::size_t i = 0; i < mine.size(); ++i) {
        CHECK(mine[i].pid == kPid);
        CHECK(mine[i].endpoint.local_port == ports[i]);
    }
    CHECK(got.endpoints_of(7).size() == 1);
    CHECK(got.endpoints_of(8).empty());
}

TEST_CASE("endpoint tables: a missing, short, over-counted or over-cap table is incomplete",
          "[open_descriptors][agent]") {
    Tables t;
    t.add_tcp(kPid, 1);
    t.add_udp(kPid, 2);
    const auto with_udp = [&t](std::span<const unsigned char> udp) {
        auto spans = t.spans();
        spans[2] = udp;
        return parse_win_endpoint_tables(spans, address_text);
    };
    CHECK(with_udp(t.udp.bytes).complete);
    CHECK_FALSE(with_udp({}).complete);
    CHECK_FALSE(with_udp(std::span{t.udp.bytes}.first(3)).complete);
    const auto cut = with_udp(std::span{t.udp.bytes}.first(t.udp.bytes.size() - 1));
    CHECK_FALSE(cut.complete);
    CHECK(cut.endpoints_of(kPid).size() == 1); // the whole TCP table still counts
    auto counted = t.udp.bytes;
    put<std::uint32_t>(counted, 0, 2);
    CHECK_FALSE(with_udp(counted).complete);
    put<std::uint32_t>(counted, 0, 0xFFFF'FFFF);
    CHECK_FALSE(with_udp(counted).complete);
    std::vector<unsigned char> large(kWinEndpointTableCap, 0);
    CHECK(with_udp(large).complete);
    large.push_back(0);
    CHECK_FALSE(with_udp(large).complete);
}

TEST_CASE("endpoint tables: TCP state numbers", "[open_descriptors][agent]") {
    // The one table netstat and Echo emit (win_tcp_state.hpp): twelve states, any other number unknown.
    constexpr std::array<std::string_view, 12> names{
        "CLOSED",    "LISTEN",     "SYN_SENT", "SYN_RECV",   "ESTABLISHED", "FIN_WAIT1",
        "FIN_WAIT2", "CLOSE_WAIT", "CLOSING",  "LAST_ACK",   "TIME_WAIT",   "DELETE_TCB"};
    for (std::uint32_t state = 1; state <= names.size(); ++state)
        CHECK(win_tcp_state_name(state) == names[state - 1]);
    for (const std::uint32_t unknown : {0u, 13u, 99u})
        CHECK(win_tcp_state_name(unknown) == "UNKNOWN");
    CHECK(win_tcp_listening(2));
    for (const std::uint32_t other : {0u, 1u, 3u, 5u, 12u})
        CHECK_FALSE(win_tcp_listening(other));
#if !defined(_WIN32)
    // Every state but the first reads as the Linux leg reads it (Linux has CLOSE, Windows CLOSED).
    constexpr std::array<int, 11> linux_number{7, 10, 2, 3, 1, 4, 5, 8, 11, 9, 6};
    for (std::uint32_t state = 2; state <= linux_number.size(); ++state)
        CHECK(win_tcp_state_name(state) == proc_net::tcp_state_str(linux_number[state - 1]));
#endif
}

TEST_CASE("endpoint tables: the three answers of a socket row", "[open_descriptors][agent]") {
    CHECK(win_socket_endpoint_state(true, 2) == EndpointState::pid_only);
    CHECK(win_socket_endpoint_state(true, 0) == EndpointState::not_in_tables);
    CHECK(win_socket_endpoint_state(false, 2) == EndpointState::unavailable);
    CHECK(win_socket_endpoint_state(false, 0) == EndpointState::unavailable);
}

// ── refusals by native code ─────────────────────────────────────────────────

TEST_CASE("native codes: only an access refusal counts, and the first code is kept",
          "[open_descriptors][agent]") {
    WinErrorLog log;
    for (const std::uint32_t not_refused : {13u, 1u, kWinInvalidHandle, 87u})
        log.note(not_refused);
    CHECK(log.first == 13);
    CHECK(log.refused == 0);
    log.note(5);
    log.note(5);
    CHECK(log.refused == 2);
    CHECK(log.first == 13);

    WinErrorLog silent; // a call that failed and set no code
    silent.note(0);
    CHECK(silent.first == kWinGenFailure);
    CHECK(silent.refused == 0);
}

// ── one process ─────────────────────────────────────────────────────────────

namespace {

constexpr std::uint64_t kCreated = 0x01DB'0000'0000'1234;

/// Handle values 4, 8, ... of kPid.
std::vector<WinHandleEntry> handle_entries(std::size_t count) {
    std::vector<WinHandleEntry> out;
    for (std::size_t i = 1; i <= count; ++i)
        out.push_back({kObjectAddress + i, 4 * i, kPid, kFileType});
    return out;
}

/// A source that answers from fields and records what it was asked for. A handle with no answer of
/// its own describes a disk file.
struct Fixture {
    std::uint32_t open_err{0};
    std::vector<WinLife> lives{{0, kCreated, 0}, {0, kCreated, 0}}; ///< consumed in order
    std::size_t lives_read{0};
    std::size_t opens{0};
    std::map<std::uint64_t, WinDescribe> answers; ///< by handle value
    std::vector<std::uint64_t> described;         ///< handle values asked for
    std::vector<WinHandleEntry> entries = handle_entries(2);
    bool more{false};
    WinEndpointTables tables;
    DescriptorBudget budget;
    EndpointJoin join;

    WinHandleSource source() {
        return {[this](std::uint32_t) {
                    ++opens;
                    return open_err;
                },
                [this] { return lives.at(lives_read++); },
                [this](const WinHandleEntry& entry, std::uint64_t) {
                    described.push_back(entry.value);
                    const auto it = answers.find(entry.value);
                    return it != answers.end() ? it->second
                                               : WinDescribe{0, false, facts_of(kWinDevDisk)};
                }};
    }
    ProcessDescriptors run(std::optional<std::uint64_t> listed = kCreated) {
        return assemble_windows_descriptors(kPid, listed, {entries, more}, tables, source(), budget,
                                            join);
    }
};

/// An ended process: the outcome given, no row, nothing vanished or stalled, nothing duplicated.
void check_ended(const ProcessDescriptors& p, const Fixture& fx, ProcessOutcome outcome,
                 std::size_t refused = 0) {
    CHECK(p.pid == kPid);
    CHECK(p.outcome == outcome);
    CHECK(p.rows.empty());
    CHECK(p.pid_endpoints.empty());
    CHECK(p.vanished == 0);
    CHECK(p.refused == refused);
    CHECK(p.stalled == 0);
    CHECK(fx.described.empty());
}

/// Rows, the three counts and the outcome of a process that was read.
void check_read(const ProcessDescriptors& p, ProcessOutcome outcome, std::size_t rows,
                std::size_t vanished = 0, std::size_t refused = 0, std::size_t stalled = 0,
                std::size_t unlisted = 0) {
    CHECK(p.outcome == outcome);
    CHECK(p.rows.size() == rows);
    CHECK(p.vanished == vanished);
    CHECK(p.refused == refused);
    CHECK(p.stalled == stalled);
    CHECK(p.unlisted == unlisted);
}

} // namespace

TEST_CASE("a row, stalled or described, and a refusal carry no kernel object address",
          "[open_descriptors][agent]") {
    Fixture fx;
    fx.entries = handle_entries(3); // every entry holds a non-zero object address
    fx.answers[8] = {.stalled = true};
    fx.answers[12] = {.duplicate_err = kWinAccessDenied};
    const auto p = fx.run();
    REQUIRE(p.rows.size() == 2); // the described handle and the stalled one
    CHECK(p.stalled == 1);
    for (const auto& row : p.rows) {
        CHECK(row.object_id == 0);
        CHECK((row.number == 4 || row.number == 8)); // the handle value, not an address
    }
    CHECK(p.error == static_cast<int>(kWinAccessDenied)); // a Win32 code, nothing else
}

TEST_CASE("race W12 and W1: a pid that is not listed, or gone at the open, is exited",
          "[open_descriptors][agent]") {
    Fixture unlisted;
    const auto a = unlisted.run(std::nullopt);
    check_ended(a, unlisted, ProcessOutcome::exited);
    CHECK(unlisted.opens == 0);
    CHECK(a.error == 0);

    Fixture gone;
    gone.open_err = kWinInvalidParameter;
    const auto b = gone.run();
    check_ended(b, gone, ProcessOutcome::exited);
    CHECK(b.error == 87);
    CHECK(gone.lives_read == 0);
}

TEST_CASE("race W2 and W3: another process under the pid, or an exited one, is not read",
          "[open_descriptors][agent]") {
    Fixture reused;
    reused.lives = {{0, kCreated + 1, 0}};
    const auto a = reused.run();
    check_ended(a, reused, ProcessOutcome::exited);
    CHECK(a.start_token == kCreated);

    Fixture ended;
    ended.lives = {{0, kCreated, kCreated + 5}};
    check_ended(ended.run(), ended, ProcessOutcome::exited);
}

TEST_CASE("race W4: a refused open is refused and reaches the list's count",
          "[open_descriptors][agent]") {
    Fixture fx;
    fx.open_err = 5;
    const auto p = fx.run();
    check_ended(p, fx, ProcessOutcome::refused, 1);
    CHECK(p.error == 5);

    const auto list = assemble_descriptor_list(
        PidEnumeration{{kPid}, 0, false}, EndpointJoin{}, DescriptorBudget{},
        [&fx](std::uint32_t, DescriptorBudget&, EndpointJoin&) { return fx.run(); });
    CHECK(list.refused == 1);
}

TEST_CASE("a failed identity sample ends the process by its cause", "[open_descriptors][agent]") {
    Fixture denied;
    denied.lives = {{5, 0, 0}};
    check_ended(denied.run(), denied, ProcessOutcome::refused, 1);
    Fixture broken;
    broken.lives = {{kWinGenFailure, 0, 0}};
    const auto p = broken.run();
    check_ended(p, broken, ProcessOutcome::unreadable);
    CHECK(p.error == 31);
}

TEST_CASE("race W5, W6 and W7: a closed or reused value", "[open_descriptors][agent]") {
    Fixture fx;
    fx.entries = handle_entries(4);
    fx.answers[4] = {kWinInvalidHandle, false, {}};
    WinFileFacts reused; // the type query says the value names no File
    reused.device_status = kNtObjectTypeMismatch;
    reused.device_win32 = 6;
    fx.answers[8] = {0, false, reused};
    fx.answers[12] = {0, false, facts_of(kWinDevDisk, 0, u"\\Device\\HarddiskVolume3\\other")};
    reused.device_status = kNtInvalidHandle; // the same Win32 code, another raw status
    fx.answers[16] = {0, false, reused};
    const auto p = fx.run();
    // The kept row of the invalid handle is an unread kind: the process is not complete.
    check_read(p, ProcessOutcome::partial_enumeration_error, 2, 2);
    CHECK(p.rows[0].number == 12);
    CHECK((p.rows[0].name.value() == std::string{"\\Device\\HarddiskVolume3\\other"}));
    CHECK(p.rows[1].kind == DescriptorKind::other);
    CHECK(p.error == 6);
}

TEST_CASE("race W8: a refused duplicate gives no row, is counted and reaches the list",
          "[open_descriptors][agent]") {
    Fixture fx;
    fx.answers[4] = {5, false, {}};
    const auto list = assemble_descriptor_list(
        PidEnumeration{{kPid}, 0, false}, EndpointJoin{}, DescriptorBudget{},
        [&fx](std::uint32_t, DescriptorBudget&, EndpointJoin&) { return fx.run(); });
    REQUIRE(list.processes.size() == 1);
    check_read(list.processes[0], ProcessOutcome::partial_enumeration_error, 1, 0, 1, 0, 1);
    CHECK(list.processes[0].error == 5);
    CHECK(list.refused == 1);
}

TEST_CASE("one refused duplicate among three makes the process partial and keeps the other two",
          "[open_descriptors][agent]") {
    Fixture fx;
    fx.entries = handle_entries(3);
    fx.answers[8] = {kWinAccessDenied, false, {}};
    const auto p = fx.run();
    check_read(p, ProcessOutcome::partial_enumeration_error, 2, 0, 1, 0, 1);
    CHECK(p.rows[0].number == 4);
    CHECK(p.rows[1].number == 12);
    CHECK(p.error == static_cast<int>(kWinAccessDenied));
}

TEST_CASE("a refusal before the process exits during the walk reports no refused count",
          "[open_descriptors][agent]") {
    Fixture fx;
    fx.entries = handle_entries(3);
    fx.answers[8] = {kWinAccessDenied, false, {}};
    fx.lives = {{0, kCreated, 0}, {0, kCreated, kCreated + 5}}; // exited by the closing sample
    const auto p = fx.run();
    CHECK(p.outcome == ProcessOutcome::changed_during_read);
    CHECK(p.rows.empty());
    CHECK(p.refused == 0);
    CHECK(p.vanished == 0);
}

TEST_CASE("race W9: a stalled handle keeps a row and the next one is still described",
          "[open_descriptors][agent]") {
    Fixture fx;
    fx.answers[4] = {0, true, {}};
    const auto p = fx.run();
    check_read(p, ProcessOutcome::partial_enumeration_error, 2, 0, 0, 1);
    CHECK(p.rows[0].number == 4);
    CHECK(p.rows[0].kind == DescriptorKind::other);
    CHECK(p.rows[0].name.error() == FieldCause::unreadable);
    CHECK(p.rows[1].kind == DescriptorKind::file);
    CHECK(p.error == 0);
}

TEST_CASE("a query refused on a duplicate keeps the row and counts one refusal",
          "[open_descriptors][agent]") {
    Fixture fx;
    fx.entries = handle_entries(3);
    auto name = facts_of(kWinDevDisk);
    name.name_status = kNtAccessDenied;
    name.name_win32 = kWinAccessDenied;
    fx.answers[4] = {0, false, name};
    auto standard = facts_of(kWinDevDisk, kNtAccessDenied);
    standard.standard_win32 = kWinAccessDenied;
    fx.answers[8] = {0, false, standard};
    WinFileFacts type;
    type.device_status = kNtAccessDenied;
    type.device_win32 = kWinAccessDenied;
    fx.answers[12] = {0, false, type};
    const auto p = fx.run();
    check_read(p, ProcessOutcome::complete, 3, 0, 3);
    CHECK(p.rows[0].name.error() == FieldCause::permission_denied);
    CHECK(p.rows[2].name.error() == FieldCause::permission_denied);
}

TEST_CASE("a type query that failed for another reason than a refusal makes the process partial",
          "[open_descriptors][agent]") {
    Fixture fx;
    fx.entries = handle_entries(2);
    WinFileFacts type;
    type.device_status = 0xC0000185; // STATUS_IO_DEVICE_ERROR
    type.device_win32 = 1117;        // ERROR_IO_DEVICE
    fx.answers[8] = {0, false, type};
    const auto p = fx.run();
    check_read(p, ProcessOutcome::partial_enumeration_error, 2);
    CHECK(p.rows[1].kind == DescriptorKind::other);
}

TEST_CASE("a disk file whose volume query did not answer makes the process partial and keeps the row",
          "[open_descriptors][agent]") {
    Fixture fx;
    fx.entries = handle_entries(2);
    auto file = facts_of(kWinDevDisk);
    file.volume_unread = true;
    fx.answers[8] = {0, false, file};
    const auto p = fx.run();
    check_read(p, ProcessOutcome::partial_enumeration_error, 2);
    CHECK(p.rows[1].kind == DescriptorKind::file);
    CHECK(p.rows[1].object_dev == 0);
}

TEST_CASE("a disk or pipe handle whose standard query failed unexpectedly makes the process partial",
          "[open_descriptors][agent]") {
    constexpr std::uint32_t kDisconnected = 0xC000020C; // STATUS_CONNECTION_DISCONNECTED
    for (const std::uint32_t device : {kWinDevDisk, kWinDevNamedPipe}) {
        Fixture fx;
        fx.entries = handle_entries(2);
        auto facts = facts_of(device, kDisconnected);
        facts.standard_win32 = 1236; // ERROR_CONNECTION_ABORTED
        fx.answers[8] = {0, false, facts};
        const auto p = fx.run();
        check_read(p, ProcessOutcome::partial_enumeration_error, 2);
        CHECK(p.rows[1].kind == DescriptorKind::other);
    }
    // The designed answers stay complete: a socket, a volume or raw disk, a mailslot, a refusal.
    Fixture fx;
    fx.entries = handle_entries(5);
    fx.answers[4] = {0, false, facts_of(kWinDevNamedPipe, kNtNotImplemented)};
    fx.answers[8] = {0, false, facts_of(kWinDevDisk, kNtInvalidDeviceRequest)};
    fx.answers[12] = {0, false, facts_of(kWinDevMailslot, kNtUnsuccessful)};
    auto refused = facts_of(kWinDevDisk, kNtAccessDenied);
    refused.standard_win32 = kWinAccessDenied;
    fx.answers[16] = {0, false, refused};
    check_read(fx.run(), ProcessOutcome::complete, 5, 0, 1);
}

TEST_CASE("a disk file whose file index query did not answer in full makes the process partial and keeps the row",
          "[open_descriptors][agent]") {
    Fixture fx;
    fx.entries = handle_entries(2);
    auto file = facts_of(kWinDevDisk);
    file.volume_serial = 7;
    file.file_index_unread = true;
    fx.answers[8] = {0, false, file};
    const auto p = fx.run();
    check_read(p, ProcessOutcome::partial_enumeration_error, 2);
    CHECK(p.rows[1].kind == DescriptorKind::file);
    CHECK(p.rows[1].object_id == 0);
    CHECK(p.rows[1].object_dev == 7);
}

TEST_CASE("caps: the process's, the list's rows and name bytes, and a long name",
          "[open_descriptors][agent]") {
    Fixture cut;
    cut.more = true;
    check_read(cut.run(), ProcessOutcome::partial_descriptor_cap, 2);
    CHECK(cut.budget.stopped == ListOutcome::listed);

    Fixture rows;
    rows.budget.rows_left = 1;
    check_read(rows.run(), ProcessOutcome::partial_list_cap, 1);
    CHECK(rows.described.size() == 1); // no duplicate for a row that cannot be kept
    CHECK(rows.budget.stopped == ListOutcome::cut_list_cap);

    Fixture bytes;
    bytes.budget.name_bytes_left = 40;
    check_read(bytes.run(), ProcessOutcome::partial_list_cap, 1);

    Fixture long_name;
    long_name.answers[4] = {0, false,
                            facts_of(kWinDevDisk, 0, std::u16string(kDescriptorNameCap + 1, u'a'))};
    check_read(long_name.run(), ProcessOutcome::partial_name_cap, 2);
}

TEST_CASE("the time budget is asked before every handle", "[open_descriptors][agent]") {
    for (const std::size_t k : {std::size_t{0}, std::size_t{1}, std::size_t{3}}) {
        Fixture fx;
        fx.entries = handle_entries(5);
        fx.budget.out_of_time = [&fx, k] {
            return fx.described.size() >= k;
        };
        check_read(fx.run(), ProcessOutcome::partial_time_budget, k);
        CHECK(fx.described.size() == k);
        CHECK(fx.budget.stopped == ListOutcome::cut_time_budget);
    }
}

TEST_CASE("a socket row takes the state of its process's endpoints", "[open_descriptors][agent]") {
    Fixture fx;
    fx.answers[4] = {0, false, facts_of(kWinDevNamedPipe, kNtNotImplemented)};
    fx.tables.rows = {{kPid, {}}};
    const auto p = fx.run();
    CHECK(p.rows[0].endpoint_state == EndpointState::pid_only);
    CHECK(p.rows[1].endpoint_state == EndpointState::none); // the file beside it

    Fixture none;
    none.answers = fx.answers;
    CHECK(none.run().rows[0].endpoint_state == EndpointState::not_in_tables);
}

TEST_CASE("race W10: a process that exits or changes before the closing sample gives no row",
          "[open_descriptors][agent]") {
    for (const WinLife last :
         {WinLife{0, kCreated + 1, 0}, WinLife{0, kCreated, kCreated + 9}, WinLife{5, 0, 0}}) {
        Fixture fx;
        fx.lives = {{0, kCreated, 0}, last};
        fx.answers[4] = {0, true, {}};
        fx.tables.rows = {{kPid, {}}};
        const auto p = fx.run();
        check_read(p, last.err != 0 ? ProcessOutcome::refused : ProcessOutcome::changed_during_read,
                   0, 0, last.err != 0 ? 1 : 0, 0);
        CHECK(p.pid_endpoints.empty());
        CHECK(fx.join.endpoints.empty());
        CHECK(fx.described.size() == 2);
        CHECK(fx.budget.rows_left == kMaxDescriptorRows); // given back
        CHECK(fx.budget.name_bytes_left == kMaxDescriptorNameBytes);
    }
}

TEST_CASE("the process's endpoints hang off the process, one index each",
          "[open_descriptors][agent]") {
    Tables t;
    t.add_tcp(kPid, 1);
    t.add_tcp(kPid, 1);
    t.add_tcp(7, 90);
    t.add_tcp6(kPid, 3);
    t.add_udp(kPid, 4);
    t.add_udp(kPid, 5);
    t.add_udp6(kPid, 6);
    Fixture fx; // two disk files, no socket row
    fx.tables = parse_win_endpoint_tables(t.spans(), address_text);
    fx.join.endpoints.push_back({}); // an earlier process's
    const auto p = fx.run();
    CHECK((p.pid_endpoints == std::vector<std::uint32_t>{1, 2, 3, 4, 5, 6}));
    REQUIRE(fx.join.endpoints.size() == 7);
    CHECK(fx.join.endpoints[3].local_port == 3);
    CHECK(fx.join.endpoints[6].proto == "udp6");

    Fixture refused;
    refused.tables = fx.tables;
    refused.open_err = 5;
    CHECK(refused.run().pid_endpoints.empty());
    CHECK(refused.join.endpoints.empty());
}

// ── the list ────────────────────────────────────────────────────────────────

namespace {

constexpr std::uint32_t kSecond = kPid + 1, kThird = kPid + 2;

/// A listing of three processes, three disk files each, over one handle snapshot. Every identity
/// sample answers the same live process.
struct Listing {
    Fixture fx;
    PidEnumeration pids{{kPid, kSecond, kThird}, 0, false};
    std::unordered_map<std::uint32_t, std::uint64_t> created{
        {kPid, kCreated}, {kSecond, kCreated}, {kThird, kCreated}};
    WinFileHandles files;

    Listing() {
        fx.lives.assign(6, {0, kCreated, 0});
        std::vector<Handle> handles{{.pid = kOwnPid, .value = kNulHandle}};
        for (const std::uint32_t pid : pids.pids)
            for (const std::uint64_t value : {4, 8, 12})
                handles.push_back({.pid = pid, .value = value});
        files = collect_file_handles(handle_snapshot(handles), kOwnPid, kNulHandle);
    }
    OpenDescriptorList run(DescriptorBudget budget = {}) {
        return assemble_windows_descriptor_list(pids, created, files, fx.tables, fx.source(),
                                                std::move(budget));
    }
};

} // namespace

TEST_CASE("list: every process of the enumeration, its own handles and the tables' verdict",
          "[open_descriptors][agent]") {
    Listing l;
    l.created.erase(kThird);
    l.fx.tables.complete = false;
    l.fx.answers[4] = {0, false, facts_of(kWinDevNamedPipe, kNtNotImplemented)}; // a socket
    const auto got = l.run();
    CHECK(got.outcome == ListOutcome::listed);
    CHECK_FALSE(got.endpoint_tables_complete);
    REQUIRE(got.processes.size() == 3);
    CHECK(got.processes[0].rows.size() == 3);
    // Unread tables are not an empty join.
    CHECK(got.processes[0].rows.at(0).endpoint_state == EndpointState::unavailable);
    CHECK(got.processes[1].rows.size() == 3);
    CHECK(got.processes[2].outcome == ProcessOutcome::exited); // not in the process snapshot
}

TEST_CASE("list: a failed or empty enumeration or handle snapshot is failed, with no process",
          "[open_descriptors][agent]") {
    // An enumeration that failed carries its own code; an empty one is a general failure, a Win32
    // code and not a POSIX number.
    for (const auto& [pids, code] :
         {std::pair{PidEnumeration{{}, 0, false}, static_cast<int>(kWinGenFailure)},
          std::pair{PidEnumeration{{kPid}, 5}, 5}}) {
        Listing l;
        l.pids = pids;
        const auto got = l.run();
        CHECK(got.outcome == ListOutcome::failed);
        CHECK(got.list_error == code);
        CHECK(got.processes.empty());
        CHECK(l.fx.opens == 0);
    }
    for (const auto& snapshot : {std::vector<unsigned char>{}, handle_snapshot({})}) {
        Listing l;
        l.files = collect_file_handles(snapshot, kOwnPid, kNulHandle);
        const auto got = l.run();
        CHECK(got.outcome == ListOutcome::failed);
        CHECK(got.list_error == kWinInvalidData);
        CHECK(got.processes.empty());
        CHECK(l.fx.opens == 0);
    }
}

TEST_CASE("list: a handle snapshot that could not be fetched carries the code of the failing call",
          "[open_descriptors][agent]") {
    Listing l;
    l.files = collect_file_handles({}, kOwnPid, kNulHandle);
    l.files.error = kWinAccessDenied; // what the reader sets from the NTSTATUS of the fetch
    const auto got = l.run();
    CHECK(got.outcome == ListOutcome::failed);
    CHECK(got.list_error == static_cast<int>(kWinAccessDenied));
    CHECK(got.processes.empty());
    CHECK(l.fx.opens == 0);
    // A listed snapshot never reports an error code.
    Listing ok;
    CHECK(ok.files.error == 0);
    CHECK(ok.run().outcome == ListOutcome::listed);
}

TEST_CASE("pids: the listing's processes and stamps come from the process snapshot",
          "[open_descriptors][agent]") {
    SysProcWalk walk;
    walk.rows = {{.pid = 0, .create_time_100ns = 1}, // the Idle entry
                 {.pid = 4, .create_time_100ns = 7},
                 {.pid = kPid, .create_time_100ns = static_cast<std::int64_t>(kCreated)}};
    walk.end = WalkEnd::end_of_list;

    const auto all = settle_windows_pids(walk, std::nullopt);
    CHECK(all.pids.error == 0);
    CHECK_FALSE(all.pids.more);
    CHECK(all.pids.pids == std::vector<std::uint32_t>{4, kPid});
    CHECK(all.created ==
          std::unordered_map<std::uint32_t, std::uint64_t>{{4, 7}, {kPid, kCreated}});

    const auto one = settle_windows_pids(walk, kPid);
    CHECK(one.pids.pids == std::vector<std::uint32_t>{kPid});
    CHECK(one.created == std::unordered_map<std::uint32_t, std::uint64_t>{{kPid, kCreated}});

    // A named pid the snapshot lacks is still asked for, with no stamp: it reads exited.
    const auto absent = settle_windows_pids(walk, kPid + 4);
    CHECK(absent.pids.pids == std::vector<std::uint32_t>{kPid + 4});
    CHECK(absent.created.empty());

    walk.end = WalkEnd::row_cap;
    CHECK(settle_windows_pids(walk, std::nullopt).pids.more);

    // A walk that is not a list is a failed enumeration, never an absent pid.
    walk.end = WalkEnd::malformed;
    for (const std::optional<std::uint32_t> only : {std::optional<std::uint32_t>{}, {kPid}}) {
        const auto failed = settle_windows_pids(walk, only);
        CHECK(failed.pids.error == kWinInvalidData);
        CHECK(failed.pids.pids.empty());
    }
}

TEST_CASE("list: composed caps and time budget, at and around each boundary",
          "[open_descriptors][agent]") {
    using enum ProcessOutcome;
    using enum ListOutcome;
    constexpr std::size_t kNone = 1000; // a limit no row of this listing reaches
    struct Cut {
        std::size_t rows_left, per_process, spent_after; ///< handles described when time is up
        std::vector<std::pair<ProcessOutcome, std::size_t>> processes; ///< outcome, rows
        ListOutcome list;
        std::size_t not_read;
    };
    const std::vector<Cut> cuts{
        // the list's row cap: inside the first process, at its end, one past it
        {2, kNone, kNone, {{partial_list_cap, 2}}, cut_list_cap, 2},
        {3, kNone, kNone, {{complete, 3}, {partial_list_cap, 0}}, cut_list_cap, 1},
        {4, kNone, kNone, {{complete, 3}, {partial_list_cap, 1}}, cut_list_cap, 1},
        // the time budget: before the first process's last handle, after it, one handle later
        {kNone, kNone, 2, {{partial_time_budget, 2}}, cut_time_budget, 2},
        {kNone, kNone, 3, {{complete, 3}}, cut_time_budget, 2},
        {kNone, kNone, 4, {{complete, 3}, {partial_time_budget, 1}}, cut_time_budget, 1},
        // each process cut by its own cap, the time budget landing on the second
        {kNone,
         2,
         3,
         {{partial_descriptor_cap, 2}, {partial_descriptor_cap, 1}},
         cut_time_budget,
         1},
        // both of the list's limits: time is asked first
        {4, kNone, 4, {{complete, 3}, {partial_time_budget, 1}}, cut_time_budget, 1},
        {4, kNone, 5, {{complete, 3}, {partial_list_cap, 1}}, cut_list_cap, 1},
    };
    for (std::size_t i = 0; i < cuts.size(); ++i) {
        CAPTURE(i);
        const Cut& cut = cuts[i];
        Listing l;
        DescriptorBudget budget;
        budget.rows_left = cut.rows_left;
        budget.per_process = cut.per_process;
        budget.out_of_time = [&l, &cut] {
            return l.fx.described.size() >= cut.spent_after;
        };
        const auto got = l.run(budget);
        CHECK(got.outcome == cut.list);
        CHECK(got.not_read == cut.not_read);
        REQUIRE(got.processes.size() == cut.processes.size());
        for (std::size_t p = 0; p < cut.processes.size(); ++p) {
            CHECK(got.processes[p].outcome == cut.processes[p].first);
            CHECK(got.processes[p].rows.size() == cut.processes[p].second);
        }
    }
}
