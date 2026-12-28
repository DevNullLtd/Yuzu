/**
 * test_process_detail_win.cpp -- the Windows side of the process detail read over fixture buffers:
 * the snapshot walk and its three ends, the settling of each handle-fact call's error, and the list
 * assembly. No Windows header, so it runs on every host.
 */

#include <catch2/catch_test_macros.hpp>

#if defined(_WIN32)
#include <cstddef> // first: mingw's libstdc++ defines NOMINMAX itself
// Undefined, so the check below does not depend on what the build passes.
#undef WIN32_LEAN_AND_MEAN
#undef NOMINMAX
#endif

#include <process_detail_win.hpp>

// The header defines both for its own includes only. Removing either of its #undefs stops here.
#if defined(_WIN32) && (defined(WIN32_LEAN_AND_MEAN) || defined(NOMINMAX))
#error "process_detail_win.hpp left WIN32_LEAN_AND_MEAN or NOMINMAX defined for its includer"
#endif

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <vector>

using yuzu::shared::Field;
using yuzu::shared::FieldCause;
using yuzu::shared::ListFault;
using yuzu::shared::ProcAccessTally;
using yuzu::shared::ProcArch;
using yuzu::shared::ProcessDetail;
using yuzu::shared::SysProcRow;
using yuzu::shared::SysProcWalk;
using yuzu::shared::WalkEnd;
using yuzu::shared::WinHandleFacts;
namespace sp = yuzu::shared::sysproc;

namespace {

const std::function<bool()> never = [] { return false; };

constexpr std::uint64_t kBase = 0x10000;
constexpr std::int64_t kEpoch = 116'444'736'000'000'000; // 1970-01-01 as a FILETIME
constexpr std::int64_t kCreated = kEpoch + 12'345 * 10'000;

namespace st = yuzu::shared::systhread;

struct Thread {
    std::uint32_t state{st::kWaiting};
    std::uint32_t wait_reason{6}; // UserRequest
};

struct Entry {
    std::uint32_t pid{0};
    std::int64_t created{kCreated};
    std::u16string name;
    std::vector<Thread> threads = std::vector<Thread>(11);
};

template <typename T> void put(std::vector<unsigned char>& buf, std::size_t off, T value) {
    std::memcpy(buf.data() + off, &value, sizeof value);
}

/// Each entry is its header, its thread array, then its name padded to 8 bytes; the last one ends
/// the list.
std::vector<unsigned char> snapshot(const std::vector<Entry>& entries) {
    std::vector<unsigned char> buf;
    for (std::size_t i = 0; i < entries.size(); ++i) {
        const Entry& e = entries[i];
        const std::size_t at = buf.size();
        const std::size_t name_bytes = e.name.size() * 2;
        const std::size_t name_at = sp::kHeaderSize + e.threads.size() * st::kSize;
        const std::size_t total = name_at + (name_bytes + 7) / 8 * 8;
        buf.resize(at + total, 0);
        for (std::size_t t = 0; t < e.threads.size(); ++t) {
            const std::size_t thread_at = at + sp::kHeaderSize + t * st::kSize;
            put<std::uint32_t>(buf, thread_at + st::kState, e.threads[t].state);
            put<std::uint32_t>(buf, thread_at + st::kWaitReason, e.threads[t].wait_reason);
        }
        put<std::uint32_t>(buf, at + sp::kNextEntryOffset,
                           i + 1 == entries.size() ? 0 : static_cast<std::uint32_t>(total));
        put<std::uint32_t>(buf, at + sp::kNumberOfThreads,
                           static_cast<std::uint32_t>(e.threads.size()));
        put<std::int64_t>(buf, at + sp::kCreateTime, e.created);
        put<std::uint64_t>(buf, at + sp::kUserTime, 300);
        put<std::uint64_t>(buf, at + sp::kKernelTime, 40);
        put<std::uint16_t>(buf, at + sp::kImageNameLength,
                           static_cast<std::uint16_t>(name_bytes));
        put<std::uint64_t>(buf, at + sp::kImageNameBuffer, kBase + at + name_at);
        put<std::uint64_t>(buf, at + sp::kUniqueProcessId, e.pid);
        put<std::uint64_t>(buf, at + sp::kParentProcessId, 4);
        put<std::uint32_t>(buf, at + sp::kHandleCount, 77);
        put<std::uint32_t>(buf, at + sp::kSessionId, 2);
        put<std::uint64_t>(buf, at + sp::kWorkingSetSize, 8192);
        put<std::uint64_t>(buf, at + sp::kPrivatePageCount, 4096);
        put<std::uint64_t>(buf, at + sp::kReadTransferCount, 500);
        put<std::uint64_t>(buf, at + sp::kWriteTransferCount, 600);
        std::memcpy(buf.data() + at + name_at, e.name.data(), name_bytes);
    }
    return buf;
}

SysProcWalk walk(const std::vector<unsigned char>& buf, std::size_t max_rows = 100) {
    return yuzu::shared::parse_system_process_buffer(buf, kBase, max_rows);
}

SysProcRow entry() {
    SysProcRow e;
    e.pid = 900;
    e.create_time_100ns = kCreated;
    return e;
}

/// The binary layout: revision, count, the authority big-endian, then little-endian sub-authorities.
std::vector<unsigned char> sid_bytes(std::uint64_t authority,
                                     const std::vector<std::uint32_t>& subs) {
    std::vector<unsigned char> out{1, static_cast<unsigned char>(subs.size())};
    for (int shift = 40; shift >= 0; shift -= 8)
        out.push_back(static_cast<unsigned char>(authority >> shift));
    for (const std::uint32_t sub : subs)
        for (int shift = 0; shift < 32; shift += 8)
            out.push_back(static_cast<unsigned char>(sub >> shift));
    return out;
}

void set_owner(WinHandleFacts& facts, const std::vector<unsigned char>& sid) {
    std::copy(sid.begin(), sid.end(), facts.owner_sid.begin());
    facts.owner_sid_len = static_cast<std::uint32_t>(sid.size());
}

WinHandleFacts good_facts() {
    WinHandleFacts f;
    f.creation_filetime = static_cast<std::uint64_t>(kCreated);
    f.integrity_rid = 0x2000;
    f.native_machine = yuzu::shared::kMachineAmd64;
    set_owner(f, sid_bytes(5, {18}));
    return f;
}

struct Settled {
    ProcessDetail row;
    ProcAccessTally tally;
};

Settled settle(const WinHandleFacts& facts) {
    Settled s;
    yuzu::shared::settle_windows_row(entry(), &facts, s.row, s.tally);
    return s;
}

template <typename T> std::optional<T> got(const Field<T>& field) {
    return field ? std::optional<T>{*field} : std::nullopt;
}

template <typename T> std::optional<FieldCause> cause(const Field<T>& field) {
    return field ? std::nullopt : std::optional<FieldCause>{field.error()};
}

bool handle_fields_are(const ProcessDetail& row, FieldCause expected) {
    return cause(row.integrity_rid) == expected && cause(row.elevated) == expected &&
           cause(row.owner_sid) == expected && cause(row.arch) == expected;
}

} // namespace

TEST_CASE("walk: a two-entry buffer yields every field and ends at the last entry",
          "[process_detail][agent]") {
    const auto w = walk(snapshot({{.pid = 4, .name = u"System"}, {.pid = 900, .name = u"a.exe"}}));
    CHECK(w.end == WalkEnd::end_of_list);
    REQUIRE(w.rows.size() == 2);
    const SysProcRow& row = w.rows[1];
    CHECK(row.pid == 900u);
    CHECK(row.ppid == 4u);
    CHECK(row.threads == 11u);
    CHECK(row.handles == 77u);
    CHECK(row.session == 2u);
    CHECK(row.create_time_100ns == kCreated);
    CHECK(row.cpu_100ns == 340u);
    CHECK(row.working_set == 8192u);
    CHECK(row.private_bytes == 4096u);
    CHECK(row.io_read_bytes == 500u);
    CHECK(row.io_write_bytes == 600u);
    CHECK(row.name == u"a.exe");
}

TEST_CASE("walk: a header that straddles the end is malformed and keeps earlier rows",
          "[process_detail][agent]") {
    auto buf = snapshot({{.pid = 1, .threads = {}}, {.pid = 2, .threads = {}}});
    buf.resize(buf.size() - 1);
    const auto w = walk(buf);
    CHECK(w.end == WalkEnd::malformed);
    CHECK(w.rows.size() == 1);
}

TEST_CASE("walk: a next offset inside the header or past the buffer is malformed",
          "[process_detail][agent]") {
    for (const std::uint32_t next : {8u, 255u, 1u << 20}) {
        auto buf = snapshot({{.pid = 1}, {.pid = 2}});
        put<std::uint32_t>(buf, sp::kNextEntryOffset, next);
        const auto w = walk(buf);
        CHECK(w.end == WalkEnd::malformed);
        CHECK(w.rows.size() == 1);
    }
}

TEST_CASE("walk: a name outside the buffer or of odd length is empty and the row is kept",
          "[process_detail][agent]") {
    // The last pointer lies inside the buffer, and its length runs past the end.
    for (const std::uint64_t pointer :
         {kBase - 2, kBase + 100'000, kBase + sp::kHeaderSize + 8}) {
        auto buf = snapshot({{.pid = 1, .name = u"x.exe", .threads = {}}});
        put<std::uint64_t>(buf, sp::kImageNameBuffer, pointer);
        const auto w = walk(buf);
        REQUIRE(w.rows.size() == 1);
        CHECK(w.rows[0].name.empty());
    }
    auto odd = snapshot({{.pid = 1, .name = u"x.exe"}});
    put<std::uint16_t>(odd, sp::kImageNameLength, 3);
    const auto w = walk(odd);
    REQUIRE(w.rows.size() == 1);
    CHECK(w.rows[0].name.empty());
}

TEST_CASE("walk: each thread's state and wait reason are counted", "[process_detail][agent]") {
    const auto w = walk(snapshot(
        {{.pid = 1,
          .name = u"a.exe",
          .threads = {{st::kRunning, 0}, {st::kReady, 0}, {st::kStandby, 0}, {st::kDeferredReady, 0},
                      {st::kWaiting, st::kSuspended}, {st::kWaiting, st::kWrSuspended},
                      {st::kWaiting, 6}, {4, st::kSuspended}}},
         {.pid = 2, .threads = {}}}));
    CHECK(w.end == WalkEnd::end_of_list);
    REQUIRE(w.rows.size() == 2);
    CHECK(w.rows[0].threads == 8u);
    CHECK(w.rows[0].runnable_threads == 4u);
    CHECK(w.rows[0].suspended_threads == 2u); // a terminated thread's reason is not read
    CHECK(w.rows[0].name == u"a.exe");
    CHECK(w.rows[1].threads == 0u);
    CHECK(w.rows[1].runnable_threads == 0u);
}

TEST_CASE("settle: the state follows the entry's threads", "[process_detail][agent]") {
    using yuzu::shared::ProcState;
    const Thread running{st::kRunning, 0}, ready{st::kReady, 0}, standby{st::kStandby, 0};
    const Thread suspended{st::kWaiting, st::kSuspended}, wr_suspended{st::kWaiting, st::kWrSuspended};
    const Thread waiting{};
    const auto state_of = [](std::vector<Thread> threads) {
        const auto w = walk(snapshot({{.pid = 900, .threads = std::move(threads)}}));
        REQUIRE(w.rows.size() == 1);
        ProcessDetail row;
        ProcAccessTally tally;
        yuzu::shared::settle_windows_row(w.rows[0], nullptr, row, tally);
        return row.state;
    };
    CHECK(got(state_of({waiting, suspended, running})) == ProcState::running);
    CHECK(got(state_of({ready})) == ProcState::running);
    CHECK(got(state_of({standby, waiting})) == ProcState::running);
    CHECK(got(state_of({suspended, wr_suspended})) == ProcState::stopped);
    CHECK(got(state_of({suspended, waiting})) == ProcState::sleeping);
    CHECK(got(state_of({waiting})) == ProcState::sleeping);
    CHECK(cause(state_of({})) == FieldCause::unsupported);
}

TEST_CASE("walk: a thread array that does not fit its entry is malformed",
          "[process_detail][agent]") {
    // The first entry claims one more thread than lies before the next entry.
    auto inner = snapshot({{.pid = 1, .threads = {{}, {}}}, {.pid = 2}});
    put<std::uint32_t>(inner, sp::kNumberOfThreads, 3);
    CHECK(walk(inner).end == WalkEnd::malformed);
    CHECK(walk(inner).rows.empty());

    // The last entry's array runs past the end of the buffer.
    auto last = snapshot({{.pid = 1, .threads = {}}, {.pid = 2, .threads = {{}, {}}}});
    last.resize(last.size() - 1);
    CHECK(walk(last).end == WalkEnd::malformed);
    CHECK(walk(last).rows.size() == 1);

    // A count whose byte size would wrap.
    auto huge = snapshot({{.pid = 1, .threads = {}}});
    put<std::uint32_t>(huge, sp::kNumberOfThreads, 0xFFFFFFFFu);
    CHECK(walk(huge).end == WalkEnd::malformed);
}

TEST_CASE("walk: the row cap is not malformed input", "[process_detail][agent]") {
    const auto buf = snapshot({{.pid = 1}, {.pid = 2}});
    const auto capped = walk(buf, 1);
    CHECK(capped.end == WalkEnd::row_cap);
    CHECK(capped.rows.size() == 1);
    CHECK(walk(buf, 2).end == WalkEnd::end_of_list);
    const auto empty = walk({});
    CHECK(empty.end == WalkEnd::malformed);
    CHECK(empty.rows.empty());
}

TEST_CASE("windows list: row cap is truncated, end of list is not, malformed has no rows",
          "[process_detail][agent]") {
    const auto buf = snapshot({{.pid = 1}, {.pid = 2}});
    const auto facts = [](std::uint32_t) { return good_facts(); };

    const auto capped = yuzu::shared::assemble_windows_list(walk(buf, 1), never, facts);
    CHECK(capped.listed);
    CHECK(capped.fault == ListFault::none);
    CHECK(capped.truncated);
    CHECK(capped.rows.size() == 1);

    const auto whole = yuzu::shared::assemble_windows_list(walk(buf), never, facts);
    CHECK_FALSE(whole.cut_time_budget);
    CHECK(whole.listed);
    CHECK_FALSE(whole.truncated);
    CHECK(whole.rows.size() == 2);

    auto cut = buf;
    cut.resize(cut.size() - 1);
    const auto bad = yuzu::shared::assemble_windows_list(walk(cut), never, facts);
    CHECK_FALSE(bad.listed);
    CHECK(bad.fault == ListFault::malformed);
    CHECK(bad.list_error == 13);
    CHECK(bad.rows.empty());
}

TEST_CASE("windows list: a named pid past the row cap is found, and an absent one is one exited",
          "[process_detail][agent]") {
    std::vector<Entry> entries;
    for (std::uint32_t pid = 1; pid <= 5; ++pid)
        entries.push_back({.pid = pid});
    const auto buf = snapshot(entries);
    const auto facts = [](std::uint32_t) { return good_facts(); };
    const auto only = [&](std::uint32_t pid, std::size_t max_rows) {
        return yuzu::shared::assemble_windows_list(
            yuzu::shared::parse_system_process_buffer(buf, kBase, max_rows, pid), never, facts, pid);
    };

    // The cap is 2 and the named pid is the fifth entry: the whole buffer is walked for it.
    const auto last = only(5, 2);
    CHECK(last.listed);
    CHECK_FALSE(last.truncated);
    REQUIRE(last.rows.size() == 1);
    CHECK(last.rows[0].pid == 5u);
    CHECK(last.exited == 0);

    const auto absent = only(77, 2);
    CHECK(absent.listed);
    CHECK(absent.fault == ListFault::none);
    CHECK(absent.rows.empty());
    CHECK(absent.exited == 1);

    // The unnamed walk of the same buffer still stops at the cap.
    CHECK(walk(buf, 2).end == WalkEnd::row_cap);
}

TEST_CASE("snapshot_capacity_for: needed plus headroom up to the ceiling, nothing one byte past it",
          "[process_detail][agent]") {
    using namespace yuzu::shared;
    constexpr std::uint64_t kHeadroom = 64 * 1024;
    constexpr std::uint64_t kLast = kMaxSystemProcessSnapshotBytes - kHeadroom;
    REQUIRE(snapshot_capacity_for(0).has_value());
    CHECK(*snapshot_capacity_for(0) == kHeadroom);
    CHECK(*snapshot_capacity_for(1 << 20) == (1u << 20) + kHeadroom);
    REQUIRE(snapshot_capacity_for(kLast).has_value());
    CHECK(*snapshot_capacity_for(kLast) == kMaxSystemProcessSnapshotBytes);
    CHECK_FALSE(snapshot_capacity_for(kLast + 1).has_value());
    CHECK_FALSE(snapshot_capacity_for(UINT64_MAX).has_value());
}

TEST_CASE("windows list: the empty buffer a refused snapshot leaves is not listed and has no rows",
          "[process_detail][agent]") {
    const std::vector<unsigned char> none;
    const auto list = yuzu::shared::assemble_windows_list(
        yuzu::shared::parse_system_process_buffer(none, 0, 8), never,
        [](std::uint32_t) { return good_facts(); });
    CHECK_FALSE(list.listed);
    CHECK(list.fault == ListFault::malformed);
    CHECK(list.list_error == 13);
    CHECK(list.rows.empty());
}

TEST_CASE("windows list: a snapshot holding only the Idle entry is not a listing",
          "[process_detail][agent]") {
    std::size_t asked = 0;
    const auto list = yuzu::shared::assemble_windows_list(walk(snapshot({{.pid = 0}})), never,
                                                          [&](std::uint32_t) {
                                                              ++asked;
                                                              return good_facts();
                                                          });
    CHECK_FALSE(list.listed);
    CHECK(list.fault == ListFault::empty);
    CHECK(list.list_error == 0);
    CHECK(list.rows.empty());
    CHECK(asked == 0);
}

namespace {

/// The Win32 code of the two statuses these fixtures answer with.
int fake_win32_of(std::int32_t status) {
    return static_cast<std::uint32_t>(status) == 0xC0000022 ? 5 : 24;
}

constexpr auto kMismatch = static_cast<std::int32_t>(0xC0000004);

} // namespace

TEST_CASE("snapshot fetch: a table over the ceiling is over_ceiling after one query",
          "[process_detail][agent]") {
    int calls = 0;
    const auto fetch = yuzu::shared::fetch_snapshot_with(
        [&](unsigned char*, std::size_t, std::uint64_t& needed) {
            ++calls;
            needed = yuzu::shared::kMaxSystemProcessSnapshotBytes + 1;
            return kMismatch;
        },
        fake_win32_of);
    CHECK(fetch.fault == ListFault::over_ceiling);
    CHECK(fetch.os_error == 0);
    CHECK(fetch.bytes.empty());
    CHECK(calls == 1);
}

TEST_CASE("snapshot fetch: a growing table is asked again and the filled buffer is returned",
          "[process_detail][agent]") {
    std::vector<std::size_t> sizes;
    const auto fetch = yuzu::shared::fetch_snapshot_with(
        [&](unsigned char* buf, std::size_t size, std::uint64_t& needed) {
            sizes.push_back(size);
            if (size < 300'000) {
                needed = 300'000;
                return kMismatch;
            }
            buf[0] = 0x5A;
            return std::int32_t{0};
        },
        fake_win32_of);
    CHECK(fetch.fault == ListFault::none);
    CHECK(sizes == std::vector<std::size_t>{1 << 18, 300'000 + 65'536});
    REQUIRE(fetch.bytes.size() == 300'000 + 65'536);
    CHECK(fetch.bytes[0] == 0x5A);
}

TEST_CASE("snapshot fetch: a failing query keeps its code, and spent attempts keep the last one",
          "[process_detail][agent]") {
    const auto denied = yuzu::shared::fetch_snapshot_with(
        [](unsigned char*, std::size_t, std::uint64_t&) {
            return static_cast<std::int32_t>(0xC0000022); // STATUS_ACCESS_DENIED
        },
        fake_win32_of);
    CHECK(denied.fault == ListFault::os_error);
    CHECK(denied.os_error == 5);
    CHECK(denied.bytes.empty());

    int calls = 0;
    const auto spent = yuzu::shared::fetch_snapshot_with(
        [&](unsigned char*, std::size_t, std::uint64_t& needed) {
            ++calls;
            needed = 1000;
            return kMismatch;
        },
        fake_win32_of);
    CHECK(calls == 6);
    CHECK(spent.fault == ListFault::os_error);
    CHECK(spent.os_error == 24);
    CHECK(spent.bytes.empty());
}

namespace {

/// A TokenUser answer: the SID pointer, its attributes, then `sid` at offset 16.
struct TokenUserAnswer {
    alignas(8) std::array<unsigned char, 16 + yuzu::shared::kMaxSidBytes> bytes{};
    std::size_t size{0};

    explicit TokenUserAnswer(const std::vector<unsigned char>& sid) : size(16 + sid.size()) {
        std::copy(sid.begin(), sid.end(), bytes.begin() + 16);
        point_at(16);
    }
    void point_at(std::ptrdiff_t offset) {
        const auto pointer = reinterpret_cast<std::uintptr_t>(bytes.data()) +
                             static_cast<std::uintptr_t>(offset);
        std::memcpy(bytes.data(), &pointer, sizeof pointer);
    }
    WinHandleFacts read() const {
        WinHandleFacts facts;
        yuzu::shared::owner_sid_from_token_user(true, 0, std::span{bytes}.first(size), facts);
        return facts;
    }
};

/// Revision 1, the given authority below 2^32 and sub-authorities, in the binary layout.
std::vector<unsigned char> binary_sid(std::uint32_t authority,
                                      const std::vector<std::uint32_t>& subs) {
    std::vector<unsigned char> out{1, static_cast<unsigned char>(subs.size()), 0, 0};
    for (int shift = 24; shift >= 0; shift -= 8)
        out.push_back(static_cast<unsigned char>(authority >> shift));
    for (const std::uint32_t sub : subs)
        for (int shift = 0; shift < 32; shift += 8)
            out.push_back(static_cast<unsigned char>(sub >> shift));
    return out;
}

} // namespace

TEST_CASE("the owner SID is copied only from a TokenUser answer that holds one",
          "[process_detail][agent]") {
    const auto text = [](const WinHandleFacts& facts) {
        return yuzu::shared::format_sid(std::span{facts.owner_sid}.first(facts.owner_sid_len));
    };
    const auto good = TokenUserAnswer{binary_sid(5, {21, 1, 2, 3, 1001})}.read();
    CHECK(good.owner_err == 0);
    CHECK(text(good) == std::optional<std::string>{"S-1-5-21-1-2-3-1001"});
    const auto wide = TokenUserAnswer{binary_sid(0xFFFFFFFF, {1})}.read();
    CHECK(text(wide) == std::optional<std::string>{"S-1-4294967295-1"});
    const auto most = TokenUserAnswer{binary_sid(5, std::vector<std::uint32_t>(15, 7))}.read();
    CHECK(most.owner_err == 0);
    CHECK(most.owner_sid_len == yuzu::shared::kMaxSidBytes);

    WinHandleFacts refused;
    yuzu::shared::owner_sid_from_token_user(false, 5, {}, refused);
    CHECK(refused.owner_err == 5);
    CHECK(refused.owner_sid_len == 0);
    WinHandleFacts unnamed; // a failure that set no code is still a failure
    yuzu::shared::owner_sid_from_token_user(false, 0, {}, unnamed);
    CHECK(unnamed.owner_err == yuzu::shared::kWinInvalidSid);
}

TEST_CASE("a TokenUser answer that does not hold one whole SID is invalid",
          "[process_detail][agent]") {
    const auto invalid = [](const TokenUserAnswer& answer) {
        const auto facts = answer.read();
        return facts.owner_err == yuzu::shared::kWinInvalidSid && facts.owner_sid_len == 0;
    };
    auto other_revision = binary_sid(5, {18});
    other_revision[0] = 2;
    CHECK(invalid(TokenUserAnswer{other_revision}));
    auto too_many = binary_sid(5, std::vector<std::uint32_t>(15, 7));
    too_many[1] = 16;
    CHECK(invalid(TokenUserAnswer{too_many}));
    TokenUserAnswer over_long{binary_sid(5, {21, 1, 2, 3, 1001})};
    --over_long.size; // the count promises one byte more than the answer holds
    CHECK(invalid(over_long));
    TokenUserAnswer no_head{binary_sid(5, {18})};
    no_head.size = 16 + 7;
    CHECK(invalid(no_head));
    TokenUserAnswer before{binary_sid(5, {18})};
    before.point_at(-8);
    CHECK(invalid(before));
    TokenUserAnswer beyond{binary_sid(5, {18})};
    beyond.point_at(4096);
    CHECK(invalid(beyond));
    TokenUserAnswer no_pointer{binary_sid(5, {18})};
    no_pointer.size = 4;
    CHECK(invalid(no_pointer));
}

TEST_CASE("list: a spent time budget keeps the rows read and opens no further process",
          "[process_detail][agent]") {
    const auto buf = snapshot({{.pid = 0}, {.pid = 10}, {.pid = 11}, {.pid = 12}});
    int asked = 0;
    std::vector<std::uint32_t> opened;
    const auto facts = [&](std::uint32_t pid) {
        opened.push_back(pid);
        return good_facts();
    };
    const auto list =
        yuzu::shared::assemble_windows_list(walk(buf), [&] { return ++asked > 2; }, facts);
    CHECK(list.listed);
    CHECK(list.fault == ListFault::none);
    CHECK(list.cut_time_budget);
    CHECK(list.rows.size() == 2);
    CHECK(opened == std::vector<std::uint32_t>{10, 11}); // the Idle entry asks for no time

    // Spent before the first process: cut, and not taken for a snapshot that holds no process.
    const auto none = yuzu::shared::assemble_windows_list(walk(buf), [] { return true; }, facts);
    CHECK(none.listed);
    CHECK(none.cut_time_budget);
    CHECK(none.fault == ListFault::none);
    CHECK(none.rows.empty());
}

TEST_CASE("windows list: a failed fetch is not listed and carries its fault and code",
          "[process_detail][agent]") {
    const auto facts = [](std::uint32_t) { return good_facts(); };
    const auto refused = yuzu::shared::assemble_windows_list(
        yuzu::shared::SnapshotFetch{ListFault::os_error, 5, {}}, never, facts);
    CHECK_FALSE(refused.listed);
    CHECK(refused.fault == ListFault::os_error);
    CHECK(refused.list_error == 5);
    CHECK(refused.rows.empty());

    const auto large = yuzu::shared::assemble_windows_list(
        yuzu::shared::SnapshotFetch{ListFault::over_ceiling, 0, {}}, never, facts);
    CHECK_FALSE(large.listed);
    CHECK(large.fault == ListFault::over_ceiling);
    CHECK(large.rows.empty());
}

TEST_CASE("windows list: pid 0 is skipped and facts are read once per row with a create time",
          "[process_detail][agent]") {
    const auto buf = snapshot({{.pid = 0}, {.pid = 1, .created = 0}, {.pid = 2}});
    std::vector<std::uint32_t> asked;
    const auto list = yuzu::shared::assemble_windows_list(walk(buf), never, [&](std::uint32_t pid) {
        asked.push_back(pid);
        return good_facts();
    });
    REQUIRE(list.rows.size() == 2);
    CHECK(list.rows[0].pid == 1u);
    CHECK(list.rows[1].pid == 2u);
    CHECK(asked == std::vector<std::uint32_t>{2});
}

TEST_CASE("settle: the open error names the handle fields' cause",
          "[process_detail][agent]") {
    const std::vector<std::pair<std::uint32_t, FieldCause>> cases{
        {87, FieldCause::exited}, {5, FieldCause::permission_denied}, {6, FieldCause::unreadable}};
    for (const auto& [err, expected] : cases) {
        WinHandleFacts facts;
        facts.open_err = err;
        const auto s = settle(facts);
        CHECK(handle_fields_are(s.row, expected));
        CHECK(s.tally.refused == (err == 5 ? 1u : 0u));
    }
}

TEST_CASE("settle: a different creation time attaches no handle value",
          "[process_detail][agent]") {
    auto facts = good_facts();
    facts.creation_filetime += 1;
    CHECK(handle_fields_are(settle(facts).row, FieldCause::exited));
}

TEST_CASE("settle: a failed GetProcessTimes keeps its own cause", "[process_detail][agent]") {
    for (const std::uint32_t err : {5u, 6u}) {
        auto facts = good_facts();
        facts.times_err = err;
        facts.creation_filetime = 0;
        const auto s = settle(facts);
        CHECK(handle_fields_are(s.row, err == 5 ? FieldCause::permission_denied
                                            : FieldCause::unreadable));
        CHECK(s.tally.refused == (err == 5 ? 1u : 0u));
    }
}

TEST_CASE("settle: a refused token marks integrity, elevation and owner, not architecture",
          "[process_detail][agent]") {
    auto facts = good_facts();
    facts.token_err = 5;
    const auto s = settle(facts);
    CHECK(cause(s.row.integrity_rid) == FieldCause::permission_denied);
    CHECK(cause(s.row.elevated) == FieldCause::permission_denied);
    CHECK(cause(s.row.owner_sid) == FieldCause::permission_denied);
    CHECK(got(s.row.arch) == ProcArch::x64);
    CHECK(s.tally.refused == 1);
}

TEST_CASE("settle: an integrity or elevation error alone marks only its own field",
          "[process_detail][agent]") {
    auto integrity = good_facts();
    integrity.integrity_err = 6;
    const auto a = settle(integrity);
    CHECK(cause(a.row.integrity_rid) == FieldCause::unreadable);
    CHECK(got(a.row.elevated) == false);

    auto elevation = good_facts();
    elevation.elevation_err = 5;
    const auto b = settle(elevation);
    CHECK(got(b.row.integrity_rid) == 0x2000u);
    CHECK(cause(b.row.elevated) == FieldCause::permission_denied);
    CHECK(b.tally.refused == 1);
}

TEST_CASE("settle: the owner is the text of the token user's SID", "[process_detail][agent]") {
    const auto s = settle(good_facts());
    CHECK(got(s.row.owner_sid) == "S-1-5-18");
    CHECK(s.tally.refused == 0);
}

TEST_CASE("settle: a failed token user read marks only the owner", "[process_detail][agent]") {
    for (const std::uint32_t err : {5u, 6u}) {
        auto facts = good_facts();
        facts.owner_err = err;
        const auto s = settle(facts);
        CHECK(cause(s.row.owner_sid) ==
              (err == 5 ? FieldCause::permission_denied : FieldCause::unreadable));
        CHECK(got(s.row.integrity_rid) == 0x2000u);
        CHECK(got(s.row.elevated) == false);
        CHECK(got(s.row.arch) == ProcArch::x64);
        CHECK(s.tally.refused == (err == 5 ? 1u : 0u));
    }
}

TEST_CASE("settle: owner bytes that are not one SID are unreadable, never an empty string",
          "[process_detail][agent]") {
    auto none = good_facts();
    none.owner_sid_len = 0;
    auto too_long = good_facts();
    too_long.owner_sid_len = yuzu::shared::kMaxSidBytes + 1;
    auto revision = good_facts();
    revision.owner_sid[0] = 2;
    for (const auto& facts : {none, too_long, revision}) {
        const auto s = settle(facts);
        CHECK(cause(s.row.owner_sid) == FieldCause::unreadable);
        CHECK(s.tally.refused == 0);
    }
}

TEST_CASE("settle: an IsWow64Process2 error marks only the architecture",
          "[process_detail][agent]") {
    for (const std::uint32_t err : {5u, 6u}) {
        auto facts = good_facts();
        facts.wow64_err = err;
        const auto s = settle(facts);
        CHECK(cause(s.row.arch) ==
              (err == 5 ? FieldCause::permission_denied : FieldCause::unreadable));
        CHECK(got(s.row.integrity_rid) == 0x2000u);
        CHECK(got(s.row.elevated) == false);
        CHECK(s.tally.refused == (err == 5 ? 1u : 0u));
    }
}

TEST_CASE("windows_arch: an x64 or x86 host never consults the machine info",
          "[process_detail][agent]") {
    using namespace yuzu::shared;
    CHECK(windows_arch(kMachineI386, kMachineAmd64, 0) == ProcArch::x86);
    CHECK(windows_arch(kMachineUnknown, kMachineAmd64, 0) == ProcArch::x64);
    CHECK(windows_arch(kMachineUnknown, kMachineI386, 0) == ProcArch::x86);
    CHECK(windows_arch(kMachineUnknown, kMachineAmd64, kMachineArm64) == ProcArch::x64);
    CHECK(windows_arch(kMachineUnknown, kMachineI386, kMachineArm64) == ProcArch::x86);
    CHECK(windows_arch(0x1234, kMachineAmd64, 0) == ProcArch::unknown);
}

TEST_CASE("windows_arch: on an ARM64 host the machine info names the process",
          "[process_detail][agent]") {
    using namespace yuzu::shared;
    CHECK(windows_arch(kMachineUnknown, kMachineArm64, kMachineArm64) == ProcArch::arm64);
    CHECK(windows_arch(kMachineUnknown, kMachineArm64, kMachineAmd64) == ProcArch::x64);
    CHECK(windows_arch(kMachineUnknown, kMachineArm64, 0) == ProcArch::unknown);
    CHECK(windows_arch(kMachineUnknown, kMachineArm64, 0x1234) == ProcArch::unknown);
}

TEST_CASE("windows_arch: a WoW64 process keeps its own machine on an ARM64 host",
          "[process_detail][agent]") {
    using namespace yuzu::shared;
    CHECK(windows_arch(kMachineI386, kMachineArm64, kMachineArm64) == ProcArch::x86);
    CHECK(windows_arch(kMachineArmNt, kMachineArm64, kMachineArm64) == ProcArch::arm);
    CHECK(windows_arch(kMachineArmNt, kMachineArm64, 0) == ProcArch::arm);
}

TEST_CASE("settle: the architecture of a native process on an ARM64 host",
          "[process_detail][agent]") {
    auto facts = good_facts();
    facts.native_machine = yuzu::shared::kMachineArm64;
    CHECK(got(settle(facts).row.arch) == ProcArch::unknown);
    facts.machine_info = yuzu::shared::kMachineArm64;
    CHECK(got(settle(facts).row.arch) == ProcArch::arm64);
    facts.machine_info = yuzu::shared::kMachineAmd64;
    CHECK(got(settle(facts).row.arch) == ProcArch::x64);
}

TEST_CASE("settle: integrity RIDs pass through and elevated false is a value",
          "[process_detail][agent]") {
    for (const std::uint32_t rid : {0x2000u, 0x3000u, 0x4000u}) {
        auto facts = good_facts();
        facts.integrity_rid = rid;
        facts.elevated = rid != 0x2000u;
        const auto s = settle(facts);
        CHECK(got(s.row.integrity_rid) == rid);
        CHECK(got(s.row.elevated) == (rid != 0x2000u));
    }
}

TEST_CASE("settle: a create time of 0 leaves the start fields and handle facts unreadable",
          "[process_detail][agent]") {
    SysProcRow e = entry();
    e.create_time_100ns = 0;
    const auto facts = good_facts();
    ProcessDetail row;
    ProcAccessTally tally;
    yuzu::shared::settle_windows_row(e, &facts, row, tally);
    CHECK(cause(row.start_token) == FieldCause::unreadable);
    CHECK(cause(row.start_unix_ms) == FieldCause::unreadable);
    CHECK(handle_fields_are(row, FieldCause::unreadable));
}

TEST_CASE("settle: FILETIME becomes Unix milliseconds", "[process_detail][agent]") {
    CHECK(got(settle(good_facts()).row.start_unix_ms) == 12'345);
    CHECK(got(yuzu::shared::filetime_to_unix_ms(kEpoch)) == 0);
    CHECK(cause(yuzu::shared::filetime_to_unix_ms(kEpoch - 1)) == FieldCause::unreadable);
}

TEST_CASE("settle: state, terminal and uids are unsupported on a Windows row",
          "[process_detail][agent]") {
    const auto s = settle(good_facts());
    CHECK(cause(s.row.state) == FieldCause::unsupported);
    CHECK(cause(s.row.controlling_tty) == FieldCause::unsupported);
    CHECK(cause(s.row.real_uid) == FieldCause::unsupported);
    CHECK(cause(s.row.effective_uid) == FieldCause::unsupported);
}

TEST_CASE("format_sid: the exact string of a SID", "[process_detail][agent]") {
    using yuzu::shared::format_sid;
    CHECK(format_sid(sid_bytes(5, {18})) == "S-1-5-18");
    CHECK(format_sid(sid_bytes(5, {21, 1111111111, 2222222222u, 3333333333u, 1001})) ==
          "S-1-5-21-1111111111-2222222222-3333333333-1001");
    CHECK(format_sid(sid_bytes(16, {12288})) == "S-1-16-12288");
    CHECK(format_sid(sid_bytes(5, {4294967295u})) == "S-1-5-4294967295");
    CHECK(format_sid(sid_bytes(5, {})) == "S-1-5");
}

TEST_CASE("format_sid: an authority of 2^32 or more is written in hex", "[process_detail][agent]") {
    using yuzu::shared::format_sid;
    CHECK(format_sid(sid_bytes(std::uint64_t{1} << 32, {1})) == "S-1-0x000100000000-1");
    const auto longest = sid_bytes(0xFFFF'FFFF'FFFF,
                                   std::vector<std::uint32_t>(15, 4294967295u));
    CHECK(longest.size() == yuzu::shared::kMaxSidBytes);
    const auto text = format_sid(longest);
    REQUIRE(text.has_value());
    CHECK(text->size() == 183);
    CHECK(text->starts_with("S-1-0xffffffffffff-4294967295-"));
}

TEST_CASE("format_sid: bytes that are not exactly one SID are refused", "[process_detail][agent]") {
    using yuzu::shared::format_sid;
    const auto good = sid_bytes(5, {21, 1});
    CHECK_FALSE(format_sid({}).has_value());
    CHECK_FALSE(format_sid(std::span{good}.first(7)).has_value());
    for (const unsigned char revision : {0, 2}) {
        auto bad = good;
        bad[0] = revision;
        CHECK_FALSE(format_sid(bad).has_value());
    }
    CHECK_FALSE(format_sid(sid_bytes(5, std::vector<std::uint32_t>(16, 1))).has_value());
    CHECK_FALSE(format_sid(std::span{good}.first(good.size() - 1)).has_value());
    auto over = good;
    over.push_back(0);
    CHECK_FALSE(format_sid(over).has_value());
    auto miscounted = sid_bytes(5, {1, 2, 3});
    miscounted[1] = 2;
    CHECK_FALSE(format_sid(miscounted).has_value());
}

TEST_CASE("windows list: each row keeps its own owner or cause, and refusals are summed",
          "[process_detail][agent]") {
    const auto buf = snapshot({{.pid = 10}, {.pid = 11}, {.pid = 12}, {.pid = 13}});
    const auto list = yuzu::shared::assemble_windows_list(walk(buf), never, [](std::uint32_t pid) {
        auto facts = good_facts();
        if (pid == 11)
            set_owner(facts, sid_bytes(5, {21, 1111111111, 2222222222u, 3333333333u, 1001}));
        else if (pid == 12)
            facts.token_err = 5;
        else if (pid == 13)
            facts.owner_err = 5;
        return facts;
    });
    REQUIRE(list.rows.size() == 4);
    CHECK(got(list.rows[0].owner_sid) == "S-1-5-18");
    CHECK(got(list.rows[1].owner_sid) == "S-1-5-21-1111111111-2222222222-3333333333-1001");
    CHECK(cause(list.rows[2].owner_sid) == FieldCause::permission_denied);
    CHECK(cause(list.rows[3].owner_sid) == FieldCause::permission_denied);
    CHECK(list.refused == 2);
}
