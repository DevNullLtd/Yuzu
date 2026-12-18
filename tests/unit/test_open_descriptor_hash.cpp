/**
 * test_open_descriptor_hash.cpp -- yuzu::agent::hash_open_descriptor (open_descriptor_hash.hpp).
 *
 * The injected-body cases run on every OS over a slot of their own (win::detail::new_slot(), never
 * destroyed), so the case that blocks a body opens its gate with a ScopeExit and waits for the slot
 * to recover. Ordering comes from promises; anything an abandonable body touches is captured BY
 * VALUE. The cache cases run the real flow and the real cache over an injected source. The cases at
 * the end ask the shipped function about descriptors of THIS process.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock, files and /proc): the deadline on a
 * detached worker is the property under test (a few 200-300 ms waits); the real-descriptor cases
 * need a few 5 KB temp files, a pipe, a socket, a directory and a memfd of this process and one
 * listing of it, which is what an OS leg exists to answer, and no process is spawned: on Windows the
 * holder is this process too, since the reopen takes the same path through a duplicate of any
 * process's handle, and the listing is taken once for the whole binary.
 */

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "guard_win_handle.hpp" // agents/core/src
#include "open_descriptor_reopen_win.hpp" // reopen_descriptor_file (agents/core/src)
#include "win_held_file.hpp"    // hash_held_file_on_worker, HeldHashCache (agents/core/src)
#endif

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/open_descriptor_hash.hpp>
#include <yuzu/agent/open_descriptor_read.hpp>

#include "open_descriptor_hash_seam.hpp"
#include "win_bounded_run.hpp" // new_slot (agents/core/src)
#include "test_helpers.hpp"

#include <sha256.hpp>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <iterator>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <vector>

#if defined(__linux__) || defined(__APPLE__)
#include <yuzu/agent/scoped_fd.hpp>

#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#if defined(__linux__)
#include <sys/mman.h>
#include <sys/vfs.h>
#endif
#if defined(__APPLE__)
#include <sys/mount.h>
#endif

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::DescriptorHashBody;
using yuzu::agent::DescriptorHashRead;
using yuzu::agent::DescriptorHashRequest;
using yuzu::agent::descriptor_hash_deadline;
using yuzu::agent::descriptor_hash_field;
using yuzu::agent::hash_open_descriptor_for_test;
using yuzu::agent::hash_pinned_source_for_test;
using yuzu::agent::SingleFlightSlot;
using yuzu::shared::DescriptorHashOutcome;
namespace sh = yuzu::shared;

// The numbers ADR-3008 states for this call. A change to one is a change to that document, and it
// fails here until the code and the document agree.
static_assert(yuzu::agent::kDescriptorHashByteCeiling == std::uint64_t{512} * 1024 * 1024);
static_assert(yuzu::agent::kDescriptorHashBaseDeadline == 2000ms);
static_assert(yuzu::agent::kDescriptorHashFloorBytesPerSecond == std::uint64_t{4} * 1024 * 1024);
static_assert(yuzu::agent::kDescriptorHashDeadlineCeiling == 130000ms);

namespace {

SingleFlightSlot& fresh_slot() {
    return yuzu::agent::win::detail::new_slot();
}

DescriptorHashRead completed_with(DescriptorHashOutcome outcome) {
    DescriptorHashRead out;
    out.outcome = outcome;
    return out;
}

bool slot_recovered(SingleFlightSlot& slot) {
    return yuzu::test::spin_until([&slot] {
        return yuzu::agent::hash_open_descriptor_for_test(
                   slot, [](const DescriptorHashRequest&, auto) { return completed_with(DescriptorHashOutcome::ok); },
                   {}, 5000ms)
                   .status == BoundedStatus::Completed;
    });
}

} // namespace

TEST_CASE("a default DescriptorHashRead is not an answer", "[open_descriptors][bounded_os_call][agent]") {
    const DescriptorHashRead read;
    CHECK(read.status != BoundedStatus::Completed);
    CHECK(read.outcome == DescriptorHashOutcome::failed);
    CHECK(read.hex.empty());
    CHECK_FALSE(read.from_cache);
}

TEST_CASE("the test seam hands back the injected answer as Completed",
          "[open_descriptors][bounded_os_call][agent]") {
    SingleFlightSlot& slot = fresh_slot();
    const auto read = hash_open_descriptor_for_test(
        slot,
        [](const DescriptorHashRequest& request, auto) {
            DescriptorHashRead out = completed_with(DescriptorHashOutcome::ok);
            out.hex = std::string(64, 'a');
            out.bytes = request.pid; // proves the request reaches the body
            return out;
        },
        DescriptorHashRequest{.pid = 7}, 5000ms);
    REQUIRE(read.status == BoundedStatus::Completed);
    CHECK(read.outcome == DescriptorHashOutcome::ok);
    CHECK(read.bytes == 7);
    CHECK(descriptor_hash_field(read) == std::string(64, 'a'));
}

TEST_CASE("a never-returning hash times out, then Abandoned without a body, then recovers",
          "[open_descriptors][bounded_os_call][agent]") {
    SingleFlightSlot& slot = fresh_slot();
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // A failing REQUIRE must not leave a worker wedged on the slot.
    yuzu::test::ScopeExit opener{release};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const DescriptorHashBody stalled = [opened = gate.get_future().share(), entered, calls](
                                           const DescriptorHashRequest&, auto) {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
        return completed_with(DescriptorHashOutcome::ok);
    };

    const auto first = hash_open_descriptor_for_test(slot, stalled, {}, 200ms);
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.outcome == DescriptorHashOutcome::failed); // never "ok, nothing to say"
    CHECK(first.hex.empty());
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    const auto second = hash_open_descriptor_for_test(slot, stalled, {}, 5000ms);
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1); // the second call started no body
    CHECK(descriptor_hash_field(second) == "hash_unavailable:abandoned_call_pending");

    release();
    CHECK(slot_recovered(slot));
}

TEST_CASE("a zero or negative deadline starts no body and a huge one is clamped",
          "[open_descriptors][bounded_os_call][agent]") {
    SingleFlightSlot& slot = fresh_slot();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const DescriptorHashBody counted = [calls](const DescriptorHashRequest&, auto) {
        ++*calls;
        return completed_with(DescriptorHashOutcome::ok);
    };
    CHECK(hash_open_descriptor_for_test(slot, counted, {}, 0ms).status == BoundedStatus::TimedOut);
    CHECK(hash_open_descriptor_for_test(slot, counted, {}, -5ms).status == BoundedStatus::TimedOut);
    CHECK(hash_open_descriptor_for_test(slot, counted, {}, std::chrono::milliseconds::min()).status ==
          BoundedStatus::TimedOut);
    CHECK(calls->load() == 0);

    // The largest deadline is the ceiling: the body is told to stop no later than that, and a healthy
    // call completes (no overflow in the addition to the clock).
    auto stop = std::make_shared<std::chrono::steady_clock::time_point>();
    const auto before = std::chrono::steady_clock::now();
    const auto read = hash_open_descriptor_for_test(
        slot,
        [stop](const DescriptorHashRequest&, std::chrono::steady_clock::time_point stop_at) {
            *stop = stop_at;
            return completed_with(DescriptorHashOutcome::ok);
        },
        {}, std::chrono::milliseconds::max());
    REQUIRE(read.status == BoundedStatus::Completed);
    CHECK(*stop > before);
    CHECK(*stop <= std::chrono::steady_clock::now() + yuzu::agent::kDescriptorHashDeadlineCeiling);
}

TEST_CASE("the request's byte limit is clamped to the ceiling before the body sees it",
          "[open_descriptors][bounded_os_call][agent]") {
    SingleFlightSlot& slot = fresh_slot();
    auto seen = std::make_shared<std::uint64_t>(0);
    const DescriptorHashBody record = [seen](const DescriptorHashRequest& request, auto) {
        *seen = request.max_bytes;
        return completed_with(DescriptorHashOutcome::ok);
    };
    const auto ask = [&](std::uint64_t max_bytes) {
        DescriptorHashRequest request;
        request.max_bytes = max_bytes;
        REQUIRE(hash_open_descriptor_for_test(slot, record, request, 5000ms).status == BoundedStatus::Completed);
        return *seen;
    };
    CHECK(ask(std::numeric_limits<std::uint64_t>::max()) == yuzu::agent::kDescriptorHashByteCeiling);
    CHECK(ask(yuzu::agent::kDescriptorHashByteCeiling + 1) == yuzu::agent::kDescriptorHashByteCeiling);
    CHECK(ask(yuzu::agent::kDescriptorHashByteCeiling) == yuzu::agent::kDescriptorHashByteCeiling);
    CHECK(ask(4096) == 4096);
    CHECK(ask(0) == 0); // a limit of nothing is kept: only an empty file then hashes
}

TEST_CASE("a caller queued behind a running hash is answered inside its own deadline",
          "[open_descriptors][bounded_os_call][agent]") {
    SingleFlightSlot& slot = fresh_slot();
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    yuzu::test::ScopeExit opener{release};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const DescriptorHashBody running = [opened = gate.get_future().share(), entered, calls](
                                           const DescriptorHashRequest&, auto) {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
        return completed_with(DescriptorHashOutcome::ok);
    };
    // The first call is healthy and well inside its own deadline when the second one asks.
    auto first = std::async(std::launch::async,
                            [&] { return hash_open_descriptor_for_test(slot, running, {}, 60s); });
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    const auto begun = std::chrono::steady_clock::now();
    const auto queued = hash_open_descriptor_for_test(slot, running, {}, 300ms);
    const auto waited = std::chrono::steady_clock::now() - begun;
    CHECK(queued.status == BoundedStatus::Busy); // it waited for the slot, then gave up on it
    CHECK(waited >= 250ms);                     // the wait is inside the call and spends its deadline
    CHECK(waited < 30s);                        // never the first call's deadline
    CHECK(calls->load() == 1);

    release();
    CHECK(first.get().status == BoundedStatus::Completed);
}

TEST_CASE("descriptor_hash_field gives a digest only for a completed ok answer",
          "[open_descriptors][bounded_os_call][agent]") {
    const std::string digest(64, 'b');

    // Every status that is not Completed carries the driver's cause, whatever else is set.
    for (const auto status : {BoundedStatus::TimedOut, BoundedStatus::Busy, BoundedStatus::Abandoned,
                              BoundedStatus::Rejected}) {
        DescriptorHashRead read;
        read.status = status;
        read.outcome = DescriptorHashOutcome::ok;
        read.hex = digest;
        const std::string field = descriptor_hash_field(read);
        INFO(static_cast<int>(status));
        CHECK(field == sh::hash_unavailable(yuzu::agent::bounded_cause(status)));
        CHECK(field.find(digest) == std::string::npos);
    }
    DescriptorHashRead timed;
    timed.status = BoundedStatus::TimedOut;
    CHECK(descriptor_hash_field(timed) == "hash_unavailable:deadline_exceeded");
    timed.status = BoundedStatus::Busy;
    CHECK(descriptor_hash_field(timed) == "hash_unavailable:call_in_progress");

    DescriptorHashRead ok;
    ok.status = BoundedStatus::Completed;
    ok.outcome = DescriptorHashOutcome::ok;
    ok.hex = digest;
    CHECK(descriptor_hash_field(ok) == digest);
    ok.hex.clear(); // an ok answer without a digest is not an answer
    CHECK(descriptor_hash_field(ok) == "hash_unavailable:failed");

    // Every refusal carries its own token, and a digest set beside one is never shown.
    for (int i = 0; i <= static_cast<int>(DescriptorHashOutcome::failed); ++i) {
        const auto outcome = static_cast<DescriptorHashOutcome>(i);
        if (outcome == DescriptorHashOutcome::ok)
            continue;
        DescriptorHashRead refused;
        refused.status = BoundedStatus::Completed;
        refused.outcome = outcome;
        refused.hex = digest;
        INFO(sh::descriptor_hash_cause(outcome));
        CHECK(descriptor_hash_field(refused) ==
              "hash_unavailable:" + std::string{sh::descriptor_hash_cause(outcome)});
    }
}

TEST_CASE("descriptor_hash_deadline is the base plus the bytes at the floor rate, at most the ceiling",
          "[open_descriptors][bounded_os_call][agent]") {
    constexpr std::uint64_t kMiB = 1024 * 1024;
    CHECK(descriptor_hash_deadline(0) == 2000ms);
    CHECK(descriptor_hash_deadline(1) == 2001ms); // rounded up, never truncated to the base
    CHECK(descriptor_hash_deadline(4 * kMiB) == 3000ms);
    CHECK(descriptor_hash_deadline(4 * kMiB + 1) == 3001ms);
    CHECK(descriptor_hash_deadline(64 * kMiB) == 18000ms);
    CHECK(descriptor_hash_deadline(yuzu::agent::kDescriptorHashByteCeiling) == 130000ms);
    CHECK(descriptor_hash_deadline(yuzu::agent::kDescriptorHashByteCeiling + 1) == 130000ms);
    CHECK(descriptor_hash_deadline(std::numeric_limits<std::uint64_t>::max()) == 130000ms);

    // Never shorter for a larger file, and never past the ceiling.
    std::chrono::milliseconds last{0};
    for (std::uint64_t size = 0; size <= yuzu::agent::kDescriptorHashByteCeiling + kMiB; size += kMiB / 2 + 1) {
        const auto deadline = descriptor_hash_deadline(size);
        CHECK(deadline >= last);
        CHECK(deadline <= yuzu::agent::kDescriptorHashDeadlineCeiling);
        last = deadline;
    }
}

// ── the digest cache, over the real flow with an injected source ────────────

namespace {

constexpr std::uint64_t kStartStamp = 4242;

/// One file the injected source describes, shared by the closures the worker owns.
struct FakeFile {
    sh::PosixFileFacts facts{.mode = 0100644, .dev = 3, .ino = 9, .size = 100, .mtime_s = 900, .mtime_ns = 7,
                             .ctime_s = 900, .ctime_ns = 5};
    sh::PosixFileFacts after = facts;
    bool trusted = true;
    int open_err = 0;
    std::uint64_t left = 100;
    std::atomic<int> opens{0};
    std::atomic<int> reads{0};

    sh::DescriptorHashSource source(std::shared_ptr<FakeFile> self) {
        return {.start_token = [] { return sh::DescriptorHashSource::Token{.token = kStartStamp}; },
                .pin =
                    [self](std::uint64_t) {
                        return sh::DescriptorHashSource::Pin{
                            .facts = self->facts, .name = "/data/file", .fs_trusted = self->trusted};
                    },
                .wall_seconds = [] { return std::int64_t{1'000'000}; },
                .open_data =
                    [self] {
                        ++self->opens;
                        self->left = self->facts.size;
                        return sh::DescriptorHashSource::Data{.err = self->open_err, .facts = self->facts};
                    },
                .read =
                    [self](std::span<unsigned char> buf) -> std::ptrdiff_t {
                    ++self->reads;
                    const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(self->left, buf.size()));
                    std::memset(buf.data(), 0, n);
                    self->left -= n;
                    return static_cast<std::ptrdiff_t>(n);
                },
                .restat = [self] { return self->after; }};
    }
};

/// Core's one cache is process-wide: each case asks under a token no other case uses.
std::uint64_t fresh_token() {
    static std::atomic<std::uint64_t> next{1000};
    return next++;
}

struct Asker {
    std::shared_ptr<FakeFile> file = std::make_shared<FakeFile>();
    SingleFlightSlot& slot = fresh_slot();
    DescriptorHashRead ask(std::uint64_t token, std::uint64_t max_bytes = 1 << 20) {
        DescriptorHashRequest request;
        request.start_token = kStartStamp;
        request.descriptor = 5;
        request.max_bytes = max_bytes;
        request.action_token = token;
        const auto read = hash_pinned_source_for_test(slot, file->source(file), request, 5000ms);
        REQUIRE(read.status == BoundedStatus::Completed);
        return read;
    }
};

} // namespace

TEST_CASE("cache: the same token and identity answers from the cache with no read",
          "[open_descriptors][bounded_os_call][agent]") {
    Asker a;
    const auto token = fresh_token();
    const auto first = a.ask(token);
    REQUIRE(first.outcome == DescriptorHashOutcome::ok);
    CHECK_FALSE(first.from_cache);
    CHECK(first.bytes == 100);
    CHECK(first.hex.size() == 64);
    CHECK(first.identity.size == 100);
    const int reads = a.file->reads;

    const auto second = a.ask(token);
    CHECK(second.outcome == DescriptorHashOutcome::ok);
    CHECK(second.from_cache);
    CHECK(second.hex == first.hex);
    CHECK(second.bytes == 0);
    CHECK(a.file->reads == reads); // no read
    CHECK(a.file->opens == 2);     // the data open is made every time

    // The file's identity moved (a write): the old digest is not its digest.
    a.file->facts.ctime_ns += 1;
    a.file->after = a.file->facts;
    const auto rewritten = a.ask(token);
    CHECK_FALSE(rewritten.from_cache);
    CHECK(a.file->reads > reads);
}

TEST_CASE("cache: another action's token empties it and token 0 neither reads nor writes it",
          "[open_descriptors][bounded_os_call][agent]") {
    Asker a;
    const auto token = fresh_token();
    REQUIRE(a.ask(token).outcome == DescriptorHashOutcome::ok);

    const int before_zero = a.file->reads;
    const auto bypass = a.ask(0);
    CHECK(bypass.outcome == DescriptorHashOutcome::ok);
    CHECK_FALSE(bypass.from_cache);
    CHECK(a.file->reads > before_zero);
    CHECK(a.ask(token).from_cache); // token 0 emptied nothing

    const auto other = fresh_token();
    CHECK_FALSE(a.ask(other).from_cache); // a new action re-reads
    CHECK_FALSE(a.ask(token).from_cache); // and the first action's digest is gone
}

TEST_CASE("cache: only ok is stored", "[open_descriptors][bounded_os_call][agent]") {
    Asker a;
    const auto token = fresh_token();

    a.file->after.ctime_ns += 1; // written during the read
    CHECK(a.ask(token).outcome == DescriptorHashOutcome::changed);
    a.file->after = a.file->facts;

    a.file->trusted = false;
    CHECK(a.ask(token).outcome == DescriptorHashOutcome::unverifiable_filesystem);
    a.file->trusted = true;

    CHECK(a.ask(token, 99).outcome == DescriptorHashOutcome::too_large);

    // None of them left a digest: the next healthy call reads.
    const int reads = a.file->reads;
    const auto healthy = a.ask(token);
    CHECK(healthy.outcome == DescriptorHashOutcome::ok);
    CHECK_FALSE(healthy.from_cache);
    CHECK(a.file->reads > reads);
}

TEST_CASE("cache: a hit never skips the limit or a failed open of this request",
          "[open_descriptors][bounded_os_call][agent]") {
    Asker a;
    const auto token = fresh_token();
    REQUIRE(a.ask(token, 1 << 20).outcome == DescriptorHashOutcome::ok); // cached under a large limit

    const auto smaller = a.ask(token, 99);
    CHECK(smaller.outcome == DescriptorHashOutcome::too_large);
    CHECK_FALSE(smaller.from_cache);
    CHECK(smaller.hex.empty());

    a.file->open_err = EACCES;
    const auto denied = a.ask(token);
    CHECK(denied.outcome == DescriptorHashOutcome::permission_denied);
    CHECK(denied.error == EACCES);
    CHECK(denied.hex.empty());
    a.file->open_err = ENOENT;
    CHECK(a.ask(token).outcome == DescriptorHashOutcome::path_unavailable);
    a.file->open_err = 0;
    CHECK(a.ask(token).from_cache); // the entry was never dropped by a refusal
}

TEST_CASE("cache: a descriptor number that names another file misses",
          "[open_descriptors][bounded_os_call][agent]") {
    Asker a;
    const auto token = fresh_token();
    REQUIRE(a.ask(token).outcome == DescriptorHashOutcome::ok);

    a.file->facts.ino = 10; // the same descriptor, another file of the same size and times
    a.file->after = a.file->facts;
    const int reads = a.file->reads;
    const auto reused = a.ask(token);
    CHECK(reused.outcome == DescriptorHashOutcome::ok);
    CHECK_FALSE(reused.from_cache);
    CHECK(a.file->reads > reads);
}

// ── one real descriptor or handle of this process, through the OS leg ───────

namespace {

/// Bytes a file is made of: distinct per `salt`, so two files of one size hash differently.
std::vector<unsigned char> patterned(std::size_t size, unsigned char salt = 0) {
    std::vector<unsigned char> bytes(size);
    for (std::size_t i = 0; i < size; ++i)
        bytes[i] = static_cast<unsigned char>(i * 7 + 3 + salt);
    return bytes;
}

std::string as_string(const std::vector<unsigned char>& bytes) {
    return std::string{reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

std::string read_back(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

std::string digest_of(const std::vector<unsigned char>& bytes) {
    sh::Sha256 h;
    h.update(bytes.data(), bytes.size());
    return h.hex_digest();
}

} // namespace

#if defined(__linux__) || defined(__APPLE__)

namespace {

/// What a listing of this process says of a descriptor: the process's start stamp and the object's id.
struct Listed {
    std::uint64_t start_token = 0;
    std::uint64_t object_id = 0;
    bool found = false;
};

Listed list_own_descriptor(std::uint64_t descriptor) {
    Listed out;
    const auto read = yuzu::agent::read_open_descriptors(static_cast<std::uint32_t>(::getpid()), 20s);
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.processes.size() == 1);
    out.start_token = read.list.processes[0].start_token;
    for (const auto& row : read.list.processes[0].rows) {
        if (row.number == descriptor) {
            out.object_id = row.object_id;
            out.found = true;
        }
    }
    return out;
}

DescriptorHashRequest request_for(std::uint64_t descriptor, const Listed& listed, std::uint64_t action_token = 0) {
    DescriptorHashRequest request;
    request.pid = static_cast<std::uint32_t>(::getpid());
    request.start_token = listed.start_token;
    request.descriptor = descriptor;
    request.expected_object_id = listed.object_id;
    request.action_token = action_token;
    return request;
}

/// A file of known bytes, opened read-only and owned here.
struct HeldFile {
    yuzu::test::TempDbFile file{"yuzu_test_descriptor_hash_"};
    std::vector<unsigned char> bytes = patterned(5000);
    yuzu::agent::ScopedFd fd;
    HeldFile() {
        {
            std::ofstream out(file.path, std::ios::binary);
            out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        }
        fd.reset(::open(file.path.c_str(), O_RDONLY | O_CLOEXEC));
        REQUIRE(fd.valid());
    }
    [[nodiscard]] std::string digest() const { return digest_of(bytes); }
    [[nodiscard]] std::uint64_t number() const { return static_cast<std::uint64_t>(fd.get()); }
};

} // namespace

TEST_CASE("a file this process holds is hashed through a new open and its position is untouched",
          "[open_descriptors][bounded_os_call][agent]") {
    HeldFile held;
    REQUIRE(::lseek(held.fd.get(), 1234, SEEK_SET) == 1234);
    const Listed listed = list_own_descriptor(held.number());
    REQUIRE(listed.found);
    const auto token = fresh_token();

    const auto hashed = yuzu::agent::hash_open_descriptor(request_for(held.number(), listed, token), 20s);
    REQUIRE(hashed.status == BoundedStatus::Completed);
    const bool trusted = sh::posix_fs_trusted(held.fd.get());
    INFO("the file's filesystem is " << (trusted ? "trusted: the digest is asserted" : "not trusted: the refusal is asserted"));
    if (!trusted) {
        CHECK(hashed.outcome == DescriptorHashOutcome::unverifiable_filesystem);
        CHECK(hashed.hex.empty());
    } else if (hashed.outcome != DescriptorHashOutcome::changed) { // a whole-second filesystem reads a fresh file as changed
        CHECK(hashed.outcome == DescriptorHashOutcome::ok);
        CHECK(hashed.hex == held.digest());
        CHECK(hashed.bytes == held.bytes.size());
        CHECK(hashed.identity.size == held.bytes.size());
        CHECK(hashed.identity.id == listed.object_id);
        const auto again = yuzu::agent::hash_open_descriptor(request_for(held.number(), listed, token), 20s);
        CHECK(again.from_cache);
        CHECK(again.hex == hashed.hex);
    }
    CHECK(::lseek(held.fd.get(), 0, SEEK_CUR) == 1234); // the holder's file position was not moved
    CHECK(read_back(held.file.path) == as_string(held.bytes)); // and nothing was written to the file
}

TEST_CASE("a file over the request's limit is too_large and none of it is read",
          "[open_descriptors][bounded_os_call][agent]") {
    HeldFile held;
    const Listed listed = list_own_descriptor(held.number());
    REQUIRE(listed.found);
    auto request = request_for(held.number(), listed);
    request.max_bytes = held.bytes.size() - 1;
    const auto hashed = yuzu::agent::hash_open_descriptor(request, 20s);
    REQUIRE(hashed.status == BoundedStatus::Completed);
    const bool trusted = sh::posix_fs_trusted(held.fd.get());
    INFO("the file's filesystem is " << (trusted ? "trusted: the limit is asserted" : "not trusted: the refusal is asserted"));
    CHECK(hashed.outcome == (trusted ? DescriptorHashOutcome::too_large : DescriptorHashOutcome::unverifiable_filesystem));
    CHECK(hashed.bytes == 0);
    CHECK(hashed.hex.empty());
}

TEST_CASE("a pipe and a directory are refused and never read", "[open_descriptors][bounded_os_call][agent]") {
    int ends[2];
    REQUIRE(::pipe(ends) == 0);
    yuzu::agent::ScopedFd read_end{ends[0]};
    yuzu::agent::ScopedFd write_end{ends[1]};
    REQUIRE(::fcntl(read_end.get(), F_SETFD, FD_CLOEXEC) == 0);
    REQUIRE(::fcntl(write_end.get(), F_SETFD, FD_CLOEXEC) == 0);
    yuzu::agent::ScopedFd directory{::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
    REQUIRE(directory.valid());

    const auto asked = [](int fd) {
        const Listed listed = list_own_descriptor(static_cast<std::uint64_t>(fd));
        REQUIRE(listed.found);
        return yuzu::agent::hash_open_descriptor(request_for(static_cast<std::uint64_t>(fd), listed), 20s);
    };
    const auto pipe_answer = asked(read_end.get());
    CHECK(pipe_answer.outcome == DescriptorHashOutcome::not_regular);
    CHECK(pipe_answer.hex.empty());
    CHECK(asked(directory.get()).outcome == DescriptorHashOutcome::not_regular);
}

TEST_CASE("a socket is refused and never read", "[open_descriptors][bounded_os_call][agent]") {
    int ends[2];
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
    yuzu::agent::ScopedFd first{ends[0]};
    yuzu::agent::ScopedFd second{ends[1]};
    REQUIRE(::fcntl(first.get(), F_SETFD, FD_CLOEXEC) == 0);
    REQUIRE(::fcntl(second.get(), F_SETFD, FD_CLOEXEC) == 0);
    REQUIRE(::write(second.get(), "x", 1) == 1); // a byte waits for the reader: it must still be there
    const Listed listed = list_own_descriptor(static_cast<std::uint64_t>(first.get()));
    REQUIRE(listed.found);
    const auto answer =
        yuzu::agent::hash_open_descriptor(request_for(static_cast<std::uint64_t>(first.get()), listed), 20s);
    CHECK(answer.outcome == DescriptorHashOutcome::not_regular);
    CHECK(answer.hex.empty());
    char waiting = 0;
    CHECK(::recv(first.get(), &waiting, 1, MSG_DONTWAIT) == 1);
    CHECK(waiting == 'x');
}

#if defined(__linux__)
TEST_CASE("a memfd is refused and never read", "[open_descriptors][bounded_os_call][agent]") {
    yuzu::agent::ScopedFd memory{static_cast<int>(::memfd_create("yuzu_test_hash", MFD_CLOEXEC))};
    REQUIRE(memory.valid());
    REQUIRE(::write(memory.get(), "abc", 3) == 3);
    const Listed listed = list_own_descriptor(static_cast<std::uint64_t>(memory.get()));
    REQUIRE(listed.found);
    const auto anonymous =
        yuzu::agent::hash_open_descriptor(request_for(static_cast<std::uint64_t>(memory.get()), listed), 20s);
    CHECK(anonymous.outcome == DescriptorHashOutcome::memfd);
    CHECK(anonymous.hex.empty());
}
#endif

TEST_CASE("a descriptor number that was closed or names another file is refused",
          "[open_descriptors][bounded_os_call][agent]") {
    HeldFile first;
    HeldFile second;
    const Listed listed = list_own_descriptor(first.number());
    REQUIRE(listed.found);

    REQUIRE(::dup2(second.fd.get(), first.fd.get()) == first.fd.get()); // the same number, another file
    const auto reused = yuzu::agent::hash_open_descriptor(request_for(first.number(), listed), 20s);
    CHECK(reused.outcome == DescriptorHashOutcome::descriptor_reused);
    CHECK(reused.hex.empty());

    const std::uint64_t number = first.number();
    first.fd.reset(); // closed
    const auto closed = yuzu::agent::hash_open_descriptor(request_for(number, listed), 20s);
    CHECK(closed.outcome == DescriptorHashOutcome::descriptor_closed);
}

TEST_CASE("a process that is another one now, or gone, answers by its own cause",
          "[open_descriptors][bounded_os_call][agent]") {
    HeldFile held;
    Listed listed = list_own_descriptor(held.number());
    REQUIRE(listed.found);
    listed.start_token += 1; // a different process of the same pid
    CHECK(yuzu::agent::hash_open_descriptor(request_for(held.number(), listed), 20s).outcome ==
          DescriptorHashOutcome::pid_reused);

    DescriptorHashRequest gone = request_for(held.number(), listed);
    gone.pid = 0x3FFFFFFF; // above any pid_max (Linux) and every pid in use
    const auto missing = yuzu::agent::hash_open_descriptor(gone, 20s);
    CHECK((missing.outcome == DescriptorHashOutcome::exited || missing.outcome == DescriptorHashOutcome::exited_or_hidden));
}

#if defined(__linux__)
TEST_CASE("another account's process is permission_denied, never a digest",
          "[open_descriptors][bounded_os_call][agent]") {
    if (::geteuid() == 0)
        SKIP("run as root: no process of another account is refused");
    struct stat init{};
    if (::stat("/proc/1", &init) != 0 || init.st_uid == ::geteuid())
        SKIP("pid 1 belongs to this account: nothing of it is refused");
    const auto read = yuzu::agent::read_open_descriptors(1u, 20s);
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.processes.size() == 1);
    DescriptorHashRequest request;
    request.pid = 1;
    request.start_token = read.list.processes[0].start_token;
    request.descriptor = 0;
    if (request.start_token == 0)
        SKIP("the start stamp of pid 1 is not readable here");
    const auto hashed = yuzu::agent::hash_open_descriptor(request, 20s);
    CHECK(hashed.outcome == DescriptorHashOutcome::permission_denied);
    CHECK(hashed.hex.empty());
}
#endif // __linux__

#if defined(__APPLE__)

TEST_CASE("another account's process is permission_denied, never a digest (macOS)",
          "[open_descriptors][bounded_os_call][agent]") {
    if (::geteuid() == 0)
        SKIP("run as root: no process of another account is refused");
    DescriptorHashRequest request;
    request.pid = 1; // launchd: not this account's
    request.start_token = 1;
    const auto hashed = yuzu::agent::hash_open_descriptor(request, 20s);
    CHECK(hashed.outcome == DescriptorHashOutcome::permission_denied);
    CHECK(hashed.hex.empty());
}

TEST_CASE("a descriptor on a fork of a file is refused as another stream", "[open_descriptors][bounded_os_call][agent]") {
    HeldFile held;
    const std::string fork_path = held.file.path.string() + "/..namedfork/rsrc";
    yuzu::agent::ScopedFd fork{::open(fork_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600)};
    REQUIRE(fork.valid());
    REQUIRE(::write(fork.get(), "forkbytes", 9) == 9);
    const Listed listed = list_own_descriptor(static_cast<std::uint64_t>(fork.get()));
    REQUIRE(listed.found);
    const auto hashed =
        yuzu::agent::hash_open_descriptor(request_for(static_cast<std::uint64_t>(fork.get()), listed), 20s);
    CHECK(hashed.outcome == DescriptorHashOutcome::named_stream);
    CHECK(hashed.hex.empty());
}

TEST_CASE("a file whose name is gone or names another file is never hashed", "[open_descriptors][bounded_os_call][agent]") {
    HeldFile held;
    const Listed listed = list_own_descriptor(held.number());
    REQUIRE(listed.found);
    REQUIRE(::unlink(held.file.path.c_str()) == 0);
    const auto unlinked = yuzu::agent::hash_open_descriptor(request_for(held.number(), listed), 20s);
    CHECK(unlinked.outcome == DescriptorHashOutcome::path_unavailable);
    CHECK(unlinked.hex.empty());

    {
        std::ofstream other(held.file.path, std::ios::binary); // another file now has the name
        other << "another file";
    }
    const auto swapped = yuzu::agent::hash_open_descriptor(request_for(held.number(), listed), 20s);
    CHECK(swapped.outcome == DescriptorHashOutcome::changed);
    CHECK(swapped.hex.empty());
}

TEST_CASE("a dataless guard that did not engage answers failed before anything is asked",
          "[open_descriptors][bounded_os_call][agent]") {
    HeldFile held;
    const Listed listed = list_own_descriptor(held.number());
    REQUIRE(listed.found);
    yuzu::test::ScopeExit reset{[] { yuzu::agent::detail::set_descriptor_hash_dataless_guard_failure_for_test(false); }};
    yuzu::agent::detail::set_descriptor_hash_dataless_guard_failure_for_test(true);
    const auto refused = yuzu::agent::hash_open_descriptor(request_for(held.number(), listed, fresh_token()), 20s);
    CHECK(refused.outcome == DescriptorHashOutcome::failed);
    CHECK(refused.bytes == 0);
    CHECK(refused.hex.empty());
    yuzu::agent::detail::set_descriptor_hash_dataless_guard_failure_for_test(false);
    const auto allowed = yuzu::agent::hash_open_descriptor(request_for(held.number(), listed, fresh_token()), 20s);
    CHECK(allowed.outcome != DescriptorHashOutcome::failed);
}

#endif // __APPLE__

#endif // __linux__ || __APPLE__

// ── one real handle of this process, through the Windows leg ────────────────

#ifdef _WIN32

namespace {

using WinHandle = yuzu::agent::detail::ScopedWinHandle<&yuzu::agent::detail::close_handle_>;

constexpr DWORD kShareAll = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

std::uint64_t value_of(const WinHandle& handle) {
    return static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(handle.get()));
}

/// This process's start stamp as a listing gives it. It is the same for every case, so one listing serves the binary.
std::uint64_t own_start_token() {
    static const std::uint64_t token = [] {
        const auto read =
            yuzu::agent::read_open_descriptors(static_cast<std::uint32_t>(::GetCurrentProcessId()), 20s);
        REQUIRE(read.status == BoundedStatus::Completed);
        REQUIRE(read.list.processes.size() == 1);
        return read.list.processes[0].start_token;
    }();
    return token;
}

/// The handle's value in this process, the process's stamp and the action's token. The listing of a Windows handle
/// carries no file id, so none is expected.
DescriptorHashRequest handle_request(const WinHandle& handle, std::uint64_t action_token = 0) {
    DescriptorHashRequest request;
    request.pid = static_cast<std::uint32_t>(::GetCurrentProcessId());
    request.start_token = own_start_token();
    request.descriptor = value_of(handle);
    request.action_token = action_token;
    return request;
}

WinHandle open_for_read(const std::filesystem::path& path, DWORD share) {
    return WinHandle{::CreateFileW(path.c_str(), GENERIC_READ, share, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                                   nullptr)};
}

/// Whether the leg believes the stamp of the volume `handle` is on: it refuses every other volume.
bool volume_trusted(const WinHandle& handle) {
    wchar_t name[MAX_PATH + 1] = {};
    REQUIRE(::GetVolumeInformationByHandleW(handle.get(), nullptr, 0, nullptr, nullptr, nullptr, name,
                                            static_cast<DWORD>(std::size(name))));
    std::string narrow;
    for (const wchar_t* c = name; *c != L'\0'; ++c)
        narrow.push_back(*c < 0x80 ? static_cast<char>(*c) : '?');
    return sh::stamp_trusted_windows_volume(narrow);
}

/// A file of known bytes on the temp volume, written and closed: a case opens it as it needs.
struct WinFile {
    yuzu::test::TempDbFile file{"yuzu_test_descriptor_hash_"};
    std::vector<unsigned char> bytes;
    explicit WinFile(unsigned char salt = 0) : bytes(patterned(5000, salt)) {
        std::ofstream out(file.path, std::ios::binary);
        REQUIRE(out);
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        out.close();
        REQUIRE(!out.fail());
    }
    [[nodiscard]] std::string digest() const { return digest_of(bytes); }
};

} // namespace

TEST_CASE("a file this process holds is hashed through an attribute-only reopen and its position and bytes are untouched",
          "[open_descriptors][bounded_os_call][agent]") {
    WinFile file;
    const WinHandle holder = open_for_read(file.file.path, kShareAll);
    REQUIRE(holder);
    LARGE_INTEGER to{};
    to.QuadPart = 1234;
    REQUIRE(::SetFilePointerEx(holder.get(), to, nullptr, FILE_BEGIN));
    const auto token = fresh_token();

    const auto hashed = yuzu::agent::hash_open_descriptor(handle_request(holder, token), 20s);
    REQUIRE(hashed.status == BoundedStatus::Completed);
    const bool trusted = volume_trusted(holder);
    INFO("the file's volume is " << (trusted ? "trusted: the digest is asserted" : "not trusted: the refusal is asserted"));
    if (!trusted) {
        CHECK(hashed.outcome == DescriptorHashOutcome::unverifiable_filesystem);
        CHECK(hashed.hex.empty());
    } else {
        CHECK(hashed.outcome == DescriptorHashOutcome::ok);
        CHECK(hashed.hex == file.digest());
        CHECK(hashed.bytes == file.bytes.size());
        CHECK(hashed.identity.size == file.bytes.size());
        CHECK_FALSE(hashed.from_cache);
        const auto again = yuzu::agent::hash_open_descriptor(handle_request(holder, token), 20s);
        CHECK(again.from_cache);
        CHECK(again.hex == hashed.hex);
        CHECK(again.bytes == 0);
    }
    LARGE_INTEGER here{};
    REQUIRE(::SetFilePointerEx(holder.get(), LARGE_INTEGER{}, &here, FILE_CURRENT));
    CHECK(here.QuadPart == 1234); // the holder's file position was not moved
    CHECK(read_back(file.file.path) == as_string(file.bytes)); // and nothing was written to the file
}

TEST_CASE("a file its holder keeps from readers is sharing_violation with its code, and nothing of the call stays open",
          "[open_descriptors][bounded_os_call][agent]") {
    WinFile file;
    WinHandle holder = open_for_read(file.file.path, 0); // shares nothing: no one else may read or write it
    REQUIRE(holder);
    const auto hashed = yuzu::agent::hash_open_descriptor(handle_request(holder), 20s);
    REQUIRE(hashed.status == BoundedStatus::Completed);
    if (!volume_trusted(holder)) {
        CHECK(hashed.outcome == DescriptorHashOutcome::unverifiable_filesystem);
    } else {
        CHECK(hashed.outcome == DescriptorHashOutcome::sharing_violation);
        CHECK(hashed.error == static_cast<int>(ERROR_SHARING_VIOLATION));
    }
    CHECK(hashed.hex.empty());
    CHECK(hashed.bytes == 0);
    holder.reset();
    // Nothing the call opened holds the file once its holder is gone: it can be deleted at once.
    CHECK(::DeleteFileW(file.file.path.c_str()));
}

TEST_CASE("a handle value reused for another file hashes the new file and misses the cache",
          "[open_descriptors][bounded_os_call][agent]") {
    WinFile first(0);
    WinFile second(1); // the same size, other bytes
    const auto token = fresh_token();
    std::uint64_t value = 0;
    {
        const WinHandle holder = open_for_read(first.file.path, kShareAll);
        REQUIRE(holder);
        if (!volume_trusted(holder))
            SKIP("the temp volume's stamp is not trusted: no digest is given on it");
        value = value_of(holder);
        const auto hashed = yuzu::agent::hash_open_descriptor(handle_request(holder, token), 20s);
        REQUIRE(hashed.outcome == DescriptorHashOutcome::ok);
        REQUIRE(hashed.hex == first.digest());
    }
    const WinHandle reused = open_for_read(second.file.path, kShareAll);
    REQUIRE(reused);
    if (value_of(reused) != value)
        SKIP("the OS gave the second file another handle value");
    const auto again = yuzu::agent::hash_open_descriptor(handle_request(reused, token), 20s);
    CHECK(again.outcome == DescriptorHashOutcome::ok);
    CHECK_FALSE(again.from_cache);
    CHECK(again.hex == second.digest());
    CHECK(again.hex != first.digest());
}

TEST_CASE("a limit under a cached file's size is too_large, and a request that fits is answered from the cache",
          "[open_descriptors][bounded_os_call][agent]") {
    WinFile file;
    const WinHandle holder = open_for_read(file.file.path, kShareAll);
    REQUIRE(holder);
    if (!volume_trusted(holder))
        SKIP("the temp volume's stamp is not trusted: no digest is given on it");
    const auto token = fresh_token();
    const auto first = yuzu::agent::hash_open_descriptor(handle_request(holder, token), 20s);
    REQUIRE(first.outcome == DescriptorHashOutcome::ok);

    auto limited = handle_request(holder, token);
    limited.max_bytes = 100;
    const auto refused = yuzu::agent::hash_open_descriptor(limited, 20s);
    CHECK(refused.outcome == DescriptorHashOutcome::too_large);
    CHECK_FALSE(refused.from_cache);
    CHECK(refused.hex.empty());

    const auto fits = yuzu::agent::hash_open_descriptor(handle_request(holder, token), 20s);
    CHECK(fits.outcome == DescriptorHashOutcome::ok);
    CHECK(fits.from_cache);
    CHECK(fits.hex == first.hex);
}

TEST_CASE("after a cache hit, a holder that shares nothing makes the next call sharing_violation, not a hit",
          "[open_descriptors][bounded_os_call][agent]") {
    WinFile file;
    const auto token = fresh_token();
    {
        const WinHandle holder = open_for_read(file.file.path, kShareAll);
        REQUIRE(holder);
        if (!volume_trusted(holder))
            SKIP("the temp volume's stamp is not trusted: no digest is given on it");
        REQUIRE(yuzu::agent::hash_open_descriptor(handle_request(holder, token), 20s).outcome ==
                DescriptorHashOutcome::ok);
        CHECK(yuzu::agent::hash_open_descriptor(handle_request(holder, token), 20s).from_cache);
    }
    const WinHandle closed_to_readers = open_for_read(file.file.path, 0);
    REQUIRE(closed_to_readers);
    const auto refused = yuzu::agent::hash_open_descriptor(handle_request(closed_to_readers, token), 20s);
    CHECK(refused.outcome == DescriptorHashOutcome::sharing_violation);
    CHECK_FALSE(refused.from_cache);
    CHECK(refused.hex.empty());
}

TEST_CASE("an alternate stream of a file is named_stream and stores nothing; the default stream hashes under the same token",
          "[open_descriptors][bounded_os_call][agent]") {
    WinFile file(0);
    const auto stream_a = patterned(5000, 1); // the same size as the default stream and as each other
    const auto stream_b = patterned(5000, 2);
    const auto open_stream = [&file](const wchar_t* name, const std::vector<unsigned char>& data) {
        const std::wstring path = file.file.path.wstring() + name;
        WinHandle stream{::CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, kShareAll, nullptr, OPEN_ALWAYS,
                                       FILE_ATTRIBUTE_NORMAL, nullptr)};
        if (stream) {
            DWORD written = 0;
            REQUIRE(::WriteFile(stream.get(), data.data(), static_cast<DWORD>(data.size()), &written, nullptr));
            REQUIRE(written == data.size());
        }
        return stream;
    };
    const WinHandle held_a = open_stream(L":yuzu_test_a", stream_a);
    const WinHandle held_b = open_stream(L":yuzu_test_b", stream_b);
    if (!held_a || !held_b)
        SKIP("the temp volume holds no alternate data streams");
    const WinHandle holder = open_for_read(file.file.path, kShareAll);
    REQUIRE(holder);
    if (!volume_trusted(holder))
        SKIP("the temp volume's stamp is not trusted: no digest is given on it");

    const auto token = fresh_token();
    const auto on_a = yuzu::agent::hash_open_descriptor(handle_request(held_a, token), 20s);
    const auto on_b = yuzu::agent::hash_open_descriptor(handle_request(held_b, token), 20s);
    CHECK(on_a.outcome == DescriptorHashOutcome::named_stream);
    CHECK(on_b.outcome == DescriptorHashOutcome::named_stream);
    CHECK(on_a.hex.empty());
    CHECK(on_b.hex.empty());
    // Both streams belong to the one file the default stream is of: had either stored a digest under the file's
    // identity, the default stream would read it back.
    const auto plain = yuzu::agent::hash_open_descriptor(handle_request(holder, token), 20s);
    CHECK(plain.outcome == DescriptorHashOutcome::ok);
    CHECK_FALSE(plain.from_cache);
    CHECK(plain.hex == file.digest());
}

TEST_CASE("a delete by the file's owner while the hash holds its data handle succeeds at once and the answer is ok or changed",
          "[open_descriptors][bounded_os_call][agent]") {
    // The shared hash body asks its cache after its data-right open and before its first read: that is the one
    // point at which the file is held open by the call and no byte is read, so the owner deletes it there.
    WinFile file;
    const WinHandle holder = open_for_read(file.file.path, kShareAll);
    REQUIRE(holder);
    if (!volume_trusted(holder))
        SKIP("the temp volume's stamp is not trusted: no digest is given on it");
    bool deleted = false;
    const yuzu::agent::win::detail::HeldHashCache cache{
        .lookup = [&deleted, path = file.file.path](const sh::fs_read::FileStamp&) -> std::optional<std::string> {
            deleted = ::DeleteFileW(path.c_str()) != FALSE;
            return std::nullopt;
        },
        .store = [](const sh::fs_read::FileStamp&, const std::string&) {}};
    const auto stop_at = std::chrono::steady_clock::now() + 30s;
    const auto result =
        yuzu::agent::win::detail::hash_held_file_on_worker(holder.get(), 1 << 20, stop_at, nullptr, &cache);
    CHECK(deleted);
    CHECK((result.outcome == yuzu::agent::win::HandleHashOutcome::ok ||
           result.outcome == yuzu::agent::win::HandleHashOutcome::changed));
    CHECK(std::chrono::steady_clock::now() < stop_at); // never a wait for the owner or the deadline
}

TEST_CASE("a pipe and a directory handle are refused as not_regular and never read",
          "[open_descriptors][bounded_os_call][agent]") {
    HANDLE read_end = nullptr;
    HANDLE write_end = nullptr;
    REQUIRE(::CreatePipe(&read_end, &write_end, nullptr, 0));
    const WinHandle pipe_read{read_end};
    const WinHandle pipe_write{write_end};
    DWORD stored = 0;
    REQUIRE(::WriteFile(pipe_write.get(), "p", 1, &stored, nullptr)); // a byte waits for a reader: it must still be there
    const auto directory_path = std::filesystem::temp_directory_path();
    const WinHandle directory{::CreateFileW(directory_path.c_str(), GENERIC_READ, kShareAll, nullptr, OPEN_EXISTING,
                                            FILE_FLAG_BACKUP_SEMANTICS, nullptr)};
    REQUIRE(directory);

    const auto on_pipe = yuzu::agent::hash_open_descriptor(handle_request(pipe_read), 20s);
    CHECK(on_pipe.outcome == DescriptorHashOutcome::not_regular);
    CHECK(on_pipe.hex.empty());
    CHECK(yuzu::agent::hash_open_descriptor(handle_request(directory), 20s).outcome ==
          DescriptorHashOutcome::not_regular);
    char waiting = 0;
    DWORD got = 0;
    DWORD available = 0;
    REQUIRE(::PeekNamedPipe(pipe_read.get(), &waiting, 1, &got, &available, nullptr));
    CHECK(got == 1);
    CHECK(waiting == 'p');
}

TEST_CASE("a process that is another one of the same pid answers pid_reused", "[open_descriptors][bounded_os_call][agent]") {
    WinFile file;
    const WinHandle holder = open_for_read(file.file.path, kShareAll);
    REQUIRE(holder);
    auto request = handle_request(holder);
    request.start_token += 1;
    const auto hashed = yuzu::agent::hash_open_descriptor(request, 20s);
    CHECK(hashed.outcome == DescriptorHashOutcome::pid_reused);
    CHECK(hashed.hex.empty());
}

#endif // _WIN32

// ── real-host measurement for ADR-3008 D6 ───────────────────────────────────
//
// Run by hand on a lab host, never in the unit suites: `yuzu_agent_tests "[open_descriptor_hash_measure]"` with
// YUZU_TEST_DESCRIPTOR_HASH_DIR naming a directory on the filesystem to measure. It prints one line per hash,
// the worst of each size against the deadline the call gives that size, on Windows the time of the reopen alone,
// and whether two same-size writes a millisecond apart give distinct stamps on that directory's filesystem (the
// fact the trusted-filesystem list rests on). It sleeps and writes up to 512 MiB: that is the measurement. On a
// filesystem whose stamps hold whole seconds only, a file rewritten within the second must read `changed`.

#if defined(__linux__) || defined(__APPLE__) || defined(_WIN32)

namespace {

struct MeasuredHash {
    DescriptorHashOutcome outcome = DescriptorHashOutcome::failed;
    double ms = 0;
};

struct Holding {
    DescriptorHashRequest request;
    std::shared_ptr<void> keep; ///< the descriptor or handle the request names, open until this goes
};

void write_file_of(const std::filesystem::path& path, std::uint64_t bytes) {
    const auto chunk = patterned(1024 * 1024);
    std::ofstream out(path, std::ios::binary);
    REQUIRE(out);
    for (std::uint64_t written = 0; written < bytes; written += chunk.size())
        out.write(reinterpret_cast<const char*>(chunk.data()),
                  static_cast<std::streamsize>(std::min<std::uint64_t>(chunk.size(), bytes - written)));
    out.close();
    REQUIRE(!out.fail());
}

#ifdef _WIN32

Holding hold_open(const std::filesystem::path& path) {
    auto handle = std::make_shared<WinHandle>(open_for_read(path, kShareAll));
    REQUIRE(*handle);
    return {handle_request(*handle), handle};
}

#else

Holding hold_open(const std::filesystem::path& path) {
    auto fd = std::make_shared<yuzu::agent::ScopedFd>(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    REQUIRE(fd->valid());
    const auto number = static_cast<std::uint64_t>(fd->get());
    return {request_for(number, list_own_descriptor(number)), fd};
}

#endif

MeasuredHash time_one(const DescriptorHashRequest& request, std::chrono::milliseconds deadline) {
    const auto start = std::chrono::steady_clock::now();
    const auto read = yuzu::agent::hash_open_descriptor(request, deadline);
    const auto stop = std::chrono::steady_clock::now();
    REQUIRE(read.status == BoundedStatus::Completed);
    return {read.outcome, std::chrono::duration<double, std::milli>(stop - start).count()};
}

void print_summary(const char* what, std::uint64_t mib, std::vector<double> times, double deadline_ms) {
    std::sort(times.begin(), times.end());
    const double worst = times.back();
    std::printf("descriptor_hash_measure %s size_mib=%llu runs=%zu min_ms=%.1f median_ms=%.1f worst_ms=%.1f "
                "deadline_ms=%.0f deadline_over_worst=%.2f\n",
                what, static_cast<unsigned long long>(mib), times.size(), times.front(), times[times.size() / 2],
                worst, deadline_ms, worst > 0 ? deadline_ms / worst : 0.0);
}

/// Two same-size writes a millisecond apart, `rounds` times: how many gave a different stamp the second time,
/// and whether any stamp carried a fractional second. The file is `path`, 16 bytes.
struct StampResolution {
    int distinct = 0;
    int rounds = 0;
    bool whole_seconds_only = true;
};

#ifdef _WIN32

StampResolution measure_stamp_resolution(const std::filesystem::path& path, int rounds) {
    StampResolution out;
    out.rounds = rounds;
    const WinHandle file{::CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, kShareAll, nullptr, CREATE_ALWAYS,
                                       FILE_ATTRIBUTE_NORMAL, nullptr)};
    REQUIRE(file);
    const auto write_at_start = [&file](unsigned char fill) {
        const std::vector<unsigned char> data(16, fill);
        LARGE_INTEGER zero{};
        REQUIRE(::SetFilePointerEx(file.get(), zero, nullptr, FILE_BEGIN));
        DWORD written = 0;
        REQUIRE(::WriteFile(file.get(), data.data(), static_cast<DWORD>(data.size()), &written, nullptr));
        const auto stamp = sh::fs_walk::content_stamp(file.get());
        REQUIRE(stamp.has_value());
        return *stamp;
    };
    for (int i = 0; i < rounds; ++i) {
        const auto first = write_at_start(static_cast<unsigned char>(2 * i + 1));
        std::this_thread::sleep_for(1ms);
        const auto second = write_at_start(static_cast<unsigned char>(2 * i + 2));
        out.distinct += (first.mtime_s != second.mtime_s || first.mtime_ns != second.mtime_ns ||
                         first.ctime_s != second.ctime_s || first.ctime_ns != second.ctime_ns)
                            ? 1
                            : 0;
        out.whole_seconds_only = out.whole_seconds_only && first.mtime_ns == 0 && second.mtime_ns == 0;
    }
    return out;
}

std::string filesystem_name_of(const std::filesystem::path& path) {
    const auto file = open_for_read(path, kShareAll);
    wchar_t name[MAX_PATH + 1] = {};
    if (!file || !::GetVolumeInformationByHandleW(file.get(), nullptr, 0, nullptr, nullptr, nullptr, name,
                                                  static_cast<DWORD>(std::size(name))))
        return "unknown";
    std::string narrow;
    for (const wchar_t* c = name; *c != L'\0'; ++c)
        narrow.push_back(*c < 0x80 ? static_cast<char>(*c) : '?');
    return narrow;
}

#else

StampResolution measure_stamp_resolution(const std::filesystem::path& path, int rounds) {
    StampResolution out;
    out.rounds = rounds;
    yuzu::agent::ScopedFd file{::open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600)};
    REQUIRE(file.valid());
    const auto write_at_start = [&file](unsigned char fill) {
        const std::vector<unsigned char> data(16, fill);
        REQUIRE(::pwrite(file.get(), data.data(), data.size(), 0) == static_cast<ssize_t>(data.size()));
        const auto facts = sh::posix_file_facts(file.get());
        REQUIRE(facts.err == 0);
        return facts;
    };
    for (int i = 0; i < rounds; ++i) {
        const auto first = write_at_start(static_cast<unsigned char>(2 * i + 1));
        std::this_thread::sleep_for(1ms);
        const auto second = write_at_start(static_cast<unsigned char>(2 * i + 2));
        out.distinct += (first.mtime_s != second.mtime_s || first.mtime_ns != second.mtime_ns ||
                         first.ctime_s != second.ctime_s || first.ctime_ns != second.ctime_ns)
                            ? 1
                            : 0;
        out.whole_seconds_only = out.whole_seconds_only && first.mtime_ns == 0 && second.mtime_ns == 0;
    }
    return out;
}

std::string filesystem_name_of(const std::filesystem::path& path) {
    yuzu::agent::ScopedFd file{::open(path.c_str(), O_RDONLY | O_CLOEXEC)};
    if (!file.valid())
        return "unknown";
#if defined(__APPLE__)
    struct statfs fs{};
    return ::fstatfs(file.get(), &fs) == 0 ? std::string{fs.f_fstypename} : "unknown";
#else
    struct statfs fs{};
    if (::fstatfs(file.get(), &fs) != 0)
        return "unknown";
    char magic[32];
    std::snprintf(magic, sizeof magic, "magic=0x%llx", static_cast<unsigned long long>(fs.f_type));
    return magic;
#endif
}

#endif

} // namespace

TEST_CASE("measure: the descriptor hash by file size, and the stamp resolution of a directory",
          "[.][open_descriptor_hash_measure][open_descriptors][agent]") {
    const char* const root = std::getenv("YUZU_TEST_DESCRIPTOR_HASH_DIR");
    if (root == nullptr || *root == '\0')
        SKIP("YUZU_TEST_DESCRIPTOR_HASH_DIR names no directory");
    const auto dir = std::filesystem::path{root} / yuzu::test::unique_temp_path("yuzu_test_descriptor_hash_measure_").filename();
    std::filesystem::create_directories(dir);
    yuzu::test::ScopeExit cleanup{[&dir] {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }};
    std::printf("descriptor_hash_measure dir=%s filesystem=%s\n", dir.string().c_str(), filesystem_name_of(dir).c_str());

    const auto resolution = measure_stamp_resolution(dir / "stamp.bin", 20);
    std::printf("descriptor_hash_measure stamp_resolution distinct=%d of %d whole_seconds_only=%d\n",
                resolution.distinct, resolution.rounds, resolution.whole_seconds_only ? 1 : 0);
    {
        // A file rewritten within the second is `changed` on a filesystem that keeps whole seconds, and any
        // answer but a digest of the old bytes elsewhere: this is the fact the whole-second rule rests on.
        const auto held = hold_open(dir / "stamp.bin");
        const auto answer = yuzu::agent::hash_open_descriptor(held.request, 20s);
        std::printf("descriptor_hash_measure rewrite_within_second outcome=%s\n",
                    std::string{sh::descriptor_hash_cause(answer.outcome)}.c_str());
        if (resolution.whole_seconds_only)
            CHECK(answer.outcome == DescriptorHashOutcome::changed);
    }

    for (const std::uint64_t mib : {1ull, 64ull, 512ull}) {
        const auto path = dir / ("size_" + std::to_string(mib) + ".bin");
        write_file_of(path, mib * 1024 * 1024);
        // The settle rule of a whole-second stamp is two seconds: a file older than that is believed.
        std::this_thread::sleep_for(3s);
        const auto held = hold_open(path);
        const auto deadline = descriptor_hash_deadline(mib * 1024 * 1024);
        std::vector<double> times;
        for (int run = 0; run < (mib == 512 ? 3 : 5); ++run) {
            const auto timed = time_one(held.request, deadline);
            std::printf("descriptor_hash_measure size_mib=%llu run=%d outcome=%s ms=%.1f\n",
                        static_cast<unsigned long long>(mib), run,
                        std::string{sh::descriptor_hash_cause(timed.outcome)}.c_str(), timed.ms);
            CHECK(timed.outcome == DescriptorHashOutcome::ok);
            times.push_back(timed.ms);
        }
        print_summary("hash", mib, times, static_cast<double>(deadline.count()));
    }

#ifdef _WIN32
    {
        const auto path = dir / "reopen.bin";
        write_file_of(path, 1024 * 1024);
        const auto held = hold_open(path);
        std::vector<double> times;
        for (int run = 0; run < 20; ++run) {
            const auto start = std::chrono::steady_clock::now();
            const auto reopened = yuzu::agent::detail::reopen_descriptor_file(
                held.request.pid, held.request.start_token, held.request.descriptor, start + 30s);
            times.push_back(std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count());
            CHECK(reopened.outcome == DescriptorHashOutcome::ok);
        }
        // Judged against the base deadline, the time a whole hash gets before its first byte: the reopen job's own
        // stall is a fraction of it (open_descriptor_read_win.cpp).
        print_summary("reopen_alone", 1, times, static_cast<double>(yuzu::agent::kDescriptorHashBaseDeadline.count()));
    }
#endif
}

#endif // __linux__ || __APPLE__ || _WIN32
