/**
 * test_efi_variable_read.cpp -- agent core's bounded read of one firmware variable
 * (yuzu/agent/efi_variable_read.hpp). No test opens a firmware path. Two seams are driven:
 *  - the verdict (every OS): a function through set_efi_os_for_test returns the facts an OS would (what the open
 *    said, what fstatfs and fstat said about the descriptor, the bytes), and the call judges them exactly as it
 *    judges its own OS's;
 *  - the OS calls (Linux): a table through set_efi_syscalls_for_test replaces open, fstatfs, fstat, read and statfs
 *    beneath the real worker, so the cases see the path and the flags the open is given, every read it attempts,
 *    and the real descriptor (a pipe's read end) it owns, whose close on the worker's thread is observed from the
 *    pipe's other end.
 * The single-flight wiring is driven with a function that blocks past the deadline.
 *
 * TEST-EFFICIENCY JUSTIFICATION (a thread per call, a pipe per read on Linux): the verdict and the OS calls run on
 * the detached worker behind the single-flight driver, which is the call under test; each case waits on the call's
 * own completion. The blocked cases use a 1 ms deadline, which is the property under test, and wait for the worker
 * to be entered and for the slot to recover with spin_until (the precedent in test_file_content_read.cpp); the
 * timed_out case with a deadline of zero is answered by the driver without a worker.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed; reasoned from the code, not a recorded mutation run):
 *  - the efivarfs magic test (`fs_type == kEfivarfsMagic` in is_efivarfs_file): "the descriptor's filesystem must be
 *    efivarfs", and "never read" (the OS-call case counts reads).
 *  - the regular-file test (`(mode & kModeTypeMask) == kModeRegular`): "the descriptor must be a regular file", and
 *    "never read".
 *  - the pre-read check in read_os (`if (!is_efivarfs_file(...)) return f;`): "never read" (a refused descriptor
 *    receives zero reads).
 *  - the open's flags (O_RDONLY, O_NOFOLLOW, O_CLOEXEC): "the open".
 *  - the cap (`> kMaxEfiVariableBytes`) and the buffer one octet past it: "the cap" (both the verdict and how many
 *    octets the worker asks for).
 *  - the attribute octets being dropped: "an ok answer".
 *  - ENOENT with the efivars directory not efivarfs being `not_efivarfs`: "absent".
 *  - a failed open or read being io_error, and a default value failing closed: "failures", "the open's failures".
 *  - a call that did not complete being `timed_out` with no data: "timed_out".
 *  - one process-wide slot (a call behind a blocked worker starts no second one) and the slot being released by the
 *    worker: "blocks past the deadline".
 *  - the descriptor being owned and closed by the worker (a ScopedFd on the statement after the open), after the
 *    caller has returned: "leaves the descriptor with the worker", and "closes the descriptor".
 *  - the closed set (each variable one fixed file): "the six fixed files", "the open".
 *  - answering `unsupported` before any worker (non-Linux builds only): "unsupported".
 */
#include <catch2/catch_test_macros.hpp>

#include "test_helpers.hpp"

#include <yuzu/agent/efi_variable_read.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <future>
#include <string>
#include <utility>
#include <vector>

#if defined(__linux__)
#include <yuzu/agent/scoped_fd.hpp>

#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#endif

using namespace std::chrono_literals;
namespace agent = yuzu::agent;
using agent::EfiReadStatus;
using agent::EfiVariable;
using Facts = agent::detail::EfiOsFacts;

namespace {

/// For reads that must complete: never the production deadline, so a slow runner cannot fail them.
constexpr auto kPatient = 30s;
constexpr std::size_t kMiB = 1024 * 1024;

// Written out here, not read from the code under test.
constexpr std::uint32_t kEfivarfs = 0xde5e81e4;
constexpr std::uint32_t kTmpfs = 0x01021994;
constexpr std::uint32_t kRegular = 0100644, kDirectory = 040755, kFifo = 010644;

// A seam function has no captures: what it returns and what it saw are static, set by the case that uses them.
Facts g_facts;
std::atomic<int> g_calls{0};
std::atomic<int> g_seen{-1};

[[nodiscard]] Facts seam(EfiVariable var) {
    ++g_calls;
    g_seen = static_cast<int>(var);
    return g_facts;
}

[[nodiscard]] std::vector<unsigned char> bytes(const std::string& s) { return {s.begin(), s.end()}; }

/// A readable variable as efivarfs serves it: four attribute octets, then the data.
[[nodiscard]] Facts good(const std::vector<unsigned char>& data = {}) {
    Facts f;
    f.open = Facts::Open::opened;
    f.fs_type = kEfivarfs;
    f.mode = kRegular;
    f.raw = {0x07, 0x00, 0x00, 0x00};
    f.raw.insert(f.raw.end(), data.begin(), data.end());
    return f;
}

struct Installed {
    explicit Installed(Facts f) {
        g_facts = std::move(f);
        g_calls = 0;
        g_seen = -1;
        agent::detail::set_efi_os_for_test(&seam, true);
    }
    Installed(const Installed&) = delete;
    Installed& operator=(const Installed&) = delete;
    ~Installed() { agent::detail::set_efi_os_for_test(nullptr, false); }
};

/// What a call answers for these facts. A status that is not ok never carries data.
[[nodiscard]] agent::EfiVariableRead answer(Facts f, EfiVariable var = EfiVariable::db) {
    const Installed installed{std::move(f)};
    agent::EfiVariableRead r = agent::read_efi_variable(var, kPatient);
    CHECK(g_calls.load() == 1);
    if (r.status != EfiReadStatus::ok)
        CHECK(r.data.empty());
    return r;
}

/// Calls behind a blocked worker are answered at once; this bounds only a regression that starts a worker for each.
constexpr auto kBehind = 200ms;

// Set by a case that blocks a worker, before it installs the function that waits on it; empty otherwise.
std::shared_future<void> g_gate;

[[nodiscard]] Facts blocked_seam(EfiVariable) {
    ++g_calls; // entered: counted before the wait, so a case sees a worker that is blocked
    g_gate.wait();
    return g_facts;
}

#if defined(__linux__)

constexpr std::size_t kPiece = 4096;     ///< the most one fake read serves, so a variable arrives in pieces
constexpr std::uint32_t kSysfs = 0x62656572;

/// The OS the fake table answers for, and what the worker did to it. A function in the table has no captures: all of
/// it is static, reset by the case that uses it (FakeOsInstalled). The worker writes; a case reads after the call has
/// completed, or reads an atomic.
struct FakeOs {
    // what the OS answers
    int open_errno = 0;           // 0: the open hands out a real descriptor (a pipe's read end)
    int interrupted_opens = 0;    // opens that fail with EINTR before the answer
    bool fs_fails = false;        // fstatfs fails
    std::uint32_t fs_type = kEfivarfs;
    bool mode_fails = false;      // fstat fails
    std::uint32_t mode = kRegular;
    std::vector<unsigned char> content; // what read serves, from the start of each open
    int interrupted_reads = 0;    // reads that fail with EINTR before the answer
    int read_errno = 0;           // reads fail with this once `fail_after` octets have been served
    std::size_t fail_after = 0;
    bool efi_dir = false;         // /sys/firmware/efi exists
    bool vars_dir = true;         // statfs of the efivars directory answers (with efi_dir)
    std::uint32_t vars_dir_type = kEfivarfs;
    // what the worker did
    std::string path;             // the open's path and flags, as last given
    int flags = 0;
    std::size_t pos = 0;
    std::atomic<int> opens{0};
    std::atomic<int> reads{0};
    std::atomic<std::size_t> served{0};
    std::atomic<int> write_end{-1}; // the write end of the pipe the last open handed the read end of

    void reset() {
        open_errno = 0;
        interrupted_opens = 0;
        fs_fails = mode_fails = false;
        fs_type = kEfivarfs;
        mode = kRegular;
        content.clear();
        interrupted_reads = 0;
        read_errno = 0;
        fail_after = 0;
        efi_dir = false;
        vars_dir = true;
        vars_dir_type = kEfivarfs;
        path.clear();
        flags = 0;
        pos = 0;
        opens = 0;
        reads = 0;
        served = 0;
        g_gate = {};
    }
};
FakeOs g_os;

int fake_open(const char* path, int flags) {
    g_os.path = path;
    g_os.flags = flags;
    const int n = ++g_os.opens;
    if (n <= g_os.interrupted_opens) {
        errno = EINTR;
        return -1;
    }
    if (g_os.open_errno != 0) {
        errno = g_os.open_errno;
        return -1;
    }
    int fds[2];
    if (::pipe2(fds, O_CLOEXEC) != 0)
        return -1;
    const yuzu::agent::ScopedFd previous{g_os.write_end.exchange(fds[1])}; // the test's end of an earlier open
    g_os.pos = 0;
    return fds[0]; // the worker owns it from here
}

int fake_fs_type_of_fd(int, std::uint32_t* magic) {
    if (g_os.fs_fails) {
        errno = EIO;
        return -1;
    }
    *magic = g_os.fs_type;
    return 0;
}

int fake_mode_of_fd(int, std::uint32_t* st_mode) {
    if (g_os.mode_fails) {
        errno = EIO;
        return -1;
    }
    *st_mode = g_os.mode;
    return 0;
}

std::ptrdiff_t fake_read(int, void* buf, std::size_t n) {
    ++g_os.reads;
    if (g_gate.valid())
        g_gate.wait();
    if (g_os.interrupted_reads > 0) {
        --g_os.interrupted_reads;
        errno = EINTR;
        return -1;
    }
    if (g_os.read_errno != 0 && g_os.served.load() >= g_os.fail_after) {
        errno = g_os.read_errno;
        return -1;
    }
    std::size_t left = g_os.content.size() - g_os.pos;
    if (g_os.read_errno != 0) // the octets before the failure are served and no more
        left = (std::min)(left, g_os.fail_after - g_os.served.load());
    const std::size_t take = (std::min)({n, kPiece, left});
    if (take != 0)
        std::memcpy(buf, g_os.content.data() + g_os.pos, take);
    g_os.pos += take;
    g_os.served += take;
    return static_cast<std::ptrdiff_t>(take);
}

int fake_fs_type_of_path(const char* path, std::uint32_t* magic) {
    const std::string p = path;
    if (g_os.efi_dir && p == "/sys/firmware/efi") {
        *magic = kSysfs;
        return 0;
    }
    if (g_os.efi_dir && g_os.vars_dir && p == "/sys/firmware/efi/efivars") {
        *magic = g_os.vars_dir_type;
        return 0;
    }
    errno = ENOENT;
    return -1;
}

const agent::detail::EfiSyscalls kFakeOs{&fake_open, &fake_fs_type_of_fd, &fake_mode_of_fd, &fake_read,
                                         &fake_fs_type_of_path};

/// Installs the fake table for one case, and takes it down (with the test's end of the last pipe) at its end.
struct FakeOsInstalled {
    FakeOsInstalled() {
        g_os.reset();
        agent::detail::set_efi_syscalls_for_test(&kFakeOs, true);
    }
    FakeOsInstalled(const FakeOsInstalled&) = delete;
    FakeOsInstalled& operator=(const FakeOsInstalled&) = delete;
    ~FakeOsInstalled() {
        agent::detail::set_efi_syscalls_for_test(nullptr, false);
        const yuzu::agent::ScopedFd last{g_os.write_end.exchange(-1)};
    }
};

/// True once every read end of the pipe the last open handed out is closed: the worker's ScopedFd closed it.
[[nodiscard]] bool worker_closed_descriptor() {
    pollfd p{g_os.write_end.load(), POLLOUT, 0}; // a negative descriptor (no open yet) is ignored: false
    return ::poll(&p, 1, 0) == 1 && (p.revents & POLLERR) != 0;
}

/// content = four attribute octets, then `data`.
void serve(const std::vector<unsigned char>& data) {
    g_os.content = {0x07, 0x00, 0x00, 0x00};
    g_os.content.insert(g_os.content.end(), data.begin(), data.end());
}

#endif // __linux__

} // namespace

TEST_CASE("efi variable read: the six fixed files are the whole set", "[efi][efi_variable_read]") {
    using agent::detail::efivars_file_name;
    CHECK(efivars_file_name(EfiVariable::pk) == "PK-8be4df61-93ca-11d2-aa0d-00e098032b8c");
    CHECK(efivars_file_name(EfiVariable::kek) == "KEK-8be4df61-93ca-11d2-aa0d-00e098032b8c");
    CHECK(efivars_file_name(EfiVariable::db) == "db-d719b2cb-3d3a-4596-a3bc-dad00e67656f");
    CHECK(efivars_file_name(EfiVariable::dbx) == "dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f");
    CHECK(efivars_file_name(EfiVariable::mok_list) == "MokListRT-605dab50-e046-4300-abb6-3dd810dd8b23");
    CHECK(efivars_file_name(EfiVariable::mok_list_x) == "MokListXRT-605dab50-e046-4300-abb6-3dd810dd8b23");
}

TEST_CASE("efi variable read: an ok answer is the data with the attribute octets removed, for each variable",
          "[efi][efi_variable_read]") {
    for (const EfiVariable var : {EfiVariable::pk, EfiVariable::kek, EfiVariable::db, EfiVariable::dbx,
                                  EfiVariable::mok_list, EfiVariable::mok_list_x}) {
        INFO("variable " << static_cast<int>(var));
        const auto r = answer(good(bytes("abc")), var);
        CHECK(r.status == EfiReadStatus::ok);
        CHECK(r.data == bytes("abc")); // not "\x07\0\0\0abc"
        CHECK(g_seen.load() == static_cast<int>(var)); // the worker was asked for the variable the caller named
    }
    const auto empty = answer(good()); // a variable that holds only its attributes is an empty ok, not an error
    CHECK(empty.status == EfiReadStatus::ok);
    CHECK(empty.data.empty());
}

TEST_CASE("efi variable read: the cap: a variable of 1 MiB of data reads whole and one octet more is too_large",
          "[efi][efi_variable_read]") {
    REQUIRE(agent::kMaxEfiVariableBytes == kMiB);
    const auto at_cap = answer(good(std::vector<unsigned char>(kMiB, 0x5A)));
    CHECK(at_cap.status == EfiReadStatus::ok);
    CHECK(at_cap.data.size() == kMiB);

    const auto over = answer(good(std::vector<unsigned char>(kMiB + 1, 0x5A)));
    CHECK(over.status == EfiReadStatus::too_large);
    CHECK(over.data.empty()); // never a truncated ok

    // the worker reads one octet past the cap and no more: what it hands over is at most the cap, five octets and one
    const auto far_over = answer(good(std::vector<unsigned char>(kMiB + 1000, 1)));
    CHECK(far_over.status == EfiReadStatus::too_large);
}

TEST_CASE("efi variable read: the descriptor's filesystem must be efivarfs", "[efi][efi_variable_read]") {
    Facts other = good(bytes("abc"));
    other.fs_type = kTmpfs; // a regular file on another filesystem: not a firmware variable
    CHECK(answer(other).status == EfiReadStatus::not_efivarfs);
    other.fs_type = 0; // fstatfs gave no answer: never guessed to be efivarfs
    CHECK(answer(other).status == EfiReadStatus::not_efivarfs);
}

TEST_CASE("efi variable read: the descriptor must be a regular file", "[efi][efi_variable_read]") {
    for (const std::uint32_t mode : {kDirectory, kFifo, std::uint32_t{0}}) {
        Facts f = good(bytes("abc"));
        f.mode = mode; // on efivarfs, but not a regular file (0: fstat gave no answer)
        INFO("mode " << mode);
        CHECK(answer(f).status == EfiReadStatus::not_efivarfs);
    }
}

TEST_CASE("efi variable read: a file too short to hold the attribute octets is not an efivarfs variable",
          "[efi][efi_variable_read]") {
    Facts f = good();
    f.raw.resize(3);
    CHECK(answer(f).status == EfiReadStatus::not_efivarfs);
    f.raw.clear();
    CHECK(answer(f).status == EfiReadStatus::not_efivarfs);
}

TEST_CASE("efi variable read: absent is no firmware interface or no such variable, and not an efivars directory that is "
          "not efivarfs",
          "[efi][efi_variable_read]") {
    Facts f;
    f.open = Facts::Open::not_found;
    CHECK(answer(f).status == EfiReadStatus::absent); // no /sys/firmware/efi at all

    f.efi_present = true;
    f.dir_fs_type = kEfivarfs; // the directory is efivarfs and holds no such variable
    CHECK(answer(f).status == EfiReadStatus::absent);

    f.dir_fs_type = kTmpfs; // UEFI firmware, but this is not where its variables are served
    CHECK(answer(f).status == EfiReadStatus::not_efivarfs);
    f.dir_fs_type = 0; // statfs gave no answer: never read as absent
    CHECK(answer(f).status == EfiReadStatus::not_efivarfs);
}

TEST_CASE("efi variable read: failures are named and carry no data", "[efi][efi_variable_read]") {
    Facts f;
    f.open = Facts::Open::denied;
    CHECK(answer(f).status == EfiReadStatus::permission_denied);

    f.open = Facts::Open::failed;
    CHECK(answer(f).status == EfiReadStatus::io_error);

    CHECK(answer(Facts{}).status == EfiReadStatus::io_error); // a default value fails closed

    Facts read_failed = good(bytes("partial"));
    read_failed.read_failed = true; // bytes that arrived before the failure are not an answer
    CHECK(answer(read_failed).status == EfiReadStatus::io_error);
}

TEST_CASE("efi variable read: a call that does not complete is timed_out with no data, and frees the slot",
          "[efi][efi_variable_read]") {
    const Installed installed{good(bytes("abc"))};
    // A spent deadline is answered by the driver before any worker is handed the call.
    const auto spent = agent::read_efi_variable(EfiVariable::pk, 0ms);
    CHECK(spent.status == EfiReadStatus::timed_out);
    CHECK(spent.data.empty());
    CHECK(g_calls.load() == 0);

    // The slot was released: the next call is answered.
    const auto next = agent::read_efi_variable(EfiVariable::pk, kPatient);
    CHECK(next.status == EfiReadStatus::ok);
    CHECK(next.data == bytes("abc"));
    CHECK(g_calls.load() == 1);

    CHECK(agent::EfiVariableRead{}.status == EfiReadStatus::timed_out); // the default answer fails closed
}

TEST_CASE("efi variable read: a read that blocks past the deadline answers timed_out, a call behind it starts no second "
          "worker, and the slot recovers after release",
          "[efi][efi_variable_read]") {
    std::promise<void> gate;
    g_gate = gate.get_future().share();
    g_calls = 0;
    g_facts = good(bytes("abc"));
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // A failing REQUIRE must not leave a worker wedged: it holds the process-wide slot.
    yuzu::test::ScopeExit restore{[&] {
        release();
        agent::detail::set_efi_os_for_test(nullptr, false);
    }};
    agent::detail::set_efi_os_for_test(&blocked_seam, true);

    const auto first = agent::read_efi_variable(EfiVariable::pk, 1ms);
    CHECK(first.status == EfiReadStatus::timed_out);
    CHECK(first.data.empty());
    // A host that stalls past the deadline before the hand-off starts no worker: ask again until one has been
    // entered (an abandoned slot starts no second one).
    REQUIRE(yuzu::test::spin_until([] {
        if (g_calls.load() == 0)
            static_cast<void>(agent::read_efi_variable(EfiVariable::pk, 1ms));
        return g_calls.load() > 0;
    }));

    // The worker is blocked inside firmware. A call behind it, for any variable, is refused at once and starts
    // nothing: with one slot per call, each of these would start a worker of its own.
    for (const EfiVariable var : {EfiVariable::pk, EfiVariable::kek, EfiVariable::db}) {
        const auto behind = agent::read_efi_variable(var, kBehind);
        CHECK(behind.status == EfiReadStatus::timed_out);
        CHECK(behind.data.empty());
    }
    CHECK(g_calls.load() == 1);

    release();
    CHECK(yuzu::test::spin_until([] {
        const auto r = agent::read_efi_variable(EfiVariable::pk, kPatient);
        return r.status == EfiReadStatus::ok && r.data == bytes("abc");
    }));
}

#if defined(__linux__)

TEST_CASE("efi variable read (OS calls): the open reaches the fixed file of the variable, read-only, without following a "
          "link, close-on-exec",
          "[efi][efi_variable_read]") {
    for (const EfiVariable var : {EfiVariable::pk, EfiVariable::kek, EfiVariable::db, EfiVariable::dbx,
                                  EfiVariable::mok_list, EfiVariable::mok_list_x}) {
        INFO("variable " << static_cast<int>(var));
        const FakeOsInstalled os;
        serve(bytes("abc"));
        const auto r = agent::read_efi_variable(var, kPatient);
        CHECK(r.status == EfiReadStatus::ok);
        CHECK(r.data == bytes("abc"));
        CHECK(g_os.opens.load() == 1);
        // no caller text reaches the open: the directory is written out here, the name is the closed set's
        CHECK(g_os.path == std::string("/sys/firmware/efi/efivars/") + std::string(agent::detail::efivars_file_name(var)));
        CHECK((g_os.flags & O_ACCMODE) == O_RDONLY);
        CHECK((g_os.flags & O_NOFOLLOW) != 0);
        CHECK((g_os.flags & O_CLOEXEC) != 0);
        CHECK((g_os.flags & (O_CREAT | O_TRUNC | O_APPEND)) == 0);
    }
}

TEST_CASE("efi variable read (OS calls): a descriptor that is not an efivarfs regular file is never read, and the worker "
          "closes it",
          "[efi][efi_variable_read]") {
    struct Refusal {
        const char* name;
        bool fs_fails;
        std::uint32_t fs_type;
        bool mode_fails;
        std::uint32_t mode;
    };
    const Refusal refusals[] = {
        {"another filesystem", false, kTmpfs, false, kRegular}, {"fstatfs failed", true, 0, false, kRegular},
        {"a directory", false, kEfivarfs, false, kDirectory},   {"a fifo", false, kEfivarfs, false, kFifo},
        {"fstat failed", false, kEfivarfs, true, 0},
    };
    for (const Refusal& refusal : refusals) {
        INFO(refusal.name);
        const FakeOsInstalled os;
        serve(bytes("abc"));
        g_os.fs_fails = refusal.fs_fails;
        g_os.fs_type = refusal.fs_type;
        g_os.mode_fails = refusal.mode_fails;
        g_os.mode = refusal.mode;
        const auto r = agent::read_efi_variable(EfiVariable::db, kPatient);
        CHECK(r.status == EfiReadStatus::not_efivarfs);
        CHECK(r.data.empty());
        CHECK(g_os.reads.load() == 0); // not one read of a descriptor that was refused
        CHECK(g_os.served.load() == 0);
        CHECK(worker_closed_descriptor());
    }
}

TEST_CASE("efi variable read (OS calls): the cap: the worker asks for one octet past it and no more", "[efi][efi_variable_read]") {
    {
        const FakeOsInstalled os;
        serve(std::vector<unsigned char>(kMiB, 0x5A));
        const auto r = agent::read_efi_variable(EfiVariable::dbx, kPatient);
        CHECK(r.status == EfiReadStatus::ok);
        CHECK(r.data.size() == kMiB);
        CHECK(g_os.reads.load() > 1); // a variable arrives in pieces: the loop reads on
        CHECK(worker_closed_descriptor());
    }
    {
        const FakeOsInstalled os;
        serve(std::vector<unsigned char>(kMiB + 1000, 0x5A));
        const auto r = agent::read_efi_variable(EfiVariable::dbx, kPatient);
        CHECK(r.status == EfiReadStatus::too_large);
        CHECK(r.data.empty());
        // four attribute octets, the cap, and the one octet that shows it was passed: the 999 more are never asked for
        CHECK(g_os.served.load() == 4 + kMiB + 1);
        CHECK(worker_closed_descriptor());
    }
}

TEST_CASE("efi variable read (OS calls): an interrupted open or read is retried", "[efi][efi_variable_read]") {
    const FakeOsInstalled os;
    serve(bytes("abc"));
    g_os.interrupted_opens = 2;
    g_os.interrupted_reads = 2;
    const auto r = agent::read_efi_variable(EfiVariable::kek, kPatient);
    CHECK(r.status == EfiReadStatus::ok);
    CHECK(r.data == bytes("abc"));
    CHECK(g_os.opens.load() == 3);
}

TEST_CASE("efi variable read (OS calls): the open's failures", "[efi][efi_variable_read]") {
    struct Failure {
        const char* name;
        int err;
        bool efi_dir;
        bool vars_dir;
        std::uint32_t vars_dir_type;
        EfiReadStatus want;
    };
    const Failure failures[] = {
        {"no firmware interface", ENOENT, false, false, 0, EfiReadStatus::absent},
        {"efivarfs without the variable", ENOENT, true, true, kEfivarfs, EfiReadStatus::absent},
        {"efivars is another filesystem", ENOENT, true, true, kTmpfs, EfiReadStatus::not_efivarfs},
        {"efivars did not answer", ENOENT, true, false, 0, EfiReadStatus::not_efivarfs},
        {"EACCES", EACCES, false, false, 0, EfiReadStatus::permission_denied},
        {"EPERM", EPERM, false, false, 0, EfiReadStatus::permission_denied},
        {"a link refused by O_NOFOLLOW", ELOOP, false, false, 0, EfiReadStatus::io_error},
        {"EIO", EIO, false, false, 0, EfiReadStatus::io_error},
        {"EMFILE", EMFILE, false, false, 0, EfiReadStatus::io_error},
    };
    for (const Failure& failure : failures) {
        INFO(failure.name);
        const FakeOsInstalled os;
        serve(bytes("abc"));
        g_os.open_errno = failure.err;
        g_os.efi_dir = failure.efi_dir;
        g_os.vars_dir = failure.vars_dir;
        g_os.vars_dir_type = failure.vars_dir_type;
        const auto r = agent::read_efi_variable(EfiVariable::mok_list, kPatient);
        CHECK(r.status == failure.want);
        CHECK(r.data.empty());
        CHECK(g_os.reads.load() == 0); // nothing was opened to read
    }
}

TEST_CASE("efi variable read (OS calls): a failed read is io_error with no data, and the worker closes the descriptor",
          "[efi][efi_variable_read]") {
    const FakeOsInstalled os;
    serve(bytes("a variable that is read in part"));
    g_os.read_errno = EIO;
    g_os.fail_after = 10; // some octets arrive, then the read fails: they are not an answer
    const auto r = agent::read_efi_variable(EfiVariable::pk, kPatient);
    CHECK(r.status == EfiReadStatus::io_error);
    CHECK(r.data.empty());
    CHECK(g_os.served.load() == 10);
    CHECK(worker_closed_descriptor());
}

TEST_CASE("efi variable read (OS calls): a read that blocks past the deadline leaves the descriptor with the worker, "
          "which closes it on its own thread once released",
          "[efi][efi_variable_read]") {
    const FakeOsInstalled os;
    std::promise<void> gate;
    g_gate = gate.get_future().share();
    serve(bytes("abc"));
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // Declared after `os`, so it runs first: a failing REQUIRE must not leave a worker wedged in the process-wide slot.
    yuzu::test::ScopeExit restore{release};

    CHECK(agent::read_efi_variable(EfiVariable::pk, 1ms).status == EfiReadStatus::timed_out);
    // A host that stalls past the deadline before the hand-off starts no worker: ask again until one is inside the read.
    REQUIRE(yuzu::test::spin_until([] {
        if (g_os.reads.load() == 0)
            static_cast<void>(agent::read_efi_variable(EfiVariable::pk, 1ms));
        return g_os.reads.load() > 0;
    }));

    // The caller has its thread back; the descriptor is still open, and it is the worker's.
    REQUIRE(g_os.write_end.load() >= 0);
    CHECK_FALSE(worker_closed_descriptor());
    // A call behind the blocked worker opens nothing.
    CHECK(agent::read_efi_variable(EfiVariable::kek, kBehind).status == EfiReadStatus::timed_out);
    CHECK(g_os.opens.load() == 1);

    release();
    CHECK(yuzu::test::spin_until(worker_closed_descriptor)); // the worker finished the read and closed it
    CHECK(yuzu::test::spin_until([] {
        const auto r = agent::read_efi_variable(EfiVariable::pk, kPatient);
        return r.status == EfiReadStatus::ok && r.data == bytes("abc");
    }));
}

#endif // __linux__

#if !defined(__linux__)
TEST_CASE("efi variable read: an OS with no read answers unsupported and runs nothing", "[efi][efi_variable_read]") {
    // No seam is installed: the real call makes no OS call and starts no worker.
    const auto r = agent::read_efi_variable(EfiVariable::dbx, kPatient);
    CHECK(r.status == EfiReadStatus::unsupported);
    CHECK(r.data.empty());
}
#endif
