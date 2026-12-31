/**
 * test_efi_variable_read.cpp -- agent core's bounded read of one firmware variable
 * (yuzu/agent/efi_variable_read.hpp). No test opens a firmware path. The pure classifier of a failed open is called
 * directly, and two seams are driven:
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
 * TimedOut case with a deadline of zero is answered by the driver without a worker, and the Busy case holds one
 * worker on a gate (a second thread starts the call in flight) and asks again with a 1 ms deadline.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed; reasoned from the code, not a recorded mutation run):
 *  - the efivarfs magic test (`is_efivarfs` in judge): "the descriptor's filesystem must be efivarfs", and "never
 *    read" (the OS-call case counts reads).
 *  - the regular-file test (`is_regular` in judge): "the descriptor must be a regular file", and "never read".
 *  - the pre-read check in read_os (`if (!is_efivarfs(...) || !is_regular(...)) return f;`): "never read" (a refused
 *    descriptor receives zero reads).
 *  - the open's flags (O_RDONLY, O_NOFOLLOW, O_NONBLOCK, O_NOCTTY, O_CLOEXEC): "the open".
 *  - the cap (`> kMaxEfiVariableBytes`) and the buffer one octet past it: "the cap" (both the verdict and how many
 *    octets the worker asks for).
 *  - the attribute octets being dropped: "an ok answer".
 *  - classify_open_failure: its ENOENT rows, one per combination of the three probes. Deleting the
 *    `firmware_is_sysfs` probe fails "ENOENT with no efi directory under a sysfs /sys/firmware is absent" and "... masked
 *    or unanswered is surface_unavailable, never absent"; deleting the `efivars_is_efivarfs` probe fails "ENOENT on a mounted efivarfs is absent" and "efi directory present and
 *    efivars not mounted is surface_unavailable, never absent".
 *  - read_os's three probes (the efi directory, the mount's magic, the magic of /sys/firmware): "the open's failures".
 *  - a failed open or read being `failed`, and a default value failing closed: "failures", "the open's failures".
 *  - the driver's BoundedStatus reaching `status` unchanged, never folded into one timeout: "a spent deadline is
 *    TimedOut", "is Busy" and "a call behind it is Abandoned". Rejected (the outstanding-call ceiling, or a thread
 *    that did not start) cannot be made from a test image: the ceiling is per image and counts agent core's calls.
 *  - each EfiVariableStatus arriving unchanged: "each EfiVariableStatus arrives unchanged" (`unsupported` is the
 *    answer of an OS with no read: "an OS with no read", non-Linux builds only).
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
using agent::BoundedStatus;
using agent::EfiVar;
using agent::EfiVariableStatus;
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

[[nodiscard]] Facts seam(EfiVar var) {
    ++g_calls;
    g_seen = static_cast<int>(var);
    return g_facts;
}

[[nodiscard]] std::vector<unsigned char> bytes(const std::string& s) { return {s.begin(), s.end()}; }

/// A readable variable as efivarfs serves it: four attribute octets, then the data.
[[nodiscard]] Facts good(const std::vector<unsigned char>& data = {}) {
    Facts f;
    f.opened = true;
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

/// What a call answers for these facts: a completed call, and a variable that is not ok never carries data.
[[nodiscard]] agent::EfiVariableRead answer(Facts f, EfiVar var = EfiVar::db) {
    const Installed installed{std::move(f)};
    agent::EfiVariableRead r = agent::read_efi_variable(var, kPatient);
    CHECK(g_calls.load() == 1);
    CHECK(r.status == BoundedStatus::Completed);
    if (r.variable != EfiVariableStatus::ok)
        CHECK(r.data.empty());
    return r;
}

/// Calls behind a blocked worker are answered at once; this bounds only a regression that starts a worker for each.
constexpr auto kBehind = 200ms;

// Set by a case that blocks a worker, before it installs the function that waits on it; empty otherwise.
std::shared_future<void> g_gate;

[[nodiscard]] Facts blocked_seam(EfiVar) {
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
    bool firmware_dir = true;     // statfs of /sys/firmware answers
    std::uint32_t firmware_dir_type = kSysfs; // ... with this filesystem (kTmpfs: a runtime's mask over it)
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
        firmware_dir = true;
        firmware_dir_type = kSysfs;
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
    if (g_os.firmware_dir && p == "/sys/firmware") {
        *magic = g_os.firmware_dir_type;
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
    CHECK(efivars_file_name(EfiVar::pk) == "PK-8be4df61-93ca-11d2-aa0d-00e098032b8c");
    CHECK(efivars_file_name(EfiVar::kek) == "KEK-8be4df61-93ca-11d2-aa0d-00e098032b8c");
    CHECK(efivars_file_name(EfiVar::db) == "db-d719b2cb-3d3a-4596-a3bc-dad00e67656f");
    CHECK(efivars_file_name(EfiVar::dbx) == "dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f");
    CHECK(efivars_file_name(EfiVar::mok_list) == "MokListRT-605dab50-e046-4300-abb6-3dd810dd8b23");
    CHECK(efivars_file_name(EfiVar::mok_list_x) == "MokListXRT-605dab50-e046-4300-abb6-3dd810dd8b23");
}

TEST_CASE("efi variable read: an ok answer is the data with the attribute octets removed, for each variable",
          "[efi][efi_variable_read]") {
    for (const EfiVar var : {EfiVar::pk, EfiVar::kek, EfiVar::db, EfiVar::dbx, EfiVar::mok_list, EfiVar::mok_list_x}) {
        INFO("variable " << static_cast<int>(var));
        const auto r = answer(good(bytes("abc")), var);
        CHECK(r.variable == EfiVariableStatus::ok);
        CHECK(r.data == bytes("abc")); // not "\x07\0\0\0abc"
        CHECK(g_seen.load() == static_cast<int>(var)); // the worker was asked for the variable the caller named
    }
    const auto empty = answer(good()); // a variable that holds only its attributes is an empty ok, not an error
    CHECK(empty.variable == EfiVariableStatus::ok);
    CHECK(empty.data.empty());
}

TEST_CASE("efi variable read: the cap: a variable of 1 MiB of data reads whole and one octet more is too_large",
          "[efi][efi_variable_read]") {
    REQUIRE(agent::kMaxEfiVariableBytes == kMiB);
    const auto at_cap = answer(good(std::vector<unsigned char>(kMiB, 0x5A)));
    CHECK(at_cap.variable == EfiVariableStatus::ok);
    CHECK(at_cap.data.size() == kMiB);

    const auto over = answer(good(std::vector<unsigned char>(kMiB + 1, 0x5A)));
    CHECK(over.variable == EfiVariableStatus::too_large);
    CHECK(over.data.empty()); // never a truncated ok

    // the worker reads one octet past the cap and no more: what it hands over is at most the cap, five octets and one
    const auto far_over = answer(good(std::vector<unsigned char>(kMiB + 1000, 1)));
    CHECK(far_over.variable == EfiVariableStatus::too_large);
}

TEST_CASE("efi variable read: the descriptor's filesystem must be efivarfs", "[efi][efi_variable_read]") {
    Facts other = good(bytes("abc"));
    other.fs_type = kTmpfs; // a regular file on another filesystem: not a firmware variable
    CHECK(answer(other).variable == EfiVariableStatus::surface_unavailable);
    other.fs_type = 0; // fstatfs gave no answer: never guessed to be efivarfs
    CHECK(answer(other).variable == EfiVariableStatus::surface_unavailable);
}

TEST_CASE("efi variable read: the descriptor must be a regular file", "[efi][efi_variable_read]") {
    for (const std::uint32_t mode : {kDirectory, kFifo, std::uint32_t{0}}) {
        Facts f = good(bytes("abc"));
        f.mode = mode; // on efivarfs, but not a regular file (0: fstat gave no answer)
        INFO("mode " << mode);
        CHECK(answer(f).variable == EfiVariableStatus::failed);
    }
}

TEST_CASE("efi variable read: a variable shorter than its four-byte attribute prefix is failed",
          "[efi][efi_variable_read]") {
    Facts f = good();
    f.raw.resize(3);
    CHECK(answer(f).variable == EfiVariableStatus::failed);
    f.raw.clear();
    CHECK(answer(f).variable == EfiVariableStatus::failed);
}

// The classifier of a failed open, called directly, one case per row. The probes are the three booleans, in the
// order dir, efivars, sysfs: deleting any from the ENOENT branch fails a case named here.
static_assert(agent::detail::classify_open_failure(ENOENT, true, false, false) == EfiVariableStatus::surface_unavailable,
              "the classifier is constexpr");

TEST_CASE("classify_open_failure: ENOENT with no efi directory under a sysfs /sys/firmware is absent",
          "[efi][efi_variable_read]") {
    using agent::detail::classify_open_failure;
    CHECK(classify_open_failure(ENOENT, false, false, true) == EfiVariableStatus::absent); // the kernel shows no efi
    CHECK(classify_open_failure(ENOENT, false, true, true) == EfiVariableStatus::absent);  // no directory: the mount means nothing
}

TEST_CASE("classify_open_failure: ENOENT with no efi directory under a /sys/firmware that is masked or unanswered is "
          "surface_unavailable, never absent",
          "[efi][efi_variable_read]") {
    using agent::detail::classify_open_failure;
    CHECK(classify_open_failure(ENOENT, false, false, false) == EfiVariableStatus::surface_unavailable);
    CHECK(classify_open_failure(ENOENT, false, true, false) == EfiVariableStatus::surface_unavailable);
}

TEST_CASE("efi directory present and efivars not mounted is surface_unavailable, never absent",
          "[efi][efi_variable_read]") {
    using agent::detail::classify_open_failure;
    CHECK(classify_open_failure(ENOENT, true, false, false) == EfiVariableStatus::surface_unavailable);
    CHECK(classify_open_failure(ENOENT, true, false, true) == EfiVariableStatus::surface_unavailable); // sysfs does not matter
}

TEST_CASE("classify_open_failure: ENOENT on a mounted efivarfs is absent", "[efi][efi_variable_read]") {
    using agent::detail::classify_open_failure;
    CHECK(classify_open_failure(ENOENT, true, true, false) == EfiVariableStatus::absent); // that variable is not set
    CHECK(classify_open_failure(ENOENT, true, true, true) == EfiVariableStatus::absent);
}

TEST_CASE("classify_open_failure: EACCES and EPERM are permission_denied, whatever the probes say", "[efi][efi_variable_read]") {
    using agent::detail::classify_open_failure;
    for (const int err : {EACCES, EPERM})
        for (const bool dir : {false, true})
            for (const bool mounted : {false, true})
                for (const bool sysfs : {false, true}) {
                    INFO("errno " << err << " dir " << dir << " mounted " << mounted << " sysfs " << sysfs);
                    CHECK(classify_open_failure(err, dir, mounted, sysfs) == EfiVariableStatus::permission_denied);
                }
}

TEST_CASE("classify_open_failure: any other errno is failed, whatever the probes say", "[efi][efi_variable_read]") {
    using agent::detail::classify_open_failure;
    for (const int err : {EIO, ELOOP, EMFILE, 0})
        for (const bool dir : {false, true})
            for (const bool mounted : {false, true})
                for (const bool sysfs : {false, true}) {
                    INFO("errno " << err << " dir " << dir << " mounted " << mounted << " sysfs " << sysfs);
                    CHECK(classify_open_failure(err, dir, mounted, sysfs) == EfiVariableStatus::failed);
                }
}

TEST_CASE("efi variable read: EAGAIN from the open is failed, never absent or unavailable", "[efi][efi_variable_read]") {
    Facts f;
    f.open_errno = EAGAIN;
    f.firmware_is_sysfs = true; // the facts that would make a missing file absent change nothing
    CHECK(answer(f).variable == EfiVariableStatus::failed);
}

TEST_CASE("efi variable read: a system with no /sys/firmware is surface_unavailable, never absent",
          "[efi][efi_variable_read]") {
    Facts f;
    f.open_errno = ENOENT; // no efi directory, no efivars mount, and statfs of /sys/firmware fails: not sysfs
    CHECK(answer(f).variable == EfiVariableStatus::surface_unavailable);
}

TEST_CASE("efi variable read: a failed open reaches the verdict through the classifier", "[efi][efi_variable_read]") {
    // The facts a worker gathers for a failed open are the classifier's three inputs; the verdict is its answer.
    Facts f; // a default value is an open that failed with no errno
    CHECK(answer(f).variable == EfiVariableStatus::failed);

    f.open_errno = ENOENT;
    CHECK(answer(f).variable == EfiVariableStatus::surface_unavailable); // /sys/firmware not seen to be sysfs
    f.firmware_is_sysfs = true;
    CHECK(answer(f).variable == EfiVariableStatus::absent); // a sysfs /sys/firmware with no efi directory
    f.efi_dir_exists = true;
    f.firmware_is_sysfs = false;
    CHECK(answer(f).variable == EfiVariableStatus::surface_unavailable);
    f.efivars_is_efivarfs = true;
    CHECK(answer(f).variable == EfiVariableStatus::absent);

    f.open_errno = EACCES;
    CHECK(answer(f).variable == EfiVariableStatus::permission_denied);
}

TEST_CASE("efi variable read: a failed read is failed and the bytes that arrived before it are not an answer",
          "[efi][efi_variable_read]") {
    Facts read_failed = good(bytes("partial"));
    read_failed.read_failed = true;
    CHECK(answer(read_failed).variable == EfiVariableStatus::failed);
}

TEST_CASE("efi variable read: each EfiVariableStatus arrives unchanged in the answer", "[efi][efi_variable_read]") {
    // One row per status the OS can give: `unsupported` is answered by an OS with no read (the case at the end).
    struct Row {
        const char* name;
        Facts facts;
        EfiVariableStatus want;
    };
    Facts absent;
    absent.open_errno = ENOENT;
    absent.firmware_is_sysfs = true;
    Facts denied;
    denied.open_errno = EACCES;
    Facts unavailable;
    unavailable.open_errno = ENOENT;
    unavailable.efi_dir_exists = true;
    Facts too_large = good(std::vector<unsigned char>(kMiB + 1, 1));
    Facts failed = good(bytes("abc"));
    failed.read_failed = true;
    const Row rows[] = {
        {"ok", good(bytes("abc")), EfiVariableStatus::ok},
        {"absent", absent, EfiVariableStatus::absent},
        {"permission_denied", denied, EfiVariableStatus::permission_denied},
        {"surface_unavailable", unavailable, EfiVariableStatus::surface_unavailable},
        {"too_large", too_large, EfiVariableStatus::too_large},
        {"failed", failed, EfiVariableStatus::failed},
    };
    for (const Row& row : rows) {
        INFO(row.name);
        const auto r = answer(row.facts);
        CHECK(r.variable == row.want);
        CHECK(r.data == (row.want == EfiVariableStatus::ok ? bytes("abc") : std::vector<unsigned char>{}));
    }
}

TEST_CASE("efi variable read: a spent deadline is TimedOut with no data, and the slot is free for the next call",
          "[efi][efi_variable_read]") {
    const Installed installed{good(bytes("abc"))};
    // A spent deadline is answered by the driver before any worker is handed the call.
    const auto spent = agent::read_efi_variable(EfiVar::pk, 0ms);
    CHECK(spent.status == BoundedStatus::TimedOut);
    CHECK(spent.variable == EfiVariableStatus::failed); // never an empty ok
    CHECK(spent.data.empty());
    CHECK(g_calls.load() == 0);

    // The slot was released: the next call is answered.
    const auto next = agent::read_efi_variable(EfiVar::pk, kPatient);
    CHECK(next.status == BoundedStatus::Completed);
    CHECK(next.variable == EfiVariableStatus::ok);
    CHECK(next.data == bytes("abc"));
    CHECK(g_calls.load() == 1);

    // the default answer fails closed
    CHECK(agent::EfiVariableRead{}.status == BoundedStatus::Rejected);
    CHECK(agent::EfiVariableRead{}.variable == EfiVariableStatus::failed);
}

TEST_CASE("efi variable read: a call that waits past its own deadline for a healthy call in flight is Busy, with no data",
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
    std::future<agent::EfiVariableRead> in_flight; // declared before `restore`: the gate opens before it is waited on
    yuzu::test::ScopeExit restore{[&] {
        release();
        agent::detail::set_efi_os_for_test(nullptr, false);
    }};
    agent::detail::set_efi_os_for_test(&blocked_seam, true);
    in_flight = std::async(std::launch::async, [] { return agent::read_efi_variable(EfiVar::kek, kPatient); });
    REQUIRE(yuzu::test::spin_until([] { return g_calls.load() > 0; }));

    // The call in flight is healthy (its deadline is far off), so this one waits for it and its own deadline passes.
    const auto behind = agent::read_efi_variable(EfiVar::pk, 1ms);
    CHECK(behind.status == BoundedStatus::Busy);
    CHECK(behind.variable == EfiVariableStatus::failed);
    CHECK(behind.data.empty());
    CHECK(g_calls.load() == 1);

    release();
    const auto done = in_flight.get();
    CHECK(done.status == BoundedStatus::Completed);
    CHECK(done.variable == EfiVariableStatus::ok);
    CHECK(done.data == bytes("abc"));
}

TEST_CASE("efi variable read: a read that blocks past the deadline answers TimedOut, a call behind it is Abandoned and "
          "starts no second worker, and the slot recovers after release",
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

    const auto first = agent::read_efi_variable(EfiVar::pk, 1ms);
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.variable == EfiVariableStatus::failed);
    CHECK(first.data.empty());
    // A host that stalls past the deadline before the hand-off starts no worker: ask again until one has been
    // entered (an abandoned slot starts no second one).
    REQUIRE(yuzu::test::spin_until([] {
        if (g_calls.load() == 0)
            static_cast<void>(agent::read_efi_variable(EfiVar::pk, 1ms));
        return g_calls.load() > 0;
    }));

    // The worker is blocked inside firmware. A call behind it, for any variable, is refused at once and starts
    // nothing: with one slot per call, each of these would start a worker of its own.
    for (const EfiVar var : {EfiVar::pk, EfiVar::kek, EfiVar::db}) {
        const auto behind = agent::read_efi_variable(var, kBehind);
        CHECK(behind.status == BoundedStatus::Abandoned);
        CHECK(behind.variable == EfiVariableStatus::failed);
        CHECK(behind.data.empty());
    }
    CHECK(g_calls.load() == 1);

    release();
    CHECK(yuzu::test::spin_until([] {
        const auto r = agent::read_efi_variable(EfiVar::pk, kPatient);
        return r.status == BoundedStatus::Completed && r.variable == EfiVariableStatus::ok && r.data == bytes("abc");
    }));
}

#if defined(__linux__)

TEST_CASE("efi variable read (OS calls): the open reaches the fixed file of the variable, read-only, without following a "
          "link or blocking on a planted node, close-on-exec",
          "[efi][efi_variable_read]") {
    for (const EfiVar var : {EfiVar::pk, EfiVar::kek, EfiVar::db, EfiVar::dbx, EfiVar::mok_list, EfiVar::mok_list_x}) {
        INFO("variable " << static_cast<int>(var));
        const FakeOsInstalled os;
        serve(bytes("abc"));
        const auto r = agent::read_efi_variable(var, kPatient);
        CHECK(r.status == BoundedStatus::Completed);
        CHECK(r.variable == EfiVariableStatus::ok);
        CHECK(r.data == bytes("abc"));
        CHECK(g_os.opens.load() == 1);
        // no caller text reaches the open: the directory is written out here, the name is the closed set's
        CHECK(g_os.path == std::string("/sys/firmware/efi/efivars/") + std::string(agent::detail::efivars_file_name(var)));
        CHECK((g_os.flags & O_ACCMODE) == O_RDONLY);
        CHECK((g_os.flags & O_NOFOLLOW) != 0);
        CHECK((g_os.flags & O_CLOEXEC) != 0);
        CHECK((g_os.flags & O_NONBLOCK) != 0); // a FIFO planted at the path does not block the open
        CHECK((g_os.flags & O_NOCTTY) != 0);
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
        EfiVariableStatus want;
    };
    const Refusal refusals[] = {
        {"another filesystem", false, kTmpfs, false, kRegular, EfiVariableStatus::surface_unavailable},
        {"fstatfs failed", true, 0, false, kRegular, EfiVariableStatus::surface_unavailable},
        {"a directory", false, kEfivarfs, false, kDirectory, EfiVariableStatus::failed},
        {"a fifo", false, kEfivarfs, false, kFifo, EfiVariableStatus::failed},
        {"fstat failed", false, kEfivarfs, true, 0, EfiVariableStatus::failed},
    };
    for (const Refusal& refusal : refusals) {
        INFO(refusal.name);
        const FakeOsInstalled os;
        serve(bytes("abc"));
        g_os.fs_fails = refusal.fs_fails;
        g_os.fs_type = refusal.fs_type;
        g_os.mode_fails = refusal.mode_fails;
        g_os.mode = refusal.mode;
        const auto r = agent::read_efi_variable(EfiVar::db, kPatient);
        CHECK(r.status == BoundedStatus::Completed);
        CHECK(r.variable == refusal.want);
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
        const auto r = agent::read_efi_variable(EfiVar::dbx, kPatient);
        CHECK(r.variable == EfiVariableStatus::ok);
        CHECK(r.data.size() == kMiB);
        CHECK(g_os.reads.load() > 1); // a variable arrives in pieces: the loop reads on
        CHECK(worker_closed_descriptor());
    }
    {
        const FakeOsInstalled os;
        serve(std::vector<unsigned char>(kMiB + 1000, 0x5A));
        const auto r = agent::read_efi_variable(EfiVar::dbx, kPatient);
        CHECK(r.variable == EfiVariableStatus::too_large);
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
    const auto r = agent::read_efi_variable(EfiVar::kek, kPatient);
    CHECK(r.variable == EfiVariableStatus::ok);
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
        EfiVariableStatus want;
        bool firmware_dir = true;                 // /sys/firmware answers to statfs
        std::uint32_t firmware_dir_type = kSysfs; // ... as this filesystem
    };
    const Failure failures[] = {
        {"no firmware interface", ENOENT, false, false, 0, EfiVariableStatus::absent},
        {"no firmware interface: /sys/firmware is another filesystem", ENOENT, false, false, 0,
         EfiVariableStatus::surface_unavailable, true, kTmpfs},
        {"no firmware interface: /sys/firmware did not answer", ENOENT, false, false, 0,
         EfiVariableStatus::surface_unavailable, false, 0},
        {"efivarfs without the variable", ENOENT, true, true, kEfivarfs, EfiVariableStatus::absent},
        {"efivars is another filesystem", ENOENT, true, true, kTmpfs, EfiVariableStatus::surface_unavailable},
        {"efivars did not answer", ENOENT, true, false, 0, EfiVariableStatus::surface_unavailable},
        {"EACCES", EACCES, false, false, 0, EfiVariableStatus::permission_denied},
        {"EPERM", EPERM, false, false, 0, EfiVariableStatus::permission_denied},
        {"a link refused by O_NOFOLLOW", ELOOP, false, false, 0, EfiVariableStatus::failed},
        {"EIO", EIO, false, false, 0, EfiVariableStatus::failed},
        {"EMFILE", EMFILE, false, false, 0, EfiVariableStatus::failed},
    };
    for (const Failure& failure : failures) {
        INFO(failure.name);
        const FakeOsInstalled os;
        serve(bytes("abc"));
        g_os.open_errno = failure.err;
        g_os.efi_dir = failure.efi_dir;
        g_os.vars_dir = failure.vars_dir;
        g_os.vars_dir_type = failure.vars_dir_type;
        g_os.firmware_dir = failure.firmware_dir;
        g_os.firmware_dir_type = failure.firmware_dir_type;
        const auto r = agent::read_efi_variable(EfiVar::mok_list, kPatient);
        CHECK(r.status == BoundedStatus::Completed);
        CHECK(r.variable == failure.want);
        CHECK(r.data.empty());
        CHECK(g_os.reads.load() == 0); // nothing was opened to read
    }
}

TEST_CASE("efi variable read (OS calls): a failed read is failed with no data, and the worker closes the descriptor",
          "[efi][efi_variable_read]") {
    const FakeOsInstalled os;
    serve(bytes("a variable that is read in part"));
    g_os.read_errno = EIO;
    g_os.fail_after = 10; // some octets arrive, then the read fails: they are not an answer
    const auto r = agent::read_efi_variable(EfiVar::pk, kPatient);
    CHECK(r.variable == EfiVariableStatus::failed);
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

    CHECK(agent::read_efi_variable(EfiVar::pk, 1ms).status == BoundedStatus::TimedOut);
    // A host that stalls past the deadline before the hand-off starts no worker: ask again until one is inside the read.
    REQUIRE(yuzu::test::spin_until([] {
        if (g_os.reads.load() == 0)
            static_cast<void>(agent::read_efi_variable(EfiVar::pk, 1ms));
        return g_os.reads.load() > 0;
    }));

    // The caller has its thread back; the descriptor is still open, and it is the worker's.
    REQUIRE(g_os.write_end.load() >= 0);
    CHECK_FALSE(worker_closed_descriptor());
    // A call behind the blocked worker opens nothing.
    CHECK(agent::read_efi_variable(EfiVar::kek, kBehind).status == BoundedStatus::Abandoned);
    CHECK(g_os.opens.load() == 1);

    release();
    CHECK(yuzu::test::spin_until(worker_closed_descriptor)); // the worker finished the read and closed it
    CHECK(yuzu::test::spin_until([] {
        const auto r = agent::read_efi_variable(EfiVar::pk, kPatient);
        return r.variable == EfiVariableStatus::ok && r.data == bytes("abc");
    }));
}

#endif // __linux__

#if !defined(__linux__)
TEST_CASE("efi variable read: an OS with no read answers unsupported and runs nothing", "[efi][efi_variable_read]") {
    // No seam is installed: the real call makes no OS call and starts no worker.
    const auto r = agent::read_efi_variable(EfiVar::dbx, kPatient);
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.variable == EfiVariableStatus::unsupported);
    CHECK(r.data.empty());
}
#endif
