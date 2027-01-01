/**
 * test_mapped_file_read.cpp -- yuzu::agent::read_mapped_files (mapped_file_read.hpp).
 *
 * The injected-reader cases run on every OS over a slot of their own, so the one that blocks a
 * reader opens its gate with a ScopeExit and waits for the slot to recover. Ordering comes from
 * promises; anything an abandonable reader touches is captured BY VALUE. The real cases ask the
 * shipped reader about this process.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock and this process): the deadline on a
 * detached worker is the property under test (one 200 ms wait), and the real listing of one pid is
 * what an OS leg exists to answer. No process is spawned and no host-wide listing is taken.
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
#include "win_trusted_scratch_dir.hpp"
#endif

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/mapped_file_read.hpp>

#include "bounded_run.hpp" // new_slot (agents/core/src)
#include "mapped_file_read_seam.hpp"
#include "test_helpers.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#ifdef _WIN32
#include <filesystem>
#include <fstream>
#include <iterator>

#include <sha256.hpp>
#endif

#if defined(__linux__)
#include <yuzu/agent/scoped_fd.hpp>

#include <open_descriptors_hash.hpp> // posix_fs_trusted
#include <posix_secure_read.hpp>     // read_file_no_follow
#include <proc_visibility.hpp>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>
#elif defined(__APPLE__)
#include <mach-o/dyld.h> // _NSGetExecutablePath
#include <sys/stat.h>
#include <unistd.h>
#include <cstdlib>
#endif

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::read_mapped_files;
using yuzu::agent::read_mapped_files_for_test;
namespace sh = yuzu::shared;

static_assert(yuzu::agent::kMappedFilesDeadline == 30000ms);

namespace {

sh::OpenDescriptorList listed_with_one_process() {
    sh::OpenDescriptorList list;
    list.outcome = sh::ListOutcome::listed;
    list.processes.emplace_back().pid = 7;
    return list;
}

#if defined(__linux__) || defined(__APPLE__)

/// This test binary as the listing should name it. `identity` is empty where the product itself
/// vouches for no digest: a filesystem it does not trust (a maps line there can carry another device
/// than stat gives, as on overlayfs) and btrfs, whose maps lines do.
struct Executable {
    std::string path;
    std::optional<std::pair<std::uint64_t, std::uint64_t>> identity; ///< device, inode
};

Executable own_executable() {
    Executable out;
    bool comparable = true;
#if defined(__linux__)
    char path[4096] = {};
    const ssize_t length = ::readlink("/proc/self/exe", path, sizeof path - 1);
    REQUIRE(length > 0);
    out.path.assign(path, static_cast<std::size_t>(length));
    const yuzu::agent::ScopedFd fd{::open("/proc/self/exe", O_RDONLY | O_CLOEXEC)};
    REQUIRE(fd.valid());
    struct statfs fs{};
    REQUIRE(::fstatfs(fd.get(), &fs) == 0);
    comparable = sh::posix_fs_trusted(fd.get()) &&
                 (static_cast<std::uint64_t>(fs.f_type) & 0xFFFFFFFFu) != 0x9123683Eu; // btrfs
#else
    char raw[4096] = {};
    std::uint32_t size = sizeof raw;
    REQUIRE(::_NSGetExecutablePath(raw, &size) == 0);
    char resolved[4096] = {};
    REQUIRE(::realpath(raw, resolved) != nullptr);
    out.path = resolved;
#endif
    struct stat st{};
    REQUIRE(::stat(out.path.c_str(), &st) == 0);
    if (comparable)
        out.identity = {static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino)};
    return out;
}

std::uint32_t own_pid() { return static_cast<std::uint32_t>(::getpid()); }

#endif

} // namespace

#if defined(__linux__) || defined(__APPLE__)

TEST_CASE("a real mapped-file listing of this process holds its own executable",
          "[mapped_files][bounded_os_call][agent]") {
    const auto read = read_mapped_files(own_pid(), yuzu::agent::kMappedFilesDeadline);
    REQUIRE(read.status == BoundedStatus::Completed);
    CHECK(read.list.outcome == sh::ListOutcome::listed);
    REQUIRE(read.list.processes.size() == 1); // a named pid is read alone
    const auto& process = read.list.processes[0];
    CHECK(process.pid == own_pid());
    CHECK(process.outcome == sh::ProcessOutcome::complete); // the walk ran to its end
    const Executable self = own_executable();
    const auto row = std::find_if(process.rows.begin(), process.rows.end(),
                                  [&](const auto& r) { return r.name && *r.name == self.path; });
    REQUIRE(row != process.rows.end());
    CHECK(row->kind == sh::DescriptorKind::mapped);
    if (self.identity) {
        CHECK(row->object_dev == self.identity->first);
        CHECK(row->object_id == self.identity->second);
    }
}

TEST_CASE("a mapped-file listing of a pid that cannot exist is exited",
          "[mapped_files][bounded_os_call][agent]") {
    for (const std::uint32_t pid : {0x7fffffffu, 0xffffffffu}) {
        const auto read = read_mapped_files(pid, yuzu::agent::kMappedFilesDeadline);
        REQUIRE(read.status == BoundedStatus::Completed);
        REQUIRE(read.list.processes.size() == 1);
        CHECK(read.list.processes[0].rows.empty());
        auto expected = sh::ProcessOutcome::exited;
#if defined(__linux__)
        // Where /proc may hide other accounts' processes, "no such file" says nothing about a
        // live one.
        const auto mounts = sh::read_file_no_follow("/proc/self/mountinfo", sh::kMountInfoCap);
        if (!mounts.ok() || sh::proc_visibility(mounts.data) != sh::ProcVisibility::visible)
            expected = sh::ProcessOutcome::unreadable;
#endif
        CHECK(read.list.processes[0].outcome == expected);
    }
}

#endif

#ifdef _WIN32

namespace {

using Handle = yuzu::agent::detail::ScopedWinHandle<&yuzu::agent::detail::close_handle_>;

struct FileId {
    std::uint64_t index{0};
    std::uint64_t serial{0};
};

FileId id_of(HANDLE file) {
    BY_HANDLE_FILE_INFORMATION info{};
    REQUIRE(::GetFileInformationByHandle(file, &info));
    return {(std::uint64_t{info.nFileIndexHigh} << 32) | info.nFileIndexLow, info.dwVolumeSerialNumber};
}

Handle open_shared(const std::filesystem::path& path, DWORD access) {
    Handle file{::CreateFileW(path.c_str(), access,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                              OPEN_EXISTING, 0, nullptr)};
    REQUIRE(file);
    return file;
}

bool named(const sh::OpenDescriptor& row, std::string_view leaf) {
    return row.name && row.name->ends_with(std::string{"\\"} + std::string{leaf});
}

} // namespace

TEST_CASE("a real Windows mapped-file listing of this process holds its own executable",
          "[mapped_files][bounded_os_call][agent]") {
    wchar_t path[MAX_PATH] = {};
    REQUIRE(::GetModuleFileNameW(nullptr, path, MAX_PATH) != 0);
    const std::filesystem::path exe{path};
    const FileId id = id_of(open_shared(exe, FILE_READ_ATTRIBUTES).get());

    const auto read = read_mapped_files(::GetCurrentProcessId(), yuzu::agent::kMappedFilesDeadline);
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.processes.size() == 1);
    const auto& process = read.list.processes[0];
    CHECK(process.outcome == sh::ProcessOutcome::complete); // the walk ran to its end
    const auto row = std::find_if(process.rows.begin(), process.rows.end(), [&](const auto& r) {
        return r.object_id == id.index && r.object_dev == id.serial;
    });
    REQUIRE(row != process.rows.end());
    CHECK(named(*row, exe.filename().string()));
}

// The premise of a Windows mapping's identity: the kernel's name of a mapped image follows a rename
// of its file. A failure here means a name says nothing about which file is mapped.
TEST_CASE("a mapped image renamed and replaced is listed under its new name with its own identity",
          "[mapped_files][bounded_os_call][agent]") {
    const yuzu::test::ProgramDataScratch scratch; // the temp volume may not be one the hash trusts
    INFO(scratch.note);
    const auto dir = scratch.dir() / yuzu::test::unique_temp_path("yuzu_test_mapped_").filename();
    REQUIRE(std::filesystem::create_directory(dir));
    yuzu::test::ScopeExit remove{[&] {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }};
    wchar_t system[MAX_PATH] = {};
    REQUIRE(::GetSystemDirectoryW(system, MAX_PATH) != 0);
    const auto original = dir / "mapped.dll";
    const auto moved = dir / "moved.dll";
    REQUIRE(std::filesystem::copy_file(std::filesystem::path{system} / "version.dll", original));

    const Handle file = open_shared(original, GENERIC_READ);
    const Handle section{
        ::CreateFileMappingW(file.get(), nullptr, PAGE_READONLY | SEC_IMAGE, 0, 0, nullptr)};
    REQUIRE(section);
    const std::unique_ptr<void, decltype(&::UnmapViewOfFile)> view{
        ::MapViewOfFile(section.get(), FILE_MAP_READ, 0, 0, 0), &::UnmapViewOfFile};
    REQUIRE(view);
    const FileId first = id_of(file.get());

    REQUIRE(::MoveFileExW(original.c_str(), moved.c_str(), 0));
    REQUIRE(std::filesystem::copy_file(std::filesystem::path{system} / "winmm.dll", original));
    const FileId second = id_of(open_shared(original, FILE_READ_ATTRIBUTES).get());
    REQUIRE(second.index != first.index);

    const auto read = read_mapped_files(::GetCurrentProcessId(), yuzu::agent::kMappedFilesDeadline);
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.processes.size() == 1);
    bool found = false;
    for (const auto& row : read.list.processes[0].rows) {
        CHECK_FALSE((row.object_id == second.index && row.object_dev == second.serial));
        CHECK_FALSE(named(row, "mapped.dll"));
        if (named(row, "moved.dll")) {
            found = true;
            CHECK(row.object_id == first.index);
            CHECK(row.object_dev == first.serial);
            // The digest a row asks for is of the FIRST file, never of the one now at the old name.
            const auto digest_of = [](const std::filesystem::path& path) {
                std::ifstream in(path, std::ios::binary);
                return sh::sha256_hex(std::string{std::istreambuf_iterator<char>(in), {}});
            };
            yuzu::agent::MappedFileHashRequest request;
            request.path = *row.name;
            request.expected_object_id = row.object_id;
            request.expected_object_dev = row.object_dev;
            const auto hashed = yuzu::agent::hash_mapped_file(request, 20s);
            REQUIRE(hashed.status == BoundedStatus::Completed);
            REQUIRE(hashed.outcome == sh::DescriptorHashOutcome::ok);
            CHECK(hashed.hex == digest_of(moved));
            CHECK(hashed.hex != digest_of(original));
        }
    }
    CHECK(found);
}

#endif

TEST_CASE("a spent deadline starts no mapped-file read", "[mapped_files][bounded_os_call][agent]") {
    const auto read = read_mapped_files(std::nullopt, -5ms);
    CHECK(read.status == BoundedStatus::TimedOut);
    CHECK(read.list.outcome == sh::ListOutcome::failed);
    CHECK(read.list.processes.empty());
}

TEST_CASE("a never-returning mapped-file reader times out, then Abandoned, then recovers",
          "[mapped_files][bounded_os_call][agent]") {
    yuzu::agent::SingleFlightSlot& slot = yuzu::agent::bounded_run::new_slot();
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // A failing REQUIRE must not leave a worker wedged.
    yuzu::test::ScopeExit opener{release};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const std::function<sh::OpenDescriptorList()> stalled =
        [opened = gate.get_future().share(), entered, calls] {
            if (++*calls == 1)
                entered->set_value();
            opened.wait();
            return listed_with_one_process();
        };

    const auto first = read_mapped_files_for_test(slot, stalled, 200ms);
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.list.processes.empty());
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);
    CHECK(read_mapped_files_for_test(slot, stalled, 5000ms).status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1);

    release();
    CHECK(yuzu::test::spin_until([&slot] {
        return read_mapped_files_for_test(slot, [] { return listed_with_one_process(); }, 5000ms)
                   .status == BoundedStatus::Completed;
    }));
    const auto done = read_mapped_files_for_test(slot, [] { return listed_with_one_process(); }, 5000ms);
    REQUIRE(done.list.processes.size() == 1);
    CHECK(done.list.processes[0].pid == 7);
}
