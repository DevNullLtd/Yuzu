/**
 * test_mapped_file_hash.cpp -- yuzu::agent::hash_mapped_file (mapped_file_read.hpp): the digest of
 * the file at a listed path, only while the path still names the listed file.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock and files): the call is an OS leg, so it
 * reads a few small files of its own; the stall case waits on a 300 ms deadline, which is the
 * property under test. No process is spawned.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/mapped_file_read.hpp>

#include "bounded_run.hpp" // new_slot (agents/core/src)
#include "mapped_file_read_seam.hpp"
#include "test_helpers.hpp"
#include "trusted_scratch_dir.hpp"

#include <sha256.hpp>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <future>
#include <memory>
#include <string>

#if defined(__linux__) || defined(__APPLE__)
#include <sys/stat.h>
#elif defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "guard_win_handle.hpp" // agents/core/src

#include <win_str.hpp>
#endif

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::DescriptorHashRead;
using yuzu::agent::DescriptorHashRequest;
using yuzu::agent::MappedFileHashRequest;
using yuzu::shared::DescriptorHashOutcome;
namespace sh = yuzu::shared;

TEST_CASE("a stalled mapped-file hash times out, is abandoned, then the slot recovers",
          "[mapped_files][bounded_os_call][agent]") {
    auto& slot = yuzu::agent::bounded_run::new_slot(); // never destroyed: it outlives the worker
    auto gate = std::make_shared<std::promise<void>>();
    const auto opened = gate->get_future().share();
    const auto ran = [](const DescriptorHashRequest&, auto) {
        DescriptorHashRead out;
        out.outcome = DescriptorHashOutcome::ok;
        return out;
    };
    const auto stalled = [opened, ran](const DescriptorHashRequest& request, auto stop_at) {
        opened.wait();
        return ran(request, stop_at);
    };
    CHECK(yuzu::agent::hash_mapped_file_for_test(slot, stalled, {}, 300ms).status ==
          BoundedStatus::TimedOut);
    CHECK(yuzu::agent::hash_mapped_file_for_test(slot, ran, {}, 300ms).status ==
          BoundedStatus::Abandoned);
    gate->set_value();
    CHECK(yuzu::test::spin_until([&] {
        return yuzu::agent::hash_mapped_file_for_test(slot, ran, {}, 5s).status ==
               BoundedStatus::Completed;
    }));
}

#if defined(__linux__) || defined(__APPLE__)

namespace {

/// A file of its own on a filesystem the hash trusts, at a path with no link in it, and the request a
/// listing of it would make.
struct MappedFixture {
    yuzu::test::TrustedScratchDir scratch;
    std::filesystem::path path;

    MappedFixture() {
        path = std::filesystem::canonical(scratch.dir()) /
               yuzu::test::unique_temp_path("yuzu_test_mapped_").filename();
        write("first contents of a mapped file\n");
    }
    ~MappedFixture() {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }
    MappedFixture(const MappedFixture&) = delete;
    MappedFixture& operator=(const MappedFixture&) = delete;

    void write(const std::string& text) const {
        std::ofstream(path, std::ios::binary) << text;
    }
    [[nodiscard]] MappedFileHashRequest request() const {
        struct stat st{};
        REQUIRE(::stat(path.c_str(), &st) == 0);
        MappedFileHashRequest out;
        out.path = path.string();
        out.expected_object_id = static_cast<std::uint64_t>(st.st_ino);
        out.expected_object_dev = static_cast<std::uint64_t>(st.st_dev);
        return out;
    }
    [[nodiscard]] bool trusted() const {
        return yuzu::test::dir_usable_and_trusted(path.parent_path());
    }
};

DescriptorHashRead hashed(const MappedFileHashRequest& request) {
    const auto read = yuzu::agent::hash_mapped_file(request, 20s);
    REQUIRE(read.status == BoundedStatus::Completed);
    return read;
}

} // namespace

TEST_CASE("the listed file is hashed, once per action until it is rewritten",
          "[mapped_files][bounded_os_call][agent]") {
    const MappedFixture file;
    if (!file.trusted())
        YUZU_SKIP_OR_FAIL_OVERSIZE_IMAGE(file.scratch.untrusted_reason());
    auto request = file.request();
    request.action_token = yuzu::agent::new_descriptor_hash_action_token();

    const auto first = hashed(request);
    if (first.outcome == DescriptorHashOutcome::changed)
        YUZU_SKIP_OR_FAIL_OVERSIZE_IMAGE("the filesystem stamps whole seconds");
    REQUIRE(first.outcome == DescriptorHashOutcome::ok);
    CHECK(first.hex == sh::sha256_hex("first contents of a mapped file\n"));
    CHECK_FALSE(first.from_cache);

    const auto again = hashed(request); // the same file named by a second row
    CHECK(again.outcome == DescriptorHashOutcome::ok);
    CHECK(again.hex == first.hex);
    CHECK(again.from_cache);
    CHECK(again.bytes == 0);

    file.write("other contents, of another length\n");
    const auto rewritten = hashed(request);
    REQUIRE(rewritten.outcome == DescriptorHashOutcome::ok);
    CHECK(rewritten.hex == sh::sha256_hex("other contents, of another length\n"));
    CHECK_FALSE(rewritten.from_cache);
}

TEST_CASE("a path that does not name the listed file has no digest",
          "[mapped_files][bounded_os_call][agent]") {
    const MappedFixture file;
    const auto listed = file.request();
    const auto refused = [](const MappedFileHashRequest& request) {
        const auto read = hashed(request);
        CHECK(read.hex.empty());
        CHECK(read.bytes == 0);
        return read.outcome;
    };

    auto other_file = listed;
    other_file.expected_object_id += 1;
    CHECK(refused(other_file) == DescriptorHashOutcome::path_unavailable);

    auto no_identity = listed;
    no_identity.expected_object_id = 0;
    CHECK(refused(no_identity) == DescriptorHashOutcome::path_unavailable);

    const std::filesystem::path link{file.path.string() + ".link"};
    std::filesystem::create_symlink(file.path, link);
    auto through_link = listed;
    through_link.path = link.string();
    CHECK(refused(through_link) == DescriptorHashOutcome::path_unavailable);
    std::filesystem::remove(link);
}

#elif defined(_WIN32)

namespace {

/// The request a listing of the file at `path` would make: its NT name and its identity.
MappedFileHashRequest listed_request(const std::filesystem::path& path) {
    const yuzu::agent::detail::ScopedWinHandle<&yuzu::agent::detail::close_handle_> file{
        ::CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                      OPEN_EXISTING, 0, nullptr)};
    REQUIRE(file);
    BY_HANDLE_FILE_INFORMATION info{};
    REQUIRE(::GetFileInformationByHandle(file.get(), &info));
    std::wstring name(32768, L'\0');
    const DWORD length = ::GetFinalPathNameByHandleW(
        file.get(), name.data(), static_cast<DWORD>(name.size()), VOLUME_NAME_NT);
    REQUIRE((length > 0 && length < name.size()));
    MappedFileHashRequest out;
    out.path = yuzu::win::from_wide(name.data(), static_cast<int>(length));
    out.expected_object_id = (std::uint64_t{info.nFileIndexHigh} << 32) | info.nFileIndexLow;
    out.expected_object_dev = info.dwVolumeSerialNumber;
    return out;
}

DescriptorHashRead hashed(const MappedFileHashRequest& request) {
    const auto read = yuzu::agent::hash_mapped_file(request, 20s);
    REQUIRE(read.status == BoundedStatus::Completed);
    return read;
}

} // namespace

TEST_CASE("the listed file is hashed by its NT name, and only while the name is that file",
          "[mapped_files][bounded_os_call][agent]") {
    const yuzu::test::TempDir dir{"yuzu_test_mapped_"};
    REQUIRE(std::filesystem::create_directory(dir.path));
    const auto path = dir.path / "mapped.bin";
    std::ofstream(path, std::ios::binary) << "first contents of a mapped file\n";
    const auto listed = listed_request(path);

    const auto first = hashed(listed);
    REQUIRE(first.outcome == DescriptorHashOutcome::ok);
    CHECK(first.hex == sh::sha256_hex("first contents of a mapped file\n"));

    auto no_identity = listed;
    no_identity.expected_object_id = 0;
    CHECK(hashed(no_identity).outcome == DescriptorHashOutcome::path_unavailable);

    std::filesystem::rename(path, dir.path / "moved.bin");
    std::ofstream(path, std::ios::binary) << "another file under the listed name\n";
    const auto replaced = hashed(listed);
    CHECK(replaced.outcome == DescriptorHashOutcome::path_unavailable);
    CHECK(replaced.hex.empty());
}

TEST_CASE("a mapped name off the local disks is refused with no open",
          "[mapped_files][bounded_os_call][agent]") {
    MappedFileHashRequest remote;
    remote.path = "\\Device\\Mup\\server\\share\\library.dll";
    // The shape a listing gives such a name: no identity.
    CHECK(hashed(remote).outcome == DescriptorHashOutcome::unverifiable_filesystem);
    remote.expected_object_id = 1;
    remote.expected_object_dev = 1;
    // An open of this name would answer path_unavailable; the refusal comes before it.
    CHECK(hashed(remote).outcome == DescriptorHashOutcome::unverifiable_filesystem);
}

#endif
