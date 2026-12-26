/**
 * test_mac_file_tag.cpp -- the macOS tag attribute unit (agents/core/src/mac_file_tag.hpp, ADR-3019 D10): the
 * volume verdict, the errno table, and the read and write flows over fake calls. The portable rows run on every
 * host: the flows take an Ops the test builds, so no file, no attribute and no clock is touched. The [real] rows
 * (macOS only) run the descriptor calls on a file in a temp directory and SKIP, naming the filesystem, when that
 * directory is not APFS.
 *
 * MUTATION CATALOGUE (what a regression does):
 *  - verdict: a table that tags a non-APFS volume, a volume with no id, a read-only volume for a write, or a
 *    directory fails the verdict row.
 *  - read: a count past the buffer that is clamped, ERANGE that reads as a value, ENOATTR that reads as failed,
 *    a stamp taken before the get, or a throw that escapes fails its row.
 *
 * TEST-EFFICIENCY JUSTIFICATION: pure value tests over a fixed 128-byte buffer; no clock, sleep or process.
 */
#include <catch2/catch_test_macros.hpp>

#include "mac_file_tag.hpp" // agents/core/src

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#if defined(__APPLE__)
#include "test_helpers.hpp"

#include <yuzu/agent/scoped_fd.hpp>

#include <fcntl.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#endif

namespace ag = yuzu::agent;
namespace mt = yuzu::agent::mac_tag;
using ag::WalkTagAttrState;
using ag::WalkTagKind;
using yuzu::shared::fs_read::FileStamp;

namespace {

FileStamp stamp_of() {
    FileStamp s;
    s.dev = 16777231;
    s.id = 4242;
    s.size = 99;
    s.mtime_s = 1700000000;
    s.mtime_ns = 5;
    s.ctime_s = 1700000001;
    s.ctime_ns = 6;
    s.birth_s = 1690000000;
    return s;
}

/// The calls a flow makes, scripted by the test. `calls` records their order.
struct FakeOps {
    mt::XattrGet get_answer;
    std::string bytes;       ///< what the fake attribute holds (copied up to the buffer)
    bool throw_get = false;
    std::optional<FileStamp> stamp_answer = stamp_of();
    bool throw_stamp = false;
    std::vector<std::string> calls;

    mt::XattrGet get(unsigned char* buffer, std::size_t size) {
        calls.emplace_back("get");
        if (throw_get)
            throw std::runtime_error("get");
        std::memcpy(buffer, bytes.data(), (std::min)(bytes.size(), size));
        return get_answer;
    }
    std::optional<FileStamp> stamp() {
        calls.emplace_back("stamp");
        if (throw_stamp)
            throw std::runtime_error("stamp");
        return stamp_answer;
    }
};

/// A fake file: it holds the attribute, a stamp and a clock, and a set changes the file as the OS does (the
/// attribute is stored and the change time moves). The hooks run inside the call they name, so a test makes the
/// file move, the stop flag rise or the clock pass the stop point at exactly that point, with no wait.
struct FileOps {
    std::optional<std::string> attr;
    FileStamp file = stamp_of();
    mt::Clock::time_point clock{};
    int get_calls = 0;
    int set_calls = 0;
    int stamp_calls = 0;
    int set_err = 0;
    bool throw_set = false;
    bool throw_stamp = false;
    int fail_stamp_from = 0;            ///< 1-based: this stamp call and every later one answers nothing
    std::function<void(int)> on_stamp;  ///< runs with the 1-based count at the start of each stamp call
    std::function<void()> on_set;       ///< runs inside the set, before it lands
    std::string last_set;

    mt::XattrGet get(unsigned char* buffer, std::size_t size) {
        ++get_calls;
        if (!attr)
            return {-1, mt::kErrnoNoAttr};
        if (attr->size() > size)
            return {-1, ERANGE};
        std::memcpy(buffer, attr->data(), attr->size());
        return {static_cast<std::ptrdiff_t>(attr->size()), 0};
    }
    int set(std::string_view value) {
        ++set_calls;
        if (on_set)
            on_set();
        if (throw_set)
            throw std::runtime_error("set");
        if (set_err != 0)
            return set_err;
        attr = std::string{value};
        last_set = std::string{value};
        file.ctime_s += 1; // a set moves the change time only
        return 0;
    }
    std::optional<FileStamp> stamp() {
        ++stamp_calls;
        if (on_stamp)
            on_stamp(stamp_calls);
        if (throw_stamp)
            throw std::runtime_error("stamp");
        if (fail_stamp_from != 0 && stamp_calls >= fail_stamp_from)
            return std::nullopt;
        return file;
    }
    mt::Clock::time_point now() { return clock; }
    /// The stamp a hash of the file would return now: a copy, so a set that moves the file does not move it.
    FileStamp hashed() const { return file; }
};

const std::string kValue(50, 'v'); // a tag is 50 bytes
const auto kStop = mt::Clock::time_point{} + std::chrono::seconds{5};

mt::MacTagVolume taggable() {
    mt::MacTagVolume v;
    v.read = true;
    v.regular = true;
    v.fs = "apfs";
    v.id = 0xAB12;
    return v;
}

} // namespace

TEST_CASE("mac file tag: the volume verdict table (not read, not regular, not apfs, zero id, read-only when "
          "writing, taggable)",
          "[mac_file_tag][agent]") {
    const auto verdict = [](auto edit, bool writing) {
        auto v = taggable();
        edit(v);
        return mt::mac_tag_refusal_of(v, writing);
    };
    const auto same = [](mt::MacTagVolume&) {};
    CHECK(verdict(same, false) == WalkTagKind::none);
    CHECK(verdict(same, true) == WalkTagKind::none);
    CHECK(verdict([](auto& v) { v.read = false; }, false) == WalkTagKind::failed);
    CHECK(verdict([](auto& v) { v.regular = false; }, false) == WalkTagKind::failed); // a directory, a device
    CHECK(verdict([](auto& v) { v.fs = "hfs"; }, false) == WalkTagKind::unsupported);
    CHECK(verdict([](auto& v) { v.fs = "msdos"; }, true) == WalkTagKind::unsupported);
    CHECK(verdict([](auto& v) { v.fs = ""; }, false) == WalkTagKind::unsupported);
    CHECK(verdict([](auto& v) { v.id = 0; }, false) == WalkTagKind::unsupported);
    CHECK(verdict([](auto& v) { v.read_only = true; }, true) == WalkTagKind::read_only);
    // a read-only volume still answers a read
    CHECK(verdict([](auto& v) { v.read_only = true; }, false) == WalkTagKind::none);
    // an unreadable volume is not "unsupported": the first failure decides
    CHECK(verdict([](auto& v) { v.read = false; v.fs = "hfs"; }, true) == WalkTagKind::failed);
}

TEST_CASE("mac file tag: a read answers absent, oversize, value or failed from the get's count and errno, and "
          "never clamps a count past the buffer",
          "[mac_file_tag][agent]") {
    // a value: the bytes the get returned, and the stamp taken after the get
    FakeOps value;
    value.bytes = "tag-bytes";
    value.get_answer = {9, 0};
    auto got = mt::read_tag(value);
    CHECK(got.state == WalkTagAttrState::value);
    CHECK(got.value == "tag-bytes");
    CHECK(got.stamp == stamp_of());
    CHECK(value.calls == std::vector<std::string>{"get", "stamp"}); // the stamp is taken after the get

    // zero length is an empty value, not an absent attribute
    FakeOps empty;
    empty.get_answer = {0, 0};
    got = mt::read_tag(empty);
    CHECK(got.state == WalkTagAttrState::value);
    CHECK(got.value.empty());

    // exactly the buffer's size is a value
    FakeOps full;
    full.bytes.assign(mt::kBufferBytes, 'x');
    full.get_answer = {static_cast<std::ptrdiff_t>(mt::kBufferBytes), 0};
    got = mt::read_tag(full);
    CHECK(got.state == WalkTagAttrState::value);
    CHECK(got.value.size() == mt::kBufferBytes);

    // ENOATTR is absent, with no stamp asked for
    FakeOps absent;
    absent.get_answer = {-1, mt::kErrnoNoAttr};
    got = mt::read_tag(absent);
    CHECK(got.state == WalkTagAttrState::absent);
    CHECK(absent.calls == std::vector<std::string>{"get"});

    // ERANGE is oversize: no bytes are kept, and the stamp is the one after the get
    FakeOps oversize;
    oversize.get_answer = {-1, ERANGE};
    got = mt::read_tag(oversize);
    CHECK(got.state == WalkTagAttrState::oversize);
    CHECK(got.value.empty());
    CHECK(got.stamp == stamp_of());
    CHECK(oversize.calls == std::vector<std::string>{"get", "stamp"});

    // any other errno is failed
    for (const int err : {EACCES, EPERM, EIO, EINVAL, ENOTSUP, 0}) {
        FakeOps other;
        other.get_answer = {-1, err};
        CAPTURE(err);
        CHECK(mt::read_tag(other).state == WalkTagAttrState::failed);
    }

    // a count past the buffer is failed with no bytes, never a clamp to the buffer
    FakeOps past;
    past.bytes.assign(mt::kBufferBytes, 'x');
    past.get_answer = {static_cast<std::ptrdiff_t>(mt::kBufferBytes + 1), 0};
    got = mt::read_tag(past);
    CHECK(got.state == WalkTagAttrState::failed);
    CHECK(got.value.empty());

    // a stamp that cannot be taken after a value is failed: the bytes hold at no known stamp
    FakeOps no_stamp;
    no_stamp.bytes = "x";
    no_stamp.get_answer = {1, 0};
    no_stamp.stamp_answer.reset();
    CHECK(mt::read_tag(no_stamp).state == WalkTagAttrState::failed);
}

TEST_CASE("mac file tag: a get, set or stamp that throws answers failed", "[mac_file_tag][agent]") {
    FakeOps get;
    get.throw_get = true;
    CHECK(mt::read_tag(get).state == WalkTagAttrState::failed);

    FakeOps stamp;
    stamp.bytes = "x";
    stamp.get_answer = {1, 0};
    stamp.throw_stamp = true;
    const auto got = mt::read_tag(stamp);
    CHECK(got.state == WalkTagAttrState::failed);
    CHECK(got.value.empty());
}

TEST_CASE("mac file tag: every errno maps to one tag kind", "[mac_file_tag][agent]") {
    struct Row {
        int err;
        WalkTagKind kind;
    };
    for (const auto& row : {Row{EACCES, WalkTagKind::access_denied}, Row{EPERM, WalkTagKind::access_denied},
                            Row{EROFS, WalkTagKind::read_only}, Row{ENOSPC, WalkTagKind::ea_limit},
                            Row{E2BIG, WalkTagKind::ea_limit}, Row{ENOTSUP, WalkTagKind::unsupported},
                            Row{EIO, WalkTagKind::failed}, Row{EINVAL, WalkTagKind::failed},
                            Row{ENOENT, WalkTagKind::failed}, Row{mt::kErrnoNoAttr, WalkTagKind::failed},
                            Row{ERANGE, WalkTagKind::failed}, Row{0, WalkTagKind::failed}}) {
        CAPTURE(row.err);
        CHECK(mt::tag_kind_of_errno(row.err) == row.kind);
    }
    // the same table through a set that fails: the answer carries the kind and no stamp
    FileOps ops;
    ops.set_err = EACCES;
    const auto got = mt::write_tag(ops, kValue, ops.hashed(), nullptr, kStop);
    CHECK(got.kind == WalkTagKind::access_denied);
    CHECK(got.stamp == FileStamp{});
    CHECK(ops.set_calls == 1);
    CHECK_FALSE(ops.attr.has_value());
}

TEST_CASE("mac file tag: an empty or over-cap value is refused before any call", "[mac_file_tag][agent]") {
    for (const std::string& value : {std::string{}, std::string(mt::kBufferBytes + 1, 'v')}) {
        FileOps ops;
        const auto got = mt::write_tag(ops, value, ops.hashed(), nullptr, kStop);
        CAPTURE(value.size());
        CHECK(got.kind == WalkTagKind::failed);
        CHECK(ops.get_calls == 0);
        CHECK(ops.set_calls == 0);
        CHECK(ops.stamp_calls == 0);
    }
    // the cap itself is a value
    FileOps ops;
    const auto got = mt::write_tag(ops, std::string(mt::kBufferBytes, 'v'), ops.hashed(), nullptr, kStop);
    CHECK(got.kind == WalkTagKind::written);
}

TEST_CASE("mac file tag: a stamp that differs before the compare answers changed with no set",
          "[mac_file_tag][agent]") {
    FileOps ops;
    auto expected = ops.file;
    expected.size += 1;
    const auto got = mt::write_tag(ops, kValue, expected, nullptr, kStop);
    CHECK(got.kind == WalkTagKind::changed);
    CHECK(ops.set_calls == 0);
    CHECK(ops.get_calls == 0); // the compare read is not made over a file that already moved

    // the change time is part of the stamp the hash returned
    FileOps ctime;
    auto later = ctime.file;
    later.ctime_s -= 1;
    CHECK(mt::write_tag(ctime, kValue, later, nullptr, kStop).kind == WalkTagKind::changed);
    CHECK(ctime.set_calls == 0);

    // a stamp that cannot be taken is failed, with no set
    FileOps none;
    none.fail_stamp_from = 1;
    CHECK(mt::write_tag(none, kValue, none.hashed(), nullptr, kStop).kind == WalkTagKind::failed);
    CHECK(none.set_calls == 0);
}

TEST_CASE("mac file tag: a file that moves after the comparison read answers changed with no set",
          "[mac_file_tag][agent]") {
    // No attribute: the stamp taken after the comparison read (the second stamp) is the guard before the set.
    FileOps absent;
    const auto expected = absent.hashed();
    absent.on_stamp = [&absent](int n) {
        if (n == 2)
            absent.file.size += 1;
    };
    const auto after_get = mt::write_tag(absent, kValue, expected, nullptr, kStop);
    CHECK(after_get.kind == WalkTagKind::changed);
    CHECK(after_get.stamp == FileStamp{});
    CHECK(absent.get_calls == 1);
    CHECK(absent.set_calls == 0);

    // Equal bytes: the stamp the comparison read took (the second stamp) must still be the hash's, or the
    // answer is changed and not kept.
    FileOps equal;
    equal.attr = kValue;
    const auto expected_equal = equal.hashed();
    equal.on_stamp = [&equal](int n) {
        if (n == 2)
            equal.file.mtime_s += 1;
    };
    const auto kept_moved = mt::write_tag(equal, kValue, expected_equal, nullptr, kStop);
    CHECK(kept_moved.kind == WalkTagKind::changed);
    CHECK(kept_moved.stamp == FileStamp{});
    CHECK(equal.get_calls == 1);
    CHECK(equal.set_calls == 0);
}

TEST_CASE("mac file tag: equal bytes answer kept with no set", "[mac_file_tag][agent]") {
    FileOps ops;
    ops.attr = kValue;
    const auto got = mt::write_tag(ops, kValue, ops.hashed(), nullptr, kStop);
    CHECK(got.kind == WalkTagKind::kept);
    CHECK(got.stamp == ops.file);
    CHECK(ops.set_calls == 0);

    // bytes that differ by one are not equal: the attribute is set
    FileOps differ;
    differ.attr = kValue;
    differ.attr->back() = 'w';
    CHECK(mt::write_tag(differ, kValue, differ.hashed(), nullptr, kStop).kind == WalkTagKind::written);
    CHECK(differ.set_calls == 1);
    CHECK(differ.attr == kValue);

    // a read that fails is failed, with no set
    FileOps failed;
    failed.attr = kValue;
    failed.fail_stamp_from = 2; // the stamp after the get
    CHECK(mt::write_tag(failed, kValue, failed.hashed(), nullptr, kStop).kind == WalkTagKind::failed);
    CHECK(failed.set_calls == 0);

    // an attribute longer than a tag is replaced
    FileOps over;
    over.attr = std::string(mt::kBufferBytes + 20, 'o');
    CHECK(mt::write_tag(over, kValue, over.hashed(), nullptr, kStop).kind == WalkTagKind::written);
    CHECK(over.attr == kValue);
}

TEST_CASE("mac file tag: a stop point reached on the injected clock answers timeout and a raised stop flag "
          "interrupted, each with no set",
          "[mac_file_tag][agent]") {
    FileOps late;
    late.clock = kStop; // the stop point is reached: no set starts
    CHECK(mt::write_tag(late, kValue, late.hashed(), nullptr, kStop).kind == WalkTagKind::timeout);
    CHECK(late.set_calls == 0);

    FileOps just_before;
    just_before.clock = kStop - std::chrono::nanoseconds{1};
    CHECK(mt::write_tag(just_before, kValue, just_before.hashed(), nullptr, kStop).kind == WalkTagKind::written);

    std::atomic<bool> stop{false};
    FileOps flagged;
    flagged.on_stamp = [&stop](int n) {
        if (n == 2) // the stamp taken right before the set
            stop.store(true);
    };
    CHECK(mt::write_tag(flagged, kValue, flagged.hashed(), &stop, kStop).kind == WalkTagKind::interrupted);
    CHECK(flagged.set_calls == 0);

    // a flag that is never raised never cancels, and a null flag never cancels
    std::atomic<bool> quiet{false};
    FileOps run;
    CHECK(mt::write_tag(run, kValue, run.hashed(), &quiet, kStop).kind == WalkTagKind::written);
}

TEST_CASE("mac file tag: a set in flight when the stop point passes and the stop flag rises is answered written, "
          "with one set call",
          "[mac_file_tag][agent]") {
    std::atomic<bool> stop{false};
    FileOps ops;
    const auto expected = ops.file;
    ops.on_set = [&] { // the OS call is entered; time passes and the caller's flag rises while it runs
        ops.clock = kStop + std::chrono::seconds{60};
        stop.store(true);
    };
    const auto got = mt::write_tag(ops, kValue, expected, &stop, kStop);
    CHECK(got.kind == WalkTagKind::written);
    CHECK(ops.set_calls == 1);
    CHECK(got.stamp == ops.file); // the post-set stamp
    CHECK_FALSE(got.stamp == expected);
    CHECK(ops.attr == kValue);

    // the retry over the same file: its hash stamp is the post-set one, and the stored bytes are equal, so no set
    const auto hashed_again = ops.file;
    const auto retry = mt::write_tag(ops, kValue, hashed_again, nullptr, kStop + std::chrono::seconds{600});
    CHECK(retry.kind == WalkTagKind::kept);
    CHECK(ops.set_calls == 1);

    // a value that differs is set once
    std::string other = kValue;
    other[0] = 'z';
    const auto changed_value = mt::write_tag(ops, other, ops.hashed(), nullptr, kStop + std::chrono::seconds{600});
    CHECK(changed_value.kind == WalkTagKind::written);
    CHECK(ops.set_calls == 2);
    CHECK(ops.attr == other);
}

TEST_CASE("mac file tag: a set makes one call and returns the post-set stamp; a moved size or mtime after it "
          "answers changed",
          "[mac_file_tag][agent]") {
    FileOps ops;
    const auto expected = ops.file;
    const auto got = mt::write_tag(ops, kValue, expected, nullptr, kStop);
    CHECK(got.kind == WalkTagKind::written);
    CHECK(ops.set_calls == 1);
    CHECK(ops.last_set == kValue);
    CHECK(got.stamp == ops.file);
    CHECK(got.stamp.ctime_s == expected.ctime_s + 1);
    CHECK(got.stamp.size == expected.size);
    CHECK(got.stamp.mtime_s == expected.mtime_s);

    // each of device, file id, size and modification time moving across the set is `changed`
    const auto moved = [&](auto edit) {
        FileOps o;
        o.on_set = [&o, edit] { edit(o.file); };
        const FileStamp hashed = o.file; // a copy: the hash's stamp does not move with the file
        const auto r = mt::write_tag(o, kValue, hashed, nullptr, kStop);
        CHECK(o.set_calls == 1); // the attribute is on the file
        CHECK(r.stamp == FileStamp{});
        return r.kind;
    };
    CHECK(moved([](FileStamp& f) { f.size += 1; }) == WalkTagKind::changed);
    CHECK(moved([](FileStamp& f) { f.mtime_s += 1; }) == WalkTagKind::changed);
    CHECK(moved([](FileStamp& f) { f.mtime_ns += 1; }) == WalkTagKind::changed);
    CHECK(moved([](FileStamp& f) { f.id += 1; }) == WalkTagKind::changed);
    CHECK(moved([](FileStamp& f) { f.dev += 1; }) == WalkTagKind::changed);
}

TEST_CASE("mac file tag: a set or stamp that throws, or a post-set stamp that cannot be taken, answers failed",
          "[mac_file_tag][agent]") {
    FileOps set;
    set.throw_set = true;
    const auto thrown = mt::write_tag(set, kValue, set.hashed(), nullptr, kStop);
    CHECK(thrown.kind == WalkTagKind::failed);
    CHECK(set.set_calls == 1);

    FileOps stamp;
    stamp.throw_stamp = true;
    CHECK(mt::write_tag(stamp, kValue, stamp.hashed(), nullptr, kStop).kind == WalkTagKind::failed);
    CHECK(stamp.set_calls == 0);

    // the set landed and the stamp after it cannot be taken: failed with no stamp, and the set was made once
    FileOps after;
    after.fail_stamp_from = 3; // before, again, after
    const auto lost = mt::write_tag(after, kValue, after.hashed(), nullptr, kStop);
    CHECK(lost.kind == WalkTagKind::failed);
    CHECK(lost.stamp == FileStamp{});
    CHECK(after.set_calls == 1);
}

TEST_CASE("mac file tag: a volume's UUID folds to one non-zero 64-bit identity", "[mac_file_tag][agent]") {
    std::array<unsigned char, 16> zero{};
    CHECK(mt::fold_volume_uuid(zero) == 0); // no UUID: no identity, so the volume is not tagged
    std::array<unsigned char, 16> uuid{0x6B, 0xA7, 0xB8, 0x10, 0x9D, 0xAD, 0x41, 0xD1,
                                       0x80, 0xB4, 0x00, 0xC0, 0x4F, 0xD4, 0x30, 0xC8};
    CHECK(mt::fold_volume_uuid(uuid) == (0x6BA7B8109DAD41D1ULL ^ 0x80B400C04FD430C8ULL));
    // either half moves the identity
    auto first = uuid;
    first[0] ^= 1;
    auto second = uuid;
    second[15] ^= 1;
    CHECK(mt::fold_volume_uuid(first) != mt::fold_volume_uuid(uuid));
    CHECK(mt::fold_volume_uuid(second) != mt::fold_volume_uuid(uuid));
}

#if defined(__APPLE__)

namespace {

/// A temp directory and one file in it, held open read-write. `apfs` is false when the directory's volume is not
/// APFS (the real rows then SKIP, naming the filesystem: a temp directory is not always APFS and the unit tests
/// never require one).
struct RealFile {
    yuzu::test::TempDir dir{"yuzu_test_mac_tag_"};
    std::filesystem::path path;
    ag::ScopedFd fd;
    std::string fs;

    RealFile() {
        std::filesystem::create_directories(dir.path);
        path = dir.path / "tagged.bin";
        std::ofstream{path, std::ios::binary} << "some file content";
        fd = ag::ScopedFd{::open(path.c_str(), O_RDWR)};
        fs = mt::FdTagOps{fd.get()}.volume().fs;
    }
    [[nodiscard]] mt::FdTagOps ops() const { return mt::FdTagOps{fd.get()}; }
    [[nodiscard]] bool apfs() const { return fs == "apfs"; }
};

} // namespace

TEST_CASE("mac file tag [real]: the descriptor's volume facts for a file and a directory", "[mac_file_tag][real]") {
    RealFile f;
    REQUIRE(f.fd.get() >= 0);
    if (!f.apfs())
        SKIP("the temp directory is on " + f.fs + ", not apfs");
    const auto file = f.ops().volume();
    CHECK(file.read);
    CHECK(file.regular);
    CHECK(file.fs == "apfs");
    CHECK_FALSE(file.read_only);
    CHECK(file.id != 0);
    CHECK(mt::mac_tag_refusal_of(file, true) == WalkTagKind::none);

    ag::ScopedFd dir{::open(f.dir.path.c_str(), O_RDONLY)};
    REQUIRE(dir.get() >= 0);
    const auto directory = mt::FdTagOps{dir.get()}.volume();
    CHECK(directory.read);
    CHECK_FALSE(directory.regular);
    CHECK(directory.id == file.id); // the same volume: the identity is the volume's, not the file's
    CHECK(mt::mac_tag_refusal_of(directory, false) == WalkTagKind::failed);

    // a descriptor that is not open is not read
    CHECK_FALSE(mt::FdTagOps{-1}.volume().read);
}

TEST_CASE("mac file tag [real]: a tag round-trips and a foreign attribute beside it is unchanged",
          "[mac_file_tag][real]") {
    RealFile f;
    REQUIRE(f.fd.get() >= 0);
    if (!f.apfs())
        SKIP("the temp directory is on " + f.fs + ", not apfs");
    const std::string foreign = "com.yuzu.test.foreign";
    const std::string foreign_bytes = "not ours \x01\x02";
    REQUIRE(::fsetxattr(f.fd.get(), foreign.c_str(), foreign_bytes.data(), foreign_bytes.size(), 0, 0) == 0);

    auto ops = f.ops();
    CHECK(mt::read_tag(ops).state == WalkTagAttrState::absent);

    const auto hashed = *ops.stamp();
    const auto wrote = mt::write_tag(ops, kValue, hashed, nullptr, ops.now() + std::chrono::seconds{30});
    REQUIRE(wrote.kind == WalkTagKind::written);
    CHECK(wrote.stamp == *ops.stamp()); // the post-set stamp is the file's stamp now, change time included
    CHECK(wrote.stamp.ctime_s * 1000000000 + wrote.stamp.ctime_ns >= hashed.ctime_s * 1000000000 + hashed.ctime_ns);

    const auto read = mt::read_tag(ops);
    CHECK(read.state == WalkTagAttrState::value);
    CHECK(read.value == kValue);
    CHECK(read.stamp == wrote.stamp);

    // the attribute beside ours is byte-equal
    std::array<char, 64> back{};
    const auto n = ::fgetxattr(f.fd.get(), foreign.c_str(), back.data(), back.size(), 0, 0);
    REQUIRE(n == static_cast<ssize_t>(foreign_bytes.size()));
    CHECK(std::string(back.data(), static_cast<std::size_t>(n)) == foreign_bytes);

    // the retry over the file as it stands sets nothing
    const auto kept = mt::write_tag(ops, kValue, *ops.stamp(), nullptr, ops.now() + std::chrono::seconds{30});
    CHECK(kept.kind == WalkTagKind::kept);
}

TEST_CASE("mac file tag [real]: an over-cap value under the tag's name reads oversize and a write replaces it",
          "[mac_file_tag][real]") {
    RealFile f;
    REQUIRE(f.fd.get() >= 0);
    if (!f.apfs())
        SKIP("the temp directory is on " + f.fs + ", not apfs");
    const std::string big(200, 'b');
    REQUIRE(::fsetxattr(f.fd.get(), std::string{mt::kMacFileTagName}.c_str(), big.data(), big.size(), 0, 0) == 0);

    auto ops = f.ops();
    const auto read = mt::read_tag(ops);
    CHECK(read.state == WalkTagAttrState::oversize);
    CHECK(read.value.empty());

    const auto wrote = mt::write_tag(ops, kValue, *ops.stamp(), nullptr, ops.now() + std::chrono::seconds{30});
    CHECK(wrote.kind == WalkTagKind::written);
    const auto again = mt::read_tag(ops);
    CHECK(again.state == WalkTagAttrState::value);
    CHECK(again.value == kValue);
}

#endif // __APPLE__
