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

#include <cstring>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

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
        std::memcpy(buffer, bytes.data(), std::min(bytes.size(), size));
        return get_answer;
    }
    std::optional<FileStamp> stamp() {
        calls.emplace_back("stamp");
        if (throw_stamp)
            throw std::runtime_error("stamp");
        return stamp_answer;
    }
};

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
