/**
 * test_certificates_resume_counting.cpp -- what a resumed read of the certificates actions does not pay again: the
 * listings of a directory a slice walks, the files a batch reads, the pages of a keyed store, the rows of a protocols
 * source and the key derivations of one scan. Every case counts the calls made through a fake boundary
 * (tests/unit/certificates_counting_fakes.hpp) and asserts the exact count, never a time. Pure: no OS call, no
 * file, no process, no clock.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - listing memo: a kept listing that is not served (a directory listed again by every walk of a slice), a served page
 *    that is not the entries above the floor, a floor served that is not in the page, an error or a page the stop cut
 *    kept, and a kept page that outgrows the cap fail [listing_memo].
 */

#include <catch2/catch_test_macros.hpp>

#include <base64.hpp>
#include <certificates_discover.hpp>

#include "certificates_counting_fakes.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cd = yuzu::certificates_discover;
namespace cc = yuzu::test::certcount;
namespace fsw = yuzu::shared::fs_walk;

namespace {

/// A file of one certificate block: the bytes between the markers are `seed` and nothing a decoder reads, so two seeds are
/// two objects.
std::string pem_file(std::size_t seed) {
    const std::string der = "certificate-" + std::to_string(seed);
    const std::string b64 = yuzu::shared::base64_encode(der);
    return "-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n";
}

std::string name_of(std::size_t n) {
    std::string digits = std::to_string(n);
    return "f" + std::string(8 - digits.size(), '0') + digits + ".pem";
}

fsw::ListResult page_of(std::initializer_list<const char*> names, bool truncated) {
    fsw::ListResult r;
    for (const char* n : names) {
        fsw::DirEntry e;
        e.name = n;
        e.type = fsw::DirEntry::Type::file;
        r.entries.push_back(std::move(e));
    }
    r.truncated = truncated;
    r.dev = 1;
    r.file_id = 7;
    return r;
}

std::vector<std::string> names_in(const fsw::ListResult& r) {
    std::vector<std::string> out;
    for (const auto& e : r.entries)
        out.push_back(e.name);
    return out;
}

} // namespace

TEST_CASE("listing memo: a kept page serves the entries above a floor that is its own or one of its names",
          "[certificates_resume][listing_memo]") {
    cd::detail::ListingMemo memo;
    memo.keep("/r", fsw::ListFloor{}, 3, page_of({"a", "b", "c"}, true));
    SECTION("the page's own floor serves the whole page") {
        const auto whole = memo.serve("/r", fsw::ListFloor{}, 3);
        REQUIRE(whole.has_value());
        CHECK(names_in(*whole) == std::vector<std::string>{"a", "b", "c"});
        CHECK(whole->truncated);
        CHECK(whole->file_id == 7);
    }
    SECTION("a name of the page serves what sorts above it, cut where the kept page was") {
        const auto above = memo.serve("/r", fsw::ListFloor{"a", false}, 3);
        REQUIRE(above.has_value());
        CHECK(names_in(*above) == std::vector<std::string>{"b", "c"});
        CHECK(above->truncated);
        const auto from = memo.serve("/r", fsw::ListFloor{"b", true}, 3);
        REQUIRE(from.has_value());
        CHECK(names_in(*from) == std::vector<std::string>{"b", "c"});
    }
    SECTION("the last name of a truncated page has more beyond it: it is listed again") {
        CHECK_FALSE(memo.serve("/r", fsw::ListFloor{"c", false}, 3).has_value());
    }
    SECTION("a floor that is not a name of the page, another directory and another cap are listed again") {
        CHECK_FALSE(memo.serve("/r", fsw::ListFloor{"aa", false}, 3).has_value());
        CHECK_FALSE(memo.serve("/r", fsw::ListFloor{"0", false}, 3).has_value());
        CHECK_FALSE(memo.serve("/r/x", fsw::ListFloor{}, 3).has_value());
        CHECK_FALSE(memo.serve("/r", fsw::ListFloor{}, 4).has_value());
        CHECK_FALSE(memo.serve("/r", 3).has_value()); // a page is not a whole listing
    }
}

TEST_CASE("listing memo: the last page of a directory serves an empty remainder, a whole listing is served as it was",
          "[certificates_resume][listing_memo]") {
    cd::detail::ListingMemo memo;
    memo.keep("/r", fsw::ListFloor{}, 8, page_of({"a", "b"}, false));
    const auto rest = memo.serve("/r", fsw::ListFloor{"b", false}, 8);
    REQUIRE(rest.has_value());
    CHECK(rest->entries.empty());
    CHECK_FALSE(rest->truncated);
    memo.keep("/r", 8, page_of({"x", "y", "z"}, false));
    const auto whole = memo.serve("/r", 8);
    REQUIRE(whole.has_value());
    CHECK(names_in(*whole) == std::vector<std::string>{"x", "y", "z"});
    CHECK_FALSE(memo.serve("/r", 9).has_value());
}

TEST_CASE("listing memo: an error and a page the stop cut are never kept, a listing of another branch drops the rest",
          "[certificates_resume][listing_memo]") {
    cd::detail::ListingMemo memo;
    fsw::ListResult failed = page_of({"a"}, false);
    failed.error = true;
    memo.keep("/r", fsw::ListFloor{}, 8, failed);
    fsw::ListResult cut = page_of({"a"}, false);
    cut.error = true;
    cut.cause = fsw::ListError::interrupted;
    memo.keep("/r", fsw::ListFloor{}, 8, cut);
    CHECK_FALSE(memo.serve("/r", fsw::ListFloor{}, 8).has_value());

    memo.keep("/r", fsw::ListFloor{}, 8, page_of({"a", "b"}, false));
    memo.keep("/r/a", fsw::ListFloor{}, 8, page_of({"x"}, false)); // below it: both are kept
    CHECK(memo.serve("/r", fsw::ListFloor{}, 8).has_value());
    CHECK(memo.serve("/r/a", fsw::ListFloor{}, 8).has_value());
    memo.keep("/r/b", fsw::ListFloor{}, 8, page_of({"y"}, false)); // a sibling: /r/a is no longer on the path
    CHECK(memo.serve("/r", fsw::ListFloor{}, 8).has_value());
    CHECK(memo.serve("/r/b", fsw::ListFloor{}, 8).has_value());
    CHECK_FALSE(memo.serve("/r/a", fsw::ListFloor{}, 8).has_value());
    memo.keep("/q", fsw::ListFloor{}, 8, page_of({"z"}, false)); // another root: nothing above it
    CHECK_FALSE(memo.serve("/r", fsw::ListFloor{}, 8).has_value());
    CHECK(memo.serve("/q", fsw::ListFloor{}, 8).has_value());
}

TEST_CASE("listing memo: a listing is kept only while the kept ones fit the cap the walker holds",
          "[certificates_resume][listing_memo]") {
    cd::detail::ListingMemo memo;
    // one name of the cap's own size, so the charge alone is over what the walker may hold
    fsw::ListResult huge = page_of({}, false);
    fsw::DirEntry big;
    big.name = std::string(fsw::kMaxOrderedRetainedBytes + 1, 'n');
    huge.entries.push_back(std::move(big));
    memo.keep("/r", fsw::ListFloor{}, 8, huge);
    CHECK_FALSE(memo.serve("/r", fsw::ListFloor{}, 8).has_value());
    memo.keep("/r", fsw::ListFloor{}, 8, page_of({"a"}, false));
    CHECK(memo.serve("/r", fsw::ListFloor{}, 8).has_value());
}

TEST_CASE("one slice lists a directory once however many walks it makes in it; a reader made again lists again",
          "[certificates_resume][listing_memo]") {
    cc::CountingFs tree;
    for (std::size_t n = 0; n < 6; ++n)
        tree.add("/r/" + name_of(n), pem_file(n));
    const cd::FileLeg leg = tree.leg();
    const cd::ReadFn read = cd::file_reader(cc::counting_root("/r"), leg);
    const cc::WalkedSource walked = cc::walk_source(read);
    CHECK(walked.items.size() == 6);
    CHECK(tree.pages_of("/r") == 1); // every walk after the first starts above a name of the page it kept
    CHECK(tree.lists_of("/r") == 0);
    const cd::ReadFn again = cd::file_reader(cc::counting_root("/r"), leg);
    const cc::WalkedSource second = cc::walk_source(again);
    CHECK(second.items.size() == 6);
    CHECK(tree.pages_of("/r") == 2);
}

TEST_CASE("one slice lists a directory once through the whole listing seam too", "[certificates_resume][listing_memo]") {
    cc::CountingFs tree;
    tree.paged = false;
    for (std::size_t n = 0; n < 6; ++n)
        tree.add("/r/" + name_of(n), pem_file(n));
    const cd::FileLeg leg = tree.leg();
    const cd::ReadFn read = cd::file_reader(cc::counting_root("/r", {}, false), leg);
    const cc::WalkedSource walked = cc::walk_source(read);
    CHECK(walked.items.size() == 6);
    CHECK(tree.lists_of("/r") == 1);
}

TEST_CASE("50,000 files the name alone decides give their gaps in 51 walks of one listing and read no file",
          "[certificates_resume][batch]") {
    cc::CountingFs tree;
    constexpr std::size_t kFiles = 50'000;
    for (std::size_t n = 0; n < kFiles; ++n)
        tree.add("/r/" + name_of(n));
    const cd::FileLeg leg = tree.leg();
    const cd::ReadFn read = cd::file_reader(cc::counting_root("/r", [](const std::string&) { return cd::Admit::unsupported; }), leg);
    const cc::WalkedSource walked = cc::walk_source(read);
    CHECK(walked.items.empty());
    CHECK_FALSE(walked.no_progress);
    REQUIRE(walked.gaps.size() == kFiles);
    CHECK(walked.gaps.front().at == "/r/" + name_of(0));
    CHECK(walked.gaps.back().at == "/r/" + name_of(kFiles - 1));
    for (const cd::SourceStatus& gap : walked.gaps)
        CHECK(gap.reason.view() == "format_unsupported");
    CHECK(walked.reads == (kFiles + cd::kBatchCandidates - 1) / cd::kBatchCandidates); // 51: 999 candidates a walk
    CHECK(walked.reads == 51);
    CHECK(tree.pages_of("/r") == 1);
    CHECK(tree.total_reads() == 0);
}

TEST_CASE("a path too long for a row is a gap that does not end the walk; the files beside it are read in the same call",
          "[certificates_resume][batch]") {
    cc::CountingFs tree;
    std::string deep = "/r";
    for (int level = 0; level < 6; ++level) // a path over the identity bound, below the walker's own limits
        deep += "/" + std::string(700, static_cast<char>('a' + level));
    REQUIRE(deep.size() > yuzu::shared::cert::kMaxIdentityFieldBytes - 10);
    tree.add("/r/a.pem", pem_file(1));
    tree.add(deep + "/long-name-" + std::string(100, 'z') + ".pem", pem_file(2));
    tree.add("/r/z.pem", pem_file(3));
    cd::FileRoot root = cc::counting_root("/r");
    root.depth = 8;
    const cd::FileLeg leg = tree.leg();
    const cd::ReadFn read = cd::file_reader(std::move(root), leg);
    const cc::WalkedSource walked = cc::walk_source(read);
    REQUIRE(walked.gaps.size() == 1);
    CHECK(walked.gaps[0].reason.view() == "name_too_long");
    CHECK(walked.gaps[0].at.size() > yuzu::shared::cert::kMaxIdentityFieldBytes);
    CHECK(walked.items.size() == 2); // a.pem and z.pem
    CHECK(tree.total_reads() == 2);  // the long one was never opened
}
