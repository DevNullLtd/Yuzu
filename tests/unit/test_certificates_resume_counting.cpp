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
 *  - batch: a name-decided candidate that ends the walk, a walk that is not ended at the 999th candidate, a position that
 *    names its candidates by name instead of by count, a guard that is not the one of the file before the item (it is
 *    computed after the file is passed, not before), and a mismatch or a shrunk directory that is not a restart fail
 *    [batch].
 */

#include <catch2/catch_test_macros.hpp>

#include <base64.hpp>
#include <certificates_discover.hpp>
#include <protocols_action.hpp>

#include "cert_corpus_fixtures.hpp"
#include "certificates_counting_fakes.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace cd = yuzu::certificates_discover;
namespace cp = yuzu::certificates_protocols;
namespace cc = yuzu::test::certcount;
namespace sc = yuzu::shared::cert;
namespace st = yuzu::shared::sealed_token;
namespace fsw = yuzu::shared::fs_walk;
namespace corpus = yuzu::test::certcorpus;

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
    memo.keep("/r/b", fsw::ListFloor{}, 8, page_of({"y"}, false)); // a sibling: /r/a is not on the path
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

namespace {

/// What an item names: its file and its place in it.
std::string place_of(const cd::Item& item) {
    return item.occ.store_or_path + "#" + std::to_string(item.occ.ordinal);
}

std::vector<std::string> places_of(const std::vector<cd::Item>& items, std::size_t from = 0) {
    std::vector<std::string> out;
    for (std::size_t i = from; i < items.size(); ++i)
        out.push_back(place_of(items[i]));
    return out;
}

cc::CountingFs ten_files() {
    cc::CountingFs tree;
    for (std::size_t n = 0; n < 10; ++n)
        tree.add("/r/" + name_of(n), pem_file(n));
    return tree;
}

} // namespace

TEST_CASE("2,500 files of one page over several batches list the page once in the slice and once in each later slice",
          "[certificates_resume][batch]") {
    cc::CountingFs tree;
    constexpr std::size_t kFiles = 2'500;
    for (std::size_t n = 0; n < kFiles; ++n)
        tree.add("/r/" + name_of(n), pem_file(n));
    const cd::FileLeg leg = tree.leg();
    const cd::ReadFn read = cd::file_reader(cc::counting_root("/r"), leg);
    const cc::WalkedSource walked = cc::walk_source(read, 256);
    REQUIRE(walked.items.size() == kFiles);
    CHECK(walked.reads == (kFiles + 255) / 256); // a read delivers a batch of the 256 the driver asks for
    CHECK(tree.pages_of("/r") == 1);
    CHECK(tree.total_reads() == kFiles); // each file is read once
    CHECK_FALSE(walked.restarted);
    // a later slice is a reader made again, resumed at a position the slice before ended at: it lists once, from that floor
    const std::size_t at = 5;
    const cd::ReadFn later = cd::file_reader(cc::counting_root("/r"), leg);
    const cc::WalkedSource rest = cc::walk_source(later, 256, 1u << 24, walked.positions[at]);
    CHECK(tree.pages_of("/r") == 2);
    CHECK(places_of(rest.items) == places_of(walked.items, at * 256));
    CHECK(tree.total_reads() == kFiles + (kFiles - at * 256)); // the files before the position are not read again
}

TEST_CASE("1,200 files that give nothing, then a productive file: the first read ends at candidate 999 with a moved position, no "
          "try and no no_progress",
          "[certificates_resume][batch]") {
    cc::CountingFs tree;
    for (std::size_t n = 0; n < 1'200; ++n)
        tree.add("/r/" + name_of(n), "not a certificate file\n");
    tree.add("/r/" + name_of(1'200), pem_file(1'200));
    const cd::FileLeg leg = tree.leg();
    const cd::ReadFn read = cd::file_reader(cc::counting_root("/r"), leg);
    const cd::Chunk first = read("", 256, 1u << 24);
    REQUIRE(first.ok);
    CHECK(first.items.empty());
    CHECK_FALSE(first.finished);
    CHECK_FALSE(first.interrupted);
    CHECK_FALSE(first.end_position.empty());
    const auto moved = cd::detail::decode_file_pos(first.end_position);
    REQUIRE(moved.has_value());
    CHECK(moved->tries == 0);
    CHECK(moved->pos.after == name_of(998)); // the walker's own position after the 999th candidate
    CHECK(tree.total_reads() == cd::kBatchCandidates);
    const cc::WalkedSource walked = cc::walk_source(read, 256, 1u << 24, first.end_position);
    CHECK_FALSE(walked.no_progress);
    REQUIRE(walked.items.size() == 1);
    CHECK(walked.items[0].occ.store_or_path == "/r/" + name_of(1'200));
    CHECK(walked.reads == 1);
    CHECK(tree.total_reads() == 1'201);
    CHECK(tree.pages_of("/r") == 1);
}

TEST_CASE("a resume at the position of any item of a batch gives the rest of the files, none twice and none missed",
          "[certificates_resume][batch]") {
    cc::CountingFs tree = ten_files();
    // the third file is a bundle of three objects: a position inside it is a position of its objects
    tree.add("/r/" + name_of(2), pem_file(20) + pem_file(21) + pem_file(22));
    const cd::FileLeg leg = tree.leg();
    const cc::WalkedSource whole = cc::walk_source(cd::file_reader(cc::counting_root("/r"), leg), 256);
    REQUIRE(whole.items.size() == 12);
    for (std::size_t k = 0; k < whole.items.size(); ++k) {
        INFO("resumed at item " << k);
        const std::string position = whole.items[k].position_before;
        const cc::WalkedSource rest = cc::walk_source(cd::file_reader(cc::counting_root("/r"), leg), 256, 1u << 24, position);
        CHECK_FALSE(rest.restarted);
        CHECK(places_of(rest.items) == places_of(whole.items, k));
    }
    // the position of an item after a file the batch read carries the count of the files before it and no name
    const auto at_bundle = cd::detail::decode_file_pos(whole.items[4].position_before);
    REQUIRE(at_bundle.has_value());
    CHECK(at_bundle->passed == 2);
    CHECK(at_bundle->skip == 2); // the third object of the bundle
    CHECK(at_bundle->guard.size() == cd::kPosGuardHex);
}

TEST_CASE("a resume inside a bundle, after files the batch passed, drops the objects delivered and restarts a file whose stamp moved",
          "[certificates_resume][batch]") {
    cc::CountingFs tree = ten_files();
    tree.add("/r/" + name_of(2), pem_file(20) + pem_file(21) + pem_file(22));
    const cd::FileLeg leg = tree.leg();
    const cc::WalkedSource whole = cc::walk_source(cd::file_reader(cc::counting_root("/r"), leg), 256);
    REQUIRE(whole.items.size() == 12);
    const std::string position = whole.items[3].position_before; // the second object of the bundle, after two files
    const auto pos = cd::detail::decode_file_pos(position);
    REQUIRE(pos.has_value());
    CHECK(pos->passed == 2);
    CHECK(pos->skip == 1);
    const cc::WalkedSource same = cc::walk_source(cd::file_reader(cc::counting_root("/r"), leg), 256, 1u << 24, position);
    CHECK_FALSE(same.restarted);
    CHECK(places_of(same.items) == places_of(whole.items, 3));
    // the bundle is written again with the same objects: its stamp moved, so it is read from its first object
    tree.add("/r/" + name_of(2), pem_file(20) + pem_file(21) + pem_file(22) + "# touched\n");
    const cc::WalkedSource again = cc::walk_source(cd::file_reader(cc::counting_root("/r"), leg), 256, 1u << 24, position);
    CHECK(again.restarted);
    CHECK(places_of(again.items) == places_of(whole.items, 2));
    // and a bundle that gives another count of objects is read from its start too
    tree.add("/r/" + name_of(2), pem_file(20) + pem_file(21));
    const cc::WalkedSource fewer = cc::walk_source(cd::file_reader(cc::counting_root("/r"), leg), 256, 1u << 24, position);
    CHECK(fewer.restarted);
    CHECK(places_of(fewer.items).front() == "/r/" + name_of(2) + "#0");
}

TEST_CASE("a file removed or added below a position inside a batch gives duplicates and skips nothing",
          "[certificates_resume][batch]") {
    cc::CountingFs tree = ten_files();
    const cd::FileLeg leg = tree.leg();
    const cc::WalkedSource whole = cc::walk_source(cd::file_reader(cc::counting_root("/r"), leg), 256);
    REQUIRE(whole.items.size() == 10);
    const std::string position = whole.items[4].position_before; // passed 4, the guard of the fourth file
    const std::vector<std::string> from_cursor = places_of(whole.items, 4);
    SECTION("a file removed below the position") {
        tree.files.erase("/r/" + name_of(1));
        const cc::WalkedSource rest = cc::walk_source(cd::file_reader(cc::counting_root("/r"), leg), 256, 1u << 24, position);
        CHECK(rest.restarted);
        const auto got = places_of(rest.items);
        CHECK(std::ranges::find(got, "/r/" + name_of(4) + "#0") != got.end()); // the file at the cursor
        for (const std::string& want : from_cursor)
            CHECK(std::ranges::find(got, want) != got.end());
        CHECK(std::ranges::find(got, "/r/" + name_of(0) + "#0") != got.end()); // a file before it is read again: a duplicate
    }
    SECTION("a file added below the position") {
        tree.add("/r/f00000000a.pem", pem_file(99));
        const cc::WalkedSource rest = cc::walk_source(cd::file_reader(cc::counting_root("/r"), leg), 256, 1u << 24, position);
        CHECK(rest.restarted);
        const auto got = places_of(rest.items);
        for (const std::string& want : from_cursor)
            CHECK(std::ranges::find(got, want) != got.end());
        CHECK(std::ranges::find(got, "/r/f00000000a.pem#0") != got.end()); // the new file is read, not missed
    }
    SECTION("the files below the position all removed: fewer candidates than the position passed") {
        for (std::size_t n = 1; n < 10; ++n)
            tree.files.erase("/r/" + name_of(n));
        const cc::WalkedSource rest = cc::walk_source(cd::file_reader(cc::counting_root("/r"), leg), 256, 1u << 24, position);
        CHECK(rest.restarted);
        CHECK(places_of(rest.items) == std::vector<std::string>{"/r/" + name_of(0) + "#0"});
    }
    SECTION("nothing changed: the guard matches, no restart") {
        const cc::WalkedSource rest = cc::walk_source(cd::file_reader(cc::counting_root("/r"), leg), 256, 1u << 24, position);
        CHECK_FALSE(rest.restarted);
        CHECK(places_of(rest.items) == places_of(whole.items, 4));
    }
}

TEST_CASE("a read that restarts names where the source goes on if the driver gives the restart up", "[certificates_resume][give_up]") {
    cc::CountingFs tree;
    std::size_t seed = 0;
    for (const char* path : {"/r/a/x/f1.pem", "/r/a/x/f2.pem", "/r/a/y/g.pem", "/r/b/h.pem"})
        tree.add(path, pem_file(++seed));
    const cd::FileLeg leg = tree.leg();
    // the position a first read of one item ends at: inside /r/a/x, below two directories
    const cd::Chunk first = cd::file_reader(cc::counting_root("/r"), leg)("", 1, 1u << 24);
    REQUIRE(first.ok);
    REQUIRE(first.items.size() == 1);
    const std::string position = first.end_position;
    const auto at = cd::detail::decode_file_pos(position);
    REQUIRE(at.has_value());
    REQUIRE(at->pos.dirs.size() == 2);
    const auto read_at = [&] { return cd::file_reader(cc::counting_root("/r"), leg)(position, 1, 1u << 24); };
    const auto give_up_pos = [](const cd::Chunk& c) {
        REQUIRE(c.give_up.has_value());
        const auto decoded = cd::detail::decode_file_pos(c.give_up->position);
        REQUIRE(decoded.has_value());
        return *decoded;
    };
    SECTION("nothing replaced: no restart, nothing to give up") {
        const cd::Chunk c = read_at();
        CHECK_FALSE(c.restarted);
        CHECK_FALSE(c.give_up.has_value());
    }
    SECTION("the innermost directory replaced: the source goes on in its parent, after it") {
        tree.replace_dir("/r/a/x");
        const cd::Chunk c = read_at();
        CHECK(c.restarted);
        REQUIRE(c.give_up.has_value());
        CHECK(c.give_up->path == "/r/a/x");
        const auto p = give_up_pos(c);
        REQUIRE(p.pos.dirs.size() == 1);
        CHECK(p.pos.dirs[0].name == "a");
        CHECK(p.pos.after == "x");
        CHECK(p.passed == 0);
    }
    SECTION("an outer directory replaced with an inner one: the outermost is the place") {
        tree.replace_dir("/r/a/x");
        tree.replace_dir("/r/a");
        const cd::Chunk c = read_at();
        CHECK(c.restarted);
        REQUIRE(c.give_up.has_value());
        CHECK(c.give_up->path == "/r/a");
        const auto p = give_up_pos(c);
        CHECK(p.pos.dirs.empty());
        CHECK(p.pos.after == "a");
    }
    SECTION("the root replaced: the source ends") {
        tree.replace_dir("/r");
        const cd::Chunk c = read_at();
        CHECK(c.restarted);
        REQUIRE(c.give_up.has_value());
        CHECK(c.give_up->path == "/r");
        CHECK(c.give_up->position.empty());
    }
    SECTION("the position goes on after the place: nothing of the replaced directory is read, the rest of the tree is") {
        tree.replace_dir("/r/a/x");
        const cd::Chunk c = read_at();
        REQUIRE(c.give_up.has_value());
        const cc::WalkedSource rest = cc::walk_source(cd::file_reader(cc::counting_root("/r"), leg), 256, 1u << 24, c.give_up->position);
        CHECK_FALSE(rest.restarted);
        CHECK(places_of(rest.items) == std::vector<std::string>{"/r/a/y/g.pem#0", "/r/b/h.pem#0"});
    }
}

TEST_CASE("a file whose stamp moved names the position after it, and a batch that restarts names its walk's directory",
          "[certificates_resume][give_up]") {
    cc::CountingFs tree = ten_files();
    tree.add("/r/" + name_of(2), pem_file(20) + pem_file(21) + pem_file(22));
    const cd::FileLeg leg = tree.leg();
    const cc::WalkedSource whole = cc::walk_source(cd::file_reader(cc::counting_root("/r"), leg), 256);
    const std::string position = whole.items[3].position_before; // the second object of the bundle, after two files
    SECTION("the bundle's stamp moved") {
        tree.add("/r/" + name_of(2), pem_file(20) + pem_file(21) + pem_file(22) + "# touched\n");
        const cd::Chunk c = cd::file_reader(cc::counting_root("/r"), leg)(position, 256, 1u << 24);
        CHECK(c.restarted);
        REQUIRE(c.give_up.has_value());
        CHECK(c.give_up->path == "/r/" + name_of(2));
        const auto p = cd::detail::decode_file_pos(c.give_up->position);
        REQUIRE(p.has_value());
        CHECK(p->passed == 3); // the two files before it and the file itself
        CHECK(p->guard.size() == cd::kPosGuardHex);
        // read from there, the walk goes on at the file after the bundle and does not restart
        const cc::WalkedSource rest = cc::walk_source(cd::file_reader(cc::counting_root("/r"), leg), 256, 1u << 24, c.give_up->position);
        CHECK_FALSE(rest.restarted);
        REQUIRE_FALSE(rest.items.empty());
        CHECK(places_of(rest.items).front() == "/r/" + name_of(3) + "#0");
    }
    SECTION("a file removed below the position restarts the batch: the walk's directory is the place") {
        tree.files.erase("/r/" + name_of(1));
        const cd::Chunk c = cd::file_reader(cc::counting_root("/r"), leg)(position, 256, 1u << 24);
        CHECK(c.restarted);
        REQUIRE(c.give_up.has_value());
        CHECK(c.give_up->path == "/r"); // the walk started at the root's own listing: the root ends the source
        CHECK(c.give_up->position.empty());
    }
}

namespace {

/// A directory whose page listing asks its stop hook `asks` times and answers interrupted at the last ask, which the leg's
/// stop turns true on: the page a held leg reads names of, the way the POSIX pass polls (one ask before the first name,
/// then one every 1,024 names), without a name read.
struct PassRig {
    cc::CountingFs tree;
    bool stop_up = false;
    bool yielding = false;
    bool keeps = true;
    std::size_t asks = 2;

    cd::FileLeg leg() {
        cd::FileLeg l = tree.leg();
        l.keeps_pass = keeps;
        l.stop = [this] { return stop_up; };
        l.yielding = [this] { return yielding; };
        const auto page = l.fs.list_page;
        l.fs.list_page = [this, page](const std::string& dir, const fsw::ListFloor& floor, std::size_t cap,
                                      const std::function<bool()>& stop) {
            for (std::size_t ask = 1; ask <= asks; ++ask) {
                if (ask == asks)
                    stop_up = true;
                if (stop && stop()) {
                    fsw::ListResult cut;
                    cut.error = true;
                    cut.cause = fsw::ListError::interrupted;
                    return cut;
                }
            }
            return page(dir, floor, cap, stop);
        };
        return l;
    }

    cd::Chunk read(const std::string& position) {
        stop_up = false;
        return cd::file_reader(cc::counting_root("/r"), leg())(position, 256, 1u << 24);
    }
};

cd::detail::FilePos pos_of(const cd::Chunk& c) {
    const auto p = cd::detail::decode_file_pos(c.end_position);
    REQUIRE(p.has_value());
    return *p;
}

} // namespace

TEST_CASE("a page a kept pass was cut in after names were read moves the pass on: no try, and the sixteenth in a row gives the directory up",
          "[certificates_resume][kept_pass]") {
    PassRig rig;
    rig.tree.add("/r/a.pem", pem_file(1));
    std::string position;
    for (std::uint32_t n = 1; n < cd::kMaxPassSlices; ++n) {
        const cd::Chunk c = rig.read(position);
        REQUIRE(c.ok);
        CHECK_FALSE(c.finished);
        CHECK(c.interrupted);
        CHECK_FALSE(c.charged); // nothing was spent: the driver does not take it back
        CHECK(pos_of(c).tries == 0);
        CHECK(pos_of(c).passes == n);
        position = c.end_position;
    }
    const cd::Chunk last = rig.read(position);
    CHECK(last.finished); // the root is the directory given up: the source ends
    REQUIRE(last.gaps.size() == 1);
    CHECK(last.gaps[0].reason.view() == "walk_budget");
    CHECK(last.gaps[0].at == "/r");
}

TEST_CASE("slices that move only a kept pass count no stall: more of them in a row than the stall bound leave the source running",
          "[certificates_resume][kept_pass]") {
    PassRig rig;
    rig.tree.add("/r/a.pem", pem_file(1));
    const cd::ReadFn reader = cd::file_reader(cc::counting_root("/r"), rig.leg());
    cd::Source src;
    src.id = "test:/r";
    src.kind = "file";
    src.read = [&](const std::string& position, std::size_t items, std::size_t bytes) {
        rig.stop_up = false;
        return reader(position, items, bytes);
    };
    std::vector<cd::Source> plan = {src};
    constexpr std::size_t kSlices = cd::kMaxSliceStalls + 4;
    static_assert(kSlices < cd::kMaxPassSlices);
    std::string cursor;
    for (std::size_t n = 1; n <= kSlices; ++n) {
        CAPTURE(n);
        const cc::OneSlice slice = cc::run_one_slice(plan, nullptr, cursor);
        REQUIRE_FALSE(slice.cursor.empty()); // the source is still running
        CHECK(slice.cursor != cursor);       // the pass moved the position on
        CHECK(std::ranges::none_of(slice.rows, [](const std::string& r) { return r.find("no_progress") != std::string::npos; }));
        const auto decoded = cd::decode_cursor(slice.cursor, cc::test_key());
        REQUIRE(decoded.has_value());
        CHECK(decoded->stalls == 0);
        cursor = slice.cursor;
    }
}

TEST_CASE("a page cut at the first ask, or by a leg that keeps no pass, or by the device's load, is not a moved pass",
          "[certificates_resume][kept_pass]") {
    PassRig rig;
    rig.tree.add("/r/a.pem", pem_file(1));
    SECTION("cut at the first ask: a try") {
        rig.asks = 1;
        const cd::Chunk c = rig.read({});
        CHECK(pos_of(c).tries == 1);
        CHECK(pos_of(c).passes == 0);
        CHECK(c.charged);
    }
    SECTION("a leg that keeps no pass: a try each time, and the third gives the directory up as no_progress") {
        rig.keeps = false;
        std::string position;
        for (std::uint32_t n = 1; n < cd::kMaxReadTries; ++n) {
            const cd::Chunk c = rig.read(position);
            CHECK(pos_of(c).tries == n);
            CHECK(pos_of(c).passes == 0);
            position = c.end_position;
        }
        const cd::Chunk last = rig.read(position);
        CHECK(last.finished);
        REQUIRE(last.gaps.size() == 1);
        CHECK(last.gaps[0].reason.view() == "no_progress");
    }
    SECTION("the device's load cut it: no verdict on the position") {
        rig.yielding = true;
        const cd::Chunk c = rig.read({});
        CHECK(pos_of(c).tries == 0);
        CHECK(pos_of(c).passes == 0);
        CHECK_FALSE(c.charged);
    }
}

// ---- the carry: what a slice that ends inside a read does not ask its source for again ----

namespace {

std::vector<cc::SliceRows> slices_of(const cc::SlicesRun& run) {
    return run.slices;
}

/// The most positions a run of slices asked its source for: a source read once per slice at most.
std::size_t distinct_cut_ends(const cc::CountingCarry& carry) {
    std::set<std::string> ends;
    for (const auto& k : carry.kept)
        if (!k.finished)
            ends.insert(k.end_position);
    return ends.size();
}

} // namespace

TEST_CASE("a keyed source of 10,000 certificates reads every page once with the carry and at most one page more per slice without",
          "[certificates_resume][carry]") {
    cc::CountingKeyedStore store;
    for (int i = 0; i < 10000; ++i)
        store.certs.push_back("keyed-certificate-" + std::to_string(i));
    std::vector<cd::Source> plan = {store.source("win:A", "machine")};

    cc::CountingCarry carry;
    const cc::SlicesRun kept = cc::run_slices(plan, &carry);
    REQUIRE(kept.slices.size() > 2);
    CHECK(store.page_calls == 40); // 10,000 over pages of 256: every page once
    CHECK(store.pages_read_again() == 0);
    CHECK(store.items_returned == 10000); // and every certificate read from the store once
    CHECK(carry.hits > 0);
    CHECK(kept.count("cert") == 10000);

    store.page_calls = 0;
    store.items_returned = 0;
    store.reads.clear();
    const cc::SlicesRun again = cc::run_slices(plan, nullptr);
    CHECK(again.slices.size() == kept.slices.size());
    CHECK(store.page_calls <= 40 + again.slices.size()); // one page more for each slice that stood inside one
    CHECK(store.items_returned > 10000); // the certificates of the page a slice stood inside are read again by the next
    CHECK(store.items_returned <= 10000 + again.slices.size() * 256);
    CHECK(cc::scan_equal(slices_of(kept), slices_of(again)));
}

TEST_CASE("a whole list of 4,096 certificates is read once however many slices it takes", "[certificates_resume][carry]") {
    constexpr std::size_t kBlocks = sc::kMaxCertsPerSource;
    std::string pem;
    for (std::size_t i = 0; i < kBlocks; ++i)
        pem += pem_file(i);
    std::size_t reads = 0;
    cd::Source src;
    src.id = "fake:whole";
    src.kind = "user";
    src.read = [&](const std::string& position, std::size_t, std::size_t) {
        ++reads;
        cd::Chunk chunk;
        sc::Budget budget = sc::production_budget(sc::Budget::StopFn{});
        const sc::PemScan scan = sc::scan_pem(pem, budget);
        REQUIRE_FALSE(scan.cut);
        cd::pem_list_chunk(chunk, scan, pem, position, {"user", "fake:whole", "/pem/list", "someone"});
        return chunk;
    };
    std::vector<cd::Source> plan = {src};

    cc::CountingCarry carry;
    const cc::SlicesRun kept = cc::run_slices(plan, &carry);
    REQUIRE(kept.slices.size() > 2);
    CHECK(reads == 1);
    CHECK(kept.count("cert") == kBlocks);
    CHECK_FALSE(carry.holds());

    reads = 0;
    const cc::SlicesRun again = cc::run_slices(plan, nullptr);
    CHECK(reads == again.slices.size()); // without the carry each slice reads the whole list
    CHECK(cc::scan_equal(slices_of(kept), slices_of(again)));
}

TEST_CASE("a whole list of 10,000 is read once for each run the carry holds, never once for each slice",
          "[certificates_resume][carry]") {
    cc::ListSource list;
    list.n = 10000;
    std::vector<cd::Source> plan = {list.source()};
    cc::CountingCarry carry;
    const cc::SlicesRun kept = cc::run_slices(plan, &carry);
    REQUIRE(kept.slices.size() > 3);
    CHECK(kept.count("cert") == 10000);
    CHECK(distinct_cut_ends(carry) >= 1); // the list is longer than a carry holds
    CHECK(list.reads.size() == 1 + distinct_cut_ends(carry)); // the first read, and one more where each carried run ended
    CHECK(list.reads.size() <= (10000 + cd::kMaxCarryItems - 1) / cd::kMaxCarryItems + 1);
    CHECK(list.reads.size() < kept.slices.size());
    for (std::size_t i = 1; i < list.reads.size(); ++i) { // each read after the first is where a carried run ended
        const bool is_end = std::ranges::any_of(carry.kept, [&](const auto& k) { return !k.finished && k.end_position == list.reads[i]; });
        CHECK(is_end);
    }

    list.reads.clear();
    const cc::SlicesRun again = cc::run_slices(plan, nullptr);
    CHECK(list.reads.size() == again.slices.size());
    CHECK(cc::scan_equal(slices_of(kept), slices_of(again)));
}

TEST_CASE("a chunk that met gaps is carried with their state and reason and no place, and the coverage is the one a read gives",
          "[certificates_resume][carry]") {
    cc::ListSource list;
    list.n = 10000;
    list.gaps.push_back({cd::CoverageState::partial, "unreadable_file", "/list/gap-a"});
    list.gaps.push_back({cd::CoverageState::partial, "format_unsupported", "/list/gap-b"});
    std::vector<cd::Source> plan = {list.source()};

    cc::CountingCarry carry;
    const cc::SlicesRun kept = cc::run_slices(plan, &carry);
    REQUIRE(kept.slices.size() > 3);
    REQUIRE_FALSE(carry.kept.empty());
    for (const auto& k : carry.kept) {
        CHECK(k.gaps == 2); // the read's gaps go with its tail
        CHECK(k.gap_places == 0);
    }

    const cc::SlicesRun again = cc::run_slices(plan, nullptr);
    CHECK(cc::scan_equal(slices_of(kept), slices_of(again)));
}

TEST_CASE("a tail of small objects with large properties is carried to the byte bound, and the rest is read again",
          "[certificates_resume][carry]") {
    cc::ListSource list;
    list.n = 80;
    list.props = 4;
    list.prop_bytes = 60u << 10; // 240 KiB of properties on each small object: the entry bound is far off, the byte bound is near
    std::vector<cd::Source> plan = {list.source()};
    const cd::Chunk probe = plan[0].read("pos-0", 1, 1);
    const std::size_t each = cd::carry_charge(probe.items.front());
    const std::size_t fit = cd::kMaxCarryBytes / each;
    REQUIRE(fit > 8);
    REQUIRE(fit < list.n - 8);
    list.reads.clear();

    cc::CountingCarry carry;
    const cc::SlicesRun kept = cc::run_slices(plan, &carry);
    REQUIRE(kept.slices.size() > 3);
    CHECK(kept.count("cert") == list.n);
    REQUIRE_FALSE(carry.kept.empty());
    const auto& cut = carry.kept.front();
    CHECK(cut.items == fit); // the leading run that carry_charge lets in: one item more would pass the bound
    CHECK_FALSE(cut.finished);
    REQUIRE(list.reads.size() == 2); // the first read, and one more where the carried run ended
    CHECK(list.reads[0].empty());
    CHECK(list.reads[1] == cut.end_position);

    list.reads.clear();
    const cc::SlicesRun again = cc::run_slices(plan, nullptr);
    CHECK(list.reads.size() == again.slices.size());
    CHECK(cc::scan_equal(slices_of(kept), slices_of(again)));
}

TEST_CASE("a busy answer keeps the carry: the retry of the same cursor is served the tail and reads no source",
          "[certificates_resume][carry][busy]") {
    cc::ListSource list;
    list.n = 600;
    std::vector<cd::Source> plan = {list.source()};
    cc::CountingCarry carry;
    constexpr std::size_t kSliceBytes = 16u << 10, kTail = 8u << 10; // a slice of a few rows: it ends inside the read
    const cc::OneSlice first = cc::run_one_slice(plan, &carry, {}, kSliceBytes, kTail);
    REQUIRE_FALSE(first.cursor.empty());
    REQUIRE(carry.holds()); // the slice ended inside the read and kept its tail under the cursor it answered with
    const std::size_t reads = list.reads.size();
    const std::size_t hits = carry.hits;

    SECTION("the device's load cut the slice before it moved") {
        const cc::OneSlice busy = cc::run_one_slice(plan, &carry, first.cursor, kSliceBytes, kTail, [](cd::SliceEnv& env) {
            env.stop = [] { return true; };
            env.yield_reason = [] { return std::string_view("cpu"); };
        });
        CHECK(busy.status == "busy");
        CHECK(busy.cursor == first.cursor);
    }
    SECTION("a plan that holds a source whose read did not answer") {
        cd::Source missed;
        missed.id = "fake:zz-missed";
        missed.kind = "file";
        missed.unanswered = "deadline_exceeded";
        std::vector<cd::Source> changed = plan;
        changed.push_back(std::move(missed));
        const cc::OneSlice busy = cc::run_one_slice(changed, &carry, first.cursor, kSliceBytes, kTail);
        CHECK(busy.status == "busy");
        CHECK(busy.cursor == first.cursor);
    }
    CHECK(list.reads.size() == reads); // the busy call read nothing
    CHECK(carry.hits == hits + 1);     // it was served the tail and kept it again
    REQUIRE(carry.holds());
    const cc::OneSlice retry = cc::run_one_slice(plan, &carry, first.cursor, kSliceBytes, kTail);
    CHECK(retry.status == "ok");
    CHECK(carry.hits == hits + 2);
    CHECK(list.reads.size() == reads); // the retry was served from the tail
    CHECK(std::ranges::any_of(retry.rows, [](const std::string& r) { return r.starts_with("cert|"); }));
}

TEST_CASE("a slice that consumed the carry has made its first read: a cut after it spends no try", "[certificates_resume][carry]") {
    cc::ListSource list;
    list.n = 600;
    const std::string end = "list-end";
    std::vector<std::string> asked;
    bool cut_once = true;
    cd::Source src = list.source();
    const cd::ReadFn items = src.read;
    src.read = [&](const std::string& position, std::size_t max_items, std::size_t max_bytes) {
        asked.push_back(position);
        if (position == end || position == "list-end+try") { // the read past the list: the stop cuts it once
            cd::Chunk c;
            c.interrupted = position == end && std::exchange(cut_once, false);
            c.finished = !c.interrupted;
            c.charged = c.interrupted; // the cut that is a try when it is the slice's first read
            c.end_position = c.interrupted ? "list-end+try" : end;
            return c;
        }
        cd::Chunk c = items(position, max_items, max_bytes);
        c.finished = false; // the list goes on at `end`
        c.end_position = end;
        return c;
    };
    std::vector<cd::Source> plan = {src};
    cc::CountingCarry carry;
    const cc::SlicesRun run = cc::run_slices(plan, &carry, 32u << 10, 8u << 10);
    REQUIRE(run.slices.size() > 3);
    CHECK(run.count("cert") == 600);
    CHECK(carry.hits > 0);
    CHECK(std::ranges::count(asked, end) == 2); // cut once, then read
    CHECK(std::ranges::count(asked, "list-end+try") == 0); // the cut spent no try: the next slice asked where this one did
}

TEST_CASE("a resumed scan reads no source before the cursor's, and each source after it once", "[certificates_resume][carry][resume_source]") {
    cc::CountingKeyedStore first, middle, last;
    for (int i = 0; i < 5; ++i)
        first.certs.push_back("first-certificate-" + std::to_string(i));
    for (int i = 0; i < 600; ++i)
        middle.certs.push_back("middle-certificate-" + std::to_string(i));
    for (int i = 0; i < 5; ++i)
        last.certs.push_back("last-certificate-" + std::to_string(i));
    std::vector<cd::Source> plan = {first.source("win:1", "machine"), middle.source("win:2", "machine"), last.source("win:3", "machine")};

    for (const bool with_carry : {true, false}) {
        INFO((with_carry ? "with the carry" : "without it"));
        for (auto* s : {&first, &middle, &last}) {
            s->page_calls = 0;
            s->reads.clear();
        }
        cc::CountingCarry carry;
        const cc::SlicesRun run = cc::run_slices(plan, with_carry ? &carry : nullptr, 20u << 10, 12u << 10);
        REQUIRE(run.slices.size() > 5);
        CHECK(run.count("cert") == 610);
        CHECK(first.page_calls == 1); // read in the first slice and never again, however many slices came after
        CHECK(last.page_calls == 1);  // read once, when the cursor reached it
        if (with_carry) {
            CHECK(middle.page_calls == 3); // 600 over pages of 256
            CHECK(middle.items_returned == 600);
        } else {
            CHECK(middle.page_calls > 3);
            CHECK(middle.items_returned > 600);
        }
    }
}

// ---- protocols: a source is collected once, and what its reads serve from the collection costs no file ----

namespace {

/// The files of a protocols source and what is asked of them: every read of a file is counted by its path, and each read
/// charges the slice's work clock, which runs out when `budget` ticks are spent (the clock restarts with each slice's boundaries).
struct CountingConfig {
    std::size_t files = 0, rows_per_file = 0;
    std::map<std::string, std::size_t> reads; ///< read_file calls by path
    std::size_t bytes_read = 0;
    std::size_t collections = 0; ///< runs of the source's leg
    std::size_t per_read = 0, budget = static_cast<std::size_t>(-1), spent = 0;
    std::string id = "linux.counting";

    [[nodiscard]] std::string path_of(std::size_t f) const { return "/etc/counting/file" + std::to_string(f) + ".conf"; }
    [[nodiscard]] std::string text_of(std::size_t f) const {
        std::string out;
        for (std::size_t i = 0; i < rows_per_file; ++i)
            out += "line-" + std::to_string(f * rows_per_file + i) + "\n";
        return out;
    }

    [[nodiscard]] cp::Boundaries boundaries() {
        cp::Boundaries b;
        b.read_file = [this](const std::string& path) {
            ++reads[path];
            spent += per_read;
            const std::string text = text_of(std::stoull(path.substr(path.find("file") + 4)));
            bytes_read += text.size();
            cp::FileRead r;
            r.status = cp::ReadStatus::ok;
            r.text = yuzu::shared::SecretBytes(std::string_view(text));
            return r;
        };
        b.out_of_time = [this] { return spent >= budget; };
        return b;
    }

    /// The source: its leg reads each file whole and emits one setting a line, as a config source does.
    [[nodiscard]] cp::SourceSpec spec() {
        cp::SourceSpec s;
        s.id = id;
        s.family = cp::Family::tls;
        s.implementation = "counting";
        s.source_kind = "file";
        s.collect = [this](const cp::Boundaries& bd, const cp::RowSink& sink) {
            ++collections;
            cp::SourceEnd end;
            for (std::size_t f = 0; f < files; ++f) {
                if (bd.out_of_time && bd.out_of_time()) {
                    end.interrupted = true;
                    return end;
                }
                const cp::FileRead file = bd.read_file(path_of(f));
                const std::string_view text = file.text.view();
                for (std::size_t at = 0; at < text.size();) {
                    const std::size_t nl = text.find('\n', at);
                    cp::Setting row;
                    row.family = cp::Family::tls;
                    row.implementation = "counting";
                    row.role = cp::Role::both;
                    row.origin = cp::Origin::explicit_;
                    row.source_id = id;
                    row.locator = path_of(f);
                    row.scope = "global";
                    row.key = "line";
                    row.value = std::string(text.substr(at, nl - at));
                    if (!sink(cp::Row{std::move(row)})) {
                        end.interrupted = true;
                        return end;
                    }
                    ++end.rows;
                    at = nl + 1;
                }
            }
            return end;
        };
        return s;
    }
};

/// A collection holder that keeps one collection, as the plugin's does; `drop` forgets it, as a holder that kept nothing.
struct CountingCollection final : cp::CollectionSlot {
    cp::ProtoCollection held;
    std::size_t gets = 0;
    cp::ProtoCollection& get() override {
        ++gets;
        return held;
    }
    void drop() { held = cp::ProtoCollection{}; }
};

struct ProtoRunOptions {
    cp::CollectionSlot* collection = nullptr;
    CountingCollection* drop_between = nullptr; ///< dropped before every slice but the first
    std::size_t collection_bytes = cp::kMaxCollectionBytes;
    std::size_t slice_bytes = 192u << 10;
};

/// The slices of one `protocols` call to the end of its cursor, over `config`'s one source.
cc::SlicesRun run_protocol_slices(CountingConfig& config, const ProtoRunOptions& options = {}) {
    st::Key key{};
    key.fill(7);
    const std::vector<cp::SourceSpec> plan = {config.spec()};
    cc::SlicesRun out;
    std::string cursor;
    for (std::size_t n = 0; n < 500; ++n) {
        if (n > 0 && options.drop_between)
            options.drop_between->drop();
        const cp::ProtoRequest req = cp::parse_protocols_request([&](std::string_view name) { return name == "cursor" ? cursor : std::string{}; });
        cp::ProtoEnv env;
        env.request = &req;
        env.plan = plan;
        env.key.value = key;
        env.make_boundaries = [&config](std::chrono::steady_clock::time_point) {
            config.spent = 0; // the clock of one slice
            return config.boundaries();
        };
        env.clock = [] { return std::chrono::steady_clock::time_point{}; };
        env.slice_bytes = options.slice_bytes;
        env.tail_reserve = 4u << 10;
        env.collection = options.collection;
        env.collection_bytes = options.collection_bytes;
        cc::SliceRows rows;
        const cd::SliceResult result = cd::run_slice(cp::protocols_slice_env(env), [&](std::string_view row) { rows.emplace_back(row); });
        out.status.push_back(result.status);
        cursor.clear();
        for (const std::string& row : rows)
            if (row.starts_with("cursor|"))
                cursor = row.substr(7);
        out.slices.push_back(std::move(rows));
        if (cursor.empty())
            break;
    }
    return out;
}

/// What one collection charges for one of `config`'s rows, so a bound can be set in rows.
std::size_t row_charge_of(CountingConfig& config) {
    const cp::Boundaries bd = config.boundaries();
    std::size_t charge = 0;
    const auto spec = config.spec();
    (void)spec.collect(bd, [&](const cp::Row& row) {
        charge = cp::collection_charge(row);
        return false;
    });
    config.reads.clear();
    config.bytes_read = 0;
    config.collections = 0;
    return charge;
}

std::string source_coverage(const cc::SlicesRun& run, const std::string& id) {
    std::string last;
    for (const auto& slice : run.slices)
        for (const std::string& row : slice)
            if (row.starts_with("coverage|" + id + "|"))
                last = row;
    return last;
}

} // namespace

TEST_CASE("a protocols source of 20,000 rows is read once however many slices deliver it", "[certificates_resume][protocols_collection]") {
    CountingConfig config;
    config.files = 20;
    config.rows_per_file = 1000;
    CountingCollection held;
    ProtoRunOptions options;
    options.collection = &held;
    const cc::SlicesRun run = run_protocol_slices(config, options);
    REQUIRE(run.slices.size() > 5);
    CHECK(run.count("proto") == 20000);
    CHECK(config.collections == 1);
    for (std::size_t f = 0; f < config.files; ++f)
        CHECK(config.reads[config.path_of(f)] == 1);
    std::size_t total = 0;
    for (std::size_t f = 0; f < config.files; ++f)
        total += config.text_of(f).size();
    CHECK(config.bytes_read == total);
    CHECK(source_coverage(run, config.id).contains("|complete|"));
}

TEST_CASE("a protocols collection dropped between slices is collected once for each slice and the answer is scan-equal",
          "[certificates_resume][protocols_collection]") {
    CountingConfig config;
    config.files = 20;
    config.rows_per_file = 1000;
    CountingCollection held;
    ProtoRunOptions kept;
    kept.collection = &held;
    const cc::SlicesRun with = run_protocol_slices(config, kept);

    config.reads.clear();
    config.collections = 0;
    CountingCollection dropped;
    ProtoRunOptions options;
    options.collection = &dropped;
    options.drop_between = &dropped;
    const cc::SlicesRun without = run_protocol_slices(config, options);
    REQUIRE(without.slices.size() == with.slices.size());
    CHECK(config.collections == without.slices.size()); // each slice runs the source once and replays its prefix
    for (std::size_t f = 0; f < config.files; ++f)
        CHECK(config.reads[config.path_of(f)] == without.slices.size());
    CHECK(cc::scan_equal(with.slices, without.slices));
}

TEST_CASE("a protocols source over the collection's byte bound is collected once for each window and delivered whole",
          "[certificates_resume][protocols_collection]") {
    CountingConfig config;
    config.files = 20;
    config.rows_per_file = 100;
    const std::size_t charge = row_charge_of(config);
    const cc::SlicesRun whole = [&] {
        CountingCollection held;
        ProtoRunOptions options;
        options.collection = &held;
        return run_protocol_slices(config, options);
    }();
    CHECK(config.collections == 1);

    config.reads.clear();
    config.collections = 0;
    CountingCollection held;
    ProtoRunOptions options;
    options.collection = &held;
    options.collection_bytes = 700 * charge; // 700 rows a window: 2,000 rows are three windows
    const cc::SlicesRun windows = run_protocol_slices(config, options);
    CHECK(windows.count("proto") == 2000);
    CHECK(config.collections == 3);
    // each window runs the source from its start up to the file of its first row past the window
    std::size_t expected = 0;
    for (std::size_t w = 0; w < 3; ++w)
        expected += (std::min)(config.files, 7 * (w + 1) + 1);
    std::size_t made = 0;
    for (const auto& [path, n] : config.reads)
        made += n;
    CHECK(made == expected);
    CHECK(cc::scan_equal(whole.slices, windows.slices));
}

TEST_CASE("a protocols replay the slice clock cannot finish ends the source partial after the rows it delivered; one that fits delivers it whole",
          "[certificates_resume][protocols_collection]") {
    CountingConfig config;
    config.files = 20;
    config.rows_per_file = 100;
    config.per_read = 10; // each file read charges ten ticks of the slice's clock
    const std::size_t charge = row_charge_of(config);

    {   // 120 ticks are twelve file reads: the second window's replay runs out before it reaches its next row
        config.budget = 120;
        CountingCollection held;
        ProtoRunOptions options;
        options.collection = &held;
        options.collection_bytes = 700 * charge;
        const cc::SlicesRun cut = run_protocol_slices(config, options);
        const std::size_t delivered = cut.count("proto");
        CHECK(delivered >= 700);
        CHECK(delivered < 2000);
        const std::string row = source_coverage(cut, config.id);
        CHECK(row.contains("|partial|source_work_budget|"));
    }
    {   // 1,000 ticks fit every replay the three windows make, even the three of them in one slice
        config.budget = 1000;
        config.reads.clear();
        config.collections = 0;
        CountingCollection held;
        ProtoRunOptions options;
        options.collection = &held;
        options.collection_bytes = 700 * charge;
        const cc::SlicesRun fits = run_protocol_slices(config, options);
        CHECK(fits.count("proto") == 2000);
        CHECK(config.collections == 3);
        CHECK(source_coverage(fits, config.id).contains("|complete|"));
    }
}

// ---- an object over 4 MiB in pieces: a replayed cursor, the carry and the memory bound ----

namespace {

/// A certificate of exactly `target` bytes: one unknown extension grown to fit.
std::string grown_cert_der(std::size_t target) {
    std::size_t n = target - 400;
    for (int i = 0; i < 8; ++i) {
        const corpus::Bytes b = corpus::synthetic_cert(
            corpus::tlv(0x30, corpus::cat({corpus::oid_of({0x55, 0x1D, 0x63}), corpus::tlv(0x04, corpus::Bytes(n, 0x5a))})));
        if (b.size() == target)
            return std::string(b.begin(), b.end());
        n = n + target - b.size();
    }
    FAIL("no extension size gives the certificate size");
    return {};
}

std::string pem_of_der(const std::string& der) {
    const std::string b64 = yuzu::shared::base64_encode(der);
    std::string out = "-----BEGIN CERTIFICATE-----\n";
    for (std::size_t i = 0; i < b64.size(); i += 64)
        out += b64.substr(i, 64) + "\n";
    return out + "-----END CERTIFICATE-----\n";
}

/// A certificate over the 4 MiB bound by half a MiB: two pieces, and the second holds the end of a slice of `kPieceSlice`.
constexpr std::size_t kPiecedCertBytes = sc::kMaxObjectBytes + (512u << 10);

/// A file source over one PEM file holding a certificate of `kPiecedCertBytes`, that records the most item bytes it ever handed
/// over and the most one chunk held.
struct PiecedFile {
    cc::CountingFs tree;
    std::string der = grown_cert_der(kPiecedCertBytes);
    std::size_t widest_item = 0;
    std::size_t widest_chunk = 0;

    PiecedFile() { tree.add("/r/big.pem", pem_of_der(der)); }
    PiecedFile(const PiecedFile&) = delete;
    PiecedFile& operator=(const PiecedFile&) = delete;

    std::vector<cd::Source> plan() {
        cd::Source s;
        s.id = "test:/r";
        s.kind = "file";
        const cd::ReadFn inner = cd::file_reader(cc::counting_root("/r"), tree.leg());
        s.read = [this, inner](const std::string& position, std::size_t items, std::size_t bytes) {
            cd::Chunk c = inner(position, items, bytes);
            std::size_t held = 0;
            for (const cd::Item& i : c.items) {
                widest_item = (std::max)(widest_item, i.bytes.size());
                held += i.bytes.size();
                for (const sc::Prop& p : i.occ.props) // what a chunk holds is its bytes and every property value
                    held += p.value.size();
            }
            widest_chunk = (std::max)(widest_chunk, held);
            return c;
        };
        return {std::move(s)};
    }

    [[nodiscard]] std::string id() const { return sc::object_id({reinterpret_cast<const unsigned char*>(der.data()), der.size()}); }
};

constexpr std::size_t kPieceSlice = 1300u << 10; ///< a slice that ends inside a piece
constexpr std::size_t kPieceTail = 100u << 10;

/// The bytes the `bytes` rows of `slices` hold for `id`, with the offsets they began at, in the order written.
struct RowBytes {
    std::string bytes;
    std::vector<std::size_t> offsets;
    bool contiguous = true;
};

RowBytes bytes_rows(const std::vector<cc::SliceRows>& slices, const std::string& id) {
    RowBytes out;
    for (const cc::SliceRows& rows : slices)
        for (const std::string& r : rows)
            if (r.starts_with("bytes|")) {
                const auto c = cc::columns(r);
                if (c[1] != id)
                    continue;
                const std::size_t offset = std::stoull(c[2]);
                out.contiguous = out.contiguous && offset == out.bytes.size();
                out.offsets.push_back(offset);
                const auto raw = yuzu::shared::base64_decode(c[4]);
                REQUIRE(raw.has_value());
                out.bytes += *raw;
            }
    return out;
}

} // namespace

TEST_CASE("a replayed cursor of a pieced object gives the same rows at the same offset, whichever piece the slice stood in",
          "[certificates_resume][pieces]") {
    PiecedFile f;
    std::vector<cd::Source> plan = f.plan();
    std::vector<cc::SliceRows> rows;
    std::vector<std::string> cursors;
    std::string cursor;
    for (std::size_t n = 0; n < 200; ++n) {
        cc::OneSlice slice = cc::run_one_slice(plan, nullptr, cursor, kPieceSlice, kPieceTail);
        rows.push_back(std::move(slice.rows));
        cursor = slice.cursor;
        if (cursor.empty())
            break;
        cursors.push_back(cursor);
    }
    REQUIRE(cursors.size() > 3); // the slices end inside the pieces
    REQUIRE(rows.size() == cursors.size() + 1);
    const RowBytes got = bytes_rows(rows, f.id());
    CHECK(got.contiguous);
    CHECK((got.bytes == f.der));
    CHECK(got.offsets.size() == (f.der.size() + sc::kBytesChunkRaw - 1) / sc::kBytesChunkRaw);
    // the cursor of the first slice, of the first slice that ended inside the second piece and of the last, resumed
    // at the row the slice after it began with, and answers the cursor that slice answered
    std::vector<std::size_t> chosen{0, cursors.size() - 1};
    for (std::size_t i = 0; i < cursors.size(); ++i) {
        const RowBytes upto = bytes_rows({rows[i]}, f.id());
        if (!upto.offsets.empty() && upto.offsets.front() + upto.bytes.size() > sc::kPieceBytes) {
            chosen.push_back(i);
            break;
        }
    }
    REQUIRE(chosen.size() == 3); // a slice ended inside the second piece
    for (const std::size_t i : chosen) {
        INFO("cursor " << i);
        const cc::OneSlice once = cc::run_one_slice(plan, nullptr, cursors[i], kPieceSlice, kPieceTail);
        CHECK(once.rows == rows[i + 1]);
        CHECK(once.cursor == (i + 1 < cursors.size() ? cursors[i + 1] : std::string()));
        CHECK(once.status == "ok");
    }
    // a piece is never over the piece bound and a chunk never over the chunk bound
    CHECK(f.widest_item == sc::kPieceBytes);
    CHECK(f.widest_chunk <= cd::kChunkBytes);
}

TEST_CASE("the carry holds a piece: the slices of a pieced object read the file once for each piece, and are scan-equal to those that read it again",
          "[certificates_resume][pieces][carry]") {
    PiecedFile f;
    std::vector<cd::Source> plan = f.plan();
    cc::CountingCarry carry;
    const cc::SlicesRun kept = cc::run_slices(plan, &carry, kPieceSlice, kPieceTail);
    REQUIRE(kept.slices.size() > 3);
    CHECK(carry.hits > 0);
    const std::size_t reads_kept = f.tree.reads_of("/r/big.pem");
    f.tree.reads.clear();
    const cc::SlicesRun again = cc::run_slices(plan, nullptr, kPieceSlice, kPieceTail);
    CHECK(again.slices.size() == kept.slices.size());
    CHECK(f.tree.reads_of("/r/big.pem") > reads_kept); // without the carry every slice reads the file again
    CHECK(cc::scan_equal(slices_of(kept), slices_of(again)));
    const RowBytes got = bytes_rows(kept.slices, f.id());
    CHECK(got.contiguous);
    CHECK((got.bytes == f.der));
}

TEST_CASE("a busy answer in the middle of a pieced object keeps the carry under the cursor it was asked with",
          "[certificates_resume][pieces][carry][busy]") {
    PiecedFile f;
    std::vector<cd::Source> plan = f.plan();
    cc::CountingCarry carry;
    const cc::OneSlice first = cc::run_one_slice(plan, &carry, {}, kPieceSlice, kPieceTail);
    REQUIRE_FALSE(first.cursor.empty());
    REQUIRE(carry.holds()); // the slice ended inside the piece and kept it under the cursor it answered with
    const std::size_t reads = f.tree.reads_of("/r/big.pem");
    const std::size_t hits = carry.hits;

    SECTION("the device's load cut the slice before it moved") {
        const cc::OneSlice busy = cc::run_one_slice(plan, &carry, first.cursor, kPieceSlice, kPieceTail, [](cd::SliceEnv& env) {
            env.stop = [] { return true; };
            env.yield_reason = [] { return std::string_view("cpu"); };
        });
        CHECK(busy.status == "busy");
        CHECK(busy.cursor == first.cursor);
    }
    SECTION("a plan that holds a source whose read did not answer") {
        cd::Source missed;
        missed.id = "fake:zz-missed";
        missed.kind = "file";
        missed.unanswered = "deadline_exceeded";
        std::vector<cd::Source> changed = plan;
        changed.push_back(std::move(missed));
        const cc::OneSlice busy = cc::run_one_slice(changed, &carry, first.cursor, kPieceSlice, kPieceTail);
        CHECK(busy.status == "busy");
        CHECK(busy.cursor == first.cursor);
    }
    CHECK(f.tree.reads_of("/r/big.pem") == reads); // the busy call read nothing
    CHECK(carry.hits == hits + 1);                 // it was served the piece and kept it again
    REQUIRE(carry.holds());
    const cc::OneSlice retry = cc::run_one_slice(plan, &carry, first.cursor, kPieceSlice, kPieceTail);
    CHECK(retry.status == "ok");
    CHECK(carry.hits == hits + 2);
    CHECK(f.tree.reads_of("/r/big.pem") == reads); // the retry was served from the carry
    CHECK(std::ranges::any_of(retry.rows, [](const std::string& r) { return r.starts_with("bytes|"); }));
}
