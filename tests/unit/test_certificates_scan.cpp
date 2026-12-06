/**
 * test_certificates_scan.cpp -- the certificates `scan` action below the driver: the source-kind vocabulary,
 * the file source's admit rule, depth and container answer, the integrity control over bytes assembled from more
 * than one chunk call (#9364), the candidate tiers, the sniff read and the key-derivation work budget.
 *
 * Every test runs over an injected listing and reader (no temp tree, no OS call, no process), so the suite costs
 * the same on every host and counts the calls it cares about.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - kinds: discover accepting `file`, or scan accepting one of discover's six, fails [kinds].
 *  - admit: a skipped name that is opened, an unsupported name that is read, or a read that ignores the depth
 *    fails [admit].
 *  - integrity: no second read, a second read keyed on size instead of the chunk-call count, or a mismatch that
 *    still emits fails [integrity]; a first read cut by the clock that goes on to a second read (a content
 *    change reported instead of the deadline) fails [integrity]; a sniff that reaches the parser, or a hit that is not re-read from offset 0,
 *    fails [sniff].
 *  - candidates: a name that is opened without passing `candidate` fails [candidates]; a budget that admits past a
 *    limit, or forgets a refusal, fails [kdf_budget].
 *  - parser: a PKCS#7 certificate re-encoded instead of delivered as the file holds it, a cap that over-reads, an
 *    unknown format read as a clean answer, or a buffer left unwiped after a parse or a throw fails [parser], [wipe].
 *  - keys: a container.format key missing from the key table fails [keys].
 *  - roots: a root with a `.` or `..` component that is opened, a table entry that is not a valid root, a Windows or
 *    macOS plan that reads a per-user path, or a user list past the cap that is not a gap fails [roots].
 *  - rows: a keystore opened with the default password whose rows (or cursor) hold the password's text, an alias
 *    with | or a newline or a control byte that reaches a row raw, a read failure that is not a gap, or a scan cursor
 *    that discover believes fails [rows].
 *  - stop and throw: a sniff cut by the deadline that reads as a clean miss, or a throw from the reader or the parser
 *    of one file that ends the slice instead of being that file's gap, fails [stop][throw].
 */

#include <catch2/catch_test_macros.hpp>

#include "certificates_discover.hpp"
#include "certificates_scan.hpp"

#include <base64.hpp>

#include "cert_corpus_fixtures.hpp"
#include "certificates_keystore_fixtures.hpp"
#include "fs_walk_fixture_tree.hpp"


#include <spdlog/sinks/ostream_sink.h>
#include <spdlog/spdlog.h>

#include <openssl/pkcs12.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>

#include <sqlite3.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <functional>
#include <map>
#include <new>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace cd = yuzu::certificates_discover;
namespace sc = yuzu::shared::cert;
namespace corpus = yuzu::test::certcorpus;
namespace fx = yuzu::test::certkeystore;

namespace {

std::string raw_of(const std::string& hex) {
    std::string out;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
        out += static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16));
    return out;
}

std::string pem_of(const std::string& der) {
    const std::string b64 = yuzu::shared::base64_encode(der);
    std::string out = "-----BEGIN CERTIFICATE-----\n";
    for (std::size_t i = 0; i < b64.size(); i += 64)
        out += b64.substr(i, 64) + "\n";
    return out + "-----END CERTIFICATE-----\n";
}

/// An injected tree: absolute file path -> bytes. Counts every chunk call that reached a file.
struct FakeTree {
    std::map<std::string, std::string> files;
    std::map<std::string, std::size_t> reads; ///< path -> chunk calls
    std::size_t reads_from_zero = 0;          ///< chunk calls at offset 0: one per read of a file
    /// Called for every chunk call, with the read number of the file (1 for the first read from offset 0, 2 for the
    /// second), so a test can change what a later read sees.
    std::function<void(const std::string& path, std::size_t read_number, std::string& served)> mutate;
    std::map<std::string, std::size_t> read_number;
    std::set<std::string> deny; ///< paths whose every read answers permission_denied
    std::set<std::string> unanswered; ///< paths whose every read the reader never answers
    std::map<std::string, std::size_t> deny_from_read; ///< path -> read number from which its reads answer permission_denied
    std::size_t chunk_limit = 1024 * 1024; ///< the most one call serves: the real reader's chunk size

    [[nodiscard]] cd::FileLeg leg() {
        cd::FileLeg l;
        l.fs.list = [this](const std::string& dir, std::size_t) {
            cd::fsw::ListResult r;
            std::vector<std::string> dirs;
            for (const auto& [path, bytes] : files) {
                if (!path.starts_with(dir + "/"))
                    continue;
                const std::string rest = path.substr(dir.size() + 1);
                cd::fsw::DirEntry e;
                if (const auto slash = rest.find('/'); slash != std::string::npos) {
                    const std::string sub = rest.substr(0, slash);
                    if (std::ranges::find(dirs, sub) != dirs.end())
                        continue;
                    dirs.push_back(sub);
                    e.name = sub;
                    e.type = cd::fsw::DirEntry::Type::dir;
                } else {
                    e.name = rest;
                    e.type = cd::fsw::DirEntry::Type::file;
                }
                r.entries.push_back(std::move(e));
            }
            return r;
        };
        l.root_state = [](const std::string&) { return cd::fsw::RootState::ok; };
        l.read_chunk = [this](const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
            cd::rd::Chunk c;
            const auto it = files.find(path);
            if (it == files.end()) {
                c.status = cd::rd::ReadStatus::not_found;
                return c;
            }
            if (deny.contains(path)) {
                c.status = cd::rd::ReadStatus::permission_denied;
                return c;
            }
            if (unanswered.contains(path)) {
                c.status = cd::rd::ReadStatus::unanswered;
                return c;
            }
            ++reads[path];
            if (offset == 0) {
                ++reads_from_zero;
                ++read_number[path];
            }
            if (const auto d = deny_from_read.find(path); d != deny_from_read.end() && read_number[path] >= d->second) {
                c.status = cd::rd::ReadStatus::permission_denied;
                return c;
            }
            std::string served = it->second;
            if (mutate)
                mutate(path, read_number[path], served);
            const std::size_t at = static_cast<std::size_t>(std::min<std::uint64_t>(offset, served.size()));
            const std::size_t n = std::min({max_bytes, chunk_limit, served.size() - at});
            c.status = cd::rd::ReadStatus::ok;
            c.bytes = served.substr(at, n);
            c.eof = n < max_bytes; // a short read: fewer bytes than asked
            c.stamp.size = it->second.size(); // the stamp never moves: only the content does
            c.stamp.mtime_s = 1;
            return c;
        };
        l.now = [] { return std::chrono::steady_clock::now(); };
        l.fs.now = l.now;
        return l;
    }
};

cd::FileRoot root_over(const std::string& root, std::function<cd::Admit(const std::string&)> admit = {}) {
    cd::FileRoot r;
    r.id = "test:" + root;
    r.kind = "file";
    r.root = root;
    r.store_id = root;
    r.parse = [](const std::string& name, std::string& bytes) { return cd::parse_cert_file(name, bytes); };
    r.admit = std::move(admit);
    return r;
}

struct Walked {
    std::vector<cd::Item> items;
    std::vector<cd::SourceStatus> gaps;
};

Walked walk_all_from(const cd::ReadFn& read, std::string position = {}) {
    Walked out;
    for (int guard = 0; guard < 1000; ++guard) {
        cd::Chunk c = read(position, 256, 1u << 24);
        REQUIRE(c.ok);
        for (auto& g : c.gaps)
            out.gaps.push_back(g);
        for (auto& i : c.items)
            out.items.push_back(std::move(i));
        if (c.finished)
            return out;
        position = c.end_position;
    }
    FAIL("the walk did not finish");
    return out;
}

Walked walk_all(const cd::ReadFn& read) {
    return walk_all_from(read);
}

cd::Request request_with(std::map<std::string, std::string> params, std::span<const std::string_view> kinds) {
    return cd::parse_request([&](std::string_view name) {
        const auto it = params.find(std::string(name));
        return it == params.end() ? std::string{} : it->second;
    }, kinds);
}

} // namespace

TEST_CASE("scan request: source_kinds is a closed vocabulary per action, never a silent empty answer",
          "[certificates_scan][kinds]") {
    // positive controls: each action accepts its own vocabulary
    CHECK(request_with({{"source_kinds", "trust,machine"}}, cd::kSourceKinds).error.empty());
    const cd::Request scan_ok = request_with({{"source_kinds", "file"}}, cd::kScanSourceKinds);
    CHECK(scan_ok.error.empty());
    REQUIRE(scan_ok.source_kinds.size() == 1);
    CHECK(scan_ok.source_kinds[0] == "file");
    // the negatives
    CHECK(request_with({{"source_kinds", "file"}}, cd::kSourceKinds).error == "bad_source_kinds");
    CHECK(request_with({{"source_kinds", "trust"}}, cd::kScanSourceKinds).error == "bad_source_kinds");
    CHECK(request_with({{"source_kinds", "file,machine"}}, cd::kScanSourceKinds).error == "bad_source_kinds");
}

TEST_CASE("scan coverage: the reasons a keystore read can give are in the closed table", "[certificates_scan][kinds]") {
    for (const auto r : {"keystore_locked", "format_unsupported", "kdf_over_bound", "user_dir_unmeasured",
                         "legacy_cipher_unavailable"})
        CHECK(cd::known_reason(r));
    CHECK_FALSE(cd::known_reason("keystore_locked "));
}

TEST_CASE("scan file source: the admit rule decides what is opened, and an unsupported name is reported without a read",
          "[certificates_scan][admit]") {
    const std::string der = raw_of(corpus::kRsaLeafHex);
    FakeTree tree;
    tree.files["/r/a.pem"] = pem_of(der);
    tree.files["/r/skipped.txt"] = pem_of(der); // would parse, but the rule never admits it
    tree.files["/r/old.kdb"] = "kdb bytes";
    const auto admit = [](const std::string& name) {
        if (name == "skipped.txt")
            return cd::Admit::skip;
        if (name == "old.kdb")
            return cd::Admit::unsupported;
        return cd::Admit::read;
    };
    const Walked walked = walk_all(cd::file_reader(root_over("/r", admit), tree.leg()));
    REQUIRE(walked.items.size() == 1);
    CHECK(walked.items[0].occ.store_or_path == "/r/a.pem");
    REQUIRE(walked.gaps.size() == 1);
    CHECK(walked.gaps[0].state == "unsupported");
    CHECK(walked.gaps[0].reason == "format_unsupported");
    CHECK(tree.reads.contains("/r/a.pem"));
    CHECK_FALSE(tree.reads.contains("/r/skipped.txt")); // never opened
    CHECK_FALSE(tree.reads.contains("/r/old.kdb"));     // recognised by name, never read

    // positive control: with no rule (discover) every file is read, so the same two files are opened
    FakeTree open;
    open.files = tree.files;
    (void)walk_all(cd::file_reader(root_over("/r"), open.leg()));
    CHECK(open.reads.contains("/r/skipped.txt"));
    CHECK(open.reads.contains("/r/old.kdb"));
}

TEST_CASE("scan file source: the root's depth is the walk's depth", "[certificates_scan][admit]") {
    const std::string der = raw_of(corpus::kRsaLeafHex);
    const auto found_with = [&](std::size_t depth) {
        FakeTree tree;
        tree.files["/r/top.pem"] = pem_of(der);
        tree.files["/r/one/mid.pem"] = pem_of(der);
        tree.files["/r/one/two/low.pem"] = pem_of(der);
        cd::FileRoot root = root_over("/r");
        root.depth = depth;
        std::vector<std::string> paths;
        for (const auto& item : walk_all(cd::file_reader(root, tree.leg())).items)
            paths.push_back(item.occ.store_or_path);
        std::ranges::sort(paths);
        return paths;
    };
    CHECK(found_with(0) == std::vector<std::string>{"/r/top.pem"});
    CHECK(found_with(1) == std::vector<std::string>{"/r/one/mid.pem", "/r/top.pem"});
    CHECK(found_with(2).size() == 3);
}

TEST_CASE("scan file source: a container's alias and key answer reach the occurrence", "[certificates_scan][admit]") {
    const std::string der = raw_of(corpus::kRsaLeafHex);
    FakeTree tree;
    tree.files["/r/a.pem"] = pem_of(der);
    cd::FileRoot root = root_over("/r");
    root.parse = [&](const std::string&, std::string&) {
        cd::ParsedFile p;
        cd::FileObject o;
        o.der.assign(der.begin(), der.end());
        o.alias = "my|alias\nline"; // escaped by the row layer, never here
        o.key_association = "present";
        p.objects.push_back(std::move(o));
        return p;
    };
    const Walked walked = walk_all(cd::file_reader(root, tree.leg()));
    REQUIRE(walked.items.size() == 1);
    CHECK(walked.items[0].occ.alias == "my|alias\nline");
    const auto& props = walked.items[0].occ.props;
    CHECK(std::ranges::any_of(props, [](const sc::Prop& p) { return p.key == "key.association" && p.value == "present"; }));

    // positive control: the default answer is the one discover always gave
    FakeTree plain;
    plain.files["/r/a.pem"] = pem_of(der);
    const Walked def = walk_all(cd::file_reader(root_over("/r"), plain.leg()));
    REQUIRE(def.items.size() == 1);
    CHECK(def.items[0].occ.alias.empty());
    CHECK(std::ranges::any_of(def.items[0].occ.props,
                              [](const sc::Prop& p) { return p.key == "key.association" && p.value == "unknown"; }));
}

namespace {

/// A certificate PEM followed by padding comment lines up to `size` bytes: a file of more than one chunk that
/// still parses as exactly one certificate.
std::string padded_pem(std::size_t size) {
    std::string out = pem_of(raw_of(corpus::kRsaLeafHex));
    while (out.size() < size)
        out += "# padding line that is not a PEM block, so the file is one certificate and some prose\n";
    return out;
}

} // namespace

TEST_CASE("scan integrity: bytes assembled from two chunk calls are read twice and must match",
          "[certificates_scan][integrity]") {
    FakeTree tree;
    tree.files["/r/big.pem"] = padded_pem(1536 * 1024); // two chunk calls
    cd::FileRoot root = root_over("/r");
    root.verify_multi_chunk = true;

    SECTION("identical reads: the certificate is delivered, after exactly two reads of the file") {
        const Walked walked = walk_all(cd::file_reader(root, tree.leg()));
        CHECK(walked.items.size() == 1);
        CHECK(walked.gaps.empty());
        CHECK(tree.reads_from_zero == 2);
        CHECK(tree.reads["/r/big.pem"] == 4); // two chunk calls per read
    }
    SECTION("the second read differs with an unchanged stamp: store_changed_during_read and no object") {
        tree.mutate = [](const std::string&, std::size_t read_number, std::string& served) {
            if (read_number == 2)
                served[served.size() - 10] ^= 0x01; // the tail, in the second chunk
        };
        const Walked walked = walk_all(cd::file_reader(root, tree.leg()));
        CHECK(walked.items.empty());
        REQUIRE(walked.gaps.size() == 1);
        CHECK(walked.gaps[0].state == "partial");
        CHECK(walked.gaps[0].reason == "store_changed_during_read");
    }
    SECTION("the second read is cut by the stop: the file is read again by the next slice, never a content change") {
        bool stop = false;
        tree.mutate = [&](const std::string&, std::size_t read_number, std::string&) {
            if (read_number == 2)
                stop = true; // the action's clock runs out as the second read begins
        };
        cd::FileLeg leg = tree.leg();
        leg.stop = [&] { return stop; };
        const cd::Chunk c = cd::file_reader(root, leg)("", 256, 1u << 24);
        REQUIRE(c.ok);
        CHECK(c.items.empty());
        CHECK(c.gaps.empty()); // no store_changed_during_read, and no deadline gap on the first or second cut
        CHECK(c.interrupted);
        CHECK_FALSE(c.finished);
        // the next slice has a whole budget: the file is delivered, once
        stop = false;
        tree.mutate = {};
        const Walked next = walk_all_from(cd::file_reader(root, tree.leg()), c.end_position);
        CHECK(next.items.size() == 1);
        CHECK(next.gaps.empty());
    }
    SECTION("the first read is cut by the stop: no content change, no object, and the file is not read a second time") {
        FakeTree longer;
        longer.files["/r/big.pem"] = padded_pem(2560 * 1024); // three chunk calls
        bool fired = false;
        cd::FileLeg leg = longer.leg();
        // the clock runs out once, as the third chunk of the first read is asked for: a second read would be whole
        leg.stop = [&] {
            if (fired || longer.reads["/r/big.pem"] < 2)
                return false;
            fired = true;
            return true;
        };
        const cd::Chunk c = cd::file_reader(root, leg)("", 256, 1u << 24);
        REQUIRE(c.ok);
        CHECK(c.items.empty());
        CHECK(c.gaps.empty());
        CHECK(c.interrupted);
        CHECK(longer.reads_from_zero == 1); // it was not read a second time
    }
    SECTION("the second read fails: its own reason, not a content change, and no object") {
        tree.deny_from_read["/r/big.pem"] = 2;
        const Walked walked = walk_all(cd::file_reader(root, tree.leg()));
        CHECK(walked.items.empty());
        REQUIRE(walked.gaps.size() == 1);
        CHECK(walked.gaps[0].reason == "permission_denied");
    }
    SECTION("the second read finds the file gone, or a link or a non-regular file in its place: store_changed_during_read and no object") {
        for (const auto place : {cd::rd::ReadStatus::not_found, cd::rd::ReadStatus::link, cd::rd::ReadStatus::not_regular}) {
            FakeTree swapped;
            swapped.files["/r/big.pem"] = padded_pem(1536 * 1024);
            cd::FileLeg leg = swapped.leg();
            const auto inner = leg.read_chunk;
            int starts = 0; // reads of the file from its first byte: the first is the first read, the second is the check
            leg.read_chunk = [&, inner](const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
                if (offset == 0 && ++starts >= 2) {
                    cd::rd::Chunk c;
                    c.status = place;
                    return c;
                }
                return inner(path, offset, max_bytes);
            };
            const Walked walked = walk_all(cd::file_reader(root, leg));
            CHECK(walked.items.empty()); // nothing from the file is parsed or emitted
            REQUIRE(walked.gaps.size() == 1);
            CHECK(walked.gaps[0].state == "partial");
            CHECK(walked.gaps[0].reason == "store_changed_during_read");
        }
    }
    SECTION("the control: a second read that is not cut and does not differ delivers the certificate with no gap") {
        bool stop = false;
        tree.mutate = [&](const std::string&, std::size_t, std::string&) {}; // nothing changes, no stop
        cd::FileLeg leg = tree.leg();
        leg.stop = [&] { return stop; };
        const Walked walked = walk_all(cd::file_reader(root, leg));
        CHECK(walked.items.size() == 1);
        CHECK(walked.gaps.empty());
    }
    SECTION("a file that arrives in one chunk call is read once, never twice") {
        FakeTree small;
        small.files["/r/small.pem"] = padded_pem(0);
        const Walked walked = walk_all(cd::file_reader(root, small.leg()));
        CHECK(walked.items.size() == 1);
        CHECK(small.reads_from_zero == 1);
        CHECK(small.reads["/r/small.pem"] == 1);
    }
    SECTION("the control is keyed on the chunk calls, not the size: a big file served in one call is read once") {
        FakeTree one_call;
        one_call.files["/r/exact.pem"] = padded_pem(1024 * 1024);
        one_call.files["/r/exact.pem"].resize(1024 * 1024); // exactly one full chunk: one call that delivers bytes
        const Walked walked = walk_all(cd::file_reader(root, one_call.leg()));
        CHECK(walked.gaps.empty());
        CHECK(one_call.reads_from_zero == 1);
    }
}

TEST_CASE("scan integrity: discover, which does not set the control, reads a multi-chunk file once",
          "[certificates_scan][integrity]") {
    FakeTree tree;
    tree.files["/r/big.pem"] = padded_pem(1536 * 1024);
    const Walked walked = walk_all(cd::file_reader(root_over("/r"), tree.leg()));
    CHECK(walked.items.size() == 1);
    CHECK(tree.reads_from_zero == 1);
}

namespace {

namespace scan = yuzu::certificates_scan;

/// A root over `root` that applies the scan rules: the candidate rule and the sniff.
cd::FileRoot scan_root(const std::string& root, std::size_t* parsed_size = nullptr, int* parse_calls = nullptr) {
    cd::FileRoot r = root_over(root, scan::candidate);
    r.sniff_hit = scan::sniff_hit;
    r.parse = [parsed_size, parse_calls](const std::string& name, std::string& bytes) {
        if (parsed_size)
            *parsed_size = bytes.size();
        if (parse_calls)
            ++*parse_calls;
        return cd::parse_cert_file(name, bytes);
    };
    return r;
}

std::string with_prefix(const std::string& prefix, std::size_t total, const std::string& tail = {}) {
    std::string out = prefix;
    while (out.size() + tail.size() < total)
        out += "# a line of prose that is not a PEM block\n";
    return out + tail;
}

} // namespace

TEST_CASE("scan sniff: a tier 2 file is read in full, from offset 0, only when its first bytes hit",
          "[certificates_scan][integrity][sniff]") {
    const std::string leaf = pem_of(raw_of(corpus::kRsaLeafHex));
    const std::string other = pem_of(raw_of(corpus::kRsaCaHex));

    SECTION("a hit: one sniff call, then ONE full read that the parser sees whole, never the sniff") {
        FakeTree tree;
        tree.files["/r/app.conf"] = with_prefix(leaf, 200 * 1024); // 200 KiB: above the sniff window, in one chunk call
        std::size_t parsed_size = 0;
        int parses = 0;
        const Walked walked = walk_all(cd::file_reader(scan_root("/r", &parsed_size, &parses), tree.leg()));
        REQUIRE(walked.items.size() == 1);
        CHECK(tree.reads_from_zero == 2);          // the sniff, then the full read
        CHECK(tree.reads["/r/app.conf"] == 2);     // one chunk call each: a 200 KiB file rests on one handle
        CHECK(parses == 1);
        CHECK(parsed_size == tree.files["/r/app.conf"].size()); // the whole file, not the 64 KiB sniff
        CHECK(parsed_size > cd::kSniffBytes);
    }
    SECTION("what changed after the sniff is parsed as the full read saw it") {
        FakeTree tree;
        tree.files["/r/app.conf"] = with_prefix(leaf, 200 * 1024);
        const std::string replaced = with_prefix(other, 200 * 1024);
        tree.mutate = [&](const std::string&, std::size_t read_number, std::string& served) {
            if (read_number == 2) // the full read: another certificate
                served = replaced;
        };
        const Walked walked = walk_all(cd::file_reader(scan_root("/r"), tree.leg()));
        REQUIRE(walked.items.size() == 1);
        const std::string expected = sc::object_id({reinterpret_cast<const unsigned char*>(raw_of(corpus::kRsaCaHex).data()),
                                                    raw_of(corpus::kRsaCaHex).size()});
        CHECK(walked.items[0].id == expected); // the sniff's certificate is not the answer
    }
    SECTION("a hit above one chunk gets the double read like a tier 1 file") {
        FakeTree tree;
        tree.files["/r/app.conf"] = with_prefix(leaf, 1536 * 1024);
        cd::FileRoot root = scan_root("/r");
        root.verify_multi_chunk = true;
        const Walked walked = walk_all(cd::file_reader(root, tree.leg()));
        CHECK(walked.items.size() == 1);
        CHECK(tree.reads_from_zero == 3);          // the sniff and the two full reads
        CHECK(tree.reads["/r/app.conf"] == 5);     // 1 + 2 + 2 chunk calls
    }
    SECTION("a miss reads the sniff only, calls no parser and reports nothing") {
        FakeTree tree;
        tree.files["/r/plain.conf"] = "listen 80;\nserver_name example.test;\n";
        int parses = 0;
        const Walked walked = walk_all(cd::file_reader(scan_root("/r", nullptr, &parses), tree.leg()));
        CHECK(walked.items.empty());
        CHECK(walked.gaps.empty());
        CHECK(parses == 0);
        CHECK(tree.reads["/r/plain.conf"] == 1);
    }
    SECTION("a sniff that cannot read is a gap, never a clean miss") {
        FakeTree tree;
        tree.files["/r/locked.conf"] = leaf;
        tree.deny.insert("/r/locked.conf");
        const Walked walked = walk_all(cd::file_reader(scan_root("/r"), tree.leg()));
        CHECK(walked.items.empty());
        REQUIRE(walked.gaps.size() == 1);
        CHECK(walked.gaps[0].state == "partial");
        CHECK(walked.gaps[0].reason == "permission_denied");
    }
}

namespace {

/// Every certificate a walk delivered, by where it is and what it is: two runs that find the same things are equal.
std::vector<std::string> identities(const Walked& w) {
    std::vector<std::string> out;
    for (const auto& i : w.items)
        out.push_back(i.occ.store_or_path + "#" + i.id + "#" + std::to_string(i.occ.ordinal));
    std::ranges::sort(out);
    return out;
}

} // namespace

TEST_CASE("scan stop: the stop fired once at the n-th call of a run loses no certificate and delivers none twice",
          "[certificates_scan][stop][sweep]") {
    // a tier 2 PEM file (a sniff, then the read), a file of two chunk calls (read twice and compared), and a PKCS#12
    // (a key derivation): the stop turns true at call `fire_at` of the whole run and at no other. #9558: a file the
    // stop cut is read again by the next slice, and no root ends partial|no_progress.
    const std::string leaf = pem_of(raw_of(corpus::kRsaLeafHex));
    const auto run_with = [&](int fire_at, int& calls_made) {
        FakeTree tree;
        tree.files["/r/app.conf"] = leaf;
        tree.files["/r/big.pem"] = padded_pem(1536 * 1024);
        tree.files["/r/store.p12"] = fx::kP12ModernKey;
        int calls = 0;
        cd::FileLeg leg = tree.leg();
        leg.stop = [&] { return ++calls == fire_at; };
        const Walked walked = walk_all(scan::scan_source({"/r", 2}, leg).read);
        calls_made = calls;
        return walked;
    };
    int clean_calls = 0;
    const Walked clean = run_with(0, clean_calls);
    REQUIRE(clean.items.size() >= 3);
    REQUIRE(clean.gaps.empty());
    REQUIRE(clean_calls > 10); // the sniff, the reads, the key derivation and the walker's checks are all positions
    for (int n = 1; n <= clean_calls + 2; ++n) {
        INFO("the stop fires at call " << n);
        int calls = 0;
        const Walked cut = run_with(n, calls);
        CHECK(identities(cut) == identities(clean)); // each certificate once
        CHECK(cut.gaps.empty());                      // no deadline_exceeded, no no_progress
    }
}

namespace {

/// A PKCS#12 file with one plain certificate safe and a MAC of `mac_iterations` derivation rounds (OpenSSL's own
/// builder calls, test code only): a MAC count over the per-derivation bound reaches the file source as kdf_over_bound.
std::string p12_with_mac_iterations(int mac_iterations) {
    const std::string der = raw_of(corpus::kRsaLeafHex);
    const unsigned char* in = reinterpret_cast<const unsigned char*>(der.data());
    X509* cert = d2i_X509(nullptr, &in, static_cast<long>(der.size()));
    REQUIRE(cert != nullptr);
    STACK_OF(PKCS12_SAFEBAG)* bags = nullptr;
    REQUIRE(PKCS12_add_cert(&bags, cert) != nullptr);
    STACK_OF(PKCS7)* safes = nullptr;
    REQUIRE(PKCS12_add_safe(&safes, bags, -1, 2048, "changeit") == 1);
    PKCS12* p12 = PKCS12_add_safes(safes, 0);
    REQUIRE(p12 != nullptr);
    REQUIRE(PKCS12_set_mac(p12, "changeit", -1, nullptr, 0, mac_iterations, nullptr) == 1);
    unsigned char* out = nullptr;
    const int n = i2d_PKCS12(p12, &out);
    REQUIRE(n > 0);
    std::string bytes(reinterpret_cast<char*>(out), static_cast<std::size_t>(n));
    OPENSSL_free(out);
    PKCS12_free(p12);
    sk_PKCS7_pop_free(safes, PKCS7_free);
    sk_PKCS12_SAFEBAG_pop_free(bags, PKCS12_SAFEBAG_free);
    X509_free(cert);
    return bytes;
}

} // namespace

TEST_CASE("scan kdf budget: a MAC over the per-derivation bound reaches the file source as partial|kdf_over_bound",
          "[certificates_scan][kdf_budget]") {
    FakeTree tree;
    tree.files["/r/over.p12"] = p12_with_mac_iterations(static_cast<int>(scan::kKdfMaxIterations) + 1);
    const Walked over = walk_all(scan::scan_source({"/r", 2}, tree.leg()).read);
    CHECK(over.items.empty()); // no derivation ran, so nothing was opened
    REQUIRE(over.gaps.size() == 1);
    CHECK(over.gaps[0].state == "partial");
    CHECK(over.gaps[0].reason == "kdf_over_bound");
    // the control: the same file at the bound's edge opens and delivers its certificate with no gap
    FakeTree edge;
    edge.files["/r/edge.p12"] = p12_with_mac_iterations(static_cast<int>(scan::kKdfMaxIterations));
    const Walked ok = walk_all(scan::scan_source({"/r", 2}, edge.leg()).read);
    CHECK(ok.items.size() == 1);
    CHECK(ok.gaps.empty());
}

TEST_CASE("scan kdf budget: several keystores whose derivations outlast the stop end the slice at the file that was cut",
          "[certificates_scan][stop][kdf_budget]") {
    // the budget is per file, so what bounds the derivations of a slice is the stop: it is asked before every
    // derivation, a cut file is read again by the next slice, and the files after it are not opened
    const auto tree_of = [] {
        FakeTree tree;
        for (const char* name : {"/r/a.p12", "/r/b.p12", "/r/c.p12"})
            tree.files[name] = fx::kP12ModernKey;
        return tree;
    };
    FakeTree whole = tree_of();
    const Walked clean = walk_all(scan::scan_source({"/r", 2}, whole.leg()).read);
    REQUIRE(clean.items.size() >= 3);
    REQUIRE(clean.gaps.empty());

    FakeTree tree = tree_of();
    bool stopped = false;
    tree.mutate = [&](const std::string& path, std::size_t, std::string&) {
        if (path == "/r/b.p12")
            stopped = true; // the clock runs out as the second keystore is read: its derivations come after the stop
    };
    cd::FileLeg leg = tree.leg();
    leg.stop = [&] { return stopped; };
    const auto read = scan::scan_source({"/r", 2}, leg).read;
    std::vector<cd::Item> delivered;
    std::string position;
    bool cut = false;
    for (int guard = 0; guard < 100 && !cut; ++guard) { // one slice: reads until the stop ends it
        cd::Chunk c = read(position, 256, 1u << 24);
        REQUIRE(c.ok);
        CHECK(c.gaps.empty()); // never a deadline_exceeded gap, never a half-derived file
        for (auto& item : c.items)
            delivered.push_back(std::move(item));
        cut = c.interrupted;
        REQUIRE((c.finished || c.interrupted || !c.items.empty() || c.end_position != position));
        position = c.end_position;
    }
    REQUIRE(cut);
    CHECK_FALSE(tree.reads.contains("/r/c.p12")); // the keystore after the cut one is not opened in this slice
    // the next slice has a whole clock: the rest is delivered, each certificate once
    stopped = false;
    tree.mutate = {};
    const Walked rest = walk_all_from(read, position);
    CHECK(rest.gaps.empty());
    for (auto& item : rest.items)
        delivered.push_back(item);
    Walked together;
    together.items = std::move(delivered);
    CHECK(identities(together) == identities(clean));
}

TEST_CASE("scan stop: the third cut at one position consumes the file as deadline_exceeded and the next file is read",
          "[certificates_scan][stop][tries]") {
    FakeTree tree;
    tree.files["/r/a.conf"] = pem_of(raw_of(corpus::kRsaLeafHex));
    tree.files["/r/b.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    bool cutting = false;
    cd::FileLeg leg = tree.leg();
    leg.stop = [&] { return cutting; };
    cd::FileRoot root = scan_root("/r");
    // the stop is true while a.conf is being decided, false for every other file and at each slice's start
    root.admit = [&](const std::string& name) {
        cutting = name == "a.conf";
        return scan::candidate(name);
    };
    const auto read = cd::file_reader(root, leg);
    std::string position;
    for (int slice = 1; slice <= 2; ++slice) { // the first and the second cut are tried again
        cutting = false;
        const cd::Chunk c = read(position, 256, 1u << 24);
        REQUIRE(c.ok);
        CHECK(c.items.empty());
        CHECK(c.gaps.empty());
        CHECK(c.interrupted);
        CHECK_FALSE(c.finished);
        CHECK(c.end_position != position);
        position = c.end_position;
    }
    cutting = false;
    const cd::Chunk third = read(position, 256, 1u << 24);
    REQUIRE(third.ok);
    CHECK(third.items.empty());
    CHECK_FALSE(third.interrupted);
    REQUIRE(third.gaps.size() == 1);
    CHECK(third.gaps[0].state == "partial");
    CHECK(third.gaps[0].reason == "deadline_exceeded");
    cutting = false;
    const Walked rest = walk_all_from(read, third.end_position);
    REQUIRE(rest.items.size() == 1); // the next file is read, and the count did not carry to it
    CHECK(rest.items[0].occ.store_or_path == "/r/b.pem");
    CHECK(rest.gaps.empty());
}

TEST_CASE("scan stop: a read cut by the file's own deadline is consumed at once, never tried again",
          "[certificates_scan][stop][deadline]") {
    FakeTree tree;
    tree.files["/r/big.pem"] = padded_pem(1536 * 1024); // two chunk calls
    auto clock = std::chrono::steady_clock::now();
    cd::FileLeg leg = tree.leg();
    leg.now = [&] { return clock; };
    const auto inner = leg.read_chunk;
    leg.read_chunk = [&, inner](const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
        auto c = inner(path, offset, max_bytes);
        clock += cd::kFileReadDeadline + std::chrono::seconds(1); // the file's own deadline passes after one chunk
        return c;
    };
    const cd::Chunk c = cd::file_reader(scan_root("/r"), leg)("", 256, 1u << 24);
    REQUIRE(c.ok);
    CHECK_FALSE(c.interrupted); // the positive control of the retry: the file's own deadline is not the action's stop
    REQUIRE_FALSE(c.gaps.empty());
    CHECK(c.gaps[0].reason == "deadline_exceeded");
}

TEST_CASE("scan stop: a parse the stop cut is parsed whole by the next slice, and the third cut keeps what parsed",
          "[certificates_scan][stop][parse]") {
    FakeTree tree;
    tree.files["/r/store.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    tree.files["/r/z.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    bool cut_parse = true;
    int parses = 0;
    cd::FileRoot root = root_over("/r");
    root.parse = [&](const std::string& name, std::string& bytes) {
        cd::ParsedFile parsed = cd::parse_cert_file(name, bytes);
        if (name == "store.pem") {
            ++parses;
            if (cut_parse) // the stop cut the derivations after some certificates were parsed
                parsed.gaps.push_back({"partial", "deadline_exceeded"});
        }
        return parsed;
    };
    const auto read = cd::file_reader(root, tree.leg());
    const cd::Chunk first = read("", 256, 1u << 24);
    CHECK(first.items.empty()); // what parsed in part is not delivered: the file is read again
    CHECK(first.gaps.empty());
    CHECK(first.interrupted);
    // the next slice finishes the parse: the certificate is delivered once
    cut_parse = false;
    const Walked whole = walk_all_from(read, first.end_position);
    CHECK(identities(whole).size() == 2);
    CHECK(whole.gaps.empty());
    CHECK(parses == 2);

    // a parse that is cut on three tries in a row delivers what parsed, with the gap, and moves on
    cut_parse = true;
    parses = 0;
    std::string position;
    cd::Chunk last;
    for (int slice = 0; slice < 3; ++slice) {
        last = read(position, 256, 1u << 24);
        position = last.end_position;
    }
    CHECK(parses == 3);
    CHECK_FALSE(last.interrupted);
    CHECK(last.items.size() == 1);
    REQUIRE(last.gaps.size() == 1);
    CHECK(last.gaps[0].reason == "deadline_exceeded");
}

TEST_CASE("scan unanswered: a read the reader never answered is a gap for that file, and the next file is read",
          "[certificates_scan][unanswered]") {
    FakeTree tree;
    tree.files["/r/a.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    tree.files["/r/b.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    tree.unanswered.insert("/r/a.pem");
    const Walked walked = walk_all(cd::file_reader(root_over("/r"), tree.leg()));
    REQUIRE(walked.items.size() == 1);
    CHECK(walked.items[0].occ.store_or_path == "/r/b.pem");
    REQUIRE(walked.gaps.size() == 1);
    CHECK(walked.gaps[0].state == "partial");
    CHECK(walked.gaps[0].reason == "unreadable_file"); // never a clean miss, and the root is never complete
}

TEST_CASE("scan stop: a sniff that is stopped is read again, and nothing was read when the cut came first",
          "[certificates_scan][stop][sniff]") {
    FakeTree tree;
    tree.files["/r/app.conf"] = pem_of(raw_of(corpus::kRsaLeafHex));
    cd::FileLeg leg = tree.leg();
    // the stop turns true as the file source decides what to do with the file: after the walk's own check for it and
    // before the sniff's first chunk (the bounded reader asks the stop hook before every chunk)
    bool stop = false;
    leg.stop = [&] { return stop; };
    cd::FileRoot root = scan_root("/r");
    root.admit = [&](const std::string& name) {
        stop = true;
        return scan::candidate(name);
    };
    const cd::Chunk c = cd::file_reader(root, leg)("", 256, 1u << 24);
    REQUIRE(c.ok);
    CHECK(c.items.empty());
    CHECK(c.gaps.empty());
    CHECK(c.interrupted);
    CHECK(tree.reads.empty()); // nothing was read: the cut came first
}

TEST_CASE("scan throw: a throw from the reader or the parser of one file is that file's gap and the walk goes on",
          "[certificates_scan][throw]") {
    const std::string leaf = pem_of(raw_of(corpus::kRsaLeafHex));
    const auto throw_kind = [](int kind) {
        switch (kind) {
        case 0: throw std::bad_alloc();
        case 1: throw std::runtime_error("parser failed");
        default: throw 7;
        }
    };
    for (int kind = 0; kind < 3; ++kind) {
        SECTION("the parser throws for the second of three files, kind " + std::to_string(kind)) {
            FakeTree tree;
            tree.files["/r/a.pem"] = leaf;
            tree.files["/r/b.pem"] = leaf;
            tree.files["/r/c.pem"] = leaf;
            cd::FileRoot root = scan_root("/r");
            root.parse = [&](const std::string& name, std::string& bytes) -> cd::ParsedFile {
                if (name == "b.pem")
                    throw_kind(kind);
                return cd::parse_cert_file(name, bytes);
            };
            const Walked walked = walk_all(cd::file_reader(root, tree.leg())); // finishes: the cursor passed b.pem
            std::vector<std::string> paths;
            for (const auto& item : walked.items)
                paths.push_back(item.occ.store_or_path);
            CHECK(paths == std::vector<std::string>{"/r/a.pem", "/r/c.pem"}); // the files around it are answered
            REQUIRE(walked.gaps.size() == 1);
            CHECK(walked.gaps[0].state == "partial");
            CHECK(walked.gaps[0].reason == "unreadable_file");
        }
    }
    SECTION("the reader throws on the second read of a multi-chunk file") {
        FakeTree tree;
        tree.files["/r/big.pem"] = padded_pem(1536 * 1024); // two chunk calls: the control reads it twice
        tree.files["/r/z.pem"] = leaf;
        tree.mutate = [](const std::string& path, std::size_t read_number, std::string&) {
            if (path == "/r/big.pem" && read_number == 2)
                throw std::runtime_error("read failed");
        };
        cd::FileRoot root = scan_root("/r");
        root.verify_multi_chunk = true;
        const Walked walked = walk_all(cd::file_reader(root, tree.leg()));
        REQUIRE(walked.items.size() == 1);
        CHECK(walked.items[0].occ.store_or_path == "/r/z.pem");
        REQUIRE(walked.gaps.size() == 1);
        CHECK(walked.gaps[0].reason == "unreadable_file");
    }
    SECTION("the reader throws during a tier 2 sniff") {
        FakeTree tree;
        tree.files["/r/app.conf"] = leaf;
        tree.files["/r/z.pem"] = leaf;
        tree.mutate = [](const std::string& path, std::size_t, std::string&) {
            if (path == "/r/app.conf")
                throw std::bad_alloc();
        };
        const Walked walked = walk_all(cd::file_reader(scan_root("/r"), tree.leg()));
        REQUIRE(walked.items.size() == 1);
        CHECK(walked.items[0].occ.store_or_path == "/r/z.pem");
        REQUIRE(walked.gaps.size() == 1);
        CHECK(walked.gaps[0].reason == "unreadable_file");
    }
    SECTION("the control: with no throw all three files are answered and nothing is a gap") {
        FakeTree tree;
        tree.files["/r/a.pem"] = leaf;
        tree.files["/r/b.pem"] = leaf;
        tree.files["/r/c.pem"] = leaf;
        const Walked walked = walk_all(cd::file_reader(scan_root("/r"), tree.leg()));
        CHECK(walked.items.size() == 3);
        CHECK(walked.gaps.empty());
    }
}

TEST_CASE("scan candidates: the name alone decides what is opened", "[certificates_scan][candidates]") {
    using A = cd::Admit;
    const std::pair<const char*, A> table[] = {
        {"ca.pem", A::read},          {"CA.PEM", A::read},          {"bundle.crt", A::read},     {"x.cer", A::read},
        {"x.der", A::read},           {"x.p7b", A::read},           {"x.p7c", A::read},          {"x.spc", A::read},
        {"x.p12", A::read},           {"x.pfx", A::read},          {"x.jks", A::read},
        {"x.jceks", A::read},         {"x.keystore", A::read},      {"x.truststore", A::read},   {"x.bks", A::read},
        {"x.ks", A::read},            {"cacerts", A::read},         {"jssecacerts", A::read},    {"cert9.db", A::read},
        {"cert8.db", A::unsupported}, {"x.kdb", A::unsupported},    {"x.bcfks", A::unsupported}, {"x.uber", A::unsupported},
        {"x.sst", A::unsupported},    {"X.SST", A::unsupported},
        {"nginx.conf", A::sniff},     {"a.cnf", A::sniff},          {"a.cfg", A::sniff},         {"a.config", A::sniff},
        {"a.ini", A::sniff},          {"a.yaml", A::sniff},         {"a.yml", A::sniff},         {"a.json", A::sniff},
        {"a.xml", A::sniff},          {"a.properties", A::sniff},   {"a.ovpn", A::sniff},        {"notes.txt", A::sniff},
        {"README", A::sniff},         {".profile", A::sniff},       {"server.key", A::skip},     {"server.p8", A::skip},
        {"a.exe", A::skip},           {"a.tar.gz", A::skip},        {"a.pem.bak", A::skip},      {"a.so", A::skip},
    };
    for (const auto& [name, want] : table)
        CHECK(scan::candidate(name) == want);
}

TEST_CASE("scan candidates: a key file, an unlisted extension and a non-regular entry never reach the reader",
          "[certificates_scan][candidates]") {
    const std::string leaf = pem_of(raw_of(corpus::kRsaLeafHex));
    FakeTree tree;
    tree.files["/r/ok.pem"] = leaf; // the positive control: a candidate is read
    tree.files["/r/server.key"] = leaf;
    tree.files["/r/notes.bak"] = leaf;
    tree.files["/r/fifo.pem"] = leaf;
    tree.files["/r/device.pem"] = leaf;
    tree.files["/r/socket.pem"] = leaf;
    tree.files["/r/link.pem"] = leaf;
    cd::FileLeg leg = tree.leg();
    const auto base_list = leg.fs.list;
    leg.fs.list = [base_list](const std::string& dir, std::size_t cap) {
        auto r = base_list(dir, cap);
        for (auto& e : r.entries) { // FIFO, device and socket entries all list as `other`; a link as `link`
            if (e.name == "fifo.pem" || e.name == "device.pem" || e.name == "socket.pem")
                e.type = cd::fsw::DirEntry::Type::other;
            else if (e.name == "link.pem")
                e.type = cd::fsw::DirEntry::Type::link;
        }
        return r;
    };
    const Walked walked = walk_all(cd::file_reader(scan_root("/r"), leg));
    CHECK(walked.items.size() == 1);
    CHECK(tree.reads.size() == 1);
    CHECK(tree.reads.contains("/r/ok.pem"));
}

TEST_CASE("scan candidates: the sniff magics", "[certificates_scan][candidates]") {
    CHECK(scan::sniff_hit("some prose\n-----BEGIN CERTIFICATE-----\nMIIB\n"));
    CHECK(scan::sniff_hit(std::string_view("\xFE\xED\xFE\xED\x00\x00\x00\x02", 8)));
    CHECK(scan::sniff_hit(std::string_view("\xCE\xCE\xCE\xCE\x00\x00\x00\x02", 8)));
    CHECK(scan::sniff_hit(std::string_view("SQLite format 3\0rest", 20)));
    CHECK(scan::sniff_hit(std::string_view("\x30\x82\x01\x0a", 4)));
    CHECK_FALSE(scan::sniff_hit("listen 80;\nserver_name example.test;\n"));
    CHECK_FALSE(scan::sniff_hit("0x30 is a digit zero followed by text"));
    CHECK_FALSE(scan::sniff_hit(std::string_view("\x00\x01\x02\x03", 4)));
    CHECK_FALSE(scan::sniff_hit(""));
    CHECK_FALSE(scan::sniff_hit("-----BEGIN")); // not the marker with its space
}

TEST_CASE("scan sniff: only a certificate or PKCS#7 block at the start of a line is a hit, never a key",
          "[certificates_scan][sniff][candidates]") {
    // the positive controls: every label the PEM readers read, at the start of the text, of a line, after a CR
    for (const char* label : {"CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE", "PKCS7"}) {
        const std::string block = std::string("-----BEGIN ") + label + "-----\nMIIB\n";
        CHECK(scan::sniff_hit(block));
        CHECK(scan::sniff_hit("# comment\n" + block));
        CHECK(scan::sniff_hit("# comment\r" + block));
    }
    // a key block, a request and every label that is not a certificate are no hit, alone or beside prose
    for (const char* label : {"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY",
                              "CERTIFICATE REQUEST", "PUBLIC KEY", "X509 CRL"}) {
        const std::string block = std::string("-----BEGIN ") + label + "-----\nbody\n";
        CHECK_FALSE(scan::sniff_hit(block));
        CHECK_FALSE(scan::sniff_hit("# comment\n" + block));
    }
    // the same marker inside a line, or indented, is not at the start of one (the rule scan_pem applies)
    CHECK_FALSE(scan::sniff_hit("cert = \"-----BEGIN CERTIFICATE-----\"\n"));
    CHECK_FALSE(scan::sniff_hit("  -----BEGIN CERTIFICATE-----\nMIIB\n"));
    // a key block first and a certificate later is a hit (the certificate is there to read)
    CHECK(scan::sniff_hit("-----BEGIN PRIVATE KEY-----\nbody\n-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\nMIIB\n"));
    // a DER hit needs a SEQUENCE with a length byte a DER object can have: indefinite or one to four length bytes
    for (const unsigned char len : {0x80, 0x81, 0x82, 0x83, 0x84})
        CHECK(scan::sniff_hit(std::string("\x30") + static_cast<char>(len) + "\x01\x02"));
    for (const unsigned char len : {0x00, 0x05, 0x7f, 0x85, 0x86, 0xff})
        CHECK_FALSE(scan::sniff_hit(std::string("\x30") + static_cast<char>(len) + "\x01\x02"));
}

TEST_CASE("scan sniff: a file whose only PEM is a private key is read once, for the sniff, and never whole",
          "[certificates_scan][sniff]") {
    const std::string key_only = "-----BEGIN PRIVATE KEY-----\nplaceholder, not a key\n-----END PRIVATE KEY-----\n";
    const std::string leaf = pem_of(raw_of(corpus::kRsaLeafHex));
    FakeTree tree;
    tree.files["/r/ssh_host_key"] = key_only; // extensionless: a tier 2 candidate
    int parses = 0;
    const Walked walked = walk_all(cd::file_reader(scan_root("/r", nullptr, &parses), tree.leg()));
    CHECK(walked.items.empty());
    CHECK(walked.gaps.empty());
    CHECK(parses == 0);
    CHECK(tree.reads["/r/ssh_host_key"] == 1); // the sniff, and nothing after it
    // the control: the same extensionless name holding a certificate is sniffed, then read whole and parsed
    FakeTree cert;
    cert.files["/r/host_cert"] = leaf;
    int cert_parses = 0;
    CHECK(walk_all(cd::file_reader(scan_root("/r", nullptr, &cert_parses), cert.leg())).items.size() == 1);
    CHECK(cert_parses == 1);
    CHECK(cert.reads["/r/host_cert"] == 2);
    // a marker inside a line of configuration is not read whole either, and nothing is reported for it
    FakeTree inline_pem;
    inline_pem.files["/r/app.conf"] = "cert = \"" + leaf + "\"\n  " + leaf;
    int inline_parses = 0;
    const Walked inlined = walk_all(cd::file_reader(scan_root("/r", nullptr, &inline_parses), inline_pem.leg()));
    CHECK(inlined.items.empty());
    CHECK(inlined.gaps.empty());
    CHECK(inline_parses == 0);
    CHECK(inline_pem.reads["/r/app.conf"] == 1);
}

TEST_CASE("scan parser: a tier 2 file that no reader claims reports nothing, a tier 1 name keeps format_unsupported",
          "[certificates_scan][parser][sniff]") {
    const std::string der_like("\x30\x82\x00\x04\xde\xad\xbe\xef", 8);
    const auto report = [](const std::string& name, std::string bytes) { return scan::parse_scan_file(name, bytes); };
    // tier 2 (extensionless, .conf): the sniff hit on the bytes, nobody claims them: nothing said
    for (const char* tier2 : {"data", "state.conf"}) {
        const auto got = report(tier2, der_like);
        CHECK(got.objects.empty());
        CHECK(got.gaps.empty());
    }
    // tier 1 (a name that promises a certificate file): the same bytes are unsupported, never a clean answer
    for (const char* tier1 : {"x.der", "x.p12", "x.pem"}) {
        const auto got = report(tier1, der_like);
        CHECK(got.objects.empty());
        REQUIRE(got.gaps.size() == 1);
        CHECK(got.gaps[0].reason == "format_unsupported");
    }
    // a SQLite database of another program: nothing for an extensionless name, a gap for the NSS name
    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open(":memory:", &db) == SQLITE_OK);
    REQUIRE(sqlite3_exec(db, "CREATE TABLE t (a); INSERT INTO t VALUES (1)", nullptr, nullptr, nullptr) == SQLITE_OK);
    sqlite3_int64 size = 0;
    unsigned char* image = sqlite3_serialize(db, "main", &size, 0);
    REQUIRE(image != nullptr);
    const std::string other(reinterpret_cast<char*>(image), static_cast<std::size_t>(size));
    sqlite3_free(image);
    sqlite3_close(db);
    const auto quiet = report("state", other);
    CHECK(quiet.objects.empty());
    CHECK(quiet.gaps.empty());
    const auto named = report("cert9.db", other);
    CHECK(named.objects.empty());
    REQUIRE(named.gaps.size() == 1);
    CHECK(named.gaps[0].reason == "unreadable_file");
    // the control: a real NSS database is claimed under any name
    const auto nss = report("state", fx::kCert9);
    CHECK(nss.objects.size() == 3);
}

TEST_CASE("scan kdf budget: the checks, in order, and the first refusal is final", "[certificates_scan][kdf_budget]") {
    using V = scan::KdfBudget::Verdict;
    using U = scan::KdfBudget::Use;
    SECTION("one derivation: the limit itself is admitted, one more is not") {
        scan::KdfBudget at_limit;
        CHECK(at_limit.admit(scan::kKdfMaxIterations) == V::ok);
        scan::KdfBudget over;
        CHECK(over.admit(scan::kKdfMaxIterations + 1) == V::over_bound);
        CHECK(over.refused() == V::over_bound);
    }
    SECTION("the file's running total: three at the limit fit exactly, the next does not") {
        scan::KdfBudget b;
        for (int i = 0; i < 3; ++i)
            REQUIRE(b.admit(scan::kKdfMaxIterations) == V::ok);
        CHECK_FALSE(b.refused().has_value());
        CHECK(b.admit(1) == V::over_bound);
    }
    SECTION("a refused request charges nothing, but the refusal is final") {
        scan::KdfBudget b;
        CHECK(b.admit(scan::kKdfMaxIterations + 1) == V::over_bound);
        CHECK(b.admit(1) == V::over_bound); // within every limit, still refused: a reader that goes on derives nothing
    }
    SECTION("encrypted safes: sixteen are admitted, the seventeenth is not; a MAC check is not a safe") {
        scan::KdfBudget b;
        for (std::size_t i = 0; i < scan::kKdfMaxEncryptedSafes; ++i)
            REQUIRE(b.admit(1000, U::safe) == V::ok);
        CHECK(b.admit(1000, U::check) == V::ok); // the safe limit does not bind a check
        CHECK(b.admit(1000, U::safe) == V::over_bound);
    }
    SECTION("the stop predicate is asked before every derivation and ends the file") {
        int asked = 0;
        bool stop = false;
        scan::KdfBudget b([&] {
            ++asked;
            return stop;
        });
        CHECK(b.admit(10) == V::ok);
        CHECK(b.admit(10, U::safe) == V::ok);
        CHECK(asked == 2); // once per derivation admitted
        stop = true;
        CHECK(b.admit(10) == V::stopped);
        stop = false;
        CHECK(b.admit(10) == V::stopped); // final
        CHECK(b.refused() == V::stopped);
    }
    SECTION("the limits are checked before the stop predicate") {
        scan::KdfBudget b([] { return true; });
        CHECK(b.admit(scan::kKdfMaxIterations + 1) == V::over_bound);
        scan::KdfBudget c([] { return true; });
        CHECK(c.admit(1) == V::stopped);
    }
}

namespace {

X509* x509_of(const std::string& hex) {
    const std::string der = raw_of(hex);
    const unsigned char* p = reinterpret_cast<const unsigned char*>(der.data());
    X509* x = d2i_X509(nullptr, &p, static_cast<long>(der.size()));
    REQUIRE(x != nullptr);
    return x;
}

/// A certificates-only PKCS#7 SignedData made by OpenSSL's own encoder: `count` certificates (the corpus leaf and CA
/// first, then the leaf again).
std::string pkcs7_of(std::size_t count) {
    PKCS7* p7 = PKCS7_new();
    REQUIRE(p7 != nullptr);
    REQUIRE(PKCS7_set_type(p7, NID_pkcs7_signed) == 1);
    REQUIRE(PKCS7_content_new(p7, NID_pkcs7_data) == 1);
    X509* leaf = x509_of(corpus::kRsaLeafHex);
    X509* ca = x509_of(corpus::kRsaCaHex);
    for (std::size_t i = 0; i < count; ++i)
        REQUIRE(PKCS7_add_certificate(p7, i == 1 ? ca : leaf) == 1);
    unsigned char* out = nullptr;
    const int n = i2d_PKCS7(p7, &out);
    REQUIRE(n > 0);
    std::string der(reinterpret_cast<char*>(out), static_cast<std::size_t>(n));
    OPENSSL_free(out);
    PKCS7_free(p7);
    X509_free(leaf);
    X509_free(ca);
    return der;
}

bool has_format(const cd::FileObject& o, std::string_view format) {
    return std::ranges::any_of(o.props, [&](const sc::Prop& p) { return p.key == "container.format" && p.value == format; });
}

std::string pem_block(const std::string& label, const std::string& der) {
    const std::string b64 = yuzu::shared::base64_encode(der);
    std::string out = "-----BEGIN " + label + "-----\n";
    for (std::size_t i = 0; i < b64.size(); i += 64)
        out += b64.substr(i, 64) + "\n";
    return out + "-----END " + label + "-----\n";
}

} // namespace

TEST_CASE("scan parser: PEM and DER certificates carry their format", "[certificates_scan][parser]") {
    const std::string leaf = raw_of(corpus::kRsaLeafHex);
    std::string pem_bytes = pem_of(leaf);
    const auto from_pem = scan::parse_scan_file("c.pem", pem_bytes);
    REQUIRE(from_pem.objects.size() == 1);
    CHECK(std::string(from_pem.objects[0].der.begin(), from_pem.objects[0].der.end()) == leaf);
    CHECK(has_format(from_pem.objects[0], "pem"));
    CHECK(from_pem.gaps.empty());

    std::string der_bytes = leaf;
    const auto from_der = scan::parse_scan_file("c.der", der_bytes);
    REQUIRE(from_der.objects.size() == 1);
    CHECK(has_format(from_der.objects[0], "der"));
    CHECK_FALSE(has_format(from_der.objects[0], "pem")); // the control: the label is the format
}

TEST_CASE("scan parser: PKCS#7 yields the exact certificates, and none when it holds none", "[certificates_scan][parser]") {
    const std::string leaf = raw_of(corpus::kRsaLeafHex);
    const std::string ca = raw_of(corpus::kRsaCaHex);

    std::string two = pkcs7_of(2);
    const auto got = scan::parse_scan_file("chain.p7b", two);
    REQUIRE(got.objects.size() == 2);
    CHECK(std::string(got.objects[0].der.begin(), got.objects[0].der.end()) == leaf); // the bytes in the file, exactly
    CHECK(std::string(got.objects[1].der.begin(), got.objects[1].der.end()) == ca);
    CHECK(has_format(got.objects[0], "pkcs7"));
    CHECK(got.gaps.empty());

    // a valid PKCS#7 with no certificates is a clean answer (its few bytes carry a short-form length, so it is read
    // by the PKCS#7 reader directly, not through the long-form DER sniff of a whole file)
    const std::string none = pkcs7_of(0);
    const auto empty = yuzu::certificates_keystore::parse_pkcs7_der(none);
    REQUIRE(empty.has_value());
    CHECK(empty->objects.empty());
    CHECK(empty->gaps.empty());
    CHECK_FALSE(yuzu::certificates_keystore::parse_pkcs7_der("not a pkcs7").has_value()); // the control

    std::string in_pem = "# exported\n" + pem_block("PKCS7", pkcs7_of(2));
    const auto from_pem = scan::parse_scan_file("chain.p7b", in_pem);
    REQUIRE(from_pem.objects.size() == 2);
    CHECK(has_format(from_pem.objects[1], "pkcs7"));
    CHECK(from_pem.objects[0].offset == 11); // the block's offset in the file
}

TEST_CASE("scan occurrences: equal bytes held twice in a container are two occurrences, and discover's ids do not move",
          "[certificates_scan][parser][occ]") {
    // a PKCS#7 holding the leaf, the CA and the leaf again, through the real file source
    FakeTree tree;
    tree.files["/r/chain.p7b"] = pkcs7_of(3);
    const Walked walked = walk_all(scan::scan_source({"/r", 2}, tree.leg()).read);
    REQUIRE(walked.items.size() == 3);
    const auto id_of = [&](std::size_t i) { return sc::occ_id(walked.items[i].id, walked.items[i].occ); };
    CHECK(walked.items[0].id == walked.items[2].id);    // the same certificate twice
    CHECK(id_of(0) != id_of(2));                         // two places, so two occurrence ids
    CHECK(walked.items[0].occ.discriminator != walked.items[2].occ.discriminator);
    // a container object with no file offset leaves the offset empty (`-`), and its discriminator says so
    cd::FileRoot root = scan_root("/r");
    root.parse = [&](const std::string&, std::string&) {
        cd::ParsedFile p;
        for (int i = 0; i < 2; ++i) {
            cd::FileObject o;
            o.der = {0x30, 0x03, 0x02, 0x01, 0x00};
            o.offset.reset();
            o.index = static_cast<std::size_t>(i);
            p.objects.push_back(std::move(o));
        }
        return p;
    };
    FakeTree synthetic;
    synthetic.files["/r/c.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    const Walked two = walk_all(cd::file_reader(root, synthetic.leg()));
    REQUIRE(two.items.size() == 2);
    for (const auto& item : two.items)
        CHECK_FALSE(item.occ.offset.has_value());
    CHECK(two.items[0].occ.discriminator == "-#0");
    CHECK(two.items[1].occ.discriminator == "-#1");
    CHECK(sc::occ_id(two.items[0].id, two.items[0].occ) != sc::occ_id(two.items[1].id, two.items[1].occ));
    // the control: discover's file objects set no index and keep their offset, so the discriminator is the offset alone
    FakeTree plain;
    plain.files["/r/c.pem"] = "# preface\n" + pem_of(raw_of(corpus::kRsaLeafHex));
    const Walked pem = walk_all(cd::file_reader(root_over("/r"), plain.leg()));
    REQUIRE(pem.items.size() == 1);
    REQUIRE(pem.items[0].occ.offset.has_value());
    CHECK(pem.items[0].occ.discriminator == std::to_string(*pem.items[0].occ.offset));
    CHECK(*pem.items[0].occ.offset == 10); // the block's offset after the preface line
}

TEST_CASE("scan parser: more certificates than the cap is partial with walk_budget, never an over-read",
          "[certificates_scan][parser]") {
    std::string big = pkcs7_of(cd::kMaxCertsPerContainer + 1);
    const auto got = scan::parse_scan_file("big.p7b", big);
    CHECK(got.objects.size() == cd::kMaxCertsPerContainer);
    REQUIRE(got.gaps.size() == 1);
    CHECK(got.gaps[0].state == "partial");
    CHECK(got.gaps[0].reason == "walk_budget");
    // the control: exactly the cap is complete
    std::string exact = pkcs7_of(cd::kMaxCertsPerContainer);
    const auto full = scan::parse_scan_file("exact.p7b", exact);
    CHECK(full.objects.size() == cd::kMaxCertsPerContainer);
    CHECK(full.gaps.empty());
}

TEST_CASE("scan parser: an unknown or unreadable format is format_unsupported, never a clean answer",
          "[certificates_scan][parser]") {
    const auto unsupported = [](std::string bytes) {
        const auto got = scan::parse_scan_file("x.bin", bytes);
        return got.objects.empty() && got.gaps.size() == 1 && got.gaps[0].state == "unsupported" &&
               got.gaps[0].reason == "format_unsupported";
    };
    CHECK(unsupported(std::string("\x30\x82\x00\x04\xde\xad\xbe\xef", 8)));       // DER-shaped, neither certificate nor PKCS#7
    CHECK(unsupported(std::string("\xFE\xED\xFE\xED\x00\x00\x00\x02", 8)));       // a JKS header with no entry count: the layout reader declines it
    CHECK(unsupported(std::string("\xCE\xCE\xCE\xCE\x00\x00\x00\x02", 8)));       // the same for JCEKS
    CHECK(unsupported(std::string("SQLite format 3\0rest", 20)));                  // a SQLite header and nothing after it: not a database SQLite opens
    CHECK(unsupported("plain text with no marker"));
    // the control: a certificate is not unsupported
    CHECK_FALSE(unsupported(pem_of(raw_of(corpus::kRsaLeafHex))));
}

TEST_CASE("scan parser: the file buffer is zero after the parse, and after a throw", "[certificates_scan][wipe]") {
    const std::string text = pem_of(raw_of(corpus::kRsaLeafHex));
    const auto all_zero = [](const std::string& s) {
        return std::ranges::all_of(s, [](char c) { return c == '\0'; });
    };
    // returns: read the buffer AFTER parse_and_wipe came back
    std::string bytes = text;
    REQUIRE_FALSE(all_zero(bytes)); // the control: it held something
    const auto parsed = cd::parse_and_wipe(
        [](const std::string& name, std::string& b) { return scan::parse_scan_file(name, b); }, "c.pem", bytes);
    CHECK(parsed.objects.size() == 1);
    CHECK(bytes.size() == text.size());
    CHECK(all_zero(bytes));
    // throws: the same, observed in the buffer after the exception left the function
    std::string thrown = text;
    CHECK_THROWS_AS(cd::parse_and_wipe([](const std::string&, std::string&) -> cd::ParsedFile { throw std::runtime_error("x"); },
                                       "c.pem", thrown),
                    std::runtime_error);
    CHECK(thrown.size() == text.size());
    CHECK(all_zero(thrown));
}

TEST_CASE("scan wipe: the object guard zeroes its bytes on a normal exit, on a continue and on a throw", "[certificates_scan][wipe]") {
    // the driver declares one WipeBytesOnExit per object (run_slice): the guard is the whole contract of that exit, and
    // the buffers it wipes are the item's own (a test cannot read a driver local after the driver returns)
    const auto all_zero = [](const std::vector<unsigned char>& v) {
        return std::ranges::all_of(v, [](unsigned char c) { return c == 0; });
    };
    const std::vector<unsigned char> filled(48, 0x5A);
    std::vector<unsigned char> control = filled; // no guard: the bytes stay
    std::vector<unsigned char> normal = filled;
    {
        const cd::WipeBytesOnExit guard{normal};
    }
    std::vector<unsigned char> skipped = filled;
    for (int i = 0; i < 1; ++i) { // an object that is not a certificate leaves the loop body by `continue`
        const cd::WipeBytesOnExit guard{skipped};
        continue;
    }
    std::vector<unsigned char> thrown = filled;
    try {
        const cd::WipeBytesOnExit guard{thrown};
        throw std::runtime_error("x");
    } catch (const std::runtime_error&) {
    }
    CHECK_FALSE(all_zero(control));
    for (const auto* buffer : {&normal, &skipped, &thrown}) {
        CHECK(buffer->size() == filled.size()); // wiped in place, never released
        CHECK(all_zero(*buffer));
    }
}

TEST_CASE("scan keys: every property key a scan reader sets is a filter key and a typo is unknown_key",
          "[certificates_scan][keys]") {
    // each key passes a filter (the positive control), and the same key with one letter wrong is unknown_key
    for (const char* key : {"container.format", "ks.opened_with", "java.entry_type", "p12.friendly_name",
                            "p12.local_key_id", "nss.trust"}) {
        const auto where = sc::parse_where(std::string(key) + " eq aa"); // hex, so it is a value of every type
        CHECK(where.error.empty());
        REQUIRE(where.predicates.size() == 1);
        CHECK(where.predicates[0].key == key);
        CHECK(sc::parse_where(std::string(key) + "x eq aa").error == "unknown_key");
    }
}

// ---- the location tables ----

TEST_CASE("scan roots: every root of every OS table is a valid root, and the invalid spellings are not", "[certificates_scan][roots]") {
    for (const auto& r : scan::kLinuxRoots)
        CHECK(scan::valid_root(r.path));
    for (const auto& r : scan::kMacosRoots)
        CHECK(scan::valid_root(r.path));
    for (const auto& r : scan::linux_roots({{"root", "/root"}, {"alice", "/home/alice"}}))
        CHECK(scan::valid_root(r.path));
    const auto windows = scan::windows_roots("C:/ProgramData", "C:/Program Files", "C:/Program Files (x86)", "C:");
    CHECK(windows.size() == 1 + 8 * 2 + 3);
    for (const auto& r : windows)
        CHECK(scan::valid_root(r.path));
    for (const char* bad : {"", "relative/path", "/a/../refused", "/a/./b", "/a//b", "/a/b/", "C:/", "C:/a/", "C:/a/../b", "C:relative"})
        CHECK_FALSE(scan::valid_root(std::string_view(bad, std::char_traits<char>::length(bad))));
    CHECK_FALSE(scan::valid_root(std::string_view("/a\0b", 4)));
    // the controls: ordinary roots, with a space and a dot inside a component, are valid
    CHECK(scan::valid_root("/Library/Application Support"));
    CHECK(scan::valid_root("/home/u/.mozilla/firefox"));
    CHECK(scan::valid_root("D:/Program Files (x86)/Java"));
}

TEST_CASE("scan roots: a root spelled /a/../refused opens nothing", "[certificates_scan][roots]") {
    FakeTree tree;
    tree.files["/a/../refused/c.pem"] = pem_of(raw_of(corpus::kRsaLeafHex)); // would be listed by a walk of that spelling
    const cd::Source bad = scan::scan_source({"/a/../refused", 2}, tree.leg());
    const cd::Chunk chunk = bad.read("", 256, 1u << 20);
    CHECK_FALSE(chunk.ok);
    CHECK(chunk.failure.state == "inaccessible");
    CHECK(chunk.failure.reason == "read_failed");
    CHECK(tree.reads.empty()); // nothing was opened
    // the control: the same tree under a valid spelling is walked and read
    FakeTree good;
    good.files["/refused/c.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    const Walked walked = walk_all(scan::scan_source({"/refused", 2}, good.leg()).read);
    CHECK(walked.items.size() == 1);
    CHECK(good.reads.contains("/refused/c.pem"));
}

TEST_CASE("scan roots: the Windows plan holds no per-user path, and a lookup that failed contributes nothing", "[certificates_scan][roots]") {
    const auto contains_users = [](const std::vector<scan::ScanRoot>& roots) {
        return std::ranges::any_of(roots, [](const scan::ScanRoot& r) {
            std::string lower = r.path;
            std::ranges::transform(lower, lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            return lower.find("/users") != std::string::npos || lower.find("appdata") != std::string::npos;
        });
    };
    CHECK_FALSE(contains_users(scan::windows_roots("C:/ProgramData", "C:/Program Files", "C:/Program Files (x86)", "C:")));
    CHECK(scan::windows_roots(std::nullopt, std::nullopt, std::nullopt, std::nullopt).empty());
    const auto partial = scan::windows_roots("C:/ProgramData", std::nullopt, std::nullopt, "C:");
    CHECK(partial.size() == 1 + 3);
    // the control: the detector sees a users path when there is one
    CHECK(contains_users({{"C:/Users/a/AppData", 2}})); // personal-data-ok: synthetic test path
    for (const auto& r : scan::kMacosRoots)
        CHECK(std::string(r.path).find("/Users") == std::string::npos);
}


TEST_CASE("scan roots: the local users of a passwd text, capped, filtered and counted when dropped", "[certificates_scan][roots]") {
    const std::string passwd =
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "svc:x:999:999::/var/lib/svc:/bin/false\n"
        "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
        "alias:x:1001:1001::/home/alice:/bin/bash\n"       // the same home twice: once, under the first name
        "nobody:x:65534:65534:nobody:/nonexistent:/bin/false\n"
        "short:x:1004\n"                                      // not a passwd line
        "nouid:x:abc:1000::/home/nouid:/bin/sh\n"            // personal-data-ok: synthetic test path
        "rootfs:x:1005:1005::/:/bin/sh\n"                     // the root directory is no home
        "bob:x:1006:1006::/home/bob:/bin/sh";                 // no final newline
    const auto users = scan::local_user_homes(passwd);
    REQUIRE(users.users.size() == 3);
    CHECK(users.users[0].name == "root");
    CHECK(users.users[0].home == "/root");
    CHECK(users.users[1].name == "alice");
    CHECK(users.users[1].home == "/home/alice");
    CHECK(users.users[2].name == "bob");
    CHECK(users.users[2].home == "/home/bob");
    CHECK_FALSE(users.truncated);
    CHECK(users.dropped == 0); // `/`, `/nonexistent` and an ineligible uid are accounts with no usable home, said by nothing
    // an eligible account whose home cannot be used is counted, so the shell can say a user was left out
    const auto dropped = scan::local_user_homes(
        "bad:x:1002:1002::/home/../etc:/bin/sh\n"            // a `..` component
        "rel:x:1003:1003::home/rel:/bin/sh\n"                // a relative home
        "dbl:x:1007:1007::/home//dbl:/bin/sh\n"              // an empty component
        "ok:x:1008:1008::/home/ok:/bin/sh\n"); // personal-data-ok: synthetic test path
    CHECK(dropped.dropped == 3);
    REQUIRE(dropped.users.size() == 1);
    CHECK(dropped.users[0].name == "ok");
    // one trailing slash is a home, not a refusal: it is stripped
    const auto slashed = scan::local_user_homes("sl:x:1009:1009::/home/u/:/bin/sh\nnx:x:1010:1010::/nonexistent/:/bin/sh\n");
    REQUIRE(slashed.users.size() == 1);
    CHECK(slashed.users[0].home == "/home/u");
    CHECK(slashed.dropped == 0);
    CHECK(scan::local_user_homes("two:x:1011:1011::/home/two//:/bin/sh\n").dropped == 1); // a second slash is not; personal-data-ok: synthetic test path
    // more than the cap: exactly the cap is kept and the rest is a gap
    std::string many;
    for (int i = 0; i < 70; ++i)
        many += "u" + std::to_string(i) + ":x:" + std::to_string(2000 + i) + ":1::/home/u" + std::to_string(i) + ":/bin/sh\n";
    const auto capped = scan::local_user_homes(many);
    CHECK(capped.users.size() == scan::kMaxScanUsers);
    CHECK(capped.truncated);
    // the control: exactly the cap is not truncated
    std::string exact;
    for (std::size_t i = 0; i < scan::kMaxScanUsers; ++i)
        exact += "u" + std::to_string(i) + ":x:" + std::to_string(2000 + i) + ":1::/home/u" + std::to_string(i) + ":/bin/sh\n";
    CHECK_FALSE(scan::local_user_homes(exact).truncated);
    // each user gets the four browser and NSS directories, carrying the user's name; the machine roots carry none
    const auto roots = scan::linux_roots({{"alice", "/home/alice"}});
    CHECK(roots.size() == scan::kLinuxRoots.size() + 4);
    CHECK(roots.back().path == "/home/alice/.thunderbird");
    CHECK(roots.back().depth == 2);
    CHECK(roots.back().user == "alice");
    CHECK(roots.front().user.empty());
}

TEST_CASE("scan roots: a per-user root's rows carry the account name, a machine root's carry none",
          "[certificates_scan][roots][rows]") {
    const std::string leaf = pem_of(raw_of(corpus::kRsaLeafHex));
    FakeTree tree;
    tree.files["/home/alice/.mozilla/firefox/profile/cert.pem"] = leaf;
    tree.files["/etc/ssl/machine.pem"] = leaf;
    // the rows of each root through the real scan source, the way the shell builds them
    const auto rows_of = [&](const scan::ScanRoot& root) { return walk_all(scan::scan_source(root, tree.leg()).read).items; };
    const auto user_rows = rows_of({"/home/alice/.mozilla/firefox", 2, "alice"});
    REQUIRE(user_rows.size() == 1);
    CHECK(user_rows[0].occ.user == "alice");
    const auto machine_rows = rows_of({"/etc/ssl", 1});
    REQUIRE(machine_rows.size() == 1);
    CHECK(machine_rows[0].occ.user.empty());
    // the filter an operator writes: `occ.user eq alice` matches the user's row, not another name's and not a machine row
    const sc::ObjectRecord record;
    const auto alice = sc::parse_where("occ.user eq alice");
    REQUIRE(alice.error.empty());
    CHECK(sc::matches_all(alice.predicates, record, {}, user_rows[0].occ));
    CHECK_FALSE(sc::matches_all(sc::parse_where("occ.user eq bob").predicates, record, {}, user_rows[0].occ));
    CHECK_FALSE(sc::matches_all(alice.predicates, record, {}, machine_rows[0].occ));
}

TEST_CASE("scan roots: a status source answers its status and nothing else", "[certificates_scan][roots]") {
    const cd::Source failing = scan::status_source("scan:x", {"inaccessible", "read_failed"});
    const cd::Chunk f = failing.read("", 256, 1u << 20);
    CHECK_FALSE(f.ok);
    CHECK(f.failure.reason == "read_failed");
    const cd::Source gap = scan::status_source("scan:users", {"partial", "walk_budget"}, true);
    const cd::Chunk g = gap.read("", 256, 1u << 20);
    CHECK(g.ok);
    CHECK(g.finished);
    REQUIRE(g.gaps.size() == 1);
    CHECK(g.gaps[0].reason == "walk_budget");
}

// ---- the rows a scan writes ----

namespace {

struct Slice {
    std::vector<std::string> rows;
    std::string trailer;
    int exit_code = 0;
};

Slice run_slice_rows(std::vector<cd::Source> plan, const cd::Request& req, std::size_t slice_bytes = sc::kSliceBytes,
                     std::size_t tail_reserve = sc::kTailReserve) {
    cd::SliceEnv env;
    env.request = &req;
    env.make_plan = [&plan] { return std::move(plan); };
    env.key.fill(0x42);
    env.slice_bytes = slice_bytes;
    env.tail_reserve = tail_reserve;
    env.decode = [](std::span<const unsigned char> der, std::optional<std::int64_t> as_of) {
        return yuzu::certificates_x509::decode_x509(der, as_of);
    };
    Slice out;
    const auto result = cd::run_slice(env, [&](std::string_view row) { out.rows.emplace_back(row); });
    out.exit_code = result.exit_code;
    if (!out.rows.empty())
        out.trailer = out.rows.back();
    return out;
}

std::vector<cd::Source> one_root(FakeTree& tree) {
    std::vector<cd::Source> plan;
    plan.push_back(scan::scan_source({"/r", 2}, tree.leg()));
    return plan;
}

bool any_row_has(const Slice& s, std::string_view text) {
    return std::ranges::any_of(s.rows, [&](const std::string& r) { return r.find(text) != std::string::npos; });
}

} // namespace

TEST_CASE("scan rows: a keystore opened with the default password says how, and never says the password",
          "[certificates_scan][rows]") {
    FakeTree tree;
    tree.files["/r/store.jks"] = fx::kJksChangeit;
    tree.files["/r/ignored.key"] = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    const cd::Request req = request_with({}, cd::kScanSourceKinds);
    const Slice slice = run_slice_rows(one_root(tree), req);
    REQUIRE(slice.exit_code == 0);
    CHECK(slice.trailer.starts_with("discover|ok|"));
    // the control: the rows do carry the keystore's answer, so the negative below is not a run that read nothing
    CHECK(any_row_has(slice, "ks.opened_with"));
    CHECK(any_row_has(slice, "default_password"));
    CHECK(any_row_has(slice, "trusted-ca3"));
    CHECK(any_row_has(slice, "container.format"));
    CHECK_FALSE(any_row_has(slice, "changeit")); // no row (coverage, cursor and trailer included) holds the text
    CHECK_FALSE(tree.reads.contains("/r/ignored.key")); // a key file is never opened
}

TEST_CASE("scan rows: an alias with | a newline or a control byte reaches no row raw", "[certificates_scan][rows]") {
    std::string jks = fx::kJksChangeit;
    const std::string alias = "trusted-ca3";
    const std::size_t at = jks.find(alias);
    REQUIRE(at != std::string::npos);
    // the same length, so the layout holds: a pipe, a newline, a control byte and an escape in an alias
    jks.replace(at, alias.size(), std::string("a|b\nc\x01" "d\x1b" "e.f", alias.size()));
    FakeTree tree;
    tree.files["/r/store.jks"] = jks;
    const cd::Request req = request_with({}, cd::kScanSourceKinds);
    const Slice slice = run_slice_rows(one_root(tree), req);
    REQUIRE(slice.exit_code == 0);
    CHECK(any_row_has(slice, "a\\|b")); // the pipe is escaped, not a column separator
    for (const std::string& row : slice.rows) {
        CHECK(row.find('\n') == std::string::npos);
        CHECK(std::ranges::none_of(row, [](char c) { return static_cast<unsigned char>(c) < 0x20; }));
    }
    // the control: the untouched alias is written as it is
    FakeTree plain;
    plain.files["/r/store.jks"] = fx::kJksChangeit;
    CHECK(any_row_has(run_slice_rows(one_root(plain), req), "trusted-ca3"));
}

TEST_CASE("scan rows: a read failure and an unreadable directory are gaps, never an absent or complete root",
          "[certificates_scan][rows]") {
    const std::string der = raw_of(corpus::kRsaLeafHex);
    const cd::Request req = request_with({}, cd::kScanSourceKinds);
    FakeTree denied;
    denied.files["/r/a.pem"] = pem_of(der);
    denied.deny.insert("/r/a.pem");
    const Slice d = run_slice_rows(one_root(denied), req);
    CHECK(any_row_has(d, "partial|permission_denied"));
    CHECK_FALSE(any_row_has(d, "complete|absent"));
    // an unreadable directory
    FakeTree unreadable;
    unreadable.files["/r/a.pem"] = pem_of(der);
    cd::FileLeg leg = unreadable.leg();
    leg.fs.list = [](const std::string&, std::size_t) {
        cd::fsw::ListResult r;
        r.error = true;
        return r;
    };
    std::vector<cd::Source> plan;
    plan.push_back(scan::scan_source({"/r", 2}, leg));
    CHECK(any_row_has(run_slice_rows(std::move(plan), req), "partial|unreadable_directory"));
    // a directory over the entry cap
    FakeTree capped;
    cd::FileLeg cap_leg = capped.leg();
    cap_leg.fs.list = [](const std::string&, std::size_t) {
        cd::fsw::ListResult r;
        r.truncated = true;
        return r;
    };
    std::vector<cd::Source> capped_plan;
    capped_plan.push_back(scan::scan_source({"/r", 2}, cap_leg));
    const Slice c = run_slice_rows(std::move(capped_plan), req);
    CHECK(any_row_has(c, "partial|walk_budget"));
    CHECK_FALSE(any_row_has(c, "|complete|"));
    // the control: an intact tree is complete
    FakeTree intact;
    intact.files["/r/a.pem"] = pem_of(der);
    CHECK(any_row_has(run_slice_rows(one_root(intact), req), "complete"));
}

TEST_CASE("scan rows: a scan cursor is refused by discover and a discover cursor by scan", "[certificates_scan][rows]") {
    const std::string der = raw_of(corpus::kRsaLeafHex);
    FakeTree tree;
    for (int i = 0; i < 3; ++i)
        tree.files["/r/c" + std::to_string(i) + ".pem"] = pem_of(der);
    // a slice small enough to hold one certificate: the first slice ends with a cursor row
    const cd::Request scan_req = request_with({}, cd::kScanSourceKinds);
    const Slice first = run_slice_rows(one_root(tree), scan_req, 24u << 10, 8u << 10);
    std::string cursor;
    for (const std::string& row : first.rows)
        if (row.starts_with("cursor|"))
            cursor = row.substr(7, row.find('|', 7) - 7);
    REQUIRE_FALSE(cursor.empty());
    const auto fake_discover_plan = [] {
        std::vector<cd::Source> plan;
        cd::Source s;
        s.id = "linux:/etc/ssl/certs";
        s.kind = "trust";
        s.read = [](const std::string&, std::size_t, std::size_t) { return cd::Chunk{}; };
        plan.push_back(std::move(s));
        return plan;
    };
    // discover refuses the scan cursor (the plan it names is not discover's) and reads nothing
    const cd::Request discover_req = request_with({{"cursor", cursor}}, cd::kSourceKinds);
    const Slice refused = run_slice_rows(fake_discover_plan(), discover_req);
    CHECK(refused.exit_code == 1);
    CHECK(refused.trailer.starts_with("discover|invalid|bad_cursor|"));
    // the control: scan resumes its own cursor
    FakeTree again;
    for (int i = 0; i < 3; ++i)
        again.files["/r/c" + std::to_string(i) + ".pem"] = pem_of(der);
    const cd::Request resume_req = request_with({{"cursor", cursor}}, cd::kScanSourceKinds);
    const Slice resumed = run_slice_rows(one_root(again), resume_req, 24u << 10, 8u << 10);
    CHECK(resumed.exit_code == 0);
    CHECK(resumed.trailer.starts_with("discover|ok|"));
    // and scan refuses a discover cursor the same way: take one from a one-object discover slice
    std::vector<cd::Source> discover_plan = fake_discover_plan();
    discover_plan[0].read = [der](const std::string&, std::size_t, std::size_t) {
        cd::Chunk c;
        for (int i = 0; i < 2; ++i) {
            cd::Item item;
            item.id = sc::object_id({reinterpret_cast<const unsigned char*>(der.data()), der.size()});
            item.bytes.assign(der.begin(), der.end());
            item.der_len = der.size();
            item.occ.source_kind = "trust";
            item.occ.source_id = "linux:/etc/ssl/certs";
            item.occ.store_id = "x";
            item.occ.store_or_path = "/x/" + std::to_string(i);
            item.occ.ordinal = static_cast<std::uint64_t>(i);
            c.items.push_back(std::move(item));
        }
        return c;
    };
    const Slice d_first = run_slice_rows(std::move(discover_plan), request_with({}, cd::kSourceKinds), 24u << 10, 8u << 10);
    std::string d_cursor;
    for (const std::string& row : d_first.rows)
        if (row.starts_with("cursor|"))
            d_cursor = row.substr(7, row.find('|', 7) - 7);
    REQUIRE_FALSE(d_cursor.empty());
    const Slice back = run_slice_rows(one_root(tree), request_with({{"cursor", d_cursor}}, cd::kScanSourceKinds));
    CHECK(back.exit_code == 1);
    CHECK(back.trailer.starts_with("discover|invalid|bad_cursor|"));
}

namespace {

/// The columns of a coverage row (`coverage|id|kind|state|reason|objects=N`): none of the values here holds a pipe.
std::vector<std::string> split_columns(const std::string& row) {
    std::vector<std::string> out(1);
    for (const char c : row) {
        if (c == '|')
            out.emplace_back();
        else
            out.back() += c;
    }
    return out;
}

/// Every coverage row of a slice as {state, reason}, each reason checked against the closed table (a typo in a gap
/// token fails here, not in production).
std::vector<std::pair<std::string, std::string>> coverage_of(const Slice& s) {
    std::vector<std::pair<std::string, std::string>> out;
    for (const std::string& row : s.rows) {
        const auto c = split_columns(row);
        if (c[0] != "coverage")
            continue;
        REQUIRE(c.size() == 6);
        const std::string reason = c[4] == "-" ? std::string{} : c[4];
        CHECK(cd::known_reason(reason));
        out.emplace_back(c[3], reason);
    }
    return out;
}

bool has_coverage(const std::vector<std::pair<std::string, std::string>>& rows, std::string_view state, std::string_view reason) {
    return std::ranges::any_of(rows, [&](const auto& r) { return r.first == state && r.second == reason; });
}

} // namespace

TEST_CASE("scan rows: a parser that throws is one partial gap on its root, the slice goes on and every reason is a known one",
          "[certificates_scan][rows][throw]") {
    const std::string leaf = pem_of(raw_of(corpus::kRsaLeafHex));
    FakeTree tree;
    tree.files["/r/a.pem"] = leaf;
    tree.files["/r/b.pem"] = leaf;
    tree.files["/r/c.pem"] = leaf;
    cd::FileRoot root = scan_root("/r");
    root.parse = [&](const std::string& name, std::string& bytes) -> cd::ParsedFile {
        if (name == "b.pem")
            throw std::runtime_error("parser failed");
        return cd::parse_cert_file(name, bytes);
    };
    std::vector<cd::Source> plan;
    cd::Source source;
    source.id = "scan:/r";
    source.kind = "file";
    source.read = cd::file_reader(root, tree.leg());
    plan.push_back(std::move(source));
    const Slice slice = run_slice_rows(std::move(plan), request_with({}, cd::kScanSourceKinds));
    CHECK(slice.exit_code == 0); // an answer, not the internal_error a thrown slice would give
    CHECK(slice.trailer.starts_with("discover|ok|"));
    const auto occurrences = std::ranges::count_if(slice.rows, [](const std::string& r) { return r.starts_with("occ|"); });
    CHECK(occurrences == 2); // a.pem and c.pem, the file on each side of the one that threw
    const auto coverage = coverage_of(slice);
    REQUIRE(coverage.size() == 1);
    CHECK(has_coverage(coverage, "partial", "unreadable_file")); // exactly one gap, on the root
    CHECK_FALSE(any_row_has(slice, "action_failed"));
}

TEST_CASE("scan rows: a truncated keystore is a partial coverage row through the slice driver, a whole one is complete",
          "[certificates_scan][rows]") {
    const std::string whole = fx::kJksChangeit;
    FakeTree intact;
    intact.files["/r/store.jks"] = whole;
    const Slice good = run_slice_rows(one_root(intact), request_with({}, cd::kScanSourceKinds));
    const auto good_coverage = coverage_of(good);
    REQUIRE(good_coverage.size() == 1);
    CHECK(good_coverage[0].first == "complete"); // the control: a whole keystore leaves the root complete
    FakeTree cut;
    cut.files["/r/store.jks"] = whole.substr(0, whole.size() / 2);
    const Slice slice = run_slice_rows(one_root(cut), request_with({}, cd::kScanSourceKinds));
    const auto coverage = coverage_of(slice);
    REQUIRE(coverage.size() == 1);
    CHECK(has_coverage(coverage, "partial", "unreadable_file"));
    CHECK(slice.trailer.find("coverage=partial") != std::string::npos);
}

TEST_CASE("scan rows: a changed list of local users is a changed plan, and the cursor of the old one is refused",
          "[certificates_scan][rows][roots]") {
    const std::string leaf = pem_of(raw_of(corpus::kRsaLeafHex));
    const auto make_tree = [&] {
        auto tree = std::make_unique<FakeTree>();
        for (int i = 0; i < 3; ++i)
            tree->files["/etc/c" + std::to_string(i) + ".pem"] = leaf;
        return tree;
    };
    const auto plan_for = [](const std::vector<scan::LocalUser>& users, FakeTree& tree) {
        std::vector<cd::Source> plan;
        for (const scan::ScanRoot& root : scan::linux_roots(users))
            plan.push_back(scan::scan_source(root, tree.leg()));
        return plan;
    };
    const std::vector<scan::LocalUser> homes_a = {{"alice", "/home/alice"}};
    const std::vector<scan::LocalUser> homes_b = {{"alice", "/home/alice"}, {"bob", "/home/bob"}};
    const cd::Request first_req = request_with({}, cd::kScanSourceKinds);
    auto first_tree = make_tree();
    // a slice that holds one certificate: the first slice of the /etc root ends with a cursor row
    const Slice first = run_slice_rows(plan_for(homes_a, *first_tree), first_req, 24u << 10, 8u << 10);
    std::string cursor;
    for (const std::string& row : first.rows)
        if (row.starts_with("cursor|"))
            cursor = row.substr(7, row.find('|', 7) - 7);
    REQUIRE_FALSE(cursor.empty());
    const cd::Request resume_req = request_with({{"cursor", cursor}}, cd::kScanSourceKinds);
    // the control: the same users are the same plan, and the cursor continues
    auto same_tree = make_tree();
    const Slice same = run_slice_rows(plan_for(homes_a, *same_tree), resume_req, 24u << 10, 8u << 10);
    CHECK(same.exit_code == 0);
    CHECK(same.trailer.starts_with("discover|ok|"));
    // the negative: one more user is another plan
    auto changed_tree = make_tree();
    const Slice changed = run_slice_rows(plan_for(homes_b, *changed_tree), resume_req, 24u << 10, 8u << 10);
    CHECK(changed.exit_code == 1);
    CHECK(changed.trailer.starts_with("discover|invalid|bad_cursor|"));
}

TEST_CASE("scan roots: the per-user profiles row is one definition, in the closed table", "[certificates_scan][roots]") {
    const cd::Source source = scan::user_profiles_source();
    CHECK(source.id == "scan:user_profiles");
    CHECK(source.kind == "file");
    const cd::Chunk chunk = source.read("", 256, 1u << 20);
    CHECK_FALSE(chunk.ok);
    CHECK(chunk.failure.state == "not_attempted");
    CHECK(chunk.failure.reason == "user_dir_unmeasured");
    CHECK(cd::known_reason(chunk.failure.reason));
}

// ---- paging: off for every root but the disk walk's (#9609) ----

namespace {

constexpr std::size_t kOverCap = 50'001; // one entry over WalkLimits::max_dir_entries

/// A directory of 50,000 plain files and one certificate that sorts last, so a whole listing is over the cap and the
/// certificate is on the second page. Built straight into the tree: adding the entries one by one is quadratic.
struct BigDir {
    yuzu::shared::fs_walk::fixture::MemTree mem;
    FakeTree tree;
    BigDir() {
        auto& entries = mem.dirs["/r/d"];
        for (std::size_t i = 0; i + 1 < kOverCap; ++i) {
            char name[24];
            std::snprintf(name, sizeof name, "f%05zu.dat", i);
            entries.push_back({name, cd::fsw::DirEntry::Type::file});
        }
        entries.push_back({"zzz.pem", cd::fsw::DirEntry::Type::file});
        mem.dirs["/r"] = {{"d", cd::fsw::DirEntry::Type::dir}};
        tree.files["/r/d/zzz.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    }
    /// `with_identity`: the pages report their directory's device and file id, which paging needs to resume.
    [[nodiscard]] cd::FileLeg leg(bool with_identity) {
        cd::FileLeg l = tree.leg();
        l.fs = mem.ops();
        if (with_identity) {
            const auto inner = l.fs.list_page;
            l.fs.list_page = [inner](const std::string& d, const cd::fsw::ListFloor& floor, std::size_t cap,
                                     const std::function<bool()>& stop) {
                auto r = inner(d, floor, cap, stop);
                r.dev = 1;
                r.file_id = 2;
                return r;
            };
        }
        l.now = [this] { return mem.clock; }; // one clock: the walker's deadline is set and checked on the tree's own
        return l;
    }
};

cd::FileRoot pem_only_root(bool paged) {
    cd::FileRoot r = root_over("/r", [](const std::string& name) { return name.ends_with(".pem") ? cd::Admit::read : cd::Admit::skip; });
    r.depth = 2;
    r.paged_dirs = paged;
    return r;
}

} // namespace

TEST_CASE("scan paging: a scan root over a 50,001-entry directory is walk_budget and never pages (#9609)",
          "[certificates_scan][paging]") {
    BigDir big;
    const Walked walked = walk_all(cd::file_reader(scan_root("/r"), big.leg(true))); // list_page is offered
    CHECK(walked.items.empty());
    REQUIRE_FALSE(walked.gaps.empty());
    CHECK(walked.gaps[0].state == "partial");
    CHECK(walked.gaps[0].reason == "walk_budget");
    CHECK(big.mem.page_calls.empty()); // the root does not set paged_dirs, so no page is read
    // the same walk through the scan source of the plugin
    BigDir again;
    const Walked scanned = walk_all(scan::scan_source({"/r", 3}, again.leg(true)).read);
    CHECK(scanned.items.empty());
    CHECK(again.mem.page_calls.empty());
}

TEST_CASE("scan paging: with FileRoot.paged_dirs the certificate at the far end of an over-cap directory is found",
          "[certificates_scan][paging]") {
    BigDir big;
    const Walked walked = walk_all(cd::file_reader(pem_only_root(true), big.leg(true)));
    REQUIRE(walked.items.size() == 1);
    CHECK(walked.items[0].occ.store_or_path == "/r/d/zzz.pem");
    CHECK(walked.gaps.empty());
    CHECK(big.mem.page_calls.size() >= 2); // the directory was read in pages

    // pages that report no file id cannot be resumed: the directory is walk_budget, never paged
    BigDir no_id;
    const Walked blind = walk_all(cd::file_reader(pem_only_root(true), no_id.leg(false)));
    CHECK(blind.items.empty());
    REQUIRE_FALSE(blind.gaps.empty());
    CHECK(blind.gaps[0].reason == "walk_budget");
}

// ---- the stall rule: a listing that cannot finish is tried three times, then skipped ----

namespace {

/// A tree whose page reads the test can cut, as a deadline or a row cap cuts a page it is still reading, over the
/// walker's own fixture. The pages report one directory identity unless `fresh_ids` is set.
struct StallRig {
    yuzu::shared::fs_walk::fixture::MemTree mem;
    FakeTree tree;
    std::function<bool(const std::string& dir)> cut; ///< true: this page read is cut
    std::function<bool(const std::string& dir)> throws; ///< true: this page read throws (what() holds a path and a subject)
    std::set<std::string> denied;                    ///< directories whose page read is refused
    bool fresh_ids = false;
    std::uint64_t ids = 10;

    [[nodiscard]] cd::FileLeg leg() {
        cd::FileLeg l = tree.leg();
        l.fs = mem.ops();
        const auto inner = l.fs.list_page;
        l.fs.list_page = [this, inner](const std::string& d, const cd::fsw::ListFloor& floor, std::size_t cap,
                                       const std::function<bool()>& stop) {
            if (cut && cut(d))
                return cd::fsw::interrupted_page();
            if (throws && throws(d))
                throw std::runtime_error("/home/alice/secret-store CN=Alice Example");
            if (denied.contains(d)) {
                cd::fsw::ListResult refused;
                refused.error = true;
                refused.cause = cd::fsw::ListError::permission_denied;
                return refused;
            }
            auto r = inner(d, floor, cap, stop);
            r.dev = 1;
            r.file_id = fresh_ids ? ++ids : 2;
            return r;
        };
        l.now = [this] { return mem.clock; };
        return l;
    }
};

std::uint32_t tries_of(const cd::Chunk& c) {
    const auto pos = cd::detail::decode_file_pos(c.end_position);
    REQUIRE(pos.has_value());
    return pos->tries;
}

std::size_t depth_of(const cd::Chunk& c) {
    return cd::detail::decode_file_pos(c.end_position)->pos.dirs.size();
}

bool has_gap(const cd::Chunk& c, std::string_view reason) {
    return std::ranges::any_of(c.gaps, [&](const cd::SourceStatus& g) { return g.reason == reason; });
}

} // namespace

TEST_CASE("scan stall: a cut in the root's first page counts one try, then two, and the third ends the unit",
          "[certificates_scan][stall]") {
    StallRig rig;
    rig.mem.add_file("/r/b/c.pem", "");
    rig.tree.files["/r/b/c.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    int cuts_left = 1000;
    rig.cut = [&](const std::string&) { return cuts_left-- > 0; };
    const auto read = cd::file_reader(pem_only_root(true), rig.leg());

    const cd::Chunk one = read("", 256, 1u << 24);
    REQUIRE(one.ok);
    CHECK_FALSE(one.finished);
    CHECK(one.gaps.empty());
    CHECK(tries_of(one) == 1);
    const cd::Chunk two = read(one.end_position, 256, 1u << 24);
    CHECK(tries_of(two) == 2);
    CHECK(two.gaps.empty());
    const cd::Chunk three = read(two.end_position, 256, 1u << 24);
    CHECK(three.finished); // nothing was entered: the root's own listing ends the source
    CHECK(has_gap(three, "no_progress"));
    CHECK(three.items.empty());

    // the control: a listing that finishes on the third read is not skipped, and the certificate is found
    StallRig fine;
    fine.mem.add_file("/r/b/c.pem", "");
    fine.tree.files = rig.tree.files;
    int fine_cuts = 2;
    fine.cut = [&](const std::string&) { return fine_cuts-- > 0; };
    const Walked walked = walk_all(cd::file_reader(pem_only_root(true), fine.leg()));
    CHECK(walked.items.size() == 1);
    CHECK(walked.gaps.empty());
}

TEST_CASE("scan stall: a cut in a freshly entered child is an advance, a try only from the next read, and the child is then skipped",
          "[certificates_scan][stall]") {
    StallRig rig;
    rig.mem.add_file("/r/a/x.dat", "");
    rig.mem.add_file("/r/b/c.pem", "");
    rig.tree.files["/r/b/c.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    rig.cut = [](const std::string& dir) { return dir == "/r/a"; }; // /r/a never lists in time
    const auto read = cd::file_reader(pem_only_root(true), rig.leg());

    const cd::Chunk entered = read("", 256, 1u << 24);
    REQUIRE(entered.ok);
    CHECK(depth_of(entered) == 1); // the walk entered /r/a before its page was cut: an advance
    CHECK(tries_of(entered) == 0);
    CHECK(entered.gaps.empty());
    const cd::Chunk one = read(entered.end_position, 256, 1u << 24);
    CHECK(tries_of(one) == 1);
    const cd::Chunk two = read(one.end_position, 256, 1u << 24);
    CHECK(tries_of(two) == 2);
    const cd::Chunk skipped = read(two.end_position, 256, 1u << 24);
    CHECK_FALSE(skipped.finished); // the directory is given up, the unit goes on
    CHECK(has_gap(skipped, "no_progress"));
    CHECK(depth_of(skipped) == 0);
    CHECK(tries_of(skipped) == 0); // the count starts over
    // the sibling is walked: its certificate is delivered
    const Walked rest = walk_all_from(read, skipped.end_position);
    REQUIRE(rest.items.size() == 1);
    CHECK(rest.items[0].occ.store_or_path == "/r/b/c.pem");

    // the control: a listing that finishes on its second try is not skipped
    StallRig fine;
    fine.mem.add_file("/r/a/x.dat", "");
    fine.mem.add_file("/r/b/c.pem", "");
    fine.tree.files = rig.tree.files;
    int cuts = 2;
    fine.cut = [&](const std::string& dir) { return dir == "/r/a" && cuts-- > 0; };
    const Walked walked = walk_all(cd::file_reader(pem_only_root(true), fine.leg()));
    CHECK(walked.items.size() == 1);
    CHECK(walked.gaps.empty());
}

TEST_CASE("scan stall: a directory replaced on every page restarts and never counts",
          "[certificates_scan][stall]") {
    StallRig rig;
    auto& entries = rig.mem.dirs["/r/d"];
    for (std::size_t i = 0; i < kOverCap; ++i) {
        char name[24];
        std::snprintf(name, sizeof name, "f%05zu.dat", i);
        entries.push_back({name, cd::fsw::DirEntry::Type::file});
    }
    rig.mem.dirs["/r"] = {{"d", cd::fsw::DirEntry::Type::dir}};
    rig.fresh_ids = true;                                  // every page names another directory
    rig.mem.list_step = std::chrono::milliseconds(7000);   // a page costs a third of the walker's list deadline
    const auto read = cd::file_reader(pem_only_root(true), rig.leg());
    std::string position;
    for (int slice = 0; slice < 3; ++slice) {
        const cd::Chunk c = read(position, 256, 1u << 24);
        REQUIRE(c.ok);
        CHECK(c.restarted); // the replaced directory is listed again from its start: the read advanced
        CHECK_FALSE(has_gap(c, "no_progress"));
        CHECK(tries_of(c) == 0);
        position = c.end_position;
    }
}

// ---- links and over-long paths are reported, never silent ----

TEST_CASE("scan links: with links_are_gaps a skipped link is partial|reparse_point_not_read, without it nothing is said",
          "[certificates_scan][gaps]") {
    const auto walk = [](bool links_are_gaps) {
        StallRig rig;
        rig.mem.add_link("/r/l");
        rig.mem.add_file("/r/z.pem", "");
        rig.tree.files["/r/z.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
        cd::FileRoot root = pem_only_root(false);
        root.links_are_gaps = links_are_gaps;
        return walk_all(cd::file_reader(root, rig.leg()));
    };
    const Walked on = walk(true);
    CHECK(on.items.size() == 1);
    REQUIRE(on.gaps.size() == 1);
    CHECK(on.gaps[0].state == "partial");
    CHECK(on.gaps[0].reason == "reparse_point_not_read");
    const Walked off = walk(false); // the control
    CHECK(off.items.size() == 1);
    CHECK(off.gaps.empty());
    CHECK(cd::known_reason("reparse_point_not_read"));
}

TEST_CASE("scan names: a path of 4,096 bytes is read whole and one of 4,097 is partial|name_too_long with no row",
          "[certificates_scan][gaps]") {
    // "/r" and 19 directories of 200 bytes put the file's directory at 3,821 bytes
    const auto walk_with_name = [](std::size_t name_length) {
        FakeTree tree;
        std::string dir = "/r";
        for (int i = 0; i < 19; ++i)
            dir += "/" + std::string(200, 'd');
        const std::string path = dir + "/" + std::string(name_length - 4, 'f') + ".pem";
        tree.files[path] = pem_of(raw_of(corpus::kRsaLeafHex));
        cd::FileRoot root = root_over("/r");
        root.depth = 30;
        return std::pair{walk_all(cd::file_reader(root, tree.leg())), path.size()};
    };
    const auto [whole, whole_size] = walk_with_name(274);
    REQUIRE(whole_size == 4096);
    REQUIRE(whole.items.size() == 1);
    CHECK(whole.items[0].occ.store_or_path.size() == 4096);
    CHECK(whole.gaps.empty());
    const auto [long_one, long_size] = walk_with_name(275);
    REQUIRE(long_size == 4097);
    CHECK(long_one.items.empty());
    REQUIRE(long_one.gaps.size() == 1);
    CHECK(long_one.gaps[0].state == "partial");
    CHECK(long_one.gaps[0].reason == "name_too_long");
}

TEST_CASE("scan gaps: a link, a stall skip and a permission gap in one unit are three gaps on one row with one reason",
          "[certificates_scan][gaps]") {
    StallRig rig;
    rig.mem.add_link("/r/l");
    rig.mem.add_dir("/r/p");
    rig.mem.add_dir("/r/s");
    rig.mem.add_file("/r/z.pem", "");
    rig.tree.files["/r/z.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    rig.denied.insert("/r/p");
    rig.cut = [](const std::string& dir) { return dir == "/r/s"; };
    cd::FileRoot root = pem_only_root(true);
    root.links_are_gaps = true;

    const Walked walked = walk_all(cd::file_reader(root, rig.leg()));
    CHECK(walked.items.size() == 1); // the certificate after the three gaps is read
    std::vector<std::string> reasons;
    for (const auto& g : walked.gaps)
        reasons.push_back(g.reason);
    std::ranges::sort(reasons);
    CHECK(reasons == std::vector<std::string>{"no_progress", "permission_denied", "reparse_point_not_read"});

    // through the driver: one coverage row, partial, carrying the first reason only
    std::vector<cd::Source> plan(1);
    plan[0].id = "walk:/r";
    plan[0].kind = "file";
    plan[0].read = cd::file_reader(root, rig.leg());
    const cd::Request req = request_with({}, cd::kScanSourceKinds);
    const Slice slice = run_slice_rows(std::move(plan), req);
    std::size_t coverage_rows = 0;
    for (const auto& row : slice.rows)
        if (row.starts_with("coverage|")) {
            ++coverage_rows;
            CHECK(row.starts_with("coverage|walk:/r|file|partial|"));
        }
    CHECK(coverage_rows == 1);
    CHECK(slice.trailer.find("coverage=partial") != std::string::npos);
}

// ---- what a throw leaves in a row or a log line ----

namespace {

/// Captures spdlog output for one case and restores the default logger.
class LogCapture {
public:
    LogCapture() : saved_(spdlog::default_logger()) {
        auto logger = std::make_shared<spdlog::logger>("certificates_capture", std::make_shared<spdlog::sinks::ostream_sink_mt>(stream_));
        logger->set_level(spdlog::level::trace);
        logger->set_pattern("%v");
        spdlog::set_default_logger(logger);
    }
    ~LogCapture() { spdlog::set_default_logger(saved_); }
    LogCapture(const LogCapture&) = delete;
    LogCapture& operator=(const LogCapture&) = delete;
    [[nodiscard]] std::string text() const { return stream_.str(); }

private:
    std::ostringstream stream_;
    std::shared_ptr<spdlog::logger> saved_;
};

} // namespace

TEST_CASE("scan log: an exception whose what() holds a path and a subject reaches neither a row nor a log line",
          "[certificates_scan][log]") {
    const std::string secret = "/home/alice/secret-store CN=Alice Example";
    FakeTree tree;
    tree.files["/r/a.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    tree.files["/r/b.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    cd::FileRoot root = root_over("/r");
    root.parse = [&](const std::string& name, std::string& bytes) -> cd::ParsedFile {
        if (name == "a.pem")
            throw std::runtime_error(secret);
        return cd::parse_cert_file(name, bytes);
    };
    LogCapture log;
    std::vector<cd::Source> plan(1);
    plan[0].id = "walk:/r";
    plan[0].kind = "file";
    plan[0].read = cd::file_reader(root, tree.leg());
    const Slice slice = run_slice_rows(std::move(plan), request_with({}, cd::kScanSourceKinds));
    for (const auto& row : slice.rows) {
        CHECK(row.find("secret-store") == std::string::npos);
        CHECK(row.find("Alice Example") == std::string::npos);
    }
    const std::string logged = log.text();
    CHECK(logged.find("secret-store") == std::string::npos);
    CHECK(logged.find("Alice Example") == std::string::npos);
    // the control: the fixed line is logged, once, and the file after the throwing one is read
    CHECK(logged.find("a file's read or parse ended with an exception") != std::string::npos);
    CHECK(logged.find("a file's read or parse ended with an exception") == logged.rfind("a file's read or parse ended with an exception"));
    CHECK(any_row_has(slice, "b.pem"));
}

// ---- a listing that throws is that directory's gap, never a try ----

namespace {

/// Every slice of a walk, each cursor read in turn: what it delivered and the highest try count a cursor held.
struct TriedWalk {
    Walked walked;
    std::uint32_t tries = 0;
};

TriedWalk walk_counting_tries(const cd::ReadFn& read) {
    TriedWalk out;
    std::string position;
    for (int guard = 0; guard < 100; ++guard) {
        cd::Chunk c = read(position, 256, 1u << 24);
        REQUIRE(c.ok);
        for (auto& g : c.gaps)
            out.walked.gaps.push_back(g);
        for (auto& i : c.items)
            out.walked.items.push_back(std::move(i));
        if (c.finished)
            return out;
        out.tries = std::max(out.tries, tries_of(c));
        position = c.end_position;
    }
    FAIL("the walk did not finish");
    return out;
}

/// What a listing that threw leaves: one unreadable_directory gap, no try, the fixed line logged once and no what() text.
void expect_listing_gap(const TriedWalk& w, const LogCapture& log, std::size_t items) {
    CHECK(w.tries == 0);
    CHECK(w.walked.items.size() == items);
    REQUIRE(w.walked.gaps.size() == 1);
    CHECK(w.walked.gaps[0].state == "partial");
    CHECK(w.walked.gaps[0].reason == "unreadable_directory");
    const std::string logged = log.text();
    const std::string line = "a directory listing ended with an exception";
    CHECK(logged.find(line) != std::string::npos);
    CHECK(logged.find(line) == logged.rfind(line));
    CHECK(logged.find("secret-store") == std::string::npos); // fixed text: what() reaches no log line
    CHECK(logged.find("Alice Example") == std::string::npos);
}

} // namespace

TEST_CASE("scan throw: a listing that throws is that directory's gap wherever the walk stands, and what follows it is read",
          "[certificates_scan][stall][throw]") {
    SECTION("the thrower first, from an empty cursor") {
        StallRig rig;
        rig.mem.add_file("/r/a/x.dat", "");
        rig.mem.add_file("/r/b/c.pem", "");
        rig.tree.files["/r/b/c.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
        rig.throws = [](const std::string& dir) { return dir == "/r/a"; };
        LogCapture log;
        const TriedWalk w = walk_counting_tries(cd::file_reader(pem_only_root(true), rig.leg()));
        expect_listing_gap(w, log, 1);
        CHECK(w.walked.items[0].occ.store_or_path == "/r/b/c.pem");

        // through the driver: the unit is partial with the reason, and no row holds the exception text
        std::vector<cd::Source> plan(1);
        plan[0].id = "walk:/r";
        plan[0].kind = "file";
        plan[0].read = cd::file_reader(pem_only_root(true), rig.leg());
        const Slice slice = run_slice_rows(std::move(plan), request_with({}, cd::kScanSourceKinds));
        for (const auto& row : slice.rows) {
            CHECK(row.find("secret-store") == std::string::npos);
            CHECK(row.find("Alice Example") == std::string::npos);
        }
        CHECK(any_row_has(slice, "coverage|walk:/r|file|partial|unreadable_directory"));
    }
    SECTION("the thrower after a clean sibling") {
        StallRig rig;
        rig.mem.add_file("/r/a/x.dat", "");
        rig.mem.add_file("/r/b/y.dat", "");
        rig.mem.add_file("/r/c/c.pem", "");
        rig.tree.files["/r/c/c.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
        rig.throws = [](const std::string& dir) { return dir == "/r/b"; };
        LogCapture log;
        const TriedWalk w = walk_counting_tries(cd::file_reader(pem_only_root(true), rig.leg()));
        expect_listing_gap(w, log, 1);
        CHECK(w.walked.items[0].occ.store_or_path == "/r/c/c.pem");
    }
    SECTION("the root's own listing") {
        StallRig rig;
        rig.mem.add_file("/r/b/c.pem", "");
        rig.throws = [](const std::string& dir) { return dir == "/r"; };
        LogCapture log;
        const TriedWalk w = walk_counting_tries(cd::file_reader(pem_only_root(true), rig.leg()));
        expect_listing_gap(w, log, 0); // the root cannot be listed: the unit ends with its one gap
    }
    SECTION("a listing that is not paged") {
        FakeTree tree;
        tree.files["/r/a/a.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
        tree.files["/r/b/b.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
        cd::FileLeg leg = tree.leg();
        const auto inner = leg.fs.list;
        leg.fs.list = [inner](const std::string& dir, std::size_t cap) {
            if (dir == "/r/a")
                throw std::runtime_error("/home/alice/secret-store CN=Alice Example");
            return inner(dir, cap);
        };
        LogCapture log;
        const TriedWalk w = walk_counting_tries(cd::file_reader(pem_only_root(false), leg));
        expect_listing_gap(w, log, 1);
        CHECK(w.walked.items[0].occ.store_or_path == "/r/b/b.pem");
    }
}

TEST_CASE("scan throw: a listing that throws once is that directory's gap with no second try, and a root check that throws is a failed unit",
          "[certificates_scan][stall][throw]") {
    const auto tree_of = [](StallRig& rig) {
        for (const char* path : {"/r/a/a.pem", "/r/b/b.pem", "/r/c/c.pem"}) {
            rig.mem.add_file(path, "");
            rig.tree.files[path] = pem_of(raw_of(corpus::kRsaLeafHex));
        }
    };
    StallRig once;
    tree_of(once);
    int throws_left = 1;
    once.throws = [&](const std::string& dir) { return dir == "/r/b" && throws_left-- > 0; };
    LogCapture once_log;
    const TriedWalk w = walk_counting_tries(cd::file_reader(pem_only_root(true), once.leg()));
    expect_listing_gap(w, once_log, 2); // /r/b is not listed again: its certificate is not read, its siblings are

    StallRig calm; // the control: the same tree with no throw delivers all three and says nothing
    tree_of(calm);
    const TriedWalk control = walk_counting_tries(cd::file_reader(pem_only_root(true), calm.leg()));
    CHECK(control.walked.items.size() == 3);
    CHECK(control.walked.gaps.empty());

    StallRig root;
    cd::FileLeg leg = root.leg();
    LogCapture log;
    leg.root_state = [](const std::string&) -> cd::fsw::RootState { throw std::runtime_error("/home/alice/secret-store"); };
    const cd::Chunk c = cd::file_reader(pem_only_root(true), leg)("", 256, 1u << 24);
    CHECK_FALSE(c.ok);
    CHECK(c.failure.state == "inaccessible");
    CHECK(c.failure.reason == "read_failed");
    CHECK(log.text().find("secret-store") == std::string::npos);
    CHECK(log.text().find("a root check ended with an exception") != std::string::npos);
}

TEST_CASE("scan throw: a stop hook that throws is a try at the position the read started from, and the third ends the root",
          "[certificates_scan][stall][throw]") {
    StallRig rig;
    rig.mem.add_file("/r/b/c.pem", "");
    rig.tree.files["/r/b/c.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    cd::FileLeg leg = rig.leg();
    leg.stop = []() -> bool { throw std::runtime_error("/home/alice/secret-store CN=Alice Example"); };
    const auto read = cd::file_reader(pem_only_root(true), leg);
    LogCapture log;

    const cd::Chunk one = read("", 256, 1u << 24);
    REQUIRE(one.ok); // never a failed slice with the cursor it was given
    CHECK_FALSE(one.finished);
    CHECK(tries_of(one) == 1);
    CHECK(one.gaps.empty());
    const cd::Chunk two = read(one.end_position, 256, 1u << 24);
    REQUIRE(two.ok);
    CHECK(tries_of(two) == 2);
    const cd::Chunk three = read(two.end_position, 256, 1u << 24);
    REQUIRE(three.ok);
    CHECK(three.finished); // nothing was entered: the root's own listing ends the source
    CHECK(has_gap(three, "no_progress"));
    CHECK(three.items.empty());
    const std::string logged = log.text();
    CHECK(logged.find("a walk ended with an exception outside a listing") != std::string::npos);
    CHECK(logged.find("secret-store") == std::string::npos);
    CHECK(logged.find("Alice Example") == std::string::npos);
}
