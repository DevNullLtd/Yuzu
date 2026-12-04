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
 *    still emits fails [integrity].
 */

#include <catch2/catch_test_macros.hpp>

#include "certificates_discover.hpp"

#include <base64.hpp>

#include "cert_corpus_fixtures.hpp"

#include <algorithm>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace cd = yuzu::certificates_discover;
namespace sc = yuzu::shared::cert;
namespace corpus = yuzu::test::certcorpus;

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
            ++reads[path];
            if (offset == 0) {
                ++reads_from_zero;
                ++read_number[path];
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

Walked walk_all(const cd::ReadFn& read) {
    Walked out;
    std::string position;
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

TEST_CASE("scan coverage: the four reasons a keystore read can give are in the closed table", "[certificates_scan][kinds]") {
    for (const auto r : {"keystore_locked", "format_unsupported", "kdf_over_bound", "user_dir_unmeasured"})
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

/// A root that sniffs every `.conf` file for a PEM marker and reads every other name in full: the rule the sniff
/// tier needs, without the candidate tables (certificates_scan.hpp).
cd::FileRoot scan_root(const std::string& root, std::size_t* parsed_size = nullptr, int* parse_calls = nullptr) {
    cd::FileRoot r = root_over(root, [](const std::string& name) {
        return name.ends_with(".conf") ? cd::Admit::sniff : cd::Admit::read;
    });
    r.sniff_hit = [](std::string_view first_bytes) { return first_bytes.find("-----BEGIN ") != std::string_view::npos; };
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
