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
 *    still emits fails [integrity]; a sniff that reaches the parser, or a hit that is not re-read from offset 0,
 *    fails [sniff].
 *  - candidates: a name that is opened without passing `candidate` fails [candidates]; a budget that admits past a
 *    limit, or forgets a refusal, fails [kdf_budget].
 *  - parser: a PKCS#7 certificate re-encoded instead of delivered as the file holds it, a cap that over-reads, an
 *    unknown format read as a clean answer, or a buffer left unwiped after a parse or a throw fails [parser], [wipe].
 *  - keys: a container.format key missing from the key table fails [keys].
 *  - integrity: no second read, a second read keyed on size instead of the chunk-call count, or a mismatch that
 *    still emits fails [integrity].
 */

#include <catch2/catch_test_macros.hpp>

#include "certificates_discover.hpp"
#include "certificates_scan.hpp"

#include <base64.hpp>

#include "cert_corpus_fixtures.hpp"

#include <openssl/pkcs7.h>
#include <openssl/x509.h>

#include <algorithm>
#include <functional>
#include <map>
#include <set>
#include <stdexcept>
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

TEST_CASE("scan candidates: the name alone decides what is opened", "[certificates_scan][candidates]") {
    using A = cd::Admit;
    const std::pair<const char*, A> table[] = {
        {"ca.pem", A::read},          {"CA.PEM", A::read},          {"bundle.crt", A::read},     {"x.cer", A::read},
        {"x.der", A::read},           {"x.p7b", A::read},           {"x.p7c", A::read},          {"x.spc", A::read},
        {"x.sst", A::read},           {"x.p12", A::read},           {"x.pfx", A::read},          {"x.jks", A::read},
        {"x.jceks", A::read},         {"x.keystore", A::read},      {"x.truststore", A::read},   {"x.bks", A::read},
        {"x.ks", A::read},            {"cacerts", A::read},         {"jssecacerts", A::read},    {"cert9.db", A::read},
        {"cert8.db", A::unsupported}, {"x.kdb", A::unsupported},    {"x.bcfks", A::unsupported}, {"x.uber", A::unsupported},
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
    CHECK(unsupported(std::string("\xFE\xED\xFE\xED\x00\x00\x00\x02", 8)));       // JKS: no reader yet
    CHECK(unsupported(std::string("\xCE\xCE\xCE\xCE\x00\x00\x00\x02", 8)));       // JCEKS: no reader yet
    CHECK(unsupported(std::string("SQLite format 3\0rest", 20)));                  // cert9: no reader yet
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

