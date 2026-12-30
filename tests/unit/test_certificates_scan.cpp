/**
 * test_certificates_scan.cpp -- the certificates `scan` action below the driver: the source-kind vocabulary,
 * the file source's admit rule, depth and container answer, the integrity control over bytes assembled from more
 * than one chunk call (#9364), the candidate tiers, the sniff read and the key-derivation work budget.
 *
 * Every test runs over an injected listing and reader (no temp tree, no OS call, no process), so the suite costs
 * the same on every host and counts the calls it cares about.
 *
 * THE OPERATOR PASSWORD (a keystore password the scan action read by reference): [passwords] pins that every reader
 * gets it through scan_source, one file at a time; [nondisclosure] pins that no row, cursor, log line or error text
 * carries it, on both throw paths (the per-file catch of the slice driver, and the recovery at the plugin ABI seam,
 * which is the template of certificates_contained.hpp); each carries positive controls, so an empty capture or a run
 * that read nothing fails the case instead of passing it.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - kinds: discover accepting `file`, or scan accepting one of discover's seven, fails [kinds].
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
 *  - passwords: a reader that is not handed the delivered password, or a text, digest or hex of it in a row, a
 *    cursor or the log of either throw path, fails [passwords] and [nondisclosure]; a per-user root (a non-empty
 *    `user`) that is handed it, or an account with no name that becomes a root, fails [user_root] and [roots].
 *  - mount_table: a plan that reads a mount table that failed as "no network mounts" (a store or root that is still
 *    read), a failed table that changes the source ids, or a failed passwd that is not a failed `scan:users` source
 *    fails [mount_table].
 *  - stop and throw: a sniff cut by the deadline that reads as a clean miss, or a throw from the reader or the parser
 *    of one file that ends the slice instead of being that file's gap, fails [stop][throw].
 *  - relatives: an extension of a relative of the certificate (.crl .csr .req .p10 .stl .tsr .tst .ocsp .cvcert .cvc)
 *    missing from the tier 1 table, a relative file that no kind claims or that two kinds claim, a PEM block of a CRL or
 *    a request that is not an object, an unknown PEM label that is decoded, a trust list or a timestamp token whose
 *    carried certificates are lost, a bare relatives-extension file inside .ssh that is opened, an unaccepted relatives
 *    file that is a clean answer, or a certification request that has `bytes` rows (or whose challenge password is in
 *    any row) fails [relatives] and [csr_bytes].
 */

#include <catch2/catch_test_macros.hpp>

#include "certificates_contained.hpp"
#include "certificates_counting_fakes.hpp"
#include "certificates_discover.hpp"
#if !defined(_WIN32)
#include "certificates_file_leg.hpp"
#endif
#include "certificates_scan.hpp"
#include "cert_budget_shims.hpp"

#include <base64.hpp>
#include <mount_table_read.hpp>

#include "cert_corpus_fixtures.hpp"
#include "cert_request_fixtures.hpp"
#include "cert_revocation_fixtures.hpp"
#include "cert_signed_relatives_fixtures.hpp"
#include "certificates_keystore_fixtures.hpp"
#include "cert_ssh_openpgp_fixtures.hpp"
#include "certificates_operator_password_fixtures.hpp"
#include "fs_walk_fixture_tree.hpp"
#include "secret_wipe_probe.hpp"
#include "test_log_capture.hpp"


#include <spdlog/sinks/ostream_sink.h>
#include <spdlog/spdlog.h>

#include <openssl/pkcs12.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>

#include <sqlite3.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#if !defined(_WIN32)
#include <cstring>
#endif
#include <functional>
#include <map>
#include <memory>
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
namespace op = yuzu::test::certopw;
namespace rv = yuzu::test::revocation_fixtures;
namespace rq = yuzu::test::certrequest;
namespace sg = yuzu::test::signed_relatives;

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
    std::map<std::string, std::string_view> unanswered; ///< path -> the cause its every read answers `unanswered` with
    std::size_t unanswered_calls = 0;                    ///< chunk calls the reader answered `unanswered`
    std::map<std::string, std::size_t> deny_from_read; ///< path -> read number from which its reads answer permission_denied
    std::size_t chunk_limit = 1024 * 1024; ///< the most one call serves: the real reader's chunk size
    std::map<std::string, std::uint64_t> owners;      ///< path -> the uid its stamp reports (absent: the stamp reports none)
    std::map<std::string, std::uint64_t> link_counts; ///< path -> the hard-link count its stamp reports (absent: none)
    std::map<std::string, std::uint64_t> dir_owners;  ///< directory -> the uid its listing reports (absent: none)
    std::set<std::string> links;                      ///< file paths a listing types as a link
    std::vector<std::string> listed;                  ///< every directory a listing was asked for, in order

    [[nodiscard]] cd::FileLeg leg() {
        cd::FileLeg l;
        l.fs.list = [this](const std::string& dir, std::size_t) {
            listed.push_back(dir);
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
                    e.type = links.contains(path) ? cd::fsw::DirEntry::Type::link : cd::fsw::DirEntry::Type::file;
                }
                r.entries.push_back(std::move(e));
            }
            if (const auto o = dir_owners.find(dir); o != dir_owners.end())
                r.owner = o->second;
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
            if (const auto u = unanswered.find(path); u != unanswered.end()) {
                ++unanswered_calls;
                c.status = cd::rd::ReadStatus::unanswered;
                c.cause = u->second;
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
            c.bytes = yuzu::shared::SecretBytes(std::string_view(served.substr(at, n)));
            c.eof = n < max_bytes; // a short read: fewer bytes than asked
            c.stamp.size = it->second.size(); // the stamp never moves: only the content does
            c.stamp.mtime_s = 1;
            if (const auto o = owners.find(path); o != owners.end())
                c.stamp.owner = o->second;
            if (const auto lk = link_counts.find(path); lk != link_counts.end())
                c.stamp.links = lk->second;
            return c;
        };
        l.fs.now = [] { return std::chrono::steady_clock::now(); };
        return l;
    }
};

cd::FileRoot root_over(const std::string& root, std::function<cd::Admit(const std::string&)> admit = {}) {
    cd::FileRoot r;
    r.id = "test:" + root;
    r.kind = "file";
    r.root = root;
    r.store_id = root;
    r.parse = [](const std::string& name, std::string_view bytes, yuzu::shared::cert::Budget&) { return cd::parse_cert_file(name, bytes); };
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
    CHECK(request_with({{"source_kinds", "firmware"}}, cd::kScanSourceKinds).error == "bad_source_kinds"); // scan reads no firmware
    CHECK(request_with({{"source_kinds", "firmware"}}, cd::kSourceKinds).error.empty());
    CHECK(request_with({{"source_kinds", "file,machine"}}, cd::kScanSourceKinds).error == "bad_source_kinds");
}

TEST_CASE("scan coverage: the reasons a keystore read can give are in the closed table", "[certificates_scan][kinds]") {
    for (const auto r : {"keystore_locked", "format_unsupported", "kdf_over_bound", "user_dir_unmeasured",
                         "legacy_cipher_unavailable", "owner_or_link_refused"})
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
    CHECK(walked.gaps[0].state == cd::CoverageState::partial);
    CHECK(walked.gaps[0].reason.view() == "format_unsupported");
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
    root.parse = [&](const std::string&, std::string_view, yuzu::shared::cert::Budget&) {
        cd::ParsedFile p;
        cd::FileObject o;
        cd::assign_der(o, der);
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
        CHECK(walked.gaps[0].state == cd::CoverageState::partial);
        CHECK(walked.gaps[0].reason.view() == "store_changed_during_read");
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
        CHECK(walked.gaps[0].reason.view() == "permission_denied");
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
            CHECK(walked.gaps[0].state == cd::CoverageState::partial);
            CHECK(walked.gaps[0].reason.view() == "store_changed_during_read");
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

/// The accounts of a Linux device whose passwd lists exactly `users`, and whose plan reads them.
std::shared_ptr<const scan::Accounts> accounts_for(const std::vector<scan::LocalUser>& users) {
    auto accounts = std::make_shared<scan::Accounts>();
    accounts->scanned = users;
    for (const scan::LocalUser& u : users)
        accounts->homes.insert(u.home);
    return accounts;
}

/// A root over `root` that applies the scan rules: the candidate rule and the sniff.
cd::FileRoot scan_root(const std::string& root, std::size_t* parsed_size = nullptr, int* parse_calls = nullptr) {
    cd::FileRoot r = root_over(root, scan::candidate);
    r.sniff_hit = scan::sniff_hit;
    r.parse = [parsed_size, parse_calls](const std::string& name, std::string_view bytes, yuzu::shared::cert::Budget&) {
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
        CHECK(walked.gaps[0].state == cd::CoverageState::partial);
        CHECK(walked.gaps[0].reason.view() == "permission_denied");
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
        Walked walked = walk_all(scan::scan_source({"/r", 2}, leg, nullptr).read);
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
    tree.files["/r/over.p12"] = p12_with_mac_iterations(static_cast<int>(sc::kKdfMaxIterations) + 1);
    const Walked over = walk_all(scan::scan_source({"/r", 2}, tree.leg(), nullptr).read);
    CHECK(over.items.empty()); // no derivation ran, so nothing was opened
    REQUIRE(over.gaps.size() == 1);
    CHECK(over.gaps[0].state == cd::CoverageState::partial);
    CHECK(over.gaps[0].reason.view() == "kdf_over_bound");
    CHECK(over.gaps[0].at == "/r/over.p12"); // the gap names the keystore the derivation was refused for
    // a safe that needs the legacy provider is named the same way
    FakeTree legacy;
    legacy.files["/r/legacy.p12"] = fx::kP12Rc2Key;
    const Walked old_safe = walk_all(scan::scan_source({"/r", 2}, legacy.leg(), nullptr).read);
    REQUIRE(old_safe.gaps.size() == 1);
    CHECK(old_safe.gaps[0].reason.view() == "legacy_cipher_unavailable");
    CHECK(old_safe.gaps[0].at == "/r/legacy.p12");
    // the control: the same file at the bound's edge opens and delivers its certificate with no gap
    FakeTree edge;
    edge.files["/r/edge.p12"] = p12_with_mac_iterations(static_cast<int>(sc::kKdfMaxIterations));
    const Walked ok = walk_all(scan::scan_source({"/r", 2}, edge.leg(), nullptr).read);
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
    const Walked clean = walk_all(scan::scan_source({"/r", 2}, whole.leg(), nullptr).read);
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
    const auto read = scan::scan_source({"/r", 2}, leg, nullptr).read;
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
    Walked rest = walk_all_from(read, position);
    CHECK(rest.gaps.empty());
    for (auto& item : rest.items)
        delivered.push_back(std::move(item));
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
    REQUIRE(third.gaps.size() == 1);
    CHECK(third.gaps[0].state == cd::CoverageState::partial);
    CHECK(third.gaps[0].reason.view() == "deadline_exceeded");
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
    leg.fs.now = [&] { return clock; };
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
    CHECK(c.gaps[0].reason.view() == "deadline_exceeded");
}

TEST_CASE("scan clock: a leg whose clock is far from the system clock still lists and reads inside its budget",
          "[certificates_scan][deadline]") {
    // ADR-3008, #9708: the listing deadline, the file's read deadline and the parse budget are set from the leg's one clock
    // and checked against it. A deadline set from another clock is spent at once (a leg an hour ahead) or never.
    for (const std::chrono::hours skew : {std::chrono::hours(1), std::chrono::hours(-1), std::chrono::hours(24 * 365)}) {
        INFO("skew " << skew.count() << " h");
        FakeTree tree;
        tree.files["/r/a.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
        cd::FileLeg leg = tree.leg();
        leg.fs.now = [skew] { return std::chrono::steady_clock::now() + skew; };
        const cd::Chunk c = cd::file_reader(scan_root("/r"), leg)("", 256, 1u << 24);
        REQUIRE(c.ok);
        CHECK(c.items.size() == 1);
        CHECK(c.gaps.empty()); // no deadline_exceeded, no partial walk
        CHECK_FALSE(c.interrupted);
    }
}

TEST_CASE("scan stop: a parse the stop cut is parsed whole by the next slice, and the third cut keeps what parsed",
          "[certificates_scan][stop][parse]") {
    FakeTree tree;
    tree.files["/r/store.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    tree.files["/r/z.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    bool cut_parse = true;
    int parses = 0;
    cd::FileRoot root = root_over("/r");
    root.parse = [&](const std::string& name, std::string_view bytes, yuzu::shared::cert::Budget&) {
        cd::ParsedFile parsed = cd::parse_cert_file(name, bytes);
        if (name == "store.pem") {
            ++parses;
            if (cut_parse) // the stop cut the derivations after some certificates were parsed
                parsed.gaps.push_back({cd::CoverageState::partial, "deadline_exceeded"});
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
    CHECK(last.items.size() == 2); // store.pem with its gap, and z.pem after it in the same read
    REQUIRE(last.gaps.size() == 1);
    CHECK(last.gaps[0].reason.view() == "deadline_exceeded");
}

TEST_CASE("scan unanswered: a read the content reader did not answer ends the chunk with its cause and no gap",
          "[certificates_scan][unanswered]") {
    const std::string leaf = pem_of(raw_of(corpus::kRsaLeafHex));
    // the three causes of a bounded call that did not complete, at each read of a file: the sniff, the whole read and the
    // second read that verifies a file of more than one chunk
    for (const std::string_view cause : {"deadline_exceeded", "call_in_progress", "abandoned_call_pending"}) {
        SECTION("the whole read, cause " + std::string(cause)) {
            FakeTree tree;
            tree.files["/r/a.pem"] = leaf;
            tree.files["/r/b.pem"] = leaf;
            tree.files["/r/c.pem"] = leaf;
            tree.unanswered["/r/b.pem"] = cause;
            const cd::ReadFn read = cd::file_reader(root_over("/r"), tree.leg());
            std::vector<cd::Item> before; // what the calls read before the miss
            cd::Chunk first;
            std::string position;
            for (int guard = 0; guard < 100 && first.unanswered.empty(); ++guard) {
                first = read(position, 256, 1u << 24);
                REQUIRE(first.ok);
                for (auto& item : first.items)
                    before.push_back(std::move(item));
                position = first.end_position;
            }
            REQUIRE(before.size() == 1); // what it read before the miss is delivered
            CHECK(before[0].occ.store_or_path == "/r/a.pem");
            CHECK(first.unanswered == cause);
            CHECK_FALSE(first.finished);
            CHECK(first.gaps.empty()); // a miss is not a gap: the same call is asked again
            CHECK(tree.unanswered_calls == 1);
            CHECK_FALSE(tree.reads.contains("/r/c.pem")); // no later file is read
            // asked again at the end position, the file answers and the rest follows
            tree.unanswered.clear();
            const Walked rest = walk_all_from(read, first.end_position);
            REQUIRE(rest.items.size() == 2);
            CHECK(rest.items[0].occ.store_or_path == "/r/b.pem");
            CHECK(rest.items[1].occ.store_or_path == "/r/c.pem");
            CHECK(rest.gaps.empty());
        }
        SECTION("the sniff, cause " + std::string(cause)) {
            FakeTree tree;
            tree.files["/r/a.conf"] = leaf;
            tree.files["/r/b.conf"] = leaf;
            tree.files["/r/c.conf"] = leaf;
            tree.unanswered["/r/a.conf"] = cause;
            cd::FileRoot root = scan_root("/r");
            const cd::Chunk first = cd::file_reader(root, tree.leg())("", 256, 1u << 24);
            REQUIRE(first.ok);
            CHECK(first.items.empty());
            CHECK(first.unanswered == cause);
            CHECK_FALSE(first.finished);
            CHECK(first.gaps.empty());
            CHECK(tree.unanswered_calls == 1);
            CHECK(tree.reads.empty()); // the files after it are not sniffed
        }
        SECTION("the second read of a file of two chunks, cause " + std::string(cause)) {
            FakeTree tree;
            tree.files["/r/big.pem"] = padded_pem(1536 * 1024); // two chunk calls, so the file is read twice
            tree.files["/r/z.pem"] = leaf;
            tree.mutate = [&](const std::string& path, std::size_t read_number, std::string&) {
                if (path == "/r/big.pem" && read_number == 2)
                    tree.unanswered[path] = cause; // the file's second read goes unanswered
            };
            cd::FileRoot root = root_over("/r");
            root.verify_multi_chunk = true;
            const cd::Chunk first = cd::file_reader(root, tree.leg())("", 256, 1u << 24);
            REQUIRE(first.ok);
            CHECK(first.items.empty()); // nothing of a file that was not verified
            CHECK(first.unanswered == cause);
            CHECK_FALSE(first.finished);
            CHECK(first.gaps.empty());
            CHECK_FALSE(tree.reads.contains("/r/z.pem"));
        }
    }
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
            root.parse = [&](const std::string& name, std::string_view bytes, yuzu::shared::cert::Budget&) -> cd::ParsedFile {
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
            CHECK(walked.gaps[0].state == cd::CoverageState::partial);
            CHECK(walked.gaps[0].reason.view() == "unreadable_file");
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
        CHECK(walked.gaps[0].reason.view() == "unreadable_file");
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
        CHECK(walked.gaps[0].reason.view() == "unreadable_file");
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
        {"x.ks", A::read},            {"x.cat", A::read},           {"X.CAT", A::read},          {"cacerts", A::read},
        {"jssecacerts", A::read},     {"cert9.db", A::read},        {"jwks.json", A::read},      {"JWKS.JSON", A::read},
        {"x.jwk", A::read},           {"x.jwks", A::read},          {"x.mobileconfig", A::read}, {"x.mobileprovision", A::read},
        {"x.provisionprofile", A::read}, {"keys.json", A::sniff},
        {"cert8.db", A::unsupported}, {"x.kdb", A::unsupported},    {"x.bcfks", A::unsupported}, {"x.uber", A::unsupported},
        {"x.sst", A::unsupported},    {"X.SST", A::unsupported},
        {"x.crl", A::read},           {"X.CRL", A::read},           {"x.csr", A::read},          {"x.req", A::read},
        {"x.p10", A::read},           {"x.stl", A::read},           {"x.tsr", A::read},          {"x.tst", A::read},
        {"x.ocsp", A::read},          {"x.cvcert", A::read},        {"x.cvc", A::read},          {"x.ac", A::skip},
        {"x.crl.bak", A::skip},       {"x.crls", A::skip},
        {"nginx.conf", A::sniff},     {"a.cnf", A::sniff},          {"a.cfg", A::sniff},         {"a.config", A::sniff},
        {"a.ini", A::sniff},          {"a.yaml", A::sniff},         {"a.yml", A::sniff},         {"a.json", A::sniff},
        {"a.xml", A::sniff},          {"a.properties", A::sniff},   {"a.ovpn", A::sniff},        {"notes.txt", A::sniff},
        {"README", A::sniff},         {".profile", A::sniff},       {"server.key", A::skip},     {"server.p8", A::skip},
        {"a.exe", A::sniff},          {"a.dll", A::sniff},          {"a.sys", A::sniff},         {"a.ocx", A::sniff},
        {"a.cpl", A::sniff},          {"a.efi", A::sniff},          {"a.mui", A::sniff},         {"a.dylib", A::sniff},
        {"A.EXE", A::sniff},          {"a.msi", A::skip},           {"a.tar.gz", A::skip},       {"a.pem.bak", A::skip},
        {"a.so", A::skip},
    };
    for (const auto& [name, want] : table)
        CHECK(scan::candidate(name) == want);
    // the relatives of the certificate are the last ten tier 1 extensions and nothing else changed
    CHECK(scan::kTier1Extensions.size() == 31);
    CHECK(scan::kRelativeExtensions.size() == 10);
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
    for (const int len : {0x80, 0x81, 0x82, 0x83, 0x84})
        CHECK(scan::sniff_hit(std::string("\x30") + static_cast<char>(len) + "\x01\x02"));
    for (const int len : {0x00, 0x05, 0x7f, 0x85, 0x86, 0xff})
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
        CHECK(got.gaps[0].reason.view() == "format_unsupported");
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
    CHECK(named.gaps[0].reason.view() == "unreadable_file");
    // the control: a real NSS database is claimed under any name
    const auto nss = report("state", fx::kCert9);
    CHECK(nss.objects.size() == 3);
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
    const Walked walked = walk_all(scan::scan_source({"/r", 2}, tree.leg(), nullptr).read);
    REQUIRE(walked.items.size() == 3);
    const auto id_of = [&](std::size_t i) { return sc::occ_id(walked.items[i].id, walked.items[i].occ); };
    CHECK(walked.items[0].id == walked.items[2].id);    // the same certificate twice
    CHECK(id_of(0) != id_of(2));                         // two places, so two occurrence ids
    CHECK(walked.items[0].occ.discriminator != walked.items[2].occ.discriminator);
    // a container object with no file offset leaves the offset empty (`-`), and its discriminator says so
    cd::FileRoot root = scan_root("/r");
    root.parse = [&](const std::string&, std::string_view, yuzu::shared::cert::Budget&) {
        cd::ParsedFile p;
        for (int i = 0; i < 2; ++i) {
            cd::FileObject o;
            cd::assign_der(o, std::vector<unsigned char>{0x30, 0x03, 0x02, 0x01, 0x00});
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

TEST_CASE("scan parser: more certificates than the cap is partial with resource_exhausted, never an over-read",
          "[certificates_scan][parser]") {
    std::string big = pkcs7_of(sc::kMaxCertsPerSource + 1);
    const auto got = scan::parse_scan_file("big.p7b", big);
    CHECK(got.objects.size() == sc::kMaxCertsPerSource);
    REQUIRE(got.gaps.size() == 1);
    CHECK(got.gaps[0].state == cd::CoverageState::partial);
    CHECK(got.gaps[0].reason.view() == "resource_exhausted");
    // the control: exactly the cap is complete
    std::string exact = pkcs7_of(sc::kMaxCertsPerSource);
    const auto full = scan::parse_scan_file("exact.p7b", exact);
    CHECK(full.objects.size() == sc::kMaxCertsPerSource);
    CHECK(full.gaps.empty());
}

TEST_CASE("scan parser: a DER PKCS#7 bundle admits each certificate once, whatever the signed-relative sniff reads",
          "[certificates_scan][parser][budget]") {
    // 1,500 certificates in a file under the object bound, so the sniff for a trust list or a timestamp token reads it
    std::string large = pkcs7_of(1500);
    REQUIRE(large.size() <= sc::kMaxObjectBytes);
    const auto got = scan::parse_scan_file("large.p7b", large);
    CHECK(got.objects.size() == 1500);
    CHECK(got.gaps.empty());
    // a cap of exactly the certificates held: one admission each
    yuzu::shared::SecretBytes scratch;
    std::string three = pkcs7_of(3);
    sc::Budget exact = sc::budget_with_cap(3);
    const auto full = scan::parse_scan_file("three.p7b", three, exact, scratch, nullptr);
    CHECK(full.objects.size() == 3);
    CHECK(full.gaps.empty());
    CHECK(exact.objects() == 3);
    // one over the cap: the cap's certificates and the budget's reason
    std::string four = pkcs7_of(4);
    sc::Budget short_of = sc::budget_with_cap(3);
    const auto cut = scan::parse_scan_file("four.p7b", four, short_of, scratch, nullptr);
    CHECK(cut.objects.size() == 3);
    REQUIRE(cut.gaps.size() == 1);
    CHECK(cut.gaps[0].state == cd::CoverageState::partial);
    CHECK(cut.gaps[0].reason.view() == "resource_exhausted");
}

TEST_CASE("scan parser: a catalogue's signature walk is held to the one cap by the budget, and says so",
          "[certificates_scan][parser][budget]") {
    // exactly the cap: every certificate is admitted, none refused, so the walk is complete and the file is clean
    std::string exact = pkcs7_of(sc::kMaxCertsPerSource);
    const auto full = scan::parse_scan_file("exact.cat", exact);
    CHECK(full.objects.size() == sc::kMaxCertsPerSource);
    CHECK(full.gaps.empty());
    // one more: the cap's certificates are kept and the budget's reason is the gap
    std::string over = pkcs7_of(sc::kMaxCertsPerSource + 1);
    const auto got = scan::parse_scan_file("over.cat", over);
    CHECK(got.objects.size() == sc::kMaxCertsPerSource);
    CHECK(std::ranges::any_of(got.gaps, [](const cd::SourceStatus& g) { return g.state == cd::CoverageState::partial && g.reason.view() == "resource_exhausted"; }));
}

TEST_CASE("scan parser: signed_data_objects charges the caller's budget once per certificate and names why it stopped",
          "[certificates_scan][parser][budget]") {
    const std::string blob = pkcs7_of(3); // the corpus leaf, the CA, the leaf again: three occurrences
    const auto stopped_with = [](const cd::ParsedFile& f, std::string_view reason) {
        return std::ranges::any_of(f.gaps, [&](const cd::SourceStatus& g) { return g.state == cd::CoverageState::partial && g.reason.view() == reason; });
    };
    // a cap of exactly the three: each is admitted once (the walker's admission and the listing's are one), so no gap
    sc::Budget three = sc::budget_with_cap(3);
    const auto full = scan::detail::signed_data_objects(blob, "catalogue", three);
    CHECK(full.objects.size() == 3);
    CHECK(three.objects() == 3);
    const std::size_t leaf_size = raw_of(corpus::kRsaLeafHex).size();
    const std::size_t ca_size = raw_of(corpus::kRsaCaHex).size();
    CHECK(three.bytes() == 2 * leaf_size + ca_size);
    CHECK(three.ok());
    CHECK(full.gaps.empty());
    // a cap of two: the repeat of the leaf needs an admission of its own
    sc::Budget two = sc::budget_with_cap(2);
    CHECK(scan::detail::signed_data_objects(blob, "catalogue", two).objects.size() == 2);
    CHECK(two.bytes() == leaf_size + ca_size);
    // a cap of one: one object, the budget stops at the objects cap and the file says resource_exhausted
    sc::Budget one = sc::budget_with_cap(1);
    const auto cut = scan::detail::signed_data_objects(blob, "catalogue", one);
    CHECK(cut.objects.size() == 1);
    CHECK(one.objects() == 1);
    CHECK(one.stopped() == sc::BudgetStop::objects);
    CHECK(stopped_with(cut, "resource_exhausted"));
    // a stop already raised: no object, and the reason is the action's deadline
    sc::Budget stopped = sc::production_budget([] { return true; });
    const auto none = scan::detail::signed_data_objects(blob, "catalogue", stopped);
    CHECK(none.objects.empty());
    CHECK(stopped.stopped() == sc::BudgetStop::stop);
    CHECK(stopped_with(none, "deadline_exceeded"));
}

TEST_CASE("scan parser: a signature never gives more certificates than the budget admitted",
          "[certificates_scan][parser][budget]") {
    // the CA in definite length and the leaf in indefinite length: the SignedData walker and the PKCS#7 reader count
    // this set apart
    const std::string leaf = raw_of(corpus::kRsaLeafHex);
    const std::string ca = raw_of(corpus::kRsaCaHex);
    REQUIRE(leaf.substr(0, 2) == std::string("\x30\x82", 2)); // a header of four octets
    sg::Bytes carried{0x30, 0x80};
    carried.insert(carried.end(), leaf.begin() + 4, leaf.end());
    carried.insert(carried.end(), {0x00, 0x00});
    carried.insert(carried.end(), ca.begin(), ca.end());
    const sg::Bytes sd = sg::sequence(sg::cat({sg::integer({1}), sg::tlv(0x31, sg::Bytes{}),
                                               sg::sequence(sg::oid("1.2.840.113549.1.7.1")), sg::tlv(0xA0, carried),
                                               sg::tlv(0x31, sg::Bytes{})}));
    const sg::Bytes whole = sg::sequence(sg::cat({sg::oid("1.2.840.113549.1.7.2"), sg::tlv(0xA0, sd)}));
    const std::string blob(whole.begin(), whole.end());
    // the control: with room for both, both are delivered and each is charged its own octets
    sc::Budget room = sc::budget_with_cap(2);
    CHECK(scan::detail::signed_data_objects(blob, "catalogue", room).objects.size() == 2);
    CHECK(room.bytes() == leaf.size() + ca.size());
    // one admission: the CA, which the walker admits, is the certificate delivered
    sc::Budget one = sc::budget_with_cap(1);
    const auto got = scan::detail::signed_data_objects(blob, "catalogue", one);
    REQUIRE(got.objects.size() == 1);
    CHECK(std::ranges::equal(got.objects[0].der.view(), std::span(reinterpret_cast<const unsigned char*>(ca.data()), ca.size())));
    CHECK(one.objects() == 1);
    CHECK(one.bytes() == ca.size());
    CHECK(std::ranges::any_of(got.gaps, [](const cd::SourceStatus& g) { return g.state == cd::CoverageState::partial && g.reason.view() == "resource_exhausted"; }));
}

TEST_CASE("scan parser: a PEM file with more blocks than the cap is the cap's objects and partial|resource_exhausted; a stop in the framing is deadline_exceeded",
          "[certificates_scan][parser][pem][budget]") {
    const std::string one = pem_of(raw_of(corpus::kRsaLeafHex));
    const auto reasons = [](const cd::ParsedFile& f) {
        std::vector<std::string> out;
        for (const cd::SourceStatus& g : f.gaps)
            out.push_back(std::string(sc::token(g.state)) + "|" + std::string(g.reason.view()));
        return out;
    };
    std::string exact;
    for (std::size_t i = 0; i < sc::kMaxCertsPerSource; ++i)
        exact += one;
    const auto full = scan::parse_scan_file("bundle.pem", exact);
    CHECK(full.objects.size() == sc::kMaxCertsPerSource);
    CHECK(full.gaps.empty()); // the control: exactly the cap is complete
    const std::string over = exact + one;
    const auto past = scan::parse_scan_file("bundle.pem", over);
    CHECK(past.objects.size() == sc::kMaxCertsPerSource);
    CHECK(reasons(past) == std::vector<std::string>{"partial|resource_exhausted"});
    // the action's stop turns true at the third marker: the two blocks framed before it are kept, and the reason is the stop's
    int asked = 0;
    const auto cut = scan::parse_scan_file("bundle.pem", one + one + one + one, [&] { return ++asked > 2; });
    CHECK(cut.objects.size() == 2);
    CHECK(reasons(cut) == std::vector<std::string>{"partial|deadline_exceeded"});
    // a CRL block is bounded by the same budget: the framing stops at the cap and says so
    std::string relatives;
    for (std::size_t i = 0; i < sc::kMaxCertsPerSource + 1; ++i)
        relatives += "-----BEGIN X509 CRL-----\nYWJj\n-----END X509 CRL-----\n";
    const auto crls = scan::parse_scan_file("lists.pem", relatives);
    CHECK(std::ranges::any_of(crls.gaps, [](const cd::SourceStatus& g) { return g.state == cd::CoverageState::partial && g.reason.view() == "resource_exhausted"; }));
}

TEST_CASE("scan parser: a capped PEM file of relative blocks delivers the blocks framed before the refusal",
          "[certificates_scan][parser][pem][budget]") {
    const auto list = rv::from_hex(rv::kCrlHex);
    const std::string crl = pem_block("X509 CRL", std::string(list.begin(), list.end()));
    const std::string cert = pem_of(raw_of(corpus::kRsaLeafHex));
    const auto capped = [](const std::string& text) {
        yuzu::shared::SecretBytes scratch;
        sc::Budget budget = sc::budget_with_cap(3);
        return scan::parse_scan_file("lists.pem", text, budget, scratch, nullptr);
    };
    const auto past_the_cap = [](const cd::ParsedFile& f) {
        return f.gaps.size() == 1 && f.gaps[0].state == cd::CoverageState::partial && f.gaps[0].reason.view() == "resource_exhausted";
    };
    const auto at = capped(crl + crl + crl);
    CHECK(at.objects.size() == 3);
    CHECK(at.gaps.empty()); // the control: exactly the cap is complete
    const auto past = capped(crl + crl + crl + crl);
    CHECK(past.objects.size() == 3);
    CHECK(past_the_cap(past));
    // certificate blocks and lists that pass the cap together: the certificates, then the lists framed before the cap
    const auto mixed = capped(cert + cert + crl + crl);
    REQUIRE(mixed.objects.size() == 3);
    CHECK(mixed.objects[2].kind == sc::Kind::crl);
    CHECK(past_the_cap(mixed));
    // a stop raised in the framing delivers the blocks framed before it
    int total = 0;
    REQUIRE(scan::parse_scan_file("lists.pem", crl + crl + crl, [&] { ++total; return false; }).objects.size() == 3);
    bool cut_in_the_framing = false;
    for (int k = 0; k < total; ++k) {
        int asked = 0;
        const auto got = scan::parse_scan_file("lists.pem", crl + crl + crl, [&] { return ++asked > k; });
        REQUIRE(got.gaps.size() == 1);
        CHECK(got.gaps[0].reason.view() == "deadline_exceeded");
        cut_in_the_framing = cut_in_the_framing || (!got.objects.empty() && got.objects.size() < 3);
    }
    CHECK(cut_in_the_framing);
}

TEST_CASE("scan parser: the PKCS#7 blocks of one PEM file share the one cap, and each says so past it",
          "[certificates_scan][parser][pem][budget]") {
    const auto blocks = [](std::initializer_list<std::size_t> counts) {
        std::string text;
        for (const std::size_t n : counts)
            text += pem_block("PKCS7", pkcs7_of(n));
        return text;
    };
    const std::size_t cap = sc::kMaxCertsPerSource;
    const std::size_t third = cap / 3;
    REQUIRE(third * 3 < cap); // the three blocks below are under the cap one by one: only a budget they share can refuse
    const auto exact = scan::parse_scan_file("chain.p7b", blocks({third, third, cap - 2 * third}));
    CHECK(exact.objects.size() == cap);
    CHECK(exact.gaps.empty()); // the control: exactly the cap across three blocks is complete
    const auto past = scan::parse_scan_file("chain.p7b", blocks({third, third, cap - 2 * third + 1}));
    CHECK(past.objects.size() == cap);
    REQUIRE(past.gaps.size() == 1);
    CHECK(past.gaps[0].state == cd::CoverageState::partial);
    CHECK(past.gaps[0].reason.view() == "resource_exhausted");
}

TEST_CASE("scan budget: each file of one slice is read under a budget of its own, spent by no file before it",
          "[certificates_scan][budget]") {
    struct Entry {
        std::string name;
        std::size_t objects = 0;
        std::uint64_t steps = 0;
        bool ok = false;
    };
    std::vector<Entry> seen;
    cd::FileRoot root = root_over("/r");
    root.parse = [&](const std::string& name, std::string_view, yuzu::shared::cert::Budget& budget) {
        seen.push_back({name, budget.objects(), budget.steps(), budget.ok()});
        cd::ParsedFile parsed;
        if (name == "a.pem") { // the first file spends its whole budget and is refused at the cap
            while (budget.admit_object(1)) {
            }
            parsed.gaps.push_back({cd::CoverageState::partial, cd::reason_of(yuzu::shared::cert::budget_reason(budget.stopped()))});
        }
        return parsed;
    };
    FakeTree tree;
    tree.files["/r/a.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    tree.files["/r/b.pem"] = pem_of(raw_of(corpus::kRsaCaHex));
    (void)walk_all(cd::file_reader(root, tree.leg()));
    REQUIRE(seen.size() == 2);
    CHECK(seen[0].name == "a.pem");
    CHECK(seen[1].name == "b.pem");
    for (const Entry& e : seen) {
        CHECK(e.objects == 0);
        CHECK(e.steps == 0);
        CHECK(e.ok);
    }
}

TEST_CASE("scan budget: the action's stop raised inside a file reaches the decoder that file nests, and keeps what came before",
          "[certificates_scan][parser][pem][budget]") {
    const std::string text = pem_block("PKCS7", pkcs7_of(2)) + pem_block("PKCS7", pkcs7_of(2)) + pem_block("PKCS7", pkcs7_of(2));
    int total = 0;
    const auto whole = scan::parse_scan_file("chain.p7b", text, [&] { ++total; return false; });
    REQUIRE(whole.objects.size() == 6);
    REQUIRE(whole.gaps.empty());
    REQUIRE(total > 0);
    // the stop turns true at each question in turn: what is kept is whole blocks, never more as the stop comes earlier,
    // and a cut that lands inside the PKCS#7 reader (some blocks kept, some not) names the stop's reason
    std::size_t last = 0;
    bool cut_inside_the_reader = false;
    for (int k = 0; k <= total; ++k) {
        int asked = 0;
        const auto got = scan::parse_scan_file("chain.p7b", text, [&] { return ++asked > k; });
        CHECK(got.objects.size() % 2 == 0);
        CHECK(got.objects.size() >= last);
        last = got.objects.size();
        if (k < total) {
            REQUIRE(got.gaps.size() == 1);
            CHECK(got.gaps[0].state == cd::CoverageState::partial);
            CHECK(got.gaps[0].reason.view() == "deadline_exceeded");
        }
        cut_inside_the_reader = cut_inside_the_reader || (!got.objects.empty() && got.objects.size() < 6);
    }
    CHECK(cut_inside_the_reader);
    CHECK(last == 6);
}

TEST_CASE("scan parser: a stop that throws in the signature walk is partial|deadline_exceeded, never unreadable_file",
          "[certificates_scan][parser][budget]") {
    std::string two = pkcs7_of(2);
    const auto got = scan::parse_scan_file("two.cat", two, [] { return true; });
    CHECK(std::ranges::any_of(got.gaps, [](const cd::SourceStatus& g) { return g.state == cd::CoverageState::partial && g.reason.view() == "deadline_exceeded"; }));
    const auto thrown = scan::parse_scan_file("two.cat", two, []() -> bool { throw std::bad_alloc(); });
    CHECK(std::ranges::any_of(thrown.gaps, [](const cd::SourceStatus& g) { return g.state == cd::CoverageState::partial && g.reason.view() == "deadline_exceeded"; }));
    CHECK_FALSE(std::ranges::any_of(thrown.gaps, [](const cd::SourceStatus& g) { return g.reason.view() == "unreadable_file"; }));
}

TEST_CASE("scan parser: an unknown or unreadable format is format_unsupported, never a clean answer",
          "[certificates_scan][parser]") {
    const auto unsupported = [](std::string bytes) {
        const auto got = scan::parse_scan_file("x.bin", bytes);
        return got.objects.empty() && got.gaps.size() == 1 && got.gaps[0].state == cd::CoverageState::partial &&
               got.gaps[0].reason.view() == "format_unsupported";
    };
    CHECK(unsupported(std::string("\x30\x82\x00\x04\xde\xad\xbe\xef", 8)));       // DER-shaped, neither certificate nor PKCS#7
    CHECK(unsupported(std::string("\xFE\xED\xFE\xED\x00\x00\x00\x02", 8)));       // a JKS header with no entry count: the layout reader declines it
    CHECK(unsupported(std::string("\xCE\xCE\xCE\xCE\x00\x00\x00\x02", 8)));       // the same for JCEKS
    CHECK(unsupported(std::string("SQLite format 3\0rest", 20)));                  // a SQLite header and nothing after it: not a database SQLite opens
    CHECK(unsupported("plain text with no marker"));
    // the control: a certificate is not unsupported
    CHECK_FALSE(unsupported(pem_of(raw_of(corpus::kRsaLeafHex))));
}

TEST_CASE("scan wipe: an item's bytes are zeroed when the item is destroyed, on a normal exit and on a throw",
          "[certificates_scan][wipe]") {
    const std::array<unsigned char, 48> filled = [] {
        std::array<unsigned char, 48> a{};
        a.fill(0x5A);
        return a;
    }();
    const yuzu::test::WipeProbe probe;
    unsigned char* normal = nullptr;
    unsigned char* thrown = nullptr;
    {
        cd::Item item;
        item.bytes.assign(std::span<const unsigned char>(filled));
        normal = item.bytes.data();
    }
    try {
        cd::Item item;
        item.bytes.assign(std::span<const unsigned char>(filled));
        thrown = item.bytes.data();
        throw std::runtime_error("x");
    } catch (const std::runtime_error&) {
    }
    CHECK(yuzu::test::WipeProbe::wiped(normal));
    CHECK(yuzu::test::WipeProbe::wiped(thrown));
    CHECK(yuzu::test::WipeProbe::every_record_zero());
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
        CHECK(scan::valid_root(r.path, r.drive_path));
    for (const char* bad : {"", "relative/path", "/a/../refused", "/a/./b", "/a//b", "/a/b/", "C:/", "C:/a/", "C:/a/../b", "C:relative"})
        CHECK_FALSE(scan::valid_root(std::string_view(bad, std::char_traits<char>::length(bad))));
    CHECK_FALSE(scan::valid_root(std::string_view("/a\0b", 4)));
    // the controls: ordinary roots, with a space and a dot inside a component, are valid
    CHECK(scan::valid_root("/Library/Application Support"));
    CHECK(scan::valid_root("/home/u/.mozilla/firefox"));
    CHECK(scan::valid_root("D:/Program Files (x86)/Java", true));
    // a drive form is a relative path on a POSIX host
    CHECK_FALSE(scan::valid_root("D:/Program Files (x86)/Java", false));
    CHECK(scan::valid_root("D:/Program Files (x86)/Java") == scan::kDriveRoots);
}

TEST_CASE("scan roots: a uid is at most ten digits and a number", "[certificates_scan][roots]") {
    const auto line = [](std::string_view uid) {
        return scan::parse_passwd_line("u:x:" + std::string(uid) + ":1::/home/u:/bin/sh"); // personal-data-ok: synthetic test path
    };
    CHECK(line("9999999999").parsed);
    CHECK(line("9999999999").uid == 9999999999ULL);
    for (const std::string_view bad : {"10000000000", "18446744073709551616", "99999999999999999999", "12a", "-1", "+1", " 1"}) {
        INFO(bad);
        CHECK_FALSE(line(bad).parsed);
    }
}

TEST_CASE("scan roots: a root spelled /a/../refused opens nothing", "[certificates_scan][roots]") {
    FakeTree tree;
    tree.files["/a/../refused/c.pem"] = pem_of(raw_of(corpus::kRsaLeafHex)); // would be listed by a walk of that spelling
    const cd::Source bad = scan::scan_source({"/a/../refused", 2}, tree.leg(), nullptr);
    const cd::Chunk chunk = bad.read("", 256, 1u << 20);
    CHECK_FALSE(chunk.ok);
    CHECK(chunk.failure.state == cd::CoverageState::inaccessible);
    CHECK(chunk.failure.reason.view() == "read_failed");
    CHECK(tree.reads.empty()); // nothing was opened
    // the control: the same tree under a valid spelling is walked and read
    FakeTree good;
    good.files["/refused/c.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    const Walked walked = walk_all(scan::scan_source({"/refused", 2}, good.leg(), nullptr).read);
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
        ":x:1011:1011::/home/anon:/bin/sh\n"                // personal-data-ok: synthetic test path; no name, counted
        "ok:x:1008:1008::/home/ok:/bin/sh\n"); // personal-data-ok: synthetic test path
    CHECK(dropped.dropped == 4);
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
    const auto roots = scan::linux_roots({{"alice", "/home/alice", 1000}});
    CHECK(roots.size() == scan::kLinuxRoots.size() + scan::kLinuxUserRoots.size() + scan::kLinuxUserKeyRoots.size());
    const auto& thunderbird = roots[roots.size() - 3];
    CHECK(thunderbird.path == "/home/alice/.thunderbird");
    CHECK(thunderbird.depth == 2);
    CHECK(thunderbird.user == "alice");
    CHECK(roots.front().user.empty());
    // the browser and NSS roots carry no owner rule; the key directories carry the account's uid and are read by name
    for (const auto& r : roots) {
        const bool key_dir = r.path == "/home/alice/.ssh" || r.path == "/home/alice/.gnupg";
        CHECK(r.owner.has_value() == key_dir);
        CHECK(static_cast<bool>(r.admit) == key_dir);
        if (key_dir) {
            CHECK(*r.owner == 1000);
            CHECK(r.user == "alice");
            CHECK(r.depth == 1);
        }
    }
    CHECK(roots[roots.size() - 2].key_sibling); // .ssh asks for the presence answer
    CHECK_FALSE(roots.back().key_sibling);      // .gnupg does not
    // two accounts that share a home keep the first line's uid, as they keep its name
    const auto shared = scan::local_user_homes("first:x:1001:1::/home/shared:/bin/sh\nsecond:x:1002:1::/home/shared:/bin/sh\n");
    REQUIRE(shared.users.size() == 1);
    CHECK(shared.users[0].name == "first");
    CHECK(shared.users[0].uid == 1001);
}

// ---- the one classifier (classify_dir): who can write the directory a file is in ----

namespace {

/// The Linux accounts of a passwd text, scanned as the plan scans them (uid 0 and from 1000).
scan::Accounts accounts_of_passwd(const std::string& passwd) {
    return scan::linux_accounts(passwd, scan::local_user_homes(passwd).users);
}

const std::string kClassifierPasswd =
    "root:x:0:0::/root:/bin/sh\n"
    "alice:x:1000:1000::/home/alice:/bin/sh\n"
    "svc:x:300:300::/srv/svc:/bin/false\n"   // a service account: below the scanned uid range, its home is still its own
    "rootfs:x:1001:1001::/:/bin/sh\n"        // an account whose home is `/` is no home
    "nobody:x:65534:65534::/nonexistent:/bin/false\n";

}  // namespace

TEST_CASE("scan classifier: a directory is machine, user or key by who can write it, on Linux",
          "[certificates_scan][classifier]") {
    const scan::Accounts accounts = accounts_of_passwd(kClassifierPasswd);
    REQUIRE(accounts.complete);
    const auto cls = [&](std::string_view dir) { return scan::classify_dir(dir, accounts).cls; };
    CHECK(cls("/opt/app") == scan::DirClass::machine);
    CHECK(cls("/opt") == scan::DirClass::machine);
    CHECK(cls("/srv/app") == scan::DirClass::machine);
    CHECK(cls("/") == scan::DirClass::machine);                // an account whose home is `/` does not make the machine a home
    CHECK(cls("/home/alice") == scan::DirClass::user);
    CHECK(cls("/home/alice/.mozilla/firefox") == scan::DirClass::user);
    CHECK(cls("/home/alicia") == scan::DirClass::machine);     // a component boundary, not a prefix; personal-data-ok: synthetic test path
    CHECK(cls("/srv/svc") == scan::DirClass::user);            // a home below a machine root (#9756)
    CHECK(cls("/srv/svc/deep/nested") == scan::DirClass::user);
    CHECK(cls("/root") == scan::DirClass::user);
    // a key directory: the outermost .ssh or .gnupg component, whoever's home it is under
    const scan::DirVerdict ssh = scan::classify_dir("/home/alice/.ssh", accounts);
    CHECK(ssh.cls == scan::DirClass::key);
    CHECK(ssh.key_rule == 0u);
    REQUIRE(ssh.account.has_value());
    CHECK(accounts.scanned[*ssh.account].name == "alice");
    CHECK(ssh.key_root == "/home/alice/.ssh");
    CHECK_FALSE(ssh.password());
    const scan::DirVerdict gnupg = scan::classify_dir("/home/alice/.gnupg/private-keys-v1.d", accounts);
    CHECK(gnupg.cls == scan::DirClass::key);
    CHECK(gnupg.key_rule == 1u);
    CHECK(gnupg.account.has_value());
    const scan::DirVerdict foreign = scan::classify_dir("/etc/x/.ssh", accounts); // nobody's home: not dedicated
    CHECK(foreign.cls == scan::DirClass::key);
    CHECK_FALSE(foreign.account.has_value());
    CHECK(scan::classify_dir("/srv/svc/.ssh", accounts).cls == scan::DirClass::key); // a service account is not scanned
    CHECK_FALSE(scan::classify_dir("/srv/svc/.ssh", accounts).account.has_value());
    // the outermost component names the rule, in both nestings
    const scan::DirVerdict nested = scan::classify_dir("/home/alice/.ssh/sub/.gnupg", accounts);
    CHECK(nested.key_rule == 0u);
    CHECK(nested.key_root == "/home/alice/.ssh");
    CHECK(nested.account.has_value());
    CHECK(scan::classify_dir("/opt/.gnupg/home/alice/.ssh", accounts).key_rule == 1u);
    CHECK_FALSE(scan::classify_dir("/opt/.gnupg/home/alice/.ssh", accounts).account.has_value());
    // only a machine directory is handed the password
    CHECK(scan::classify_dir("/opt/app", accounts).password());
    CHECK_FALSE(scan::classify_dir("/srv/svc/x", accounts).password());
    CHECK_FALSE(scan::classify_dir("/home/alice", accounts).password());
}

TEST_CASE("scan classifier: an account table that is not whole makes no directory machine",
          "[certificates_scan][classifier]") {
    for (const std::string& bad : {std::string("short:x:1004\n"), std::string("nouid:x:abc:1000::/home/n:/bin/sh\n"), // personal-data-ok: synthetic test path
                                   std::string("rel:x:1003:1003::home/rel:/bin/sh\n"),
                                   std::string("dbl:x:1007:1007::/home//dbl:/bin/sh\n")}) {
        INFO(bad);
        const scan::Accounts accounts = accounts_of_passwd(kClassifierPasswd + bad);
        CHECK_FALSE(accounts.complete);
        CHECK(scan::classify_dir("/opt/app", accounts).cls == scan::DirClass::user);
        CHECK_FALSE(scan::classify_dir("/opt/app", accounts).password());
        CHECK(scan::classify_dir("/etc/x/.ssh", accounts).cls == scan::DirClass::key); // a key directory is still read by name
    }
    // a passwd that could not be read is the same
    const scan::Accounts unread = scan::linux_accounts(std::nullopt, {});
    CHECK_FALSE(unread.complete);
    CHECK_FALSE(scan::classify_dir("/opt/app", unread).password());
    // the control: a whole table, with a blank line, gives a machine directory
    CHECK(scan::classify_dir("/opt/app", accounts_of_passwd(kClassifierPasswd + "\n")).password());
}

TEST_CASE("scan classifier: macOS keeps its path rule, a home below a volume included",
          "[certificates_scan][classifier]") {
    scan::Accounts mac;
    mac.os = scan::fsr::Os::macos;
    const auto cls = [&](std::string_view dir) { return scan::classify_dir(dir, mac).cls; };
    CHECK(cls("/opt/app") == scan::DirClass::machine);
    CHECK(cls("/Library/Application Support/x") == scan::DirClass::machine);
    CHECK(cls("/Users/alice") == scan::DirClass::user);
    CHECK(cls("/Users/alice/Documents") == scan::DirClass::user);
    CHECK(cls("/Volumes/Ext/Users/alice/x") == scan::DirClass::user);
    CHECK(cls("/private/var/root/x") == scan::DirClass::user);
    CHECK(cls("/Users/Shared") == scan::DirClass::machine);
    CHECK(cls("/Users/alice/.ssh") == scan::DirClass::user); // a user directory is never entered: nothing below it is a key root
    CHECK(cls("/opt/x/.ssh") == scan::DirClass::key);
}

TEST_CASE("scan classifier: a Windows profile directory is user wherever the ProfileList keeps it",
          "[certificates_scan][classifier]") {
    scan::Accounts win;
    win.os = scan::fsr::Os::windows;
    const auto cls = [&](std::string_view dir) { return scan::classify_dir(dir, win).cls; };
    CHECK(cls("C:/Users/bob") == scan::DirClass::user); // the label rule needs no list
    CHECK(cls("C:/Users/bob/AppData") == scan::DirClass::user);
    CHECK(cls("C:/Users/Public") == scan::DirClass::machine);
    CHECK(cls("C:/ProgramData/Profiles/alice") == scan::DirClass::machine); // no list names it yet
    win.profile_roots = {"/C:/ProgramData/Profiles/alice"};
    CHECK(cls("C:/ProgramData/Profiles/alice") == scan::DirClass::user);
    CHECK(cls("c:/programdata/profiles/ALICE/x") == scan::DirClass::user);
    CHECK(cls("C:/ProgramData/Profiles/alicia") == scan::DirClass::machine);
    CHECK(cls("C:/ProgramData/App") == scan::DirClass::machine);
    CHECK(cls("C:/ProgramData/Profiles/alice/.ssh") == scan::DirClass::user);
}

TEST_CASE("scan roots: a per-user root's rows carry the account name, a machine root's carry none",
          "[certificates_scan][roots][rows]") {
    const std::string leaf = pem_of(raw_of(corpus::kRsaLeafHex));
    FakeTree tree;
    tree.files["/home/alice/.mozilla/firefox/profile/cert.pem"] = leaf;
    tree.files["/etc/ssl/machine.pem"] = leaf;
    // the rows of each root through the real scan source, the way the shell builds them
    const auto rows_of = [&](const scan::ScanRoot& root) { return walk_all(scan::scan_source(root, tree.leg(), nullptr).read).items; };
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
    const cd::Source failing = cd::status_source("scan:x", "file", {cd::CoverageState::inaccessible, "read_failed"});
    const cd::Chunk f = failing.read("", 256, 1u << 20);
    CHECK_FALSE(f.ok);
    CHECK(f.failure.reason.view() == "read_failed");
    CHECK(failing.kind == "file");
    CHECK(failing.unanswered.empty());
    // a read that did not answer carries its cause, for the busy answer of a continued call
    CHECK(cd::status_source("scan:y", "file", {cd::CoverageState::inaccessible, "call_in_progress"}).unanswered == "call_in_progress");
    CHECK(cd::status_source("scan:y", "file", {cd::CoverageState::partial, "call_in_progress"}).unanswered.empty());
    const cd::Source gap = cd::status_source("scan:users", "file", {cd::CoverageState::partial, "walk_budget"}, true);
    const cd::Chunk g = gap.read("", 256, 1u << 20);
    CHECK(g.ok);
    CHECK(g.finished);
    REQUIRE(g.gaps.size() == 1);
    CHECK(g.gaps[0].reason.view() == "walk_budget");
}

// ---- the rows a scan writes ----

namespace {

struct Slice {
    std::vector<std::string> rows;
    std::string trailer;
    int exit_code = 0;
};

Slice run_slice_rows(std::vector<cd::Source> plan, const cd::Request& req, std::size_t slice_bytes = sc::kSliceBytes,
                     std::size_t tail_reserve = sc::kTailReserve, const cd::CursorShape& shape = {}, cd::CarrySlot* carry = nullptr) {
    cd::SliceEnv env;
    env.request = &req;
    env.carry = carry;
    env.cursor = shape;
    env.make_plan = [&plan] { return std::move(plan); };
    env.key.value.fill(0x42);
    env.slice_bytes = slice_bytes;
    env.tail_reserve = tail_reserve;
    env.decode = yuzu::certificates_ssh_openpgp::decode_object;
    Slice out;
    const auto result = cd::run_slice(env, [&](std::string_view row) { out.rows.emplace_back(row); });
    out.exit_code = result.exit_code;
    if (!out.rows.empty())
        out.trailer = out.rows.back();
    return out;
}

std::vector<cd::Source> one_root(FakeTree& tree) {
    std::vector<cd::Source> plan;
    plan.push_back(scan::scan_source({"/r", 2}, tree.leg(), nullptr));
    return plan;
}

bool any_row_has(const Slice& s, std::string_view text) {
    return std::ranges::any_of(s.rows, [&](const std::string& r) { return r.find(text) != std::string::npos; });
}

} // namespace

TEST_CASE("scan unanswered: the real file source ends the slice at its root, and a second miss moves the scan one root on",
          "[certificates_scan][unanswered]") {
    const std::string leaf = pem_of(raw_of(corpus::kRsaLeafHex));
    const cd::Request req = request_with({}, cd::kScanSourceKinds);
    const auto cursor_of = [](const Slice& s) {
        for (const auto& row : s.rows)
            if (row.starts_with("cursor|"))
                return row.substr(7);
        return std::string{};
    };
    const auto plan_of = [](FakeTree& tree) {
        std::vector<cd::Source> plan;
        for (const char* root : {"/r1", "/r2", "/r3"})
            plan.push_back(scan::scan_source({root, 2}, tree.leg(), nullptr));
        return plan;
    };
    for (const std::string_view cause : {"deadline_exceeded", "call_in_progress", "abandoned_call_pending"}) {
        FakeTree tree;
        for (const char* path : {"/r1/a.pem", "/r2/b.pem", "/r3/c.pem"})
            tree.files[path] = leaf;
        tree.unanswered["/r1/a.pem"] = cause;
        // slice 1: the first root's read did not answer: the slice ends there, the root is `continuing` and nothing is a gap
        const Slice first = run_slice_rows(plan_of(tree), req);
        REQUIRE(first.exit_code == 0);
        CHECK(tree.unanswered_calls == 1);
        CHECK(tree.reads.empty()); // no file of the other two roots was read
        CHECK(any_row_has(first, "coverage|scan:/r1|file|continuing|"));
        CHECK_FALSE(any_row_has(first, "|inaccessible|"));
        CHECK(first.trailer.ends_with("|coverage=partial|gaps=0|not_attempted=0"));
        const std::string cursor = cursor_of(first);
        REQUIRE_FALSE(cursor.empty());
        // slice 2: the same read did not answer again: the root is `inaccessible` with the cause and the scan reads on
        const cd::Request again = request_with({{"cursor", cursor}}, cd::kScanSourceKinds);
        const Slice second = run_slice_rows(plan_of(tree), again);
        REQUIRE(second.exit_code == 0);
        CHECK(tree.unanswered_calls == 2);
        CHECK(any_row_has(second, std::string("coverage|scan:/r1|file|inaccessible|") + std::string(cause) + "|"));
        CHECK(any_row_has(second, "coverage|scan:/r2|file|complete|"));
        CHECK(any_row_has(second, "coverage|scan:/r3|file|complete|"));
        CHECK(tree.reads.size() == 2);
        CHECK(second.trailer.ends_with("|coverage=partial|gaps=1|not_attempted=0"));
        // the control: the reader answering, every root is read in one slice
        FakeTree answered;
        for (const char* path : {"/r1/a.pem", "/r2/b.pem", "/r3/c.pem"})
            answered.files[path] = leaf;
        const Slice read = run_slice_rows(plan_of(answered), req);
        CHECK(answered.reads.size() == 3);
        CHECK(read.trailer.ends_with("|coverage=complete|gaps=0|not_attempted=0"));
    }
}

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
    plan.push_back(scan::scan_source({"/r", 2}, leg, nullptr));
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
    capped_plan.push_back(scan::scan_source({"/r", 2}, cap_leg, nullptr));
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
    const Slice first = run_slice_rows(one_root(tree), scan_req, 24u << 10, 8u << 10, scan::kScanCursor);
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
    const Slice resumed = run_slice_rows(one_root(again), resume_req, 24u << 10, 8u << 10, scan::kScanCursor);
    CHECK(resumed.exit_code == 0);
    CHECK(resumed.trailer.starts_with("discover|ok|"));
    // and scan refuses a discover cursor the same way: take one from a one-object discover slice
    std::vector<cd::Source> discover_plan = fake_discover_plan();
    discover_plan[0].read = [der](const std::string&, std::size_t, std::size_t) {
        cd::Chunk c;
        for (int i = 0; i < 2; ++i) {
            cd::Item item;
            item.id = sc::object_id({reinterpret_cast<const unsigned char*>(der.data()), der.size()});
            item.bytes.assign(std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(der.data()), der.size()));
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
    const Slice back = run_slice_rows(one_root(tree), request_with({{"cursor", d_cursor}}, cd::kScanSourceKinds), sc::kSliceBytes,
                                      sc::kTailReserve, scan::kScanCursor);
    CHECK(back.exit_code == 1);
    CHECK(back.trailer.starts_with("discover|invalid|bad_cursor|"));
}

TEST_CASE("scan cursor: the same request and plan under the discover and scan labels refuse each other's token before any read",
          "[certificates_scan][rows]") {
    int reads = 0;
    // one source whose first read is cut: each slice ends with a cursor that names it
    const auto cutting_plan = [&reads] {
        cd::Source s;
        s.id = "scan:/r";
        s.kind = "file";
        s.read = [&reads](const std::string& position, std::size_t, std::size_t) {
            ++reads;
            cd::Chunk c;
            if (position.empty()) {
                c.finished = false;
                c.interrupted = true;
                c.end_position = "p1";
            }
            return c;
        };
        std::vector<cd::Source> plan;
        plan.push_back(std::move(s));
        return plan;
    };
    const auto cursor_of = [](const Slice& s) {
        for (const std::string& row : s.rows)
            if (row.starts_with("cursor|"))
                return row.substr(7, row.find('|', 7) - 7);
        return std::string{};
    };
    const auto run_under = [&](const cd::CursorShape& shape, const std::string& cursor) {
        const cd::Request req = cursor.empty() ? request_with({}, cd::kScanSourceKinds)
                                               : request_with({{"cursor", cursor}}, cd::kScanSourceKinds);
        return run_slice_rows(cutting_plan(), req, sc::kSliceBytes, sc::kTailReserve, shape);
    };
    const std::string scan_cursor = cursor_of(run_under(scan::kScanCursor, ""));
    const std::string discover_cursor = cursor_of(run_under(cd::CursorShape{}, ""));
    REQUIRE_FALSE(scan_cursor.empty());
    REQUIRE_FALSE(discover_cursor.empty());

    reads = 0;
    const Slice into_discover = run_under(cd::CursorShape{}, scan_cursor);
    CHECK(into_discover.exit_code == 1);
    CHECK(into_discover.trailer.starts_with("discover|invalid|bad_cursor|"));
    const Slice into_scan = run_under(scan::kScanCursor, discover_cursor);
    CHECK(into_scan.exit_code == 1);
    CHECK(into_scan.trailer.starts_with("discover|invalid|bad_cursor|"));
    CHECK(reads == 0); // neither refusal read a source

    // the controls: each action resumes the cursor it issued, over the same plan
    CHECK(run_under(scan::kScanCursor, scan_cursor).exit_code == 0);
    CHECK(run_under(cd::CursorShape{}, discover_cursor).exit_code == 0);
    CHECK(reads > 0);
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

/// Every coverage row of a slice as {state, reason} (one pair per reason the row names), each reason checked against the closed table (a typo in a gap
/// token fails here, not in production).
std::vector<std::pair<std::string, std::string>> coverage_of(const Slice& s) {
    std::vector<std::pair<std::string, std::string>> out;
    for (const std::string& row : s.rows) {
        const auto c = split_columns(row);
        if (c[0] != "coverage")
            continue;
        REQUIRE(c.size() == 6);
        if (c[4] == "-") { // no reason
            out.emplace_back(c[3], std::string{});
            continue;
        }
        for (std::size_t from = 0; from <= c[4].size();) { // `token`, `token*count`, joined by commas
            const std::size_t to = (std::min)(c[4].find(',', from), c[4].size());
            const std::string reason = c[4].substr(from, c[4].find('*', from) < to ? c[4].find('*', from) - from : to - from);
            CHECK((cd::known_reason(reason) || reason == "more_reasons"));
            out.emplace_back(c[3], reason);
            from = to + 1;
        }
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
    root.parse = [&](const std::string& name, std::string_view bytes, yuzu::shared::cert::Budget&) -> cd::ParsedFile {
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

TEST_CASE("scan rows: a user added after the cursor's root is read, and one added before it is reported once",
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
            plan.push_back(scan::scan_source(root, tree.leg(), nullptr, accounts_for(users)));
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
    // a user whose roots sort after the one the cursor stands in is a source the run has not reached: it is read
    auto after_tree = make_tree();
    const Slice after = run_slice_rows(plan_for(homes_b, *after_tree), resume_req);
    CHECK(after.exit_code == 0);
    CHECK(any_row_has(after, "coverage|scan:/home/bob/"));
    // a user whose roots sort before it changes the sources the cursor saw before its own: one counted row for the plan,
    // and the source the cursor stands in is read on
    const std::vector<scan::LocalUser> homes_c = {{"zed", "/aaa"}, {"alice", "/home/alice"}};
    auto before_tree = make_tree();
    const Slice before = run_slice_rows(plan_for(homes_c, *before_tree), resume_req, 24u << 10, 8u << 10);
    CHECK(before.exit_code == 0);
    CHECK(any_row_has(before, "coverage|plan|plan|partial|plan_changed|"));
    CHECK(before.trailer.find("coverage=partial") != std::string::npos);
}

TEST_CASE("scan roots: the per-user profiles row is one definition, in the closed table", "[certificates_scan][roots]") {
    const cd::Source source = scan::user_profiles_source();
    CHECK(source.id == "scan:user_profiles");
    CHECK(source.kind == "file");
    const cd::Chunk chunk = source.read("", 256, 1u << 20);
    CHECK_FALSE(chunk.ok);
    CHECK(chunk.failure.state == cd::CoverageState::not_attempted);
    CHECK(chunk.failure.reason.view() == "user_dir_unmeasured");
    CHECK(cd::known_reason(chunk.failure.reason.view()));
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
    CHECK(walked.gaps[0].state == cd::CoverageState::partial);
    CHECK(walked.gaps[0].reason.view() == "walk_budget");
    CHECK(big.mem.page_calls.empty()); // the root does not set paged_dirs, so no page is read
    // the same walk through the scan source of the plugin
    BigDir again;
    const Walked scanned = walk_all(scan::scan_source({"/r", 3}, again.leg(true), nullptr).read);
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
    CHECK(blind.gaps[0].reason.view() == "walk_budget");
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
    return std::ranges::any_of(c.gaps, [&](const cd::SourceStatus& g) { return g.reason.view() == reason; });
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
    CHECK(on.gaps[0].state == cd::CoverageState::partial);
    CHECK(on.gaps[0].reason.view() == "reparse_point_not_read");
    const Walked off = walk(false); // the control
    CHECK(off.items.size() == 1);
    CHECK(off.gaps.empty());
    CHECK(cd::known_reason("reparse_point_not_read"));
}

TEST_CASE("scan root: a root that is a file is refused as partial|unreadable_directory and nothing in it is read (#9562)",
          "[certificates_scan][gaps][root]") {
    FakeTree tree;
    tree.files["/r/k.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    cd::FileLeg leg = tree.leg();
    leg.root_state = [](const std::string&) { return cd::fsw::RootState::not_a_directory; };
    const cd::Chunk chunk = scan::scan_source({"/r/k.pem", 2}, leg, nullptr).read("", 256, 1u << 20);
    CHECK_FALSE(chunk.ok);
    CHECK(chunk.failure.state == cd::CoverageState::partial);
    CHECK(chunk.failure.reason.view() == "unreadable_directory");
    CHECK(chunk.items.empty());
    CHECK(tree.reads.empty()); // the file was not opened as a root
    CHECK(tree.listed.empty());

    // through the driver the row says so too
    std::vector<cd::Source> plan;
    plan.push_back(scan::scan_source({"/r/k.pem", 2}, leg, nullptr));
    const Slice slice = run_slice_rows(std::move(plan), request_with({}, cd::kScanSourceKinds));
    CHECK(any_row_has(slice, "coverage|scan:/r/k.pem|"));
    CHECK(any_row_has(slice, "partial|unreadable_directory"));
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
    CHECK(long_one.gaps[0].state == cd::CoverageState::partial);
    CHECK(long_one.gaps[0].reason.view() == "name_too_long");
}

TEST_CASE("scan gaps: a link, a stall skip and a permission gap in one unit are three gaps on one row naming all three reasons",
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
        reasons.push_back(std::string(g.reason.view()));
    std::ranges::sort(reasons);
    CHECK(reasons == std::vector<std::string>{"no_progress", "permission_denied", "reparse_point_not_read"});

    // through the driver: one coverage row, partial, naming every reason in the order the walk met them
    std::string met;
    for (const auto& g : walked.gaps)
        met += (met.empty() ? "" : ",") + std::string(g.reason.view());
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
            CHECK(row.starts_with("coverage|walk:/r|file|partial|" + met + "|"));
        }
    CHECK(coverage_rows == 1);
    CHECK(slice.trailer.find("coverage=partial") != std::string::npos);

    // each gap names its place: the unreadable directory and the stalled directory
    CHECK(any_row_has(slice, "gap|walk:/r|permission_denied|/r/p"));
    CHECK(any_row_has(slice, "gap|walk:/r|no_progress|/r/s"));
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
    root.parse = [&](const std::string& name, std::string_view bytes, yuzu::shared::cert::Budget&) -> cd::ParsedFile {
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
    CHECK(w.walked.gaps[0].state == cd::CoverageState::partial);
    CHECK(w.walked.gaps[0].reason.view() == "unreadable_directory");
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
    CHECK(c.failure.state == cd::CoverageState::inaccessible);
    CHECK(c.failure.reason.view() == "read_failed");
    CHECK(log.text().find("secret-store") == std::string::npos);
    CHECK(log.text().find("a root check ended with an exception") != std::string::npos);
}

TEST_CASE("scan throw: a stop hook that throws spends no try, and every slice ends where the first began",
          "[certificates_scan][stall][throw]") {
    StallRig rig;
    rig.mem.add_file("/r/b/c.pem", "");
    rig.tree.files["/r/b/c.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    cd::FileLeg leg = rig.leg();
    leg.stop = []() -> bool { throw std::runtime_error("/home/alice/secret-store CN=Alice Example"); };
    const auto read = cd::file_reader(pem_only_root(true), leg);
    LogCapture log;

    std::string position;
    for (std::uint32_t slice = 0; slice < 2 * cd::kMaxReadTries; ++slice) {
        const cd::Chunk threw = read(position, 256, 1u << 24);
        REQUIRE(threw.ok); // never a failed slice with the cursor it was given
        CHECK_FALSE(threw.finished);
        CHECK(tries_of(threw) == 0);
        CHECK(threw.gaps.empty());
        CHECK(threw.items.empty());
        position = threw.end_position;
    }
    CHECK(position.empty()); // nothing was entered: the driver's stall count ends a source that never moves
    const std::string logged = log.text();
    CHECK(logged.find("a walk ended with an exception outside a listing") != std::string::npos);
    CHECK(logged.find("secret-store") == std::string::npos);
    CHECK(logged.find("Alice Example") == std::string::npos);
}

// ---- SSH public keys, OpenPGP public keyrings and GnuPG keyboxes ----
//
// MUTATION NOTES for the cases below and the cases that follow them (each guard was removed in turn and a named case
// went red): the kind passed to the decoder and the kind carried by a file object ("the driver hands each object's
// kind", "scan parser"); the needs_whole_file erase ("scan whole file"); the owner test, its root arm, the link test and
// the absent owner (`stamp_refused`: "a file that neither root nor the account owns, or with another link" and the
// keybox case); the same test
// before a sniff hit ("the owner and link rule is applied before a sniff"); the presence listing's error, truncation
// and file-type tests ("a public key beside its private key file says present"); the `-cert.pub` sibling name; the
// secring.gpg skip in `candidate` and in `keyring_dir_admit`; the SSH arm of the sniff; the secret-packet and secret-blob
// returns of the parsers; the unknown-type and walk_budget gaps of the SSH parser; the by-name `unsupported` answer; and
// each of the four name-only admit rules; `fr.owner = root.owner` in scan_source ("scan_source gives a dedicated root the
// owner it checks"); the key-directory rule of a root with no admit rule (the `key` arm of `scan_dir_rule`: the name-only admit, the
// rule's parser and presence answer, the owner of the CONTAINING directory, an unknown or failed directory listing refusing
// before any read, and the outermost key-directory component deciding, `outermost_key_dir`: "a key directory under a general
// root is read by file name only"); the directory a dedicated root reads left to it (the `account` of the `key` verdict and
// the skip arms of `scan_dir_rule`: "a home under a general root is read once" and "left to a dedicated root on a component
// boundary"); the key-file parser chosen by a root's admit rule ("a keybox with a header and
// no key blob"); a keybox that frames whole with no key blob saying nothing; the hash id and the MPI count refusals at
// file level ("an OpenPGP signature hash outside the table"); the kind filter's mapping ("a filtered scan returns only the
// SSH certificate by principal"); and each arm of `key_source` ("no leg"). The wipe order of a refused file's buffers is
// pinned on the source text by tests/test_certificates_no_key_material.py, which plants each defect.

namespace {

namespace sfx = yuzu::test::ssh_openpgp_fixtures;

std::string text_of(std::span<const unsigned char> b) {
    return std::string(reinterpret_cast<const char*>(b.data()), b.size());
}

std::vector<std::string> prop_values(const cd::Item& item, std::string_view key) {
    std::vector<std::string> out;
    for (const auto& p : item.occ.props)
        if (p.key == key)
            out.push_back(p.value);
    return out;
}

std::string key_line_of(std::string_view name) {
    for (const auto& k : sfx::kSshKeys)
        if (k.name == name)
            return std::string(k.line);
    FAIL("no such fixture");
    return {};
}

/// A key line of a type the table does not know (ssh-dss) whose blob leads with its own name.
std::string dss_line() {
    std::string blob;
    for (const std::string_view s : {std::string_view("ssh-dss"), std::string_view("p")}) {
        const auto n = static_cast<std::uint32_t>(s.size());
        for (int i = 3; i >= 0; --i)
            blob += static_cast<char>((n >> (8 * i)) & 0xFF);
        blob += s;
    }
    return "ssh-dss " + yuzu::shared::base64_encode(blob) + " c";
}

bool has_gap(const Walked& w, std::string_view state, std::string_view reason) {
    return std::ranges::any_of(w.gaps, [&](const cd::SourceStatus& g) { return sc::token(g.state) == state && g.reason.view() == reason; });
}

Walked scan_walk(FakeTree& tree, const std::string& root = "/r") {
    return walk_all(scan::scan_source({root, 2}, tree.leg(), nullptr).read);
}

} // namespace

// ---- the operator password through the scan source ----

namespace {

const std::string kOpLeaf = raw_of(corpus::kRsaLeafHex);
const std::string kOpCa = raw_of(corpus::kRsaCaHex);

/// Every `occ` row of the rows, as {occ_id, store_or_path}, and every ks.opened_with property by occ_id.
struct Occurrences {
    std::map<std::string, std::string> path;   ///< occ_id -> the place the occurrence was found
    std::map<std::string, std::string> opened; ///< occ_id -> ks.opened_with
};

Occurrences occurrences_of(const std::vector<std::string>& rows) {
    Occurrences out;
    for (const std::string& row : rows) {
        const auto c = split_columns(row);
        if (c[0] == "occ" && c.size() > 6)
            out.path[c[2]] = c[6];
        else if (c[0] == "prop" && c.size() > 5 && c[3] == "ks.opened_with")
            out.opened[c[2]] = c[5];
    }
    return out;
}

/// The ks.opened_with of every occurrence whose place names `file`.
std::vector<std::string> opened_for(const Occurrences& occ, std::string_view file) {
    std::vector<std::string> out;
    for (const auto& [id, path] : occ.path)
        if (path.find(file) != std::string::npos)
            out.push_back(occ.opened.contains(id) ? occ.opened.at(id) : std::string("<none>"));
    return out;
}

/// The password, its UTF-16BE bytes and its lowercase hex: every form a leak could take.
std::vector<std::string> password_forms(const char* password) {
    std::string hex;
    for (const char c : std::string_view(password)) {
        static constexpr char kDigits[] = "0123456789abcdef";
        hex += kDigits[(static_cast<unsigned char>(c) >> 4) & 0xF];
        hex += kDigits[static_cast<unsigned char>(c) & 0xF];
    }
    return {password, op::utf16be_of_ascii(password), hex};
}

cd::Source source_of(cd::FileRoot root, FakeTree& tree) {
    cd::Source source;
    source.id = "scan:/r";
    source.kind = "file";
    source.read = cd::file_reader(std::move(root), tree.leg());
    return source;
}

} // namespace

TEST_CASE("scan candidates: the SSH names are read by name, the key extensions are sniffed, secring.gpg is never opened",
          "[certificates_scan][candidates][ssh][openpgp]") {
    using A = cd::Admit;
    for (const char* name : {"authorized_keys", "authorized_keys2", "administrators_authorized_keys", "known_hosts", "ssh_known_hosts",
                             "AUTHORIZED_KEYS", "Known_Hosts"})
        CHECK(scan::candidate(name) == A::read);
    for (const char* name : {"id_ed25519.pub", "x.gpg", "x.pgp", "x.asc", "pubring.kbx", "trustedkeys.gpg", "X.PUB"})
        CHECK(scan::candidate(name) == A::sniff);
    for (const char* name : {"secring.gpg", "SECRING.GPG", "x.ppk", "x.key"})
        CHECK(scan::candidate(name) == A::skip);
    CHECK(scan::kUnsupportedExtensions.size() == 4); // .kbx is read, not unsupported
    // secring.gpg never reaches the reader, whatever it holds
    FakeTree tree;
    tree.files["/r/secring.gpg"] = text_of(sfx::kAlice.binary);
    tree.files["/r/server.ppk"] = text_of(sfx::kAlice.binary);
    const Walked w = scan_walk(tree);
    CHECK(w.items.empty());
    CHECK(tree.reads.empty());
}

TEST_CASE("scan sniff: SSH key lines, armored public keys, binary keyrings and keyboxes are hits; private markers are not",
          "[certificates_scan][sniff][ssh][openpgp]") {
    CHECK(scan::sniff_hit(key_line_of("ed25519") + "\n"));
    CHECK(scan::sniff_hit(dss_line() + "\n")); // a recognisable key of an unknown type is a hit: it is then format_unsupported
    CHECK(scan::sniff_hit(std::string(sfx::kAlice.armored)));
    CHECK(scan::sniff_hit(text_of(sfx::kAlice.binary)));
    CHECK(scan::sniff_hit(text_of(sfx::kKeyboxTwoKeys.binary)));
    CHECK(scan::sniff_magic(text_of(sfx::kKeyboxTwoKeys.binary)) == scan::Magic::keybox);
    CHECK(scan::sniff_magic(text_of(sfx::kAlice.binary)) == scan::Magic::openpgp);
    CHECK(scan::sniff_magic(key_line_of("ecdsa_256") + "\n") == scan::Magic::ssh);
    // a private key marker, a secret keyring header and an armored block of another label are no hit
    CHECK_FALSE(scan::sniff_hit("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA\n-----END OPENSSH PRIVATE KEY-----\n"));
    CHECK_FALSE(scan::sniff_hit("-----BEGIN PGP MESSAGE-----\n\nQUJD\n-----END PGP MESSAGE-----\n"));
    CHECK_FALSE(scan::sniff_hit("-----BEGIN PGP SIGNATURE-----\n\nQUJD\n-----END PGP SIGNATURE-----\n"));
    const sfx::builder::Bytes secret = sfx::builder::packet(5, sfx::builder::Bytes(40, 's'));
    CHECK_FALSE(scan::sniff_hit(std::string(secret.begin(), secret.end())));
    CHECK(scan::sniff_magic("plain prose with ssh-ed25519 in it\n") == scan::Magic::none);
}

TEST_CASE("scan sniff: a file whose only content is a private key marker or a secret keyring header is read once and never whole",
          "[certificates_scan][sniff][ssh][openpgp]") {
    FakeTree tree;
    tree.files["/r/id_ed25519"] = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA\n-----END OPENSSH PRIVATE KEY-----\n";
    const sfx::builder::Bytes secret = sfx::builder::packet(5, sfx::builder::Bytes(40, 's'));
    tree.files["/r/old.gpg"] = std::string(secret.begin(), secret.end());
    tree.files["/r/key.pub"] = key_line_of("ed25519") + "\n"; // the positive control: a hit is read again from offset 0
    const Walked w = scan_walk(tree);
    CHECK(w.items.size() == 1);
    CHECK(tree.reads["/r/id_ed25519"] == 1);
    CHECK(tree.reads["/r/old.gpg"] == 1);
    CHECK(tree.reads["/r/key.pub"] == 2); // the sniff, then the whole read
}

TEST_CASE("scan parser: authorized_keys, known_hosts and a .pub give objects of their kind and format",
          "[certificates_scan][parser][ssh]") {
    FakeTree tree;
    tree.files["/r/authorized_keys"] = "command=\"/bin/true\",no-pty " + key_line_of("ed25519") + "\n";
    tree.files["/r/known_hosts"] = "host.example.org " + key_line_of("ecdsa_256") + "\n";
    tree.files["/r/user.pub"] = std::string(sfx::kSshCerts[0].line) + "\n";
    const Walked w = scan_walk(tree);
    REQUIRE(w.items.size() == 3);
    CHECK(w.gaps.empty());
    std::map<std::string, const cd::Item*> by_path;
    for (const auto& i : w.items)
        by_path[i.occ.store_or_path] = &i;
    CHECK(by_path["/r/authorized_keys"]->kind == sc::Kind::ssh_key);
    CHECK(prop_values(*by_path["/r/authorized_keys"], "container.format") == std::vector<std::string>{"ssh_authorized_keys"});
    CHECK(prop_values(*by_path["/r/authorized_keys"], "ssh.line.option") == std::vector<std::string>{"command", "no-pty"});
    CHECK(prop_values(*by_path["/r/known_hosts"], "container.format") == std::vector<std::string>{"ssh_known_hosts"});
    CHECK(prop_values(*by_path["/r/known_hosts"], "ssh.known_hosts.host_count") == std::vector<std::string>{"1"});
    CHECK(by_path["/r/user.pub"]->kind == sc::Kind::ssh_cert);
    CHECK(prop_values(*by_path["/r/user.pub"], "container.format") == std::vector<std::string>{"ssh_public_key"});
    // the bytes of an object are the decoded blob, never the line
    for (const auto& i : w.items)
        CHECK(i.id == sc::object_id({i.bytes.data(), i.bytes.size()}));
}

TEST_CASE("scan parser: a refused line makes the root partial and the good lines are still delivered",
          "[certificates_scan][parser][ssh]") {
    FakeTree tree;
    tree.files["/r/authorized_keys"] = key_line_of("ed25519") + "\nthis is not a key line\n" + key_line_of("ecdsa_256") + "\n";
    tree.files["/r/known_hosts"] = "h.example.org " + dss_line() + "\n";
    const Walked w = scan_walk(tree);
    CHECK(w.items.size() == 2);
    CHECK(has_gap(w, "partial", "unreadable_file"));
    // the gap names the file that held the refused line, and that file only
    const auto named = std::ranges::count_if(w.gaps, [](const cd::SourceStatus& g) { return g.reason.view() == "unreadable_file" && g.at == "/r/authorized_keys"; });
    CHECK(named == 1);
    // an unknown key type (a line that names its own type) is format_unsupported
    FakeTree dss;
    dss.files["/r/x.pub"] = dss_line() + "\n";
    const Walked d = scan_walk(dss);
    CHECK(d.items.empty());
    CHECK(has_gap(d, "partial", "format_unsupported"));
    REQUIRE(d.gaps.size() == 1);
    CHECK(d.gaps[0].at == "/r/x.pub"); // the unsupported file is named
    // the same line in a file reached by the sniff: the sniff hits on the text of the line and the parser then says why
    FakeTree sniffed;
    sniffed.files["/r/keys.txt"] = "# old keys\n" + dss_line() + "\n";
    const Walked s = scan_walk(sniffed);
    CHECK(s.items.empty());
    CHECK(has_gap(s, "partial", "format_unsupported"));
}

TEST_CASE("scan parser: a .txt and an extensionless file of bare key lines reached by the sniff give ssh_key objects",
          "[certificates_scan][parser][ssh]") {
    FakeTree tree;
    tree.files["/r/keys.txt"] = "# my keys\n" + key_line_of("ed25519") + "\n";
    tree.files["/r/KEYS"] = key_line_of("rsa_3072") + "\n";
    const Walked w = scan_walk(tree);
    REQUIRE(w.items.size() == 2);
    for (const auto& i : w.items) {
        CHECK(i.kind == sc::Kind::ssh_key);
        CHECK(prop_values(i, "container.format") == std::vector<std::string>{"ssh_public_key"});
    }
    CHECK(w.gaps.empty());
}

TEST_CASE("scan parser: an OpenPGP keyring, binary or armored, gives certificates in order with offsets and indexes",
          "[certificates_scan][parser][openpgp]") {
    FakeTree tree;
    tree.files["/r/ring.gpg"] = text_of(sfx::kAlice.binary) + text_of(sfx::kBob.binary);
    tree.files["/r/export.asc"] = std::string(sfx::kCarol.armored) + std::string(sfx::kBob.armored);
    const Walked w = scan_walk(tree);
    REQUIRE(w.items.size() == 4);
    CHECK(w.gaps.empty());
    for (const auto& i : w.items) {
        CHECK(i.kind == sc::Kind::openpgp);
        CHECK(prop_values(i, "container.format") == std::vector<std::string>{"openpgp"});
    }
    // binary: the offset is the file offset of the certificate's first packet; armored: none
    const auto& ring = w.items[2]; // /r/ring.gpg sorts after export.asc
    CHECK(ring.occ.store_or_path == "/r/ring.gpg");
    CHECK(w.items[0].occ.store_or_path == "/r/export.asc");
    CHECK_FALSE(w.items[0].occ.offset.has_value());
    CHECK(w.items[3].occ.offset == sfx::kAlice.binary.size());
}

TEST_CASE("scan parser: a secret packet in any stream of an OpenPGP file gives no object from it",
          "[certificates_scan][parser][openpgp]") {
    // CONSTRUCTED: a tag 5 packet of filler stands for a secret key; no key material of any kind is here
    const sfx::builder::Bytes secret = sfx::builder::packet(5, sfx::builder::Bytes(20, 's'));
    const std::string secret_text(secret.begin(), secret.end());
    FakeTree tree;
    tree.files["/r/a.gpg"] = text_of(sfx::kAlice.binary) + secret_text;
    const Walked w = scan_walk(tree);
    CHECK(w.items.empty());
    CHECK(has_gap(w, "partial", "format_unsupported"));
    // in an armored file with two public blocks, a secret packet in the SECOND takes the first block's objects too
    const std::string secret_block = [&] {
        std::string body = yuzu::shared::base64_encode(text_of(sfx::kBob.binary) + secret_text);
        std::string out = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n";
        for (std::size_t i = 0; i < body.size(); i += 64)
            out += body.substr(i, 64) + "\n";
        return out + "-----END PGP PUBLIC KEY BLOCK-----\n";
    }();
    FakeTree two;
    two.files["/r/b.asc"] = std::string(sfx::kAlice.armored) + secret_block;
    const Walked b = scan_walk(two);
    CHECK(b.items.empty());
    CHECK(has_gap(b, "partial", "format_unsupported"));
}

TEST_CASE("scan parser: an OpenPGP signature hash outside the table is delivered undecoded and a padded MPI is unreadable_file",
          "[certificates_scan][parser][openpgp]") {
    // CONSTRUCTED over filler key material
    namespace bld = sfx::builder;
    constexpr std::uint32_t kCreated = 1700000000;
    const bld::Bytes uid = bld::packet(13, bld::Bytes{'Z', 'e', 'd'});
    const auto stream_of = [&](bld::Bytes key_body, unsigned hash) {
        const bld::Bytes sig = bld::packet(2, bld::sig_body(0x13, bld::sp_created(kCreated), bld::Bytes{}, hash));
        const bld::Bytes all = bld::cat({bld::packet(6, key_body), uid, sig});
        return std::string(all.begin(), all.end());
    };
    const auto walk_one = [&](const std::string& bytes) {
        FakeTree tree;
        tree.files["/r/a.gpg"] = bytes;
        return scan_walk(tree);
    };

    const Walked control = walk_one(stream_of(bld::rsa_key_body(kCreated), 8));
    CHECK(control.items.size() == 1);
    CHECK_FALSE(has_gap(control, "partial", "format_unsupported"));
    CHECK_FALSE(has_gap(control, "partial", "unreadable_file"));

    // a certificate this build does not decode is delivered as an item (the driver writes its rows and bytes) and is no gap
    const Walked unknown_hash = walk_one(stream_of(bld::rsa_key_body(kCreated), 255));
    CHECK(unknown_hash.items.size() == 1);
    CHECK_FALSE(has_gap(unknown_hash, "partial", "format_unsupported"));
    CHECK_FALSE(has_gap(unknown_hash, "partial", "unreadable_file"));

    bld::Bytes padded = bld::rsa_key_body(kCreated);
    padded[8] = 0x00; // the first octet of n: the count 1024 includes a zero octet
    const Walked padded_n = walk_one(stream_of(padded, 8));
    CHECK(padded_n.items.empty());
    CHECK(has_gap(padded_n, "partial", "unreadable_file"));
}

TEST_CASE("scan rows: a keyring of one certificate this build decodes and one it does not gives two cert rows and the bytes of the second",
          "[certificates_scan][rows][openpgp]") {
    // CONSTRUCTED: Alice's certificate again with the version octet of its primary key packet changed to 5
    std::vector<unsigned char> undecoded(sfx::kAlice.binary.begin(), sfx::kAlice.binary.end());
    undecoded[sc::next_packet({undecoded.data(), undecoded.size()}, 0)->header] = 5;
    const std::string undecoded_text(undecoded.begin(), undecoded.end());
    const std::string undecoded_id = sc::object_id({undecoded.data(), undecoded.size()});
    FakeTree tree;
    tree.files["/r/ring.gpg"] = text_of(sfx::kAlice.binary) + undecoded_text;
    const Slice s = run_slice_rows(one_root(tree), request_with({}, cd::kScanSourceKinds));
    REQUIRE(s.exit_code == 0);
    std::size_t ok_rows = 0, unsupported_rows = 0, undecoded_bytes = 0;
    for (const std::string& row : s.rows) {
        ok_rows += row.contains("|openpgp|ok|") && row.starts_with("cert|") ? 1 : 0;
        unsupported_rows += row.starts_with("cert|" + undecoded_id + "|openpgp|unsupported|") ? 1 : 0;
        undecoded_bytes += row.starts_with("bytes|" + undecoded_id + "|") ? 1 : 0;
    }
    CHECK(ok_rows == 1);
    CHECK(unsupported_rows == 1);
    CHECK(undecoded_bytes >= 1);
    CHECK_FALSE(any_row_has(s, "field|" + undecoded_id + "|")); // no decoded field of what is not decoded
    // the source is complete: an undecoded certificate is delivered, not a gap
    CHECK(s.trailer.ends_with("|coverage=complete|gaps=0|not_attempted=0"));
    CHECK_FALSE(has_coverage(coverage_of(s), "partial", "format_unsupported"));
}

TEST_CASE("scan rows: a keyring with a secret packet gives no object and a format_unsupported gap", "[certificates_scan][rows][openpgp]") {
    namespace bld = sfx::builder;
    const bld::Bytes secret = bld::packet(5, bld::Bytes(20, 's')); // CONSTRUCTED filler of tag 5: no key material
    const std::string ring = text_of(sfx::kAlice.binary) + std::string(secret.begin(), secret.end());
    FakeTree tree;
    tree.files["/r/ring.gpg"] = ring;
    const Slice s = run_slice_rows(one_root(tree), request_with({}, cd::kScanSourceKinds));
    REQUIRE(s.exit_code == 0);
    CHECK_FALSE(any_row_has(s, "cert|"));
    CHECK_FALSE(any_row_has(s, "bytes|"));
    CHECK(has_coverage(coverage_of(s), "partial", "format_unsupported"));
    CHECK(s.trailer.contains("|coverage=partial|"));
}

TEST_CASE("scan rows: a key body under a CERTIFICATE label gives no row, no bytes and a source gap", "[certificates_scan][rows]") {
    // CONSTRUCTED: a PKCS#8-shaped DER (SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING }) over filler
    const std::string key_der = std::string("\x30\x14\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x08\x04\x06KEYKEY", 22);
    FakeTree tree;
    tree.files["/r/key.pem"] = pem_of(key_der);
    const Slice s = run_slice_rows(one_root(tree), request_with({}, cd::kScanSourceKinds));
    REQUIRE(s.exit_code == 0);
    CHECK_FALSE(any_row_has(s, "cert|"));
    CHECK_FALSE(any_row_has(s, "bytes|"));
    CHECK_FALSE(any_row_has(s, sc::object_id({reinterpret_cast<const unsigned char*>(key_der.data()), key_der.size()})));
    CHECK(has_coverage(coverage_of(s), "partial", "unreadable_file"));
}

TEST_CASE("scan parser: the de-armor buffer is wiped after an OpenPGP parse", "[certificates_scan][wipe][openpgp]") {
    const yuzu::test::WipeProbe probe;
    const void* block = nullptr;
    std::size_t cap = 0;
    {
        yuzu::shared::SecretBytes scratch;
        const auto parsed = yuzu::certificates_ssh_openpgp::parse_openpgp_file(sfx::kAlice.armored, false, scratch);
        CHECK(parsed.objects.size() == 1);
        REQUIRE(scratch.size() > 0); // the control: it held the armored text
        block = scratch.data();
        cap = scratch.capacity();
    }
    CHECK(yuzu::test::WipeProbe::wiped_once(block, cap));
}

TEST_CASE("scan parser: an armored block that opens with a marker packet is read, and a private key under an admitted name emits nothing",
          "[certificates_scan][openpgp][ssh]") {
    // CONSTRUCTED: the binary export of Alice's key behind a tag 10 marker packet, armored without a CRC line
    const std::string alice(reinterpret_cast<const char*>(sfx::kAlice.binary.data()), sfx::kAlice.binary.size());
    const std::string marker{'\xCA', '\x03', 'P', 'G', 'P'};
    const std::string b64 = yuzu::shared::base64_encode(marker + alice);
    std::string armored = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n";
    for (std::size_t at = 0; at < b64.size(); at += 64)
        armored += b64.substr(at, 64) + "\n";
    armored += "-----END PGP PUBLIC KEY BLOCK-----\n";
    yuzu::shared::SecretBytes scratch;
    const auto parsed = yuzu::certificates_ssh_openpgp::parse_openpgp_file(armored, false, scratch);
    CHECK(parsed.objects.size() == 1);
    CHECK(parsed.gaps.empty());
    // a private key saved as `x.pub` is read whole and run through the line grammar: no object, no row text
    std::string private_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----\n";
    const auto by_name = yuzu::certificates_ssh_openpgp::parse_key_file("x.pub", private_key, yuzu::certificates_ssh_openpgp::KeyFormat::ssh, true);
    CHECK(by_name.objects.empty());
}

TEST_CASE("scan whole file: an object that needs the whole file is not delivered from a read cut at the window",
          "[certificates_scan][whole_file]") {
    FakeTree tree;
    // a window of bytes and one over: the fake parser yields a marked object and an unmarked one from each
    const std::string cut(static_cast<std::size_t>(cd::kFileWindowBytes) + 1, 'x');
    const std::string whole(1024, 'x');
    tree.files["/r/cut.dat"] = cut;
    tree.files["/r/whole.dat"] = whole;
    cd::FileRoot root = root_over("/r");
    root.parse = [](const std::string&, std::string_view, yuzu::shared::cert::Budget&) {
        cd::ParsedFile p;
        for (const bool marked : {true, false}) {
            cd::FileObject o;
            cd::assign_der(o, std::vector<unsigned char>{0x01, 0x02, static_cast<unsigned char>(marked ? 1 : 2)});
            o.needs_whole_file = marked;
            p.objects.push_back(std::move(o));
        }
        return p;
    };
    root.admit = [](const std::string&) { return cd::Admit::read; };
    const Walked w = walk_all(cd::file_reader(std::move(root), tree.leg()));
    std::map<std::string, std::size_t> per_file;
    for (const auto& i : w.items)
        ++per_file[i.occ.store_or_path];
    CHECK(per_file["/r/whole.dat"] == 2); // a file read whole delivers both
    CHECK(per_file["/r/cut.dat"] == 1);   // the cut read delivers only the unmarked one
    CHECK(has_gap(w, "partial", "walk_budget"));
}

TEST_CASE("scan rows: no row holds a comment, an option value, a host name, a salt or a hash of the seeded files",
          "[certificates_scan][rows][ssh]") {
    FakeTree tree;
    tree.files["/r/authorized_keys"] =
        "command=\"/opt/secret-script --token=hunter2\",from=\"203.0.113.9\" " + key_line_of("ed25519") + " alice@private-laptop\n";
    tree.files["/r/known_hosts"] = "|1|c2FsdHNhbHRzYWx0c2FsdA==|aGFzaGhhc2hoYXNoaGFzaA== " + key_line_of("ecdsa_256") + "\n" +
                                   "internal-db.example.org,10.9.8.7 " + key_line_of("rsa_3072") + "\n";
    const auto req = request_with({}, cd::kScanSourceKinds);
    const Slice s = run_slice_rows(one_root(tree), req);
    REQUIRE(s.exit_code == 0);
    for (const char* secret : {"secret-script", "hunter2", "203.0.113.9", "private-laptop", "c2FsdH", "aGFzaG", "internal-db", "10.9.8.7",
                               "fixture@example.org"})
        CHECK_FALSE(any_row_has(s, secret));
    CHECK(any_row_has(s, "|ssh_key|ok|"));
    CHECK(any_row_has(s, "ssh.known_hosts.host_count"));
    CHECK(any_row_has(s, "ssh.line.option"));
}

TEST_CASE("scan acceptance: a filtered scan returns only the SSH certificate by principal and only the OpenPGP key by user id",
          "[certificates_scan][ssh][openpgp][acceptance]") {
    FakeTree tree;
    tree.files["/r/user.pub"] = std::string(sfx::kSshCerts[0].line) + "\n";                 // principals alice, bob
    tree.files["/r/host.pub"] = std::string(sfx::kSshCerts[1].line) + "\n";                 // principals web01.example.org, web02.example.org
    tree.files["/r/alice.gpg"] = text_of(sfx::kAlice.binary);                                 // alice@example.org
    tree.files["/r/bob.gpg"] = text_of(sfx::kBob.binary);                                     // bob@example.org
    tree.files["/r/ca.pem"] = pem_of(raw_of(corpus::kRsaLeafHex));                           // an X.509 certificate beside them
    tree.files["/r/plain.pub"] = key_line_of("ed25519") + "\n";                              // one plain SSH key, no certificate
    const auto count_cert_rows = [&](const Slice& s) {
        return std::ranges::count_if(s.rows, [](const std::string& r) { return r.starts_with("cert|"); });
    };
    {
        const Slice s = run_slice_rows(one_root(tree), request_with({{"where", "ssh.principal eq alice"}}, cd::kScanSourceKinds));
        REQUIRE(s.exit_code == 0);
        CHECK(count_cert_rows(s) == 1);
        CHECK(any_row_has(s, "alice-laptop"));
        CHECK_FALSE(any_row_has(s, "web01-host"));
        CHECK(std::ranges::any_of(s.rows, [](const std::string& r) { return r.starts_with("coverage|"); }));
        CHECK(s.trailer.starts_with("discover|ok|"));
    }
    {
        const Slice s = run_slice_rows(one_root(tree), request_with({{"where", "openpgp.user_id contains alice@example.org"}}, cd::kScanSourceKinds));
        REQUIRE(s.exit_code == 0);
        CHECK(count_cert_rows(s) == 1);
        CHECK(any_row_has(s, "Alice Example"));
        CHECK_FALSE(any_row_has(s, "Bob Example"));
    }
    {
        const Slice s = run_slice_rows(one_root(tree), request_with({{"kind", "ssh_cert"}}, cd::kScanSourceKinds));
        CHECK(count_cert_rows(s) == 2);
        for (const auto& r : s.rows)
            if (r.starts_with("cert|"))
                CHECK(r.find("|ssh_cert|") != std::string::npos);
    }
    {
        // the plain key is the only ssh_key object: the kind filter keeps it and nothing of another kind
        const Slice s = run_slice_rows(one_root(tree), request_with({{"kind", "ssh_key"}}, cd::kScanSourceKinds));
        CHECK(count_cert_rows(s) == 1);
        for (const auto& r : s.rows)
            if (r.starts_with("cert|"))
                CHECK(r.find("|ssh_key|") != std::string::npos);
    }
    {
        const Slice s = run_slice_rows(one_root(tree), request_with({{"kind", "openpgp"}}, cd::kScanSourceKinds));
        CHECK(count_cert_rows(s) == 2);
    }
    {
        const Slice s = run_slice_rows(one_root(tree), request_with({{"kind", "x509"}}, cd::kScanSourceKinds));
        CHECK(count_cert_rows(s) == 1);
    }
}

TEST_CASE("scan parser: a pubring.kbx gives OpenPGP objects; an X.509 blob, a secret blob and a cut file are told apart",
          "[certificates_scan][parser][openpgp][keybox]") {
    {
        FakeTree tree;
        tree.files["/r/pubring.kbx"] = text_of(sfx::kKeyboxTwoKeys.binary);
        const Walked w = scan_walk(tree);
        REQUIRE(w.items.size() == 2);
        CHECK(w.gaps.empty());
        for (const auto& i : w.items) {
            CHECK(i.kind == sc::Kind::openpgp);
            CHECK(prop_values(i, "container.format") == std::vector<std::string>{"gnupg_keybox"});
        }
    }
    { // an X.509 blob: counted format_unsupported, the OpenPGP object still delivered
        FakeTree tree;
        tree.files["/r/pubring.kbx"] = text_of(sfx::kKeyboxWithX509.binary);
        const Walked w = scan_walk(tree);
        CHECK(w.items.size() == 1);
        CHECK(has_gap(w, "partial", "format_unsupported"));
    }
    { // a blob flagged secret: no object from the file
        std::string kbx = text_of(sfx::kKeyboxTwoKeys.binary);
        kbx[32 + 7] = static_cast<char>(kbx[32 + 7] | 1); // flags bit 0 of the first OpenPGP blob
        FakeTree tree;
        tree.files["/r/pubring.kbx"] = kbx;
        const Walked w = scan_walk(tree);
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "format_unsupported"));
    }
    { // a keybox larger than the read window yields no object, and the root says why
        std::string kbx = text_of(sfx::kKeyboxTwoKeys.binary);
        kbx.append(static_cast<std::size_t>(cd::kFileWindowBytes), '\0');
        FakeTree tree;
        tree.files["/r/pubring.kbx"] = kbx;
        const Walked w = scan_walk(tree);
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "walk_budget"));
    }
}

// ---- a parser the action's stop cut: read again while tries remain, delivered on the last (ADR-3010 D10f) ----

namespace {

/// A file source whose parser is the scan parser under the slice's own budget. The action's stop turns true at the
/// `cut_at`-th question the PARSER asks; the walker and the reads ask a stop of their own and are never answered true.
struct CutRoot {
    FakeTree tree;
    int cut_at = 0; ///< 0: the stop is never answered
    int asked = 0;  ///< questions asked inside the current parse
    int asks_last_parse = 0;
    bool parsing = false;
    std::size_t parses = 0;
    cd::FileLeg leg;

    [[nodiscard]] cd::ReadFn reader() {
        cd::FileRoot root = root_over("/r");
        root.parse = [this](const std::string& name, std::string_view bytes, yuzu::shared::cert::Budget& budget) {
            ++parses;
            asked = 0;
            parsing = true;
            struct Done {
                bool& flag;
                ~Done() { flag = false; }
            } done{parsing};
            yuzu::shared::SecretBytes scratch;
            auto parsed = scan::parse_scan_file(name, bytes, budget, scratch, nullptr);
            asks_last_parse = asked;
            return parsed;
        };
        leg = tree.leg();
        leg.stop = [this] {
            if (!parsing)
                return false;
            ++asked;
            return cut_at != 0 && asked >= cut_at;
        };
        return cd::file_reader(std::move(root), leg);
    }
};

std::vector<std::string> ids_of(const std::vector<cd::Item>& items) {
    std::vector<std::string> out;
    for (const cd::Item& i : items)
        out.push_back(i.id);
    return out;
}

} // namespace

TEST_CASE("scan retry: a parser the stop cut is read again while tries remain, then delivers what it decoded, once",
          "[certificates_scan][retry][budget]") {
    const std::string leaf = pem_of(raw_of(corpus::kRsaLeafHex));
    const std::string ca = pem_of(raw_of(corpus::kRsaCaHex));
    CutRoot c;
    c.tree.files["/r/bundle.pem"] = leaf + ca + leaf + ca;
    const cd::ReadFn read = c.reader();
    const Walked whole = walk_all(read);
    REQUIRE(whole.items.size() == 4); // the control: no stop, four objects, one parse
    REQUIRE(whole.gaps.empty());
    REQUIRE(c.parses == 1);

    c.cut_at = 3; // the third marker is where the stop is answered: two blocks are framed ahead of it
    std::vector<std::string> positions{""};
    for (std::uint32_t n = 1; n < cd::kMaxReadTries; ++n) {
        INFO("cut " << n);
        const cd::Chunk cut = read(positions.back(), 256, 1u << 24);
        CHECK(cut.ok);
        CHECK(cut.interrupted); // the slice ends where it says, the try counted
        CHECK_FALSE(cut.finished);
        CHECK(cut.items.empty()); // no object row from a read that will be repeated
        CHECK(cut.gaps.empty());
        CHECK(cut.end_position == cd::detail::encode_file_pos({cd::fsr::Position{}, 0, std::nullopt, 0, n}));
        positions.push_back(cut.end_position);
    }

    // the replay of the first cut, with the stop cleared, delivers every object exactly once
    c.cut_at = 0;
    const Walked replay = walk_all_from(read, positions[1]);
    CHECK(ids_of(replay.items) == ids_of(whole.items));
    CHECK(replay.gaps.empty());

    // the last try: the objects decoded ahead of the stop are delivered with the stop's gap, and the cursor passes the file
    c.cut_at = 3;
    const cd::Chunk last = read(positions.back(), 256, 1u << 24);
    CHECK_FALSE(last.interrupted);
    const std::vector<std::string> all = ids_of(whole.items);
    CHECK(ids_of(last.items) == std::vector<std::string>(all.begin(), all.begin() + 2));
    REQUIRE(last.gaps.size() == 1);
    CHECK(last.gaps[0].state == cd::CoverageState::partial);
    CHECK(last.gaps[0].reason.view() == "deadline_exceeded");
    CHECK(last.end_position != positions.back());
    c.cut_at = 0;
    const Walked rest = walk_all_from(read, last.end_position);
    CHECK(rest.items.empty());
    CHECK(rest.gaps.empty());
}

TEST_CASE("scan retry: a cap stop delivers its objects at once with resource_exhausted, and the file is parsed once",
          "[certificates_scan][retry][budget]") {
    const std::string one = pem_of(raw_of(corpus::kRsaLeafHex));
    CutRoot c;
    std::string text;
    for (std::size_t i = 0; i < sc::kMaxCertsPerSource + 1; ++i)
        text += one;
    c.tree.files["/r/bundle.pem"] = std::move(text);
    const cd::ReadFn read = c.reader(); // the stop is never answered: a cap ends the read
    const cd::Chunk got = read("", sc::kMaxCertsPerSource + 8, 1u << 26);
    CHECK(c.parses == 1);
    CHECK_FALSE(got.interrupted);
    CHECK(got.items.size() == sc::kMaxCertsPerSource);
    REQUIRE(got.gaps.size() == 1);
    CHECK(got.gaps[0].state == cd::CoverageState::partial);
    CHECK(got.gaps[0].reason.view() == "resource_exhausted");
}

TEST_CASE("scan retry: a keyring cut in its framing pass delivers nothing on any try; a cut after it keeps the keys decoded, never unreadable",
          "[certificates_scan][retry][keybox][budget]") {
    CutRoot c;
    c.tree.files["/r/pubring.kbx"] = text_of(sfx::kKeyboxTwoKeys.binary);
    const cd::ReadFn read = c.reader();
    const cd::Chunk whole = read("", 256, 1u << 24);
    REQUIRE(whole.items.size() == 2);
    REQUIRE(whole.gaps.empty());
    const int asks = c.asks_last_parse;
    REQUIRE(asks > 0);
    const std::string last_try =
        cd::detail::encode_file_pos({cd::fsr::Position{}, 0, std::nullopt, 0, cd::kMaxReadTries - 1});
    std::size_t delivered = 0; // the keys a cut left: never fewer as the stop comes later
    int cuts = 0;
    int empty_cuts = 0;
    for (int k = 1; k <= asks; ++k) {
        INFO("the stop is answered at question " << k);
        c.cut_at = k;
        const cd::Chunk early = read("", 256, 1u << 24);      // a try with tries left
        const cd::Chunk last = read(last_try, 256, 1u << 24); // the last try
        if (last.gaps.empty()) { // a stop answered after the read decided: the keyring is whole
            CHECK(last.items.size() == 2);
            CHECK_FALSE(early.interrupted);
            continue;
        }
        ++cuts;
        REQUIRE(last.gaps.size() == 1); // the stop's reason alone, never unreadable_file
        CHECK(last.gaps[0].state == cd::CoverageState::partial);
        CHECK(last.gaps[0].reason.view() == "deadline_exceeded");
        CHECK_FALSE(last.interrupted);
        CHECK(last.items.size() < 2);
        CHECK(last.items.size() >= delivered);
        delivered = last.items.size();
        if (last.items.empty())
            ++empty_cuts;
        CHECK(early.interrupted); // with tries left nothing is delivered, whichever pass the stop reached
        CHECK(early.items.empty());
        CHECK(early.gaps.empty());
        if (k == 1)
            CHECK(last.items.empty()); // the first question is inside the framing pass
    }
    CHECK(cuts >= 1);
    CHECK(empty_cuts >= 1);
}

TEST_CASE("scan parser: a known_hosts with more lines than a container may deliver is partial with resource_exhausted",
          "[certificates_scan][parser][ssh]") {
    std::string text;
    const std::string line = "h.example.org " + key_line_of("ed25519") + "\n";
    for (std::size_t i = 0; i < sc::kMaxCertsPerSource + 5; ++i)
        text += line;
    std::string bytes = text;
    const auto parsed = yuzu::certificates_ssh_openpgp::parse_key_file("known_hosts", bytes, yuzu::certificates_ssh_openpgp::KeyFormat::ssh, false);
    CHECK(parsed.objects.size() == sc::kMaxCertsPerSource);
    REQUIRE(parsed.gaps.size() == 1);
    CHECK(parsed.gaps[0].reason.view() == "resource_exhausted");
}

TEST_CASE("scan parser: a JWKS is bounded by the file's budget: the cap names resource_exhausted, a stop in the scan gives no object",
          "[certificates_scan][parser][jwk][budget]") {
    const std::string key = R"({"kty":"OKP","crv":"Ed25519","x":"cxcDW-Px_7vvt1XiTqj8b0acpgy_1RgMjszVgntdMyk"})";
    const std::string jwks = R"({"keys":[)" + key + "," + key + "," + key + "]}";
    const auto says = [](const cd::ParsedFile& p, std::string_view reason) {
        return std::ranges::any_of(p.gaps, [&](const auto& g) { return g.state == cd::CoverageState::partial && g.reason.view() == reason; });
    };
    SECTION("exactly the cap is delivered whole") {
        auto budget = sc::budget_with_cap(3);
        const auto parsed = scan::detail::parse_jwk_text(jwks, budget);
        CHECK(parsed.objects.size() == 3);
        CHECK(parsed.gaps.empty());
    }
    SECTION("one past the cap keeps the cap and says resource_exhausted") {
        auto budget = sc::budget_with_cap(2);
        const auto parsed = scan::detail::parse_jwk_text(jwks, budget);
        CHECK(parsed.objects.size() == 2);
        CHECK(says(parsed, "resource_exhausted"));
    }
    SECTION("a stop at the third key of the walk keeps the two admitted before it") {
        int asked = 0, total = 0;
        auto counting = sc::production_budget([&] {
            ++total;
            return false;
        });
        REQUIRE(scan::detail::parse_jwk_text(jwks, counting).objects.size() == 3);
        auto budget = sc::production_budget([&] { return ++asked >= total; }); // the walk's last ask is the third key
        const auto parsed = scan::detail::parse_jwk_text(jwks, budget);
        CHECK(parsed.objects.size() == 2);
        CHECK(says(parsed, "deadline_exceeded"));
    }
    SECTION("past the production cap the first 4,096 keys and x5c certificates are kept") {
        const std::string chained = key.substr(0, key.size() - 1) + R"(,"x5c":["AA==","AQ==","Ag==","Aw=="]})";
        std::string many = R"({"keys":[)" + chained;
        for (int i = 1; i < 1024; ++i)
            many += "," + chained;
        many += "]}";
        auto budget = sc::production_budget({});
        const auto parsed = scan::detail::parse_jwk_text(many, budget);
        CHECK(parsed.objects.size() == sc::kMaxCertsPerSource);
        CHECK(says(parsed, "resource_exhausted"));
    }
    SECTION("an action stop in the scan for a private member delivers nothing and says deadline_exceeded") {
        auto budget = sc::production_budget([] { return true; });
        const auto parsed = scan::detail::parse_jwk_text(jwks, budget);
        CHECK(parsed.objects.empty());
        CHECK(says(parsed, "deadline_exceeded"));
        CHECK_FALSE(std::ranges::any_of(parsed.gaps, [](const auto& g) { return g.state == cd::CoverageState::unsupported; }));
    }
}

TEST_CASE("scan parser: a JWKS entry whose key is left out still gives its x5c, and the file reads partial",
          "[certificates_scan][parser][jwk]") {
    const std::string key = R"({"kty":"OKP","crv":"Ed25519","x":"cxcDW-Px_7vvt1XiTqj8b0acpgy_1RgMjszVgntdMyk"})";
    const auto says_format_unsupported = [](const cd::ParsedFile& p) {
        return std::ranges::any_of(p.gaps, [](const auto& g) {
            return g.state == cd::CoverageState::partial && g.reason.view() == "format_unsupported";
        });
    };
    for (const char* entry : {R"({"kty":"oct","x5c":["AA=="]})", R"({"kty":"AKP","x5c":["AA=="]})"}) {
        INFO(entry);
        auto budget = sc::production_budget({});
        const auto parsed = scan::detail::parse_jwk_text(std::string(R"({"keys":[)") + entry + "," + key + "]}", budget);
        REQUIRE(parsed.objects.size() == 2); // the Ed25519 key, then the certificate the other entry holds
        CHECK(parsed.objects[0].kind == sc::Kind::jwk);
        CHECK(parsed.objects[1].kind != sc::Kind::jwk);
        CHECK(says_format_unsupported(parsed)); // the entry's key was not read
    }
    // an entry with no chain and no readable key gives no object and the same gap
    auto budget = sc::production_budget({});
    const auto bare = scan::detail::parse_jwk_text(R"({"keys":[{"kty":"oct"}]})", budget);
    CHECK(bare.objects.empty());
    CHECK(says_format_unsupported(bare));
}

TEST_CASE("scan parser: a budget that ends an armored file before the secret check is done delivers no object and never reads unreadable_file",
          "[certificates_scan][parser][openpgp][budget]") {
    namespace ssh = yuzu::certificates_ssh_openpgp;
    const std::string two = std::string(sfx::kAlice.armored) + std::string(sfx::kBob.armored);
    auto count = sc::production_budget({});
    {
        yuzu::shared::SecretBytes scratch;
        const auto full = ssh::parse_openpgp_file(two, false, scratch, count);
        REQUIRE(full.objects.size() == 2);
        REQUIRE(full.gaps.empty());
    }
    // the steps of the de-armor pass and of the framing of both streams: a cut inside them has seen no secret check end
    auto passes = sc::production_budget({});
    yuzu::shared::SecretBytes decoded;
    std::vector<sc::ArmorBlock> blocks;
    REQUIRE(sc::dearmor_public_blocks(two, decoded, blocks, passes));
    for (const auto& b : blocks)
        REQUIRE(sc::frame_openpgp_stream(ssh::detail::bytes_of(decoded.view()).subspan(b.begin, b.length), passes).whole);
    const std::uint64_t framing_steps = passes.steps();
    REQUIRE(framing_steps < count.steps());
    for (std::uint64_t limit = 0; limit < count.steps(); ++limit) {
        CAPTURE(limit);
        sc::Budget budget(sc::BudgetLimits{.steps = limit}, {}, std::nullopt, {});
        yuzu::shared::SecretBytes scratch;
        const auto parsed = ssh::parse_openpgp_file(two, false, scratch, budget);
        const auto says = [&](std::string_view reason) {
            return std::ranges::any_of(parsed.gaps, [&](const auto& g) { return g.state == cd::CoverageState::partial && g.reason.view() == reason; });
        };
        CHECK(says("resource_exhausted"));
        CHECK_FALSE(says("unreadable_file"));
        if (limit < framing_steps)
            CHECK(parsed.objects.empty());
        else
            CHECK(parsed.objects.size() < 2);
    }
}

TEST_CASE("scan parser: a by-name key file that holds no key and is not blank is unsupported; a sniff miss says nothing",
          "[certificates_scan][parser][ssh][openpgp]") {
    namespace k = yuzu::certificates_ssh_openpgp;
    std::string prose = "this file holds words\nand no keys\n";
    const auto by_name = k::parse_key_file("x.pub", prose, k::KeyFormat::ssh, true);
    CHECK(by_name.objects.empty());
    REQUIRE(by_name.gaps.size() == 1);
    CHECK(by_name.gaps[0].state == cd::CoverageState::partial);
    CHECK(by_name.gaps[0].reason.view() == "format_unsupported");
    std::string again = prose;
    const auto sniffed = k::parse_key_file("x.pub", again, k::KeyFormat::ssh, false);
    CHECK(sniffed.objects.empty());
    CHECK(sniffed.gaps.empty());
    std::string blank = "  \n\n";
    CHECK(k::parse_key_file("x.pub", blank, k::KeyFormat::ssh, true).gaps.empty());
    std::string garbage = "not a keyring at all";
    const auto pgp = k::parse_key_file("pubring.gpg", garbage, k::KeyFormat::openpgp, true);
    REQUIRE(pgp.gaps.size() == 1);
    CHECK(pgp.gaps[0].state == cd::CoverageState::partial);
    std::string pgp_again = garbage;
    CHECK(k::parse_key_file("pubring.gpg", pgp_again, k::KeyFormat::openpgp, false).gaps.empty());
}

// ---- the per-user key directories (ADR-0070 D8) ----

namespace {

constexpr std::uint64_t kAliceUid = 1000;
constexpr std::uint64_t kBobUid = 2000; ///< another account: neither root nor the owner of the home

const scan::ScanRoot kSshRoot{.path = "/home/alice/.ssh", .depth = 1, .user = "alice",
                              .admit = yuzu::certificates_ssh_openpgp::ssh_user_dir_admit, .key_sibling = true, .owner = 1000};
const scan::ScanRoot kGnupgRoot{.path = "/home/alice/.gnupg", .depth = 1, .user = "alice",
                                .admit = yuzu::certificates_ssh_openpgp::gnupg_dir_admit, .owner = 1000};
const auto kAliceAccounts = accounts_for({{"alice", "/home/alice", 1000}}); ///< the account both dedicated roots belong to

/// Marks a file's stamp as the account's own, with one link.
void own(FakeTree& tree, const std::string& path, std::uint64_t uid = 1000, std::uint64_t links = 1) {
    tree.owners[path] = uid;
    tree.link_counts[path] = links;
}

/// Marks a directory's listing as owned by `uid`.
void own_dir(FakeTree& tree, const std::string& dir, std::uint64_t uid) {
    tree.dir_owners[dir] = uid;
}

/// The same root as the shell builds it, with a counting parser, so a refusal can be seen to happen BEFORE the parser.
cd::Source counted_source(const scan::ScanRoot& root, FakeTree& tree, std::size_t& parser_calls) {
    cd::FileRoot fr;
    fr.id = "scan:" + root.path;
    fr.kind = "file";
    fr.root = root.path;
    fr.store_id = root.path;
    const auto real = yuzu::certificates_ssh_openpgp::key_dir_parser();
    fr.parse = [&parser_calls, real](const std::string& name, std::string_view bytes, yuzu::shared::cert::Budget& budget) {
        ++parser_calls;
        return real(name, bytes, budget);
    };
    fr.depth = root.depth;
    fr.user = root.user;
    fr.admit = root.admit;
    fr.owner = root.owner;
    if (root.key_sibling)
        fr.key_sibling = yuzu::certificates_ssh_openpgp::ssh_key_sibling;
    fr.verify_multi_chunk = true;
    cd::Source s;
    s.id = fr.id;
    s.kind = fr.kind;
    s.read = cd::file_reader(std::move(fr), tree.leg());
    return s;
}

} // namespace

TEST_CASE("scan passwords: the delivered password reaches every keystore reader, each file's own occurrence says so",
          "[certificates_scan][passwords]") {
    FakeTree tree;
    tree.files["/r/a.p12"] = op::build_p12(op::kPassword, 2048, {{kOpLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    tree.files["/r/b.jks"] = op::reseal_java(fx::kJksChangeit, op::utf16be_of_ascii(op::kPassword));
    tree.files["/r/c.jceks"] = op::reseal_java(fx::kJceksChangeit, op::utf16be_of_ascii(op::kPassword));
    tree.files["/r/d.bks"] = op::reseal_bks(fx::kBks2Changeit, op::kPassword);
    const cd::Request req = request_with({}, cd::kScanSourceKinds);
    const auto run = [&](const char* password) {
        std::vector<cd::Source> plan;
        plan.push_back(scan::scan_source({"/r", 2}, tree.leg(), password, accounts_for({})));
        return run_slice_rows(std::move(plan), req);
    };
    const Slice with = run(op::kPassword);
    REQUIRE(with.trailer.starts_with("discover|ok|"));
    const Occurrences occ = occurrences_of(with.rows);
    // asserted per file, never as a set of tokens over the root: a call site that drops the argument fails one of them
    for (const char* file : {"a.p12", "b.jks", "c.jceks", "d.bks"}) {
        const auto tokens = opened_for(occ, file);
        INFO(file);
        REQUIRE_FALSE(tokens.empty());
        CHECK(std::ranges::all_of(tokens, [](const std::string& t) { return t == "operator_password"; }));
    }
    // the control: the same tree with no delivered password reports no operator_password token anywhere
    const Slice without = run(nullptr);
    CHECK_FALSE(any_row_has(without, "operator_password"));
    CHECK(any_row_has(without, "not_verified")); // the Java stores are read and say they were not verified
}

// One file in a fake tree at `root`, scanned through scan_source with `password` as the delivered one.
static Slice scan_one_file(const scan::ScanRoot& root, const std::string& name, const std::string& bytes, const char* password,
                           std::shared_ptr<const scan::Accounts> accounts) {
    FakeTree tree;
    tree.files[root.path + "/" + name] = bytes;
    std::vector<cd::Source> plan;
    plan.push_back(scan::scan_source(root, tree.leg(), password, std::move(accounts)));
    return run_slice_rows(std::move(plan), request_with({}, cd::kScanSourceKinds));
}

TEST_CASE("scan passwords: a per-user root is scanned without the delivered password, a machine root with it",
          "[certificates_scan][passwords][user_root]") {
    // a PKCS#12 sealed under a password only the operator knows: locked under none, empty and changeit
    const std::string sealed = op::build_p12(op::kPassword, 2048, {{kOpLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    // every root the Linux shell builds for two local accounts, through linux_roots itself
    const std::vector<scan::LocalUser> users = {{"alice", "/home/alice"}, {"bob", "/home/bob"}};
    for (const scan::ScanRoot& root : scan::linux_roots(users)) {
        INFO(root.path << " user=" << root.user);
        const Slice with = scan_one_file(root, "k.p12", sealed, op::kPassword, accounts_for(users));
        if (root.user.empty()) {
            CHECK(any_row_has(with, "operator_password")); // a machine root opens it with the delivered password
        } else {
            CHECK_FALSE(any_row_has(with, "operator_password"));
            // a root with an admit rule (a per-user .ssh or .gnupg) reads key files by name and opens no keystore
            if (!root.admit)
                CHECK(has_coverage(coverage_of(with), "partial", "keystore_locked")); // and the file stays locked
        }
    }
}

TEST_CASE("scan passwords: a per-user root tries none, empty and changeit, and reads the default as default_password",
          "[certificates_scan][passwords][user_root]") {
    // keystores sealed under the default password, and the operator's own password set to that default: on a machine
    // root the tried-first candidate wins and reads operator_password; on a per-user root it is the plain default
    const scan::ScanRoot machine{"/etc/ssl", 1};
    const scan::ScanRoot per_user{"/home/alice/.mozilla/firefox", 2, "alice"};
    const std::string p12 = op::build_p12("changeit", 2048, {{kOpLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    for (const auto& [name, bytes] : {std::pair<std::string, std::string>{"b.jks", fx::kJksChangeit}, {"k.p12", p12}}) {
        INFO(name);
        const Slice on_machine = scan_one_file(machine, name, bytes, "changeit", accounts_for({}));
        CHECK(any_row_has(on_machine, "operator_password"));
        const Slice on_user = scan_one_file(per_user, name, bytes, "changeit", accounts_for({{"alice", "/home/alice"}}));
        CHECK_FALSE(any_row_has(on_user, "operator_password"));
        CHECK(any_row_has(on_user, "default_password"));
        // the certificates are still reported: only the token that names the password differs
        CHECK(on_user.rows.size() == on_machine.rows.size());
    }
}

TEST_CASE("scan passwords: a home below a machine root is read without the delivered password, its sibling is not (#9756)",
          "[certificates_scan][passwords][user_root][classifier]") {
    // a service account whose home is /srv/svc, below the machine root /srv, and a directory of /srv that is nobody's home
    const std::string sealed = op::build_p12(op::kPassword, 2048, {{kOpLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    const auto accounts = std::make_shared<const scan::Accounts>(accounts_of_passwd(kClassifierPasswd));
    const auto scan_srv = [&](const std::string& file, std::shared_ptr<const scan::Accounts> known) {
        FakeTree tree;
        tree.files[file] = sealed;
        std::vector<cd::Source> plan;
        plan.push_back(scan::scan_source({"/srv", 4}, tree.leg(), op::kPassword, std::move(known)));
        return run_slice_rows(std::move(plan), request_with({}, cd::kScanSourceKinds));
    };
    // the sibling opens with the delivered password
    const Slice app = scan_srv("/srv/app/k.p12", accounts);
    CHECK(any_row_has(app, "operator_password"));
    // the account's own file stays locked: its owner can write it, so the password is not tried on it
    const Slice svc = scan_srv("/srv/svc/k.p12", accounts);
    CHECK_FALSE(any_row_has(svc, "operator_password"));
    CHECK(has_coverage(coverage_of(svc), "partial", "keystore_locked"));
    CHECK(any_row_has(svc, "gap|scan:/srv|keystore_locked|/srv/svc/k.p12")); // the locked file is named
    // the control: an account table that is not whole opens nothing with the password
    const auto unread = std::make_shared<const scan::Accounts>(scan::linux_accounts(std::nullopt, {}));
    CHECK_FALSE(any_row_has(scan_srv("/srv/app/k.p12", unread), "operator_password"));
}

TEST_CASE("scan classifier: the home of an account past the scanned limit is still a user directory with no password (#9756)",
          "[certificates_scan][classifier][passwords]") {
    // kMaxScanUsers + 2 accounts, each with its own home below /srv: the plan scans the first kMaxScanUsers homes, and the
    // classifier knows every one
    std::string passwd;
    for (std::size_t i = 0; i < scan::kMaxScanUsers + 2; ++i)
        passwd += "svc" + std::to_string(i) + ":x:" + std::to_string(2000 + i) + ":1::/srv/svc" + std::to_string(i) + ":/bin/sh\n";
    const auto users = scan::local_user_homes(passwd);
    REQUIRE(users.truncated);
    REQUIRE(users.users.size() == scan::kMaxScanUsers);
    const auto accounts = std::make_shared<const scan::Accounts>(scan::linux_accounts(passwd, users.users));
    REQUIRE(accounts->complete);
    const std::string past = "/srv/svc" + std::to_string(scan::kMaxScanUsers + 1); // not scanned, still an account's home
    CHECK(scan::classify_dir(past, *accounts).cls == scan::DirClass::user);
    CHECK_FALSE(scan::classify_dir(past, *accounts).password());
    CHECK(scan::classify_dir("/srv/app", *accounts).password()); // the control: a directory that is nobody's home
    // through a source: a sealed keystore in that home stays locked, and the sibling directory opens
    const std::string sealed = op::build_p12(op::kPassword, 2048, {{kOpLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    const Slice home = scan_one_file({"/srv", 4}, "svc" + std::to_string(scan::kMaxScanUsers + 1) + "/k.p12", sealed, op::kPassword, accounts);
    CHECK_FALSE(any_row_has(home, "operator_password"));
    CHECK(has_coverage(coverage_of(home), "partial", "keystore_locked"));
    CHECK(any_row_has(scan_one_file({"/srv", 4}, "app/k.p12", sealed, op::kPassword, accounts), "operator_password"));
}

TEST_CASE("scan passwords: a source built with no account list holds no password for any directory",
          "[certificates_scan][passwords][classifier]") {
    // the default of the secret seam is closed: with no accounts the delivered password reaches no directory, whatever it is
    const std::string sealed = op::build_p12(op::kPassword, 2048, {{kOpLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    const Slice unknown = scan_one_file({"/opt", 4}, "app/k.p12", sealed, op::kPassword, nullptr);
    CHECK_FALSE(any_row_has(unknown, "operator_password"));
    CHECK(has_coverage(coverage_of(unknown), "partial", "keystore_locked")); // the file is read and stays locked
    // the control: the same file under an account list known whole is a machine file and opens
    CHECK(any_row_has(scan_one_file({"/opt", 4}, "app/k.p12", sealed, op::kPassword, accounts_for({})), "operator_password"));
}

TEST_CASE("scan passwords: the password reaches a parser only for a directory the classifier calls machine",
          "[certificates_scan][passwords][classifier]") {
    // the one verdict of a directory is the one every use reads: the rule the file source applies there carries the
    // delivered password exactly when the directory is machine, and the parser that rule names opens a sealed keystore
    // only then (the row says so: the recording is the operator_password token the parser puts on a row it opened)
    const std::string sealed = op::build_p12(op::kPassword, 2048, {{kOpLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    const auto accounts = std::make_shared<const scan::Accounts>(accounts_of_passwd(kClassifierPasswd));
    const scan::ScanRoot general{"/", 6};
    const auto rule_of = scan::scan_dir_rule(general, op::kPassword, accounts);
    const auto password_opens = [&](const cd::DirRule* rule) {
        // the parser the source uses in a directory: the rule's, or the root's own (which holds no password)
        std::string bytes = sealed;
        auto budget = yuzu::shared::cert::production_budget({});
        const cd::ParsedFile parsed = rule != nullptr && rule->parse ? rule->parse("k.p12", bytes, budget)
                                                                       : scan::scan_parser(nullptr)("k.p12", bytes, budget);
        return std::ranges::any_of(parsed.objects, [](const cd::FileObject& o) {
            return std::ranges::any_of(o.props, [](const auto& p) { return p.key == "ks.opened_with" && p.value == "operator_password"; });
        });
    };
    for (const std::string_view dir : {"/opt/app", "/opt", "/srv/app", "/", "/etc/ssl/certs", "/home/alicia"}) { // personal-data-ok: synthetic test path
        INFO(dir);
        CHECK(scan::classify_dir(dir, *accounts).cls == scan::DirClass::machine);
        const cd::DirRule* rule = rule_of(dir);
        REQUIRE(rule != nullptr);
        CHECK_FALSE(rule->skip);
        CHECK_FALSE(rule->admit); // the candidate set is the root's own
        CHECK(password_opens(rule));
    }
    for (const std::string_view dir : {"/srv/svc", "/srv/svc/deep", "/home/alice", "/home/alice/.mozilla/firefox", "/root", "/root/x"}) {
        INFO(dir);
        CHECK(scan::classify_dir(dir, *accounts).cls == scan::DirClass::user);
        const cd::DirRule* rule = rule_of(dir);
        CHECK((rule == nullptr || !rule->parse));       // the root's own parser: no password
        CHECK((rule == nullptr || !rule->admit));       // and the root's own candidate set
        CHECK_FALSE(password_opens(rule));
    }
    for (const std::string_view dir : {"/home/alice/.ssh", "/home/alice/.gnupg/private-keys-v1.d", "/opt/app/.ssh", "/srv/svc/.ssh"}) {
        INFO(dir);
        CHECK(scan::classify_dir(dir, *accounts).cls == scan::DirClass::key);
        const cd::DirRule* rule = rule_of(dir);
        REQUIRE(rule != nullptr);
        // a dedicated key directory is the account's own root's; any other is read by file name, never with a password
        CHECK((rule->skip || rule->dir_owner));
        CHECK_FALSE(password_opens(rule));
        if (rule->skip)
            continue;
        // the candidate set is the one the verdict's key directory names: the files of a .ssh or a .gnupg and no others
        const auto key_rule = scan::classify_dir(dir, *accounts).key_rule;
        REQUIRE(key_rule.has_value());
        REQUIRE(rule->admit);
        for (const char* name : {"known_hosts", "authorized_keys", "id_ed25519", "id_ed25519.pub", "pubring.kbx", "trustdb.gpg", "k.p12",
                                 "k.pem", "config"}) {
            INFO(name);
            const cd::Admit expected = *key_rule == 0 ? yuzu::certificates_ssh_openpgp::ssh_user_dir_admit(name)
                                                      : yuzu::certificates_ssh_openpgp::gnupg_dir_admit(name);
            CHECK(rule->admit(name) == expected);
        }
    }
}

TEST_CASE("scan nondisclosure: the password reaches no row, cursor or log line when one file's parse throws",
          "[certificates_scan][nondisclosure][passwords]") {
    FakeTree tree;
    tree.files["/r/a_open.p12"] = op::build_p12(op::kPassword, 2048, {{kOpLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    tree.files["/r/b_locked.p12"] = op::build_p12(op::kWrongPassword, 2048, {{kOpCa, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    tree.files["/r/c_throws.p12"] = op::build_p12(op::kPassword, 2048, {{kOpLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    for (int i = 0; i < 40; ++i) // enough certificate files that a small slice ends with a cursor
        tree.files["/r/d" + std::to_string(100 + i) + ".pem"] = pem_of(kOpLeaf);
    constexpr const char* kStopMarker = "stop-marker-4417";
    const auto make_plan = [&] {
        cd::FileRoot root = scan_root("/r");
        root.parse = [](const std::string& name, std::string_view bytes, yuzu::shared::cert::Budget&) {
            // the real parser with the delivered password; one file's parse then throws (a stop that throws is contained in
            // the budget, so the throw is made by the parse itself)
            auto parsed = scan::parse_scan_file(name, bytes, {}, op::kPassword);
            if (name == "c_throws.p12")
                throw std::runtime_error(kStopMarker);
            return parsed;
        };
        std::vector<cd::Source> plan;
        plan.push_back(source_of(std::move(root), tree));
        return plan;
    };
    yuzu::shared::sealed_token::Key key;
    key.fill(0x42);
    std::vector<std::string> rows;
    std::vector<std::string> positions;
    std::vector<std::string> names; // the directory-entry names inside the sealed positions, which the position holds as base64,
                                    // and the guard of the last file a position passed
    std::size_t passed_files = 0;   // the files the positions say they passed
    std::string cursor;
    yuzu::test::LogCapture log;
    for (int slice = 0; slice < 20; ++slice) {
        const Slice s = run_slice_rows(make_plan(), request_with(cursor.empty() ? std::map<std::string, std::string>{}
                                                                                 : std::map<std::string, std::string>{{"cursor", cursor}},
                                                                    cd::kScanSourceKinds),
                                       24u << 10, 8u << 10);
        REQUIRE(s.exit_code == 0);
        rows.insert(rows.end(), s.rows.begin(), s.rows.end());
        cursor.clear();
        for (const std::string& row : s.rows)
            if (row.starts_with("cursor|"))
                cursor = row.substr(7, row.find('|', 7) - 7);
        if (cursor.empty())
            break;
        const auto decoded = cd::decode_cursor(cursor, key);
        REQUIRE(decoded.has_value());
        positions.push_back(decoded->position);
        const auto file_pos = cd::detail::decode_file_pos(decoded->position);
        REQUIRE(file_pos.has_value());
        names.push_back(file_pos->pos.after);
        names.push_back(file_pos->guard);
        passed_files += file_pos->passed;
        for (const auto& frame : file_pos->pos.dirs)
            names.push_back(frame.name);
    }
    log.stop();
    const std::string logged = log.text();
    // positive controls: the run read and used the password, a cursor was issued and decoded, and the capture is live
    const Occurrences occ = occurrences_of(rows);
    CHECK(opened_for(occ, "a_open.p12") == std::vector<std::string>{"operator_password"});
    CHECK(has_coverage(coverage_of(Slice{rows, {}, 0}), "partial", "keystore_locked")); // a source reports its first gap only
    REQUIRE_FALSE(positions.empty());
    // the control for the decoded names: a position names a file of the root or counts the files it passed (and holds the
    // guard of the last of them), so those fields are what a leak would sit in
    CHECK((passed_files > 0 || std::ranges::any_of(names, [&](const std::string& name) { return tree.files.contains("/r/" + name); })));
    CHECK(std::ranges::any_of(names, [](const std::string& name) { return name.size() == cd::kPosGuardHex; }) == (passed_files > 0));
    CHECK(logged.find("a file's read or parse ended with an exception") != std::string::npos);
    CHECK(logged.find(kStopMarker) == std::string::npos); // a fixed line: what() can carry a path or a certificate subject
    // the password, its UTF-16BE bytes and its hex are in no row, no cursor position (as sealed or decoded) and no log line
    for (const std::string& form : password_forms(op::kPassword)) {
        INFO("form of length " << form.size());
        for (const std::string& row : rows)
            CHECK(row.find(form) == std::string::npos);
        for (const std::string& position : positions)
            CHECK(position.find(form) == std::string::npos);
        for (const std::string& name : names)
            CHECK(name.find(form) == std::string::npos);
        CHECK(logged.find(form) == std::string::npos);
    }
}

TEST_CASE("scan nondisclosure: the recovery at the plugin ABI seam logs a fixed line, never the exception text or the password",
          "[certificates_scan][nondisclosure][passwords]") {
    FakeTree tree;
    tree.files["/r/a_open.p12"] = op::build_p12(op::kPassword, 2048, {{kOpLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    constexpr const char* kMarker = "seam-marker-7731";
    std::vector<std::string> rows;
    std::vector<std::string> recovery;
    int statuses = 0;
    const cd::Request req = request_with({}, cd::kScanSourceKinds);
    yuzu::test::LogCapture log;
    // the real slice is the `run`; its output callback throws on the trailer row, which run_slice writes outside every catch
    const int code = yuzu::certificates::run_contained(
        [&] {
            cd::SliceEnv env;
            env.request = &req;
            env.make_plan = [&] {
                std::vector<cd::Source> plan;
                plan.push_back(scan::scan_source({"/r", 2}, tree.leg(), op::kPassword, accounts_for({})));
                return plan;
            };
            env.key.value.fill(0x42);
            env.decode = yuzu::certificates_ssh_openpgp::decode_object;
            return cd::run_slice(env, [&](std::string_view row) {
                       if (row.starts_with("discover|"))
                           throw std::runtime_error(kMarker);
                       rows.emplace_back(row);
                   }).exit_code;
        },
        [&] {
            recovery.push_back(::yuzu::shared::cert::trailer_row("discover", "internal_error", "action_failed", 0, "00000000", std::nullopt, {}));
        },
        [&] { ++statuses; }, "scan");
    log.stop();
    const std::string logged = log.text();
    // positive controls, all required: the recovery ran, the secret was live and used, and the capture is live (the
    // fixed line is in it); the exception text is not, since what() can carry a path or a certificate subject
    CHECK(code == 1);
    REQUIRE(recovery.size() == 1);
    CHECK(recovery[0].starts_with("discover|internal_error|action_failed|"));
    CHECK(statuses == 1);
    CHECK(any_row_has(Slice{rows, {}, 0}, "operator_password"));
    CHECK(logged.find("certificates: scan internal_error|action_failed") != std::string::npos);
    CHECK(logged.find(kMarker) == std::string::npos);
    // the password, its UTF-16BE bytes and its hex are in no emitted row, not in the recovery trailer, not in the log
    for (const std::string& form : password_forms(op::kPassword)) {
        INFO("form of length " << form.size());
        for (const std::string& row : rows)
            CHECK(row.find(form) == std::string::npos);
        CHECK(recovery[0].find(form) == std::string::npos);
        CHECK(logged.find(form) == std::string::npos);
    }
}

// ---- a part-delivered keystore read again when the delivered password changes what it gives ----

namespace {

/// The four certificates of the rotation fixture, in the file's order: two in encrypted safes, two in plain ones.
const std::string kRotE1 = raw_of(corpus::kRsaLeafHex);
const std::string kRotE2 = raw_of(corpus::kRsaCaHex);
const std::string kRotP1 = raw_of(corpus::kEcCaHex);
const std::string kRotP2 = raw_of(corpus::kEd25519Hex);

std::string rotation_file() {
    constexpr int kEnc = NID_pbe_WithSHA1And3_Key_TripleDES_CBC;
    return op::build_p12(op::kPassword, 2048, {{kRotE1, kEnc}, {kRotE2, kEnc}, {kRotP1, -1}, {kRotP2, -1}});
}

/// One slice over the tree's root with the given password and cursor ("" for the first slice).
Slice rotation_slice(FakeTree& tree, const char* password, const std::string& cursor, std::size_t slice_bytes,
                     std::size_t tail_reserve) {
    std::vector<cd::Source> plan;
    plan.push_back(scan::scan_source({"/r", 2}, tree.leg(), password, accounts_for({})));
    std::map<std::string, std::string> params;
    if (!cursor.empty())
        params["cursor"] = cursor;
    return run_slice_rows(std::move(plan), request_with(params, cd::kScanSourceKinds), slice_bytes, tail_reserve);
}

std::string cursor_of(const Slice& s) {
    for (const std::string& row : s.rows)
        if (row.starts_with("cursor|"))
            return row.substr(7, row.find('|', 7) - 7);
    return {};
}

/// The object id (the SHA-256 of the exact bytes) of every occurrence a slice wrote, in order.
std::vector<std::string> object_ids_of(const Slice& s) {
    std::vector<std::string> out;
    for (const std::string& row : s.rows)
        if (row.starts_with("occ|"))
            out.push_back(split_columns(row)[1]);
    return out;
}

std::string id_of(const std::string& der) {
    return sc::object_id({reinterpret_cast<const unsigned char*>(der.data()), der.size()});
}

/// Slice 1 ends inside the file's second object: the first is complete and the cursor's position says the file gave
/// that many blocks. Slice 2 is as large as a slice gets. The budget that does it is searched for.
struct Rotation {
    Slice first;
    Slice second;
};

Rotation rotate(const char* first_password, const char* second_password) {
    FakeTree tree;
    tree.files["/r/rot.p12"] = rotation_file();
    yuzu::shared::sealed_token::Key key;
    key.fill(0x42);
    Rotation r;
    std::string cursor;
    for (std::size_t kib = 10; kib <= 96 && cursor.empty(); kib += 2) {
        r.first = rotation_slice(tree, first_password, {}, kib << 10, 8u << 10);
        const auto decoded = cd::decode_cursor(cursor_of(r.first), key);
        if (decoded && decoded->pending_row > 0 && object_ids_of(r.first).size() == 2)
            cursor = cursor_of(r.first);
    }
    REQUIRE_FALSE(cursor.empty()); // the first slice ended inside the second object of the file
    r.second = rotation_slice(tree, second_password, cursor, sc::kSliceBytes, sc::kTailReserve);
    return r;
}

} // namespace

TEST_CASE("scan key directories: only the named files are opened; a private key file never reaches the reader",
          "[certificates_scan][ssh][openpgp][roots]") {
    FakeTree tree;
    const std::string pub = key_line_of("ed25519") + "\n";
    for (const char* name : {"authorized_keys", "authorized_keys2", "id_ed25519.pub"})
        tree.files[std::string("/home/alice/.ssh/") + name] = pub;
    tree.files["/home/alice/.ssh/known_hosts"] = "h.example.org " + pub;
    for (const char* name : {"id_ed25519", "id_rsa", "config", "authorized_keys.bak", "known_hosts.old", "key.ppk", "notes.txt"})
        tree.files[std::string("/home/alice/.ssh/") + name] = "-----BEGIN OPENSSH PRIVATE KEY-----\n";
    for (const char* name : {"authorized_keys", "authorized_keys2", "known_hosts", "id_ed25519.pub"})
        own(tree, std::string("/home/alice/.ssh/") + name);
    const Walked w = walk_all(scan::scan_source(kSshRoot, tree.leg(), nullptr, kAliceAccounts).read);
    CHECK(w.items.size() == 4);
    CHECK(tree.reads.size() == 4);
    for (const char* never : {"id_ed25519", "id_rsa", "config", "key.ppk"})
        CHECK_FALSE(tree.reads.contains(std::string("/home/alice/.ssh/") + never));
    // ~/.gnupg: the four names, and nothing else (the lock file, the backup, the secret keyring, the private keys)
    FakeTree gpg;
    for (const char* name : {"pubring.gpg", "trustedkeys.gpg"})
        gpg.files[std::string("/home/alice/.gnupg/") + name] = text_of(sfx::kAlice.binary);
    for (const char* name : {"pubring.kbx", "trustedkeys.kbx"})
        gpg.files[std::string("/home/alice/.gnupg/") + name] = text_of(sfx::kKeyboxTwoKeys.binary);
    for (const char* name : {"pubring.kbx~", "pubring.kbx.lock", "secring.gpg", "trustdb.gpg", "random_seed", "private-keys-v1.d/abc.key"})
        gpg.files[std::string("/home/alice/.gnupg/") + name] = "x";
    for (const char* name : {"pubring.gpg", "trustedkeys.gpg", "pubring.kbx", "trustedkeys.kbx"})
        own(gpg, std::string("/home/alice/.gnupg/") + name);
    const Walked g = walk_all(scan::scan_source(kGnupgRoot, gpg.leg(), nullptr, kAliceAccounts).read);
    CHECK(g.items.size() == 1 + 1 + 2 + 2);
    CHECK(gpg.reads.size() == 4);
    CHECK_FALSE(gpg.reads.contains("/home/alice/.gnupg/secring.gpg"));
}

TEST_CASE("scan key directories: a file that neither root nor the account owns, or with another link, is never parsed",
          "[certificates_scan][owner][ssh]") {
    const std::string pub = key_line_of("ed25519") + "\n";
    struct Row {
        const char* what;
        std::optional<std::uint64_t> owner;
        std::optional<std::uint64_t> links;
    };
    const Row refused[] = {{"another owner", kBobUid, 1}, {"two links", kAliceUid, 2}, {"no link count", kAliceUid, std::nullopt},
                           {"no owner", std::nullopt, 1}, {"neither", std::nullopt, std::nullopt}, {"zero links", kAliceUid, 0},
                           {"root with two links", 0, 2}, {"root with no link count", 0, std::nullopt}};
    for (const auto& row : refused) {
        CAPTURE(row.what);
        FakeTree tree;
        tree.files["/home/alice/.ssh/authorized_keys"] = pub;
        tree.files["/home/alice/.ssh/known_hosts"] = "h.example.org " + pub; // the control: delivered
        own(tree, "/home/alice/.ssh/known_hosts");
        if (row.owner)
            tree.owners["/home/alice/.ssh/authorized_keys"] = *row.owner;
        if (row.links)
            tree.link_counts["/home/alice/.ssh/authorized_keys"] = *row.links;
        std::size_t parser_calls = 0;
        const Walked w = walk_all(counted_source(kSshRoot, tree, parser_calls).read);
        CHECK(parser_calls == 1);       // the delivered file only: the refused one never reached the parser
        REQUIRE(w.items.size() == 1);   // and nothing of it reached a row
        CHECK(w.items[0].occ.store_or_path == "/home/alice/.ssh/known_hosts");
        CHECK(has_gap(w, "partial", "owner_or_link_refused"));
    }
    // root's own file and the account's own file, one link each, are parsed: the control for the refusals above
    for (const std::uint64_t uid : {std::uint64_t{0}, kAliceUid}) {
        CAPTURE(uid);
        FakeTree accepted;
        accepted.files["/home/alice/.ssh/authorized_keys"] = pub;
        own(accepted, "/home/alice/.ssh/authorized_keys", uid, 1);
        std::size_t parsed = 0;
        const Walked w = walk_all(counted_source(kSshRoot, accepted, parsed).read);
        CHECK(parsed == 1);
        REQUIRE(w.items.size() == 1);
        CHECK_FALSE(has_gap(w, "partial", "owner_or_link_refused"));
    }
    // the same stamps under a root with no owner rule change nothing
    FakeTree tree;
    tree.files["/r/authorized_keys"] = pub;
    tree.owners["/r/authorized_keys"] = 0;
    tree.link_counts["/r/authorized_keys"] = 3;
    const Walked free = scan_walk(tree);
    CHECK(free.items.size() == 1);
    CHECK_FALSE(has_gap(free, "partial", "owner_or_link_refused"));
    // the owner of the account is the owner of the root, whoever the process is
    FakeTree other;
    other.files["/home/alice/.ssh/authorized_keys"] = pub;
    own(other, "/home/alice/.ssh/authorized_keys", 1000, 1);
    std::size_t calls = 0;
    CHECK(walk_all(counted_source(kSshRoot, other, calls).read).items.size() == 1);
    CHECK(calls == 1);
}

TEST_CASE("scan key directories: scan_source gives a dedicated root the owner it checks, so a foreign owner or a second link is refused",
          "[certificates_scan][owner][ssh][openpgp][scan_source_owner]") {
    // through scan_source, the way the shell builds the root: every refusal case above builds its own FileRoot
    const std::string pub = key_line_of("ed25519") + "\n";
    FakeTree ssh;
    ssh.files["/home/alice/.ssh/authorized_keys"] = pub;                        // another account's
    ssh.files["/home/alice/.ssh/authorized_keys2"] = pub;                       // a second link
    ssh.files["/home/alice/.ssh/known_hosts"] = "h.example.org " + pub;         // the control: the account's own
    ssh.files["/home/alice/.ssh/id_ed25519.pub"] = pub;                         // root's own, one link: parsed
    ssh.owners["/home/alice/.ssh/authorized_keys"] = kBobUid;
    ssh.link_counts["/home/alice/.ssh/authorized_keys"] = 1;
    own(ssh, "/home/alice/.ssh/authorized_keys2", kAliceUid, 2);
    own(ssh, "/home/alice/.ssh/known_hosts");
    own(ssh, "/home/alice/.ssh/id_ed25519.pub", 0, 1);
    const Walked w = walk_all(scan::scan_source(kSshRoot, ssh.leg(), nullptr, kAliceAccounts).read);
    REQUIRE(w.items.size() == 2);
    std::set<std::string> delivered;
    for (const auto& i : w.items) {
        delivered.insert(i.occ.store_or_path);
        CHECK(i.occ.user == "alice");
    }
    CHECK(delivered == std::set<std::string>{"/home/alice/.ssh/known_hosts", "/home/alice/.ssh/id_ed25519.pub"});
    CHECK(has_gap(w, "partial", "owner_or_link_refused"));

    FakeTree gpg;
    gpg.files["/home/alice/.gnupg/pubring.gpg"] = text_of(sfx::kAlice.binary);   // another account's
    gpg.files["/home/alice/.gnupg/trustedkeys.gpg"] = text_of(sfx::kBob.binary); // the control
    gpg.owners["/home/alice/.gnupg/pubring.gpg"] = kBobUid;
    gpg.link_counts["/home/alice/.gnupg/pubring.gpg"] = 1;
    own(gpg, "/home/alice/.gnupg/trustedkeys.gpg");
    const Walked g = walk_all(scan::scan_source(kGnupgRoot, gpg.leg(), nullptr, kAliceAccounts).read);
    REQUIRE(g.items.size() == 1);
    CHECK(g.items[0].occ.store_or_path == "/home/alice/.gnupg/trustedkeys.gpg");
    CHECK(has_gap(g, "partial", "owner_or_link_refused"));
}

TEST_CASE("scan roots: a home under a general root is read once, by its key directories, under the owner and one-link rule",
          "[certificates_scan][owner][roots][ssh][openpgp][general_root]") {
    const std::string pub = key_line_of("ed25519") + "\n";
    // a passwd home under /srv: the general root /srv reaches the same files the dedicated roots read
    const auto run_plan = [&](FakeTree& tree) {
        Walked all;
        const std::vector<scan::LocalUser> users = {{"alice", "/srv/alice", 1000}};
        for (const scan::ScanRoot& root : scan::linux_roots(users)) {
            auto w = walk_all(scan::scan_source(root, tree.leg(), nullptr, accounts_for(users)).read);
            for (auto& i : w.items)
                all.items.push_back(std::move(i));
            for (auto& g : w.gaps)
                all.gaps.push_back(std::move(g));
        }
        return all;
    };
    FakeTree tree;
    tree.files["/srv/alice/.ssh/authorized_keys"] = pub;                       // another owner: refused
    tree.files["/srv/alice/.ssh/id_ed25519.pub"] = pub;                        // a second link: refused
    tree.files["/srv/alice/.ssh/known_hosts"] = "h.example.org " + pub;        // the account's own: read
    tree.files["/srv/alice/.ssh/id_ed25519"] = "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n"; // a private key file
    tree.files["/srv/alice/.ssh/notes"] = "words\n";                           // an extensionless file: a sniff candidate
    tree.files["/srv/alice/.gnupg/pubring.gpg"] = text_of(sfx::kAlice.binary); // the account's own
    tree.files["/srv/alice/.gnupg/old/trustedkeys.gpg"] = text_of(sfx::kBob.binary); // a directory below the dedicated root
    tree.files["/srv/alice/.gnupg/private-keys-v1.d/abc.key"] = "x";
    tree.files["/srv/alice/.gnupg/secring.gpg"] = "x";
    own_dir(tree, "/srv/alice/.ssh", kAliceUid); // known, so that /srv WOULD read the key directories if it did not leave them
    own_dir(tree, "/srv/alice/.gnupg", kAliceUid);
    own_dir(tree, "/srv/alice/.gnupg/old", kAliceUid);
    tree.owners["/srv/alice/.ssh/authorized_keys"] = kBobUid;
    tree.link_counts["/srv/alice/.ssh/authorized_keys"] = 1;
    own(tree, "/srv/alice/.ssh/id_ed25519.pub", 1000, 2);
    own(tree, "/srv/alice/.ssh/known_hosts");
    own(tree, "/srv/alice/.gnupg/pubring.gpg");
    own(tree, "/srv/alice/.gnupg/old/trustedkeys.gpg");
    const Walked w = run_plan(tree);
    CHECK(has_gap(w, "partial", "owner_or_link_refused"));
    REQUIRE(w.items.size() == 3); // no row from any source for a refused file, and no second row for a clean one
    for (const auto& i : w.items) {
        CHECK(i.occ.user == "alice"); // every row carries the account: no general root made it
        CHECK((i.occ.source_id.ends_with("/.ssh") || i.occ.source_id.ends_with("/.gnupg")));
    }
    // each file of the home was opened by ONE source: the dedicated one. The private key files and the notes never were
    for (const auto& [path, calls] : tree.reads)
        CHECK(calls == 1);
    for (const char* never : {"/srv/alice/.ssh/id_ed25519", "/srv/alice/.ssh/notes", "/srv/alice/.gnupg/private-keys-v1.d/abc.key",
                              "/srv/alice/.gnupg/secring.gpg"})
        CHECK_FALSE(tree.reads.contains(never));

    // the control for the home above: a general root with no key-directory rule and no exclusion reads the same files again
    // (the two dedicated sources already delivered them), and sniffs the private key file and the notes
    cd::FileRoot open_root;
    open_root.id = "scan:/srv";
    open_root.kind = "file";
    open_root.root = "/srv";
    open_root.store_id = "/srv";
    open_root.parse = scan::scan_parser(nullptr);
    open_root.depth = 4;
    open_root.admit = scan::candidate;
    open_root.sniff_hit = scan::sniff_hit;
    open_root.verify_multi_chunk = true;
    FakeTree control;
    control.files = tree.files;
    (void)walk_all(cd::file_reader(open_root, control.leg()));
    CHECK(control.reads.contains("/srv/alice/.ssh/id_ed25519"));
    CHECK(control.reads.contains("/srv/alice/.ssh/notes"));
}

TEST_CASE("scan roots: a root that starts inside a dedicated key directory leaves it to the dedicated root (#9730)",
          "[certificates_scan][roots][ssh][openpgp][general_root]") {
    const std::string pub = key_line_of("ed25519") + "\n";
    const std::vector<scan::LocalUser> users = {{"alice", "/srv/alice", 1000}};
    const auto accounts = accounts_for(users);
    FakeTree tree;
    tree.files["/srv/alice/.ssh/authorized_keys"] = pub;
    tree.files["/srv/alice/.ssh/sub/known_hosts"] = "h.example.org " + pub;
    tree.files["/srv/alice/.gnupg/sub/trustedkeys.gpg"] = text_of(sfx::kBob.binary);
    own_dir(tree, "/srv/alice/.ssh", kAliceUid);
    own_dir(tree, "/srv/alice/.ssh/sub", kAliceUid);
    own_dir(tree, "/srv/alice/.gnupg/sub", kAliceUid);
    own(tree, "/srv/alice/.ssh/authorized_keys");
    own(tree, "/srv/alice/.ssh/sub/known_hosts");
    own(tree, "/srv/alice/.gnupg/sub/trustedkeys.gpg");
    // the roots of the plan, and roots a caller can name: the key directory itself, and a directory inside each
    std::vector<scan::ScanRoot> roots = scan::linux_roots(users);
    for (const char* inside : {"/srv/alice/.ssh", "/srv/alice/.ssh/sub", "/srv/alice/.gnupg/sub"})
        roots.push_back({inside, 3});
    Walked all;
    for (const scan::ScanRoot& root : roots) {
        auto w = walk_all(scan::scan_source(root, tree.leg(), nullptr, accounts).read);
        for (auto& i : w.items)
            all.items.push_back(std::move(i));
    }
    REQUIRE(all.items.size() == 3);
    for (const auto& i : all.items) {
        CHECK(i.occ.user == "alice");
        CHECK((i.occ.source_id.ends_with("/.ssh") || i.occ.source_id.ends_with("/.gnupg"))); // the dedicated roots made every row
    }
    for (const auto& [path, calls] : tree.reads)
        CHECK(calls == 1); // one source read each file
}

TEST_CASE("scan roots: the key directory names are one table, and a directory is left to a dedicated root on a component boundary",
          "[certificates_scan][roots][ssh][openpgp][general_root]") {
    // the outermost component that names a key directory decides, in ASCII lower case
    const auto key_rule_of = [](std::string_view path) {
        const auto key = scan::outermost_key_dir(path);
        return key ? std::optional<std::size_t>(key->rule) : std::nullopt;
    };
    CHECK(key_rule_of("/alice/.ssh") == 0u);
    CHECK(key_rule_of("/alice/.gnupg/private-keys-v1.d") == 1u);
    CHECK(key_rule_of("/.SSH") == 0u);
    CHECK(key_rule_of("/a/.GnuPG/b") == 1u);
    CHECK(key_rule_of(".ssh") == 0u);
    CHECK(key_rule_of("/a/.ssh/.gnupg") == 0u);
    CHECK(key_rule_of("/a/.gnupg/.ssh") == 1u);
    CHECK_FALSE(key_rule_of("").has_value());
    CHECK_FALSE(key_rule_of("/alice/ssh").has_value());
    CHECK_FALSE(key_rule_of("/alice/.sshx/keys").has_value());
    CHECK_FALSE(key_rule_of("/alice/x.ssh").has_value());
    for (std::size_t i = 0; i < scan::kLinuxUserKeyRoots.size(); ++i)
        CHECK(key_rule_of(std::string("/h/") + std::string(scan::kLinuxUserKeyRoots[i].path)) == i);
    // the plan: a general root leaves the dedicated roots below it to them, in both nestings, and no other root does
    const std::vector<scan::LocalUser> users = {{"alice", "/srv/alice", 1000}, {"bob", "/home/bob", 1001}};
    const auto accounts = accounts_for(users);
    const auto verdict_of = [&](const scan::ScanRoot& root, std::string_view dir) {
        const auto rule_of = scan::scan_dir_rule(root, nullptr, accounts); // the rule points into this closure
        const cd::DirRule* rule = rule_of(dir);
        return rule == nullptr ? "own" : rule->skip ? "skip" : "key";
    };
    const scan::ScanRoot srv{"/srv", 4};
    const scan::ScanRoot opt{"/opt", 4};
    CHECK(std::string(verdict_of(srv, "/srv/alice/.ssh")) == "skip");
    CHECK(std::string(verdict_of(srv, "/srv/alice/.gnupg/private-keys-v1.d")) == "skip");
    CHECK(std::string(verdict_of(srv, "/srv/alice/.ssh2")) == "own");  // not a key directory: the user rule, no password
    CHECK(std::string(verdict_of(srv, "/srv/app/.ssh")) == "key");     // nobody's dedicated directory
    CHECK(std::string(verdict_of(srv, "/srv/app")) == "own");
    CHECK(std::string(verdict_of(opt, "/opt/app/.ssh")) == "key");
    for (const scan::ScanRoot& r : scan::linux_roots(users)) {
        CAPTURE(r.path);
        if (r.path == "/srv/alice/.ssh") {
            CHECK(std::string(verdict_of(r, "/srv/alice/.ssh")) == "own");
            CHECK(std::string(verdict_of(r, "/srv/alice/.ssh/sub")) == "own");
            CHECK(std::string(verdict_of(r, "/srv/alice/.gnupg")) == "skip"); // the other key directory is the other root's
        }
    }
}

TEST_CASE("scan roots: a key directory under a general root is read by file name only, under the rule of its own directory's owner",
          "[certificates_scan][owner][roots][ssh][openpgp][general_root]") {
    const std::string pub = key_line_of("ed25519") + "\n";
    const auto walk_opt = [](FakeTree& tree) { return walk_all(scan::scan_source({"/opt", 4}, tree.leg(), nullptr).read); };
    const auto paths_of = [](const Walked& w) {
        std::set<std::string> out;
        for (const auto& i : w.items)
            out.insert(i.occ.store_or_path);
        return out;
    };
    SECTION("root's file, the directory owner's file and one link each are parsed, with no account on the row") {
        FakeTree tree;
        own_dir(tree, "/opt/app/.ssh", kAliceUid);
        own_dir(tree, "/opt/app/.gnupg", kBobUid);
        tree.files["/opt/app/.ssh/authorized_keys"] = pub;
        tree.files["/opt/app/.ssh/known_hosts"] = "h.example.org " + pub;
        tree.files["/opt/app/.ssh/id_ed25519.pub"] = pub;
        tree.files["/opt/app/.ssh/id_ed25519"] = "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n"; // beside its public half
        tree.files["/opt/app/.gnupg/pubring.gpg"] = text_of(sfx::kAlice.binary);
        own(tree, "/opt/app/.ssh/authorized_keys", 0, 1);
        own(tree, "/opt/app/.ssh/known_hosts", kAliceUid, 1);
        own(tree, "/opt/app/.ssh/id_ed25519.pub", kAliceUid, 1);
        own(tree, "/opt/app/.gnupg/pubring.gpg", kBobUid, 1); // the owner of ITS directory, not of .ssh
        const Walked w = walk_opt(tree);
        CHECK(paths_of(w) == std::set<std::string>{"/opt/app/.ssh/authorized_keys", "/opt/app/.ssh/known_hosts",
                                                  "/opt/app/.ssh/id_ed25519.pub", "/opt/app/.gnupg/pubring.gpg"});
        CHECK_FALSE(has_gap(w, "partial", "owner_or_link_refused"));
        for (const auto& i : w.items) {
            CHECK(i.occ.user.empty());
            CHECK(i.occ.source_id == "scan:/opt");
            if (i.occ.store_or_path.ends_with("id_ed25519.pub"))
                CHECK(prop_values(i, "key.association") == std::vector<std::string>{"present"});
        }
        CHECK_FALSE(tree.reads.contains("/opt/app/.ssh/id_ed25519")); // listed for the presence answer, never opened
    }
    SECTION("another uid and a second link are refused with the gap, and nothing of them reaches a row") {
        FakeTree tree;
        own_dir(tree, "/opt/app/.ssh", kAliceUid);
        tree.files["/opt/app/.ssh/authorized_keys"] = pub;           // another account's
        tree.files["/opt/app/.ssh/authorized_keys2"] = pub;          // root's, with a second link
        tree.files["/opt/app/.ssh/known_hosts"] = "h.example.org " + pub; // the directory owner's, with a second link
        tree.files["/opt/app/.ssh/id_ed25519.pub"] = pub;            // the control: the directory owner's, one link
        own(tree, "/opt/app/.ssh/authorized_keys", kBobUid, 1);
        own(tree, "/opt/app/.ssh/authorized_keys2", 0, 2);
        own(tree, "/opt/app/.ssh/known_hosts", kAliceUid, 2);
        own(tree, "/opt/app/.ssh/id_ed25519.pub", kAliceUid, 1);
        const Walked w = walk_opt(tree);
        CHECK(paths_of(w) == std::set<std::string>{"/opt/app/.ssh/id_ed25519.pub"});
        CHECK(has_gap(w, "partial", "owner_or_link_refused"));
    }
    SECTION("a stamp with no owner or no link count is refused") {
        for (const bool no_owner : {true, false}) {
            FakeTree tree;
            own_dir(tree, "/opt/app/.ssh", kAliceUid);
            tree.files["/opt/app/.ssh/authorized_keys"] = pub;
            if (no_owner)
                tree.link_counts["/opt/app/.ssh/authorized_keys"] = 1;
            else
                tree.owners["/opt/app/.ssh/authorized_keys"] = kAliceUid;
            const Walked w = walk_opt(tree);
            CHECK(w.items.empty());
            CHECK(has_gap(w, "partial", "owner_or_link_refused"));
        }
    }
    SECTION("a directory whose owner is unknown refuses its key files before any read") {
        FakeTree tree; // no listing reports an owner: the Windows leg, or a failed fstat
        tree.files["/opt/app/.ssh/authorized_keys"] = pub;
        tree.files["/opt/app/.gnupg/pubring.gpg"] = text_of(sfx::kAlice.binary);
        own(tree, "/opt/app/.ssh/authorized_keys", 0, 1); // root's own, one link: refused all the same
        own(tree, "/opt/app/.gnupg/pubring.gpg", 0, 1);
        const Walked w = walk_opt(tree);
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "owner_or_link_refused"));
        CHECK(tree.reads.empty());
    }
    SECTION("a listing of the directory that fails refuses its key files before any read") {
        FakeTree tree;
        own_dir(tree, "/opt/app/.ssh", kAliceUid);
        tree.files["/opt/app/.ssh/authorized_keys"] = pub;
        own(tree, "/opt/app/.ssh/authorized_keys", kAliceUid, 1);
        cd::FileLeg leg = tree.leg();
        const auto base = leg.fs.list;
        std::map<std::string, int> asked;
        leg.fs.list = [base, &asked](const std::string& dir, std::size_t cap) {
            auto r = base(dir, cap);
            r.error = ++asked[dir] > 1; // the walk's own listing answers; the owner listing of the same directory fails
            return r;
        };
        const Walked w = walk_all(scan::scan_source({"/opt", 4}, leg, nullptr).read);
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "owner_or_link_refused"));
        CHECK(tree.reads.empty());
    }
    SECTION("only the key file names are opened: no private key file, no certificate file, no sniff") {
        FakeTree tree;
        own_dir(tree, "/opt/app/.ssh", kAliceUid);
        own_dir(tree, "/opt/app/.gnupg", kAliceUid);
        own_dir(tree, "/opt/app/.gnupg/private-keys-v1.d", kAliceUid);
        const std::string cert = pem_of(raw_of(corpus::kRsaLeafHex));
        for (const char* never : {"/opt/app/.ssh/id_ed25519", "/opt/app/.ssh/id_rsa", "/opt/app/.ssh/notes", "/opt/app/.ssh/config",
                                  "/opt/app/.ssh/server.crt", "/opt/app/.ssh/server.pem", "/opt/app/.ssh/key.ppk",
                                  "/opt/app/.gnupg/secring.gpg", "/opt/app/.gnupg/trustdb.gpg", "/opt/app/.gnupg/random_seed",
                                  "/opt/app/.gnupg/private-keys-v1.d/abc.key", "/opt/app/.gnupg/private-keys-v1.d/old.gpg"}) {
            tree.files[never] = std::string(never).ends_with(".crt") || std::string(never).ends_with(".pem")
                                    ? cert
                                    : "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n";
            own(tree, never, 0, 1); // every one would pass the owner rule: only its name keeps it unread
        }
        tree.files["/opt/app/.ssh/authorized_keys"] = pub; // the positive control
        own(tree, "/opt/app/.ssh/authorized_keys", 0, 1);
        const Walked w = walk_opt(tree);
        CHECK(paths_of(w) == std::set<std::string>{"/opt/app/.ssh/authorized_keys"});
        CHECK(tree.reads.size() == 1);
        CHECK(tree.reads.contains("/opt/app/.ssh/authorized_keys"));
    }
    SECTION("a linked key file is neither followed nor parsed") {
        FakeTree tree;
        own_dir(tree, "/opt/app/.ssh", kAliceUid);
        tree.files["/opt/app/.ssh/authorized_keys"] = pub; // what the link would lead to
        tree.files["/opt/app/.ssh/known_hosts"] = "h.example.org " + pub;
        tree.links.insert("/opt/app/.ssh/authorized_keys");
        own(tree, "/opt/app/.ssh/authorized_keys", kAliceUid, 1);
        own(tree, "/opt/app/.ssh/known_hosts", kAliceUid, 1);
        const Walked w = walk_opt(tree);
        CHECK(paths_of(w) == std::set<std::string>{"/opt/app/.ssh/known_hosts"}); // the control is read, the link is not
        CHECK_FALSE(tree.reads.contains("/opt/app/.ssh/authorized_keys"));
        // the walker reports no link, so no coverage row says it (filed: a linked key file is coverage-silent)
    }
    SECTION("a file named for keys that holds prose is said, as the dedicated roots say it") {
        FakeTree tree;
        own_dir(tree, "/opt/app/.gnupg", kAliceUid);
        tree.files["/opt/app/.gnupg/pubring.gpg"] = "not a keyring at all";
        own(tree, "/opt/app/.gnupg/pubring.gpg", kAliceUid, 1);
        const Walked w = walk_opt(tree);
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "format_unsupported")); // the rule's parser: a sniffed .gpg would say nothing
    }
    SECTION("the owner of the CONTAINING directory decides, below the key directory and in any case") {
        FakeTree tree;
        own_dir(tree, "/opt/app/.ssh", kAliceUid);
        own_dir(tree, "/opt/app/.ssh/sub", kBobUid);
        own_dir(tree, "/opt/app/deep/er/.GnuPG", kAliceUid);
        tree.files["/opt/app/.ssh/sub/authorized_keys"] = pub;      // the owner of .ssh, in a directory Bob owns: refused
        tree.files["/opt/app/.ssh/sub/known_hosts"] = "h.example.org " + pub; // Bob's, in Bob's directory: parsed
        tree.files["/opt/app/deep/er/.GnuPG/trustedkeys.gpg"] = text_of(sfx::kBob.binary); // any depth, any case
        own(tree, "/opt/app/.ssh/sub/authorized_keys", kAliceUid, 1);
        own(tree, "/opt/app/.ssh/sub/known_hosts", kBobUid, 1);
        own(tree, "/opt/app/deep/er/.GnuPG/trustedkeys.gpg", 0, 1);
        const Walked w = walk_opt(tree);
        CHECK(paths_of(w) == std::set<std::string>{"/opt/app/.ssh/sub/known_hosts", "/opt/app/deep/er/.GnuPG/trustedkeys.gpg"});
        CHECK(has_gap(w, "partial", "owner_or_link_refused"));
    }
    SECTION("a directory that is not a key directory keeps the candidate rule and no owner rule") {
        FakeTree tree;
        tree.files["/opt/app/keys/deploy.pub"] = pub;
        tree.files["/opt/app/ssh/authorized_keys"] = pub;
        tree.files["/opt/app/.sshx/authorized_keys"] = pub;
        tree.owners["/opt/app/ssh/authorized_keys"] = kBobUid; // any owner, any link count: no rule applies
        tree.link_counts["/opt/app/ssh/authorized_keys"] = 3;
        const Walked w = walk_opt(tree);
        CHECK(paths_of(w) == std::set<std::string>{"/opt/app/keys/deploy.pub", "/opt/app/ssh/authorized_keys",
                                                  "/opt/app/.sshx/authorized_keys"});
        CHECK_FALSE(has_gap(w, "partial", "owner_or_link_refused"));
    }
}

TEST_CASE("scan key directories: a keybox in ~/.gnupg is held to the same owner and link rule", "[certificates_scan][owner][openpgp][keybox]") {
    for (const bool wrong_owner : {true, false}) {
        FakeTree tree;
        tree.files["/home/alice/.gnupg/pubring.kbx"] = text_of(sfx::kKeyboxTwoKeys.binary);
        tree.owners["/home/alice/.gnupg/pubring.kbx"] = wrong_owner ? kBobUid : kAliceUid;
        tree.link_counts["/home/alice/.gnupg/pubring.kbx"] = wrong_owner ? 1 : 2;
        std::size_t parser_calls = 0;
        const Walked w = walk_all(counted_source(kGnupgRoot, tree, parser_calls).read);
        CHECK(parser_calls == 0); // split_keybox is never reached
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "owner_or_link_refused"));
    }
    FakeTree good;
    good.files["/home/alice/.gnupg/pubring.kbx"] = text_of(sfx::kKeyboxTwoKeys.binary);
    own(good, "/home/alice/.gnupg/pubring.kbx");
    std::size_t calls = 0;
    CHECK(walk_all(counted_source(kGnupgRoot, good, calls).read).items.size() == 2);
}

TEST_CASE("scan key directories: a keybox with a header and no key blob is a complete read with nothing in it; a file that is not a keybox is unreadable",
          "[certificates_scan][keybox][roots]") {
    // the file gpg writes on its first use (a header blob alone) frames whole: no object and no gap
    FakeTree first_use;
    first_use.files["/home/alice/.gnupg/pubring.kbx"] = text_of(sfx::kKeyboxHeaderOnly.binary);
    own(first_use, "/home/alice/.gnupg/pubring.kbx");
    const Walked empty = walk_all(scan::scan_source(kGnupgRoot, first_use.leg(), nullptr, kAliceAccounts).read);
    CHECK(first_use.reads.size() == 1);
    CHECK(empty.items.empty());
    CHECK(empty.gaps.empty());
    // a file of that name that is not a keybox does not frame: the file is partial, never a clean miss
    FakeTree other;
    other.files["/home/alice/.gnupg/pubring.kbx"] = "this is not a keybox, it is words\n";
    own(other, "/home/alice/.gnupg/pubring.kbx");
    const Walked refused = walk_all(scan::scan_source(kGnupgRoot, other.leg(), nullptr, kAliceAccounts).read);
    CHECK(refused.items.empty());
    CHECK(has_gap(refused, "partial", "unreadable_file"));
}

TEST_CASE("scan key directories: a public key beside its private key file says present, from a listing alone", "[certificates_scan][presence][ssh]") {
    const std::string pub = key_line_of("ed25519") + "\n";
    const auto association_of = [](const cd::Item& i) { return prop_values(i, "key.association"); };
    {
        FakeTree tree;
        tree.files["/home/alice/.ssh/id_ed25519.pub"] = pub;
        tree.files["/home/alice/.ssh/id_ed25519"] = "x";
        own(tree, "/home/alice/.ssh/id_ed25519.pub");
        const Walked w = walk_all(scan::scan_source(kSshRoot, tree.leg(), nullptr, kAliceAccounts).read);
        REQUIRE(w.items.size() == 1);
        CHECK(association_of(w.items[0]) == std::vector<std::string>{"present"});
        CHECK_FALSE(tree.reads.contains("/home/alice/.ssh/id_ed25519")); // no chunk call on the private key file
    }
    { // no sibling: unknown, never none
        FakeTree tree;
        tree.files["/home/alice/.ssh/id_ed25519.pub"] = pub;
        own(tree, "/home/alice/.ssh/id_ed25519.pub");
        const Walked w = walk_all(scan::scan_source(kSshRoot, tree.leg(), nullptr, kAliceAccounts).read);
        REQUIRE(w.items.size() == 1);
        CHECK(association_of(w.items[0]) == std::vector<std::string>{"unknown"});
    }
    { // a directory of that name is not the key file: unknown
        FakeTree tree;
        tree.files["/home/alice/.ssh/id_ed25519.pub"] = pub;
        tree.files["/home/alice/.ssh/id_ed25519/inner.txt"] = "x";
        own(tree, "/home/alice/.ssh/id_ed25519.pub");
        const Walked w = walk_all(scan::scan_source(kSshRoot, tree.leg(), nullptr, kAliceAccounts).read);
        REQUIRE(w.items.size() == 1);
        CHECK(association_of(w.items[0]) == std::vector<std::string>{"unknown"});
    }
    { // a certificate file names its key by dropping `-cert.pub`
        FakeTree tree;
        tree.files["/home/alice/.ssh/id_x-cert.pub"] = std::string(sfx::kSshCerts[0].line) + "\n";
        tree.files["/home/alice/.ssh/id_x"] = "x";
        own(tree, "/home/alice/.ssh/id_x-cert.pub");
        const Walked w = walk_all(scan::scan_source(kSshRoot, tree.leg(), nullptr, kAliceAccounts).read);
        REQUIRE(w.items.size() == 1);
        CHECK(association_of(w.items[0]) == std::vector<std::string>{"present"});
    }
    { // a listing that failed or was cut answers nothing
        for (const bool failed : {true, false}) {
            FakeTree tree;
            tree.files["/home/alice/.ssh/id_ed25519.pub"] = pub;
            tree.files["/home/alice/.ssh/id_ed25519"] = "x";
            own(tree, "/home/alice/.ssh/id_ed25519.pub");
            cd::FileLeg leg = tree.leg();
            const auto base = leg.fs.list;
            int calls = 0;
            leg.fs.list = [base, &calls, failed](const std::string& dir, std::size_t cap) {
                auto r = base(dir, cap);
                if (++calls > 1) { // the walk's own listing is the first; the presence listing is the second
                    r.error = failed;
                    r.truncated = !failed;
                }
                return r;
            };
            const Walked w = walk_all(scan::scan_source(kSshRoot, leg, nullptr, kAliceAccounts).read);
            REQUIRE(w.items.size() == 1);
            CHECK(association_of(w.items[0]) == std::vector<std::string>{"unknown"});
        }
    }
    CHECK(yuzu::certificates_ssh_openpgp::ssh_key_sibling("id_x-cert.pub") == "id_x");
    CHECK(yuzu::certificates_ssh_openpgp::ssh_key_sibling("id_x.pub") == "id_x");
    CHECK(yuzu::certificates_ssh_openpgp::ssh_key_sibling("known_hosts").empty());
    CHECK(yuzu::certificates_ssh_openpgp::ssh_key_sibling(".pub").empty());
}

// ---- discover's machine key directories ----

TEST_CASE("discover key directories: the machine tables are valid roots and the admit rules open only public material",
          "[certificates_scan][ssh][openpgp][roots]") {
    namespace k = yuzu::certificates_ssh_openpgp;
    using A = cd::Admit;
    CHECK(scan::valid_root(k::kLinuxSshRoot));
    CHECK(scan::valid_root(k::kMacosSshRoot));
    CHECK(scan::valid_root(std::string(k::kMacosSshRoot)));
    for (const auto root : k::kLinuxKeyringRoots)
        CHECK(scan::valid_root(root));
    CHECK(k::kLinuxKeyringRoots.size() == 3);
    CHECK(k::kKeyDirDepth == 1);
    // /etc/apt/keyrings is reached by /etc/apt at depth 1, so it is not a root of its own
    CHECK(std::ranges::find(k::kLinuxKeyringRoots, std::string_view("/etc/apt/keyrings")) == k::kLinuxKeyringRoots.end());
    // /etc is a link on macOS, and a link root is refused: the root is /private/etc/ssh
    CHECK(k::kMacosSshRoot == "/private/etc/ssh");

    for (const char* name : {"ssh_known_hosts", "ssh_host_ed25519_key.pub", "ssh_host_rsa_key-cert.pub", "SSH_KNOWN_HOSTS"})
        CHECK(k::ssh_machine_dir_admit(name) == A::read);
    for (const char* name : {"ssh_host_ed25519_key", "ssh_host_rsa_key", "authorized_keys", "known_hosts", "sshd_config", "ssh_config",
                             "moduli", "ssh_host_rsa_key.pub.bak", ".pub"})
        CHECK(k::ssh_machine_dir_admit(name) == A::skip);

    for (const char* name : {"debian-archive.gpg", "ubuntu.pgp", "docker.asc", "RPM-GPG-KEY-fedora-40-primary", "RPM-GPG-KEY-redhat-release",
                             "pubring.kbx", "trusted.GPG", "rpm-gpg-key-x"})
        CHECK(k::keyring_dir_admit(name) == A::read);
    for (const char* name : {"secring.gpg", "SECRING.GPG", "sources.list", "docker.list", "random_seed", "trustdb.gpg~", "notes.txt"})
        CHECK(k::keyring_dir_admit(name) == A::skip);
    // the per-user key directory compares names case-insensitively too, like its siblings; a private ring stays skipped
    for (const char* name : {"pubring.gpg", "PUBRING.GPG", "Trustedkeys.kbx", "trustedkeys.gpg", "pubring.kbx"})
        CHECK(k::gnupg_dir_admit(name) == A::read);
    for (const char* name : {"secring.gpg", "private-keys-v1.d", "random_seed", "trustdb.gpg", "pubring.gpg~"})
        CHECK(k::gnupg_dir_admit(name) == A::skip);

    // through the real source: a host private key, authorized_keys and sshd_config never reach the reader
    FakeTree tree;
    const std::string pub = key_line_of("ed25519") + "\n";
    tree.files["/etc/ssh/ssh_host_ed25519_key.pub"] = pub;
    tree.files["/etc/ssh/ssh_known_hosts"] = "h.example.org " + pub;
    tree.files["/etc/ssh/ssh_host_ed25519_key"] = "x";
    tree.files["/etc/ssh/authorized_keys"] = pub;
    tree.files["/etc/ssh/sshd_config"] = "PermitRootLogin no\n";
    const Walked w = walk_all(k::key_dir_source("linux:ssh:/etc/ssh", "machine", "/etc/ssh", 1, k::ssh_machine_dir_admit, true, tree.leg()).read);
    CHECK(w.items.size() == 2);
    CHECK(tree.reads.size() == 2);
    for (const auto& i : w.items) {
        CHECK(i.occ.user.empty());
        CHECK(i.occ.source_kind == "machine");
    }
    // the host public key says its private key is present, from the listing alone
    const auto host = std::ranges::find_if(w.items, [](const cd::Item& i) { return i.occ.store_or_path.ends_with(".pub"); });
    REQUIRE(host != w.items.end());
    CHECK(prop_values(*host, "key.association") == std::vector<std::string>{"present"});
    CHECK_FALSE(tree.reads.contains("/etc/ssh/ssh_host_ed25519_key"));

    FakeTree keyrings;
    keyrings.files["/etc/apt/trusted.gpg.d/a.gpg"] = text_of(sfx::kAlice.binary);
    keyrings.files["/etc/apt/keyrings/b.asc"] = std::string(sfx::kBob.armored);
    keyrings.files["/etc/apt/sources.list"] = "deb http://example.org stable main\n";
    keyrings.files["/etc/apt/secring.gpg"] = text_of(sfx::kAlice.binary);
    const Walked kr = walk_all(k::key_dir_source("linux:openpgp:/etc/apt", "trust", "/etc/apt", 1, k::keyring_dir_admit, false, keyrings.leg()).read);
    CHECK(kr.items.size() == 2);
    CHECK(keyrings.reads.size() == 2);
    for (const auto& i : kr.items) {
        CHECK(i.kind == sc::Kind::openpgp);
        CHECK(i.occ.source_kind == "trust");
    }
}

TEST_CASE("discover key directories: no leg (an unreadable mount table, a failed ProgramData lookup) is one failing source that reads nothing",
          "[certificates_scan][ssh][openpgp][roots][discover_failure]") {
    namespace k = yuzu::certificates_ssh_openpgp;
    const std::string pub = key_line_of("ed25519") + "\n";
    struct Row {
        const char* id;
        const char* kind;
        const char* root;
        std::function<cd::Admit(const std::string&)> admit;
        bool ssh;
    };
    const Row rows[] = {
        {"linux:ssh:/etc/ssh", "machine", "/etc/ssh", k::ssh_machine_dir_admit, true},
        {"linux:openpgp:/etc/apt", "trust", "/etc/apt", k::keyring_dir_admit, false},
        {"mac:ssh:/private/etc/ssh", "machine", "/private/etc/ssh", k::ssh_machine_dir_admit, true},
        {"win:ssh", "machine", "", k::ssh_machine_dir_admit, true},
    };
    for (const Row& r : rows) {
        CAPTURE(r.id);
        // no leg: the source keeps its id and kind and answers `inaccessible` with `read_failed`, never an empty success
        const cd::Source failing = k::key_source(r.id, r.kind, r.root, k::kKeyDirDepth, r.admit, r.ssh, std::nullopt);
        CHECK(failing.id == r.id);
        CHECK(failing.kind == r.kind);
        const cd::Chunk c = failing.read("", 256, 1u << 20);
        CHECK_FALSE(c.ok);
        CHECK(c.failure.state == cd::CoverageState::inaccessible);
        CHECK(c.failure.reason.view() == "read_failed");
        CHECK(c.items.empty());
        CHECK(c.gaps.empty());
        // the same arguments with a leg are the reader of the directory: the files are read and rows come out
        FakeTree tree;
        tree.files[std::string(r.root) + "/ssh_known_hosts"] = "h.example.org " + pub;
        tree.files[std::string(r.root) + "/a.gpg"] = text_of(sfx::kAlice.binary);
        const cd::Source live = k::key_source(r.id, r.kind, r.root, k::kKeyDirDepth, r.admit, r.ssh, tree.leg());
        CHECK(live.id == r.id);
        CHECK(live.kind == r.kind);
        if (std::string_view(r.root).empty())
            continue; // the failing lookup has no root to read
        const Walked w = walk_all(live.read);
        CHECK(w.items.size() == 1);
        CHECK(tree.reads.size() == 1);
    }
}

TEST_CASE("key directories: a key file that is a link or a special file is a gap naming it, unless a key directory of the plan reads it",
          "[certificates_scan][ssh][openpgp][roots]") {
    namespace k = yuzu::certificates_ssh_openpgp;
    const std::string pub = key_line_of("ed25519") + "\n";
    FakeTree tree;
    tree.files["/etc/ssh/ssh_host_ed25519_key.pub"] = pub;       // a plain key file: read
    tree.files["/etc/ssh/ssh_host_rsa_key.pub"] = "x";           // a link out of every key directory
    tree.files["/etc/ssh/ssh_host_ecdsa_key.pub"] = "x";         // a link to a sibling key file
    tree.files["/etc/ssh/sshd_config"] = "x";                    // a link, but not a key name
    tree.links = {"/etc/ssh/ssh_host_rsa_key.pub", "/etc/ssh/ssh_host_ecdsa_key.pub", "/etc/ssh/sshd_config"};
    cd::FileLeg leg = tree.leg();
    const auto listed = leg.fs.list;
    leg.fs.list = [listed](const std::string& dir, std::size_t max) { // two special entries: a key name and another
        cd::fsw::ListResult r = listed(dir, max);
        r.entries.push_back({"ssh_known_hosts", cd::fsw::DirEntry::Type::other});
        r.entries.push_back({"moduli", cd::fsw::DirEntry::Type::other});
        std::ranges::sort(r.entries, {}, &cd::fsw::DirEntry::name);
        return r;
    };
    const std::map<std::string, std::string> text = {{"ssh_host_rsa_key.pub", "/nix/store/h-rsa.pub"},
                                                     {"ssh_host_ecdsa_key.pub", "ssh_host_ed25519_key.pub"},
                                                     {"sshd_config", "/nix/store/h-sshd_config"}};
    leg.fs.read_link = [&text](const std::string&, const std::string& name) { return text.at(name); };

    const auto roots = std::make_shared<std::vector<cd::ReadRoot>>(); // the key directory adds itself when it is built
    const auto gaps_of = [&](const cd::Source& source) {
        const Walked w = walk_all(source.read);
        CHECK(w.items.size() == 1); // only the plain key file is read: a gap is never a row
        std::set<std::string> at;
        for (const cd::SourceStatus& g : w.gaps) {
            CHECK(g.state == cd::CoverageState::partial);
            CHECK(g.reason.view() == "link_not_followed");
            at.insert(g.at);
        }
        CHECK(at.size() == w.gaps.size());
        return at;
    };
    // the link out of the directory and the special key name are named by their own paths; the sibling link, the link whose
    // name is no key name and the special entry that is no key name are not
    CHECK(gaps_of(k::key_dir_source("linux:ssh:/etc/ssh", "machine", "/etc/ssh", 1, k::ssh_machine_dir_admit, true, leg, roots)) ==
          std::set<std::string>{"/etc/ssh/ssh_host_rsa_key.pub", "/etc/ssh/ssh_known_hosts"});
    // no key directory named: the sibling link is a gap too
    CHECK(gaps_of(k::key_dir_source("linux:ssh:/etc/ssh", "machine", "/etc/ssh", 1, k::ssh_machine_dir_admit, true, leg)) ==
          std::set<std::string>{"/etc/ssh/ssh_host_ecdsa_key.pub", "/etc/ssh/ssh_host_rsa_key.pub", "/etc/ssh/ssh_known_hosts"});
    // a leg that answers no link text reads every admitted link as unread
    leg.fs.read_link = {};
    CHECK(gaps_of(k::key_dir_source("linux:ssh:/etc/ssh", "machine", "/etc/ssh", 1, k::ssh_machine_dir_admit, true, leg, roots)) ==
          std::set<std::string>{"/etc/ssh/ssh_host_ecdsa_key.pub", "/etc/ssh/ssh_host_rsa_key.pub", "/etc/ssh/ssh_known_hosts"});

    // a dedicated scan root (an `admit` rule) carries the same rule, and a general one does not
    scan::ScanRoot dedicated{"/home/alice/.ssh", 1};
    dedicated.admit = k::ssh_machine_dir_admit;
    CHECK(scan::scan_file_root(dedicated, leg, nullptr, nullptr, roots).judge_key_names);
    CHECK(scan::scan_file_root(dedicated, leg, nullptr, nullptr, roots).read_roots == roots);
    CHECK_FALSE(scan::scan_file_root(scan::ScanRoot{"/etc/ssl/certs", 1}, leg, nullptr, nullptr, roots).judge_key_names);
}

TEST_CASE("scan links: a link out of a general root is read only where a root reads the file it names",
          "[certificates_scan][roots]") {
    FakeTree tree;
    for (const char* name : {"to_key.pem", "to_notes.pem", "to_sibling.pem", "to_deep.pem"}) {
        tree.files[std::string("/home/alice/docs/") + name] = "x";
        tree.links.insert(std::string("/home/alice/docs/") + name);
    }
    const std::map<std::string, std::string> text = {
        {"to_key.pem", "/home/alice/.ssh/id_ed25519.pub"},   // a name the dedicated key root reads
        {"to_notes.pem", "/home/alice/.ssh/notes.txt"},      // a name that root skips
        {"to_sibling.pem", "/home/alice/more/a.pem"},        // a file a sibling root reads
        {"to_deep.pem", "/home/alice/more/x/y/a.pem"}};      // one level past the depth that sibling walks
    cd::FileLeg leg = tree.leg();
    leg.fs.read_link = [&text](const std::string&, const std::string& name) { return text.at(name); };
    const auto roots = std::make_shared<std::vector<cd::ReadRoot>>();
    // every root is built before any is read: the list is whole by then
    const cd::Source key = scan::scan_source(kSshRoot, leg, nullptr, kAliceAccounts, roots);
    const cd::Source more = scan::scan_source({"/home/alice/more", 1}, leg, nullptr, kAliceAccounts, roots);
    const cd::Source docs = scan::scan_source({"/home/alice/docs", 2}, leg, nullptr, kAliceAccounts, roots);
    CHECK(roots->size() == 3);
    std::set<std::string> at;
    for (const cd::SourceStatus& g : walk_all(docs.read).gaps) {
        CHECK(g.state == cd::CoverageState::partial);
        CHECK(g.reason.view() == "link_not_followed");
        at.insert(g.at);
    }
    CHECK(at == std::set<std::string>{"/home/alice/docs/to_deep.pem", "/home/alice/docs/to_notes.pem"});
}

TEST_CASE("scan key directories: the owner and link rule is applied before a sniff reads its hit and before a whole read",
          "[certificates_scan][owner]") {
    // a root with an owner AND a sniffed name: the refusal comes after the sniff read and before sniff_hit sees the bytes
    FakeTree tree;
    tree.files["/home/alice/.ssh/x.dat"] = key_line_of("ed25519") + "\n";
    tree.owners["/home/alice/.ssh/x.dat"] = kBobUid; // neither root's nor the account's own
    tree.link_counts["/home/alice/.ssh/x.dat"] = 1;
    std::size_t hits_asked = 0;
    cd::FileRoot fr;
    fr.id = "test:sniffed-owner";
    fr.kind = "file";
    fr.root = "/home/alice/.ssh";
    fr.store_id = fr.root;
    fr.parse = [](const std::string& name, std::string_view bytes, yuzu::shared::cert::Budget&) { return scan::parse_scan_file(name, bytes); };
    fr.admit = [](const std::string&) { return cd::Admit::sniff; };
    fr.sniff_hit = [&hits_asked](std::string_view bytes) {
        ++hits_asked;
        return scan::sniff_hit(bytes);
    };
    fr.owner = 1000;
    const Walked refused = walk_all(cd::file_reader(fr, tree.leg()));
    CHECK(refused.items.empty());
    CHECK(has_gap(refused, "partial", "owner_or_link_refused"));
    CHECK(hits_asked == 0);
    CHECK(tree.reads["/home/alice/.ssh/x.dat"] == 1); // the sniff only: never read whole
    // the account's own file, one link: the sniff hits and the file is read whole and parsed
    tree.owners["/home/alice/.ssh/x.dat"] = 1000;
    const Walked accepted = walk_all(cd::file_reader(fr, tree.leg()));
    CHECK(accepted.items.size() == 1);
    CHECK(hits_asked == 1);
}
TEST_CASE("scan rotation: with one password for both slices the second resumes without a restart and nothing repeats",
          "[certificates_scan][rotation]") {
    const Rotation r = rotate(op::kPassword, op::kPassword);
    CHECK(object_ids_of(r.first) == std::vector<std::string>{id_of(kRotE1), id_of(kRotE2)});
    CHECK(object_ids_of(r.second) == std::vector<std::string>{id_of(kRotP1), id_of(kRotP2)}); // E2 continues, no second occ row
    CHECK(r.second.trailer.starts_with("discover|ok|"));
}

TEST_CASE("scan rotation: a password that stops opening the file restarts it, so no readable certificate is left out",
          "[certificates_scan][rotation]") {
    const Rotation r = rotate(op::kPassword, op::kWrongPassword);
    REQUIRE(object_ids_of(r.first) == std::vector<std::string>{id_of(kRotE1), id_of(kRotE2)});
    // slice 2 gets two objects (the plain safes) where the delivered block came from four: from the start, P1 included
    CHECK(object_ids_of(r.second) == std::vector<std::string>{id_of(kRotP1), id_of(kRotP2)});
    CHECK(has_coverage(coverage_of(r.second), "partial", "keystore_locked"));
}

TEST_CASE("scan rotation: a password that starts opening the file restarts it, so no certificate is left out",
          "[certificates_scan][rotation]") {
    const Rotation r = rotate(op::kWrongPassword, op::kPassword);
    REQUIRE(object_ids_of(r.first) == std::vector<std::string>{id_of(kRotP1), id_of(kRotP2)});
    CHECK(has_coverage(coverage_of(r.first), "partial", "keystore_locked"));
    // slice 2 gets four objects where the delivered block came from two: from the start, E1 and E2 included
    CHECK(object_ids_of(r.second) ==
          std::vector<std::string>{id_of(kRotE1), id_of(kRotE2), id_of(kRotP1), id_of(kRotP2)});
}

TEST_CASE("scan rotation: a position carries a stamp and a count together, or neither", "[certificates_scan][rotation]") {
    cd::detail::FilePos part;
    part.skip = 1;
    part.stamp = yuzu::shared::fs_read::FileStamp{1, 2, 3, 4, 5, 6, 7};
    part.count = 4;
    const std::string whole = cd::detail::encode_file_pos(part);
    const auto back = cd::detail::decode_file_pos(whole);
    REQUIRE(back.has_value());
    CHECK(back->count == 4);
    CHECK(back->skip == 1);
    CHECK(back->stamp == part.stamp);
    const std::string token = whole.substr(0, whole.find('|'));
    const std::string stamp = cd::detail::stamp_text(*part.stamp);
    const std::string tail = "|0||0|0"; // passed, guard, passes, piece: none
    // the fields: token, skip, stamp, count, tries, passed, guard, passes, piece
    CHECK(whole == token + "|1|" + stamp + "|4|0" + tail);
    CHECK(cd::detail::decode_file_pos(token + "|1|" + stamp + "|4|0" + tail).has_value()); // the control: the spelling is right
    CHECK_FALSE(cd::detail::decode_file_pos(token + "|1|" + stamp + "||0" + tail).has_value());  // a stamp and no count
    CHECK_FALSE(cd::detail::decode_file_pos(token + "|1||4|0" + tail).has_value());              // a count and no stamp
    CHECK_FALSE(cd::detail::decode_file_pos(token + "|1|" + stamp + "|x|0" + tail).has_value()); // a count that is no number
    CHECK_FALSE(cd::detail::decode_file_pos(token + "|1|" + stamp + "|-1|0" + tail).has_value());
    CHECK_FALSE(cd::detail::decode_file_pos(token + "|1|" + stamp + "|4").has_value());          // no tries, passed, guard, passes or piece
    CHECK_FALSE(cd::detail::decode_file_pos(token + "|1|" + stamp + "|4|0|0|").has_value());     // no passes or piece field
    CHECK_FALSE(cd::detail::decode_file_pos(token + "|1|" + stamp + "|4|0|0||0").has_value());   // no piece field
}

TEST_CASE("scan rotation: a stamp's device, id and size read as unsigned 64-bit values and its times as signed",
          "[certificates_scan][rotation]") {
    constexpr std::uint64_t kAboveSigned = std::uint64_t{1} << 63; // INT64_MAX + 1
    constexpr std::uint64_t kMax = ~std::uint64_t{0};
    for (const std::uint64_t big : {kAboveSigned, kMax}) {
        cd::detail::FilePos part;
        part.skip = 1;
        part.stamp = yuzu::shared::fs_read::FileStamp{big, big, big, -4, 5, -6, 7};
        part.count = 2;
        const auto back = cd::detail::decode_file_pos(cd::detail::encode_file_pos(part));
        REQUIRE(back.has_value());
        REQUIRE(back->stamp.has_value());
        CHECK(back->stamp->dev == big);
        CHECK(back->stamp->id == big);
        CHECK(back->stamp->size == big);
        CHECK(*back->stamp == *part.stamp);
    }
    const auto parse = [](const std::string& stamp) { return cd::detail::parse_stamp(stamp); };
    CHECK(parse("1:2:3:4:5:6:7").has_value()); // the control: the spelling is right
    CHECK_FALSE(parse("-1:2:3:4:5:6:7").has_value());                        // a negative device
    CHECK_FALSE(parse("1:-2:3:4:5:6:7").has_value());                        // a negative id
    CHECK_FALSE(parse("1:2:-3:4:5:6:7").has_value());                        // a negative size
    CHECK_FALSE(parse("18446744073709551616:2:3:4:5:6:7").has_value());      // UINT64_MAX + 1
    CHECK_FALSE(parse("1:2:3:9223372036854775808:5:6:7").has_value());       // a time above INT64_MAX
}

// ---- the reference a scan names ----

TEST_CASE("scan secret_ref: apply_secret_ref hands the readers the delivered pointer and binds the reference name into the query",
          "[certificates_scan][secret_ref]") {
    const auto fresh = [] { return request_with({}, cd::kScanSourceKinds); };
    const std::array<unsigned char, 16> unbound = fresh().query_hash;
    const char* const delivered = "delivered-value";
    // no reference: nothing changes and the readers get no password
    cd::Request none = fresh();
    CHECK(scan::apply_secret_ref(none, "", delivered) == nullptr);
    CHECK(none.query_hash == unbound);
    CHECK(none.error.empty());
    // a reference with a delivered secret: the pointer itself comes back, and the query is another query
    cd::Request a = fresh();
    CHECK(scan::apply_secret_ref(a, "ref_a", delivered) == delivered);
    CHECK(a.error.empty());
    CHECK(a.query_hash != unbound);
    cd::Request b = fresh();
    CHECK(scan::apply_secret_ref(b, "ref_b", delivered) == delivered);
    CHECK(b.query_hash != a.query_hash); // two references, two queries
    // nothing delivered (null or empty): no password and the request is refused before any read
    for (const char* nothing : {static_cast<const char*>(nullptr), ""}) {
        cd::Request r = fresh();
        CHECK(scan::apply_secret_ref(r, "ref_a", nothing) == nullptr);
        CHECK(r.error == "secret_not_delivered");
        CHECK(r.query_hash == a.query_hash); // the same binding as a delivered one: only the error differs
    }
    // a refusal the request already carries is kept
    cd::Request bad = request_with({{"source_kinds", "nonsense"}}, cd::kScanSourceKinds);
    REQUIRE_FALSE(bad.error.empty());
    const std::string carried = bad.error;
    CHECK(scan::apply_secret_ref(bad, "ref_a", nullptr) == nullptr);
    CHECK(bad.error == carried);
}

TEST_CASE("scan secret_ref: a cursor issued under one reference is refused under another and under none, and accepted under the same",
          "[certificates_scan][secret_ref]") {
    FakeTree tree;
    for (int i = 0; i < 40; ++i)
        tree.files["/r/d" + std::to_string(100 + i) + ".pem"] = pem_of(raw_of(corpus::kRsaLeafHex));
    const auto slice = [&](const std::string& reference, const std::string& cursor) {
        cd::Request req = request_with(cursor.empty() ? std::map<std::string, std::string>{}
                                                      : std::map<std::string, std::string>{{"cursor", cursor}},
                                       cd::kScanSourceKinds);
        const char* password = scan::apply_secret_ref(req, reference, "a-secret");
        std::vector<cd::Source> plan;
        plan.push_back(scan::scan_source({"/r", 2}, tree.leg(), password, accounts_for({})));
        return run_slice_rows(std::move(plan), req, 24u << 10, 8u << 10);
    };
    const Slice first = slice("ref_a", {});
    const std::string cursor = cursor_of(first);
    REQUIRE_FALSE(cursor.empty());
    CHECK(slice("ref_a", cursor).trailer.starts_with("discover|ok|")); // the control: the same reference continues
    for (const char* other : {"ref_b", ""}) {
        const Slice refused = slice(other, cursor);
        CHECK(refused.exit_code == 1);
        CHECK(refused.trailer.starts_with("discover|invalid|bad_cursor|"));
    }
}

TEST_CASE("scan plan: the delivered password reaches a machine root of the plan of every OS",
          "[certificates_scan][passwords][plan]") {
    // the shells return inputs only and scan_plan hands the password on: a plan that dropped it reads the keystore locked
    const std::string sealed = op::build_p12(op::kPassword, 2048, {{kOpLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    const auto run = [&](scan::ScanInputs in, const std::string& file, const char* password) {
        FakeTree tree;
        tree.files[file] = sealed;
        in.make_leg = [&tree](std::vector<std::string>) { return tree.leg(); };
        return run_slice_rows(scan::scan_plan(in, password), request_with({}, cd::kScanSourceKinds));
    };
    scan::ScanInputs linux_in;
    linux_in.os = scan::fsr::Os::linux_os;
    linux_in.network_mounts = std::vector<std::string>{};
    linux_in.passwd = "root:x:0:0:root:/root:/bin/sh\n";
    scan::ScanInputs macos_in;
    macos_in.os = scan::fsr::Os::macos;
    macos_in.network_mounts = std::vector<std::string>{};
    scan::ScanInputs windows_in;
    windows_in.os = scan::fsr::Os::windows;
    windows_in.program_data = "C:/ProgramData";
    windows_in.program_files = "C:/Program Files";
    windows_in.program_files_x86 = "C:/Program Files (x86)";
    windows_in.system_drive = "C:";
    windows_in.windows = scan::WindowsFacts{{{'C', scan::DriveClass::fixed, "vol-c"}}, {}}; // a whole, empty ProfileList
    for (const auto& [name, in, file] : {std::tuple<const char*, scan::ScanInputs, std::string>{"linux", linux_in, "/opt/app/k.p12"},
                                         {"macos", macos_in, "/opt/app/k.p12"},
                                         {"windows", windows_in, "C:/ProgramData/k.p12"}}) {
        INFO(name);
        const Slice with = run(in, file, op::kPassword);
        CHECK(any_row_has(with, "operator_password"));
        const Slice without = run(in, file, nullptr);
        CHECK_FALSE(any_row_has(without, "operator_password"));
        CHECK(has_coverage(coverage_of(without), "partial", "keystore_locked"));
    }
}

TEST_CASE("scan plan: a passwd with a line that cannot be read withholds the password and says so on scan:users",
          "[certificates_scan][passwords][plan][users]") {
    const std::string sealed = op::build_p12(op::kPassword, 2048, {{kOpLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    const std::string whole = "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n";
    const std::string partly = "root:x:0:0:root:/root:/bin/sh\nshort:line\nalice:x:1000:1000::/home/alice:/bin/sh\n";
    for (const bool read_whole : {true, false}) {
        INFO((read_whole ? "a passwd read whole" : "a passwd with a short line"));
        FakeTree tree;
        tree.files["/opt/app/k.p12"] = sealed;
        const auto make_leg = [&tree](std::vector<std::string>) { return tree.leg(); };
        std::vector<cd::Source> plan = scan::linux_scan_plan(std::vector<std::string>{}, read_whole ? whole : partly, make_leg, op::kPassword);
        CHECK(std::ranges::count_if(plan, [](const cd::Source& src) { return src.id == "scan:users"; }) == (read_whole ? 0 : 1));
        const Slice slice = run_slice_rows(std::move(plan), request_with({}, cd::kScanSourceKinds));
        CHECK(any_row_has(slice, "operator_password") == read_whole); // the password reaches no directory of a list that is not whole
        CHECK(has_coverage(coverage_of(slice), "partial", "keystore_locked") == !read_whole);
        CHECK(has_coverage(coverage_of(slice), "partial", "walk_budget") == !read_whole); // the one scan:users row
    }
}

#if !defined(_WIN32)
namespace {
// The strict mount read the Linux shell makes (read_strict_network_mounts), over a table served in one read.
[[nodiscard]] std::optional<std::vector<std::string>> strict_mounts_of(std::string table) {
    return yuzu::shared::fs_walk::read_strict_network_mounts_stream(
        [table = std::move(table), pos = std::size_t{0}](char* buf, std::size_t len) mutable -> ssize_t {
            const std::size_t n = std::min(len, table.size() - pos);
            std::memcpy(buf, table.data() + pos, n);
            pos += n;
            return static_cast<ssize_t>(n);
        });
}
} // namespace
#endif

TEST_CASE("scan plan: a mount table that cannot be read fails every root and both container stores",
          "[certificates_scan][roots][mount_table]") {
    // ADR-3010 D10a. The Linux plan is built from the two tables its shell read, so the rule runs here with no /proc.
    const std::string passwd = "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n";
    const std::vector<std::string> nfs_mounts{"/mnt/nfs"};
    std::vector<std::vector<std::string>> mounts_seen;
    const auto make_leg = [&](std::vector<std::string> mounts) {
        mounts_seen.push_back(std::move(mounts));
        return cd::FileLeg{};
    };

    std::vector<std::string> expected;
    for (const scan::ScanRoot& r : scan::linux_roots(scan::local_user_homes(passwd).users))
        expected.push_back("scan:" + r.path);
    for (const scan::LayerStore& s : scan::kLayerStores)
        expected.emplace_back(s.id);
    REQUIRE(expected.size() > scan::kLayerStores.size());
    // every source of a plan that refuses its table: its read fails, inaccessible with read_failed; the ids it gives
    const auto refused_ids = [](const std::vector<cd::Source>& plan) {
        std::vector<std::string> ids;
        for (const cd::Source& s : plan) {
            ids.push_back(s.id);
            const cd::Chunk c = s.read("", 256, 1u << 20);
            CHECK_FALSE(c.ok);
            CHECK(c.failure.state == cd::CoverageState::inaccessible);
            CHECK(c.failure.reason.view() == "read_failed");
        }
        return ids;
    };

    SECTION("a table that was read gives the plan, and its network mounts reach the leg") {
        const auto plan = scan::linux_scan_plan(nfs_mounts, passwd, make_leg, nullptr);
        std::vector<std::string> ids;
        for (const cd::Source& s : plan)
            ids.push_back(s.id);
        CHECK(ids == expected);
        REQUIRE(mounts_seen.size() == 1);
        CHECK(mounts_seen[0] == std::vector<std::string>{"/mnt/nfs"});
    }

    SECTION("a table that was not read: every root and both stores answer inaccessible, read_failed") {
        const auto plan = scan::linux_scan_plan(std::nullopt, passwd, make_leg, nullptr);
        CHECK(refused_ids(plan) == expected); // the same ids as a good plan: a cursor names the plan
        REQUIRE(mounts_seen.size() == 1);
        CHECK(mounts_seen[0].empty()); // never read as "no network mounts" by a leg that is then used
    }

    SECTION("an unreadable passwd is one failed users source after a good table's sources") {
        const auto plan = scan::linux_scan_plan(nfs_mounts, std::nullopt, make_leg, nullptr);
        REQUIRE_FALSE(plan.empty());
        CHECK(plan.back().id == "scan:users");
        const cd::Chunk c = plan.back().read("", 256, 1u << 20);
        CHECK_FALSE(c.ok);
        CHECK(c.failure.reason.view() == "read_failed");
    }

#if !defined(_WIN32)
    SECTION("a table served through the strict reader: a row that does not parse refuses every source, the rest of it "
            "hands the leg its network mounts") {
        const std::string table = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
                                  "36 22 0:30 / /mnt/nfs rw - nfs4 srv:/x rw\n"
                                  "40 22 0:35 / /mnt/fuse rw - fuse.unknownfs unknown rw\n"
                                  "41 22 0:36 / /var/lib/overlay rw - overlay overlay rw,lowerdir=/mnt/nfs/lower,upperdir=/var/u,"
                                  "workdir=/var/w\n";
        const auto refused = scan::linux_scan_plan(strict_mounts_of(table + "no separator here\n"), passwd, make_leg, nullptr);
        CHECK(refused_ids(refused) == expected);
        const auto read = scan::linux_scan_plan(strict_mounts_of(table), passwd, make_leg, nullptr);
        REQUIRE(read.size() == expected.size());
        REQUIRE(mounts_seen.size() == 2);
        CHECK(mounts_seen[0].empty()); // never read as "no network mounts" by a leg that is then used
        CHECK(mounts_seen[1] == std::vector<std::string>{"/mnt/nfs", "/mnt/fuse", "/var/lib/overlay"});
    }
#endif
}

#if !defined(_WIN32)
TEST_CASE("scan passwd: a read that never answers is one users row with its cause, and the file is whole or not at all",
          "[certificates_scan][roots][unanswered]") {
    const std::string passwd = "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n";
    const auto now = [] { return std::chrono::steady_clock::now(); };
    const std::vector<std::string> mounts;
    const auto make_leg = [](std::vector<std::string>) { return cd::FileLeg{}; };

    SECTION("a file that answers is read whole") {
        FakeTree tree;
        tree.files["/etc/passwd"] = passwd;
        const cd::SmallFileRead read = cd::read_small_file("/etc/passwd", 4096, tree.leg().read_chunk, now, {});
        REQUIRE(read.text.has_value());
        CHECK(*read.text == passwd);
        CHECK(read.cause.empty());
    }

    SECTION("a stop that is up cuts the read: no text, the action's deadline as the cause, and no chunk call") {
        FakeTree tree;
        tree.files["/etc/passwd"] = passwd;
        const cd::SmallFileRead cut = cd::read_small_file("/etc/passwd", 4096, tree.leg().read_chunk, now, [] { return true; });
        CHECK_FALSE(cut.text.has_value());
        CHECK(cut.cause == "deadline_exceeded");
        CHECK(tree.reads.empty());
        // the control: a stop that stays down reads the file whole
        const cd::SmallFileRead read = cd::read_small_file("/etc/passwd", 4096, tree.leg().read_chunk, now, [] { return false; });
        REQUIRE(read.text.has_value());
        CHECK(*read.text == passwd);
    }

    SECTION("a file at the cap is whole, one byte more is no text") {
        FakeTree tree;
        tree.files["/etc/passwd"] = std::string(64, 'a');
        CHECK(cd::read_small_file("/etc/passwd", 64, tree.leg().read_chunk, now, {}).text.has_value());
        tree.files["/etc/passwd"] = std::string(65, 'a');
        const cd::SmallFileRead over = cd::read_small_file("/etc/passwd", 64, tree.leg().read_chunk, now, {});
        CHECK_FALSE(over.text.has_value());
        CHECK(over.cause.empty());
    }

    SECTION("a file that is absent or refused is no text and no cause") {
        FakeTree tree;
        CHECK_FALSE(cd::read_small_file("/etc/passwd", 4096, tree.leg().read_chunk, now, {}).text.has_value());
        tree.files["/etc/passwd"] = passwd;
        tree.deny.insert("/etc/passwd");
        const cd::SmallFileRead refused = cd::read_small_file("/etc/passwd", 4096, tree.leg().read_chunk, now, {});
        CHECK_FALSE(refused.text.has_value());
        CHECK(refused.cause.empty());
    }

    SECTION("a reader that never answers: the cause reaches the users row, and the plan reads nothing else of it") {
        for (const std::string_view cause : {"deadline_exceeded", "call_in_progress", "abandoned_call_pending"}) {
            FakeTree tree;
            tree.files["/etc/passwd"] = passwd;
            tree.unanswered["/etc/passwd"] = cause;
            const cd::SmallFileRead read = cd::read_small_file("/etc/passwd", 4096, tree.leg().read_chunk, now, {});
            CHECK_FALSE(read.text.has_value());
            CHECK(read.cause == cause);
            CHECK(tree.unanswered_calls == 1);

            scan::ScanInputs in;
            in.os = scan::fsr::Os::linux_os;
            in.network_mounts = mounts;
            in.passwd = read.text;
            in.passwd_cause = read.cause;
            in.make_leg = make_leg;
            const auto plan = scan::scan_plan(in, nullptr);
            REQUIRE_FALSE(plan.empty());
            CHECK(plan.back().id == "scan:users");
            const cd::Chunk row = plan.back().read("", 256, 1u << 20);
            CHECK_FALSE(row.ok);
            CHECK(row.failure.state == cd::CoverageState::inaccessible);
            CHECK(row.failure.reason.view() == cause);
            CHECK(plan.back().unanswered == cause); // a resumed scan answers busy with it
        }
    }

    SECTION("a cause the coverage table does not carry reads as read_failed") {
        for (const std::string_view cause : {std::string_view{}, std::string_view{"no_such_reason"}}) {
            const auto plan = scan::linux_scan_plan(mounts, std::nullopt, make_leg, nullptr, cause);
            REQUIRE_FALSE(plan.empty());
            CHECK(plan.back().id == "scan:users");
            const cd::Chunk row = plan.back().read("", 256, 1u << 20);
            CHECK(row.failure.state == cd::CoverageState::inaccessible);
            CHECK(row.failure.reason.view() == "read_failed");
            CHECK(plan.back().unanswered.empty()); // a read that answered with a failure is not an unanswered one
        }
    }
}
#endif

// ---- the relatives of the certificate: a revocation list, a request, an attribute certificate, an OCSP response, a
// trust list, a timestamp token and a card verifiable certificate, read from the files that hold them ----

namespace {

/// A card verifiable certificate (BSI TR-03110): 0x7F21 { 0x7F4E { profile, authority, key, holder, role, effective,
/// expiry }, signature }, the default object of test_cert_cvc.cpp (also the one of test_certificates_relatives.cpp).
const std::string kCvcHex =
    "7f2181e77f4e81a05f290100420f4445544553544356434130303030317f494f060a04007f00070202020203864104040404040404040404"
    "040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404045f"
    "200f4445544553545445524d30303030317f4c12060904007f000703010202530500000000035f25060205000100015f2406030500010001"
    "5f37405a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
    "5a5a5a5a5a5a5a5a5a5a5a";

std::string str_of(const std::vector<unsigned char>& b) {
    return std::string(b.begin(), b.end());
}

std::string pem_labelled(const std::string& label, const std::string& der) {
    const std::string b64 = yuzu::shared::base64_encode(der);
    std::string out = "-----BEGIN " + label + "-----\n";
    for (std::size_t i = 0; i < b64.size(); i += 64)
        out += b64.substr(i, 64) + "\n";
    return out + "-----END " + label + "-----\n";
}

/// One object of each relative kind: the name its file is found under, the container.format the scan names, and one
/// field every object of the kind has.
struct RelativeFile {
    sc::Kind kind;
    const char* file;
    const char* format;
    const char* key;
    std::string bytes;
};

std::vector<RelativeFile> relative_files() {
    return {
        {sc::Kind::crl, "a.crl", "der", "crl.entries", str_of(rv::from_hex(rv::kCrlHex))},
        {sc::Kind::csr, "b.csr", "der", "csr.version", str_of(rq::from_hex(rq::kRealCsrHex))},
        // an attribute certificate has no extension of its own: it is a .der file, or a PEM block
        {sc::Kind::attr_cert, "c.der", "der", "ac.serial", str_of(rq::attr_cert())},
        {sc::Kind::ocsp_response, "d.ocsp", "der", "ocsp.responses", str_of(rv::from_hex(rv::kOcspHex))},
        // a trust list and a timestamp token are SignedData: the PKCS#7 reader frames them, so their format is pkcs7
        {sc::Kind::ctl, "e.stl", "pkcs7", "ctl.entries", str_of(sg::ctl_token())},
        {sc::Kind::timestamp_token, "f.tsr", "pkcs7", "tst.serial", str_of(sg::tst_token())},
        {sc::Kind::cvc, "g.cvc", "der", "cvc.profile", str_of(rq::from_hex(kCvcHex))},
    };
}

/// A SignedData of `econtent_type` that carries the certificate `cert` (a trust list or a timestamp token with its signer's
/// certificate), written as sg::signed_data writes one.
std::string signed_with_certificate(std::string_view econtent_type, const sg::Bytes& econtent, const std::string& cert) {
    const sg::Bytes encap = sg::sequence(sg::cat({sg::oid(econtent_type), sg::tlv(0xA0, econtent)}));
    const sg::Bytes carried(cert.begin(), cert.end());
    const sg::Bytes sd = sg::sequence(sg::cat({sg::integer({3}), sg::tlv(0x31, sg::algorithm("2.16.840.1.101.3.4.2.1")), encap,
                                               sg::tlv(0xA0, carried), sg::tlv(0x31, sg::Bytes{})}));
    return str_of(sg::sequence(sg::cat({sg::oid("1.2.840.113549.1.7.2"), sg::tlv(0xA0, sd)})));
}

bool has_row(const Slice& s, const std::string& prefix) {
    return std::ranges::any_of(s.rows, [&](const std::string& r) { return r.starts_with(prefix); });
}

/// A `prop` row of the object `id` whose key is `key` and whose value is `value`.
bool has_prop_row(const Slice& s, const std::string& id, const std::string& key, const std::string& value) {
    return std::ranges::any_of(s.rows, [&](const std::string& r) {
        const auto c = split_columns(r);
        return c[0] == "prop" && c.size() > 5 && c[1] == id && c[3] == key && c[5] == value;
    });
}

std::string format_of(const cd::FileObject& o) {
    for (const auto& p : o.props)
        if (p.key == "container.format")
            return p.value;
    return {};
}

std::string bytes_of_object(const cd::FileObject& o) {
    return std::string(o.der.begin(), o.der.end());
}

} // namespace

TEST_CASE("scan relatives: one file of each kind is found by a scan root, with its kind, a decoded field, the file times and its bytes",
          "[certificates_scan][relatives]") {
    FakeTree tree;
    for (const RelativeFile& f : relative_files())
        tree.files[std::string("/r/") + f.file] = f.bytes;
    const Slice slice = run_slice_rows(one_root(tree), request_with({}, cd::kScanSourceKinds));
    REQUIRE(slice.exit_code == 0);
    CHECK(slice.trailer.starts_with("discover|ok|"));
    const auto coverage = coverage_of(slice);
    REQUIRE(coverage.size() == 1);
    CHECK(coverage[0].first == "complete"); // every file was accepted: no gap on the root
    for (const RelativeFile& f : relative_files()) {
        INFO(f.file);
        const std::string id = id_of(f.bytes);
        CHECK(has_row(slice, "cert|" + id + "|" + std::string(sc::kind_name(f.kind)) + "|ok|"));
        CHECK(has_row(slice, "field|" + id + "|" + f.key + "|"));
        CHECK(has_row(slice, "occ|" + id + "|"));
        CHECK(any_row_has(slice, std::string("|/r/") + f.file + "|"));
        CHECK(has_prop_row(slice, id, "container.format", f.format));
        // every kind but a request is delivered whole in its `bytes` rows; a request has none
        const std::string bytes_row =
            "bytes|" + id + "|0|" + std::to_string(f.bytes.size()) + "|" + yuzu::shared::base64_encode(f.bytes);
        CHECK(any_row_has(slice, bytes_row) == (f.kind != sc::Kind::csr));
    }
    // the file times of the occurrence, as for every file the scan reads
    CHECK(any_row_has(slice, "|file.modified|"));
    CHECK(any_row_has(slice, "|file.changed|"));
}

TEST_CASE("scan relatives: a request, bare or in a PEM block, has no bytes rows and its challenge password is in no row",
          "[certificates_scan][relatives][csr_bytes]") {
    const std::string csr = str_of(rq::from_hex(rq::kRealCsrHex));
    const std::string crl = str_of(rv::from_hex(rv::kCrlHex));
    REQUIRE(csr.find(rq::kChallengeSentinel) != std::string::npos); // the bytes do hold the password in clear
    FakeTree tree;
    tree.files["/r/a.csr"] = csr;
    tree.files["/r/b.pem"] = pem_labelled("CERTIFICATE REQUEST", csr);
    tree.files["/r/c.pem"] = pem_of(raw_of(corpus::kRsaLeafHex)) + pem_labelled("X509 CRL", crl) + pem_labelled("NEW CERTIFICATE REQUEST", csr);
    tree.files["/r/d.crl"] = crl; // the control: the same run writes a CRL's bytes
    const Slice slice = run_slice_rows(one_root(tree), request_with({}, cd::kScanSourceKinds));
    REQUIRE(slice.exit_code == 0);
    const std::string csr_id = id_of(csr);
    const std::string crl_id = id_of(crl);
    // the request is found three times (a bare file, a PEM block, a block beside a certificate) and written: a cert row of
    // kind csr and its decoded data points
    CHECK(std::ranges::count_if(slice.rows, [&](const std::string& r) { return r.starts_with("occ|" + csr_id + "|"); }) == 3);
    CHECK(has_row(slice, "cert|" + csr_id + "|csr|ok|"));
    CHECK(has_row(slice, "field|" + csr_id + "|csr.attributes|"));
    // no bytes row for it, and the password in no row in clear, as UTF-16BE, as hex or inside the base64 of the request
    CHECK_FALSE(has_row(slice, "bytes|" + csr_id + "|"));
    for (const std::string& form : password_forms(rq::kChallengeSentinel.c_str()))
        CHECK_FALSE(any_row_has(slice, form));
    CHECK_FALSE(any_row_has(slice, yuzu::shared::base64_encode(csr)));
    // the control: the CRL, found in a bare file and in a PEM block, is written with its bytes
    CHECK(has_row(slice, "cert|" + crl_id + "|crl|ok|"));
    CHECK(any_row_has(slice, "bytes|" + crl_id + "|0|" + std::to_string(crl.size()) + "|" + yuzu::shared::base64_encode(crl)));
}

TEST_CASE("scan relatives: the decoded body of a PEM relative block is wiped, at its original size, when its scan ends",
          "[certificates_scan][relatives][wipe]") {
    const std::string csr = str_of(rq::from_hex(rq::kRealCsrHex));
    REQUIRE(csr.find(rq::kChallengeSentinel) != std::string::npos); // the body holds the challenge password in clear
    // a request block and a block whose body is not base64 (it has no decoded body)
    const std::string text = pem_labelled("CERTIFICATE REQUEST", csr) + "-----BEGIN X509 CRL-----\n@@@@\n-----END X509 CRL-----\n";
    const yuzu::test::WipeProbe probe;
    const void* block = nullptr;
    std::size_t cap = 0;
    {
        const sc::PemScan scan = sc::scan_pem_relatives(text);
        REQUIRE(scan.blocks.size() == 2);
        REQUIRE(scan.blocks[0].der.has_value());
        REQUIRE_FALSE(scan.blocks[1].der.has_value());
        CHECK(*scan.blocks[0].der == std::string_view(csr)); // the control: until the scan ends, the body is there
        block = scan.blocks[0].der->data();
        cap = scan.blocks[0].der->capacity();
    }
    CHECK(yuzu::test::WipeProbe::wiped_once(block, cap));
    CHECK(yuzu::test::WipeProbe::every_record_zero()); // the base64 texts of both blocks, wiped inside the scan, included
}

TEST_CASE("scan relatives: a throw inside the scan leaves the decoded request body in a block that is wiped when the scan dies",
          "[certificates_scan][relatives][wipe]") {
    const std::string csr = str_of(rq::from_hex(rq::kRealCsrHex));
    REQUIRE(csr.find(rq::kChallengeSentinel) != std::string::npos); // the body holds the challenge password in clear
    const std::string text = pem_labelled("CERTIFICATE REQUEST", csr) + pem_labelled("X509 CRL", str_of(rv::from_hex(rv::kCrlHex)));
    const yuzu::test::WipeProbe probe;
    const void* block = nullptr;
    std::size_t cap = 0;
    {
        sc::PemScan scan;
        int calls = 0;
        // the relative-label rule of scan_pem_relatives, throwing on the second block: the request is decoded and held by the scan
        auto budget = sc::production_budget({});
        CHECK_THROWS_AS(sc::detail::scan_pem_labelled_into(
                            scan, text,
                            [&](std::string_view label) {
                                if (++calls == 2)
                                    throw std::bad_alloc();
                                return sc::relative_pem_kind(label).has_value();
                            },
                            budget),
                        std::bad_alloc);
        REQUIRE(scan.blocks.size() == 1);
        REQUIRE(scan.blocks[0].der.has_value());
        CHECK(scan.blocks[0].der->size() == csr.size());
        block = scan.blocks[0].der->data();
        cap = scan.blocks[0].der->capacity();
    }
    CHECK(yuzu::test::WipeProbe::wiped_once(block, cap));
}

TEST_CASE("scan relatives: a PEM file with a certificate, a CRL block and a request block gives three objects of three kinds; another label is only counted",
          "[certificates_scan][relatives][pem]") {
    const std::string leaf = raw_of(corpus::kRsaLeafHex);
    const std::string crl = str_of(rv::from_hex(rv::kCrlHex));
    const std::string csr = str_of(rq::from_hex(rq::kRealCsrHex));
    const std::string cert_block = pem_of(leaf);
    const std::string crl_block = pem_labelled("X509 CRL", crl);
    const std::string other_block = pem_labelled("DH PARAMETERS", "the bytes of a block of a label no reader decodes");
    const std::string csr_block = pem_labelled("CERTIFICATE REQUEST", csr);
    FakeTree tree;
    tree.files["/r/all.pem"] = cert_block + crl_block + other_block + csr_block;
    const Walked w = scan_walk(tree);
    CHECK(w.gaps.empty()); // the unknown label is counted, not a gap and not an object
    REQUIRE(w.items.size() == 3);
    // the certificate blocks first, then the relatives in the order of the file; the offset is the BEGIN line of the block
    CHECK(w.items[0].kind == sc::Kind::x509);
    CHECK(w.items[0].id == id_of(leaf));
    CHECK(w.items[0].occ.offset == 0);
    CHECK(w.items[1].kind == sc::Kind::crl);
    CHECK(w.items[1].id == id_of(crl));
    CHECK(w.items[1].occ.offset == cert_block.size());
    CHECK(w.items[2].kind == sc::Kind::csr);
    CHECK(w.items[2].id == id_of(csr));
    CHECK(w.items[2].occ.offset == cert_block.size() + crl_block.size() + other_block.size());
    for (const auto& i : w.items)
        CHECK(prop_values(i, "container.format") == std::vector<std::string>{"pem"});
    // the bytes of a block are the decoded body, never the text
    CHECK(std::string(w.items[1].bytes.begin(), w.items[1].bytes.end()) == crl);
    CHECK(std::string(w.items[2].bytes.begin(), w.items[2].bytes.end()) == csr);

    // the control: a file of a label no reader decodes gives nothing at all
    FakeTree only_other;
    only_other.files["/r/dh.pem"] = other_block;
    const Walked o = scan_walk(only_other);
    CHECK(o.items.empty());
    CHECK(o.gaps.empty());
    // the attribute certificate block and the NEW CERTIFICATE REQUEST label are read as well
    FakeTree labels;
    labels.files["/r/ac.pem"] = pem_labelled("ATTRIBUTE CERTIFICATE", str_of(rq::attr_cert()));
    labels.files["/r/new.pem"] = pem_labelled("NEW CERTIFICATE REQUEST", csr);
    const Walked l = scan_walk(labels);
    REQUIRE(l.items.size() == 2);
    CHECK(l.items[0].kind == sc::Kind::attr_cert);
    CHECK(l.items[1].kind == sc::Kind::csr);
}

TEST_CASE("scan relatives: a trust list or a timestamp token gives its own object first and the certificates it carries after",
          "[certificates_scan][relatives][pkcs7]") {
    const std::string leaf = raw_of(corpus::kRsaLeafHex);
    struct Case {
        const char* file;
        sc::Kind kind;
        std::string bytes;
    };
    const std::vector<Case> cases = {
        {"t.stl", sc::Kind::ctl, signed_with_certificate(sg::kOidCtl, sg::ctl_body(3), leaf)},
        {"t.tsr", sc::Kind::timestamp_token, signed_with_certificate(sg::kOidTstInfo, sg::tlv(0x04, sg::tst_body()), leaf)},
    };
    for (const Case& c : cases) {
        INFO(c.file);
        FakeTree tree;
        tree.files[std::string("/r/") + c.file] = c.bytes;
        const Walked w = scan_walk(tree);
        CHECK(w.gaps.empty());
        REQUIRE(w.items.size() == 2);
        CHECK(w.items[0].kind == c.kind);
        CHECK(w.items[0].id == id_of(c.bytes)); // the whole file, as the token is
        CHECK(w.items[1].kind == sc::Kind::x509);
        CHECK(w.items[1].id == id_of(leaf)); // the carried certificate, as the file holds it
        for (const auto& i : w.items)
            CHECK(prop_values(i, "container.format") == std::vector<std::string>{"pkcs7"});
    }
    // the token is charged against the cap: one certificate and the token under a cap of two are complete
    for (const Case& c : cases) {
        INFO(c.file);
        std::string bytes = c.bytes;
        yuzu::shared::SecretBytes scratch;
        sc::Budget exact = sc::budget_with_cap(2);
        const auto got = scan::parse_scan_file(c.file, bytes, exact, scratch, nullptr);
        CHECK(got.gaps.empty());
        REQUIRE(got.objects.size() == 2);
        CHECK(got.objects[0].kind == c.kind);
        CHECK(bytes_of_object(got.objects[1]) == leaf);
        CHECK(exact.objects() == 2);
    }
    // a cap the certificate fills: the token is the object dropped, and the file says why
    for (const Case& c : cases) {
        INFO(c.file);
        std::string bytes = c.bytes;
        yuzu::shared::SecretBytes scratch;
        sc::Budget full = sc::budget_with_cap(1);
        const auto got = scan::parse_scan_file(c.file, bytes, full, scratch, nullptr);
        REQUIRE(got.objects.size() == 1);
        CHECK(got.objects[0].kind == sc::Kind::x509);
        REQUIRE(got.gaps.size() == 1);
        CHECK(got.gaps[0].state == cd::CoverageState::partial);
        CHECK(got.gaps[0].reason.view() == "resource_exhausted");
    }
    // the control: a SignedData of plain data that carries a certificate (a .p7b) is its certificate alone, no token
    FakeTree bundle;
    bundle.files["/r/bundle.p7b"] = str_of(rq::from_hex(sg::kOpensslCmsDataHex));
    const Walked b = scan_walk(bundle);
    REQUIRE(b.items.size() == 1);
    CHECK(b.items[0].kind == sc::Kind::x509);
    CHECK(prop_values(b.items[0], "container.format") == std::vector<std::string>{"pkcs7"});
}

TEST_CASE("scan relatives: every relative file is accepted by exactly one kind, and a certificate, a PKCS#7 bundle and a PKCS#12 store each keep their own kind",
          "[certificates_scan][relatives][matrix]") {
    for (const RelativeFile& f : relative_files()) {
        // the file under its own name, and under the neutral name of a DER file
        for (const char* name : {f.file, "x.der"}) {
            INFO(f.file << " read as " << name);
            CHECK(scan::sniff_magic(f.bytes) == (f.kind == sc::Kind::cvc ? scan::Magic::cvc : scan::Magic::der));
            std::string bytes = f.bytes;
            const cd::ParsedFile parsed = scan::parse_scan_file(name, bytes);
            CHECK(parsed.gaps.empty());
            REQUIRE(parsed.objects.size() == 1);
            CHECK(parsed.objects[0].kind == f.kind);
            CHECK(bytes_of_object(parsed.objects[0]) == f.bytes);
            CHECK(format_of(parsed.objects[0]) == f.format);
        }
    }
    // the control: an X.509 certificate, a PKCS#7 bundle of certificates and a PKCS#12 store are certificates, never a relative
    std::string leaf = raw_of(corpus::kRsaLeafHex);
    const cd::ParsedFile cert = scan::parse_scan_file("x.der", leaf);
    REQUIRE(cert.objects.size() == 1);
    CHECK(cert.objects[0].kind == sc::Kind::x509);
    CHECK(format_of(cert.objects[0]) == "der");
    std::string p7 = str_of(rq::from_hex(sg::kOpensslCmsDataHex));
    const cd::ParsedFile bundle = scan::parse_scan_file("x.p7b", p7);
    REQUIRE(bundle.objects.size() == 1);
    CHECK(bundle.objects[0].kind == sc::Kind::x509);
    CHECK(format_of(bundle.objects[0]) == "pkcs7");
    std::string p12 = fx::kP12ModernKey;
    const cd::ParsedFile store = scan::parse_scan_file("x.p12", p12);
    REQUIRE_FALSE(store.objects.empty());
    for (const cd::FileObject& o : store.objects) {
        CHECK(o.kind == sc::Kind::x509);
        CHECK(format_of(o) == "pkcs12");
    }
}

TEST_CASE("scan relatives: a revocation list or an OCSP response with a value over the bound is partial with unreadable_file, never a cut value",
          "[certificates_scan][relatives][gaps][over_bound]") {
    // an issuer, a key identifier or a responder over kMaxPropBytes refuses the object: the file is a gap, not an object
    rv::CrlParts big_issuer;
    big_issuer.issuer = rv::name(std::string(sc::kMaxPropBytes, 'A'));
    rv::OcspParts big_responder;
    big_responder.responder = rv::explicit_tag(1, rv::name(std::string(sc::kMaxPropBytes, 'A')));
    FakeTree tree;
    tree.files["/r/big.crl"] = str_of(rv::crl(big_issuer));
    tree.files["/r/big.ocsp"] = str_of(rv::ocsp_response(rv::basic_ocsp(big_responder)));
    const Slice slice = run_slice_rows(one_root(tree), request_with({}, cd::kScanSourceKinds));
    REQUIRE(slice.exit_code == 0);
    const auto coverage = coverage_of(slice);
    REQUIRE(coverage.size() == 1);
    CHECK(has_coverage(coverage, "partial", "unreadable_file"));
    CHECK_FALSE(has_row(slice, "cert|"));
    CHECK_FALSE(any_row_has(slice, "over_bound"));
    // each file alone is the gap
    for (const char* name : {"big.crl", "big.ocsp"}) {
        INFO(name);
        FakeTree one;
        one.files[std::string("/r/") + name] = tree.files[std::string("/r/") + name];
        const Walked w = scan_walk(one);
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "unreadable_file"));
    }
}

TEST_CASE("scan relatives: a file named for a relative that no decoder accepts is partial with unreadable_file, never a clean answer",
          "[certificates_scan][relatives][gaps]") {
    const std::string crl = str_of(rv::from_hex(rv::kCrlHex));
    FakeTree tree;
    tree.files["/r/text.crl"] = "this is no revocation list\n";
    tree.files["/r/cut.csr"] = crl.substr(0, crl.size() - 10); // a DER SEQUENCE that overruns its bytes
    tree.files["/r/cut.cvc"] = std::string("\x7F\x21\x03" "abc", 6); // the tag of a card verifiable certificate and no object
    tree.files["/r/body.crl"] = "-----BEGIN X509 CRL-----\n!!! not base64 !!!\n-----END X509 CRL-----\n";
    tree.files["/r/other.crl"] = pem_labelled("DH PARAMETERS", "no reader decodes this"); // a block of no relative's label
    const Slice slice = run_slice_rows(one_root(tree), request_with({}, cd::kScanSourceKinds));
    REQUIRE(slice.exit_code == 0);
    CHECK(slice.trailer.find("coverage=partial") != std::string::npos);
    const auto coverage = coverage_of(slice);
    REQUIRE(coverage.size() == 1);
    CHECK(has_coverage(coverage, "partial", "unreadable_file"));
    CHECK_FALSE(any_row_has(slice, "format_unsupported")); // the name says what the file is: it is unreadable, not a format the build lacks
    CHECK_FALSE(has_row(slice, "cert|"));                  // and nothing of the five files is an object
    // each file alone is the gap, so none of the five is a clean answer hiding behind another's
    for (const char* name : {"text.crl", "cut.csr", "cut.cvc", "body.crl", "other.crl"}) {
        INFO(name);
        FakeTree one;
        one.files[std::string("/r/") + name] = tree.files[std::string("/r/") + name];
        const Walked w = scan_walk(one);
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "unreadable_file"));
    }
    // the same bytes under a name that promises no relative are not read as one: a tier 1 name unread is unsupported, a tier 2 name says nothing
    FakeTree tier1;
    tier1.files["/r/text.der"] = "this is no revocation list\n";
    CHECK(has_gap(scan_walk(tier1), "partial", "format_unsupported"));
    // an object over the bound that no decoder accepts says so
    std::string big(sc::kMaxObjectBytes + 1, '\0');
    big[0] = 0x30;
    big[1] = static_cast<char>(0x84);
    const std::size_t content = big.size() - 6;
    for (int i = 0; i < 4; ++i)
        big[2 + static_cast<std::size_t>(i)] = static_cast<char>((content >> (8 * (3 - i))) & 0xFF);
    const cd::ParsedFile over = scan::parse_scan_file("big.crl", big);
    CHECK(over.objects.empty());
    REQUIRE(over.gaps.size() == 1);
    CHECK(over.gaps[0].state == cd::CoverageState::partial);
    CHECK(over.gaps[0].reason.view() == "over_object_bound");
}

TEST_CASE("scan relatives: a status-only OCSP response (a short-form DER length) is read by its name, never by a sniff",
          "[certificates_scan][relatives][short_form]") {
    // OCSPResponseStatus other than successful and the unused value: the whole response is five bytes, `30 03 0a 01 <status>`
    const unsigned char kStatuses[] = {1, 2, 3, 5, 6};
    FakeTree tree;
    for (const unsigned char status : kStatuses) {
        INFO(static_cast<int>(status));
        const std::string bytes = str_of(rv::ocsp_status_only(status));
        REQUIRE(bytes.size() == 5);
        // the control: the sniff stays narrow, so the same bytes under a tier 2 name are no hit
        CHECK(scan::sniff_magic(bytes) == scan::Magic::none);
        CHECK_FALSE(scan::sniff_hit(bytes));
        std::string copy = bytes;
        const cd::ParsedFile parsed = scan::parse_scan_file("answer.ocsp", copy);
        REQUIRE(parsed.objects.size() == 1);
        CHECK(parsed.objects[0].kind == sc::Kind::ocsp_response);
        CHECK(format_of(parsed.objects[0]) == "der");
        CHECK(parsed.gaps.empty());
        tree.files["/r/status" + std::to_string(status) + ".ocsp"] = bytes;
    }
    // a scan root reads the five files and answers complete
    const Slice slice = run_slice_rows(one_root(tree), request_with({}, cd::kScanSourceKinds));
    REQUIRE(slice.exit_code == 0);
    const auto coverage = coverage_of(slice);
    REQUIRE(coverage.size() == 1);
    CHECK(coverage[0].first == "complete");
    for (const unsigned char status : kStatuses)
        CHECK(has_row(slice, "cert|" + id_of(str_of(rv::ocsp_status_only(status))) + "|ocsp_response|ok|"));
    // the same bytes under a tier 2 name are opened for the sniff and no further, and say nothing
    FakeTree tier2;
    tier2.files["/r/notes.txt"] = str_of(rv::ocsp_status_only(3));
    const Walked w = scan_walk(tier2);
    CHECK(tier2.reads["/r/notes.txt"] == 1);
    CHECK(w.items.empty());
    CHECK(w.gaps.empty());
    // a short-form SEQUENCE that no decoder accepts under a relative's name stays a gap: the status 0 with no responseBytes
    // and the unused status 4
    for (const unsigned char status : {0, 4}) {
        INFO(static_cast<int>(status));
        std::string bad = str_of(rv::ocsp_status_only(status));
        const cd::ParsedFile parsed = scan::parse_scan_file("answer.ocsp", bad);
        CHECK(parsed.objects.empty());
        REQUIRE(parsed.gaps.size() == 1);
        CHECK(parsed.gaps[0].state == cd::CoverageState::partial);
        CHECK(parsed.gaps[0].reason.view() == "unreadable_file");
    }
}

TEST_CASE("scan key directories: a relatives-extension file inside .ssh is not opened",
          "[certificates_scan][relatives][ssh][roots]") {
    const std::string pub = key_line_of("ed25519") + "\n";
    const std::string crl = str_of(rv::from_hex(rv::kCrlHex));
    const char* const names[] = {"x.crl", "x.csr", "x.req", "x.p10", "x.stl", "x.tsr", "x.tst", "x.ocsp", "x.cvcert", "x.cvc"};
    // the dedicated root of a user's .ssh, and a key directory met below a general root, read the same names and no others
    FakeTree dedicated;
    dedicated.files["/home/alice/.ssh/known_hosts"] = "h.example.org " + pub; // the control: a named file is delivered
    own(dedicated, "/home/alice/.ssh/known_hosts");
    FakeTree general;
    general.files["/opt/app/.ssh/known_hosts"] = "h.example.org " + pub;
    own_dir(general, "/opt/app/.ssh", kAliceUid);
    own(general, "/opt/app/.ssh/known_hosts", kAliceUid, 1);
    for (const char* name : names) {
        dedicated.files[std::string("/home/alice/.ssh/") + name] = crl;
        own(dedicated, std::string("/home/alice/.ssh/") + name);
        general.files[std::string("/opt/app/.ssh/") + name] = crl;
        own(general, std::string("/opt/app/.ssh/") + name, kAliceUid, 1);
    }
    const Walked d = walk_all(scan::scan_source(kSshRoot, dedicated.leg(), nullptr, kAliceAccounts).read);
    CHECK(d.items.size() == 1);
    CHECK(dedicated.reads.size() == 1);
    CHECK_FALSE(has_gap(d, "partial", "format_unsupported"));
    CHECK_FALSE(has_gap(d, "partial", "unreadable_file"));
    const Walked g = walk_all(scan::scan_source({"/opt", 4}, general.leg(), nullptr).read);
    CHECK(g.items.size() == 1);
    CHECK(general.reads.size() == 1);
    CHECK_FALSE(has_gap(g, "partial", "format_unsupported"));
    CHECK_FALSE(has_gap(g, "partial", "unreadable_file"));
    for (const char* name : names) {
        CHECK_FALSE(dedicated.reads.contains(std::string("/home/alice/.ssh/") + name));
        CHECK_FALSE(general.reads.contains(std::string("/opt/app/.ssh/") + name));
    }
    // the control: the same list beside the key directory, not inside it, is read
    FakeTree beside;
    beside.files["/opt/app/x.crl"] = crl;
    const Walked b = walk_all(scan::scan_source({"/opt", 4}, beside.leg(), nullptr).read);
    REQUIRE(b.items.size() == 1);
    CHECK(b.items[0].kind == sc::Kind::crl);
}

TEST_CASE("scan sniff: a card verifiable certificate is a hit by its tag, and no PEM relative makes a tier 2 file a hit",
          "[certificates_scan][relatives][sniff]") {
    const std::string cvc = str_of(rq::from_hex(kCvcHex));
    CHECK(scan::sniff_magic(cvc) == scan::Magic::cvc);
    CHECK(scan::sniff_hit(cvc));
    CHECK(scan::sniff_magic(cvc.substr(1)) != scan::Magic::cvc); // the tag is the first two bytes
    // a tier 2 file that holds only a CRL or a request block is no hit: the relatives are found by their names and by
    // the certificate blocks' company, never by opening a configuration file
    CHECK_FALSE(scan::sniff_hit(pem_labelled("X509 CRL", "a body")));
    CHECK_FALSE(scan::sniff_hit(pem_labelled("CERTIFICATE REQUEST", "a body")));
    CHECK(scan::sniff_hit(pem_of(raw_of(corpus::kRsaLeafHex)))); // the control: a certificate block is
    FakeTree tree;
    tree.files["/r/notes.txt"] = pem_labelled("X509 CRL", str_of(rv::from_hex(rv::kCrlHex)));
    tree.files["/r/card.txt"] = cvc; // the control: a tier 2 file that starts with the tag is read whole and is the object
    const Walked w = scan_walk(tree);
    CHECK(tree.reads["/r/notes.txt"] == 1); // the sniff, and nothing more
    REQUIRE(w.items.size() == 1);
    CHECK(w.items[0].kind == sc::Kind::cvc);
    CHECK(w.gaps.empty());
}

// ---- the Windows plan: the profile directories and a list that is not whole ----

namespace {

scan::ProfileFact profile_fact(std::string sid, std::string path, scan::ProfileRoot root = scan::ProfileRoot::ok) {
    scan::ProfileFact f;
    f.sid = std::move(sid);
    f.path = std::move(path);
    f.root = root;
    return f;
}

/// A ProfileList read whole: the system profile, and one profile kept below ProgramData (outside any `Users` directory).
scan::ProfileListFacts whole_profile_list() {
    scan::ProfileListFacts f;
    f.records = {profile_fact("S-1-5-18", "C:\\WINDOWS\\system32\\config\\systemprofile"),
                 profile_fact("S-1-5-21-1-1000", "C:\\ProgramData\\Profiles\\alice")};
    return f;
}

scan::ScanInputs windows_inputs(const scan::ProfileListFacts& facts) {
    scan::ScanInputs in;
    in.os = scan::fsr::Os::windows;
    in.program_data = "C:/ProgramData";
    in.program_files = "C:/Program Files";
    in.program_files_x86 = "C:/Program Files (x86)";
    in.system_drive = "C:";
    in.windows = scan::WindowsFacts{{{'C', scan::DriveClass::fixed, "vol-c"}}, facts};
    return in;
}

}  // namespace

TEST_CASE("scan plan: a profile directory outside Users is not entered, and a keystore beside it gets the password",
          "[certificates_scan][passwords][plan][windows]") {
    const std::string sealed = op::build_p12(op::kPassword, 2048, {{kOpLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    FakeTree tree;
    tree.files["C:/ProgramData/Profiles/alice/k.p12"] = sealed;
    tree.files["C:/ProgramData/Profiles/alice/AppData/k.pem"] = pem_of(kOpLeaf);
    tree.files["C:/ProgramData/App/k.p12"] = sealed;
    scan::ScanInputs in = windows_inputs(whole_profile_list());
    in.make_leg = [&tree](std::vector<std::string>) { return tree.leg(); };
    const Slice slice = run_slice_rows(scan::scan_plan(in, op::kPassword), request_with({}, cd::kScanSourceKinds));
    CHECK(any_row_has(slice, "operator_password"));
    CHECK(std::ranges::none_of(tree.listed, [](const std::string& d) { return d.starts_with("C:/ProgramData/Profiles/alice"); }));
    CHECK_FALSE(tree.reads.contains("C:/ProgramData/Profiles/alice/k.p12"));
    CHECK_FALSE(tree.reads.contains("C:/ProgramData/Profiles/alice/AppData/k.pem"));
    CHECK(tree.reads.contains("C:/ProgramData/App/k.p12"));
    // the control: with no profile named there, the same directory is read, with the password
    scan::ScanInputs open = windows_inputs(scan::ProfileListFacts{});
    FakeTree control;
    control.files = tree.files;
    open.make_leg = [&control](std::vector<std::string>) { return control.leg(); };
    (void)run_slice_rows(scan::scan_plan(open, op::kPassword), request_with({}, cd::kScanSourceKinds));
    CHECK(control.reads.contains("C:/ProgramData/Profiles/alice/k.p12"));
}

TEST_CASE("scan plan: a profile directory the list names is a user directory whether the preflight found it or not",
          "[certificates_scan][passwords][plan][windows]") {
    // the directory is absent when the shell probes it and holds a sealed keystore when the walk reaches it
    const std::string sealed = op::build_p12(op::kPassword, 2048, {{kOpLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    for (const scan::ProfileRoot probe : {scan::ProfileRoot::ok, scan::ProfileRoot::absent}) {
        INFO((probe == scan::ProfileRoot::ok ? "found" : "absent at the preflight"));
        scan::ProfileListFacts facts = whole_profile_list();
        facts.records[1].root = probe;
        FakeTree tree;
        tree.files["C:/ProgramData/Profiles/alice/k.p12"] = sealed;
        tree.files["C:/ProgramData/App/k.p12"] = sealed;
        scan::ScanInputs in = windows_inputs(facts);
        in.make_leg = [&tree](std::vector<std::string>) { return tree.leg(); };
        const Slice slice = run_slice_rows(scan::scan_plan(in, op::kPassword), request_with({}, cd::kScanSourceKinds));
        CHECK(any_row_has(slice, "operator_password")); // the control: the sibling machine directory gets the password
        CHECK(tree.reads.contains("C:/ProgramData/App/k.p12"));
        CHECK_FALSE(tree.reads.contains("C:/ProgramData/Profiles/alice/k.p12"));
        CHECK(std::ranges::none_of(tree.listed, [](const std::string& d) { return d.starts_with("C:/ProgramData/Profiles/alice"); }));
    }
}

TEST_CASE("scan source: a root that is, or lies below, a user directory is not opened on Windows or macOS",
          "[certificates_scan][roots][windows][macos]") {
    struct Case {
        const char* what;
        scan::fsr::Os os;
        const char* root;
        bool user;
    };
    const Case cases[] = {
        {"a registered profile directory is the root", scan::fsr::Os::windows, "C:/nginx", true},
        {"the root lies below a registered profile directory", scan::fsr::Os::windows, "C:/nginx/conf", true},
        {"the root is below Users", scan::fsr::Os::windows, "C:/Users/bob/AppData", true},
        {"a sibling that only starts with the profile's name", scan::fsr::Os::windows, "C:/nginx2/conf", false},
        {"the root is below a macOS home", scan::fsr::Os::macos, "/Users/alice/Documents", true},
        {"the root is below a macOS home on another volume", scan::fsr::Os::macos, "/Volumes/X/Users/alice", true},
        {"the root is the macOS Users directory", scan::fsr::Os::macos, "/Users", false},
    };
    for (const Case& c : cases) {
        INFO(c.what);
        auto accounts = std::make_shared<scan::Accounts>();
        accounts->os = c.os;
        accounts->profile_roots = {"/C:/nginx"};
        FakeTree tree;
        tree.files[std::string(c.root) + "/k.pem"] = pem_of(kOpLeaf);
        std::size_t root_states = 0;
        cd::FileLeg leg = tree.leg();
        leg.root_state = [&root_states](const std::string&) {
            ++root_states;
            return cd::fsw::RootState::ok;
        };
        const scan::ScanRoot root{.path = c.root, .depth = 3, .drive_path = c.os == scan::fsr::Os::windows};
        const cd::Source source = scan::scan_source(root, leg, nullptr, accounts);
        const cd::Chunk chunk = source.read("", 256, 1u << 20);
        if (c.user) {
            CHECK_FALSE(chunk.ok);
            CHECK(chunk.failure.state == cd::CoverageState::not_attempted);
            CHECK(chunk.failure.reason.view() == "user_dir_unmeasured");
            CHECK(root_states == 0);
            CHECK(tree.listed.empty());
            CHECK(tree.reads.empty());
        } else {
            CHECK(root_states > 0); // the control: any other root is opened, listed and read
            CHECK(tree.reads.contains(std::string(c.root) + "/k.pem"));
        }
    }
}

TEST_CASE("scan plan: a ProfileList that is not whole walks no root, and each root says why",
          "[certificates_scan][passwords][plan][windows]") {
    const std::string sealed = op::build_p12(op::kPassword, 2048, {{kOpLeaf, NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    struct Case {
        const char* what;
        std::function<void(scan::ProfileListFacts&)> change;
        const char* state;
        const char* reason;
    };
    const std::vector<Case> cases = {
        {"a bounded read that gave no answer in time", [](scan::ProfileListFacts& f) { f.cause = "deadline_exceeded"; },
         "inaccessible", "deadline_exceeded"},
        {"a bounded read that met a read in flight", [](scan::ProfileListFacts& f) { f.cause = "call_in_progress"; },
         "inaccessible", "call_in_progress"},
        {"a bounded read whose worker is still blocked", [](scan::ProfileListFacts& f) { f.cause = "abandoned_call_pending"; },
         "inaccessible", "abandoned_call_pending"},
        {"the key did not open", [](scan::ProfileListFacts& f) { f.root_rc = 5; }, "inaccessible", "read_failed"},
        {"the walk ended on another code", [](scan::ProfileListFacts& f) { f.last_rc = 5; }, "inaccessible", "read_failed"},
        {"a SID key or a path read failed", [](scan::ProfileListFacts& f) { f.record_failures = 1; }, "inaccessible", "read_failed"},
        {"a path could not be read", [](scan::ProfileListFacts& f) { f.records[1].unreadable = true; }, "inaccessible", "read_failed"},
        {"a path with no label", [](scan::ProfileListFacts& f) { f.records[1].path = "alice"; }, "inaccessible", "read_failed"},
        {"a profile directory whose state is unknown", [](scan::ProfileListFacts& f) { f.records[1].root = scan::ProfileRoot::unknown; },
         "inaccessible", "read_failed"},
        {"a profile directory that is a link", [](scan::ProfileListFacts& f) { f.records[1].root = scan::ProfileRoot::link; },
         "not_attempted", "root_is_link"},
        {"a truncated list", [](scan::ProfileListFacts& f) { f.truncated = true; }, "partial", "walk_budget"},
        {"the cap, with a further record", [](scan::ProfileListFacts& f) {
             f.at_cap = true;
             f.probe_rc = scan::kErrorSuccess;
         }, "partial", "walk_budget"},
    };
    for (const Case& c : cases) {
        INFO(c.what);
        scan::ProfileListFacts facts = whole_profile_list();
        c.change(facts);
        FakeTree tree;
        tree.files["C:/ProgramData/App/k.p12"] = sealed;
        scan::ScanInputs in = windows_inputs(facts);
        in.make_leg = [&tree](std::vector<std::string>) { return tree.leg(); };
        const std::vector<cd::Source> plan = scan::scan_plan(in, op::kPassword);
        std::size_t roots = 0;
        for (const cd::Source& s : plan) {
            if (!s.id.starts_with("scan:C:")) // the roots: the profile and container rows of the plan are not walks
                continue;
            ++roots;
            const cd::Chunk chunk = s.read("", 256, 1u << 20);
            CHECK_FALSE(chunk.ok);
            CHECK(sc::token(chunk.failure.state) == c.state);
            CHECK(chunk.failure.reason.view() == c.reason);
        }
        CHECK(roots == scan::windows_roots(in.program_data, in.program_files, in.program_files_x86, in.system_drive).size());
        CHECK(tree.reads.empty());     // no root was walked, so no parser held the pointer
        CHECK(tree.listed.empty());
    }
    // no facts at all, and a drive list that could not be read, are the same: nothing is walked
    for (const bool no_drives : {false, true}) {
        scan::ScanInputs in = windows_inputs(whole_profile_list());
        if (no_drives)
            in.windows->drives.clear();
        else
            in.windows.reset();
        FakeTree tree;
        tree.files["C:/ProgramData/App/k.p12"] = sealed;
        in.make_leg = [&tree](std::vector<std::string>) { return tree.leg(); };
        (void)run_slice_rows(scan::scan_plan(in, op::kPassword), request_with({}, cd::kScanSourceKinds));
        CHECK(tree.reads.empty());
    }
}

TEST_CASE("scan plan: a macOS user directory below a scan root is not entered, on the boot volume or another",
          "[certificates_scan][roots][macos]") {
    const auto accounts = std::make_shared<scan::Accounts>();
    accounts->os = scan::fsr::Os::macos;
    FakeTree tree;
    tree.files["/Volumes/X/Users/alice/k.pem"] = pem_of(kOpLeaf);
    tree.files["/Volumes/X/Users/Shared/k.pem"] = pem_of(kOpLeaf);
    tree.files["/Volumes/X/opt/k.pem"] = pem_of(kOpLeaf);
    std::vector<cd::Source> plan;
    plan.push_back(scan::scan_source({"/Volumes/X", 4}, tree.leg(), nullptr, accounts));
    (void)run_slice_rows(std::move(plan), request_with({}, cd::kScanSourceKinds));
    CHECK_FALSE(tree.reads.contains("/Volumes/X/Users/alice/k.pem"));
    CHECK(tree.reads.contains("/Volumes/X/Users/Shared/k.pem")); // the control: a directory beside the homes is read
    CHECK(tree.reads.contains("/Volumes/X/opt/k.pem"));
    CHECK(std::ranges::none_of(tree.listed, [](const std::string& d) { return d.starts_with("/Volumes/X/Users/alice"); }));
    FakeTree boot;
    boot.files["/Users/alice/k.pem"] = pem_of(kOpLeaf);
    boot.files["/Users/Shared/k.pem"] = pem_of(kOpLeaf);
    std::vector<cd::Source> boot_plan;
    boot_plan.push_back(scan::scan_source({"/Users", 4}, boot.leg(), nullptr, accounts));
    (void)run_slice_rows(std::move(boot_plan), request_with({}, cd::kScanSourceKinds));
    CHECK_FALSE(boot.reads.contains("/Users/alice/k.pem")); // a scan root that is the users directory itself
    CHECK(boot.reads.contains("/Users/Shared/k.pem"));
}

TEST_CASE("scan reader: every exit of the whole-file reader wipes every block it held", "[certificates_scan][wipe]") {
    using yuzu::test::WipeProbe;
    struct Block {
        const void* p;
    };
    // the leg a reader is given: it records the block of every chunk it hands out
    const auto tracked = [](cd::FileLeg leg, std::vector<Block>& blocks) {
        const auto inner = leg.read_chunk;
        leg.read_chunk = [inner, &blocks](const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
            cd::rd::Chunk c = inner(path, offset, max_bytes);
            if (c.bytes.data() != nullptr)
                blocks.push_back({c.bytes.data()});
            return c;
        };
        return leg;
    };
    struct Exit {
        const char* what;
        bool throws;
        std::function<void(std::vector<Block>&)> run;
    };
    const std::string der = raw_of(corpus::kRsaLeafHex);
    const auto big = [] {
        FakeTree t;
        t.files["/r/big.pem"] = padded_pem(1536 * 1024); // two chunk calls
        return t;
    };
    cd::FileRoot multi = root_over("/r");
    multi.verify_multi_chunk = true;
    cd::FileRoot sniffed = root_over("/r", [](const std::string&) { return cd::Admit::sniff; });
    sniffed.sniff_hit = [](std::string_view bytes) { return bytes.starts_with("-----BEGIN"); };

    const std::vector<Exit> exits{
        {"a complete read", false,
         [&](std::vector<Block>& blocks) {
             FakeTree t;
             t.files["/r/a.pem"] = pem_of(der);
             CHECK(walk_all(cd::file_reader(root_over("/r"), tracked(t.leg(), blocks))).items.size() == 1);
         }},
        {"a read that fails", false,
         [&](std::vector<Block>& blocks) {
             FakeTree t;
             t.files["/r/a.pem"] = pem_of(der);
             t.deny_from_read["/r/a.pem"] = 1;
             (void)walk_all(cd::file_reader(root_over("/r"), tracked(t.leg(), blocks)));
         }},
        {"a second read that matches", false,
         [&](std::vector<Block>& blocks) {
             FakeTree t = big();
             CHECK(walk_all(cd::file_reader(multi, tracked(t.leg(), blocks))).items.size() == 1);
         }},
        {"a second read that differs", false,
         [&](std::vector<Block>& blocks) {
             FakeTree t = big();
             t.mutate = [](const std::string&, std::size_t read_number, std::string& served) {
                 if (read_number == 2)
                     served[served.size() - 10] ^= 0x01;
             };
             CHECK(walk_all(cd::file_reader(multi, tracked(t.leg(), blocks))).items.empty());
         }},
        {"a second read that fails", false,
         [&](std::vector<Block>& blocks) {
             FakeTree t = big();
             t.deny_from_read["/r/big.pem"] = 2;
             CHECK(walk_all(cd::file_reader(multi, tracked(t.leg(), blocks))).items.empty());
         }},
        {"a stop during the first read", false,
         [&](std::vector<Block>& blocks) {
             FakeTree t;
             t.files["/r/big.pem"] = padded_pem(2560 * 1024); // three chunk calls
             cd::FileLeg leg = tracked(t.leg(), blocks);
             bool fired = false;
             leg.stop = [&] {
                 if (fired || t.reads["/r/big.pem"] < 2)
                     return false;
                 fired = true;
                 return true;
             };
             (void)cd::file_reader(multi, leg)("", 256, 1u << 24);
         }},
        {"a stop during the second read", false,
         [&](std::vector<Block>& blocks) {
             FakeTree t = big();
             bool stop = false;
             t.mutate = [&](const std::string&, std::size_t read_number, std::string&) {
                 if (read_number == 2)
                     stop = true;
             };
             cd::FileLeg leg = tracked(t.leg(), blocks);
             leg.stop = [&] { return stop; };
             (void)cd::file_reader(multi, leg)("", 256, 1u << 24);
         }},
        {"a sniff that misses", false,
         [&](std::vector<Block>& blocks) {
             FakeTree t;
             t.files["/r/a.dat"] = "not a certificate";
             CHECK(walk_all(cd::file_reader(sniffed, tracked(t.leg(), blocks))).items.empty());
         }},
        {"a sniff that hits and a read that completes", false,
         [&](std::vector<Block>& blocks) {
             FakeTree t;
             t.files["/r/a.dat"] = pem_of(der);
             CHECK(walk_all(cd::file_reader(sniffed, tracked(t.leg(), blocks))).items.size() == 1);
         }},
        {"a file the owner rule refuses after its sniff", false,
         [&](std::vector<Block>& blocks) {
             FakeTree t;
             t.files["/r/a.dat"] = pem_of(der);
             t.owners["/r/a.dat"] = 4242;
             t.link_counts["/r/a.dat"] = 1;
             cd::FileRoot owned = sniffed;
             owned.owner = 1000;
             CHECK(walk_all(cd::file_reader(owned, tracked(t.leg(), blocks))).items.empty());
         }},
        {"a file the owner rule refuses after its whole read", false,
         [&](std::vector<Block>& blocks) {
             FakeTree t;
             t.files["/r/a.pem"] = pem_of(der);
             t.owners["/r/a.pem"] = 4242;
             t.link_counts["/r/a.pem"] = 1;
             cd::FileRoot owned = root_over("/r");
             owned.owner = 1000;
             CHECK(walk_all(cd::file_reader(owned, tracked(t.leg(), blocks))).items.empty());
         }},
        {"a parser that throws, which the reader contains", false,
         [&](std::vector<Block>& blocks) {
             FakeTree t;
             t.files["/r/a.pem"] = pem_of(der);
             cd::FileRoot throwing = root_over("/r");
             throwing.parse = [](const std::string&, std::string_view, yuzu::shared::cert::Budget&) -> cd::ParsedFile { throw std::bad_alloc(); };
             (void)walk_all(cd::file_reader(throwing, tracked(t.leg(), blocks)));
         }},
        {"a parser cut by the action's stop, so the file is read again", false,
         [&](std::vector<Block>& blocks) {
             FakeTree t;
             t.files["/r/a.pem"] = pem_of(der);
             cd::FileRoot cut = root_over("/r");
             int calls = 0;
             cut.parse = [&calls](const std::string& name, std::string_view bytes, yuzu::shared::cert::Budget&) {
                 if (++calls == 1) {
                     cd::ParsedFile p;
                     p.gaps.push_back({cd::CoverageState::partial, "deadline_exceeded"});
                     return p;
                 }
                 return cd::parse_cert_file(name, bytes);
             };
             CHECK(walk_all(cd::file_reader(cut, tracked(t.leg(), blocks))).items.size() == 1);
             CHECK(calls == 2);
         }},
    };
    for (const Exit& e : exits) {
        INFO(e.what);
        WipeProbe probe;
        std::vector<Block> blocks;
        bool threw = false;
        try {
            e.run(blocks);
        } catch (const std::bad_alloc&) {
            threw = true;
        }
        CHECK(threw == e.throws);
        for (const Block& b : blocks)
            CHECK(WipeProbe::wiped(b.p)); // every chunk the reader was handed
        CHECK(WipeProbe::every_record_zero());
        if (!blocks.empty())
            CHECK(WipeProbe::count() >= blocks.size() + 1); // the control: a block of the assembled bytes was held too
    }
}

TEST_CASE("scan profile: the unwrapped property list of a signed profile is wiped when the profile is refused early",
          "[certificates_scan][profile][wipe]") {
    const std::string cert = raw_of(corpus::kRsaLeafHex);
    const auto signed_profile = [&](const std::string& plist) {
        return signed_with_certificate("1.2.840.113549.1.7.1", sg::tlv(0x04, sg::Bytes(plist.begin(), plist.end())), cert);
    };
    // the list inside the SignedData is binary (no kind to read) or no list at all: the profile is refused after the
    // content was copied into the buffer that unwraps it
    for (const std::string plist : {"bplist00" + std::string(64, '\0'), std::string("this is no property list")}) {
        INFO(plist);
        const yuzu::test::WipeProbe probe;
        auto budget = sc::production_budget({});
        yuzu::shared::SecretBytes scratch;
        const cd::ParsedFile parsed = scan::parse_scan_file("a.mobileprovision", signed_profile(plist), budget, scratch, nullptr);
        CHECK(parsed.objects.empty());
        REQUIRE(parsed.gaps.size() == 1);
        CHECK(parsed.gaps[0].state == cd::CoverageState::partial); // the control: the early return after the unwrap was the one taken
        CHECK(yuzu::test::WipeProbe::count() == 1);   // the unwrapped list's block, and no other
        CHECK(yuzu::test::WipeProbe::every_record_zero());
    }
}

TEST_CASE("scan profile: a top-level payload list that is not an array, and a binary list, are partial",
          "[certificates_scan][profile]") {
    for (const std::string body : {std::string{"<key>PayloadContent</key><string>x</string>"},
                                   std::string{"<key>PayloadContent</key><dict/>"},
                                   std::string{"<key>DeveloperCertificates</key><data>QUJD</data>"},
                                   std::string{}}) {
        const std::string doc = body.empty() ? "bplist00" + std::string(64, '\0')
                                             : "<plist version=\"1.0\"><dict>" + body + "</dict></plist>";
        INFO(body);
        auto budget = sc::production_budget({});
        yuzu::shared::SecretBytes scratch;
        const cd::ParsedFile parsed = scan::parse_scan_file("a.mobileconfig", doc, budget, scratch, nullptr);
        CHECK(parsed.objects.empty());
        REQUIRE(parsed.gaps.size() == 1);
        CHECK(parsed.gaps[0].state == cd::CoverageState::partial);
        CHECK(parsed.gaps[0].reason.view() == "format_unsupported");
    }
}

// ---- the key-derivation work of a scan: one count over all its slices ----

namespace {

/// A scan root whose files spend key-derivation work the way a keystore parser does, with no crypto: the iteration units a
/// file asks the budget for are listed by name, each ask gets the budget's own answer, and a refusal is the gap the parsers
/// write (cd::budget_gap).
struct DerivingRoot {
    std::map<std::string, std::vector<std::uint64_t>> asks; ///< file name -> the derivations it asks for, in order
    std::uint64_t admitted = 0;                              ///< the units the budget admitted, over every parse
    std::vector<std::string> refusals;                       ///< the reason of every refused ask, in order

    [[nodiscard]] cd::FileRoot root() {
        cd::FileRoot r = scan_root("/r");
        r.parse = [this](const std::string& name, std::string_view bytes, sc::Budget& budget) {
            cd::ParsedFile parsed = cd::parse_cert_file(name, bytes);
            for (const std::uint64_t units : asks[name]) {
                if (budget.admit_kdf(units)) {
                    admitted += units;
                    continue;
                }
                refusals.push_back(cd::reason_of(budget.stopped()).str());
                parsed.gaps.push_back(cd::budget_gap(budget));
                break;
            }
            return parsed;
        };
        return r;
    }
};

struct DerivingRun {
    std::vector<Slice> slices;
    std::vector<std::uint64_t> carried;  ///< the derivation work the cursor of each slice but the last carries
    std::vector<std::uint64_t> admitted; ///< the units the budget had admitted when that slice ended
};

/// Slices of the scan until it ends, each resumed from the cursor the slice before it wrote. A slice may end before the
/// certificates of a file it parsed are written, and the file is then parsed again: the work of both parses ran, so the
/// cursor's count is compared with what the budget admitted, not with the sum over the distinct files.
DerivingRun run_deriving_slices(DerivingRoot& deriving, FakeTree& tree, cd::CarrySlot* carry = nullptr) {
    yuzu::shared::sealed_token::Key key;
    key.fill(0x42);
    DerivingRun out;
    std::string cursor;
    for (int slice = 0; slice < 400; ++slice) {
        std::vector<cd::Source> plan;
        plan.push_back(source_of(deriving.root(), tree));
        const cd::Request req = request_with(cursor.empty() ? std::map<std::string, std::string>{}
                                                            : std::map<std::string, std::string>{{"cursor", cursor}},
                                             cd::kScanSourceKinds);
        out.slices.push_back(run_slice_rows(std::move(plan), req, 24u << 10, 8u << 10, {}, carry));
        REQUIRE(out.slices.back().exit_code == 0);
        cursor.clear();
        for (const std::string& row : out.slices.back().rows)
            if (row.starts_with("cursor|"))
                cursor = row.substr(7, row.find('|', 7) - 7);
        if (cursor.empty())
            return out;
        const auto decoded = cd::decode_cursor(cursor, key);
        REQUIRE(decoded.has_value());
        out.carried.push_back(decoded->kdf_spent);
        out.admitted.push_back(deriving.admitted);
    }
    FAIL("the scan did not finish");
    return out;
}

std::vector<cd::Source> one_root_of(DerivingRoot& deriving, FakeTree& tree) {
    std::vector<cd::Source> plan;
    plan.push_back(source_of(deriving.root(), tree));
    return plan;
}

void put_pems(FakeTree& tree, DerivingRoot& deriving, const std::vector<std::vector<std::uint64_t>>& per_file) {
    const std::string der = raw_of(corpus::kRsaLeafHex);
    for (std::size_t i = 0; i < per_file.size(); ++i) {
        const std::string name = "c" + std::to_string(1000 + i) + ".pem";
        tree.files["/r/" + name] = pem_of(der);
        deriving.asks[name] = per_file[i];
    }
}

} // namespace

TEST_CASE("scan budget: the cursor carries the derivation work of a scan exactly", "[certificates_scan][budget][kdf]") {
    // derivations under 1,024 iterations: the cursor's count is what the budget admitted, not a rounding of it
    const std::vector<std::vector<std::uint64_t>> shapes = {{7, 1000}, {999}, {3, 4, 5}, {1023}, {1}, {512, 511}};
    std::vector<std::vector<std::uint64_t>> per_file;
    for (std::size_t i = 0; i < 48; ++i)
        per_file.push_back(shapes[i % shapes.size()]);
    FakeTree tree;
    DerivingRoot deriving;
    put_pems(tree, deriving, per_file);
    const DerivingRun run = run_deriving_slices(deriving, tree);
    REQUIRE(run.carried.size() >= 5); // five resumes at the least
    CHECK(deriving.refusals.empty());
    std::uint64_t before = 0;
    for (std::size_t i = 0; i < run.carried.size(); ++i) {
        CHECK(run.carried[i] == run.admitted[i]);
        CHECK(run.carried[i] >= before);
        before = run.carried[i];
    }
    CHECK(run.carried.back() > 0);
    // every file was parsed at least once: the count is no lower than the sum over the files
    std::uint64_t distinct = 0;
    for (const auto& file : per_file)
        for (const std::uint64_t units : file)
            distinct += units;
    CHECK(deriving.admitted >= distinct);
}

TEST_CASE("scan budget: the sixty-fifth container of a scan has no derivation work left", "[certificates_scan][budget][kdf]") {
    // a container may spend its own total and no more: 64 of them are the budget of a scan
    constexpr std::uint64_t kContainer = sc::kKdfMaxTotalIterations;
    static_assert(sc::kScanKdfBudget == 64 * kContainer);
    const std::vector<std::uint64_t> whole = {sc::kKdfMaxIterations, sc::kKdfMaxIterations, sc::kKdfMaxIterations};
    {
        // the whole scan in one slice: each file is handed what the files before it left of the scan's budget
        FakeTree tree;
        DerivingRoot deriving;
        put_pems(tree, deriving, std::vector<std::vector<std::uint64_t>>(66, whole));
        const Slice slice = run_slice_rows(one_root_of(deriving, tree), request_with({}, cd::kScanSourceKinds));
        CHECK(slice.exit_code == 0);
        CHECK(deriving.admitted == sc::kScanKdfBudget);
        // the sixty-fifth and the sixty-sixth: a file with a gap is parsed again when it comes behind objects of its read, so
        // each is refused at least once
        REQUIRE(deriving.refusals.size() >= 2);
        CHECK(std::ranges::all_of(deriving.refusals, [](const std::string& r) { return r == "walk_budget"; }));
        CHECK(any_row_has(slice, "partial|walk_budget"));
    }
    {
        // the same scan in slices: the cursor carries the count, so the budget is the same
        FakeTree tree;
        DerivingRoot deriving;
        put_pems(tree, deriving, std::vector<std::vector<std::uint64_t>>(66, whole));
        const DerivingRun run = run_deriving_slices(deriving, tree);
        CHECK(deriving.admitted == sc::kScanKdfBudget);
        REQUIRE_FALSE(deriving.refusals.empty());
        CHECK(std::ranges::all_of(deriving.refusals, [](const std::string& r) { return r == "walk_budget"; }));
        REQUIRE(run.carried.size() >= 2);
        for (std::size_t i = 0; i < run.carried.size(); ++i) {
            CHECK(run.carried[i] == run.admitted[i]);
            CHECK(run.carried[i] % kContainer == 0); // a container spends all of its total or none
            CHECK(run.carried[i] <= sc::kScanKdfBudget); // the count the codec holds
        }
        CHECK(std::ranges::any_of(run.slices, [](const Slice& s) { return any_row_has(s, "partial|walk_budget"); }));
    }
}

TEST_CASE("scan budget: a derivation over its own limit leaves the scan's work alone", "[certificates_scan][budget][kdf]") {
    FakeTree tree;
    DerivingRoot deriving;
    // the first file asks for one derivation over the per-derivation limit; the second is an ordinary file
    put_pems(tree, deriving, {{sc::kKdfMaxIterations + 1}, {1000}});
    const Slice slice = run_slice_rows(one_root_of(deriving, tree), request_with({}, cd::kScanSourceKinds));
    CHECK(slice.exit_code == 0);
    REQUIRE(deriving.refusals.size() == 1);
    CHECK(deriving.refusals[0] == "kdf_over_bound");
    CHECK(deriving.admitted == 1000); // the scan had work left for the next file
    CHECK(any_row_has(slice, "partial|kdf_over_bound"));
}

TEST_CASE("scan budget: a container over its own total is resource_exhausted", "[certificates_scan][budget][kdf]") {
    FakeTree tree;
    DerivingRoot deriving;
    // one container spends its whole total and asks for one unit more; the next file is unaffected
    put_pems(tree, deriving, {{sc::kKdfMaxIterations, sc::kKdfMaxIterations, sc::kKdfMaxIterations, 1}, {1000}});
    const Slice slice = run_slice_rows(one_root_of(deriving, tree), request_with({}, cd::kScanSourceKinds));
    CHECK(slice.exit_code == 0);
    REQUIRE(deriving.refusals.size() == 1);
    CHECK(deriving.refusals[0] == "resource_exhausted");
    CHECK(deriving.admitted == sc::kKdfMaxTotalIterations + 1000);
    CHECK(any_row_has(slice, "partial|resource_exhausted"));
}

TEST_CASE("scan budget: a slice served from the carry spends no derivation work", "[certificates_scan][budget][kdf]") {
    // 48 files of one batch, each with one derivation: the first slice parses them all and ends inside the batch
    const std::vector<std::vector<std::uint64_t>> per_file(48, std::vector<std::uint64_t>{1000});
    constexpr std::uint64_t kOnce = 48 * 1000;
    FakeTree tree;
    DerivingRoot deriving;
    put_pems(tree, deriving, per_file);
    yuzu::test::certcount::CountingCarry carry;
    const DerivingRun kept = run_deriving_slices(deriving, tree, &carry);
    REQUIRE(kept.slices.size() > 2);
    CHECK(carry.hits > 0);
    CHECK(deriving.admitted == kOnce); // each file was parsed once, however many slices delivered it
    for (const std::uint64_t spent : kept.carried)
        CHECK(spent == kOnce); // and the count the cursor holds never moved after the first slice

    DerivingRoot again;
    again.asks = deriving.asks;
    const DerivingRun dropped = run_deriving_slices(again, tree);
    CHECK(again.admitted > kOnce); // the control: a slice that reads the batch again derives again
}

// ---- a revocation list over 4 MiB is delivered in pieces ----

namespace {

/// A certificate revocation list of exactly `target` bytes: a signature grown to fit.
std::string big_crl(std::size_t target) {
    std::size_t n = target - 200;
    for (int i = 0; i < 8; ++i) {
        rv::CrlParts parts;
        parts.sig = rv::bit_string(rv::Bytes(n, 0x22));
        const std::string out = str_of(rv::crl(parts));
        if (out.size() == target)
            return out;
        n = n + target - out.size();
    }
    FAIL("no signature size gives the list size");
    return {};
}

/// A key (a PKCS#8 shape) of `target` bytes: an opening that is no list and no request.
std::string big_key(std::size_t target) {
    return str_of(corpus::tlv(0x30, corpus::cat({corpus::tlv(0x02, corpus::Bytes{0}),
                                                  corpus::tlv(0x30, corpus::oid_of({0x2B, 0x65, 0x70})),
                                                  corpus::tlv(0x04, corpus::Bytes(target - 40, 0x33))})));
}

struct PiecesOf {
    std::string bytes;
    std::size_t pieces = 0;
    bool in_order = true;
    std::uint64_t total = 0;
    std::set<sc::Kind> kinds;
};

PiecesOf pieces_of(const Walked& w, const std::string& id) {
    PiecesOf out;
    for (const cd::Item& item : w.items) {
        if (item.id != id)
            continue;
        out.in_order = out.in_order && item.piece_offset == out.bytes.size();
        out.bytes.append(reinterpret_cast<const char*>(item.bytes.data()), item.bytes.size());
        out.total = item.der_len;
        out.kinds.insert(item.kind);
        ++out.pieces;
    }
    return out;
}

bool same_text(const std::string& a, const std::string& b) { // a failed compare of megabytes is never printed
    return a == b;
}

} // namespace

TEST_CASE("scan relatives: a revocation list over 4 MiB in a DER file is delivered in pieces, under any name its opening agrees with",
          "[certificates_scan][relatives][pieces]") {
    const std::string list = big_crl(5u << 20);
    REQUIRE(list.size() > sc::kMaxObjectBytes);
    const std::string id = sc::object_id({reinterpret_cast<const unsigned char*>(list.data()), list.size()});
    for (const char* name : {"big.crl", "list.der"}) {
        INFO(name);
        FakeTree tree;
        tree.files[std::string("/r/") + name] = list;
        const Walked w = scan_walk(tree);
        const PiecesOf got = pieces_of(w, id);
        CHECK(got.pieces == 2);
        CHECK(got.in_order);
        CHECK(got.total == list.size());
        CHECK(same_text(got.bytes, list));
        CHECK(got.kinds == std::set<sc::Kind>{sc::Kind::crl});
        CHECK(w.gaps.empty());
        for (const cd::Item& item : w.items) {
            CHECK(item.pieced());
            CHECK(item.bytes.size() <= sc::kPieceBytes);
        }
    }
}

TEST_CASE("scan relatives: a DER file over 4 MiB whose opening is no revocation list keeps the object bound, under every name",
          "[certificates_scan][relatives][pieces]") {
    const std::string key = big_key(5u << 20);
    // a request over 4 MiB: never pieced, at any size
    rq::CsrParts parts;
    parts.signature = rq::bit_string(5u << 20);
    const std::string request = str_of(rq::csr(parts));
    REQUIRE(request.size() > sc::kMaxObjectBytes);
    for (const auto& [name, bytes] : {std::pair<const char*, const std::string&>{"big.crl", key}, {"big.csr", key}, {"big.csr", request},
                                      {"big.der", request}, {"big.der", key}}) {
        INFO(name);
        FakeTree tree;
        tree.files[std::string("/r/") + name] = bytes;
        const Walked w = scan_walk(tree);
        CHECK(w.items.empty()); // not a byte of it, not its identity
        if (std::string_view(name).ends_with(".der"))
            continue;       // an extension that names no relative: the gap of a file no reader claims
        CHECK(has_gap(w, "partial", "over_object_bound"));
    }
}

TEST_CASE("scan relatives: a list file over 4 MiB with a byte after the list, or an indefinite length, delivers no byte",
          "[certificates_scan][relatives][pieces]") {
    // control: the list as it is, the smallest one over the bound, is in pieces
    const std::string list = big_crl(sc::kMaxObjectBytes + 8);
    {
        FakeTree tree;
        tree.files["/r/big.crl"] = list;
        const Walked w = scan_walk(tree);
        CHECK(pieces_of(w, sc::object_id({reinterpret_cast<const unsigned char*>(list.data()), list.size()})).pieces == 2);
        CHECK(w.gaps.empty());
    }
    // the outer SEQUENCE of long-form length (0x30 0x83 <3 octets>) with the list's own content, as an indefinite length
    const std::size_t header = 2 + (static_cast<unsigned char>(list[1]) & 0x7Fu);
    const std::string indefinite = std::string("\x30\x80") + list.substr(header) + std::string(2, '\0');
    const std::string trailing = list + std::string(1, '\0');
    for (const auto& [what, bytes] : {std::pair<const char*, const std::string&>{"trailing byte", trailing}, {"indefinite length", indefinite}}) {
        INFO(what);
        REQUIRE(bytes.size() > sc::kMaxObjectBytes);
        for (const char* name : {"big.crl", "big.der"}) {
            INFO(name);
            FakeTree tree;
            tree.files[std::string("/r/") + name] = bytes;
            const Walked w = scan_walk(tree);
            CHECK(w.items.empty()); // not a byte of it, not its identity
            CHECK_FALSE(w.gaps.empty()); // and never silent
            if (std::string_view(name) == "big.crl")
                CHECK(has_gap(w, "partial", "over_object_bound")); // the object bound stands for it
        }
    }
}

TEST_CASE("scan relatives: a list of exactly 16 MiB is in pieces, a byte more is no object", "[certificates_scan][relatives][pieces][pieces_heavy]") {
    const std::string at = big_crl(sc::kMaxPiecedObjectBytes);
    FakeTree tree;
    tree.files["/r/big.crl"] = at;
    const Walked w = scan_walk(tree);
    const PiecesOf got = pieces_of(w, sc::object_id({reinterpret_cast<const unsigned char*>(at.data()), at.size()}));
    CHECK(got.pieces == 5);
    CHECK(got.in_order);
    CHECK(same_text(got.bytes, at));
    const std::string over = big_crl(sc::kMaxPiecedObjectBytes + 1);
    FakeTree past;
    past.files["/r/big.crl"] = over;
    const Walked cut = scan_walk(past);
    CHECK(cut.items.empty()); // the read stops at the window: what it held is a list cut short
    CHECK(has_gap(cut, "partial", "walk_budget"));
}

TEST_CASE("scan relatives: an X509 CRL block over 4 MiB among others is delivered in pieces, whole blocks around it",
          "[certificates_scan][relatives][pieces]") {
    const std::string list = big_crl(5u << 20);
    const std::string leaf = raw_of(corpus::kRsaLeafHex);
    const std::string id = sc::object_id({reinterpret_cast<const unsigned char*>(list.data()), list.size()});
    FakeTree tree;
    tree.files["/r/bundle.pem"] = pem_of(leaf) + pem_labelled("X509 CRL", list);
    const Walked w = scan_walk(tree);
    const PiecesOf got = pieces_of(w, id);
    CHECK(got.pieces == 2);
    CHECK(got.in_order);
    CHECK(got.total == list.size());
    CHECK(same_text(got.bytes, list));
    CHECK(got.kinds == std::set<sc::Kind>{sc::Kind::crl});
    CHECK(w.gaps.empty());
    CHECK(std::ranges::count_if(w.items, [&](const cd::Item& i) { return i.kind == sc::Kind::x509 && !i.pieced(); }) == 1);
    for (const cd::Item& item : w.items)
        if (item.pieced())
            CHECK(item.occ.props.end() != std::ranges::find_if(item.occ.props, [](const sc::Prop& p) { return p.key == "container.format"; }));
}

TEST_CASE("scan relatives: a block over 4 MiB that is a request, a key under a list's label, or another label gives no item and a gap",
          "[certificates_scan][relatives][pieces]") {
    const std::string leaf = raw_of(corpus::kRsaLeafHex);
    rq::CsrParts parts;
    parts.signature = rq::bit_string(5u << 20);
    const std::string request = str_of(rq::csr(parts));
    const std::string key = big_key(5u << 20);
    for (const auto& [label, bytes] : {std::pair<const char*, const std::string&>{"CERTIFICATE REQUEST", request},
                                       {"NEW CERTIFICATE REQUEST", request}, {"X509 CRL", key}}) {
        INFO(label);
        FakeTree tree;
        tree.files["/r/bundle.pem"] = pem_of(leaf) + pem_labelled(label, bytes);
        const Walked w = scan_walk(tree);
        REQUIRE(w.items.size() == 1); // the certificate before it, whole
        CHECK(w.items[0].kind == sc::Kind::x509);
        CHECK_FALSE(w.items[0].pieced());
        CHECK(has_gap(w, "partial", "unreadable_file"));
    }
}

namespace {

/// `text` read through the scan parser under a budget whose stop fires on its `n`th ask; `fired` says it got that far.
cd::ParsedFile parse_stopping_at(const std::string& name, const std::string& text, int n, bool& fired) {
    int asked = 0;
    auto budget = sc::production_budget([&] { return ++asked == n; });
    yuzu::shared::SecretBytes scratch;
    std::string bytes = text;
    auto got = scan::parse_scan_file(name, bytes, budget, scratch, nullptr);
    fired = asked >= n;
    return got;
}

void check_stopped(const cd::ParsedFile& got) {
    REQUIRE(got.gaps.size() == 1);
    CHECK(got.gaps[0].state == cd::CoverageState::partial);
    CHECK(got.gaps[0].reason.view() == "deadline_exceeded");
}

} // namespace

TEST_CASE("scan parser: a stop between PEM blocks keeps the blocks already read", "[certificates_scan][parser][budget]") {
    const std::string leaf = raw_of(corpus::kRsaLeafHex);
    const std::string bundle = pem_of(leaf) + pem_of(leaf) + pem_of(leaf);
    bool fired = false;
    // one ask per certificate block: a stop on the nth keeps the n-1 blocks before it
    for (int n = 1; n <= 3; ++n) {
        INFO("ask " << n);
        const auto got = parse_stopping_at("b.pem", bundle, n, fired);
        CHECK(fired);
        CHECK(got.objects.size() == static_cast<std::size_t>(n - 1));
        check_stopped(got);
    }
    const auto whole = parse_stopping_at("b.pem", bundle, 1000, fired);
    CHECK_FALSE(fired);
    CHECK(whole.objects.size() == 3);
    CHECK(whole.gaps.empty());
}

TEST_CASE("scan parser: a stop while an armored keyring is framed gives no key, and one while it is split keeps the keys split",
          "[certificates_scan][parser][budget][openpgp]") {
    const std::string ring = std::string(sfx::kCarol.armored) + std::string(sfx::kBob.armored);
    const auto lines = std::ranges::count(ring, '\n');
    bool fired = false;
    std::vector<std::size_t> kept; // the objects of each stopped read, in ask order
    for (int n = 1;; ++n) {
        const auto got = parse_stopping_at("r.asc", ring, n, fired);
        if (!fired) {
            CHECK(got.objects.size() == 2);
            CHECK(got.gaps.empty());
            break;
        }
        INFO("ask " << n);
        check_stopped(got);
        kept.push_back(got.objects.size());
    }
    // every line of the armor is an ask, and no key leaves a text that was not read and framed whole
    REQUIRE(kept.size() > static_cast<std::size_t>(lines));
    CHECK(std::ranges::all_of(kept.begin(), kept.begin() + lines, [](std::size_t k) { return k == 0; }));
    CHECK(std::ranges::is_sorted(kept));
    CHECK(std::ranges::find(kept, 1u) != kept.end()); // the first key, kept when the second is cut
    CHECK(kept.back() == 2); // the last ask falls inside the second key: both starts were seen
}

TEST_CASE("scan parser: a binary keyring that opens with a marker packet is an OpenPGP file", "[certificates_scan][parser][openpgp]") {
    // CONSTRUCTED: an old-format marker packet (tag 10, "PGP") before an exported public key
    std::string bytes = std::string("\xA8\x03PGP", 5) + text_of(sfx::kAlice.binary);
    CHECK(scan::sniff_magic(bytes) == scan::Magic::openpgp);
    CHECK(scan::sniff_hit(bytes));
    const auto got = scan::parse_scan_file("ring.gpg", bytes);
    CHECK(got.gaps.empty());
    REQUIRE(got.objects.size() == 1);
    CHECK(got.objects[0].kind == sc::Kind::openpgp);
    CHECK(got.objects[0].offset == std::optional<std::uint64_t>{5});
}

TEST_CASE("scan parser: a PEM certificate behind a UTF-8 byte order mark is found", "[certificates_scan][parser][pem]") {
    const std::string leaf = raw_of(corpus::kRsaLeafHex);
    std::string marked = "\xEF\xBB\xBF" + pem_of(leaf);
    CHECK(scan::sniff_hit(marked));
    const auto got = scan::parse_scan_file("marked.pem", marked);
    CHECK(got.gaps.empty());
    REQUIRE(got.objects.size() == 1);
    CHECK(bytes_of_object(got.objects[0]) == leaf);
    CHECK(got.objects[0].offset == std::optional<std::uint64_t>{3});
    // the control: a key block behind a mark is no object, and no hit
    std::string key = "\xEF\xBB\xBF-----BEGIN PRIVATE KEY-----\nQUJD\n-----END PRIVATE KEY-----\n";
    CHECK_FALSE(scan::sniff_hit(key));
    CHECK(scan::parse_scan_file("marked.pem", key).objects.empty());
    // three other octets before the marker are not a line start
    CHECK_FALSE(scan::sniff_hit("abc" + pem_of(leaf)));
}

namespace {

/// `text` as a UTF-16 file of the byte order `little` names, its mark first.
std::string utf16_file(std::u16string_view text, bool little) {
    std::string out = little ? "\xFF\xFE" : "\xFE\xFF";
    for (const char16_t unit : text) {
        const char low = static_cast<char>(unit & 0xFF);
        const char high = static_cast<char>(unit >> 8);
        out += little ? low : high;
        out += little ? high : low;
    }
    return out;
}

std::u16string utf16_text(std::string_view ascii) {
    return std::u16string(ascii.begin(), ascii.end());
}

} // namespace

TEST_CASE("scan parser: PEM certificates are read from UTF-16 text of either byte order", "[certificates_scan][parser][pem]") {
    const std::string leaf = raw_of(corpus::kRsaLeafHex);
    const std::u16string block = utf16_text(pem_of(leaf));
    const std::u16string prose = u"# \u8a3c\u660e\u66f8 caf\u00e9 \U0001F512\n"; // other scripts and a surrogate pair
    for (const bool little : {true, false}) {
        INFO("little " << little);
        std::string alone = utf16_file(block, little);
        CHECK(scan::sniff_hit(alone));
        const auto one = scan::parse_scan_file("a.pem", alone);
        CHECK(one.gaps.empty());
        REQUIRE(one.objects.size() == 1);
        CHECK(bytes_of_object(one.objects[0]) == leaf);
        CHECK(one.objects[0].offset == std::optional<std::uint64_t>{2});

        std::string two = utf16_file(prose + block + prose + block, little);
        two += 'x'; // an odd trailing byte is left out
        CHECK(scan::sniff_hit(two));
        const auto both = scan::parse_scan_file("b.pem", two);
        CHECK(both.gaps.empty());
        REQUIRE(both.objects.size() == 2);
        CHECK(both.objects[0].offset == std::optional<std::uint64_t>{2 + 2 * prose.size()});
        CHECK(both.objects[1].offset == std::optional<std::uint64_t>{2 + 2 * (2 * prose.size() + block.size())});
        CHECK(bytes_of_object(both.objects[1]) == leaf);

        // a unit outside ASCII inside a block's own lines: the block is malformed, as its ASCII twin with a bad octet is
        std::string broken_ascii = pem_of(leaf);
        broken_ascii[40] = '!';
        const auto twin = scan::parse_scan_file("t.pem", broken_ascii);
        std::u16string broken = block;
        broken[40] = u'\u00e9';
        std::string bad = utf16_file(broken, little);
        const auto refused = scan::parse_scan_file("c.pem", bad);
        CHECK(refused.objects.empty());
        REQUIRE(refused.gaps.size() == 1);
        REQUIRE(twin.gaps.size() == 1);
        CHECK(refused.gaps[0].state == twin.gaps[0].state);
        CHECK(refused.gaps[0].reason.view() == twin.gaps[0].reason.view());
    }
}

TEST_CASE("scan relatives: a key block in UTF-16 text is never read", "[certificates_scan][parser][pem]") {
    const std::u16string key = utf16_text("-----BEGIN PRIVATE KEY-----\nU0VOVElORUxTRU5USU5FTA==\n-----END PRIVATE KEY-----\n");
    for (const bool little : {true, false}) {
        INFO("little " << little);
        const std::string file = utf16_file(u"# \u9375\n" + key, little);
        CHECK_FALSE(scan::sniff_hit(file));
        FakeTree tree;
        tree.files["/r/k.pem"] = file;
        const Slice slice = run_slice_rows(one_root(tree), request_with({}, cd::kScanSourceKinds));
        REQUIRE(slice.exit_code == 0);
        CHECK_FALSE(has_row(slice, "cert|"));
        for (const std::string& row : slice.rows) {
            CHECK(row.find("U0VOVElORUxTRU5USU5FTA") == std::string::npos);
            CHECK(row.find("SENTINELSENTINEL") == std::string::npos);
        }
    }
}

TEST_CASE("scan parser: a certificate block over the object bound in UTF-16 text is partial, never delivered in pieces",
          "[certificates_scan][parser][pem][budget]") {
    const std::string body(((sc::kMaxObjectBytes / 3) + 2) * 4, 'A');
    std::string file = utf16_file(utf16_text("-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n"), true);
    const auto got = scan::parse_scan_file("big.pem", file);
    CHECK(got.objects.empty());
    REQUIRE(got.gaps.size() == 1);
    CHECK(got.gaps[0].state == cd::CoverageState::partial);
    CHECK(got.gaps[0].reason.view() == "resource_exhausted");
}
