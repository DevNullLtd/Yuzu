/**
 * test_certificates_discover_legs.cpp -- the OS legs of the certificates `discover` action below the driver:
 * the file source over a real temp tree (the Linux trust-root leg runs the same code on any POSIX host), the
 * certificate-file parser, the p11-kit parser, the Windows property and store mappings and the profile plan.
 *
 * Temp files carry the `yuzu_test_` prefix (the Defender exclusion). Nothing here spawns a process or touches
 * a path outside its temp tree.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - file source: reading a block of a key file, following a link, reading below the depth cap, reporting an
 *    absent root as a gap or a link root as clean, or an unreadable directory as clean fails the tree cases;
 *    a resume that re-delivers the blocks already given, or ignores a changed stamp, fails the resume case; a
 *    page listing that drops the stop it is handed (the forward in make_posix_file_leg) fails the page-stop case.
 *  - parsers: decoding a non-certificate block, keeping a TRUSTED CERTIFICATE's trust record out of the
 *    properties, or taking a DER key file for a certificate fails the parser cases; each p11-kit attribute
 *    and the distrust-after times fail the p11-kit case.
 *  - Windows mappings: a property id mapped to the wrong row, an over-bound property that carries a value or a
 *    second key answer fails the mapping case; a profile that gets no row, two rows or one id shared with another
 *    profile, or an unloaded profile that reads anything, fails the profile plan cases; a walk that ended on a
 *    registry error and is read as a complete list (no `win:profiles` row, `coverage=complete`), or a rule that
 *    accepts any end of the walk, fails the walk cases.
 */

#include <catch2/catch_test_macros.hpp>

#include "certificates_discover.hpp"
#include "certificates_file_leg.hpp"
#include "certificates_win_blob.hpp"

#include <yuzu/agent/file_content_read.hpp>

#include <fs_walk_posix.hpp>
#include <certificates_discover_linux_plan.hpp>
#include <fs_walk_win.hpp> // the pure FILETIME helpers compile on every OS

#include "cert_budget_shims.hpp"
#include "cert_corpus_fixtures.hpp"
#include "certificates_counting_fakes.hpp"
#include "test_helpers.hpp"

#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace cd = yuzu::certificates_discover;
namespace sc = yuzu::shared::cert;
namespace fs = std::filesystem;
namespace corpus = yuzu::test::certcorpus;
namespace win = yuzu::certificates_win;

namespace {

std::string raw_of(const std::string& hex) {
    std::string out;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
        out += static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16));
    return out;
}

std::string pem(const std::string& label, const std::string& der) {
    const std::string b64 = yuzu::shared::base64_encode(der);
    std::string out = "-----BEGIN " + label + "-----\n";
    for (std::size_t i = 0; i < b64.size(); i += 64)
        out += b64.substr(i, 64) + "\n";
    return out + "-----END " + label + "-----\n";
}

void write_file(const fs::path& p, const std::string& bytes) {
    fs::create_directories(p.parent_path());
    std::ofstream(p, std::ios::binary) << bytes;
}

bool has_prop(const cd::FileObject& o, std::string_view key, std::string_view value) {
    return std::ranges::any_of(o.props, [&](const sc::Prop& p) { return p.key == key && p.value == value; });
}

std::string object_id_of(const std::string& der) {
    return sc::object_id({reinterpret_cast<const unsigned char*>(der.data()), der.size()});
}

/// A DER certificate followed by its OpenSSL trust record, as a TRUSTED CERTIFICATE block's body.
std::string trusted_body(const std::string& der) {
    const unsigned char* p = reinterpret_cast<const unsigned char*>(der.data());
    X509* x = d2i_X509(nullptr, &p, static_cast<long>(der.size()));
    REQUIRE(x != nullptr);
    ASN1_OBJECT* trust = OBJ_txt2obj("1.3.6.1.5.5.7.3.1", 1);
    ASN1_OBJECT* reject = OBJ_txt2obj("1.3.6.1.5.5.7.3.4", 1);
    REQUIRE(X509_add1_trust_object(x, trust) == 1);
    REQUIRE(X509_add1_reject_object(x, reject) == 1);
    REQUIRE(X509_alias_set1(x, reinterpret_cast<const unsigned char*>("my alias"), -1) == 1);
    unsigned char* out = nullptr;
    const int n = i2d_X509_AUX(x, &out);
    REQUIRE(n > 0);
    std::string body(reinterpret_cast<char*>(out), static_cast<std::size_t>(n));
    OPENSSL_free(out);
    ASN1_OBJECT_free(trust);
    ASN1_OBJECT_free(reject);
    X509_free(x);
    return body;
}

#if !defined(_WIN32)

cd::FileLeg real_leg() {
    namespace fsw = yuzu::shared::fs_walk;
    const auto posix = std::make_shared<const fsw::PosixFs>();
    cd::FileLeg leg;
    leg.fs.list = [posix](const std::string& dir, std::size_t cap) { return posix->list(dir, cap); };
    leg.fs.list_page = [posix](const std::string& dir, const fsw::ListFloor& floor, std::size_t cap,
                               const std::function<bool()>& stop) {
        return posix->list_page(dir, floor, cap, stop);
    };
    leg.fs.open_file = [posix](const std::string& path) { return posix->open_file(path); };
    leg.fs.now = [] { return std::chrono::steady_clock::now(); };
    leg.root_state = [posix](const std::string& path) { return posix->root_state(path); };
    leg.read_chunk = [](const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
        return yuzu::agent::chunk_of(yuzu::agent::read_file_content_chunk(path, {}, offset, max_bytes,
                                                                          yuzu::agent::kFileContentDeadline));
    };
    return leg;
}

cd::FileRoot root_of(const fs::path& path) {
    const std::string p = path.string();
    return cd::FileRoot{"test:" + p, "trust", p, p,
                        [](const std::string& name, std::string_view bytes, yuzu::shared::cert::Budget&) { return cd::parse_cert_file(name, bytes); }};
}

struct Walked {
    std::vector<cd::Item> items;
    std::vector<cd::SourceStatus> gaps;
    std::vector<cd::SourceStatus> failures;
    std::string complete_reason;
    bool restarted = false;
};

/// Drives a file reader to its end the way the driver does: each chunk from the end position of the last.
Walked walk_all(const cd::ReadFn& read) {
    Walked out;
    std::string position;
    for (int guard = 0; guard < 1000; ++guard) {
        cd::Chunk c = read(position, 256, 1u << 24);
        if (!c.ok) {
            out.failures.push_back(c.failure);
            return out;
        }
        for (auto& g : c.gaps)
            out.gaps.push_back(g);
        if (!c.complete_reason.empty())
            out.complete_reason = std::string(c.complete_reason.view());
        out.restarted = out.restarted || c.restarted;
        for (auto& i : c.items)
            out.items.push_back(std::move(i));
        if (c.finished)
            return out;
        REQUIRE((!c.items.empty() || c.end_position != position)); // progress
        position = c.end_position;
    }
    FAIL("the walk did not finish");
    return out;
}

fs::path make_tree(const yuzu::test::TempDir& tmp) {
    const fs::path root = fs::canonical(tmp.path / "certs");
    return root;
}

/// One slice of the real discover driver over the certificate files of `root`, with the real decoder.
std::vector<std::string> driver_rows(const fs::path& root, std::size_t slice_bytes = sc::kSliceBytes) {
    std::vector<cd::Source> plan(1);
    plan[0].id = "test:root";
    plan[0].kind = "trust";
    plan[0].read = cd::file_reader(root_of(root), real_leg());
    const cd::Request req = cd::parse_request([](std::string_view) { return std::string{}; });
    cd::SliceEnv env;
    env.request = &req;
    env.make_plan = [&] { return plan; };
    env.key.value = [] {
        yuzu::shared::sealed_token::Key k{};
        k.fill(0x33);
        return k;
    }();
    env.decode = [](sc::Kind, std::span<const unsigned char> b, std::optional<std::int64_t> as_of, sc::Budget&) {
        return yuzu::cert_x509::decode_x509(b, as_of);
    };
    env.slice_bytes = slice_bytes;
    std::vector<std::string> rows;
    const auto result = cd::run_slice(env, [&](std::string_view r) { rows.emplace_back(r); });
    REQUIRE(result.exit_code == 0);
    return rows;
}

#endif // !_WIN32

} // namespace

#if !defined(_WIN32)

TEST_CASE("discover file leg: certificates in files, a DER file, a trusted certificate and a key file, over a temp tree",
          "[certificates_discover_legs]") {
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = make_tree(tmp);
    const std::string a = raw_of(corpus::kEd25519Hex), b = raw_of(corpus::kEcCaHex), c = raw_of(corpus::kRsaCaHex),
                      t = raw_of(corpus::kRsaLeafHex);
    write_file(root / "bundle.pem", pem("CERTIFICATE", a) + "text between\n" + pem("CERTIFICATE", b));
    write_file(root / "single.der", c);
    write_file(root / "trusted.crt", pem("TRUSTED CERTIFICATE", trusted_body(t)));
    const std::string key_body = "DUMMYKEYBODYQQQQ0123456789";
    const std::string key_b64 = yuzu::shared::base64_encode(key_body);
    write_file(root / "key.pem", "-----BEGIN PRIVATE KEY-----\n" + key_b64 + "\n-----END PRIVATE KEY-----\n");
    write_file(root / "notes.txt", "not a certificate at all\n");
    write_file(root / "sub" / "deep.pem", pem("CERTIFICATE", a));
    write_file(root / "sub" / "sub2" / "inside.pem", pem("CERTIFICATE", c)); // two directories down: within depth 2
    write_file(root / "sub" / "sub2" / "sub3" / "too_deep.pem", pem("CERTIFICATE", b)); // below the depth cap
    fs::create_symlink(root / "bundle.pem", root / "link.pem");                 // a link is never followed

    const auto walked = walk_all(cd::file_reader(root_of(root), real_leg()));
    REQUIRE(walked.failures.empty());
    // what was found: bundle (2), single, trusted, sub/deep, sub/sub2/inside; the link, the key, the notes and the third level are not
    std::vector<std::pair<std::string, std::string>> found; // file name, object id
    for (const auto& item : walked.items)
        found.emplace_back(fs::path(item.occ.store_or_path).filename().string(), item.id);
    std::ranges::sort(found);
    const std::vector<std::pair<std::string, std::string>> expected = [&] {
        std::vector<std::pair<std::string, std::string>> e = {
            {"bundle.pem", object_id_of(a)}, {"bundle.pem", object_id_of(b)}, {"single.der", object_id_of(c)},
            {"trusted.crt", object_id_of(t)}, {"deep.pem", object_id_of(a)}, {"inside.pem", object_id_of(c)}};
        std::ranges::sort(e);
        return e;
    }();
    CHECK(found == expected);

    // the places: the block offset in its file, the file times, the unknown key answer; the key block's body
    // appears nowhere in any item
    for (const auto& item : walked.items) {
        CHECK(item.occ.source_kind == "trust");
        CHECK(item.occ.store_id == root.string());
        CHECK(item.occ.offset.has_value());
        CHECK(item.occ.discriminator == std::to_string(*item.occ.offset));
        const auto prop = [&](std::string_view key) {
            return std::ranges::find_if(item.occ.props, [&](const sc::Prop& p) { return p.key == key; });
        };
        REQUIRE(prop("file.modified") != item.occ.props.end());
        REQUIRE(prop("file.changed") != item.occ.props.end());
        REQUIRE(prop("key.association") != item.occ.props.end());
        CHECK(prop("key.association")->value == "unknown");
        CHECK(prop("key.exportable")->value == "unknown");
        CHECK(prop("key.note")->value == "key_may_since_have_been_deleted");
        const std::string bytes(item.bytes.begin(), item.bytes.end());
        CHECK(bytes.find(key_body) == std::string::npos);
    }
    // the two blocks of one file are two places with their own offsets
    std::vector<std::uint64_t> bundle_offsets;
    for (const auto& item : walked.items)
        if (fs::path(item.occ.store_or_path).filename() == "bundle.pem")
            bundle_offsets.push_back(*item.occ.offset);
    REQUIRE(bundle_offsets.size() == 2);
    CHECK(bundle_offsets[0] == 0);
    CHECK(bundle_offsets[1] > 0);
    // the trusted certificate carries its trust record
    const auto trusted = std::ranges::find_if(walked.items, [&](const cd::Item& i) { return i.id == object_id_of(t); });
    REQUIRE(trusted != walked.items.end());
    const auto has = [&](std::string_view key, std::string_view value) {
        return std::ranges::any_of(trusted->occ.props, [&](const sc::Prop& p) { return p.key == key && p.value == value; });
    };
    CHECK(has("openssl.aux.trust", "1.3.6.1.5.5.7.3.1"));
    CHECK(has("openssl.aux.reject", "1.3.6.1.5.5.7.3.4"));
    CHECK(has("openssl.aux.alias", "my alias"));
}

TEST_CASE("discover file leg: an absent root is complete, a link root is not attempted, an unreadable directory is a gap",
          "[certificates_discover_legs]") {
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "real");
    const fs::path base = fs::canonical(tmp.path);

    const auto absent = walk_all(cd::file_reader(root_of(base / "no_such_root"), real_leg()));
    CHECK(absent.failures.empty());
    CHECK(absent.items.empty());
    CHECK(absent.complete_reason == "absent");
    CHECK(absent.gaps.empty());

    fs::create_symlink(base / "real", base / "linked_root");
    const auto linked = walk_all(cd::file_reader(root_of(base / "linked_root"), real_leg()));
    REQUIRE(linked.failures.size() == 1);
    CHECK(linked.failures[0].state == cd::CoverageState::not_attempted);
    CHECK(linked.failures[0].reason.view() == "root_is_link");

    write_file(base / "real" / "ok.pem", pem("CERTIFICATE", raw_of(corpus::kEd25519Hex)));
    write_file(base / "real" / "locked" / "hidden.pem", pem("CERTIFICATE", raw_of(corpus::kEcCaHex)));
    if (geteuid() != 0) { // root reads through a mode 000 directory: the case is for an unprivileged agent
        REQUIRE(::chmod((base / "real" / "locked").c_str(), 0) == 0);
        const auto walked = walk_all(cd::file_reader(root_of(base / "real"), real_leg()));
        ::chmod((base / "real" / "locked").c_str(), 0700);
        CHECK(walked.failures.empty());
        CHECK(walked.items.size() == 1); // ok.pem; hidden.pem was not readable
        REQUIRE_FALSE(walked.gaps.empty()); // an unreadable directory is never a clean result
        CHECK(std::ranges::any_of(walked.gaps, [](const cd::SourceStatus& g) {
            return g.state == cd::CoverageState::partial && (g.reason.view() == "permission_denied" || g.reason.view() == "unreadable_directory");
        }));
        for (const auto& g : walked.gaps)
            CHECK(cd::known_reason(g.reason.view()));
    }
}

TEST_CASE("discover file leg: no path with .. is ever handed to the reader or the walker", "[certificates_discover_legs]") {
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs" / "sub");
    const fs::path root = fs::canonical(tmp.path / "certs");
    write_file(root / "a.pem", pem("CERTIFICATE", raw_of(corpus::kEd25519Hex)));
    write_file(root / "sub" / "b.pem", pem("CERTIFICATE", raw_of(corpus::kEcCaHex)));
    std::vector<std::string> paths;
    auto leg = real_leg();
    const auto inner_read = leg.read_chunk;
    leg.read_chunk = [&](const std::string& path, std::uint64_t off, std::size_t n) {
        paths.push_back(path);
        return inner_read(path, off, n);
    };
    const auto inner_list = leg.fs.list;
    leg.fs.list = [&](const std::string& dir, std::size_t cap) {
        paths.push_back(dir);
        return inner_list(dir, cap);
    };
    const auto walked = walk_all(cd::file_reader(root_of(root), std::move(leg)));
    CHECK(walked.items.size() == 2);
    REQUIRE_FALSE(paths.empty());
    for (const auto& p : paths) {
        INFO(p);
        CHECK(p.find("/../") == std::string::npos);
        CHECK_FALSE(p.ends_with("/.."));
        CHECK(p.find("..") == std::string::npos);
    }
}

TEST_CASE("discover file leg: an entry created below the resume point between two slices is not visited, and says nothing",
          "[certificates_discover_legs]") {
    // The walk resumes by name (fs_walk.hpp, NOT DETECTED), whole directories at a time. This pins the stated
    // limit: a name inserted below the resume point after the first slice is missed, and no gap reports it. The
    // README and ADR-3010 D8 do not claim otherwise.
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    const std::string a = raw_of(corpus::kEd25519Hex), b = raw_of(corpus::kEcCaHex), c = raw_of(corpus::kRsaCaHex);
    write_file(root / "b.pem", pem("CERTIFICATE", a));
    write_file(root / "d.pem", pem("CERTIFICATE", b));
    const auto read = cd::file_reader(root_of(root), real_leg());
    cd::Chunk first = read("", 1, 1u << 24); // one file: the batch ends at the walker's own position after it
    REQUIRE(first.ok);
    REQUIRE(first.items.size() == 1);
    CHECK(fs::path(first.items[0].occ.store_or_path).filename() == "b.pem");
    write_file(root / "a.pem", pem("CERTIFICATE", c)); // sorts below the resume point (b.pem)
    std::vector<std::string> later;
    std::string position = first.end_position;
    for (int guard = 0; guard < 10; ++guard) {
        cd::Chunk next = read(position, 256, 1u << 24);
        REQUIRE(next.ok);
        for (const auto& i : next.items)
            later.push_back(fs::path(i.occ.store_or_path).filename().string());
        CHECK(next.gaps.empty()); // nothing reports the miss
        if (next.finished)
            break;
        position = next.end_position;
    }
    CHECK(later == std::vector<std::string>{"d.pem"}); // a.pem is below the resume point: missed
}

TEST_CASE("discover file leg: a resume inside a file drops the delivered blocks, and a changed file restarts from its start",
          "[certificates_discover_legs]") {
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    const std::string a = raw_of(corpus::kEd25519Hex), b = raw_of(corpus::kEcCaHex), c = raw_of(corpus::kRsaCaHex);
    write_file(root / "bundle.pem", pem("CERTIFICATE", a) + pem("CERTIFICATE", b) + pem("CERTIFICATE", c));
    const auto read = cd::file_reader(root_of(root), real_leg());
    const cd::Chunk whole = read("", 256, 1u << 24);
    REQUIRE(whole.ok);
    REQUIRE(whole.items.size() == 3);
    CHECK(whole.items[0].position_before.empty()); // the first block is re-read from the walk's start
    CHECK(whole.items[1].position_before != whole.items[2].position_before);

    const cd::Chunk resumed = read(whole.items[1].position_before, 256, 1u << 24);
    REQUIRE(resumed.ok);
    REQUIRE(resumed.items.size() == 2); // the second and third block
    CHECK(resumed.items[0].id == whole.items[1].id);
    CHECK(resumed.items[1].id == whole.items[2].id);
    CHECK_FALSE(resumed.restarted);

    // the file is rewritten after block 1 was delivered: its stamp moved, so the read restarts from block 0
    write_file(root / "bundle.pem", pem("CERTIFICATE", a) + pem("CERTIFICATE", b) + pem("CERTIFICATE", c) + "# touched\n");
    const cd::Chunk after = read(whole.items[2].position_before, 256, 1u << 24);
    REQUIRE(after.ok);
    CHECK(after.restarted);
    CHECK(after.items.size() == 3); // from the start
}

TEST_CASE("discover file leg: driven through a slice, the rows of a real certificate file are well formed",
          "[certificates_discover_legs]") {
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    write_file(root / "leaf.pem", pem("CERTIFICATE", raw_of(corpus::kRsaLeafHex)));
    std::vector<cd::Source> plan(1);
    plan[0].id = "test:root";
    plan[0].kind = "trust";
    plan[0].read = cd::file_reader(root_of(root), real_leg());
    const cd::Request req = cd::parse_request([](std::string_view) { return std::string{}; });
    cd::SliceEnv env;
    env.request = &req;
    env.make_plan = [&] { return plan; };
    env.key.value = [] {
        yuzu::shared::sealed_token::Key k{};
        k.fill(0x33);
        return k;
    }();
    env.decode = [](sc::Kind, std::span<const unsigned char> b, std::optional<std::int64_t> as_of, sc::Budget&) {
        return yuzu::cert_x509::decode_x509(b, as_of);
    };
    std::vector<std::string> rows;
    const auto result = cd::run_slice(env, [&](std::string_view r) { rows.emplace_back(r); });
    CHECK(result.exit_code == 0);
    REQUIRE_FALSE(rows.empty());
    CHECK(rows.back().starts_with("discover|ok|-|seq=1|q="));
    CHECK(rows.back().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
    std::size_t certs = 0, occs = 0, bytes_rows = 0, exts = 0;
    for (const auto& r : rows) {
        if (r.starts_with("cert|")) ++certs;
        if (r.starts_with("occ|")) ++occs;
        if (r.starts_with("bytes|")) ++bytes_rows;
        if (r.starts_with("ext|")) ++exts;
        CHECK(r.find('\n') == std::string::npos);
        CHECK(std::ranges::find(sc::kRowKinds, r.substr(0, r.find('|'))) != sc::kRowKinds.end());
    }
    CHECK(certs == 1);
    CHECK(occs == 1);
    CHECK(bytes_rows == 1);
    CHECK(exts == 14);
}

TEST_CASE("discover file leg: file.birth is emitted where the stamp carries one and never otherwise",
          "[certificates_discover_legs]") {
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    write_file(root / "leaf.pem", pem("CERTIFICATE", raw_of(corpus::kRsaLeafHex)));
    const auto birth_of = [&](std::optional<std::int64_t> injected) -> std::vector<std::string> {
        cd::FileLeg leg = real_leg();
        const auto real = leg.read_chunk;
        leg.read_chunk = [real, injected](const std::string& path, std::uint64_t off, std::size_t n) {
            auto c = real(path, off, n);
            c.stamp.birth_s = injected; // what this OS's stamp reported, replaced by the case's own answer
            return c;
        };
        const auto walked = walk_all(cd::file_reader(root_of(root), leg));
        REQUIRE(walked.items.size() == 1);
        std::vector<std::string> out;
        for (const auto& p : walked.items[0].occ.props)
            if (p.key == "file.birth")
                out.push_back(p.value);
        return out;
    };
    CHECK(birth_of(1600000000) == std::vector<std::string>{"2020-09-13T12:26:40Z"});
    CHECK(birth_of(std::nullopt).empty()); // no creation time reported: no row, and no stand-in
    // the real stamp of this host: macOS always reports one; elsewhere it is absent or a valid time
    const auto real_birth = [&] {
        const auto walked = walk_all(cd::file_reader(root_of(root), real_leg()));
        REQUIRE(walked.items.size() == 1);
        std::vector<std::string> out;
        for (const auto& p : walked.items[0].occ.props)
            if (p.key == "file.birth")
                out.push_back(p.value);
        return out;
    }();
#if defined(__APPLE__)
    REQUIRE(real_birth.size() == 1);
#endif
    for (const auto& t : real_birth)
        CHECK(sc::detail::is_rfc3339_utc(t));
}

TEST_CASE("discover file leg: a CERTIFICATE block over a key body gives no row and none of its bytes",
          "[certificates_discover_legs]") {
    // a PKCS#8-shaped DER under a CERTIFICATE label frames as one object but does not walk as a certificate:
    // with the real decoder no occ, cert, field or bytes row of it leaves the device, and the source is partial
    const std::string key_der = std::string("\x30\x14\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x08\x04\x06KEYKEY", 22);
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    write_file(root / "a_key.pem", pem("CERTIFICATE", key_der));
    write_file(root / "b_leaf.pem", pem("CERTIFICATE", raw_of(corpus::kRsaLeafHex)));
    const auto rows = driver_rows(root);
    REQUIRE_FALSE(rows.empty());
    CHECK(rows.back().contains("|coverage=partial|")); // the unreadable block is a gap, never a clean sweep
    std::size_t certs = 0, coverage_partial = 0;
    const std::string key_hex = sc::der::hex({reinterpret_cast<const unsigned char*>(key_der.data()), key_der.size()});
    for (const auto& r : rows) {
        if (r.starts_with("cert|")) ++certs;
        if (r.starts_with("coverage|") && r.find("|partial|unreadable_file|") != std::string::npos) ++coverage_partial;
        CHECK(r.find(key_hex) == std::string::npos);                    // not as bytes, not as a field
        CHECK(r.find(object_id_of(key_der)) == std::string::npos);      // not even its identity
    }
    CHECK(certs == 1);            // the real certificate after it is delivered
    CHECK(coverage_partial == 1);
}

TEST_CASE("discover file leg: a CERTIFICATE block holding a malformed certificate yields its cert, field and bytes rows",
          "[certificates_discover_legs]") {
    // the walk breaks inside an extension, after the validity period: a certificate a lenient consumer may still
    // load, so it is delivered as a failed decode with its exact bytes, never dropped for a gap
    const std::string bad = raw_of(corpus::kOverrunExtensionHex);
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    write_file(root / "a_bad.pem", pem("CERTIFICATE", bad));
    write_file(root / "b_leaf.pem", pem("CERTIFICATE", raw_of(corpus::kRsaLeafHex)));
    const auto rows = driver_rows(root);
    REQUIRE_FALSE(rows.empty());
    CHECK(rows.back().ends_with("|coverage=complete|gaps=0|not_attempted=0")); // nothing was left unread
    const std::string id = object_id_of(bad);
    std::size_t certs = 0, bad_cert = 0, bad_fields = 0, bad_bytes = 0;
    for (const auto& r : rows) {
        if (r.starts_with("cert|")) ++certs;
        if (r.starts_with("cert|" + id + "|") && r.find("failed") != std::string::npos) ++bad_cert;
        if (r.starts_with("field|" + id + "|")) ++bad_fields;
        if (r.starts_with("bytes|" + id + "|")) ++bad_bytes;
        CHECK(r.find("|partial|unreadable_file|") == std::string::npos);
    }
    CHECK(certs == 2);
    CHECK(bad_cert == 1);   // its cert row says the decode failed
    CHECK(bad_fields > 0);  // the fields read before the break
    CHECK(bad_bytes == 1);  // its exact bytes
}

TEST_CASE("discover file leg: a record-capped DER certificate file is delivered, a DER key, request or CRL file is not",
          "[certificates_discover_legs]") {
    // a certificate with 100,000 alternative names is over the 65,536-record cap: the walk stops there and the
    // file is still a certificate file, with its exact bytes, not a silent miss
    const auto raw = [](const corpus::Bytes& b) { return std::string(b.begin(), b.end()); };
    const std::string capped = raw(corpus::synthetic_cert(corpus::san_ext(100000)));
    // a version 2 CRL: its opening reads like a certificate's up to the validity period, then it is not one
    const corpus::Bytes algid = corpus::tlv(0x30, corpus::oid_of({0x2B, 0x65, 0x70}));
    const corpus::Bytes time = corpus::tlv(0x17, corpus::Bytes{'2', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'});
    const std::string crl = raw(corpus::tlv(
        0x30, corpus::cat({corpus::tlv(0x30, corpus::cat({corpus::tlv(0x02, corpus::Bytes{1}), algid,
                                                          corpus::tlv(0x30, corpus::tlv(0x31, corpus::cn_attr())), time, time})),
                           algid, corpus::tlv(0x03, corpus::Bytes(65, 0x22))})));
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    write_file(root / "capped.der", capped);
    write_file(root / "list.crl", crl);
    std::string bytes = capped;
    const auto parsed = cd::parse_cert_file("capped.der", bytes);
    REQUIRE(parsed.objects.size() == 1);
    CHECK(parsed.objects[0].der.size() == capped.size());
    std::string crl_bytes = crl;
    const auto none = cd::parse_cert_file("list.crl", crl_bytes);
    CHECK(none.objects.empty());
    CHECK(none.gaps.empty());
    const auto rows = driver_rows(root, std::size_t{1} << 28); // one slice holds all 65,536 records and the bytes
    const std::string id = object_id_of(capped);
    std::size_t cap_cert = 0, cap_bytes = 0;
    for (const auto& r : rows) {
        if (r.starts_with("cert|" + id + "|") && r.find("walk_stopped:record_cap") != std::string::npos) ++cap_cert;
        if (r.starts_with("bytes|" + id + "|")) ++cap_bytes;
        CHECK(r.find(object_id_of(crl)) == std::string::npos);
    }
    CHECK(cap_cert == 1);
    CHECK(cap_bytes > 0);
}

// ---- an object over 4 MiB in a file is delivered in pieces ----

namespace {

/// A certificate of exactly `target` bytes: one unknown extension grown to fit.
std::string grown_cert_of(std::size_t target) {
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

/// A key (a PKCS#8 shape) of `target` bytes: an opening that does not read as a certificate.
std::string grown_key_of(std::size_t target) {
    const corpus::Bytes k = corpus::tlv(0x30, corpus::cat({corpus::tlv(0x02, corpus::Bytes{0}),
                                                            corpus::tlv(0x30, corpus::oid_of({0x2B, 0x65, 0x70})),
                                                            corpus::tlv(0x04, corpus::Bytes(target - 40, 0x33))}));
    return std::string(k.begin(), k.end());
}

/// A file reader over the real leg that counts the reads of a file from its start (one read of a file is one such call)
/// and the most item bytes one chunk held.
struct Spied {
    cd::ReadFn read;
    std::shared_ptr<std::size_t> file_reads = std::make_shared<std::size_t>(0);
    std::shared_ptr<std::size_t> widest_chunk = std::make_shared<std::size_t>(0);
};

Spied spied_reader(const fs::path& root) {
    cd::FileLeg leg = real_leg();
    Spied out;
    leg.read_chunk = [inner = std::move(leg.read_chunk), reads = out.file_reads](const std::string& path, std::uint64_t offset,
                                                                                std::size_t max_bytes) {
        if (offset == 0)
            ++*reads;
        return inner(path, offset, max_bytes);
    };
    out.read = [inner = cd::file_reader(root_of(root), std::move(leg)), widest = out.widest_chunk](
                   const std::string& position, std::size_t max_items, std::size_t max_bytes) {
        cd::Chunk c = inner(position, max_items, max_bytes);
        std::size_t bytes = 0;
        for (const auto& i : c.items)
            bytes += i.bytes.size();
        *widest = (std::max)(*widest, bytes);
        return c;
    };
    return out;
}

/// The bytes of the pieces of `id`, in the order walked, and whether their offsets are the ones a walk of pieces gives.
struct Assembly {
    std::string bytes;
    std::size_t pieces = 0;
    bool offsets_in_order = true;
    std::uint64_t total = 0;
};

Assembly assembly_of(const Walked& walked, const std::string& id) {
    Assembly a;
    for (const auto& item : walked.items) {
        if (item.id != id)
            continue;
        a.offsets_in_order = a.offsets_in_order && item.piece_offset == a.bytes.size();
        a.bytes.append(reinterpret_cast<const char*>(item.bytes.data()), item.bytes.size());
        a.total = item.der_len;
        ++a.pieces;
    }
    return a;
}

std::size_t items_of(const Walked& walked, const std::string& id) {
    return static_cast<std::size_t>(std::ranges::count_if(walked.items, [&](const cd::Item& i) { return i.id == id; }));
}

bool has_gap(const std::vector<cd::SourceStatus>& gaps, std::string_view reason, std::string_view at) {
    return std::ranges::any_of(gaps, [&](const cd::SourceStatus& g) { return g.reason.view() == reason && g.at == at; });
}

} // namespace

TEST_CASE("discover file leg: a DER certificate file over 4 MiB is delivered in pieces, one read of the file for each",
          "[certificates_discover_legs][pieces][pieces_heavy]") {
    const std::string whole = grown_cert_of(5u << 20);
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    write_file(root / "big.der", whole);
    const std::string id = object_id_of(whole);

    const Spied spy = spied_reader(root);
    const Walked walked = walk_all(spy.read);
    REQUIRE(walked.failures.empty());
    const Assembly a = assembly_of(walked, id);
    REQUIRE(walked.items.size() == 2);
    CHECK(a.pieces == 2);
    CHECK(a.offsets_in_order);
    CHECK(a.total == whole.size());
    CHECK((a.bytes == whole)); // parenthesised: a failed compare of megabytes is never printed
    CHECK(walked.items[0].piece_offset == 0);
    CHECK(walked.items[1].piece_offset == sc::kPieceBytes);
    for (const auto& item : walked.items) {
        CHECK(item.pieced());
        CHECK(item.bytes.size() <= sc::kPieceBytes);
    }
    CHECK(walked.items[1].last_piece());
    CHECK_FALSE(walked.items[0].last_piece());
    CHECK(walked.gaps.empty());
    CHECK(*spy.file_reads == 2);                    // the file is read from its start once for each piece, never for the walk after the last
    CHECK(*spy.widest_chunk <= cd::kChunkBytes);    // and a piece is a chunk of its own
    CHECK(*spy.widest_chunk == sc::kPieceBytes);
}

TEST_CASE("discover file leg: the same position twice gives the same piece", "[certificates_discover_legs][pieces][pieces_heavy]") {
    const std::string whole = grown_cert_of(5u << 20);
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    write_file(root / "big.der", whole);
    const auto read = cd::file_reader(root_of(root), real_leg());
    const cd::Chunk first = read("", 256, 1u << 24);
    REQUIRE(first.ok);
    REQUIRE(first.items.size() == 1);
    REQUIRE_FALSE(first.finished);
    const cd::Chunk once = read(first.end_position, 256, 1u << 24);
    const cd::Chunk twice = read(first.end_position, 256, 1u << 24);
    REQUIRE(once.items.size() == 1);
    REQUIRE(twice.items.size() == 1);
    CHECK(once.items[0].piece_offset == sc::kPieceBytes);
    CHECK(twice.items[0].piece_offset == once.items[0].piece_offset);
    CHECK((twice.items[0].bytes == once.items[0].bytes));
    CHECK(twice.end_position == once.end_position);
    CHECK(once.items[0].position_before == first.end_position); // the piece names the place it was read from
}

TEST_CASE("discover file leg: an oversize PEM block among others is delivered in pieces between its whole neighbours",
          "[certificates_discover_legs][pieces][pieces_heavy]") {
    const std::string big = grown_cert_of(5u << 20);
    const std::string a = raw_of(corpus::kEd25519Hex), b = raw_of(corpus::kEcCaHex);
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    write_file(root / "a_before.pem", pem("CERTIFICATE", a));
    write_file(root / "bundle.pem", pem("CERTIFICATE", a) + "text between\n" + pem("CERTIFICATE", big) + pem("CERTIFICATE", b));
    write_file(root / "z_after.pem", pem("CERTIFICATE", b));

    const Spied spy = spied_reader(root);
    const Walked walked = walk_all(spy.read);
    REQUIRE(walked.failures.empty());
    CHECK(walked.gaps.empty());
    const Assembly pieces = assembly_of(walked, object_id_of(big));
    CHECK(pieces.pieces == 2);
    CHECK(pieces.offsets_in_order);
    CHECK(pieces.total == big.size());
    CHECK((pieces.bytes == big)); // decoded from the text, byte for byte
    // each neighbour is delivered once from its own file, and once more where the bundle holds it
    CHECK(items_of(walked, object_id_of(a)) == 2);
    CHECK(items_of(walked, object_id_of(b)) == 2);
    // the order of the walk: the file before, the bundle (block, the pieces, block), the file after
    std::vector<std::string> order;
    for (const auto& item : walked.items)
        order.push_back(fs::path(item.occ.store_or_path).filename().string() + ":" + (item.id == object_id_of(big) ? "big" : item.id == object_id_of(a) ? "a" : "b") +
                        (item.pieced() ? "@" + std::to_string(item.piece_offset) : ""));
    const std::vector<std::string> expected = {"a_before.pem:a", "bundle.pem:a", "bundle.pem:big@0",
                                               "bundle.pem:big@" + std::to_string(sc::kPieceBytes), "bundle.pem:b", "z_after.pem:b"};
    CHECK(order == expected);
    CHECK(*spy.widest_chunk <= cd::kChunkBytes);
}

TEST_CASE("discover file leg: a CERTIFICATE block over 4 MiB whose opening is a key gives no item and a gap, its neighbours are delivered",
          "[certificates_discover_legs][pieces][pieces_heavy]") {
    const std::string key = grown_key_of(5u << 20);
    const std::string a = raw_of(corpus::kEd25519Hex), b = raw_of(corpus::kEcCaHex);
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    const std::string path = (root / "bundle.pem").string();
    write_file(root / "bundle.pem", pem("CERTIFICATE", a) + pem("CERTIFICATE", key) + pem("CERTIFICATE", b));

    const Walked walked = walk_all(spied_reader(root).read);
    REQUIRE(walked.failures.empty());
    CHECK(items_of(walked, object_id_of(key)) == 0); // not a byte of it, not its identity
    for (const auto& item : walked.items)
        CHECK(item.bytes.size() < 4096);
    CHECK(items_of(walked, object_id_of(a)) == 1);
    CHECK(items_of(walked, object_id_of(b)) == 1);
    CHECK(has_gap(walked.gaps, "unreadable_file", path));
}

TEST_CASE("discover file leg: an object over 4 MiB of a kind that is not pieced is an item with over_object_bound and no bytes, never a gap",
          "[certificates_discover_legs][pieces][pieces_heavy]") {
    // the smallest size over the bound, read by a parser that offers the file as one OpenPGP object
    const std::string whole(sc::kMaxObjectBytes + 1, 'p');
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    write_file(root / "ring.pgp", whole);
    cd::FileRoot r = root_of(root);
    r.parse = [](const std::string&, std::string_view bytes, sc::Budget&) {
        cd::ParsedFile parsed;
        cd::FileObject o;
        o.kind = sc::Kind::openpgp;
        cd::assign_der(o, bytes);
        parsed.objects.push_back(std::move(o));
        return parsed;
    };
    const Walked walked = walk_all(cd::file_reader(std::move(r), real_leg()));
    REQUIRE(walked.failures.empty());
    REQUIRE(walked.items.size() == 1);
    CHECK(walked.items[0].over_object_bound);
    CHECK(walked.items[0].bytes.size() == 0); // not a byte of it
    CHECK(walked.items[0].der_len == whole.size());
    CHECK(walked.items[0].id == object_id_of(whole));
    CHECK(walked.gaps.empty()); // the object bound stands for it: no unreadable_file
}

TEST_CASE("discover file leg: a batch holds the property values of its files, and ends at a file boundary once the bytes and values reach the cap",
          "[certificates_discover_legs][pieces][pieces_heavy]") {
    // six files of one small certificate each and a 1 MiB property: the bytes alone are a few hundred, the values are 6 MiB
    const std::string small = raw_of(corpus::kEd25519Hex);
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    for (int i = 0; i < 6; ++i)
        write_file(root / ("f" + std::to_string(i) + ".der"), small);
    constexpr std::size_t kValue = 1u << 20;
    const auto reader = [&] {
        cd::FileRoot r = root_of(root);
        r.parse = [&small](const std::string&, std::string_view bytes, sc::Budget&) {
            cd::ParsedFile parsed;
            cd::FileObject o;
            cd::assign_der(o, bytes);
            o.props.push_back({"test.long", sc::FieldType::text, std::string(kValue, 'v'), kValue, false, false});
            parsed.objects.push_back(std::move(o));
            return parsed;
        };
        return cd::file_reader(std::move(r), real_leg());
    };
    // 2.5 MiB: the third file is the one that takes the batch over it, and the batch ends after it
    const cd::Chunk first = reader()("", 256, 5u << 19);
    REQUIRE(first.ok);
    CHECK(first.items.size() == 3);
    CHECK_FALSE(first.finished);
    for (const cd::Item& item : first.items)
        CHECK(item.bytes.size() < 1024); // the bytes alone would never have ended it
    // a cap past everything the six files hold delivers them in the one read (the control)
    const cd::Chunk all = reader()("", 256, 1u << 24);
    REQUIRE(all.ok);
    CHECK(all.items.size() == 6);
    CHECK(all.finished);
}

TEST_CASE("discover file leg: a DER file over 4 MiB that is a key is no certificate file at all",
          "[certificates_discover_legs][pieces][pieces_heavy]") {
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    write_file(root / "key.der", grown_key_of(5u << 20));
    const Walked walked = walk_all(spied_reader(root).read);
    CHECK(walked.items.empty());
    CHECK(walked.gaps.empty());
}

TEST_CASE("discover file leg: a file rewritten between two pieces restarts from its start with a changed gap that names it",
          "[certificates_discover_legs][pieces][pieces_heavy]") {
    const std::string big = grown_cert_of(5u << 20);
    const std::string a = raw_of(corpus::kEd25519Hex);
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    const std::string path = (root / "bundle.pem").string();
    write_file(root / "bundle.pem", pem("CERTIFICATE", a) + pem("CERTIFICATE", big));
    const auto read = cd::file_reader(root_of(root), real_leg());
    const cd::Chunk first = read("", 256, 1u << 24);
    REQUIRE(first.ok);
    REQUIRE(first.items.size() == 2); // the block before, then the first piece
    REQUIRE(first.items[1].pieced());
    CHECK(first.items[1].piece_offset == 0);
    REQUIRE_FALSE(first.finished);

    // control: the file as it was gives the second piece, and no gap
    const cd::Chunk same = read(first.end_position, 256, 1u << 24);
    REQUIRE(same.items.size() == 1);
    CHECK(same.items[0].piece_offset == sc::kPieceBytes);
    CHECK_FALSE(same.restarted);
    CHECK(same.gaps.empty());

    // the file is rewritten after the first piece was delivered: its stamp moved
    write_file(root / "bundle.pem", pem("CERTIFICATE", a) + pem("CERTIFICATE", big) + "# touched\n");
    const cd::Chunk after = read(first.end_position, 256, 1u << 24);
    REQUIRE(after.ok);
    CHECK(after.restarted);
    CHECK(has_gap(after.gaps, "changed", path));
    REQUIRE(after.items.size() == 2); // from the start of the file
    CHECK(after.items[0].id == object_id_of(a));
    CHECK(after.items[1].id == object_id_of(big));
    CHECK(after.items[1].piece_offset == 0); // never the second piece of the file the first read saw
}

TEST_CASE("discover file leg: a file that is a different size by the time its pieces are asked for is read from its start",
          "[certificates_discover_legs][pieces][pieces_heavy]") {
    // the same walk as above, with the count of objects (not the size of the file) the thing that moved
    const std::string big = grown_cert_of(5u << 20);
    const std::string a = raw_of(corpus::kEd25519Hex);
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    const std::string path = (root / "bundle.pem").string();
    write_file(root / "bundle.pem", pem("CERTIFICATE", big));
    const auto read = cd::file_reader(root_of(root), real_leg());
    const cd::Chunk first = read("", 256, 1u << 24);
    REQUIRE(first.items.size() == 1);
    // one more block after it, the file otherwise the same bytes: the position's count of objects does not match the file
    write_file(root / "bundle.pem", pem("CERTIFICATE", big) + pem("CERTIFICATE", a));
    const cd::Chunk after = read(first.end_position, 256, 1u << 24);
    CHECK(after.restarted);
    CHECK(has_gap(after.gaps, "changed", path));
    REQUIRE_FALSE(after.items.empty());
    CHECK(after.items[0].piece_offset == 0);
}

namespace {

/// `end` (a position a read of a file ended at) with the object it names and the byte offset into it replaced, the stamp and
/// the count of objects kept: a position that says the file is the one it was made at, and names another object, or an offset
/// past the one it holds. The file is as it was and so its stamp is, as it is when two files of one size and time swap.
std::string forged_position(const std::string& end, std::size_t skip, std::size_t piece_offset) {
    auto pos = cd::detail::decode_file_pos(end);
    REQUIRE(pos.has_value());
    pos->skip = skip;
    pos->piece = piece_offset;
    return cd::detail::encode_file_pos(*pos);
}

} // namespace

TEST_CASE("discover file leg: a piece offset past the end of the object at the position restarts the file, never a copy past the object",
          "[certificates_discover_legs][pieces][pieces_heavy]") {
    const std::string big = grown_cert_of(sc::kMaxObjectBytes + 1);
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    const std::string path = (root / "big.der").string();
    write_file(root / "big.der", big);
    const auto read = cd::file_reader(root_of(root), real_leg());
    const cd::Chunk first = read("", 256, 1u << 24);
    REQUIRE(first.items.size() == 1);
    REQUIRE_FALSE(first.finished);

    // control: the position as it was gives the rest of the object
    const cd::Chunk rest = read(first.end_position, 256, 1u << 24);
    REQUIRE(rest.items.size() == 1);
    CHECK(rest.items[0].piece_offset == sc::kPieceBytes);
    CHECK_FALSE(rest.restarted);

    // the same stamp and count, an offset that is past the end of the object that is there
    const cd::Chunk past = read(forged_position(first.end_position, 0, 2 * sc::kPieceBytes), 256, 1u << 24);
    REQUIRE(past.ok);
    CHECK(past.restarted);
    CHECK(has_gap(past.gaps, "changed", path));
    REQUIRE(past.items.size() == 1); // from the start of the file
    CHECK(past.items[0].id == object_id_of(big));
    CHECK(past.items[0].piece_offset == 0);
}

TEST_CASE("discover file leg: a piece offset is applied to the object at the position's skip and to no later object",
          "[certificates_discover_legs][pieces][pieces_heavy]") {
    // the position names the small certificate and an offset into it: the pieced object after it is not that object
    const std::string big = grown_cert_of(sc::kMaxObjectBytes + 1);
    const std::string a = raw_of(corpus::kEd25519Hex);
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    const std::string path = (root / "bundle.pem").string();
    write_file(root / "bundle.pem", pem("CERTIFICATE", a) + pem("CERTIFICATE", big));
    const auto read = cd::file_reader(root_of(root), real_leg());
    const cd::Chunk first = read("", 256, 1u << 24);
    REQUIRE(first.items.size() == 2); // the small certificate, then the first piece of the big one
    REQUIRE_FALSE(first.finished);

    // control: the position as it was gives the rest of the big one, as its second piece
    const cd::Chunk rest = read(first.end_position, 256, 1u << 24);
    REQUIRE(rest.items.size() == 1);
    CHECK(rest.items[0].id == object_id_of(big));
    CHECK(rest.items[0].piece_offset == sc::kPieceBytes);
    CHECK_FALSE(rest.restarted);

    const cd::Chunk swapped = read(forged_position(first.end_position, 0, sc::kPieceBytes), 256, 1u << 24);
    REQUIRE(swapped.ok);
    CHECK(swapped.restarted);
    CHECK(has_gap(swapped.gaps, "changed", path));
    REQUIRE(swapped.items.size() == 2); // from the start of the file: the small certificate, then the big one's first piece
    CHECK(swapped.items[0].id == object_id_of(a));
    CHECK(swapped.items[0].piece_offset == 0);
    CHECK(swapped.items[1].id == object_id_of(big));
    CHECK(swapped.items[1].piece_offset == 0); // never a later piece of it without its first
}

TEST_CASE("discover file leg: a piece offset into an object whose opening is no certificate restarts the file and delivers none of it",
          "[certificates_discover_legs][pieces][pieces_heavy]") {
    // the object at the position is over the bound and its opening is a key: no piece of it is offered at any offset
    const std::string key = grown_key_of(sc::kMaxObjectBytes + 64); // the key's own framing is a few dozen bytes
    REQUIRE(key.size() > sc::kMaxObjectBytes);
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    const std::string path = (root / "key.pem").string();
    write_file(root / "key.pem", pem("CERTIFICATE", key));
    const auto leg = real_leg();
    const auto stamp = leg.read_chunk(path, 0, 1).stamp; // the file is as it is: the stamp a position of it carries
    cd::detail::FilePos pos{};
    pos.skip = 0;
    pos.stamp = stamp;
    pos.count = 1;
    pos.piece = sc::kPieceBytes;
    const auto read = cd::file_reader(root_of(root), real_leg());
    const cd::Chunk chunk = read(cd::detail::encode_file_pos(pos), 256, 1u << 24);
    REQUIRE(chunk.ok);
    CHECK(chunk.restarted);
    CHECK(has_gap(chunk.gaps, "changed", path));
    CHECK(has_gap(chunk.gaps, "unreadable_file", path)); // read from its start, the opening is ruled and refused
    CHECK(chunk.items.empty());                           // no byte of the key at any offset
}

TEST_CASE("discover file leg: a DER file up to the 16 MiB window is pieced, one octet more is a walk_budget gap with nothing delivered",
          "[certificates_discover_legs][pieces][pieces_heavy]") {
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    const std::string path = (root / "ceiling.der").string();
    // one octet under the window: the read reaches the end of the file, so nothing about it is partial
    const std::string under = grown_cert_of(sc::kMaxPiecedObjectBytes - 1);
    write_file(root / "ceiling.der", under);
    const Walked below = walk_all(spied_reader(root).read);
    REQUIRE(below.failures.empty());
    const Assembly most = assembly_of(below, object_id_of(under));
    CHECK(most.pieces == 5); // 16 MiB less one octet, in pieces of 4080 KiB
    CHECK(most.offsets_in_order);
    CHECK((most.bytes == under));
    CHECK(below.gaps.empty());

    // exactly the window: the object is whole and pieced, but a read that spent its window has not seen the end of the file
    const std::string ceiling = grown_cert_of(sc::kMaxPiecedObjectBytes);
    write_file(root / "ceiling.der", ceiling);
    const Walked at = walk_all(spied_reader(root).read);
    REQUIRE(at.failures.empty());
    const Assembly all = assembly_of(at, object_id_of(ceiling));
    CHECK(all.pieces == 5);
    CHECK((all.bytes == ceiling));
    CHECK(has_gap(at.gaps, "walk_budget", path));

    const std::string over = grown_cert_of(sc::kMaxPiecedObjectBytes + 1);
    write_file(root / "ceiling.der", over);
    const Walked past = walk_all(spied_reader(root).read);
    CHECK(past.items.empty()); // the window ends inside the certificate: what was read is not one
    CHECK(has_gap(past.gaps, "walk_budget", path));
}

TEST_CASE("discover file leg: a PEM block over 16 MiB is not pieced, its neighbours still are delivered",
          "[certificates_discover_legs][pieces][pieces_heavy]") {
    // the framing budget ends at 16 MiB of decoded octets: the block cuts the scan, the blocks before it are delivered
    const std::string a = raw_of(corpus::kEd25519Hex);
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    write_file(root / "bundle.pem", pem("CERTIFICATE", a) + pem("CERTIFICATE", std::string(sc::kMaxPiecedObjectBytes + 3, 'q')));
    const Walked walked = walk_all(spied_reader(root).read);
    REQUIRE(walked.failures.empty());
    CHECK(items_of(walked, object_id_of(a)) == 1);
    CHECK(walked.items.size() == 1);
    CHECK_FALSE(walked.gaps.empty()); // partial: never a clean sweep
}

TEST_CASE("discover file leg: the POSIX leg's page listing is interrupted by the stop it is handed, and lists whole without one",
          "[certificates_discover_legs]") {
    yuzu::test::TempDir tmp("yuzu_test_certpagestop_");
    for (const char* name : {"a.pem", "b.pem", "c.pem"})
        write_file(tmp.path / "certs" / name, "x");
    const std::string dir = fs::canonical(tmp.path / "certs").string();
    const cd::FileLeg leg = cd::make_posix_file_leg({}, {});

    const cd::fsw::ListResult stopped = leg.fs.list_page(dir, {}, 100, [] { return true; });
    CHECK(stopped.cause == cd::fsw::ListError::interrupted); // the page the walker's deadline cut: nothing of it is used
    CHECK(stopped.entries.empty());
    CHECK(stopped.error); // a cut page is a failed listing to a caller that reads no cause, never an empty complete one

    const cd::fsw::ListResult whole = leg.fs.list_page(dir, {}, 100, [] { return false; }); // the control
    CHECK(whole.cause == cd::fsw::ListError::none);
    CHECK_FALSE(whole.error);
    std::vector<std::string> names;
    for (const auto& e : whole.entries)
        names.push_back(e.name);
    std::ranges::sort(names);
    CHECK(names == std::vector<std::string>{"a.pem", "b.pem", "c.pem"});
}

TEST_CASE("walk file leg: the held leg continues the directory pass a slice cut, and the reader counts the asks that moved it",
          "[certificates_discover_legs][kept_pass]") {
    // Real files, because this is the one proof that the held POSIX leg continues a kept directory pass and answers the new
    // call's stop hook across the pass's own ask boundary, which a fake page listing cannot show (the fake-leg tests cover
    // the driver's rules). 2,100 names: the pass asks its stop hook before the first name and then every 1,024 names, so a
    // hook that turns true at the third ask cuts it after 2,048 names, and a call that continues the pass asks no more
    // (names 2,049 to 2,100); fewer names do not reach the third ask. The directory is a yuzu_test_ TempDir, one small file
    // for each name.
    const std::string certificate = "-----BEGIN CERTIFICATE-----\nY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n";
    yuzu::test::TempDir tmp("yuzu_test_certkeptpass_");
    for (int i = 0; i < 2100; ++i)
        write_file(tmp.path / "certs" / ("f" + std::to_string(10000 + i) + ".pem"), certificate);
    const std::string root = fs::canonical(tmp.path / "certs").string();
    cd::walk_held_leg().drop();
    std::size_t page_asks = 0; // asks of the walker's hook that reached the pass, in the call being made
    std::size_t cut_at = 3;
    bool in_page = false;
    cd::FileLeg leg = cd::make_held_posix_file_leg(root, {}, {}, [&] { return in_page && page_asks >= cut_at; });
    REQUIRE(leg.keeps_pass); // the held leg continues the pass it was cut in
    const auto page = leg.fs.list_page;
    leg.fs.list_page = [&, page](const std::string& dir, const cd::fsw::ListFloor& floor, std::size_t cap,
                                 const std::function<bool()>& stop) {
        in_page = true;
        const std::function<bool()> asked = [&] {
            ++page_asks;
            return stop && stop();
        };
        auto result = page(dir, floor, cap, asked);
        in_page = false;
        return result;
    };
    cd::FileRoot file_root;
    file_root.id = "test:" + root;
    file_root.kind = "file";
    file_root.root = root;
    file_root.store_id = root;
    file_root.paged_dirs = true;
    file_root.parse = [](const std::string& name, std::string_view bytes, sc::Budget& budget) { return cd::parse_cert_file(name, bytes, budget); };
    const cd::Chunk first = cd::file_reader(file_root, leg)("", 256, 1u << 24);
    CHECK(page_asks == 3);
    REQUIRE(first.ok);
    CHECK_FALSE(first.finished);
    const auto at = cd::detail::decode_file_pos(first.end_position);
    REQUIRE(at.has_value());
    CHECK(at->passes == 1); // the pass moved: no try, the pass count is one
    CHECK(at->tries == 0);
    // the next call continues the kept pass: its hook is asked for names no earlier call asked at, here none
    cut_at = 1'000'000;
    page_asks = 0;
    const cd::Chunk second = cd::file_reader(file_root, leg)(first.end_position, 256, 1u << 24);
    CHECK(page_asks == 0); // a pass read again from its start would ask three times
    REQUIRE(second.ok);
    // the directory is read to its end: every file once, and no gap of a stall or a restart
    std::size_t delivered = first.items.size() + second.items.size();
    std::vector<cd::SourceStatus> gaps = first.gaps;
    gaps.insert(gaps.end(), second.gaps.begin(), second.gaps.end());
    bool finished = second.finished;
    std::string position = second.end_position;
    for (int reads = 0; !finished && reads < 20; ++reads) {
        const cd::Chunk next = cd::file_reader(file_root, leg)(position, 256, 1u << 24);
        REQUIRE(next.ok);
        delivered += next.items.size();
        gaps.insert(gaps.end(), next.gaps.begin(), next.gaps.end());
        finished = next.finished;
        position = next.end_position;
    }
    CHECK(finished);
    CHECK(delivered == 2100);
    CHECK(gaps.empty()); // no no_progress and no walk_budget
    cd::walk_held_leg().drop();
}

TEST_CASE("walk file leg: a folded network mount of the unit is a mount the held leg never opens, one it was not given is a directory",
          "[certificates_discover_legs]") {
    yuzu::test::TempDir tmp("yuzu_test_certfolded_");
    write_file(tmp.path / "share" / "a.pem", "x");
    write_file(tmp.path / "plain" / "b.pem", "x");
    const std::string root = fs::canonical(tmp.path).string();
    const std::string share = root + "/share";
    const std::string plain = root + "/plain";
    namespace fsw = ::yuzu::shared::fs_walk;
    cd::walk_held_leg().drop(); // no other test's leg is held under these roots
    const cd::FileLeg given = cd::make_held_posix_file_leg(root, {}, {share}, {});
    CHECK(given.root_state(share) == fsw::RootState::network_mount);
    CHECK(given.root_state(plain) == fsw::RootState::ok);
    const cd::FileLeg unlisted = cd::make_held_posix_file_leg(root, {}, {}, {}); // the control: the same tree, no folded list
    CHECK(unlisted.root_state(share) == fsw::RootState::ok);
    cd::walk_held_leg().drop();
}

#endif // !_WIN32

TEST_CASE("discover certificate files: a DER key file is not a certificate and a key block among certificates is not an object",
          "[certificates_discover_legs]") {
    // a PKCS#8-shaped DER (SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING }): it frames as one object, but
    // it does not walk as a certificate
    const std::string key_der = std::string("\x30\x14\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x08\x04\x06KEYKEY", 22);
    REQUIRE(sc::der_object_length({reinterpret_cast<const unsigned char*>(key_der.data()), key_der.size()}) ==
            std::optional<std::size_t>{key_der.size()});
    CHECK(cd::parse_cert_file("key.der", key_der).objects.empty());

    // a PEM with a key block: the certificate is found, the key block is no object
    const std::string cert_der = raw_of(corpus::kEd25519Hex);
    const std::string secret = "TOPSECRETKEYMATERIAL-TOPSECRETKEYMATERIAL";
    const std::string mixed = "-----BEGIN PRIVATE KEY-----\n" + yuzu::shared::base64_encode(secret) +
                              "\n-----END PRIVATE KEY-----\n" + pem("CERTIFICATE", cert_der);
    const auto parsed = cd::parse_cert_file("mixed.pem", mixed);
    REQUIRE(parsed.objects.size() == 1);
    CHECK(std::string(parsed.objects[0].der.begin(), parsed.objects[0].der.end()) == cert_der); // a copy, not an alias

    // a buffer that held only certificates is found whole
    CHECK(cd::parse_cert_file("c.pem", pem("CERTIFICATE", cert_der)).objects.size() == 1);

    // a file of keys only has no object and no gap
    std::string keys_only = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n";
    const auto none = cd::parse_cert_file("rsa.key", keys_only);
    CHECK(none.objects.empty());
    CHECK(none.gaps.empty());

    // a corrupt block is a gap, and a good block after it is still found
    std::string corrupt = "-----BEGIN CERTIFICATE-----\n@@@@\n-----END CERTIFICATE-----\n" + pem("CERTIFICATE", cert_der);
    const auto c = cd::parse_cert_file("c.pem", corrupt);
    CHECK(c.objects.size() == 1);
    REQUIRE(c.gaps.size() == 1);
    CHECK(c.gaps[0].reason.view() == "unreadable_file");

    // a real DER certificate file is one object at offset 0
    std::string der = cert_der;
    const auto one = cd::parse_cert_file("c.der", der);
    REQUIRE(one.objects.size() == 1);
    CHECK(one.objects[0].offset == 0);
}

TEST_CASE("discover file leg: file.birth comes from the creation time the read stamp carries, on every OS",
          "[certificates_discover_legs]") {
    // an injected listing, read and stamp (no temp tree, no OS call), so the Windows run executes the row logic
    // the real-host case above reaches only on a POSIX host
    const std::string text = pem("CERTIFICATE", raw_of(corpus::kRsaLeafHex));
    const auto birth_of = [&](std::optional<std::int64_t> reported) {
        cd::FileLeg leg;
        leg.fs.list = [](const std::string&, std::size_t) {
            cd::fsw::ListResult r;
            cd::fsw::DirEntry e;
            e.name = "leaf.pem";
            e.type = cd::fsw::DirEntry::Type::file;
            r.entries.push_back(std::move(e));
            return r;
        };
        leg.root_state = [](const std::string&) { return cd::fsw::RootState::ok; };
        leg.read_chunk = [&](const std::string&, std::uint64_t, std::size_t) {
            cd::rd::Chunk c;
            c.status = cd::rd::ReadStatus::ok;
            c.bytes = yuzu::shared::SecretBytes(std::string_view(text));
            c.eof = true;
            c.stamp.size = text.size();
            c.stamp.birth_s = reported;
            return c;
        };
        leg.fs.now = [] { return std::chrono::steady_clock::now(); };
        const cd::FileRoot root{"test:/certs", "trust", "/certs", "/certs",
                                [](const std::string& name, std::string_view bytes, yuzu::shared::cert::Budget&) { return cd::parse_cert_file(name, bytes); }};
        const cd::Chunk chunk = cd::file_reader(root, leg)("", 256, 1u << 24);
        REQUIRE(chunk.items.size() == 1);
        std::vector<std::string> out;
        for (const auto& p : chunk.items[0].occ.props)
            if (p.key == "file.birth")
                out.push_back(p.value);
        return out;
    };
    CHECK(birth_of(1600000000) == std::vector<std::string>{"2020-09-13T12:26:40Z"});
    CHECK(birth_of(std::nullopt).empty()); // no creation time reported: no row, and no stand-in
}

TEST_CASE("discover windows creation time: a FILETIME is whole Unix seconds and a zero one is no creation time",
          "[certificates_discover_legs]") {
    namespace fsw = yuzu::shared::fs_walk;
    constexpr std::uint64_t kUnixEpoch = 116444736000000000ULL; // 1970-01-01 as a FILETIME
    CHECK(fsw::birth_seconds_from_filetime(kUnixEpoch + 16000000000000000ULL) == std::optional<std::int64_t>{1600000000});
    CHECK(fsw::birth_seconds_from_filetime(kUnixEpoch) == std::optional<std::int64_t>{0}); // the epoch is a time
    CHECK(fsw::birth_seconds_from_filetime(kUnixEpoch + 9999999) == std::optional<std::int64_t>{0}); // rounded down
    CHECK_FALSE(fsw::birth_seconds_from_filetime(0).has_value()); // a volume that keeps none: absent, never 1601
}

TEST_CASE("discover file leg: a directory over the listing cap is skipped whole and reported partial, never paged",
          "[certificates_discover_legs]") {
    // the listing answers `truncated`, as a directory over the walker's cap does: no entry of it is read, the
    // source says `partial` with `walk_budget`, and the paged listing is never asked for
    std::size_t lists = 0, pages = 0, reads = 0;
    cd::FileLeg leg;
    leg.fs.list = [&](const std::string&, std::size_t) {
        ++lists;
        cd::fsw::ListResult r;
        r.truncated = true;
        return r;
    };
    leg.fs.list_page = [&](const std::string&, const cd::fsw::ListFloor&, std::size_t, const std::function<bool()>&) {
        ++pages;
        return cd::fsw::ListResult{};
    };
    leg.root_state = [](const std::string&) { return cd::fsw::RootState::ok; };
    leg.read_chunk = [&](const std::string&, std::uint64_t, std::size_t) {
        ++reads;
        return cd::rd::Chunk{};
    };
    leg.fs.now = [] { return std::chrono::steady_clock::now(); };
    const cd::FileRoot root{"test:/certs", "trust", "/certs", "/certs",
                            [](const std::string& name, std::string_view bytes, yuzu::shared::cert::Budget&) { return cd::parse_cert_file(name, bytes); }};
    const cd::Chunk chunk = cd::file_reader(root, leg)("", 256, 1u << 24);
    CHECK(chunk.ok);
    CHECK(chunk.items.empty());
    CHECK(chunk.finished);
    REQUIRE(chunk.gaps.size() == 1);
    CHECK(chunk.gaps[0].state == cd::CoverageState::partial);
    CHECK(chunk.gaps[0].reason.view() == "walk_budget");
    CHECK(lists == 1);
    CHECK(pages == 0);
    CHECK(reads == 0);
}

TEST_CASE("discover file leg: a root the check refuses says why, and no entry of it is listed or read",
          "[certificates_discover_legs]") {
    // the root state is injected (no temp tree, no OS call): a refused hop onto a network mount, a root the account may not
    // open, a link (a Windows junction is typed the same), a missing root, a file and any other failure
    struct Row {
        cd::fsw::RootState state;
        bool ok;
        cd::CoverageState coverage;
        std::string_view reason, complete_reason;
    };
    const Row rows[] = {
        {cd::fsw::RootState::network_mount, false, cd::CoverageState::not_attempted, "network_mount", ""},
        {cd::fsw::RootState::permission_denied, false, cd::CoverageState::inaccessible, "permission_denied", ""},
        {cd::fsw::RootState::is_link, false, cd::CoverageState::not_attempted, "root_is_link", ""},
        {cd::fsw::RootState::not_a_directory, false, cd::CoverageState::partial, "unreadable_directory", ""},
        {cd::fsw::RootState::other, false, cd::CoverageState::inaccessible, "read_failed", ""},
        {cd::fsw::RootState::not_found, true, cd::CoverageState::complete, "", "absent"},
    };
    for (const Row& r : rows) {
        std::size_t lists = 0, reads = 0;
        cd::FileLeg leg;
        leg.fs.list = [&](const std::string&, std::size_t) {
            ++lists;
            return cd::fsw::ListResult{};
        };
        leg.root_state = [&r](const std::string&) { return r.state; };
        leg.read_chunk = [&](const std::string&, std::uint64_t, std::size_t) {
            ++reads;
            return cd::rd::Chunk{};
        };
        leg.fs.now = [] { return std::chrono::steady_clock::now(); };
        const cd::FileRoot root{"test:/certs", "trust", "/certs", "/certs",
                                [](const std::string& name, std::string_view bytes, yuzu::shared::cert::Budget&) { return cd::parse_cert_file(name, bytes); }};
        const cd::Chunk chunk = cd::file_reader(root, leg)("", 256, 1u << 24);
        CHECK(chunk.ok == r.ok);
        CHECK(chunk.finished);
        CHECK(chunk.items.empty());
        if (!r.ok) {
            CHECK(chunk.failure.state == r.coverage);
            CHECK(chunk.failure.reason.view() == r.reason);
        }
        CHECK(chunk.complete_reason.view() == r.complete_reason);
        CHECK(lists == 0);
        CHECK(reads == 0);
    }
}

TEST_CASE("discover links: the text of a link resolves lexically against the directory it sits in", "[certificates_discover_legs]") {
    using cd::detail::inside_root;
    using cd::detail::link_target;
    CHECK(link_target("/etc/ssl/certs/a.pem", "/usr/share/ca/a.crt") == std::optional<std::string>{"/usr/share/ca/a.crt"});
    CHECK(link_target("/etc/ssl/certs/a.pem", "b.pem") == std::optional<std::string>{"/etc/ssl/certs/b.pem"});
    CHECK(link_target("/etc/ssl/certs/a.pem", "../../ca/a.crt") == std::optional<std::string>{"/etc/ca/a.crt"});
    CHECK(link_target("/etc/ssl/certs/a.pem", "./x//y/./z") == std::optional<std::string>{"/etc/ssl/certs/x/y/z"});
    CHECK(link_target("/etc/ssl/certs/a.pem", "/a/b/../c") == std::optional<std::string>{"/a/c"});
    CHECK(link_target("/etc/ssl/certs/a.pem", "/") == std::optional<std::string>{"/"});
    CHECK_FALSE(link_target("/etc/ssl/certs/a.pem", "../../../../../x").has_value()); // climbs above /
    CHECK_FALSE(link_target("/etc/ssl/certs/a.pem", "/..").has_value());
    CHECK_FALSE(link_target("/etc/ssl/certs/a.pem", "").has_value());
    CHECK_FALSE(link_target("/etc/ssl/certs/a.pem", std::string_view("a\0b", 3)).has_value());

    CHECK(inside_root("/etc/ssl/certs", "/etc/ssl/certs"));
    CHECK(inside_root("/etc/ssl/certs/x/y", "/etc/ssl/certs"));
    CHECK(inside_root("/usr/share/ca", "/usr/share/ca/")); // a root spelled with a trailing slash
    CHECK(inside_root("/usr/share/ca/mozilla/a.crt", "/usr/share/ca/"));
    CHECK_FALSE(inside_root("/etc/ssl/certsx", "/etc/ssl/certs")); // a component boundary, not a prefix
    CHECK_FALSE(inside_root("/etc/ssl", "/etc/ssl/certs"));
    CHECK_FALSE(inside_root("/pp", "/p"));
    CHECK(inside_root("/anything", "/"));
}

namespace {

/// A file root over `path` for the link tests: every file is read unless `admit` says otherwise.
cd::FileRoot link_test_root(const std::string& path, const std::string& kind, std::size_t depth = cd::kWalkDepth,
                            std::function<cd::Admit(const std::string&)> admit = {}) {
    cd::FileRoot root{"test:" + path, kind, path, path,
                      [](const std::string& name, std::string_view bytes, yuzu::shared::cert::Budget&) { return cd::parse_cert_file(name, bytes); }};
    root.depth = depth;
    root.admit = std::move(admit);
    return root;
}

} // namespace

TEST_CASE("discover links: a root reads the files below it the way its walk visits them", "[certificates_discover_legs]") {
    const auto only_pub = [](const std::string& name) { return name.ends_with(".pub") ? cd::Admit::read : cd::Admit::skip; };
    const cd::ReadRoot keys = cd::read_root_of(link_test_root("/keys", "machine", 1, only_pub));
    CHECK(keys.path == "/keys");
    CHECK(keys.kind == "machine");
    CHECK(keys.reads("/keys/a.pub"));
    CHECK(keys.reads("/keys/sub/a.pub")); // one level below the root: walked at depth 1
    CHECK_FALSE(keys.reads("/keys/sub/deeper/a.pub")); // one level past the depth the walk enters
    CHECK_FALSE(keys.reads("/keys/a.txt"));              // a name the root skips is never opened
    CHECK_FALSE(keys.reads("/keys"));                    // the root itself is no file of it
    CHECK_FALSE(keys.reads("/keys/"));
    CHECK_FALSE(keys.reads("/keysx/a.pub")); // a component boundary, not a prefix
    CHECK_FALSE(keys.reads("/other/a.pub"));
    // a directory the rule skips gives none of its files; the rule's own admit replaces the root's
    cd::FileRoot ruled = link_test_root("/r", "trust");
    const cd::DirRule skip{.skip = true};
    cd::DirRule only_pem;
    only_pem.admit = [](const std::string& name) { return name.ends_with(".pem") ? cd::Admit::read : cd::Admit::skip; };
    ruled.dir_rule = [&](std::string_view dir) -> const cd::DirRule* { return dir == "/r/skipped" ? &skip : dir == "/r/pem" ? &only_pem : nullptr; };
    const cd::ReadRoot r = cd::read_root_of(ruled);
    CHECK(r.reads("/r/a.crt"));
    CHECK_FALSE(r.reads("/r/skipped/a.crt"));
    CHECK(r.reads("/r/pem/a.pem"));
    CHECK_FALSE(r.reads("/r/pem/a.crt"));
    CHECK(cd::read_root_of(link_test_root("/", "trust")).reads("/etc/a.crt"));
    CHECK(cd::read_root_of(link_test_root("/certs/", "trust")).reads("/certs/a.crt")); // a root spelled with a trailing slash
}

TEST_CASE("discover links: a skipped link into a sibling root is read there, any other is a gap naming the link",
          "[certificates_discover_legs]") {
    // a trust directory of links, as a distribution's /etc/ssl/certs is: the leg lists links only, and answers each one's text
    const std::map<std::string, std::optional<std::string>> texts = {
        {"into_sibling", "/usr/share/ca-certificates/mozilla/a.crt"},
        {"into_self", "b.pem"},
        {"up_and_over", "../../../usr/share/ca-certificates/mozilla/c.crt"},
        {"outside", "/opt/elsewhere/d.crt"},
        {"climbs", "../../../../../../e.crt"},
        {"unread", std::nullopt},
    };
    std::size_t reads = 0, lists = 0;
    const auto make_leg = [&] {
        cd::FileLeg leg;
        leg.fs.list = [&](const std::string&, std::size_t) {
            ++lists;
            cd::fsw::ListResult r;
            for (const auto& [name, text] : texts) {
                cd::fsw::DirEntry e;
                e.name = name;
                e.type = cd::fsw::DirEntry::Type::link;
                r.entries.push_back(std::move(e));
            }
            return r;
        };
        leg.fs.read_link = [&](const std::string& dir, const std::string& name) {
            ++reads;
            CHECK(dir == "/etc/ssl/certs");
            return texts.at(name);
        };
        leg.root_state = [](const std::string&) { return cd::fsw::RootState::ok; };
        leg.fs.now = [] { return std::chrono::steady_clock::now(); };
        return leg;
    };
    const auto read_with = [&](std::shared_ptr<const std::vector<cd::ReadRoot>> roots) {
        cd::FileRoot root = link_test_root("/etc/ssl/certs", "trust");
        root.read_roots = std::move(roots);
        return cd::file_reader(root, make_leg())("", 256, 1u << 24);
    };

    const auto roots = std::make_shared<const std::vector<cd::ReadRoot>>(
        std::vector<cd::ReadRoot>{cd::read_root_of(link_test_root("/etc/ssl/certs", "trust")),
                                  cd::read_root_of(link_test_root("/usr/share/ca-certificates", "trust"))});
    const cd::Chunk chunk = read_with(roots);
    CHECK(chunk.ok);
    CHECK(chunk.finished);
    CHECK(chunk.items.empty());
    std::set<std::string> named;
    for (const auto& g : chunk.gaps) {
        CHECK(g.state == cd::CoverageState::partial);
        CHECK(g.reason.view() == "link_not_followed");
        named.insert(g.at);
    }
    // the three that resolve outside every root, or not at all, are named by the link's own path; the target is never named
    CHECK(named == std::set<std::string>{"/etc/ssl/certs/climbs", "/etc/ssl/certs/outside", "/etc/ssl/certs/unread"});
    CHECK(chunk.gaps.size() == 3);
    CHECK(reads == 6); // one read per skipped link

    // the same directory with no roots named, or with no link text on the leg, is exactly what it was: links skipped silently
    reads = 0;
    const cd::Chunk silent = read_with(nullptr);
    CHECK(silent.gaps.empty());
    CHECK(reads == 0);
    CHECK(read_with(std::make_shared<const std::vector<cd::ReadRoot>>()).gaps.empty());
    CHECK(reads == 0);
    CHECK(lists >= 3);
}

TEST_CASE("discover links: links past the walker's bound are one more gap with no path", "[certificates_discover_legs]") {
    cd::FileLeg leg;
    leg.fs.list = [](const std::string&, std::size_t) {
        cd::fsw::ListResult r;
        for (std::size_t i = 0; i < cd::fsw::kMaxOrderedLinks + 10; ++i) {
            cd::fsw::DirEntry e;
            e.name = "l" + std::to_string(100000 + i);
            e.type = cd::fsw::DirEntry::Type::link;
            r.entries.push_back(std::move(e));
        }
        return r;
    };
    leg.fs.read_link = [](const std::string&, const std::string&) { return std::optional<std::string>{"/certs/inside"}; }; // all inside
    leg.root_state = [](const std::string&) { return cd::fsw::RootState::ok; };
    leg.fs.now = [] { return std::chrono::steady_clock::now(); };
    cd::FileRoot root{"test:/certs", "trust", "/certs", "/certs",
                      [](const std::string& name, std::string_view bytes, yuzu::shared::cert::Budget&) { return cd::parse_cert_file(name, bytes); }};
    root.read_roots = std::make_shared<const std::vector<cd::ReadRoot>>(std::vector<cd::ReadRoot>{cd::read_root_of(root)});
    const cd::Chunk chunk = cd::file_reader(root, leg)("", 256, 1u << 24);
    REQUIRE(chunk.gaps.size() == 1); // every kept link is read in a root; the ten the walk did not keep are not known to be
    CHECK(chunk.gaps[0].reason.view() == "link_not_followed");
    CHECK(chunk.gaps[0].at.empty());
}

TEST_CASE("discover p11-kit parser: a label over 64 KiB is kept whole, and the object's long values stop at the ceiling",
          "[certificates_discover_legs][p11kit][props]") {
    const std::string der = raw_of(corpus::kEd25519Hex);
    const auto stanza = [&](const std::string& label, const std::string& server) {
        return "[p11-kit-object-v1]\nlabel: \"" + label + "\"\nnss-server-distrust-after: \"" + server + "\"\n" +
               pem("CERTIFICATE", der) + "\n";
    };
    const auto prop = [](const yuzu::certificates_p11kit::Object& o, std::string_view key) -> const sc::Prop* {
        const auto it = std::ranges::find_if(o.props, [&](const sc::Prop& p) { return p.key == key; });
        return it == o.props.end() ? nullptr : &*it;
    };
    // 64 KiB is inline; one octet more is kept whole as raw text
    const std::string edge(sc::kMaxPropBytes, 'e'), over(sc::kMaxPropBytes + 1, 'o');
    const auto at = yuzu::certificates_p11kit::parse(stanza(edge, "20240401000000Z"));
    REQUIRE(at.objects.size() == 1);
    CHECK((!prop(at.objects[0], "p11kit.label")->over_bound && prop(at.objects[0], "p11kit.label")->value == edge));
    const auto past = yuzu::certificates_p11kit::parse(stanza(over, "20240401000000Z"));
    REQUIRE(past.objects.size() == 1);
    const sc::Prop* label = prop(past.objects[0], "p11kit.label");
    CHECK((label->over_bound && label->pieced && label->len == over.size() && label->value == over));
    // a second long value of the same object that does not fit the ceiling keeps its length and no value
    const std::string three(3u * 1024 * 1024, 't'), two(2u * 1024 * 1024, 'w');
    const auto both = yuzu::certificates_p11kit::parse(stanza(three, two));
    REQUIRE(both.objects.size() == 1);
    CHECK(prop(both.objects[0], "p11kit.label")->pieced);
    const sc::Prop* server = prop(both.objects[0], "p11kit.distrust_after.server");
    CHECK((server->over_bound && !server->pieced && server->value.empty() && server->len == two.size()));
}

TEST_CASE("discover p11-kit parser: trust attributes, distrust-after times, and an object with no certificate",
          "[certificates_discover_legs]") {
    const std::string a = raw_of(corpus::kEd25519Hex), b = raw_of(corpus::kEcCaHex);
    const std::string text =
        "[p11-kit-object-v1]\n"
        "label: \"First CA\"\n"
        "trusted: true\n"
        "nss-server-distrust-after: \"20240401000000Z\"\n"
        "nss-email-distrust-after: \"20250101000000Z\"\n" +
        pem("CERTIFICATE", a) + "\n"
        "[p11-kit-object-v1]\n"
        "label: \"Second CA\"\n"
        "x-distrusted: true\n"
        "trusted: false\n"
        "nss-server-distrust-after: \"not a time\"\n" +
        pem("CERTIFICATE", b) + "\n"
        "[p11-kit-object-v1]\n"
        "label: \"An assertion\"\n"
        "class: x-trust-assertion\n"
        "[p11-kit-object-v1]\n"
        "label: \"Broken\"\n"
        "-----BEGIN CERTIFICATE-----\n@@@@\n-----END CERTIFICATE-----\n";
    const auto parsed = yuzu::certificates_p11kit::parse(text);
    REQUIRE(parsed.objects.size() == 3); // the assertion carries no certificate
    const auto prop = [](const yuzu::certificates_p11kit::Object& o, std::string_view key) -> const sc::Prop* {
        const auto it = std::ranges::find_if(o.props, [&](const sc::Prop& p) { return p.key == key; });
        return it == o.props.end() ? nullptr : &*it;
    };
    const auto& one = parsed.objects[0];
    CHECK(one.der == a);
    CHECK(prop(one, "p11kit.label")->value == "First CA");
    CHECK(prop(one, "p11kit.trusted")->value == "true");
    CHECK(prop(one, "p11kit.distrust_after.server")->value == "2024-04-01T00:00:00Z");
    CHECK(prop(one, "p11kit.distrust_after.server")->type == sc::FieldType::time);
    CHECK(prop(one, "p11kit.distrust_after.email")->value == "2025-01-01T00:00:00Z");
    CHECK(prop(one, "p11kit.distrusted") == nullptr);
    const auto& two = parsed.objects[1];
    CHECK(two.der == b);
    CHECK(prop(two, "p11kit.distrusted")->value == "true");
    CHECK(prop(two, "p11kit.trusted")->value == "false");
    CHECK(prop(two, "p11kit.distrust_after.server")->value == "not a time"); // as written when it does not parse
    CHECK(prop(two, "p11kit.distrust_after.server")->type == sc::FieldType::text);
    CHECK(parsed.objects[2].malformed);
    CHECK(parsed.objects[2].der.empty());
    // the offset names the block's BEGIN line in the file
    CHECK(text.substr(one.offset, 27) == "-----BEGIN CERTIFICATE-----");
    // through the file parser: only the p11-kit extension is read as p11-kit, and p11kit_only skips every other file
    std::string bytes = text;
    const auto file = cd::parse_cert_file("bundle.p11-kit", bytes);
    CHECK(file.objects.size() == 2);
    CHECK(has_prop(file.objects[0], "p11kit.label", "First CA"));
    REQUIRE(file.gaps.size() == 1); // the broken block
    std::string other = pem("CERTIFICATE", a);
    CHECK(cd::parse_cert_file("other.pem", other, /*p11kit_only=*/true).objects.empty());
    CHECK(cd::parse_cert_file("other.pem", other, /*p11kit_only=*/false).objects.size() == 1);
}

TEST_CASE("parse_cert_file: a PEM block over the object bound is an object named by its id and length, never held",
          "[certificates_discover][budget]") {
    std::string body(sc::kMaxObjectBytes + 1, 'a');
    std::string text = pem("CERTIFICATE", body);
    const auto parsed = cd::parse_cert_file("big.pem", text);
    CHECK(parsed.gaps.empty()); // not an unreadable block: a block over the bound
    REQUIRE(parsed.objects.size() == 1);
    CHECK(parsed.objects[0].der.empty());
    REQUIRE(parsed.objects[0].over_bound.has_value());
    CHECK(parsed.objects[0].over_bound->octets == body.size());
    CHECK(parsed.objects[0].over_bound->id == object_id_of(body));
    // the control: one octet less is held whole, with no identity of its own
    body.pop_back();
    text = pem("CERTIFICATE", body);
    const auto held = cd::parse_cert_file("big.pem", text);
    REQUIRE(held.objects.size() == 1);
    CHECK(held.objects[0].der.size() == body.size());
    CHECK_FALSE(held.objects[0].over_bound.has_value());
}

TEST_CASE("p11-kit: the stanzas are bounded by the read budget, and the file is partial with the budget's reason",
          "[certificates_discover][p11kit][budget]") {
    std::string text;
    const std::string stanza = "[p11-kit-object-v1]\nlabel: \"x\"\n" + pem("CERTIFICATE", "abc");
    for (std::size_t i = 0; i < sc::kMaxCertsPerSource; ++i)
        text += stanza;
    const auto exact = yuzu::certificates_p11kit::parse(text);
    CHECK(exact.objects.size() == sc::kMaxCertsPerSource);
    CHECK_FALSE(exact.cut); // the control: exactly the cap is whole
    text += stanza;
    const auto past = yuzu::certificates_p11kit::parse(text);
    CHECK(past.objects.size() == sc::kMaxCertsPerSource);
    CHECK(past.cut);
    const auto file = cd::parse_cert_file("big.p11-kit", text);
    CHECK(file.objects.size() == sc::kMaxCertsPerSource);
    REQUIRE(file.gaps.size() == 1);
    CHECK(file.gaps[0].state == cd::CoverageState::partial);
    CHECK(file.gaps[0].reason.view() == "resource_exhausted");
    // the action's stop ends the read between two stanzas and is the deadline's reason: each stanza asks it twice, once
    // for the stanza and once for its block
    int asked = 0;
    auto budget = sc::production_budget([&] { return ++asked > 4; });
    const auto stopped = yuzu::certificates_p11kit::parse(text, budget);
    CHECK(stopped.objects.size() == 2);
    CHECK(stopped.cut);
    CHECK(budget.stopped() == sc::BudgetStop::stop);
}

// ---- the Windows shell's decisions, as pure functions over plain data (they run on every OS) ----

namespace {

namespace wcs_ns = yuzu::agent::win;

wcs_ns::CertStoreItem store_item_of(const std::string& der, bool with_key, std::string provider = {}) {
    wcs_ns::CertStoreItem it;
    it.id = object_id_of(der);
    it.der.assign(der.begin(), der.end());
    it.der_len = der.size();
    if (with_key) {
        it.key_prov_info_present = true;
        it.key_provider = provider;
        it.key_container = "le-container";
        it.key_type = 24;
        it.key_spec = 2;
    }
    return it;
}

const sc::Prop* prop_of(const sc::Occurrence& occ, std::string_view key) {
    const auto it = std::ranges::find_if(occ.props, [&](const sc::Prop& p) { return p.key == key; });
    return it == occ.props.end() ? nullptr : &*it;
}

std::size_t count_props(const sc::Occurrence& occ, std::string_view key) {
    return static_cast<std::size_t>(std::ranges::count(occ.props, key, &sc::Prop::key));
}

} // namespace

TEST_CASE("discover windows mapping: a store context with a key provider answers present, with the provider",
          "[certificates_discover_legs][windows_blob]") {
    const std::string der = raw_of(corpus::kEd25519Hex);
    auto with_key = store_item_of(der, true, "Microsoft Software Key Storage Provider");
    wcs_ns::CertStoreProp friendly;
    friendly.id = 11;
    friendly.real_len = 8;
    friendly.bytes = {'M', 0, 'y', 0, 'C', 0, 'N', 0};
    with_key.props.push_back(friendly);
    wcs_ns::CertStoreProp over;
    over.id = 4000;
    over.real_len = static_cast<std::uint32_t>(wcs_ns::kMaxCertPiecedPropBytes + 1);
    over.over_bound = true;
    over.bytes = {0x41, 0x42, 0x43}; // a reader hands over no value for an over-bound property; if one arrived, it must not be copied
    with_key.props.push_back(over);
    const auto add = [&](std::uint32_t id, std::vector<std::uint8_t> bytes) {
        wcs_ns::CertStoreProp p;
        p.id = id;
        p.real_len = static_cast<std::uint32_t>(bytes.size());
        p.bytes = std::move(bytes);
        with_key.props.push_back(std::move(p));
    };
    add(13, {'D', 0, 's', 0, 'c', 0, 0, 0}); // CERT_DESCRIPTION_PROP_ID: UTF-16LE with its terminating NUL
    add(19, {1, 0, 0, 0});                   // CERT_ARCHIVED_PROP_ID: present means archived
    add(20, {1, 2, 3});                      // CERT_KEY_IDENTIFIER_PROP_ID
    std::vector<std::uint8_t> stamp;         // CERT_DATE_STAMP_PROP_ID: the FILETIME of 2025-01-01T00:00:00Z
    const std::uint64_t ticks = (1735689600ull + 11644473600ull) * 10000000ull;
    for (int i = 0; i < 8; ++i)
        stamp.push_back(static_cast<std::uint8_t>((ticks >> (8 * i)) & 0xFF));
    add(27, stamp);
    add(4001, {0xAA, 0xBB}); // an unlisted id: win.prop.<id>, its raw value as hex
    sc::Occurrence occ;
    win::live_props(with_key, occ);
    CHECK(count_props(occ, "key.association") == 1); // ONE key answer
    CHECK(prop_of(occ, "key.association")->value == "present");
    CHECK(prop_of(occ, "key.provider")->value == "Microsoft Software Key Storage Provider");
    CHECK(prop_of(occ, "key.exportable")->value == "unknown");
    CHECK(prop_of(occ, "key.note")->value == "key_may_since_have_been_deleted");
    CHECK(prop_of(occ, "win.key_prov.provider")->value == "Microsoft Software Key Storage Provider");
    CHECK(prop_of(occ, "win.key_prov.container")->value == "le-container");
    CHECK(prop_of(occ, "win.key_prov.type")->value == "24");
    CHECK(prop_of(occ, "win.key_prov.key_spec")->value == "2");
    CHECK(prop_of(occ, "win.friendly_name")->value == "MyCN");
    CHECK(prop_of(occ, "win.description")->value == "Dsc");
    CHECK(prop_of(occ, "win.archived")->value == "true");
    CHECK(prop_of(occ, "win.key_identifier")->value == "010203");
    CHECK(prop_of(occ, "win.key_identifier")->type == sc::FieldType::bytes);
    CHECK(prop_of(occ, "occ.added")->value == "2025-01-01T00:00:00Z");
    CHECK(prop_of(occ, "occ.added")->type == sc::FieldType::time);
    CHECK(prop_of(occ, "win.prop.4001")->value == "aabb");
    REQUIRE(prop_of(occ, "win.prop.4000") != nullptr);
    CHECK(prop_of(occ, "win.prop.4000")->over_bound); // the driver turns this into a partial source
    CHECK(prop_of(occ, "win.prop.4000")->value.empty()); // an over-bound property carries its real length, never a value
    CHECK(prop_of(occ, "win.prop.4000")->len == wcs_ns::kMaxCertPiecedPropBytes + 1);
    CHECK_FALSE(prop_of(occ, "win.prop.4000")->pieced);
    // no key provider information: none, and no provider rows
    sc::Occurrence plain;
    win::live_props(store_item_of(der, false), plain);
    CHECK(count_props(plain, "key.association") == 1);
    CHECK(prop_of(plain, "key.association")->value == "none");
    CHECK(prop_of(plain, "key.provider") == nullptr);
    CHECK(prop_of(plain, "win.key_prov.provider") == nullptr);
}

namespace {

/// A store property of `n` octets that the reader copied (a long one is copied raw up to the certificate's ceiling).
wcs_ns::CertStoreProp store_prop(std::uint32_t id, std::size_t n, std::uint8_t fill = 0x5a) {
    wcs_ns::CertStoreProp p;
    p.id = id;
    p.real_len = static_cast<std::uint32_t>(n);
    p.bytes.assign(n, fill);
    return p;
}

/// UTF-16LE of `n` copies of one BMP character.
std::vector<std::uint8_t> utf16le_of(char16_t c, std::size_t n) {
    std::vector<std::uint8_t> out;
    out.reserve(n * 2);
    for (std::size_t i = 0; i < n; ++i) {
        out.push_back(static_cast<std::uint8_t>(c & 0xFF));
        out.push_back(static_cast<std::uint8_t>(c >> 8));
    }
    return out;
}

} // namespace

TEST_CASE("discover windows mapping: a property of 64 KiB is hex and one octet more is kept whole as raw octets",
          "[certificates_discover_legs][windows_blob][props]") {
    auto item = store_item_of(raw_of(corpus::kEd25519Hex), false);
    item.props.push_back(store_prop(4010, sc::kMaxPropBytes));
    item.props.push_back(store_prop(4011, sc::kMaxPropBytes + 1));
    sc::Occurrence occ;
    win::live_props(item, occ);
    const auto* at = prop_of(occ, "win.prop.4010");
    REQUIRE(at != nullptr);
    std::string hex_of_fill;
    for (std::size_t i = 0; i < sc::kMaxPropBytes; ++i)
        hex_of_fill += "5a";
    CHECK((!at->over_bound && !at->pieced && at->len == sc::kMaxPropBytes && at->value == hex_of_fill));
    const auto* over = prop_of(occ, "win.prop.4011");
    REQUIRE(over != nullptr);
    CHECK((over->over_bound && over->pieced && over->len == sc::kMaxPropBytes + 1));
    CHECK((over->value == std::string(sc::kMaxPropBytes + 1, '\x5a'))); // the raw octets, not hex
}

TEST_CASE("discover windows mapping: the long properties of one certificate are kept up to 4 MiB in total",
          "[certificates_discover_legs][windows_blob][props]") {
    auto item = store_item_of(raw_of(corpus::kEd25519Hex), false);
    const std::size_t third = 3u * 1024 * 1024;
    item.props.push_back(store_prop(4020, third));
    item.props.push_back(store_prop(4021, sc::kMaxPiecedPropBytes - third));      // fills the ceiling exactly
    item.props.push_back(store_prop(4022, sc::kMaxPropBytes + 1));                 // nothing is left
    item.props.push_back(store_prop(4023, 12));                                    // a short value spends nothing
    sc::Occurrence occ;
    win::live_props(item, occ);
    CHECK(prop_of(occ, "win.prop.4020")->pieced);
    CHECK(prop_of(occ, "win.prop.4021")->pieced);
    const auto* refused = prop_of(occ, "win.prop.4022");
    REQUIRE(refused != nullptr);
    CHECK((refused->over_bound && !refused->pieced && refused->value.empty() && refused->len == sc::kMaxPropBytes + 1));
    CHECK((!prop_of(occ, "win.prop.4023")->over_bound && prop_of(occ, "win.prop.4023")->value.size() == 24));
}

TEST_CASE("discover windows mapping: a friendly name is ruled on its UTF-8 text, not on its UTF-16 bytes",
          "[certificates_discover_legs][windows_blob][props]") {
    auto item = store_item_of(raw_of(corpus::kEd25519Hex), false);
    wcs_ns::CertStoreProp ascii; // 80000 UTF-16 bytes, 40000 text bytes: inline text
    ascii.id = 11;
    ascii.bytes = utf16le_of(u'a', 40000);
    ascii.real_len = static_cast<std::uint32_t>(ascii.bytes.size());
    item.props.push_back(ascii);
    wcs_ns::CertStoreProp cjk; // 80000 UTF-16 bytes, 120000 text bytes: over 64 KiB, kept whole
    cjk.id = 13;
    cjk.bytes = utf16le_of(u'\u4e2d', 40000);
    cjk.real_len = static_cast<std::uint32_t>(cjk.bytes.size());
    item.props.push_back(cjk);
    sc::Occurrence occ;
    win::live_props(item, occ);
    const auto* name = prop_of(occ, "win.friendly_name");
    REQUIRE(name != nullptr);
    CHECK((!name->over_bound && !name->pieced && name->len == 40000 && name->value == std::string(40000, 'a')));
    const auto* description = prop_of(occ, "win.description");
    REQUIRE(description != nullptr);
    CHECK((description->over_bound && description->pieced && description->len == 120000));
    CHECK((description->value.size() == 120000 && description->value.substr(0, 3) == "\xe4\xb8\xad"));
}

TEST_CASE("discover windows mapping: a friendly name whose text is past the ceiling keeps its length and no value",
          "[certificates_discover_legs][windows_blob][props]") {
    auto item = store_item_of(raw_of(corpus::kEd25519Hex), false);
    wcs_ns::CertStoreProp big; // 4,000,000 UTF-16 bytes read whole by the reader, 6,000,000 bytes of text
    big.id = 11;
    big.bytes = utf16le_of(u'\u4e2d', 2000000);
    big.real_len = static_cast<std::uint32_t>(big.bytes.size());
    REQUIRE(big.bytes.size() <= wcs_ns::kMaxCertPiecedPropBytes);
    item.props.push_back(big);
    sc::Occurrence occ;
    win::live_props(item, occ);
    const auto* name = prop_of(occ, "win.friendly_name");
    REQUIRE(name != nullptr);
    CHECK((name->over_bound && !name->pieced && name->value.empty() && name->len == 6000000));
}

TEST_CASE("discover windows mapping: the reader's copy rule and the row layer's property rule agree",
          "[certificates_discover_legs][windows_blob][props]") {
    const std::uint64_t sizes[] = {0, 1, sc::kMaxPropBytes, sc::kMaxPropBytes + 1, 1u << 20, 3u << 20, sc::kMaxPiecedPropBytes - 1,
                                   sc::kMaxPiecedPropBytes, sc::kMaxPiecedPropBytes + 1};
    for (const std::uint64_t kept : sizes)
        for (const std::uint64_t cb : sizes) {
            INFO("cb " << cb << " kept " << kept);
            CHECK((wcs_ns::cert_prop_copied(cb, kept) == (sc::prop_fit(cb, kept) != sc::PropFit::over_bound)));
        }
}

TEST_CASE("discover windows mapping: a store's identity columns by location", "[certificates_discover_legs][windows_blob]") {
    using L = wcs_ns::CertStoreLocation;
    const auto machine = win::store_identity(L::LocalMachine, "machine", "Root");
    CHECK(machine.source_id == "win:LocalMachine\\Root");
    CHECK(machine.store_id == "LocalMachine\\Root");
    CHECK(machine.user.empty());
    CHECK(machine.container.empty());
    const auto users = win::store_identity(L::Users, "user", "S-1-5-21-1-2-3-1001\\My");
    CHECK(users.store_id == "Users\\S-1-5-21-1-2-3-1001\\My");
    CHECK(users.user == "S-1-5-21-1-2-3-1001");
    CHECK(users.container.empty());
    const auto service = win::store_identity(L::Services, "service", "Spooler\\My");
    CHECK(service.container == "Spooler");
    CHECK(service.user.empty());
    CHECK(win::store_identity(L::CurrentUser, "user", "My").user.empty()); // the current user is no SID name
    // the keyed item carries them, the dup index and the live properties
    auto k = win::store_item(store_item_of(raw_of(corpus::kEd25519Hex), false), users);
    CHECK(k.occ.user == "S-1-5-21-1-2-3-1001");
    CHECK(k.occ.source_kind == "user");
    CHECK(k.occ.store_id == users.store_id);
    CHECK(k.occ.store_or_path == users.store_id);
    CHECK(prop_of(k.occ, "key.association") != nullptr);
}

TEST_CASE("discover windows mapping: a store the system says is not there is complete and absent, not a failure",
          "[certificates_discover_legs][windows_blob]") {
    CHECK(win::open_status(2).state == cd::CoverageState::complete);
    CHECK(win::open_status(2).reason.view() == "absent");
    CHECK(win::open_status(5).state == cd::CoverageState::inaccessible);
    CHECK(win::open_status(5).reason.view() == "permission_denied");
    CHECK(win::open_status(1168).reason.view() == "open_failed");
    CHECK(win::open_status(0).reason.view() == "open_failed");
    // CryptoAPI's HRESULT spelling of the same codes (measured: a per-user SmartCardRoot store answers 0x80070005)
    CHECK(win::open_status(0x80070005u).state == cd::CoverageState::inaccessible);
    CHECK(win::open_status(0x80070005u).reason.view() == "permission_denied");
    CHECK(win::open_status(0x80070002u).state == cd::CoverageState::complete);
    CHECK(win::open_status(0x80070002u).reason.view() == "absent");
    CHECK(win::open_status(0x80004005u).reason.view() == "open_failed"); // another facility is not a Win32 code
    // through the driver: a source whose open answers 2 ends complete, with the reason shown, never partial
    cd::Source s;
    s.id = "win:CurrentUser\\SmartCardRoot";
    s.kind = "user";
    s.read = [](const std::string&, std::size_t, std::size_t) {
        cd::Chunk c;
        c.ok = false;
        c.failure = win::open_status(2);
        return c;
    };
    std::vector<cd::Source> plan = {s};
    const cd::Request req = cd::parse_request([](std::string_view) { return std::string{}; });
    cd::SliceEnv env;
    env.request = &req;
    env.make_plan = [&] { return plan; };
    env.key.value = [] {
        yuzu::shared::sealed_token::Key k{};
        k.fill(0x44);
        return k;
    }();
    env.decode = [](sc::Kind, std::span<const unsigned char> b, std::optional<std::int64_t> as_of, sc::Budget&) {
        return yuzu::cert_x509::decode_x509(b, as_of);
    };
    std::vector<std::string> rows;
    (void)cd::run_slice(env, [&](std::string_view r) { rows.emplace_back(r); });
    REQUIRE_FALSE(rows.empty());
    CHECK(rows.back().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
    CHECK(rows.front() == "coverage|win:CurrentUser\\SmartCardRoot|user|complete|absent|objects=0");
}

namespace {

win::ProfileFacts facts_of(std::vector<std::string> sids) {
    win::ProfileFacts f;
    f.list_ok = true;
    f.walk_complete = true;
    for (auto& sid : sids)
        f.records.push_back({std::move(sid)});
    return f;
}

constexpr const char* kSid1 = "S-1-5-21-111-222-333-1001";
constexpr const char* kSid2 = "S-1-5-21-111-222-333-1002";

const win::ProfileStep* step_of(const std::vector<win::ProfileStep>& steps, const std::string& id) {
    const auto it = std::ranges::find(steps, id, &win::ProfileStep::id);
    return it == steps.end() ? nullptr : &*it;
}

/// One slice of the real driver over a plan of sources that read nothing, as the shell builds them from the steps.
std::vector<std::string> plan_rows(const std::vector<win::ProfileStep>& steps) {
    std::vector<cd::Source> plan;
    for (const win::ProfileStep& step : steps) {
        cd::Source s;
        s.id = step.id;
        s.kind = "user";
        s.read = [status = step.status](const std::string&, std::size_t, std::size_t) {
            cd::Chunk c;
            c.ok = false;
            c.failure = status;
            return c;
        };
        plan.push_back(std::move(s));
    }
    const cd::Request req = cd::parse_request([](std::string_view) { return std::string{}; });
    cd::SliceEnv env;
    env.request = &req;
    env.make_plan = [&] { return plan; };
    env.key.value = [] {
        yuzu::shared::sealed_token::Key k{};
        k.fill(0x55);
        return k;
    }();
    env.decode = [](sc::Kind, std::span<const unsigned char> b, std::optional<std::int64_t> as_of, sc::Budget&) {
        return yuzu::cert_x509::decode_x509(b, as_of);
    };
    std::vector<std::string> rows;
    (void)cd::run_slice(env, [&](std::string_view r) { rows.emplace_back(r); });
    return rows;
}

} // namespace

TEST_CASE("discover windows profile plan: an unloaded profile is one not_attempted row and reads nothing",
          "[certificates_discover_legs][windows_blob]") {
    auto f = facts_of({kSid1});
    f.hku_names = {".DEFAULT"};
    const auto steps = win::plan_profiles(f);
    REQUIRE(steps.size() == 1);
    CHECK(steps[0].id == std::string("win:profile:") + kSid1);
    CHECK(steps[0].status.state == cd::CoverageState::not_attempted);
    CHECK(steps[0].status.reason.view() == "profile_hive_not_loaded");
    // through the driver: the one coverage row and the trailer, and no object of any kind
    const auto rows = plan_rows(steps);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0] == std::string("coverage|win:profile:") + kSid1 + "|user|not_attempted|profile_hive_not_loaded|objects=0");
    CHECK(rows[1].starts_with("discover|"));
    CHECK(rows[1].contains("|coverage=partial|"));
}

TEST_CASE("discover windows plan: a location that lists no stores is complete and absent, whichever way the API says so",
          "[certificates_discover_legs][windows_blob]") {
    const auto status = [](std::uint32_t error, bool cut, std::size_t names) { return win::location_status(error, cut, names); };
    // error 2 with no names, and TRUE with no names, are the same row
    for (const auto& s : {status(2, false, 0), status(0, false, 0), status(0x80070002u, false, 0)}) {
        REQUIRE(s.has_value());
        CHECK(s->state == cd::CoverageState::complete);
        CHECK(s->reason.view() == "absent");
    }
    // a refused or failed listing is that failure; a location with stores or a cut list makes no row of its own
    CHECK(status(5, false, 0)->reason.view() == "permission_denied");
    CHECK(status(1168, false, 0)->reason.view() == "open_failed");
    CHECK_FALSE(status(0, false, 3).has_value());
    CHECK_FALSE(status(0, true, 0).has_value());
    CHECK_FALSE(status(0, true, 3).has_value());
    // through the driver: the row, and a trailer that stays complete
    const auto rows = plan_rows({{"win:CurrentService", *status(0, false, 0)}});
    REQUIRE(rows.size() == 2);
    CHECK(rows[0] == "coverage|win:CurrentService|user|complete|absent|objects=0");
    CHECK(rows[1].contains("|coverage=complete|"));
}

namespace {
/// A store location's name listing as the system answered it.
yuzu::agent::win::CertStoreNames names_of(yuzu::agent::BoundedStatus status, std::uint32_t error, bool cut,
                                           std::vector<std::string> names) {
    yuzu::agent::win::CertStoreNames n;
    n.status = status;
    n.win_error = error;
    n.truncated = cut;
    n.names = std::move(names);
    return n;
}

/// The id and the status a status-only source answers with, as one string: `id|state|reason`.
std::string status_line(const cd::Source& s) {
    const cd::Chunk c = s.read("", 0, 0);
    const cd::SourceStatus& st = c.ok ? c.gaps.at(0) : c.failure;
    return s.id + "|" + std::string(yuzu::shared::cert::token(st.state)) + "|" + std::string(st.reason.view());
}
} // namespace

TEST_CASE("discover windows plan: one rule turns a location's name listing into status sources and a stores decision",
          "[certificates_discover_legs][windows_blob]") {
    using yuzu::agent::BoundedStatus;
    const auto listing = [](const yuzu::agent::win::CertStoreNames& n) { return win::location_listing("LocalMachine", "machine", n); };
    // the call never answered: the location is one failed source, nothing is opened
    for (const auto bounded : {BoundedStatus::TimedOut, BoundedStatus::Rejected}) {
        const auto l = listing(names_of(bounded, 0, false, {"My"}));
        REQUIRE(l.status.size() == 1);
        CHECK_FALSE(l.open_stores);
        CHECK(l.status[0].id == "win:LocalMachine");
        CHECK(l.status[0].kind == "machine");
        CHECK_FALSE(l.status[0].unanswered.empty());
    }
    // the system failed the listing: that failure, nothing opened; a listing with no store name: complete, absent
    auto l = listing(names_of(BoundedStatus::Completed, 5, false, {}));
    REQUIRE(l.status.size() == 1);
    CHECK_FALSE(l.open_stores);
    CHECK(status_line(l.status[0]) == "win:LocalMachine|inaccessible|permission_denied");
    l = listing(names_of(BoundedStatus::Completed, 0, false, {}));
    REQUIRE(l.status.size() == 1);
    CHECK_FALSE(l.open_stores);
    CHECK(status_line(l.status[0]) == "win:LocalMachine|complete|absent");
    // error 2 with no name is that same row, and a failure that came with names still opens no store
    l = listing(names_of(BoundedStatus::Completed, 2, false, {}));
    REQUIRE(l.status.size() == 1);
    CHECK_FALSE(l.open_stores);
    CHECK(status_line(l.status[0]) == "win:LocalMachine|complete|absent");
    l = listing(names_of(BoundedStatus::Completed, 5, false, {"My", "Root"}));
    REQUIRE(l.status.size() == 1);
    CHECK_FALSE(l.open_stores);
    CHECK(status_line(l.status[0]) == "win:LocalMachine|inaccessible|permission_denied");
    // a cut list names its own partial row beside the stores it did list, and stores are opened even when it lists none
    l = listing(names_of(BoundedStatus::Completed, 0, true, {"My"}));
    REQUIRE(l.status.size() == 1);
    CHECK(l.open_stores);
    CHECK(status_line(l.status[0]) == "win:LocalMachine:names|partial|walk_budget");
    l = listing(names_of(BoundedStatus::Completed, 0, true, {}));
    CHECK(l.open_stores);
    CHECK(l.status.size() == 1);
    // a plain listing adds no row: its stores are the whole answer
    l = listing(names_of(BoundedStatus::Completed, 0, false, {"My", "Root"}));
    CHECK(l.status.empty());
    CHECK(l.open_stores);
}

TEST_CASE("discover windows profile plan: a loaded profile is skipped only when the Users names carry it",
          "[certificates_discover_legs][windows_blob]") {
    auto f = facts_of({kSid1});
    f.hku_names = {kSid1, std::string(kSid1) + "_Classes"};
    f.users_store_sids = {kSid1}; // the live Users location carries its stores: no row here
    CHECK(win::plan_profiles(f).empty());
    // HKEY_USERS says loaded (a logon between the two reads) but the Users listing this plan read does not carry it
    f.users_store_sids = {};
    const auto steps = win::plan_profiles(f);
    REQUIRE(steps.size() == 1);
    CHECK(steps[0].id == std::string("win:profile:") + kSid1);
    CHECK(steps[0].status.state == cd::CoverageState::partial);
    CHECK(steps[0].status.reason.view() == "user_stores_absent");
    // a hive with only its Classes half loaded is no user hive either
    f.hku_names = {std::string(kSid1) + "_Classes"};
    const auto classes = win::plan_profiles(f);
    REQUIRE(classes.size() == 1);
    CHECK(classes[0].status.reason.view() == "user_stores_absent");
}

TEST_CASE("discover windows profile plan: a cut or failed profile list is a row, a service account is none",
          "[certificates_discover_legs][windows_blob]") {
    {
        win::ProfileFacts f; // ProfileList did not open
        const auto steps = win::plan_profiles(f);
        REQUIRE(steps.size() == 1);
        CHECK(steps[0].id == "win:profiles");
        CHECK(steps[0].status.state == cd::CoverageState::inaccessible);
        CHECK(steps[0].status.reason.view() == "read_failed");
    }
    {
        auto f = facts_of({});
        f.truncated = true;
        const auto steps = win::plan_profiles(f);
        REQUIRE(steps.size() == 1);
        CHECK(steps[0].id == "win:profiles:names");
        CHECK(steps[0].status.state == cd::CoverageState::partial);
        CHECK(steps[0].status.reason.view() == "walk_budget");
    }
    CHECK(win::plan_profiles(facts_of({"S-1-5-18"})).empty()); // the Services locations are its stores
}

TEST_CASE("discover windows profile plan: two unloaded profiles are two rows with two ids",
          "[certificates_discover_legs][windows_blob]") {
    const auto steps = win::plan_profiles(facts_of({kSid1, kSid2}));
    REQUIRE(steps.size() == 2);
    CHECK(steps[0].id != steps[1].id);
    CHECK(step_of(steps, std::string("win:profile:") + kSid1) != nullptr);
    CHECK(step_of(steps, std::string("win:profile:") + kSid2) != nullptr);
    CHECK(plan_rows(steps).size() == 3); // a coverage row each, and the trailer
}
TEST_CASE("discover windows profile walk: only a real end of the list is complete",
          "[certificates_discover_legs][windows_blob]") {
    CHECK(win::profile_walk_complete(259, 259)); // ERROR_NO_MORE_ITEMS under the cap
    CHECK(win::profile_walk_complete(0, 259));   // stopped at the cap and the probe found nothing further
    CHECK_FALSE(win::profile_walk_complete(5, 259));   // access denied mid-walk
    CHECK_FALSE(win::profile_walk_complete(234, 259)); // ERROR_MORE_DATA mid-walk
    CHECK_FALSE(win::profile_walk_complete(0, 5));     // the cap probe itself failed
    CHECK_FALSE(win::profile_walk_complete(0, 0));     // the cap probe found another profile
}

TEST_CASE("discover windows profile plan: a walk that ended on an error is a row beside the profiles it read",
          "[certificates_discover_legs][windows_blob]") {
    auto f = facts_of({kSid1, kSid2});
    f.walk_complete = false;
    f.hku_names = {".DEFAULT"};
    const auto steps = win::plan_profiles(f);
    REQUIRE(steps.size() == 3);
    const win::ProfileStep* list = step_of(steps, "win:profiles");
    REQUIRE(list != nullptr);
    CHECK(list->status.state == cd::CoverageState::inaccessible);
    CHECK(list->status.reason.view() == "read_failed");
    CHECK(step_of(steps, std::string("win:profile:") + kSid1) != nullptr);
    CHECK(step_of(steps, std::string("win:profile:") + kSid2) != nullptr);
}

TEST_CASE("discover windows profile plan: a failed walk is partial even when every profile it read is covered",
          "[certificates_discover_legs][windows_blob]") {
    auto f = facts_of({kSid1});
    f.walk_complete = false;
    f.hku_names = {kSid1};
    f.users_store_sids = {kSid1}; // the profile read before the fault is covered: nothing else to report
    const auto steps = win::plan_profiles(f);
    REQUIRE(steps.size() == 1);
    CHECK(steps[0].id == "win:profiles");
    const auto rows = plan_rows(steps);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0] == "coverage|win:profiles|user|inaccessible|read_failed|objects=0");
    CHECK(rows[1].contains("|coverage=partial|"));
}

TEST_CASE("discover windows profile plan: a cut list is the names row alone, not also a failed walk",
          "[certificates_discover_legs][windows_blob]") {
    auto f = facts_of({});
    f.walk_complete = false; // a cut list is what the cap leaves: last_rc 0 and a probe that found another
    f.truncated = true;
    const auto steps = win::plan_profiles(f);
    REQUIRE(steps.size() == 1);
    CHECK(steps[0].id == "win:profiles:names");
}

// ---- the macOS keychain mappings ----

TEST_CASE("discover macos mapping: a keychain certificate carries its label, dates and key answer",
          "[certificates_discover_legs]") {
    namespace ya = yuzu::agent;
    ya::KeychainItem it;
    it.id = std::string(64, 'a');
    it.der = {1, 2, 3};
    it.der_len = 3;
    it.dup_index = 1;
    it.label = "My Cert";
    it.created = 1735689600;  // 2025-01-01T00:00:00Z
    it.modified = 1767225600; // 2026-01-01T00:00:00Z
    it.key_association = ya::KeychainKeyAssociation::present;
    const auto k = cd::keychain_item(it, "machine", "mac:/Library/Keychains/System.keychain",
                                     "/Library/Keychains/System.keychain");
    CHECK(k.id == it.id);
    CHECK(k.dup_index == 1);
    CHECK(k.occ.alias == "My Cert");
    CHECK(k.occ.store_id == "/Library/Keychains/System.keychain");
    CHECK(k.occ.discriminator == "1");
    CHECK(prop_of(k.occ, "mac.label")->value == "My Cert");
    CHECK(prop_of(k.occ, "occ.added")->value == "2025-01-01T00:00:00Z");
    CHECK(prop_of(k.occ, "occ.modified")->value == "2026-01-01T00:00:00Z");
    CHECK(prop_of(k.occ, "occ.added")->type == sc::FieldType::time);
    CHECK(count_props(k.occ, "key.association") == 1);
    CHECK(prop_of(k.occ, "key.association")->value == "present");
    // the other two answers, and a keychain item with no dates or label
    it.key_association = ya::KeychainKeyAssociation::none;
    it.created.reset();
    it.modified.reset();
    it.label.clear();
    const auto none = cd::keychain_item(it, "trust", "mac:x", "/x");
    CHECK(prop_of(none.occ, "key.association")->value == "none");
    CHECK(prop_of(none.occ, "occ.added") == nullptr);
    CHECK(prop_of(none.occ, "occ.modified") == nullptr);
    CHECK(prop_of(none.occ, "mac.label") == nullptr);
    CHECK(none.occ.source_kind == "trust");
    it.key_association = ya::KeychainKeyAssociation::unknown;
    CHECK(prop_of(cd::keychain_item(it, "machine", "mac:x", "/x").occ, "key.association")->value == "unknown");
    // a label the read found past the long-property ceiling follows the one rule: its real length, no value, over_bound set. The
    // read builds no text for it, so the label is empty and the flag and the length are what the mapping sees
    it.label.clear();
    it.label_over_bound = true;
    it.label_length = sc::kMaxPiecedPropBytes + 1;
    const auto big = cd::keychain_item(it, "machine", "mac:x", "/x");
    REQUIRE(prop_of(big.occ, "mac.label") != nullptr);
    CHECK(prop_of(big.occ, "mac.label")->over_bound);
    CHECK_FALSE(prop_of(big.occ, "mac.label")->pieced);
    CHECK(prop_of(big.occ, "mac.label")->value.empty());
    CHECK(prop_of(big.occ, "mac.label")->len == sc::kMaxPiecedPropBytes + 1);
    it.label_over_bound = false;
    it.label = std::string(sc::kMaxPropBytes, 'L'); // exactly the bound is still a value
    it.label_length = sc::kMaxPropBytes;
    const auto whole = cd::keychain_item(it, "machine", "mac:x", "/x");
    CHECK_FALSE(prop_of(whole.occ, "mac.label")->over_bound);
    CHECK(prop_of(whole.occ, "mac.label")->value.size() == sc::kMaxPropBytes);
}

TEST_CASE("discover macos mapping: a label over 64 KiB is kept whole as raw text, up to the long-property ceiling",
          "[certificates_discover_legs][props]") {
    namespace ya = yuzu::agent;
    ya::KeychainItem it;
    it.id = std::string(64, 'c');
    it.der = {1};
    it.der_len = 1;
    it.label = std::string(sc::kMaxPropBytes + 1, 'L');
    it.label_length = it.label.size();
    const auto over = cd::keychain_item(it, "machine", "mac:x", "/x");
    const auto* p = prop_of(over.occ, "mac.label");
    REQUIRE(p != nullptr);
    CHECK((p->over_bound && p->pieced && p->len == sc::kMaxPropBytes + 1 && p->value == it.label));
    it.label = std::string(sc::kMaxPiecedPropBytes, 'M'); // the whole ceiling in one label
    it.label_length = it.label.size();
    const auto whole = cd::keychain_item(it, "machine", "mac:x", "/x");
    CHECK((prop_of(whole.occ, "mac.label")->pieced && prop_of(whole.occ, "mac.label")->value == it.label));
}

TEST_CASE("discover macos mapping: constraint texts over 64 KiB are kept whole while the certificate's long ones fit the ceiling",
          "[certificates_discover_legs][props]") {
    namespace ya = yuzu::agent;
    ya::TrustSettingsItem it;
    it.id = std::string(64, 'd');
    it.der = {9};
    it.der_len = 1;
    it.constraints = {"result=1", std::string(sc::kMaxPropBytes + 1, 'a'), std::string(3u * 1024 * 1024, 'b'),
                      std::string(sc::kMaxPiecedPropBytes, 'c')}; // the last does not fit next to the two before it
    const auto k = cd::trust_item(it, "system", "mac:trust:system");
    REQUIRE(k.occ.props.size() == 4);
    CHECK((!k.occ.props[0].over_bound && k.occ.props[0].value == "result=1"));
    CHECK((k.occ.props[1].pieced && k.occ.props[1].len == sc::kMaxPropBytes + 1));
    CHECK((k.occ.props[2].pieced && k.occ.props[2].len == 3u * 1024 * 1024));
    CHECK((k.occ.props[3].over_bound && !k.occ.props[3].pieced && k.occ.props[3].value.empty() &&
           k.occ.props[3].len == sc::kMaxPiecedPropBytes));
}

TEST_CASE("discover macos mapping: the keychain reader's text rule and the row layer's property rule agree",
          "[certificates_discover_legs][props]") {
    namespace ya = yuzu::agent;
    const std::uint64_t sizes[] = {0, 1, sc::kMaxPropBytes, sc::kMaxPropBytes + 1, 1u << 20, 3u << 20, sc::kMaxPiecedPropBytes - 1,
                                   sc::kMaxPiecedPropBytes, sc::kMaxPiecedPropBytes + 1};
    for (const std::uint64_t kept : sizes)
        for (const std::uint64_t len : sizes) {
            INFO("len " << len << " kept " << kept);
            CHECK((ya::keychain_text_kept(len, kept) == (sc::prop_fit(len, kept) != sc::PropFit::over_bound)));
        }
}

TEST_CASE("discover macos mapping: a trust-settings certificate carries one property per constraint",
          "[certificates_discover_legs]") {
    namespace ya = yuzu::agent;
    ya::TrustSettingsItem it;
    it.id = std::string(64, 'b');
    it.der = {9};
    it.der_len = 1;
    it.constraints = {"result=trustRoot;policy=ssl", "trusted_for_all"};
    const auto k = cd::trust_item(it, "admin", "mac:trust:admin");
    CHECK(k.occ.source_kind == "trust");
    CHECK(k.occ.store_id == "TrustSettings\\admin");
    CHECK(k.occ.store_or_path == "TrustSettings\\admin");
    CHECK(count_props(k.occ, "mac.trust.admin") == 2);
    CHECK(k.occ.props[0].value == "result=trustRoot;policy=ssl");
}

// ---- the leg `walk` keeps between slices: the rules that release it ----

namespace {

/// The held leg over a fake clock: a leg that tells when it is destroyed (`alive`).
struct HeldRig {
    using Clock = cd::HeldLeg::Clock;
    cd::HeldLeg held{cd::kWalkHeldIdleLimit};
    Clock::time_point now{Clock::time_point{} + std::chrono::hours(1)};
    std::weak_ptr<void> leg;

    void take(const std::string& key) {
        (void)held.take(key, now, [this] {
            auto made = std::make_shared<int>(1);
            leg = made;
            return std::static_pointer_cast<void>(made);
        });
    }
    [[nodiscard]] bool alive() const { return !leg.expired(); }
    /// What run_walk does before a slice: the entry rule, over the holder's own expiry.
    void enter(bool slot_busy, bool cursor_empty) {
        if (cd::release_before_slice(slot_busy, cursor_empty, [this] { return held.expired(now); }))
            held.drop();
    }
};

} // namespace

TEST_CASE("held leg: the entry rule releases a leg for a new pass or an expired one, never for a call refused the slot",
          "[certificates_discover_legs][held_leg]") {
    CHECK(cd::release_before_slice(false, true, [] { return false; }));          // no cursor: a new pass
    CHECK(cd::release_before_slice(false, false, [] { return true; }));          // unused past the idle limit
    CHECK(cd::release_before_slice(false, true, [] { return true; }));
    CHECK_FALSE(cd::release_before_slice(false, false, [] { return false; }));   // a slice that continues a pass
    CHECK_FALSE(cd::release_before_slice(true, true, [] { return true; }));      // refused the slot: it does not own the leg
    CHECK_FALSE(cd::release_before_slice(true, false, [] { return true; }));

    // A call refused the slot never asks whether the leg expired: the slot's owner is changing it.
    int asked = 0;
    CHECK_FALSE(cd::release_before_slice(true, false, [&asked] { ++asked; return true; }));
    CHECK(asked == 0);
    CHECK(cd::release_before_slice(false, false, [&asked] { ++asked; return true; }));
    CHECK(asked == 1);

    HeldRig r;
    r.take("plan");
    REQUIRE(r.alive());
    r.now += std::chrono::minutes(1);
    r.enter(false, false); // continuing slice, within the idle limit: kept
    CHECK(r.alive());
    r.enter(true, true); // busy call: nothing touched
    CHECK(r.alive());
    r.enter(false, true); // a new pass
    CHECK_FALSE(r.alive());
    CHECK_FALSE(r.held.holds());

    r.take("plan");
    REQUIRE(r.alive());
    r.now += cd::kWalkHeldIdleLimit; // exactly the limit: still held
    r.enter(false, false);
    CHECK(r.alive());
    r.now += std::chrono::seconds(1); // past it
    r.enter(false, false);
    CHECK_FALSE(r.alive());
}

TEST_CASE("held leg: a slice that continues a pass keeps the leg and a refused cursor or a failed slice releases it",
          "[certificates_discover_legs][held_leg]") {
    for (const char* status : {"complete", "partial", "busy", "walk_in_progress"})
        CHECK(cd::leaves_pass_to_continue(status));
    CHECK_FALSE(cd::leaves_pass_to_continue("invalid"));
    CHECK_FALSE(cd::leaves_pass_to_continue("internal_error"));

    HeldRig r;
    r.take("plan");
    REQUIRE(r.alive());
    {
        cd::HeldLegRelease release(r.held, true);
        release.settle("partial"); // a pass to continue
    }
    CHECK(r.alive());
    r.take("plan"); // the next slice takes the same leg, not a new one
    CHECK(r.alive());
    {
        cd::HeldLegRelease release(r.held, true);
        release.settle("invalid");
    }
    CHECK_FALSE(r.alive());

    r.take("plan");
    {
        cd::HeldLegRelease release(r.held, true);
        release.settle("internal_error");
    }
    CHECK_FALSE(r.alive());

    r.take("plan");
    try { // a slice that throws never settles
        cd::HeldLegRelease release(r.held, true);
        throw std::runtime_error("slice");
    } catch (const std::runtime_error&) {
    }
    CHECK_FALSE(r.alive());

    r.take("plan"); // shutdown: a holder of the slot that has no slice to settle
    {
        const cd::HeldLegRelease release(r.held, true);
    }
    CHECK_FALSE(r.alive());
}

TEST_CASE("held leg: a call that does not own the slot never releases it, whatever its slice answers",
          "[certificates_discover_legs][held_leg]") {
    HeldRig r;
    r.take("plan");
    for (const char* status : {"invalid", "internal_error", "busy"}) {
        {
            cd::HeldLegRelease release(r.held, false);
            release.settle(status);
        }
        CHECK(r.alive());
    }
    {
        const cd::HeldLegRelease release(r.held, false); // shutdown while a walk holds the slot
    }
    CHECK(r.alive());
    CHECK(r.held.holds());
}

TEST_CASE("kept carry: only an answer that may continue and carries a cursor leaves the carry for the next call",
          "[certificates_discover_legs][held_leg][kept_carry]") {
    for (const char* status : {"ok", "busy", "partial"}) {
        CHECK(cd::leaves_carry_to_continue(status, true));
        CHECK_FALSE(cd::leaves_carry_to_continue(status, false)); // an answer with no cursor: nothing to continue
    }
    CHECK_FALSE(cd::leaves_carry_to_continue("invalid", true));        // a refused cursor
    CHECK_FALSE(cd::leaves_carry_to_continue("internal_error", true)); // a failed slice

    using Holder = yuzu::shared::fs_walk::KeptLeg<int>;
    Holder held{std::chrono::minutes(5)};
    const Holder::Clock::time_point now = Holder::Clock::time_point{} + std::chrono::hours(1);
    const auto fill = [&] { (void)held.take("key", now, [] { return 7; }); };

    fill();
    {
        cd::KeptRelease<Holder> release(held, true);
        release.settle(true);
    }
    CHECK(held.holds());
    {
        cd::KeptRelease<Holder> release(held, true);
        release.settle(false);
    }
    CHECK_FALSE(held.holds());

    fill();
    try { // a slice that throws never settles
        cd::KeptRelease<Holder> release(held, true);
        throw std::runtime_error("slice");
    } catch (const std::runtime_error&) {
    }
    CHECK_FALSE(held.holds());

    fill();
    {
        cd::KeptRelease<Holder> release(held, false); // a call that does not own the slot touches nothing
        release.settle(false);
    }
    CHECK(held.holds());
    {
        const cd::KeptRelease<Holder> release(held, true, true); // a call that starts anew drops it at construction
        CHECK_FALSE(held.holds());
    }
}

namespace {

cd::CarriedChunk carried_of(std::size_t n, const std::string& end) {
    cd::CarriedChunk c;
    for (std::size_t i = 0; i < n; ++i) {
        cd::Item item;
        item.id = "i" + std::to_string(i);
        item.position_before = "p" + std::to_string(i);
        c.items.push_back(std::move(item));
    }
    c.end_position = end;
    return c;
}

} // namespace

TEST_CASE("kept carry: the holder hands a carry over once, under its own key only, and forgets it for any other key",
          "[certificates_discover_legs][held_leg][kept_carry]") {
    cd::CarryHolder held{cd::kWalkHeldIdleLimit};
    cd::HeldCarry slot(held);
    const std::string k1 = cd::carry_key("token-1");
    const std::string k2 = cd::carry_key("token-2");

    CHECK_FALSE(slot.take(k1).has_value()); // nothing kept
    slot.keep(k1, carried_of(3, "end-1"));
    auto taken = slot.take(k1);
    REQUIRE(taken.has_value());
    CHECK(taken->items.size() == 3);
    CHECK(taken->end_position == "end-1");
    CHECK_FALSE(slot.take(k1).has_value()); // handed over once

    slot.keep(k1, carried_of(2, "end-2"));
    CHECK_FALSE(slot.take(k2).has_value()); // another token finds nothing
    CHECK_FALSE(slot.take(k1).has_value()); // and what was kept is gone

    slot.keep(k1, carried_of(2, "first"));
    slot.keep(k1, carried_of(4, "second")); // the same key again: the later carry is the one kept
    taken = slot.take(k1);
    REQUIRE(taken.has_value());
    CHECK(taken->items.size() == 4);
    CHECK(taken->end_position == "second");

    slot.keep(k1, carried_of(1, "old"));
    slot.keep(k2, carried_of(5, "new")); // a carry under another key replaces the held one
    CHECK_FALSE(slot.take(k1).has_value());
    slot.keep(k2, carried_of(5, "new"));
    CHECK(slot.take(k2).has_value());
}

TEST_CASE("held leg: a plan under another key replaces the leg, and the first leg is closed by the time the second is built",
          "[certificates_discover_legs][held_leg]") {
    HeldRig r;
    r.take("root-a");
    const std::weak_ptr<void> first = r.leg;
    REQUIRE_FALSE(first.expired());
    r.now += std::chrono::minutes(1);
    r.take("root-a"); // the same plan: the same leg
    CHECK_FALSE(first.expired());
    r.take("root-b"); // another plan
    CHECK(first.expired());
    CHECK(r.alive());
}

TEST_CASE("discover p11-kit root: a directory of other names is listed and only the .p11-kit file is read",
          "[certificates_discover_legs]") {
    const std::string dir(cd::kLinuxP11KitRoots[0]);
    const std::string stanza = "[p11-kit-object-v1]\nlabel: \"x\"\n" + pem("CERTIFICATE", raw_of(corpus::kEd25519Hex));
    const auto sliced = [&](yuzu::test::certcount::CountingFs& tree) {
        std::vector<cd::Source> plan;
        for (auto& s : cd::linux_store_plan(std::vector<std::string>{},
                                            [&](std::vector<std::string>) { return tree.leg(); }))
            if (s.id == "linux:p11kit:" + dir)
                plan.push_back(std::move(s));
        REQUIRE(plan.size() == 1);
        const cd::Request req = cd::parse_request([](std::string_view) { return std::string{}; });
        cd::SliceEnv env;
        env.request = &req;
        env.make_plan = [&] { return plan; };
        env.key.value = [] {
            yuzu::shared::sealed_token::Key k{};
            k.fill(0x33);
            return k;
        }();
        env.decode = [](sc::Kind, std::span<const unsigned char> b, std::optional<std::int64_t> as_of, sc::Budget&) {
            return yuzu::cert_x509::decode_x509(b, as_of);
        };
        std::vector<std::string> rows;
        REQUIRE(cd::run_slice(env, [&](std::string_view r) { rows.emplace_back(r); }).exit_code == 0);
        return rows;
    };
    yuzu::test::certcount::CountingFs alone;
    alone.add(dir + "/anchor.p11-kit", stanza);
    const auto control = sliced(alone);
    REQUIRE(std::ranges::any_of(control, [](const std::string& r) { return r.starts_with("cert|"); }));

    yuzu::test::certcount::CountingFs crowded;
    crowded.add(dir + "/anchor.p11-kit", stanza);
    for (int i = 0; i < 100; ++i) // a certificate under another name: read, it would add rows
        crowded.add(dir + "/other" + std::to_string(i) + ".pem", pem("CERTIFICATE", raw_of(corpus::kEcCaHex)));
    CHECK(sliced(crowded) == control); // the rows and the coverage counts
    CHECK(crowded.total_reads() == 1);
    CHECK(crowded.reads_of(dir + "/anchor.p11-kit") == 1);
}

TEST_CASE("discover file leg: a directory of key files is listed once for their key presence however many it holds",
          "[certificates_discover_legs]") {
    yuzu::test::certcount::CountingFs tree;
    const std::string one = pem("CERTIFICATE", raw_of(corpus::kEd25519Hex));
    for (const char* dir : {"/keys/a", "/keys/b"})
        for (int i = 0; i < 300; ++i)
            tree.add(dir + std::string("/k") + std::to_string(1000 + i) + ".pub", one);
    tree.add("/keys/a/k1000", "x"); // the named file of one public file of each directory
    tree.add("/keys/b/k1299", "x");
    cd::FileRoot root = yuzu::test::certcount::counting_root(
        "/keys", [](const std::string& name) { return name.ends_with(".pub") ? cd::Admit::read : cd::Admit::skip; });
    root.key_sibling = [](const std::string& name) { return name.substr(0, name.size() - 4); };
    const auto walked = yuzu::test::certcount::walk_source(cd::file_reader(std::move(root), tree.leg()));
    REQUIRE(walked.items.size() == 600);
    CHECK(walked.reads > 2); // the listing is kept across the read calls of the reader, not only within one
    CHECK(tree.lists_of("/keys/a") == 1);
    CHECK(tree.lists_of("/keys/b") == 1);
}

#if !defined(_WIN32)
TEST_CASE("discover file leg: the refused-mount list is prepared once per leg however many files and copies read",
          "[certificates_discover_legs]") {
    yuzu::test::TempDir tmp{"yuzu_test_certprep_"};
    REQUIRE(fs::create_directories(tmp.path));
    const fs::path root = fs::canonical(tmp.path);
    std::vector<std::string> mounts;
    for (int i = 0; i < 1000; ++i)
        mounts.push_back("/mnt/m" + std::to_string(i));
    const std::size_t before = yuzu::agent::detail::refused_mounts_prepared_for_test();
    const cd::FileLeg leg = cd::make_posix_file_leg(mounts, {});
    const cd::FileLeg copy = leg;
    CHECK(yuzu::agent::detail::refused_mounts_prepared_for_test() == before); // a leg never read through prepares none
    for (int i = 0; i < 20; ++i) {
        const fs::path file = root / ("f" + std::to_string(i));
        write_file(file, "x");
        CHECK(leg.read_chunk(file.string(), 0, 16).status == cd::rd::ReadStatus::ok);
        CHECK(copy.read_chunk(file.string(), 0, 16).status == cd::rd::ReadStatus::ok);
    }
    CHECK(yuzu::agent::detail::refused_mounts_prepared_for_test() - before == 1);
    CHECK(leg.read_chunk("/mnt/m7/x", 0, 16).status == cd::rd::ReadStatus::mount_refused);
}
#endif

TEST_CASE("discover file leg: a file that only carries certificates is no certificate file, and says nothing",
          "[certificates_discover_legs]") {
    yuzu::test::certcount::CountingFs tree;
    const std::string der = raw_of(corpus::kEd25519Hex);
    tree.add("/r/a.mobileprovision", "<plist version=\"1.0\"><dict><key>DeveloperCertificates</key><array><data>" +
                                         yuzu::shared::base64_encode(der) + "</data></array></dict></plist>");
    tree.add("/r/b.jwk", "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}");
    tree.add("/r/c.pem", pem("CERTIFICATE", der)); // the control: the one file discover reads certificates from
    const auto walked = yuzu::test::certcount::walk_source(
        cd::file_reader(yuzu::test::certcount::counting_root("/r"), tree.leg()));
    CHECK(walked.gaps.empty());
    CHECK(walked.items.size() == 1);
}
