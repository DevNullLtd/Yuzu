/**
 * test_certificates_discover_legs.cpp -- the OS legs of the certificates `discover` action below the driver:
 * the file source over a real temp tree (the Linux trust-root leg runs the same code on any POSIX host), the
 * certificate-file parser, the p11-kit parser, the Windows serialized-blob parser and property mapping.
 *
 * Temp files carry the `yuzu_test_` prefix (the Defender exclusion). Nothing here spawns a process or touches
 * a path outside its temp tree.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - file source: reading a block of a key file, following a link, reading below the depth cap, reporting an
 *    absent root as a gap or a link root as clean, or an unreadable directory as clean fails the tree cases;
 *    a resume that re-delivers the blocks already given, or ignores a changed stamp, fails the resume case.
 *  - parsers: decoding a non-certificate block, keeping a TRUSTED CERTIFICATE's trust record out of the
 *    properties, or taking a DER key file for a certificate fails the parser cases; each p11-kit attribute
 *    and the distrust-after times fail the p11-kit case.
 *  - blob: a refused property id that is returned, an over-bound property that carries a value, a key
 *    provider information element copied raw, or a truncated element read past its end fails the blob cases.
 */

#include <catch2/catch_test_macros.hpp>

#include "certificates_discover.hpp"
#include "certificates_win_blob.hpp"

#include <yuzu/agent/file_content_read.hpp>

#include <fs_walk_posix.hpp>
#include <fs_walk_win.hpp> // the pure FILETIME helpers compile on every OS

#include "cert_corpus_fixtures.hpp"
#include "test_helpers.hpp"

#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <new>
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
    leg.fs.list_page = [posix](const std::string& dir, const fsw::ListFloor& floor, std::size_t cap) {
        return posix->list_page(dir, floor, cap);
    };
    leg.fs.open_file = [posix](const std::string& path) { return posix->open_file(path); };
    leg.fs.now = [] { return std::chrono::steady_clock::now(); };
    leg.root_state = [posix](const std::string& path) { return posix->root_state(path); };
    leg.read_chunk = [](const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
        return yuzu::agent::chunk_of(yuzu::agent::read_file_content_chunk(path, {}, offset, max_bytes,
                                                                          yuzu::agent::kFileContentDeadline));
    };
    leg.now = [] { return std::chrono::steady_clock::now(); };
    return leg;
}

cd::FileRoot root_of(const fs::path& path) {
    const std::string p = path.string();
    return cd::FileRoot{"test:" + p, "trust", p, p,
                        [](const std::string& name, std::string& bytes) { return cd::parse_cert_file(name, bytes); }};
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
            out.complete_reason = c.complete_reason;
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
    env.key = [] {
        yuzu::shared::sealed_token::Key k{};
        k.fill(0x33);
        return k;
    }();
    env.decode = [](std::span<const unsigned char> b, std::optional<std::int64_t> as_of) {
        return yuzu::certificates_x509::decode_x509(b, as_of);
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
    CHECK(linked.failures[0].state == "not_attempted");
    CHECK(linked.failures[0].reason == "root_is_link");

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
            return g.state == "partial" && (g.reason == "permission_denied" || g.reason == "unreadable_directory");
        }));
        for (const auto& g : walked.gaps)
            CHECK(cd::known_reason(g.reason));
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
    cd::Chunk first = read("", 256, 1u << 24);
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
    env.key = [] {
        yuzu::shared::sealed_token::Key k{};
        k.fill(0x33);
        return k;
    }();
    env.decode = [](std::span<const unsigned char> b, std::optional<std::int64_t> as_of) {
        return yuzu::certificates_x509::decode_x509(b, as_of);
    };
    std::vector<std::string> rows;
    const auto result = cd::run_slice(env, [&](std::string_view r) { rows.emplace_back(r); });
    CHECK(result.exit_code == 0);
    REQUIRE_FALSE(rows.empty());
    CHECK(rows.back().starts_with("discover|ok|-|seq=1|q="));
    CHECK(rows.back().ends_with("|coverage=complete"));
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
    CHECK(rows.back().ends_with("|coverage=partial")); // the unreadable block is a gap, never a clean sweep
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
    CHECK(rows.back().ends_with("|coverage=complete")); // nothing was left unread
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

#endif // !_WIN32

TEST_CASE("discover certificate files: a DER key file is not a certificate and the buffer of every file is wiped",
          "[certificates_discover_legs]") {
    const cd::FileParser parse = [](const std::string& name, std::string& bytes) { return cd::parse_cert_file(name, bytes); };
    const auto all_zero = [](const std::string& s) { return std::ranges::all_of(s, [](char c) { return c == '\0'; }); };
    // a PKCS#8-shaped DER (SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING }): it frames as one object, but
    // it does not walk as a certificate
    std::string key_der = std::string("\x30\x14\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x08\x04\x06KEYKEY", 22);
    REQUIRE(sc::der_object_length({reinterpret_cast<const unsigned char*>(key_der.data()), key_der.size()}) ==
            std::optional<std::size_t>{key_der.size()});
    CHECK(cd::parse_and_wipe(parse, "key.der", key_der).objects.empty());
    CHECK(all_zero(key_der)); // a DER key file: no PEM block to count, and still wiped

    // a PEM with a key block: the certificate is found, the buffer that held the key is wiped
    const std::string cert_der = raw_of(corpus::kEd25519Hex);
    const std::string secret = "TOPSECRETKEYMATERIAL-TOPSECRETKEYMATERIAL";
    std::string mixed = "-----BEGIN PRIVATE KEY-----\n" + yuzu::shared::base64_encode(secret) +
                        "\n-----END PRIVATE KEY-----\n" + pem("CERTIFICATE", cert_der);
    const auto parsed = cd::parse_and_wipe(parse, "mixed.pem", mixed);
    REQUIRE(parsed.objects.size() == 1);
    CHECK(std::string(parsed.objects[0].der.begin(), parsed.objects[0].der.end()) == cert_der); // a copy, not an alias
    CHECK(mixed.find(yuzu::shared::base64_encode(secret).substr(0, 20)) == std::string::npos);
    CHECK(all_zero(mixed)); // the whole buffer, cleansed

    // a buffer that held only certificates, and a p11-kit file, are wiped too: no path leaves content behind
    std::string certs_only = pem("CERTIFICATE", cert_der);
    CHECK(cd::parse_and_wipe(parse, "c.pem", certs_only).objects.size() == 1);
    CHECK(all_zero(certs_only));
    std::string p11 = "[p11-kit-object-v1]\nclass: certificate\n";
    (void)cd::parse_and_wipe(parse, "x.p11-kit", p11);
    CHECK(all_zero(p11));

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
    CHECK(c.gaps[0].reason == "unreadable_file");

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
            c.bytes = text;
            c.eof = true;
            c.stamp.size = text.size();
            c.stamp.birth_s = reported;
            return c;
        };
        leg.now = [] { return std::chrono::steady_clock::now(); };
        leg.fs.now = leg.now;
        const cd::FileRoot root{"test:/certs", "trust", "/certs", "/certs",
                                [](const std::string& name, std::string& bytes) { return cd::parse_cert_file(name, bytes); }};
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
    leg.fs.list_page = [&](const std::string&, const cd::fsw::ListFloor&, std::size_t) {
        ++pages;
        return cd::fsw::ListResult{};
    };
    leg.root_state = [](const std::string&) { return cd::fsw::RootState::ok; };
    leg.read_chunk = [&](const std::string&, std::uint64_t, std::size_t) {
        ++reads;
        return cd::rd::Chunk{};
    };
    leg.now = [] { return std::chrono::steady_clock::now(); };
    leg.fs.now = leg.now;
    const cd::FileRoot root{"test:/certs", "trust", "/certs", "/certs",
                            [](const std::string& name, std::string& bytes) { return cd::parse_cert_file(name, bytes); }};
    const cd::Chunk chunk = cd::file_reader(root, leg)("", 256, 1u << 24);
    CHECK(chunk.ok);
    CHECK(chunk.items.empty());
    CHECK(chunk.finished);
    REQUIRE(chunk.gaps.size() == 1);
    CHECK(chunk.gaps[0].state == "partial");
    CHECK(chunk.gaps[0].reason == "walk_budget");
    CHECK(lists == 1);
    CHECK(pages == 0);
    CHECK(reads == 0);
}

TEST_CASE("discover certificate files: a parser that throws still leaves the buffer wiped", "[certificates_discover_legs]") {
    std::string bytes = "-----BEGIN PRIVATE KEY-----\nTOPSECRETKEYMATERIAL\n-----END PRIVATE KEY-----\n";
    const auto size = bytes.size();
    const cd::FileParser throws = [](const std::string&, std::string&) -> cd::ParsedFile { throw std::bad_alloc(); };
    CHECK_THROWS_AS(cd::parse_and_wipe(throws, "k.pem", bytes), std::bad_alloc);
    CHECK(bytes.size() == size);
    CHECK(std::ranges::all_of(bytes, [](char c) { return c == '\0'; }));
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

namespace {

void put32(std::string& out, std::uint32_t v) {
    for (int i = 0; i < 4; ++i)
        out += static_cast<char>((v >> (8 * i)) & 0xFF);
}

void element(std::string& blob, std::uint32_t id, const std::string& data) {
    put32(blob, id);
    put32(blob, 1);
    put32(blob, static_cast<std::uint32_t>(data.size()));
    blob += data;
}

std::string utf16le(const std::string& ascii) {
    std::string out;
    for (const char c : ascii) {
        out += c;
        out += '\0';
    }
    return out + std::string(2, '\0');
}

std::span<const unsigned char> span_of(const std::string& s) {
    return {reinterpret_cast<const unsigned char*>(s.data()), s.size()};
}

} // namespace

TEST_CASE("discover windows blob: the certificate, the readable properties, and never a refused one",
          "[certificates_discover_legs][windows_blob]") {
    namespace wcs = yuzu::agent::win;
    const std::string der = raw_of(corpus::kEd25519Hex);
    std::string blob;
    element(blob, 11, utf16le("My Friendly Cert"));
    element(blob, win::kCertElementId, der);
    element(blob, 19, std::string(4, '\x01'));                      // archived
    element(blob, 13, utf16le("a description"));
    element(blob, wcs::prop_id::kKeyProvHandle, std::string(8, 'H')); // a key handle: refused
    element(blob, wcs::prop_id::kNcryptKeyHandle, std::string(8, 'N'));
    element(blob, wcs::prop_id::kSmartCardData, std::string(16, 'S'));
    element(blob, wcs::prop_id::kKeyProvInfo, std::string(40, 'K')); // present: the key association, never copied
    element(blob, 20, std::string("\x01\x02\x03", 3));               // key identifier
    // CERT_DATE_STAMP_PROP_ID: FILETIME of 2025-01-01T00:00:00Z = (1735689600 + 11644473600) * 10^7
    const std::uint64_t ticks = (1735689600ull + 11644473600ull) * 10000000ull;
    std::string stamp;
    for (int i = 0; i < 8; ++i)
        stamp += static_cast<char>((ticks >> (8 * i)) & 0xFF);
    element(blob, 27, stamp);
    element(blob, 4000, std::string(70000, 'Z'));                    // over the bound: its length, no value
    element(blob, 4001, std::string("\xAA\xBB", 2));                 // unlisted: win.prop.4001, raw hex
    const auto parsed = win::parse_blob(span_of(blob));
    CHECK_FALSE(parsed.truncated);
    CHECK(parsed.has_cert);
    CHECK(std::string(parsed.der.begin(), parsed.der.end()) == der);
    CHECK(parsed.key_prov_info_present);
    for (const auto& p : parsed.props) { // no refused id is ever returned, no key provider info raw
        CHECK(wcs::cert_prop_readable(p.id));
        CHECK(p.id != wcs::prop_id::kKeyProvInfo);
    }
    std::vector<sc::Prop> props;
    for (const auto& p : parsed.props)
        for (auto& m : win::map_property(p.id, p.bytes, p.real_len, p.over_bound))
            props.push_back(std::move(m));
    const auto get = [&](std::string_view key) -> const sc::Prop* {
        const auto it = std::ranges::find_if(props, [&](const sc::Prop& p) { return p.key == key; });
        return it == props.end() ? nullptr : &*it;
    };
    CHECK(get("win.friendly_name")->value == "My Friendly Cert");
    CHECK(get("win.description")->value == "a description");
    CHECK(get("win.archived")->value == "true");
    CHECK(get("win.key_identifier")->value == "010203");
    CHECK(get("win.key_identifier")->type == sc::FieldType::bytes);
    CHECK(get("occ.added")->value == "2025-01-01T00:00:00Z");
    CHECK(get("occ.added")->type == sc::FieldType::time);
    CHECK(get("win.prop.4001")->value == "aabb");
    const auto* over = get("win.prop.4000");
    REQUIRE(over != nullptr);
    CHECK(over->over_bound);
    CHECK(over->value.empty());
    CHECK(over->len == 70000);
    CHECK(std::ranges::none_of(props, [](const sc::Prop& p) { return p.key.starts_with("win.prop.1") && p.key.size() == 10 && p.key == "win.prop.100"; }));
    CHECK(get("win.prop.1") == nullptr);
    CHECK(get("win.prop.78") == nullptr);
    CHECK(get("win.prop.16") == nullptr);
}

TEST_CASE("discover windows blob: a truncated or empty blob is refused without reading past its end",
          "[certificates_discover_legs][windows_blob]") {
    const std::string der = raw_of(corpus::kEd25519Hex);
    std::string blob;
    element(blob, win::kCertElementId, der);
    for (std::size_t n = 0; n < blob.size(); ++n) { // every prefix
        const auto p = win::parse_blob(span_of(blob.substr(0, n)));
        CHECK(p.truncated == (n != 0));
        CHECK_FALSE(p.has_cert);
    }
    CHECK(win::parse_blob(span_of(blob)).has_cert);
    // a length that overruns the blob
    std::string over;
    put32(over, win::kCertElementId);
    put32(over, 1);
    put32(over, 0xFFFFFFFFu);
    over += "xx";
    const auto o = win::parse_blob(span_of(over));
    CHECK(o.truncated);
    CHECK_FALSE(o.has_cert);
    // a blob with more than kMaxBlobProps properties keeps the first and says so
    std::string many;
    element(many, win::kCertElementId, der);
    for (std::uint32_t id = 200; id < 200 + win::kMaxBlobProps + 5; ++id)
        element(many, id, "x");
    const auto m = win::parse_blob(span_of(many));
    CHECK(m.props.size() == win::kMaxBlobProps);
    CHECK(m.props_cut);
    // trailing bytes too short for an element header are a truncation
    CHECK(win::parse_blob(span_of(blob + "ab")).truncated);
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
    over.real_len = 70000;
    over.over_bound = true;
    with_key.props.push_back(over);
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
    REQUIRE(prop_of(occ, "win.prop.4000") != nullptr);
    CHECK(prop_of(occ, "win.prop.4000")->over_bound); // the driver turns this into a partial source
    // no key provider information: none, and no provider rows
    sc::Occurrence plain;
    win::live_props(store_item_of(der, false), plain);
    CHECK(count_props(plain, "key.association") == 1);
    CHECK(prop_of(plain, "key.association")->value == "none");
    CHECK(prop_of(plain, "key.provider") == nullptr);
    CHECK(prop_of(plain, "win.key_prov.provider") == nullptr);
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
    CHECK(win::open_status(2).state == "complete");
    CHECK(win::open_status(2).reason == "absent");
    CHECK(win::open_status(5).state == "inaccessible");
    CHECK(win::open_status(5).reason == "permission_denied");
    CHECK(win::open_status(1168).reason == "open_failed");
    CHECK(win::open_status(0).reason == "open_failed");
    // CryptoAPI's HRESULT spelling of the same codes (measured: a per-user SmartCardRoot store answers 0x80070005)
    CHECK(win::open_status(0x80070005u).state == "inaccessible");
    CHECK(win::open_status(0x80070005u).reason == "permission_denied");
    CHECK(win::open_status(0x80070002u).state == "complete");
    CHECK(win::open_status(0x80070002u).reason == "absent");
    CHECK(win::open_status(0x80004005u).reason == "open_failed"); // another facility is not a Win32 code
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
    env.key = [] {
        yuzu::shared::sealed_token::Key k{};
        k.fill(0x44);
        return k;
    }();
    env.decode = [](std::span<const unsigned char> b, std::optional<std::int64_t> as_of) {
        return yuzu::certificates_x509::decode_x509(b, as_of);
    };
    std::vector<std::string> rows;
    (void)cd::run_slice(env, [&](std::string_view r) { rows.emplace_back(r); });
    REQUIRE_FALSE(rows.empty());
    CHECK(rows.back().ends_with("|coverage=complete"));
    CHECK(rows.front() == "coverage|win:CurrentUser\\SmartCardRoot|user|complete|absent|objects=0");
}

TEST_CASE("discover windows mapping: a blob file gives one key answer, the cut properties and a truncation as gaps",
          "[certificates_discover_legs][windows_blob]") {
    const std::string der = raw_of(corpus::kEd25519Hex);
    const auto parse = [](const std::string& blob) { return win::parse_blob_file(span_of(blob)); };
    {
        std::string blob;
        element(blob, win::kCertElementId, der);
        element(blob, wcs_ns::prop_id::kKeyProvInfo, std::string(40, 'K'));
        const auto p = parse(blob);
        REQUIRE(p.objects.size() == 1);
        CHECK(p.gaps.empty());
        CHECK(count_props({.props = p.objects[0].props}, "key.association") == 1);
        CHECK(prop_of({.props = p.objects[0].props}, "key.association")->value == "present");
    }
    {
        std::string blob;
        element(blob, win::kCertElementId, der);
        const auto p = parse(blob);
        REQUIRE(p.objects.size() == 1);
        CHECK(prop_of({.props = p.objects[0].props}, "key.association")->value == "none");
    }
    { // more properties than the reader keeps: the rest are not read, and the source says so
        std::string blob;
        element(blob, win::kCertElementId, der);
        for (std::uint32_t id = 5000; id < 5000 + win::kMaxBlobProps + 6; ++id)
            element(blob, id, std::string("\x01\x02", 2));
        const auto p = parse(blob);
        REQUIRE(p.objects.size() == 1);
        REQUIRE(p.gaps.size() == 1);
        CHECK(p.gaps[0].state == "partial");
        CHECK(p.gaps[0].reason == "walk_budget");
    }
    { // a truncated element: the certificate before it is kept, the file is a gap
        std::string blob;
        element(blob, win::kCertElementId, der);
        blob += std::string("\x0b\x00\x00\x00\x01\x00\x00\x00\xff\x00\x00\x00", 12) + "short";
        const auto p = parse(blob);
        CHECK(p.objects.size() == 1);
        REQUIRE(p.gaps.size() == 1);
        CHECK(p.gaps[0].reason == "unreadable_file");
    }
    { // no certificate element: nothing, and nothing to report when nothing was cut
        std::string blob;
        element(blob, 11, utf16le("only a name"));
        const auto p = parse(blob);
        CHECK(p.objects.empty());
        CHECK(p.gaps.empty());
    }
}

namespace {

win::ProfileFacts facts_of(std::vector<win::ProfileFacts::Record> records) {
    win::ProfileFacts f;
    f.list_ok = true;
    f.records = std::move(records);
    return f;
}

constexpr const char* kSid1 = "S-1-5-21-111-222-333-1001";
constexpr const char* kSid2 = "S-1-5-21-111-222-333-1002";

const win::ProfileStep* step_of(const std::vector<win::ProfileStep>& steps, const std::string& id) {
    const auto it = std::ranges::find(steps, id, &win::ProfileStep::id);
    return it == steps.end() ? nullptr : &*it;
}

} // namespace

TEST_CASE("discover windows profile plan: an unloaded profile is read from disk and reported, a loaded one is skipped",
          "[certificates_discover_legs][windows_blob]") {
    auto f = facts_of({{kSid1, "C:\\Users\\jsmith", false}, {kSid2, "C:\\Users\\runner", false}});
    f.hku_names = {kSid2, std::string(kSid2) + "_Classes", ".DEFAULT"};
    f.users_store_sids = {kSid2}; // the live Users location carries kSid2's stores
    const auto steps = win::plan_profiles(f);
    // kSid1: not loaded: its My store from disk, and one row for the hive-backed stores no hive is mounted for
    const auto* my = step_of(steps, std::string("win:profile:") + kSid1 + ":My");
    REQUIRE(my != nullptr);
    CHECK(my->native_root == "C:\\Users\\jsmith");
    CHECK(my->sid == kSid1);
    const auto* hive = step_of(steps, std::string("win:profile:") + kSid1 + ":hive_stores");
    REQUIRE(hive != nullptr);
    CHECK(hive->native_root.empty());
    CHECK(hive->status.state == "not_attempted");
    CHECK(hive->status.reason == "profile_hive_not_loaded");
    // kSid2: loaded, and the Users names carry it: nothing here
    CHECK(step_of(steps, std::string("win:profile:") + kSid2 + ":My") == nullptr);
    CHECK(step_of(steps, std::string("win:profile:") + kSid2 + ":hive_stores") == nullptr);
}

TEST_CASE("discover windows profile plan: a hive loaded after the store names were read is read from disk, never dropped",
          "[certificates_discover_legs][windows_blob]") {
    auto f = facts_of({{kSid1, "C:\\Users\\jsmith", false}});
    f.hku_names = {kSid1}; // HKEY_USERS says loaded (a logon between the two reads) ...
    f.users_store_sids = {};   // ... but the Users listing this plan read does not carry it
    const auto steps = win::plan_profiles(f);
    const auto* my = step_of(steps, std::string("win:profile:") + kSid1 + ":My");
    REQUIRE(my != nullptr);
    CHECK(my->native_root == "C:\\Users\\jsmith");
    const auto* row = step_of(steps, std::string("win:profile:") + kSid1 + ":hive_stores");
    REQUIRE(row != nullptr);
    CHECK(row->status.state == "partial");
    CHECK(row->status.reason == "store_changed_during_read");
    // a hive with only its Classes half loaded is no user hive either
    f.hku_names = {std::string(kSid1) + "_Classes"};
    CHECK(step_of(win::plan_profiles(f), std::string("win:profile:") + kSid1 + ":hive_stores")->status.reason ==
          "store_changed_during_read");
}

TEST_CASE("discover windows profile plan: a cut, failed or empty profile list is a row, never a silent skip",
          "[certificates_discover_legs][windows_blob]") {
    {
        win::ProfileFacts f; // ProfileList did not open
        const auto steps = win::plan_profiles(f);
        REQUIRE(steps.size() == 1);
        CHECK(steps[0].id == "win:profiles");
        CHECK(steps[0].status.state == "inaccessible");
        CHECK(steps[0].status.reason == "read_failed");
    }
    {
        auto f = facts_of({});
        f.truncated = true;
        const auto steps = win::plan_profiles(f);
        REQUIRE(steps.size() == 1);
        CHECK(steps[0].status.state == "partial");
        CHECK(steps[0].status.reason == "walk_budget");
    }
    {
        auto f = facts_of({{kSid1, "", true}, {kSid2, "", false}});
        f.failed_sids = {"S-1-5-21-111-222-333-1003"};
        const auto steps = win::plan_profiles(f);
        // a SID key that could not be opened
        const auto* key = step_of(steps, "win:profile:S-1-5-21-111-222-333-1003");
        REQUIRE(key != nullptr);
        CHECK(key->status.reason == "read_failed");
        // a ProfileImagePath that exists and could not be read
        const auto* unreadable = step_of(steps, std::string("win:profile:") + kSid1 + ":My");
        REQUIRE(unreadable != nullptr);
        CHECK(unreadable->native_root.empty());
        CHECK(unreadable->status.state == "inaccessible");
        CHECK(unreadable->status.reason == "read_failed");
        // an empty path: no directory to read, said as such
        const auto* empty = step_of(steps, std::string("win:profile:") + kSid2 + ":My");
        REQUIRE(empty != nullptr);
        CHECK(empty->native_root.empty());
        CHECK(empty->status.state == "complete");
        CHECK(empty->status.reason == "absent");
    }
    { // a service account's profile is the Services locations' business
        auto f = facts_of({{"S-1-5-18", "C:\\Windows\\system32\\config\\systemprofile", false}});
        CHECK(win::plan_profiles(f).empty());
    }
}

TEST_CASE("discover windows profile plan: a profile path that is not a plain absolute one is never walked",
          "[certificates_discover_legs][windows_blob]") {
    CHECK(win::plain_absolute_native_path("C:\\Users\\jsmith"));
    CHECK(win::plain_absolute_native_path("d:/Users/x"));
    CHECK_FALSE(win::plain_absolute_native_path("C:\\Users\\..\\Windows"));
    CHECK_FALSE(win::plain_absolute_native_path("C:\\Users\\jsmith\\.."));
    CHECK_FALSE(win::plain_absolute_native_path("C:/Users/../../Windows"));
    CHECK_FALSE(win::plain_absolute_native_path("..\\x"));
    CHECK_FALSE(win::plain_absolute_native_path("Users\\x"));      // relative
    CHECK_FALSE(win::plain_absolute_native_path("\\\\server\\share\\x")); // not a local drive
    CHECK_FALSE(win::plain_absolute_native_path(""));
    CHECK(win::plain_absolute_native_path("C:\\Users\\jsmith\\a..b")); // a name that merely contains two dots
    auto f = facts_of({{kSid1, "C:\\Users\\..\\..\\Windows", false}});
    const auto steps = win::plan_profiles(f);
    REQUIRE(steps.size() == 1);
    CHECK(steps[0].native_root.empty()); // one row, no walk
    CHECK(steps[0].status.state == "not_attempted");
    CHECK(steps[0].status.reason == "unreadable_directory");
}

#if !defined(_WIN32) // real_leg() and walk_all() are the POSIX harness
TEST_CASE("discover file leg: the profile owner and one key answer reach every occurrence of a blob file",
          "[certificates_discover_legs]") {
    yuzu::test::TempDir tmp("yuzu_test_certdiscover_");
    fs::create_directories(tmp.path / "certs");
    const fs::path root = fs::canonical(tmp.path / "certs");
    const std::string der = raw_of(corpus::kEd25519Hex);
    std::string blob;
    element(blob, win::kCertElementId, der);
    element(blob, wcs_ns::prop_id::kKeyProvInfo, std::string(40, 'K'));
    write_file(root / "blob", blob);
    const std::string p = root.string();
    cd::FileRoot fr{"test:" + p, "user", p, "Profile\\S-1-5-21-9\\My",
                    [](const std::string&, std::string& bytes) {
                        return win::parse_blob_file({reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size()});
                    },
                    "S-1-5-21-9"};
    const auto walked = walk_all(cd::file_reader(std::move(fr), real_leg()));
    REQUIRE(walked.items.size() == 1);
    const auto& occ = walked.items[0].occ;
    CHECK(occ.user == "S-1-5-21-9"); // `where=occ.user eq <SID>` finds an offline profile's certificate
    CHECK(count_props(occ, "key.association") == 1);
    CHECK(prop_of(occ, "key.association")->value == "present"); // the blob's answer, not `unknown`
    // a filter on the key and on the user selects it
    const auto q = cd::parse_request([](std::string_view name) {
        return name == "where" ? std::string("occ.user eq S-1-5-21-9;key.association eq present") : std::string{};
    });
    REQUIRE(q.error.empty());
    sc::ObjectRecord rec;
    rec.decode = sc::DecodeStatus::ok;
    CHECK(sc::matches_all(q.predicates, rec, {}, occ));
    const auto other = cd::parse_request([](std::string_view name) {
        return name == "where" ? std::string("occ.user eq S-1-5-21-8") : std::string{};
    });
    CHECK_FALSE(sc::matches_all(other.predicates, rec, {}, occ));
    // a file that says nothing about a key is `unknown`, once
    write_file(root / "blob", pem("CERTIFICATE", der));
    cd::FileRoot plain{"test:" + p, "trust", p, p,
                       [](const std::string& name, std::string& bytes) { return cd::parse_cert_file(name, bytes); }};
    const auto pem_walk = walk_all(cd::file_reader(std::move(plain), real_leg()));
    REQUIRE(pem_walk.items.size() == 1);
    CHECK(count_props(pem_walk.items[0].occ, "key.association") == 1);
    CHECK(prop_of(pem_walk.items[0].occ, "key.association")->value == "unknown");
    CHECK(pem_walk.items[0].occ.user.empty());
}
#endif // !_WIN32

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
    // a label over the property bound follows the one rule: its real length, no value, over_bound set
    it.label = std::string(sc::kMaxPropBytes + 1, 'L');
    const auto big = cd::keychain_item(it, "machine", "mac:x", "/x");
    REQUIRE(prop_of(big.occ, "mac.label") != nullptr);
    CHECK(prop_of(big.occ, "mac.label")->over_bound);
    CHECK(prop_of(big.occ, "mac.label")->value.empty());
    CHECK(prop_of(big.occ, "mac.label")->len == sc::kMaxPropBytes + 1);
    it.label = std::string(sc::kMaxPropBytes, 'L'); // exactly the bound is still a value
    CHECK_FALSE(prop_of(cd::keychain_item(it, "machine", "mac:x", "/x").occ, "mac.label")->over_bound);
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
