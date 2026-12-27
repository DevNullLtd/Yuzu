/**
 * test_certificates_carried.cpp -- the certificates other files carry, read by the certificates `scan` and `walk` actions:
 * the signature of a PE or Mach-O image (read by range, never whole), a `.cat` catalogue, a JWK or JWKS file, a
 * configuration or provisioning profile, and the files of a container layer (ADR-3010 D4, D9, D10, D10b, D10c, D10f).
 *
 * Every test runs over an injected tree and reader (no temp tree, no OS call, no process, no clock), so the suite costs
 * the same on every host. Images and signatures are built here from the corpus certificates; the keys, passwords and
 * names are invented.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - ranged: a read of an image that covers its code (a whole-file read, a locator that reads more than headers), a
 *    signature region read once instead of twice, a compare that runs before the stop or the clock is looked at, a range
 *    read that ignores the sniff's stamp, a region over kMaxObjectBytes that is read, a read the action's stop cut that
 *    becomes a gap instead of `cut(path)` (the file is retried, the third cut at one position is `deadline_exceeded`), or
 *    a root with no signature parser that opens an image fails [ranged].
 *  - walk: a disk unit that builds its root without the signature parser reads no image, and fails [ranged] (walk disk unit).
 *  - roles: a certificate given the wrong role, a role matched by position instead of by the certificate's bytes, a
 *    certificate that only the walker returns (inside a timestamp token or a nested signature) that is used for a label and
 *    never reported, a walk that stopped at a bound or a malformed part whose gap is dropped, or a signature format that is
 *    not the container's (`authenticode`, `macho`, `catalogue`) fails [roles].
 *  - jwk: a private member that still yields an object, an `x5c` entry that is not an x509 object, a `kid` that is not an
 *    occurrence property, or two keys with one thumbprint that are one occurrence fails [jwk].
 *  - profile: a payload that is not a certificate, a profile password that opens a pkcs12 payload, a signed profile that is
 *    not unwrapped, a SignedData that does not read and is no gap, or a binary property list that is read fails [profile].
 *  - layers: a layer source that takes the delivered password, a plan whose source ids follow what a store holds, a position
 *    that does not name the layer (a resume that starts a removed layer's successor in the middle, or reads a layer that
 *    appeared below the position), a cut resolve that is delivered in part or retried as a finished read, an owner or link
 *    count taken from anywhere but the delivering read or listing, a store's state that is lost or lands on another store's
 *    row, a layer with a missing or wrong image property, a key directory read by the candidate rule, or a composed position
 *    that does not fit kMaxPositionBytes fails [layers].
 */

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include "certificates_discover.hpp"
#include "certificates_scan.hpp"
#include "cert_budget_shims.hpp"
#include "certificates_ssh_openpgp.hpp"
#include "certificates_walk.hpp"

#include <base64.hpp>

#include "cert_cms_signers_fixtures.hpp"
#include "cert_corpus_fixtures.hpp"
#include "certificates_operator_password_fixtures.hpp"
#include "secret_wipe_probe.hpp"

#include <openssl/asn1.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <initializer_list>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cd = yuzu::certificates_discover;
namespace cw = yuzu::certificates_walk;
namespace keystore = yuzu::certificates_keystore;
namespace layers = yuzu::certificates_layers;
namespace scan = yuzu::certificates_scan;
namespace sc = yuzu::shared::cert;
namespace corpus = yuzu::test::certcorpus;
namespace op = yuzu::test::certopw;

namespace {

using Bytes = std::string;

// ---- byte helpers

void put(Bytes& b, std::uint64_t v, std::size_t n, bool big) {
    for (std::size_t i = 0; i < n; ++i) {
        const std::size_t shift = big ? n - 1 - i : i;
        b.push_back(static_cast<char>((v >> (8 * shift)) & 0xFF));
    }
}

void set32(Bytes& b, std::size_t at, std::uint32_t v) {
    for (std::size_t i = 0; i < 4; ++i)
        b[at + i] = static_cast<char>((v >> (8 * i)) & 0xFF);
}

std::string id_of(const Bytes& der) {
    return sc::object_id({reinterpret_cast<const unsigned char*>(der.data()), der.size()});
}

// ---- images

/// An image and where its code is: no read after the sniff may touch a code range.
struct Image {
    Bytes bytes;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> code; ///< [begin, end) of each code region
    std::uint64_t blob_off = 0;                                ///< the file offset of the first signature blob
    std::vector<std::uint64_t> blob_offs;                      ///< the file offset of each signature blob (a PE)
};

constexpr std::size_t kHeaderZone = 0x200; // a PE's headers end well before this

/// A PE32+ image with no sections: headers, `code_bytes` of code, then a certificate table holding one entry per element
/// of `blobs`, of type PKCS#7 unless `types` names another wCertificateType for that position. With no blob the table is
/// absent (an unsigned image).
Image build_pe_blobs(const std::vector<Bytes>& blobs, std::size_t code_bytes, const std::vector<std::uint16_t>& types = {}) {
    constexpr std::size_t kOptSize = 112 + 16 * 8;
    Image out;
    Bytes img(64, '\0');
    img[0] = 'M';
    img[1] = 'Z';
    set32(img, 0x3C, 0x40);
    img.append("PE\0\0", 4);
    put(img, 0x8664, 2, false); // machine
    put(img, 0, 2, false);      // no sections
    put(img, 0, 4, false);
    put(img, 0, 4, false);
    put(img, 0, 4, false);
    put(img, kOptSize, 2, false);
    put(img, 0x2022, 2, false);
    Bytes opt(kOptSize, '\0');
    opt[0] = 0x0B;
    opt[1] = 0x02; // PE32+
    set32(opt, 108, 16);
    Bytes code(code_bytes, 'C');
    const std::size_t table_off = (kHeaderZone + code_bytes + 7) & ~std::size_t{7};
    Bytes table;
    for (std::size_t i = 0; i < blobs.size(); ++i) {
        const Bytes& cms = blobs[i];
        out.blob_offs.push_back(table_off + table.size() + 8);
        put(table, 8 + cms.size(), 4, false);
        put(table, 0x0200, 2, false); // WIN_CERT_REVISION_2_0
        put(table, i < types.size() ? types[i] : 2, 2, false); // 2: WIN_CERT_TYPE_PKCS_SIGNED_DATA
        table += cms;
        while (table.size() % 8 != 0)
            table.push_back('\0');
    }
    if (!table.empty()) {
        set32(opt, 112 + 4 * 8, static_cast<std::uint32_t>(table_off));
        set32(opt, 112 + 4 * 8 + 4, static_cast<std::uint32_t>(table.size()));
    }
    img += opt;
    img.resize(kHeaderZone, '\0');
    img += code;
    img.resize(table_off, '\0');
    img += table;
    out.bytes = std::move(img);
    if (code_bytes != 0)
        out.code.push_back({kHeaderZone, table_off});
    out.blob_off = table_off + 8;
    return out;
}

/// The same with one entry (`cms`), or none when it is empty.
Image build_pe(const Bytes& cms, std::size_t code_bytes) {
    return build_pe_blobs(cms.empty() ? std::vector<Bytes>{} : std::vector<Bytes>{cms}, code_bytes);
}

constexpr std::uint32_t kArm64 = 0x0100000C;
constexpr std::uint32_t kX8664 = 0x01000007;

Bytes blob_of(std::uint32_t magic, const Bytes& body) {
    Bytes b;
    put(b, magic, 4, true);
    put(b, 8 + body.size(), 4, true);
    return b + body;
}

/// The embedded signature of a slice: a code directory and the CMS wrapper around `cms` (an empty `cms` is an ad hoc
/// signature: the wrapper holds nothing). `cms_at` is where the CMS bytes sit inside the SuperBlob.
Bytes superblob(const Bytes& cms, std::size_t& cms_at) {
    const Bytes directory = blob_of(0xFADE0C02, Bytes(24, 'd'));
    const Bytes wrapper = blob_of(0xFADE0B01, cms);
    const std::size_t index_end = 12 + 8 * 2;
    Bytes b;
    put(b, 0xFADE0CC0, 4, true);
    put(b, index_end + directory.size() + wrapper.size(), 4, true);
    put(b, 2, 4, true);
    put(b, 0, 4, true); // CSSLOT_CODEDIRECTORY
    put(b, index_end, 4, true);
    put(b, 0x10000, 4, true); // CSSLOT_SIGNATURESLOT
    put(b, index_end + directory.size(), 4, true);
    cms_at = index_end + directory.size() + 8;
    return b + directory + wrapper;
}

/// A thin 64-bit little-endian Mach-O: header, one LC_CODE_SIGNATURE, `code_bytes` of code, the signature. `cms_in_slice`
/// is where the CMS bytes sit inside the slice; `code` is the code range inside it.
struct Thin {
    Bytes bytes;
    std::uint64_t cms_in_slice = 0;
    std::pair<std::uint64_t, std::uint64_t> code;
};

Thin build_thin(std::uint32_t cpu, std::size_t code_bytes, const Bytes& cms) {
    std::size_t cms_at = 0;
    const Bytes sig = superblob(cms, cms_at);
    const std::size_t head = 32 + 16;
    const std::size_t dataoff = (head + code_bytes + 15) / 16 * 16;
    Thin t;
    put(t.bytes, 0xFEEDFACF, 4, false); // MH_MAGIC_64
    put(t.bytes, cpu, 4, false);
    put(t.bytes, 0, 4, false);
    put(t.bytes, 6, 4, false); // MH_DYLIB
    put(t.bytes, 1, 4, false); // one load command
    put(t.bytes, 16, 4, false);
    put(t.bytes, 0, 4, false);
    put(t.bytes, 0, 4, false);
    put(t.bytes, 0x1D, 4, false); // LC_CODE_SIGNATURE
    put(t.bytes, 16, 4, false);
    put(t.bytes, dataoff, 4, false);
    put(t.bytes, sig.size(), 4, false);
    t.bytes.resize(head, '\0');
    t.bytes += Bytes(code_bytes, 'C');
    t.bytes.resize(dataoff, '\0');
    t.bytes += sig;
    t.cms_in_slice = dataoff + cms_at;
    t.code = {head, head + code_bytes};
    return t;
}

/// A universal image of `slices` (32-bit architecture table, slices at 16-byte boundaries).
Image build_fat(const std::vector<std::pair<std::uint32_t, Thin>>& slices, std::size_t signed_slice) {
    Image out;
    Bytes b;
    put(b, 0xCAFEBABE, 4, true);
    put(b, slices.size(), 4, true);
    std::size_t at = (8 + slices.size() * 20 + 15) / 16 * 16;
    std::vector<std::size_t> offsets;
    for (const auto& [cpu, thin] : slices) {
        offsets.push_back(at);
        put(b, cpu, 4, true);
        put(b, 0, 4, true);
        put(b, at, 4, true);
        put(b, thin.bytes.size(), 4, true);
        put(b, 4, 4, true);
        at = (at + thin.bytes.size() + 15) / 16 * 16;
    }
    for (std::size_t i = 0; i < slices.size(); ++i) {
        b.resize(offsets[i], '\0');
        b += slices[i].second.bytes;
        out.code.push_back({offsets[i] + slices[i].second.code.first, offsets[i] + slices[i].second.code.second});
    }
    out.bytes = std::move(b);
    out.blob_off = offsets[signed_slice] + slices[signed_slice].second.cms_in_slice;
    return out;
}

// ---- the injected tree and leg

struct Read {
    std::uint64_t offset = 0;
    std::size_t served = 0;
};

/// absolute file path -> bytes, with every chunk call recorded.
struct Tree {
    std::map<std::string, std::string> files;
    std::vector<Read> reads;                      ///< every chunk call that reached a file, in order
    std::map<std::uint64_t, std::size_t> per_offset; ///< chunk calls by offset
    std::map<std::string, std::size_t> per_path;     ///< chunk calls by path
    std::set<std::string> deny;                      ///< paths whose every read answers permission_denied
    std::set<std::string> links;                     ///< file paths a listing types as a link
    /// Called before a chunk is served: its offset, how many chunk calls at that offset came before, the bytes and the stamp.
    std::function<void(std::uint64_t offset, std::size_t before, yuzu::shared::SecretBytes& bytes, cd::rd::FileStamp& stamp)> change;
    /// Called before a chunk is served: a status to answer in place of the bytes (a file gone, a refusal).
    std::function<std::optional<cd::rd::ReadStatus>(std::uint64_t offset, std::size_t before)> fail;
    /// Added to the leg's clock: a test moves time on by setting it, so no case sleeps or reads a real deadline.
    std::chrono::steady_clock::duration skew{};
    const std::chrono::steady_clock::time_point start = std::chrono::steady_clock::now();
    /// What a read's stamp and a listing report as the owner and (for a read) the link count; none: not reported. `owner_at` and
    /// `nlink_at` give one path its own value. Nothing but the delivering read or listing carries them: `opens` counts the
    /// other way a leg could be asked about a path, which no reader of a store may use.
    std::optional<std::uint64_t> owner;
    std::optional<std::uint64_t> nlink;
    std::map<std::string, std::uint64_t> owner_at;
    std::map<std::string, std::uint64_t> nlink_at;
    std::size_t listings = 0;
    std::size_t opens = 0;
    std::function<void()> on_list;                       ///< called at the start of every listing
    std::set<std::string> deny_dirs;                     ///< directories whose listing is refused for permission
    std::map<std::string, cd::fsw::RootState> root_at;   ///< a root check that answers other than the files say
    bool missing_is_error = false;                       ///< a directory with nothing below it fails its listing

    [[nodiscard]] std::size_t reads_at(std::uint64_t offset) const {
        const auto it = per_offset.find(offset);
        return it == per_offset.end() ? 0 : it->second;
    }

    [[nodiscard]] std::size_t reads_of(const std::string& path) const {
        const auto it = per_path.find(path);
        return it == per_path.end() ? 0 : it->second;
    }

    [[nodiscard]] static std::optional<std::uint64_t> pick(const std::map<std::string, std::uint64_t>& own, const std::string& path,
                                                           const std::optional<std::uint64_t>& otherwise) {
        const auto it = own.find(path);
        return it == own.end() ? otherwise : std::optional<std::uint64_t>{it->second};
    }

    [[nodiscard]] cd::FileLeg leg() {
        cd::FileLeg l;
        l.fs.list = [this](const std::string& dir, std::size_t) {
            ++listings;
            if (on_list)
                on_list();
            cd::fsw::ListResult r;
            if (deny_dirs.contains(dir)) {
                r.error = true;
                r.cause = cd::fsw::ListError::permission_denied;
                return r;
            }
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
            if (r.entries.empty() && missing_is_error)
                r.error = true; // nothing lies below it: the directory is not there
            r.owner = pick(owner_at, dir, owner);
            return r;
        };
        l.fs.open_file = [this](const std::string&) {
            ++opens;
            return std::optional<cd::fsw::FileView>{};
        };
        l.root_state = [this](const std::string& dir) { // a directory is there when a file lies below it
            if (const auto at = root_at.find(dir); at != root_at.end())
                return at->second;
            const bool present = std::ranges::any_of(files, [&](const auto& f) { return f.first.starts_with(dir + "/"); });
            return present ? cd::fsw::RootState::ok : cd::fsw::RootState::not_found;
        };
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
            const std::size_t before = per_offset[offset]++; // the chunk calls at this offset that came first
            if (fail) {
                if (const auto status = fail(offset, before)) {
                    c.status = *status;
                    return c;
                }
            }
            const std::string& whole = it->second;
            const std::size_t at = static_cast<std::size_t>(std::min<std::uint64_t>(offset, whole.size()));
            const std::size_t n = std::min({max_bytes, std::size_t{1} << 20, whole.size() - at});
            c.status = cd::rd::ReadStatus::ok;
            c.bytes = yuzu::shared::SecretBytes(std::string_view(whole.substr(at, n)));
            c.eof = n < max_bytes; // a short read: fewer bytes than asked
            c.stamp.size = whole.size();
            c.stamp.mtime_s = 1;
            c.stamp.owner = pick(owner_at, path, owner);
            c.stamp.links = pick(nlink_at, path, nlink);
            ++per_path[path];
            if (change)
                change(offset, before, c.bytes, c.stamp);
            reads.push_back({offset, c.bytes.size()});
            return c;
        };
        l.fs.now = [this] { return start + skew; };
        return l;
    }
};


/// The parser of a signature blob in the ranged cases: one object, the blob's own bytes, so that only the reads are under
/// test. The cases that read a real signature use scan::signature_parser, through scan::scan_source.
cd::SignatureParser blob_parser() {
    return [](const std::string&, cd::BinaryFormat, std::string_view blob, yuzu::shared::cert::Budget&) {
        cd::ParsedFile out;
        cd::FileObject o;
        cd::assign_der(o, blob);
        out.objects.push_back(std::move(o));
        return out;
    };
}

/// The root of a walk over `root`: every file is sniffed (the image rule is the reader's), none is a sniff hit.
cd::FileRoot carried_root(const std::string& root, const cd::FileLeg&) {
    cd::FileRoot r;
    r.id = "test:" + root;
    r.kind = "file";
    r.root = root;
    r.store_id = root;
    r.parse = [](const std::string&, std::string_view, yuzu::shared::cert::Budget&) { return cd::ParsedFile{}; };
    r.parse_signature = blob_parser();
    r.admit = [](const std::string&) { return cd::Admit::sniff; };
    r.sniff_hit = [](std::string_view) { return false; };
    r.verify_multi_chunk = true;
    return r;
}

struct Walked {
    std::vector<cd::Item> items;
    std::vector<cd::SourceStatus> gaps;
};

Walked walk_from(const cd::ReadFn& read, std::string position) {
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
    return walk_from(read, {});
}

Walked walk_root(Tree& tree, const std::string& root = "/r") {
    const cd::FileLeg leg = tree.leg();
    return walk_all(cd::file_reader(carried_root(root, leg), leg));
}

bool has_gap(const Walked& w, std::string_view state, std::string_view reason) {
    return std::ranges::any_of(w.gaps, [&](const cd::SourceStatus& g) { return sc::token(g.state) == state && g.reason.view() == reason; });
}

bool has_gap(const std::vector<cd::SourceStatus>& gaps, std::string_view state, std::string_view reason) {
    return std::ranges::any_of(gaps, [&](const cd::SourceStatus& g) { return sc::token(g.state) == state && g.reason.view() == reason; });
}

/// Every read after the first (the sniff) stays out of the image's code, and the reads together stay small.
void require_no_code_read(const Tree& tree, const Image& img) {
    REQUIRE(tree.reads.size() > 1);
    CHECK(tree.reads[0].offset == 0); // the sniff
    CHECK(tree.reads[0].served <= cd::kSniffBytes);
    std::size_t rest = 0;
    for (std::size_t i = 1; i < tree.reads.size(); ++i) {
        const Read& r = tree.reads[i];
        rest += r.served;
        for (const auto& [begin, end] : img.code) {
            INFO("read " << i << " at " << r.offset << " for " << r.served);
            const bool inside = r.offset < end && r.offset + r.served > begin;
            CHECK_FALSE(inside);
        }
    }
    CHECK(rest < 32 * 1024); // the headers and the two reads of the signature, never the file
    CHECK(img.bytes.size() > 64 * 1024); // the control: the image is larger than everything read
}

/// The chunk calls a clean walk of `img` makes before the first read of its signature region: the sniff and the headers.
std::size_t calls_before_region(const Image& img) {
    Tree control;
    control.files["/r/app.exe"] = img.bytes;
    (void)walk_root(control);
    std::size_t n = 0;
    while (n < control.reads.size() && control.reads[n].offset != img.blob_off)
        ++n;
    REQUIRE(n < control.reads.size());
    return n;
}

/// A full slice over `plan`, as the action writes it: every row, the trailer last.
std::vector<std::string> rows_of(std::vector<cd::Source> plan) {
    const cd::Request req = cd::parse_request([](std::string_view) { return std::string{}; }, cd::kScanSourceKinds);
    cd::SliceEnv env;
    env.request = &req;
    env.make_plan = [&plan] { return std::move(plan); };
    env.key.value.fill(0x42);
    env.slice_bytes = sc::kSliceBytes;
    env.tail_reserve = sc::kTailReserve;
    env.decode = yuzu::certificates_ssh_openpgp::decode_object;
    std::vector<std::string> rows;
    (void)cd::run_slice(env, [&](std::string_view row) { rows.emplace_back(row); });
    return rows;
}

/// A slice over one reader.
std::vector<std::string> slice_rows(const cd::ReadFn& read) {
    return rows_of({cd::Source{"test:/r", "file", read}});
}

/// The accounts of a device whose account list is known whole and names no account: every directory is the machine's.
std::shared_ptr<const scan::Accounts> known_accounts() {
    return std::make_shared<const scan::Accounts>();
}

/// A slice over the real source of a scan root over `tree`, with the keystore password the action delivered (or none).
std::vector<std::string> scan_rows(Tree& tree, const char* operator_password = nullptr) {
    std::vector<cd::Source> plan;
    plan.push_back(scan::scan_source({"/r", 2}, tree.leg(), operator_password, known_accounts()));
    return rows_of(std::move(plan));
}

bool any_row_has(const std::vector<std::string>& rows, std::string_view text) {
    return std::ranges::any_of(rows, [&](const std::string& r) { return r.find(text) != std::string::npos; });
}

/// A coverage row that holds `text`.
bool coverage_row_has(const std::vector<std::string>& rows, std::string_view text) {
    return std::ranges::any_of(rows, [&](const std::string& r) {
        return r.starts_with("coverage|") && r.find(text) != std::string::npos;
    });
}

/// The action's stop, answering true once: on the `nth` poll made after `reads` chunk calls of the current slice were
/// served (the sniff is call 1). read_bounded polls before every chunk and once more after the last one. `armed` false: it
/// never answers, which is the action's stop cleared.
struct StopAt {
    const Tree& tree;
    std::size_t reads = 0;
    std::size_t nth = 1;
    std::size_t base = 0;
    std::size_t polls = 0;
    bool armed = true;

    bool operator()() { return armed && tree.reads.size() - base == reads && ++polls == nth; }
    void next_slice() {
        base = tree.reads.size();
        polls = 0;
    }
};

const Bytes kBlob = "signature-blob-0123456789abcdef-signature-blob-0123456789abcdef";

// ---- the signature: a SignedData over certificates of the corpus

Bytes raw_of(const std::string& hex) {
    Bytes out;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
        out += static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16));
    return out;
}

cmsfx::Der der_of(const Bytes& b) {
    return cmsfx::Der(b.begin(), b.end());
}

Bytes text_of(const cmsfx::Der& d) {
    return Bytes(d.begin(), d.end());
}

/// The SignerInfo identifier of `der`: its issuer name and serial number as the certificate holds them, so the signer is
/// matched by the bytes of the certificate.
cmsfx::Der sid_of(const Bytes& der) {
    const unsigned char* p = reinterpret_cast<const unsigned char*>(der.data());
    const std::unique_ptr<X509, decltype(&X509_free)> x(d2i_X509(nullptr, &p, static_cast<long>(der.size())), X509_free);
    REQUIRE(x != nullptr);
    unsigned char* buf = nullptr;
    int n = i2d_X509_NAME(X509_get_issuer_name(x.get()), &buf);
    REQUIRE(n > 0);
    const cmsfx::Der issuer(buf, buf + n);
    OPENSSL_free(buf);
    buf = nullptr;
    n = i2d_ASN1_INTEGER(X509_get_serialNumber(x.get()), &buf);
    REQUIRE(n > 0);
    const cmsfx::Der serial(buf, buf + n);
    OPENSSL_free(buf);
    return cmsfx::seq(cmsfx::cat(issuer, serial));
}

/// Four certificates of the corpus and the SignedData that carries them: the signer and its chain in the outer set, and a
/// timestamp token (inside the signer's unsigned attributes) with the timestamp signer and its chain, which the outer set
/// does not hold.
struct Pki {
    Bytes leaf, ca, tsa, tsa_ca;
    Bytes blob;

    [[nodiscard]] std::vector<std::pair<std::string, std::string>> expected() const {
        return {{id_of(leaf), "signer"}, {id_of(ca), "chain"}, {id_of(tsa), "timestamp_signer"}, {id_of(tsa_ca), "timestamp_chain"}};
    }
};

Pki make_pki() {
    Pki p;
    p.leaf = raw_of(corpus::kRsaLeafHex);
    p.ca = raw_of(corpus::kRsaCaHex);
    p.tsa = raw_of(corpus::kEcCaHex);
    p.tsa_ca = raw_of(corpus::kEd25519Hex);
    cmsfx::SdSpec token;
    token.econtent_type = "1.2.840.113549.1.9.16.1.4"; // id-ct-TSTInfo
    token.econtent = cmsfx::bytes("tst-info-bytes");
    token.certs = {der_of(p.tsa), der_of(p.tsa_ca)};
    token.signers = {cmsfx::signer_info(sid_of(p.tsa))};
    cmsfx::SdSpec outer;
    outer.econtent_type = "1.3.6.1.4.1.311.2.1.4"; // SPC indirect data
    outer.econtent = cmsfx::bytes("indirect-data-content");
    outer.certs = {der_of(p.leaf), der_of(p.ca)};
    outer.signers = {cmsfx::signer_info(sid_of(p.leaf), cmsfx::attribute(cmsfx::kOidRfc3161Token, cmsfx::signed_data(token)))};
    p.blob = text_of(cmsfx::signed_data(outer));
    return p;
}

/// `certs[level]` signs a SignedData of its own that holds the next level in a nested-signature attribute; the last level
/// holds `tail` instead.
cmsfx::Der nested_chain(const std::vector<Bytes>& certs, std::size_t level, const cmsfx::Der& tail) {
    cmsfx::SdSpec s;
    s.certs = {der_of(certs[level])};
    const cmsfx::Der inner = level + 1 < certs.size() ? nested_chain(certs, level + 1, tail) : tail;
    s.signers = {cmsfx::signer_info(sid_of(certs[level]), cmsfx::attribute(cmsfx::kOidNestedSignature, inner))};
    return cmsfx::signed_data(s);
}

/// What a scan root reports for the files of `tree`: the real source of the shell (candidate rule, sniff, parser and
/// signature parser), read to its end.
Walked walk_scan(Tree& tree, const std::string& root = "/r") {
    const cd::Source source = scan::scan_source({root, 2}, tree.leg(), nullptr);
    return walk_all(source.read);
}

std::string prop_of(const cd::Item& item, std::string_view key) {
    for (const sc::Prop& p : item.occ.props)
        if (p.key == key)
            return p.value;
    return {};
}

const cd::Item* item_with(const Walked& w, const std::string& id) {
    for (const cd::Item& i : w.items)
        if (i.id == id)
            return &i;
    return nullptr;
}

/// The four certificates of `pki`, each once, with its role and the format of the signature, and no gap.
void require_roles(const Walked& w, const Pki& pki, std::string_view format) {
    REQUIRE(w.items.size() == 4);
    CHECK(w.gaps.empty());
    for (const auto& [id, role] : pki.expected()) {
        INFO(role);
        const cd::Item* item = item_with(w, id);
        REQUIRE(item != nullptr);
        CHECK(item->kind == sc::Kind::x509);
        CHECK(prop_of(*item, "sign.role") == role);
        CHECK(prop_of(*item, "sign.format") == format);
    }
}

} // namespace

// ---- the signature of an image, read by range ----

TEST_CASE("carried ranged: a signed PE is read through its headers and its signature range, never its code",
          "[certificates_carried][ranged]") {
    const Image img = build_pe(kBlob, 200 * 1024); // the code lies past the first 64 KiB the sniff reads
    Tree tree;
    tree.files["/r/app.exe"] = img.bytes;
    const Walked w = walk_root(tree);
    REQUIRE(w.items.size() == 1);
    CHECK(w.gaps.empty());
    CHECK(w.items[0].id == id_of(kBlob));
    CHECK(w.items[0].occ.store_or_path == "/r/app.exe");
    CHECK(w.items[0].occ.offset == img.blob_off); // the blob's place in the file, so two blobs never share one
    require_no_code_read(tree, img);
    CHECK(tree.reads_at(img.blob_off) == 2); // the signature region: read twice, compared
}

TEST_CASE("carried ranged: a universal Mach-O is read through its headers and the signature of the signed slice only",
          "[certificates_carried][ranged]") {
    const Thin signed_slice = build_thin(kArm64, 100 * 1024, kBlob);
    const Thin ad_hoc = build_thin(kX8664, 50 * 1024, Bytes{});
    const Image img = build_fat({{kArm64, signed_slice}, {kX8664, ad_hoc}}, 0);
    Tree tree;
    tree.files["/r/lib.dylib"] = img.bytes;
    const Walked w = walk_root(tree);
    REQUIRE(w.items.size() == 1);
    CHECK(w.gaps.empty());
    CHECK(w.items[0].id == id_of(kBlob));
    CHECK(w.items[0].occ.offset == img.blob_off);
    require_no_code_read(tree, img);
    CHECK(tree.reads_at(img.blob_off) == 2);
}

TEST_CASE("carried ranged: a universal Mach-O with more than 16 architectures is partial walk_budget",
          "[certificates_carried][ranged]") {
    const auto universal = [](std::size_t archs) {
        std::vector<std::pair<std::uint32_t, Thin>> slices;
        for (std::size_t i = 0; i < archs; ++i)
            slices.push_back({kArm64 + static_cast<std::uint32_t>(i), build_thin(kArm64, 64, i == 0 ? kBlob : Bytes{})});
        return build_fat(slices, 0);
    };
    Tree tree;
    SECTION("16 architectures are read") {
        const Image img = universal(16);
        tree.files["/r/lib.dylib"] = img.bytes;
        const Walked w = walk_root(tree);
        CHECK(w.items.size() == 1);
        CHECK_FALSE(has_gap(w, "partial", "walk_budget"));
    }
    SECTION("17 architectures yield no object and the file is partial walk_budget") {
        const Image img = universal(17);
        tree.files["/r/lib.dylib"] = img.bytes;
        const Walked w = walk_root(tree);
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "walk_budget"));
        CHECK(tree.reads_at(img.blob_off) == 0);
    }
}

TEST_CASE("carried ranged: an unsigned image and an ad hoc signed Mach-O yield no object and a complete source",
          "[certificates_carried][ranged]") {
    const Image unsigned_pe = build_pe(Bytes{}, 1024);
    const Image ad_hoc = build_fat({{kArm64, build_thin(kArm64, 1024, Bytes{})}}, 0);
    Tree tree;
    tree.files["/r/plain.exe"] = unsigned_pe.bytes;
    tree.files["/r/adhoc.dylib"] = ad_hoc.bytes;
    const cd::FileLeg leg = tree.leg();
    const cd::ReadFn read = cd::file_reader(carried_root("/r", leg), leg);
    const Walked w = walk_all(read);
    CHECK(w.items.empty());
    CHECK(w.gaps.empty());
    CHECK(tree.reads_of("/r/plain.exe") > 1);  // the control: both images were looked at
    CHECK(tree.reads_of("/r/adhoc.dylib") > 1);
    // and as the action reports it: the source is complete, with no gap row
    const std::vector<std::string> rows = slice_rows(read);
    CHECK(coverage_row_has(rows, "|complete|"));
    CHECK_FALSE(coverage_row_has(rows, "|partial|"));
}

TEST_CASE("carried ranged: a blob that differs between the two reads is store_changed_during_read",
          "[certificates_carried][ranged]") {
    const Image img = build_pe(kBlob, 4096);
    Tree tree;
    tree.files["/r/app.exe"] = img.bytes;
    SECTION("the bytes of the second read differ") {
        tree.change = [&](std::uint64_t offset, std::size_t before, yuzu::shared::SecretBytes& bytes, cd::rd::FileStamp&) {
            if (offset == img.blob_off && before == 1)
                bytes[bytes.size() / 2] ^= 0x01;
        };
        const Walked w = walk_root(tree);
        CHECK(w.items.empty()); // nothing of a file that did not read through is delivered
        CHECK(has_gap(w, "partial", "store_changed_during_read"));
        CHECK(tree.reads_at(img.blob_off) == 2);
    }
    SECTION("the file's stamp moved after the sniff") {
        tree.change = [&](std::uint64_t offset, std::size_t, yuzu::shared::SecretBytes&, cd::rd::FileStamp& stamp) {
            if (offset == img.blob_off)
                stamp.mtime_s = 2;
        };
        const Walked w = walk_root(tree);
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "store_changed_during_read"));
    }
    SECTION("the control: reads that agree deliver the blob") {
        const Walked w = walk_root(tree);
        CHECK(w.items.size() == 1);
        CHECK(w.gaps.empty());
    }
}

TEST_CASE("carried ranged: a second ranged read that finds the file gone is store_changed_during_read",
          "[certificates_carried][ranged]") {
    const Image img = build_pe(kBlob, 4096);
    Tree tree;
    tree.files["/r/app.exe"] = img.bytes;
    const auto second_read_answers = [&](cd::rd::ReadStatus status) {
        tree.fail = [&img, status](std::uint64_t offset, std::size_t before) -> std::optional<cd::rd::ReadStatus> {
            if (offset == img.blob_off && before == 1)
                return status;
            return std::nullopt;
        };
    };
    SECTION("gone") {
        second_read_answers(cd::rd::ReadStatus::not_found);
        const Walked w = walk_root(tree);
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "store_changed_during_read"));
    }
    SECTION("not a regular file at the second read") {
        second_read_answers(cd::rd::ReadStatus::not_regular);
        const Walked w = walk_root(tree);
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "store_changed_during_read"));
    }
    SECTION("a read that failed for another reason is that read's own gap") {
        second_read_answers(cd::rd::ReadStatus::permission_denied);
        const Walked w = walk_root(tree);
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "permission_denied"));
        CHECK_FALSE(has_gap(w, "partial", "store_changed_during_read"));
    }
}

TEST_CASE("carried ranged: a first ranged read cut by the file deadline is deadline_exceeded, not store_changed_during_read",
          "[certificates_carried][ranged]") {
    // a blob of two chunks: the clock moves on while the first chunk of the read is served, and the read asks it again
    // before the second chunk
    const Bytes blob(sc::kMaxObjectBytes / 4 * 3 / 2, 's');
    REQUIRE(blob.size() > cd::kFileChunkBytes);
    const Image img = build_pe(blob, 0);
    Tree tree;
    tree.files["/r/app.exe"] = img.bytes;
    const std::size_t late_read = GENERATE(std::size_t{0}, std::size_t{1}); // the read of the region the clock runs out in
    INFO("the clock runs out in read " << late_read);
    tree.change = [&](std::uint64_t offset, std::size_t before, yuzu::shared::SecretBytes& bytes, cd::rd::FileStamp&) {
        if (offset != img.blob_off)
            return;
        if (before == 1)
            bytes[bytes.size() / 2] ^= 0x01; // the second read differs too: the clock is still looked at first
        if (before == late_read)
            tree.skew = std::chrono::hours(1);
    };
    const Walked w = walk_root(tree);
    CHECK(w.items.empty());
    CHECK(has_gap(w, "partial", "deadline_exceeded"));
    CHECK_FALSE(has_gap(w, "partial", "store_changed_during_read"));
}

TEST_CASE("carried ranged: a certificate table entry of another type is never read and the file is partial format_unsupported",
          "[certificates_carried][ranged]") {
    const Bytes other = "x509-entry-bytes-0123456789abcdef";
    Tree tree;
    SECTION("only entries of another type: the file reads as signed, not as unsigned") {
        const Image img = build_pe_blobs({other, other}, 1024, {1, 4});
        tree.files["/r/app.exe"] = img.bytes;
        const Walked w = walk_root(tree);
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "format_unsupported"));
        CHECK(tree.reads_at(img.blob_offs[0]) == 0);
        CHECK(tree.reads_at(img.blob_offs[1]) == 0);
    }
    SECTION("beside a PKCS#7 entry: that one is read and the gap is still said") {
        const Image img = build_pe_blobs({other, kBlob}, 1024, {1, 2});
        tree.files["/r/app.exe"] = img.bytes;
        const Walked w = walk_root(tree);
        REQUIRE(w.items.size() == 1);
        CHECK(w.items[0].id == id_of(kBlob));
        CHECK(has_gap(w, "partial", "format_unsupported"));
        CHECK(tree.reads_at(img.blob_offs[0]) == 0);
        CHECK(tree.reads_at(img.blob_offs[1]) == 2);
    }
}

TEST_CASE("carried ranged: a certificate table of 17 PKCS#7 entries yields the first 16 and is partial walk_budget",
          "[certificates_carried][ranged]") {
    std::vector<Bytes> blobs;
    for (std::size_t i = 0; i < 17; ++i)
        blobs.push_back(kBlob + std::to_string(i));
    const Image img = build_pe_blobs(blobs, 1024);
    REQUIRE(img.blob_offs.size() == 17);
    Tree tree;
    tree.files["/r/app.exe"] = img.bytes;
    const Walked w = walk_root(tree);
    CHECK(w.items.size() == 16);
    CHECK(has_gap(w, "partial", "walk_budget"));
    for (std::size_t i = 0; i < 16; ++i)
        CHECK(item_with(w, id_of(blobs[i])) != nullptr);
    CHECK(item_with(w, id_of(blobs[16])) == nullptr);
    CHECK(tree.reads_at(img.blob_offs[16]) == 0);
}

/// A SignedData of `n` distinct synthetic certificates (serials `first` to `first + n - 1`) and no signer: what a real
/// parser of the image's regions reads, and charges to the image's budget one certificate at a time.
Bytes certs_blob(std::size_t n, std::size_t first = 0) {
    cmsfx::SdSpec sd;
    sd.econtent_type = "1.3.6.1.4.1.311.2.1.4"; // SPC indirect data
    sd.econtent = cmsfx::bytes("indirect-data-content");
    for (std::size_t i = 0; i < n; ++i) {
        const std::size_t serial = first + i;
        cmsfx::CertSpec c;
        c.issuer = "Region CA";
        c.subject = "Region leaf";
        c.serial = {0x01, static_cast<unsigned char>(serial >> 16), static_cast<unsigned char>(serial >> 8),
                    static_cast<unsigned char>(serial)};
        sd.certs.push_back(cmsfx::certificate(c));
    }
    return text_of(cmsfx::signed_data(sd));
}

TEST_CASE("carried ranged: the certificates of every signature region together are the one cap of the image's budget",
          "[certificates_carried][ranged][cert_bounds]") {
    constexpr std::size_t kCap = sc::kMaxCertsPerSource;
    Tree tree;
    SECTION("two regions that fill the cap exactly are complete") {
        const Image img = build_pe_blobs({certs_blob(kCap / 2), certs_blob(kCap / 2, kCap / 2)}, 1024);
        tree.files["/r/app.exe"] = img.bytes;
        const Walked w = walk_scan(tree);
        CHECK(w.items.size() == kCap);
        CHECK_FALSE(has_gap(w, "partial", "resource_exhausted"));
        CHECK_FALSE(has_gap(w, "partial", "walk_budget"));
    }
    SECTION("a region that would pass the cap keeps what fits and is partial resource_exhausted") {
        const Image img = build_pe_blobs({certs_blob(kCap / 2), certs_blob(kCap / 2 + 1, kCap / 2)}, 1024);
        tree.files["/r/app.exe"] = img.bytes;
        const Walked w = walk_scan(tree);
        CHECK(w.items.size() == kCap);
        CHECK(has_gap(w, "partial", "resource_exhausted"));
        CHECK_FALSE(has_gap(w, "partial", "walk_budget"));
    }
    SECTION("a region after the cap is reached is never read") {
        const Image img = build_pe_blobs({certs_blob(kCap / 2), certs_blob(kCap / 2 + 1, kCap / 2), certs_blob(1, kCap + 1)}, 1024);
        tree.files["/r/app.exe"] = img.bytes;
        const Walked w = walk_scan(tree);
        CHECK(w.items.size() == kCap);
        CHECK(has_gap(w, "partial", "resource_exhausted"));
        CHECK(tree.reads_at(img.blob_offs[1]) == 2);
        CHECK(tree.reads_at(img.blob_offs[2]) == 0);
    }
}

TEST_CASE("carried ranged: one image's reads share a running budget of 16 MiB and 4,096 calls",
          "[certificates_carried][ranged]") {
    cd::FileLeg leg; // answers every range in full, so only the reader's own running budget can end a read
    leg.read_chunk = [](const std::string&, std::uint64_t, std::size_t n) {
        cd::rd::Chunk c;
        c.status = cd::rd::ReadStatus::ok;
        c.bytes = yuzu::shared::SecretBytes(n, 'x');
        return c;
    };
    leg.fs.now = [] { return std::chrono::steady_clock::time_point{}; };
    const std::string path = "/r/app.exe";
    const cd::rd::FileStamp stamp{};
    const auto deadline = std::chrono::steady_clock::time_point::max();
    yuzu::shared::SecretBytes out;
    SECTION("bytes: reads that add up to 16 MiB are served and the next byte is partial walk_budget") {
        cd::detail::RangeReader r(leg, path, stamp, deadline);
        CHECK(r.read_into(0, cd::kFileWindowBytes / 2, out));
        CHECK(r.read_into(0, cd::kFileWindowBytes / 2, out));
        CHECK(r.stop() == cd::detail::RangeStop::none);
        yuzu::shared::SecretBytes refused;
        CHECK_FALSE(r.read_into(0, 1, refused));
        CHECK(r.stop() == cd::detail::RangeStop::budget);
        CHECK(refused.empty());
        const cd::SourceStatus gap = cd::detail::range_gap(r);
        CHECK(gap.state == cd::CoverageState::partial);
        CHECK(gap.reason.view() == "walk_budget");
    }
    SECTION("bytes: one read past what is left is refused whole, whatever came before") {
        cd::detail::RangeReader r(leg, path, stamp, deadline);
        CHECK(r.read_into(0, 10, out));
        CHECK_FALSE(r.read_into(0, cd::kFileWindowBytes - 9, out));
        CHECK(r.stop() == cd::detail::RangeStop::budget);
    }
    SECTION("calls: 4,096 reads are served and the 4,097th is partial walk_budget") {
        cd::detail::RangeReader r(leg, path, stamp, deadline);
        for (std::size_t i = 0; i < 4096; ++i)
            REQUIRE(r.read_into(i, 1, out));
        CHECK(r.stop() == cd::detail::RangeStop::none);
        CHECK_FALSE(r.read_into(4096, 1, out));
        CHECK(r.stop() == cd::detail::RangeStop::budget);
        CHECK(cd::detail::range_gap(r).reason.view() == "walk_budget");
    }
    SECTION("once a read ended short every later read answers nothing") {
        cd::detail::RangeReader r(leg, path, stamp, deadline);
        CHECK_FALSE(r.read_into(0, cd::kFileWindowBytes + 1, out));
        CHECK_FALSE(r.read_into(0, 1, out));
        CHECK(r.stop() == cd::detail::RangeStop::budget);
    }
}

TEST_CASE("carried ranged: every exit of a ranged read wipes the blocks it held", "[certificates_carried][ranged][wipe]") {
    using yuzu::test::WipeProbe;
    struct Exit {
        const char* what;
        std::function<void(cd::FileLeg&)> shape;      // how the leg answers
        std::chrono::steady_clock::time_point deadline; // the read's own clock
        std::size_t len;                              // what the read asks for
        bool held;                                    // a chunk was handed out
        cd::detail::RangeStop stop;
    };
    const auto never = std::chrono::steady_clock::time_point::max();
    const std::vector<Exit> exits{
        {"a complete read", [](cd::FileLeg&) {}, never, 16, true, cd::detail::RangeStop::none},
        {"a read the running budget refuses", [](cd::FileLeg&) {}, never, cd::kFileWindowBytes + 1, false,
         cd::detail::RangeStop::budget},
        {"a stop hook that fires", [](cd::FileLeg& l) { l.stop = [] { return true; }; }, never, 16, false,
         cd::detail::RangeStop::stopped},
        {"a deadline already passed", [](cd::FileLeg&) {}, std::chrono::steady_clock::time_point{}, 16, false,
         cd::detail::RangeStop::deadline},
        {"a chunk that fails", [](cd::FileLeg& l) {
             const auto inner = l.read_chunk;
             l.read_chunk = [inner](const std::string& p, std::uint64_t o, std::size_t n) {
                 cd::rd::Chunk c = inner(p, o, n);
                 c.status = cd::rd::ReadStatus::io;
                 return c;
             };
         }, never, 16, true, cd::detail::RangeStop::failed},
        {"a chunk whose stamp moved", [](cd::FileLeg& l) {
             const auto inner = l.read_chunk;
             l.read_chunk = [inner](const std::string& p, std::uint64_t o, std::size_t n) {
                 cd::rd::Chunk c = inner(p, o, n);
                 c.stamp.size = 99;
                 return c;
             };
         }, never, 16, true, cd::detail::RangeStop::changed},
    };
    for (const Exit& e : exits) {
        INFO(e.what);
        WipeProbe probe;
        std::vector<const void*> blocks;
        cd::FileLeg leg;
        leg.read_chunk = [&blocks](const std::string&, std::uint64_t, std::size_t n) {
            cd::rd::Chunk c;
            c.status = cd::rd::ReadStatus::ok;
            c.bytes = yuzu::shared::SecretBytes(n, 'x');
            blocks.push_back(c.bytes.data());
            return c;
        };
        leg.fs.now = [] { return std::chrono::steady_clock::time_point{} + std::chrono::seconds(1); };
        e.shape(leg);
        const std::string path = "/r/app.exe";
        {
            cd::detail::RangeReader r(leg, path, cd::rd::FileStamp{}, e.deadline);
            yuzu::shared::SecretBytes out;
            const bool ok = r.read_into(0, e.len, out);
            CHECK(ok == (e.stop == cd::detail::RangeStop::none));
            CHECK(r.stop() == e.stop);
            if (ok)
                CHECK(out.size() == e.len); // the control: what a completed read hands on is the block, held until `out` dies
            else
                CHECK(out.empty());
        }
        CHECK(blocks.empty() == !e.held);
        for (const void* b : blocks)
            CHECK(WipeProbe::wiped(b));
        CHECK(WipeProbe::every_record_zero());
    }
}

TEST_CASE("carried ranged: a signature blob over the cap is partial over_object_bound and is never read",
          "[certificates_carried][ranged]") {
    const Image img = build_pe(Bytes(sc::kMaxObjectBytes + 1024, 's'), 0);
    Tree tree;
    tree.files["/r/big.exe"] = img.bytes;
    const Walked w = walk_root(tree);
    CHECK(w.items.empty());
    CHECK(has_gap(w, "partial", "over_object_bound"));
    CHECK_FALSE(has_gap(w, "partial", "walk_budget"));
    CHECK(tree.reads_at(img.blob_off) == 0);
}

TEST_CASE("carried ranged: a second region that cannot be read, and a parser that throws, leave every signature block wiped",
          "[certificates_carried][ranged][wipe]") {
    using yuzu::test::WipeProbe;
    // the blocks the parser sees: the region's own block (a view of it is what the parser gets) and the block of the object it makes
    std::vector<const void*> blocks;
    bool throws = false;
    const cd::SignatureParser parser = [&blocks, &throws](const std::string&, cd::BinaryFormat, std::string_view blob, yuzu::shared::cert::Budget&) {
        blocks.push_back(blob.data());
        cd::ParsedFile out;
        cd::FileObject o;
        cd::assign_der(o, blob);
        blocks.push_back(o.der.data());
        out.objects.push_back(std::move(o));
        if (throws)
            throw std::runtime_error("signature parser");
        return out;
    };
    const auto walk_with = [&](Tree& tree) {
        const cd::FileLeg leg = tree.leg();
        cd::FileRoot root = carried_root("/r", leg);
        root.parse_signature = parser;
        return walk_all(cd::file_reader(root, leg));
    };
    SECTION("the read of the second region fails after the first region was held") {
        const Image img = build_pe_blobs({kBlob + "0", kBlob + "1"}, 1024);
        REQUIRE(img.blob_offs.size() == 2);
        Tree tree;
        tree.files["/r/app.exe"] = img.bytes;
        tree.fail = [&](std::uint64_t offset, std::size_t) -> std::optional<cd::rd::ReadStatus> {
            return offset == img.blob_offs[1] ? std::optional<cd::rd::ReadStatus>{cd::rd::ReadStatus::io} : std::nullopt;
        };
        const WipeProbe probe;
        const Walked w = walk_with(tree);
        CHECK(w.items.empty()); // nothing read so far is reported
        CHECK_FALSE(w.gaps.empty());
        REQUIRE(blocks.size() == 2); // the control: the first region was parsed, the second never reached the parser
    }
    SECTION("the signature parser throws on the first region") {
        const Image img = build_pe(kBlob, 1024);
        Tree tree;
        tree.files["/r/app.exe"] = img.bytes;
        throws = true;
        const WipeProbe probe;
        const Walked w = walk_with(tree);
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "unreadable_file")); // the read is that file's gap, not the slice's failure
        REQUIRE(blocks.size() == 2);
    }
    for (const void* b : blocks)
        CHECK(WipeProbe::wiped(b)); // an address can come round again, so every record of it is the claim
    CHECK(WipeProbe::count() >= blocks.size());
    CHECK(WipeProbe::every_record_zero());
}

// ---- a read the action's stop cut: the file is retried, never a gap (ADR-3010 D10f) ----

TEST_CASE("carried ranged: a stop during the second ranged read retries the file",
          "[certificates_carried][ranged][retry]") {
    const Image img = build_pe(kBlob, 4096);
    const std::size_t before_region = calls_before_region(img);
    std::size_t reads = 0, nth = 1;
    SECTION("a header read made through the locator") { reads = 2; nth = 1; }
    SECTION("the first read of the region") { reads = before_region; nth = 2; } // the poll after the last header read is the first
    SECTION("the second read of the region") { reads = before_region + 1; nth = 2; }
    Tree tree;
    tree.files["/r/app.exe"] = img.bytes;
    StopAt stop{tree, reads, nth};
    cd::FileLeg leg = tree.leg();
    leg.stop = [&stop] { return stop(); };
    const cd::ReadFn read = cd::file_reader(carried_root("/r", leg), leg);

    const cd::Chunk cut = read("", 256, 1u << 24);
    CHECK(cut.ok);
    CHECK(cut.interrupted);
    CHECK_FALSE(cut.finished);
    CHECK(cut.items.empty());
    CHECK(cut.gaps.empty()); // the cut is no gap
    // the position is the file's own, with the try count raised by one: the cursor does not pass the file
    CHECK(cut.end_position == cd::detail::encode_file_pos({cd::fsr::Position{}, 0, std::nullopt, 0, 1}));

    // the next slice, with the stop cleared, reads the file again and yields its blob
    stop.armed = false;
    const Walked again = walk_from(read, cut.end_position);
    REQUIRE(again.items.size() == 1);
    CHECK(again.items[0].id == id_of(kBlob));
    CHECK(again.gaps.empty());
}

TEST_CASE("carried ranged: the third cut at one position is partial deadline_exceeded, and only then does the cursor pass the file",
          "[certificates_carried][ranged][retry]") {
    const Image img = build_pe(kBlob, 4096);
    Tree tree;
    tree.files["/r/app.exe"] = img.bytes;
    StopAt stop{tree, calls_before_region(img), 2}; // the first read of the region (the poll after the last header read is the first)
    cd::FileLeg leg = tree.leg();
    leg.stop = [&stop] { return stop(); };
    const cd::ReadFn read = cd::file_reader(carried_root("/r", leg), leg);

    std::string position;
    for (std::uint32_t cut_number = 1; cut_number < cd::kMaxReadTries; ++cut_number) {
        INFO("cut " << cut_number);
        stop.next_slice();
        const cd::Chunk c = read(position, 256, 1u << 24);
        CHECK(c.interrupted);
        CHECK(c.gaps.empty());
        CHECK(c.end_position == cd::detail::encode_file_pos({cd::fsr::Position{}, 0, std::nullopt, 0, cut_number}));
        position = c.end_position;
    }
    stop.next_slice(); // the cut that spends the last try
    const cd::Chunk last = read(position, 256, 1u << 24);
    CHECK_FALSE(last.interrupted);
    CHECK(last.items.empty());
    CHECK(has_gap(last.gaps, "partial", "deadline_exceeded"));
    CHECK(last.end_position != position); // the cursor is past the file
    stop.armed = false;
    const Walked rest = walk_from(read, last.end_position);
    CHECK(rest.items.empty());
    CHECK(rest.gaps.empty());
}

TEST_CASE("carried ranged: a root with no signature parser opens no image, and a Java class file is no image",
          "[certificates_carried][ranged]") {
    Tree tree;
    tree.files["/r/app.exe"] = build_pe(kBlob, 1024).bytes;
    // a class file shares the first four bytes of a universal Mach-O; the architecture count tells them apart
    tree.files["/r/Thing.dll"] = Bytes("\xCA\xFE\xBA\xBE\x00\x00\x00\x34", 8) + Bytes(512, 'x');
    SECTION("no parser: the image is sniffed and left") {
        const cd::FileLeg leg = tree.leg();
        cd::FileRoot root = carried_root("/r", leg);
        root.parse_signature = nullptr;
        const Walked w = walk_all(cd::file_reader(root, leg));
        CHECK(w.items.empty());
        CHECK(w.gaps.empty());
        CHECK(tree.reads_of("/r/app.exe") == 1); // the sniff alone
    }
    SECTION("the class file is sniffed and left, with the parser set") {
        const Walked w = walk_root(tree);
        CHECK(tree.reads_of("/r/Thing.dll") == 1);
        CHECK(w.gaps.empty());
        CHECK(w.items.size() == 1); // the control: the image beside it is read
    }
}

// ---- a walk disk unit reads an image as a scan root does ----

TEST_CASE("carried ranged: a walk disk unit reads a signed image by range as a scan root does",
          "[certificates_carried][ranged][walk]") {
    const Pki pki = make_pki();
    const Image img = build_pe(pki.blob, 200 * 1024);
    Tree tree;
    tree.files["/r/app.exe"] = img.bytes;
    const cd::FileLeg leg = tree.leg();
    const cd::Source source = cw::disk_source({"/r", "/r", {}}, leg, false);
    const Walked w = walk_all(source.read);
    require_roles(w, pki, "authenticode");
    require_no_code_read(tree, img);
}

// ---- what an image is, by its first bytes ----

TEST_CASE("carried sniff: a PE and a Mach-O image are images and never a hit for a whole read", "[certificates_carried][sniff]") {
    const Image pe = build_pe(kBlob, 1024);
    const Thin thin = build_thin(kArm64, 1024, kBlob);
    const Image fat = build_fat({{kArm64, thin}}, 0);
    CHECK(scan::sniff_magic(pe.bytes) == scan::Magic::pe);
    CHECK(scan::sniff_magic(thin.bytes) == scan::Magic::macho);
    CHECK(scan::sniff_magic(fat.bytes) == scan::Magic::macho);
    for (const Bytes* image : {&pe.bytes, &thin.bytes, &fat.bytes})
        CHECK_FALSE(scan::sniff_hit(*image));
    // a Java class file shares the first four bytes of a universal image, and its next word (a version) is no count
    const Bytes java_class = Bytes("\xCA\xFE\xBA\xBE\x00\x00\x00\x34", 8);
    CHECK(scan::sniff_magic(java_class) == scan::Magic::none);
    CHECK_FALSE(scan::sniff_hit(java_class));
}

TEST_CASE("carried sniff: an image under the name of a certificate file is a format_unsupported gap, and a text file named like an image says nothing",
          "[certificates_carried][sniff]") {
    const Image pe = build_pe(kBlob, 1024);
    Bytes held = pe.bytes;
    const cd::ParsedFile parsed = scan::parse_scan_file("odd.pem", held);
    CHECK(parsed.objects.empty());
    CHECK(has_gap(parsed.gaps, "partial", "format_unsupported"));
    Tree tree;
    tree.files["/r/notes.exe"] = "just text, no image";
    const Walked w = walk_scan(tree);
    CHECK(w.items.empty());
    CHECK(w.gaps.empty());
    CHECK(tree.reads_of("/r/notes.exe") == 1); // the sniff, and nothing after it
}

// ---- the certificates of a signature, with their roles ----

TEST_CASE("carried roles: a signed image gives rows with all four roles and the format of its signature",
          "[certificates_carried][roles]") {
    const Pki pki = make_pki();
    Tree tree;
    SECTION("a PE") {
        const Image img = build_pe(pki.blob, 1024);
        tree.files["/r/app.exe"] = img.bytes;
        const Walked w = walk_scan(tree);
        require_roles(w, pki, "authenticode");
        for (const cd::Item& item : w.items)
            CHECK(item.occ.offset == img.blob_off); // the blob's place in the file
    }
    SECTION("a Mach-O") {
        const Image img = build_fat({{kArm64, build_thin(kArm64, 1024, pki.blob)}}, 0);
        tree.files["/r/lib.dylib"] = img.bytes;
        const Walked w = walk_scan(tree);
        require_roles(w, pki, "macho");
        for (const cd::Item& item : w.items)
            CHECK(item.occ.offset == img.blob_off);
    }
}

TEST_CASE("carried roles: the zero padding of a PE table entry is not read as a fault, and nothing else after the signature is",
          "[certificates_carried][roles]") {
    const Pki pki = make_pki();
    const auto walk_padded = [&](const Bytes& pad) {
        Tree tree;
        tree.files["/r/app.exe"] = build_pe(pki.blob + pad, 1024).bytes; // dwLength covers the padding
        return walk_scan(tree);
    };
    SECTION("1 and 7 zero bytes read with their roles and no gap") {
        for (const std::size_t n : {std::size_t{1}, std::size_t{7}}) {
            INFO(n << " zero bytes");
            require_roles(walk_padded(Bytes(n, '\0')), pki, "authenticode");
        }
    }
    SECTION("8 zero bytes keep the gap, and the certificates the PKCS#7 reader found") {
        const Walked w = walk_padded(Bytes(8, '\0'));
        CHECK(has_gap(w, "partial", "format_unsupported"));
        CHECK(w.items.size() == 2); // the outer set only: no role was read from a blob the strict walk refuses
    }
    SECTION("a pad byte that is not zero keeps the gap") {
        const Walked w = walk_padded(Bytes("\0\0\1", 3));
        CHECK(has_gap(w, "partial", "format_unsupported"));
    }
    SECTION("a Mach-O blob is read as it is: one trailing zero byte is still the gap") {
        std::string blob = pki.blob + Bytes(1, '\0');
        auto budget = yuzu::shared::cert::production_budget({});
        const cd::ParsedFile parsed = scan::signature_parser()("", cd::BinaryFormat::macho, blob, budget);
        CHECK(has_gap(parsed.gaps, "partial", "format_unsupported"));
    }
    SECTION("the same one byte after a PE blob is not") {
        std::string blob = pki.blob + Bytes(1, '\0');
        auto budget = yuzu::shared::cert::production_budget({});
        const cd::ParsedFile parsed = scan::signature_parser()("", cd::BinaryFormat::pe, blob, budget);
        CHECK(parsed.gaps.empty());
        CHECK(parsed.objects.size() == 4);
    }
}

TEST_CASE("carried roles: timestamp certificates carried only inside the token become objects",
          "[certificates_carried][roles]") {
    const Pki pki = make_pki();
    // the control: the outer set of the fixture holds the signer and its chain and no timestamp certificate
    const auto outer = keystore::parse_pkcs7_der(pki.blob);
    REQUIRE(outer.has_value());
    REQUIRE(outer->objects.size() == 2);
    CHECK(id_of(Bytes(outer->objects[0].der.begin(), outer->objects[0].der.end())) == id_of(pki.leaf));
    CHECK(id_of(Bytes(outer->objects[1].der.begin(), outer->objects[1].der.end())) == id_of(pki.ca));
    Tree tree;
    tree.files["/r/app.exe"] = build_pe(pki.blob, 1024).bytes;
    const Walked w = walk_scan(tree);
    REQUIRE(w.items.size() == 4);
    // the outer set in its order, then what only the walker found, in its order
    CHECK(w.items[0].id == id_of(pki.leaf));
    CHECK(w.items[1].id == id_of(pki.ca));
    CHECK(w.items[2].id == id_of(pki.tsa));
    CHECK(w.items[3].id == id_of(pki.tsa_ca));
    CHECK(prop_of(w.items[2], "sign.role") == "timestamp_signer");
    CHECK(prop_of(w.items[3], "sign.role") == "timestamp_chain");
    CHECK(w.items[2].kind == sc::Kind::x509);
    CHECK(w.items[3].kind == sc::Kind::x509);
}

TEST_CASE("carried roles: a countersignature marks the outer-set certificate timestamp_signer",
          "[certificates_carried][roles]") {
    const Bytes leaf = raw_of(corpus::kRsaLeafHex);
    const Bytes ca = raw_of(corpus::kRsaCaHex);
    const Bytes tsa = raw_of(corpus::kEcCaHex);
    cmsfx::SdSpec spec;
    spec.econtent_type = "1.3.6.1.4.1.311.2.1.4";
    spec.econtent = cmsfx::bytes("indirect-data-content");
    spec.certs = {der_of(leaf), der_of(ca), der_of(tsa)};
    spec.signers = {cmsfx::signer_info(sid_of(leaf), cmsfx::attribute(cmsfx::kOidCounterSignature, cmsfx::signer_info(sid_of(tsa))))};
    Tree tree;
    tree.files["/r/app.exe"] = build_pe(text_of(cmsfx::signed_data(spec)), 1024).bytes;
    const Walked w = walk_scan(tree);
    REQUIRE(w.items.size() == 3);
    CHECK(w.gaps.empty());
    CHECK(prop_of(*item_with(w, id_of(leaf)), "sign.role") == "signer");
    CHECK(prop_of(*item_with(w, id_of(ca)), "sign.role") == "chain");
    CHECK(prop_of(*item_with(w, id_of(tsa)), "sign.role") == "timestamp_signer");
}

TEST_CASE("carried roles: a catalogue is read whole and given the same roles", "[certificates_carried][roles]") {
    const Pki pki = make_pki();
    Tree tree;
    SECTION("the certificates of a catalogue") {
        tree.files["/r/x.cat"] = pki.blob;
        const Walked w = walk_scan(tree);
        require_roles(w, pki, "catalogue");
        for (const cd::Item& item : w.items)
            CHECK(prop_of(item, "container.format") == "pkcs7");
    }
    SECTION("a file under the name of a catalogue that is no SignedData is partial with unreadable_file") {
        tree.files["/r/x.cat"] = "not a catalogue";
        const Walked w = walk_scan(tree);
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "unreadable_file"));
    }
}

TEST_CASE("carried roles: a walk that stopped short keeps the certificates it found and says so",
          "[certificates_carried][roles]") {
    const Bytes leaf = raw_of(corpus::kRsaLeafHex);
    const Bytes ca = raw_of(corpus::kRsaCaHex);
    const Bytes tsa = raw_of(corpus::kEcCaHex);
    const Bytes tsa_ca = raw_of(corpus::kEd25519Hex);
    Tree tree;
    const auto walk_blob = [&](const Bytes& blob) {
        tree.files["/r/app.exe"] = build_pe(blob, 1024).bytes;
        return walk_scan(tree);
    };
    SECTION("the depth bound: four nested levels are read and a fifth is not") {
        const Walked w = walk_blob(text_of(nested_chain({leaf, ca, tsa, tsa_ca}, 0, cmsfx::integer(5))));
        CHECK(w.items.size() == 4);
        CHECK(has_gap(w, "partial", "walk_budget"));
    }
    SECTION("the count bound: more signer infos than a level reads") {
        cmsfx::SdSpec spec;
        spec.certs = {der_of(leaf), der_of(ca)};
        spec.signers = std::vector<cmsfx::Der>(65, cmsfx::signer_info(sid_of(leaf)));
        const Walked w = walk_blob(text_of(cmsfx::signed_data(spec)));
        REQUIRE(w.items.size() == 2);
        CHECK(prop_of(*item_with(w, id_of(leaf)), "sign.role") == "signer");
        CHECK(has_gap(w, "partial", "walk_budget"));
    }
    SECTION("a part that does not read: the outer certificates are kept and the file is format_unsupported") {
        cmsfx::SdSpec spec;
        spec.certs = {der_of(leaf), der_of(ca)};
        spec.signers = {cmsfx::signer_info(sid_of(leaf), cmsfx::attribute(cmsfx::kOidCounterSignature, cmsfx::integer(5)))};
        const Walked w = walk_blob(text_of(cmsfx::signed_data(spec)));
        REQUIRE(w.items.size() == 2);
        CHECK(prop_of(*item_with(w, id_of(leaf)), "sign.role") == "signer");
        CHECK(prop_of(*item_with(w, id_of(ca)), "sign.role") == "chain");
        CHECK(has_gap(w, "partial", "format_unsupported"));
    }
    SECTION("a blob that neither reader reads is partial with unreadable_file") {
        const Walked w = walk_blob("these bytes are no signature at all");
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "unreadable_file"));
    }
}

TEST_CASE("carried roles: one certificate in both signatures of a file is two occurrences with distinct occurrence ids",
          "[certificates_carried][roles]") {
    const Pki pki = make_pki();
    const Image img = build_pe_blobs({pki.blob, pki.blob}, 1024);
    REQUIRE(img.blob_offs.size() == 2);
    Tree tree;
    tree.files["/r/app.exe"] = img.bytes;
    const Walked w = walk_scan(tree);
    REQUIRE(w.items.size() == 8);
    std::set<std::string> occurrences;
    std::set<std::uint64_t> leaf_offsets;
    for (const cd::Item& item : w.items) {
        occurrences.insert(sc::occ_id(item.id, item.occ));
        if (item.id == id_of(pki.leaf))
            leaf_offsets.insert(item.occ.offset.value_or(0));
    }
    CHECK(occurrences.size() == 8);
    CHECK(leaf_offsets == std::set<std::uint64_t>{img.blob_offs[0], img.blob_offs[1]});
}

// ---- JWK and JWKS files ----

namespace {

const std::string kEcX = "RGkLLwf7kKtwcud5DZJ3wJfSEuLvWylwzZlq3AeLMaE";
const std::string kEcY = "uwo1voLbELil2TGxS9pLTTkVvnKPH36JYMP4RpA1-Sk";
const std::string kEcId = "1454c26e0c4bf7b22c143f3d8580829a137bc1a7de5740f53a5761c19420ade9";
const std::string kEdX = "cxcDW-Px_7vvt1XiTqj8b0acpgy_1RgMjszVgntdMyk";
const std::string kEdId = "64fc257aa892016c5892cb11e3f5d36a6c1731ce39de85a331eaac5907ad9458";
// the self-signed P-256 certificate of the key above, as an x5c entry
const std::string kCertB64 =
    "MIIBfTCCASOgAwIBAgIUBt8ArQKQFknGxNCzIHzSs7TL9xswCgYIKoZIzj0EAwIwEzERMA8GA1UEAwwIandrLXRlc3QwIBcNMjYxMjA5MTMxNzA1WhgP"
    "MjEyNjExMTUxMzE3MDVaMBMxETAPBgNVBAMMCGp3ay10ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAERGkLLwf7kKtwcud5DZJ3wJfSEuLvWylw"
    "zZlq3AeLMaG7CjW+gtsQuKXZMbFL2ktNORW+co8ffolgw/hGkDX5KaNTMFEwHQYDVR0OBBYEFMkRN3aqNSVI68DxNYm+j92qxRwuMB8GA1UdIwQYMBaA"
    "FMkRN3aqNSVI68DxNYm+j92qxRwuMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhAOrWvjasKivjof3KlXFx6mKtxtUkLmdajiFGy3nb"
    "+yuDAiBw/jL2opUz+MqMGrCMFsgCpRnlHtf538RRpm36CQFZJg==";
const std::string kCertSha256 = "926b6710dfa5b3193dba3b1b3a8203bf1238f1e72f8ac31efd26ed86619b890d";
const std::string kPrivateCanary = "PRIVATE-CANARY-7f3a";

std::string q(std::string_view s) {
    return "\"" + std::string(s) + "\"";
}

std::string member(std::string_view name, std::string_view value) {
    return q(name) + ":" + q(value);
}

std::string ec_jwk(const std::string& extra = {}) {
    return "{" + member("kty", "EC") + "," + member("crv", "P-256") + "," + member("x", kEcX) + "," + member("y", kEcY) + extra + "}";
}

std::string ed_jwk() {
    return "{" + member("kty", "OKP") + "," + member("crv", "Ed25519") + "," + member("x", kEdX) + "}";
}

std::string x5c_of(const std::string& b64) {
    return ",\"x5c\":[" + q(b64) + "]";
}

std::string jwks_of(const std::vector<std::string>& keys) {
    std::string out = "{\"keys\":[";
    for (std::size_t i = 0; i < keys.size(); ++i)
        out += (i != 0 ? "," : "") + keys[i];
    return out + "]}";
}

} // namespace

TEST_CASE("carried jwk: a public JWKS yields jwk objects whose id is the thumbprint, each with its own kid and certificates",
          "[certificates_carried][jwk]") {
    Tree tree;
    tree.files["/r/keys.jwks"] =
        jwks_of({ec_jwk("," + member("kid", "ec-1") + "," + member("use", "sig") + "," + member("alg", "ES256") + x5c_of(kCertB64)),
                 ed_jwk()});
    const Walked w = walk_scan(tree);
    CHECK(w.gaps.empty());
    REQUIRE(w.items.size() == 3);
    const cd::Item* ec = item_with(w, kEcId);
    REQUIRE(ec != nullptr);
    CHECK(ec->kind == sc::Kind::jwk);
    CHECK(prop_of(*ec, "jwk.kid") == "ec-1");
    CHECK(prop_of(*ec, "jwk.use") == "sig");
    CHECK(prop_of(*ec, "jwk.alg") == "ES256");
    CHECK_FALSE(ec->occ.offset.has_value()); // derived from the text: no place in the file
    const cd::Item* ed = item_with(w, kEdId);
    REQUIRE(ed != nullptr);
    CHECK(ed->kind == sc::Kind::jwk);
    CHECK(prop_of(*ed, "jwk.kid").empty()); // a member the key does not have is no property
    CHECK(prop_of(*ed, "jwk.alg").empty());
    const cd::Item* cert = item_with(w, kCertSha256); // the x5c entry is an x509 object
    REQUIRE(cert != nullptr);
    CHECK(cert->kind == sc::Kind::x509);
    // the same keys under the other names of a JWK file; the control that a name that is not one is not read
    for (const char* name : {"one.jwk", "jwks.json", "ONE.JWKS"}) {
        INFO(name);
        Tree named;
        named.files[std::string("/r/") + name] = ec_jwk();
        CHECK(item_with(walk_scan(named), kEcId) != nullptr);
    }
    Tree other;
    other.files["/r/keys.json"] = jwks_of({ec_jwk()});
    CHECK(walk_scan(other).items.empty());
    CHECK(other.reads_of("/r/keys.json") == 1); // sniffed and left
    // and as rows: the decoder names the kind and the key's own fields
    const std::vector<std::string> rows = scan_rows(tree);
    CHECK(any_row_has(rows, "jwk.kty"));
    CHECK(any_row_has(rows, "|jwk.kid|text|ec-1|"));
}

TEST_CASE("carried jwk: a kid over the long-property ceiling is a `-` row with its length, and the source is partial prop_over_bound",
          "[certificates_carried][jwk]") {
    const std::size_t n = yuzu::shared::cert::kMaxPiecedPropBytes + 1;
    const std::string marker = "OVERBOUNDKIDMARKER";
    Tree tree;
    tree.files["/r/keys.jwks"] = jwks_of({ec_jwk("," + member("kid", marker + std::string(n, 'k')))});
    const std::vector<std::string> rows = scan_rows(tree);
    CHECK(any_row_has(rows, "|jwk.kid|text|-|" + std::to_string(n + marker.size())));
    CHECK(any_row_has(rows, "prop_over_bound:jwk.kid"));
    CHECK(coverage_row_has(rows, "|partial|prop_over_bound|"));
    CHECK_FALSE(any_row_has(rows, marker)); // no byte of the value is in any row
}

TEST_CASE("carried jwk: a kid over 64 KiB is a `-` row and propbytes rows that carry it whole, and the source stays complete",
          "[certificates_carried][jwk][props]") {
    const std::size_t n = yuzu::shared::cert::kMaxPropBytes + 1;
    Tree tree;
    tree.files["/r/keys.jwks"] = jwks_of({ec_jwk("," + member("kid", std::string(n, 'k')))});
    const std::vector<std::string> rows = scan_rows(tree);
    CHECK(any_row_has(rows, "|jwk.kid|text|-|" + std::to_string(n)));
    CHECK(any_row_has(rows, "propbytes|"));
    CHECK(any_row_has(rows, "|jwk.kid|0|" + std::to_string(n) + "|")); // the first piece: offset 0 of the whole length
    CHECK_FALSE(any_row_has(rows, "prop_over_bound"));
    CHECK_FALSE(coverage_row_has(rows, "|partial|prop_over_bound|"));
}

TEST_CASE("carried jwk: two keys with one thumbprint are two occurrences, each with its own kid and certificate",
          "[certificates_carried][jwk]") {
    Tree tree;
    tree.files["/r/keys.jwks"] = jwks_of({ec_jwk("," + member("kid", "first") + x5c_of(kCertB64)),
                                          ec_jwk("," + member("kid", "second") + x5c_of(kCertB64))});
    const Walked w = walk_scan(tree);
    CHECK(w.gaps.empty());
    REQUIRE(w.items.size() == 4); // two keys, and the certificate each of them carries
    std::set<std::string> occurrences;
    std::set<std::string> kids;
    std::size_t keys = 0;
    std::size_t certs = 0;
    for (const cd::Item& item : w.items) {
        occurrences.insert(sc::occ_id(item.id, item.occ));
        if (item.id == kEcId) {
            ++keys;
            kids.insert(prop_of(item, "jwk.kid"));
        }
        if (item.id == kCertSha256)
            ++certs;
    }
    CHECK(keys == 2);
    CHECK(certs == 2);
    CHECK(occurrences.size() == 4);
    CHECK(kids == std::set<std::string>{"first", "second"});
}

TEST_CASE("carried jwk: a file with a private member yields partial format_unsupported and no object",
          "[certificates_carried][jwk]") {
    Tree tree;
    tree.files["/r/mixed.jwks"] = jwks_of({ec_jwk(), ec_jwk("," + member("d", kPrivateCanary))});
    const Walked w = walk_scan(tree);
    CHECK(w.items.empty()); // not even the public key beside the private one
    CHECK(has_gap(w, "partial", "format_unsupported"));
    const std::vector<std::string> rows = scan_rows(tree);
    CHECK_FALSE(any_row_has(rows, kPrivateCanary));
    CHECK(coverage_row_has(rows, "|partial|format_unsupported|"));
}

TEST_CASE("carried jwk: a key or an x5c entry that did not read is partial format_unsupported, and the rest is yielded",
          "[certificates_carried][jwk]") {
    const std::string bad_ec = "{" + member("kty", "EC") + "," + member("crv", "P-256") + "," + member("x", kEcX) + "," +
                               member("y", kEcX.substr(0, 40)) + "}";
    const std::string oct = "{" + member("kty", "oct") + "}";
    Tree tree;
    tree.files["/r/bad_key.jwks"] = jwks_of({bad_ec, ed_jwk()});
    const Walked bad_key = walk_scan(tree);
    CHECK(has_gap(bad_key, "partial", "format_unsupported"));
    REQUIRE(bad_key.items.size() == 1);
    CHECK(bad_key.items[0].id == kEdId);

    Tree chain;
    chain.files["/r/bad_chain.jwks"] = jwks_of({ec_jwk(",\"x5c\":[" + q("not base64!") + "," + q(kCertB64) + "]")});
    const Walked bad_x5c = walk_scan(chain);
    CHECK(has_gap(bad_x5c, "partial", "format_unsupported"));
    CHECK(bad_x5c.items.size() == 2); // the key and the certificate that read

    Tree skipped; // kty oct is no key this build reads: the entry is reported and the rest of the file is read
    skipped.files["/r/oct.jwks"] = jwks_of({oct, ed_jwk()});
    const Walked left_out = walk_scan(skipped);
    CHECK(has_gap(left_out, "partial", "format_unsupported"));
    CHECK(left_out.items.size() == 1);

    Tree held; // the certificates an entry with no usable key holds are read
    held.files["/r/oct_chain.jwks"] = jwks_of({"{" + member("kty", "oct") + ",\"x5c\":[" + q(kCertB64) + "]}", ed_jwk()});
    const Walked with_chain = walk_scan(held);
    CHECK(has_gap(with_chain, "partial", "format_unsupported"));
    CHECK(with_chain.items.size() == 2); // the Ed25519 key and the certificate
}

TEST_CASE("carried jwk: a file under a JWK name that is no JWK is unsupported", "[certificates_carried][jwk]") {
    Tree tree;
    tree.files["/r/not.jwk"] = "this is not json";
    const Walked w = walk_scan(tree);
    CHECK(w.items.empty());
    CHECK(has_gap(w, "partial", "format_unsupported"));
}

// ---- profiles ----

namespace {

const std::string kProfilePassword = "SENTINEL-PROFILE-PASSWORD-7731";
const std::string kOrgSentinel = "SENTINEL-ORG-4410";

const std::string kHead =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
    "<plist version=\"1.0\">\n<dict>\n";
const std::string kTail = "</dict>\n</plist>\n";

std::string data_el(std::string_view bytes) {
    return "<data>\n\t" + yuzu::shared::base64_encode(bytes) + "\n</data>\n";
}

std::string str_key(std::string_view key, std::string_view value) {
    return "<key>" + std::string(key) + "</key><string>" + std::string(value) + "</string>\n";
}

std::string payload(std::string_view type, std::string_view content_xml, std::string_view extra = {}) {
    return "<dict>\n<key>PayloadContent</key>" + std::string(content_xml) + str_key("PayloadType", type) +
           str_key("PayloadOrganization", kOrgSentinel) + std::string(extra) + "</dict>\n";
}

std::string configuration(std::string_view payloads) {
    return kHead + "<key>PayloadContent</key><array>\n" + std::string(payloads) + "</array>\n" +
           str_key("PayloadOrganization", kOrgSentinel) + kTail;
}

std::string provisioning(std::string_view der) {
    return kHead + "<key>DeveloperCertificates</key><array>\n" + data_el(der) + "</array>\n" +
           str_key("Name", kOrgSentinel) + kTail;
}

std::string pem_of(const Bytes& der) {
    const std::string b64 = yuzu::shared::base64_encode(der);
    std::string out = "-----BEGIN CERTIFICATE-----\n";
    for (std::size_t i = 0; i < b64.size(); i += 64)
        out += b64.substr(i, 64) + "\n";
    return out + "-----END CERTIFICATE-----\n";
}

/// `plist` as the content of a SignedData, which is how a signed profile is written.
Bytes signed_profile(const std::string& plist, const Bytes& signer, bool indefinite_form = false) {
    cmsfx::SdSpec s;
    s.econtent = cmsfx::bytes(plist);
    s.certs = {der_of(signer)};
    s.signers = {cmsfx::signer_info(sid_of(signer))};
    return text_of(indefinite_form ? cmsfx::signed_data_ber(s) : cmsfx::signed_data(s));
}

} // namespace

TEST_CASE("carried profile: only the certificate payloads of a configuration profile leave it, each with its kind",
          "[certificates_carried][profile]") {
    const Bytes root_cert = raw_of(corpus::kRsaCaHex);
    const Bytes pem_cert = raw_of(corpus::kEcCaHex);
    std::string p;
    p += payload("com.apple.security.root", data_el(root_cert));
    p += payload("com.apple.security.pem", data_el(pem_of(pem_cert)));
    p += "<dict>\n" + str_key("PayloadType", "com.apple.wifi.managed") + str_key("SSID_STR", "invented-net") +
         "<key>PayloadContent</key>" + data_el(raw_of(corpus::kEd25519Hex)) + "</dict>\n"; // not a certificate payload
    Tree tree;
    tree.files["/r/a.mobileconfig"] = configuration(p);
    const Walked w = walk_scan(tree);
    CHECK(w.gaps.empty());
    REQUIRE(w.items.size() == 2);
    const cd::Item* root_item = item_with(w, id_of(root_cert));
    REQUIRE(root_item != nullptr);
    CHECK(prop_of(*root_item, "profile.kind") == "configuration");
    CHECK(prop_of(*root_item, "profile.payload") == "root");
    const cd::Item* pem_item = item_with(w, id_of(pem_cert));
    REQUIRE(pem_item != nullptr);
    CHECK(prop_of(*pem_item, "profile.payload") == "pem");
    CHECK(item_with(w, id_of(raw_of(corpus::kEd25519Hex))) == nullptr);
    for (const cd::Item& item : w.items)
        CHECK_FALSE(item.occ.offset.has_value()); // a payload is a certificate, never a place in the file
}

TEST_CASE("carried profile: a provisioning profile is unwrapped when it is signed and yields its developer certificates",
          "[certificates_carried][profile]") {
    const Bytes signer = raw_of(corpus::kRsaLeafHex);
    const Bytes developer = raw_of(corpus::kEcCaHex);
    Tree tree;
    tree.files["/r/a.mobileprovision"] = signed_profile(provisioning(developer), signer);
    tree.files["/r/b.provisionprofile"] = provisioning(raw_of(corpus::kEd25519Hex)); // unsigned
    const Walked w = walk_scan(tree);
    CHECK(w.gaps.empty());
    REQUIRE(w.items.size() == 2);
    const cd::Item* signed_item = item_with(w, id_of(developer));
    REQUIRE(signed_item != nullptr);
    CHECK(prop_of(*signed_item, "profile.kind") == "provisioning");
    CHECK(prop_of(*signed_item, "profile.payload") == "developer");
    CHECK(item_with(w, id_of(signer)) == nullptr); // the certificate that signed the profile is not one of its payloads
    CHECK(item_with(w, id_of(raw_of(corpus::kEd25519Hex))) != nullptr);
}

TEST_CASE("carried profile: a signed profile in the indefinite-length form is unwrapped", "[certificates_carried][profile]") {
    // the ContentInfo, its [0] and the SignedData each have an indefinite length, as a streaming signer writes them
    const Bytes signer = raw_of(corpus::kRsaLeafHex);
    const Bytes developer = raw_of(corpus::kEcCaHex);
    Tree tree;
    tree.files["/r/a.mobileprovision"] = signed_profile(provisioning(developer), signer, true);
    REQUIRE(static_cast<unsigned char>(tree.files["/r/a.mobileprovision"][1]) == 0x80); // the control: the form is the indefinite one
    const Walked w = walk_scan(tree);
    CHECK(w.gaps.empty());
    CHECK_FALSE(has_gap(w, "partial", "format_unsupported"));
    REQUIRE(w.items.size() == 1);
    const cd::Item* item = item_with(w, id_of(developer));
    REQUIRE(item != nullptr);
    CHECK(prop_of(*item, "profile.kind") == "provisioning");
    CHECK(prop_of(*item, "profile.payload") == "developer");
}

TEST_CASE("carried profile: a binary property list is unsupported, and a SignedData that does not read is partial",
          "[certificates_carried][profile]") {
    Tree tree;
    SECTION("a binary property list") {
        tree.files["/r/bin.mobileconfig"] = Bytes("bplist00", 8) + Bytes(64, '\0');
        const Walked w = walk_scan(tree);
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "format_unsupported"));
    }
    SECTION("DER that is no SignedData") {
        tree.files["/r/bad.mobileprovision"] = Bytes("\x30\x03\x02\x01\x01", 5);
        const Walked w = walk_scan(tree);
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "format_unsupported"));
    }
    SECTION("a signed profile whose content is segmented") {
        cmsfx::SdSpec s;
        s.econtent_raw = cmsfx::indefinite(0x24, cmsfx::cat(cmsfx::octets(cmsfx::bytes("<plist>")), cmsfx::octets(cmsfx::bytes("</plist>"))));
        s.certs = {der_of(raw_of(corpus::kRsaLeafHex))};
        s.signers = {cmsfx::signer_info(sid_of(raw_of(corpus::kRsaLeafHex)))};
        tree.files["/r/seg.mobileprovision"] = text_of(cmsfx::signed_data(s));
        const Walked w = walk_scan(tree);
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "format_unsupported"));
    }
    SECTION("a profile that is no property list") {
        tree.files["/r/text.mobileconfig"] = "not a property list";
        const Walked w = walk_scan(tree);
        CHECK(w.items.empty());
        CHECK(has_gap(w, "partial", "format_unsupported"));
    }
}

TEST_CASE("carried profile: a property list over 1 MiB is partial format_unsupported, and one of 1 MiB is read (ADR-3010 D10b)",
          "[certificates_carried][profile]") {
    std::string doc = configuration(payload("com.apple.security.root", data_el(raw_of(corpus::kRsaCaHex))));
    REQUIRE(doc.size() < 1024 * 1024);
    doc.append(1024 * 1024 - doc.size(), '\n'); // white space after the root element is part of the document
    Tree at;
    at.files["/r/a.mobileconfig"] = doc; // the control: exactly 1 MiB is read whole
    const Walked read = walk_scan(at);
    CHECK(read.gaps.empty());
    CHECK(read.items.size() == 1);
    Tree over;
    over.files["/r/a.mobileconfig"] = doc + '\n';
    const Walked past = walk_scan(over);
    CHECK(past.items.empty());
    CHECK(has_gap(past, "partial", "format_unsupported"));
}

TEST_CASE("carried profile: a payload that is no certificate is a gap, never a silent miss", "[certificates_carried][profile]") {
    Tree tree;
    SECTION("a root payload that holds other bytes") {
        tree.files["/r/a.mobileconfig"] = configuration(payload("com.apple.security.root", data_el("these bytes are no certificate")));
    }
    SECTION("a pkcs12 payload that is no PKCS#12") {
        tree.files["/r/a.mobileconfig"] = configuration(payload("com.apple.security.pkcs12", data_el("these bytes are no keystore")));
    }
    SECTION("a data element that is no base64") {
        tree.files["/r/a.mobileconfig"] = configuration(payload("com.apple.security.root", "<data>!!!</data>"));
    }
    SECTION("a certificate payload whose content is a string") {
        tree.files["/r/a.mobileconfig"] = configuration(payload("com.apple.security.root", "<string>x</string>"));
    }
    SECTION("a certificate payload with no content") {
        tree.files["/r/a.mobileconfig"] =
            configuration("<dict>\n" + str_key("PayloadType", "com.apple.security.pem") + "</dict>\n");
    }
    SECTION("a developer certificates entry that is no data element") {
        tree.files["/r/a.mobileprovision"] = kHead + "<key>DeveloperCertificates</key><array>\n<string>x</string>\n</array>\n" + kTail;
    }
    const Walked w = walk_scan(tree);
    CHECK(w.items.empty());
    CHECK(has_gap(w, "partial", "format_unsupported"));
}

TEST_CASE("carried profile: a second certificate array the reader did not take is partial, and the first is yielded",
          "[certificates_carried][profile]") {
    const Bytes first = raw_of(corpus::kRsaCaHex);
    const Bytes hidden = raw_of(corpus::kEcCaHex);
    Tree tree;
    SECTION("two PayloadContent arrays") {
        tree.files["/r/a.mobileconfig"] = kHead + "<key>PayloadContent</key><array>\n" +
                                          payload("com.apple.security.root", data_el(first)) + "</array>\n" +
                                          "<key>PayloadContent</key><array>\n" +
                                          payload("com.apple.security.root", data_el(hidden)) + "</array>\n" + kTail;
    }
    SECTION("a DeveloperCertificates array after the PayloadContent array") {
        tree.files["/r/a.mobileconfig"] = kHead + "<key>PayloadContent</key><array>\n" +
                                          payload("com.apple.security.root", data_el(first)) + "</array>\n" +
                                          "<key>DeveloperCertificates</key><array>\n" + data_el(hidden) + "</array>\n" + kTail;
    }
    const Walked w = walk_scan(tree);
    CHECK(has_gap(w, "partial", "format_unsupported"));
    REQUIRE(w.items.size() == 1);
    CHECK(item_with(w, id_of(first)) != nullptr);
    CHECK(item_with(w, id_of(hidden)) == nullptr);
}

TEST_CASE("carried profile: the profile's own password never opens a pkcs12 payload, and no row holds it",
          "[certificates_carried][profile]") {
    // a PKCS#12 sealed under a password only the profile names; the profile also carries a root certificate payload
    const Bytes sealed = op::build_p12(kProfilePassword.c_str(), 2048, {{raw_of(corpus::kRsaLeafHex), NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    const Bytes root_cert = raw_of(corpus::kRsaCaHex);
    std::string p;
    p += payload("com.apple.security.root", data_el(root_cert));
    p += payload("com.apple.security.pkcs12", data_el(sealed), str_key("Password", kProfilePassword));
    Tree tree;
    tree.files["/r/a.mobileconfig"] = configuration(p);
    const std::vector<std::string> rows = scan_rows(tree);
    // the control: the root payload is delivered, with its provenance
    CHECK(any_row_has(rows, "|profile.payload|text|root|"));
    CHECK(any_row_has(rows, "|profile.kind|text|configuration|"));
    // the pkcs12 payload was tried with no password: locked, and its certificate is not here
    CHECK(any_row_has(rows, "keystore_locked"));
    CHECK_FALSE(any_row_has(rows, "|profile.payload|text|pkcs12|"));
    // and the passwords are in no row of any kind (cert, occ, prop, field, coverage, notes)
    CHECK_FALSE(any_row_has(rows, kProfilePassword));
    CHECK_FALSE(any_row_has(rows, kOrgSentinel));
    // the control that the payload would have opened had the password been read: the same PKCS#12 as a file of its own
    Tree opened;
    opened.files["/r/k.p12"] = sealed;
    const std::vector<std::string> with_password = scan_rows(opened, kProfilePassword.c_str());
    CHECK(any_row_has(with_password, "operator_password"));
    CHECK_FALSE(any_row_has(with_password, kProfilePassword));
}

TEST_CASE("carried profile: a delivered password is not tried on a pkcs12 payload either", "[certificates_carried][profile]") {
    const Bytes sealed = op::build_p12(op::kPassword, 2048, {{raw_of(corpus::kRsaLeafHex), NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    Tree tree;
    tree.files["/r/a.mobileconfig"] = configuration(payload("com.apple.security.pkcs12", data_el(sealed)));
    const std::vector<std::string> rows = scan_rows(tree, op::kPassword);
    CHECK(any_row_has(rows, "keystore_locked"));
    CHECK_FALSE(any_row_has(rows, "operator_password"));
    CHECK_FALSE(any_row_has(rows, op::kPassword));
}

// ---- container layers ----

namespace {

const std::string kDockerRoot = "/var/lib/docker";
const std::string kStorageRoot = "/var/lib/containers/storage";
const std::string kDockerId(scan::kLayerStores[0].id);
const std::string kStorageId(scan::kLayerStores[1].id);

/// 64 lowercase hex digits holding `n`: the form of every id a store's metadata holds.
std::string hex64(std::uint64_t n) {
    char tail[17];
    std::snprintf(tail, sizeof tail, "%016llx", static_cast<unsigned long long>(n));
    return std::string(48, '0') + tail;
}

std::string d_diff(std::uint64_t n) {
    return hex64(0x10000 + n);
}
std::string d_chain(std::uint64_t n) {
    return hex64(0x20000 + n);
}
std::string d_image(std::uint64_t n) {
    return hex64(0x30000 + n);
}
std::string d_container(std::uint64_t n) {
    return hex64(0x40000 + n);
}

/// The root of Docker layer `n`: overlay2/<cache id>/diff.
std::string docker_root(std::uint64_t n) {
    return kDockerRoot + "/overlay2/" + hex64(n) + "/diff";
}

const std::string& layer_pem() {
    static const std::string pem = pem_of(raw_of(corpus::kRsaLeafHex));
    return pem;
}

using Files = std::map<std::string, std::string>;

/// A tree whose stamps and listings say root, one link: what a store that is owned as its metadata must be is reported.
void as_root(Tree& t) {
    t.owner = 0;
    t.nlink = 1;
    t.missing_is_error = true;
}

/// One Docker image whose only layer has cache id `n`, with the files of that layer (path below the layer root -> bytes).
void docker_image(Tree& t, std::uint64_t n, const Files& files) {
    const std::string meta = kDockerRoot + "/image/overlay2/";
    t.files[meta + "imagedb/content/sha256/" + d_image(n)] =
        "{\"rootfs\":{\"type\":\"layers\",\"diff_ids\":[\"sha256:" + d_diff(n) + "\"]}}";
    t.files[meta + "layerdb/sha256/" + d_chain(n) + "/diff"] = "sha256:" + d_diff(n);
    t.files[meta + "layerdb/sha256/" + d_chain(n) + "/cache-id"] = hex64(n);
    for (const auto& [below, bytes] : files)
        t.files[docker_root(n) + "/" + below] = bytes;
}

/// The tags of Docker images: (image n, tag).
void docker_tags(Tree& t, const std::vector<std::pair<std::uint64_t, std::string>>& tags) {
    std::string refs;
    for (const auto& [n, tag] : tags)
        refs += (refs.empty() ? "" : ",") + q(tag) + ":" + q("sha256:" + d_image(n));
    t.files[kDockerRoot + "/image/overlay2/repositories.json"] = "{\"Repositories\":{\"app\":{" + refs + "}}}";
}

/// A Docker container `c` whose writable layer has mount id `n`.
void docker_container(Tree& t, std::uint64_t c, std::uint64_t n, const Files& files) {
    t.files[kDockerRoot + "/image/overlay2/layerdb/mounts/" + d_container(c) + "/mount-id"] = hex64(n);
    for (const auto& [below, bytes] : files)
        t.files[docker_root(n) + "/" + below] = bytes;
}

void docker_remove(Tree& t, std::uint64_t n) {
    std::erase_if(t.files, [&](const auto& f) {
        return f.first.find(hex64(n)) != std::string::npos || f.first.find(d_chain(n)) != std::string::npos ||
               f.first.find(d_image(n)) != std::string::npos;
    });
}

/// A containers storage store: the image d_image(1) tagged `localhost/app:1` with layers 2 (top) over 1, and a container
/// whose writable layer 3 sits over 2. One certificate file in each layer.
void storage_store(Tree& t) {
    const std::string l1 = hex64(1);
    const std::string l2 = hex64(2);
    const std::string l3 = hex64(3);
    t.files[kStorageRoot + "/overlay-layers/layers.json"] = "[{\"id\":\"" + l1 + "\",\"parent\":\"\"},{\"id\":\"" + l2 +
                                                            "\",\"parent\":\"" + l1 + "\"},{\"id\":\"" + l3 +
                                                            "\",\"parent\":\"" + l2 + "\"}]";
    t.files[kStorageRoot + "/overlay-images/images.json"] =
        "[{\"id\":\"" + d_image(1) + "\",\"names\":[\"localhost/app:1\"],\"layer\":\"" + l2 + "\"}]";
    t.files[kStorageRoot + "/overlay-containers/containers.json"] =
        "[{\"id\":\"" + d_container(1) + "\",\"layer\":\"" + l3 + "\"}]";
    t.files[kStorageRoot + "/overlay/" + l1 + "/diff/usr/share/c.pem"] = layer_pem();
    t.files[kStorageRoot + "/overlay/" + l2 + "/diff/etc/ssl/c.pem"] = layer_pem();
    t.files[kStorageRoot + "/overlay/" + l3 + "/diff/root/c.pem"] = layer_pem();
}

/// The two store sources of a Linux plan, over `tree`.
std::vector<cd::Source> layer_plan(Tree& tree) {
    std::vector<cd::Source> plan;
    for (const scan::LayerStore& store : scan::kLayerStores)
        plan.push_back(scan::container_layer_source(store, tree.leg()));
    return plan;
}

Walked walk_store(Tree& tree, std::size_t store = 0) {
    const cd::Source source = scan::container_layer_source(scan::kLayerStores[store], tree.leg());
    return walk_all(source.read);
}

/// One slice, as the action writes it, resumed from `cursor` when it is not empty.
struct Paged {
    std::vector<std::string> rows;
    std::string trailer;
    std::string cursor; ///< the cursor the slice wrote, empty when it finished
    int exit_code = 0;
};

Paged run_plan(std::vector<cd::Source> plan, const std::string& cursor = {}, std::size_t slice_bytes = sc::kSliceBytes,
               std::size_t tail_reserve = sc::kTailReserve) {
    const cd::Request req = cd::parse_request(
        [&](std::string_view name) { return name == "cursor" ? cursor : std::string{}; }, cd::kScanSourceKinds);
    cd::SliceEnv env;
    env.request = &req;
    env.make_plan = [&plan] { return std::move(plan); };
    env.key.value.fill(0x42);
    env.slice_bytes = slice_bytes;
    env.tail_reserve = tail_reserve;
    env.decode = yuzu::certificates_ssh_openpgp::decode_object;
    Paged out;
    const auto result = cd::run_slice(env, [&](std::string_view row) { out.rows.emplace_back(row); });
    out.exit_code = result.exit_code;
    if (!out.rows.empty())
        out.trailer = out.rows.back();
    for (const std::string& row : out.rows)
        if (row.starts_with("cursor|"))
            out.cursor = row.substr(7, row.find('|', 7) - 7);
    return out;
}

std::size_t image_props(const cd::Item& item) {
    return static_cast<std::size_t>(
        std::ranges::count_if(item.occ.props, [](const sc::Prop& p) { return p.key.starts_with("image."); }));
}

const cd::Item* item_at(const Walked& w, const std::string& path) {
    for (const cd::Item& i : w.items)
        if (i.occ.store_or_path == path)
            return &i;
    return nullptr;
}

std::set<std::string> paths_of(const Walked& w) {
    std::set<std::string> out;
    for (const cd::Item& i : w.items)
        out.insert(i.occ.store_or_path);
    return out;
}

} // namespace

TEST_CASE("carried layers: a layer root never receives the delivered secret", "[certificates_carried][layers]") {
    const Bytes sealed = op::build_p12(op::kPassword, 2048, {{raw_of(corpus::kRsaLeafHex), NID_pbe_WithSHA1And3_Key_TripleDES_CBC}});
    Tree tree;
    as_root(tree);
    tree.files["/r/k.p12"] = sealed;
    docker_image(tree, 1, {{"opt/k.p12", sealed}});
    // the control: a machine root opens the keystore with the delivered password
    std::vector<cd::Source> machine;
    machine.push_back(scan::scan_source({"/r", 2}, tree.leg(), op::kPassword, known_accounts()));
    CHECK(any_row_has(run_plan(std::move(machine)).rows, "operator_password"));
    // the same keystore in a layer stays locked: the store source is built with no password to hold
    const Paged layered = run_plan(layer_plan(tree));
    REQUIRE(layered.trailer.starts_with("discover|ok|"));
    CHECK(tree.reads_of(docker_root(1) + "/opt/k.p12") > 0); // it was read: the negative below is not a run that read nothing
    CHECK(coverage_row_has(layered.rows, "|" + kDockerId + "|file|partial|keystore_locked|"));
    CHECK_FALSE(any_row_has(layered.rows, "operator_password"));
    CHECK_FALSE(any_row_has(layered.rows, op::kPassword));
}

TEST_CASE("carried layers: the plan's source ids do not depend on what a store holds", "[certificates_carried][layers]") {
    Tree empty;
    as_root(empty);
    Tree one;
    as_root(one);
    docker_image(one, 1, {{"etc/ssl/c.pem", layer_pem()}});
    Tree many;
    as_root(many);
    for (std::uint64_t n = 1; n <= 1024; ++n)
        docker_image(many, n, {{"etc/ssl/c.pem", layer_pem()}});
    const std::vector<std::string> want = {kDockerId, kStorageId};
    std::array<unsigned char, 8> hash{};
    bool first = true;
    for (Tree* tree : {&empty, &one, &many}) {
        std::vector<cd::Source> plan = layer_plan(*tree);
        std::vector<std::string> ids;
        for (const cd::Source& s : plan) {
            ids.push_back(s.id);
            CHECK(s.kind == "file");
        }
        CHECK(ids == want);
        if (first)
            hash = cd::detail::done_digest(plan, plan.size());
        CHECK(cd::detail::done_digest(plan, plan.size()) == hash);
        first = false;
    }
    // the control: the store of 1,024 layers is resolved whole, with no gap, and its first layer is read
    const cd::Chunk chunk = layer_plan(many)[0].read("", 256, 1u << 24);
    CHECK(chunk.ok);
    CHECK(chunk.gaps.empty());
    CHECK(chunk.items.size() == 1);
    CHECK_FALSE(chunk.finished);
    CHECK(chunk.end_position == hex64(2)); // the first layer was read whole: the next layer's key
}

TEST_CASE("carried layers: a layer added or removed between two slices does not end the run",
          "[certificates_carried][layers]") {
    const auto tree_of_three = [](Tree& t) {
        as_root(t);
        for (const std::uint64_t n : {2, 3, 4})
            docker_image(t, n, {{"etc/ssl/c.pem", layer_pem()}});
    };
    // the positions of the source: the key of the layer to read next, and inside a layer its key and its own position
    Tree tree;
    tree_of_three(tree);
    const cd::Source first = scan::container_layer_source(scan::kLayerStores[0], tree.leg());
    const cd::Chunk a = first.read("", 256, 1u << 24);
    REQUIRE(a.ok);
    REQUIRE(a.items.size() == 1);
    CHECK(a.items[0].occ.store_or_path == docker_root(2) + "/etc/ssl/c.pem");
    CHECK_FALSE(a.finished);
    CHECK(a.end_position == hex64(3)); // the layer was read whole
    // between two slices the layer at the position is removed, one appears below it and one above
    docker_remove(tree, 3);
    docker_image(tree, 1, {{"etc/ssl/c.pem", layer_pem()}});
    docker_image(tree, 5, {{"etc/ssl/c.pem", layer_pem()}});
    const cd::Source later = scan::container_layer_source(scan::kLayerStores[0], tree.leg());
    // the position names the removed layer with a position inside it: the successor starts from its own beginning
    const Walked rest = walk_from(later.read, a.end_position + "|not-a-position-of-the-successor");
    CHECK(rest.gaps.empty());
    CHECK(paths_of(rest) == std::set<std::string>{docker_root(4) + "/etc/ssl/c.pem", docker_root(5) + "/etc/ssl/c.pem"});

    // the same through the engine: a paged run whose store changes under its cursor is not a bad cursor
    Tree paged;
    tree_of_three(paged);
    const Paged one = run_plan(layer_plan(paged), {}, 24u << 10, 8u << 10);
    REQUIRE(one.trailer.starts_with("discover|ok|"));
    REQUIRE_FALSE(one.cursor.empty());
    docker_remove(paged, 3);
    docker_image(paged, 1, {{"etc/ssl/c.pem", layer_pem()}});
    docker_image(paged, 5, {{"etc/ssl/c.pem", layer_pem()}});
    std::string cursor = one.cursor;
    std::vector<std::string> later_rows;
    for (int slice = 0; slice < 40 && !cursor.empty(); ++slice) {
        const Paged next = run_plan(layer_plan(paged), cursor, 24u << 10, 8u << 10);
        REQUIRE(next.exit_code == 0);
        REQUIRE(next.trailer.starts_with("discover|ok|"));
        later_rows.insert(later_rows.end(), next.rows.begin(), next.rows.end());
        cursor = next.cursor;
    }
    CHECK(cursor.empty());
    CHECK(any_row_has(later_rows, docker_root(5) + "/etc/ssl/c.pem"));
    CHECK_FALSE(any_row_has(later_rows, docker_root(1) + "/etc/ssl/c.pem")); // below the position: not read by this run
    CHECK_FALSE(any_row_has(later_rows, docker_root(3) + "/etc/ssl/c.pem")); // gone
}

TEST_CASE("carried layers: a cut resolve is an interrupted chunk at the same position, and the next read resolves again",
          "[certificates_carried][layers]") {
    Tree tree;
    as_root(tree);
    docker_image(tree, 1, {{"etc/ssl/c.pem", layer_pem()}});
    std::size_t polls = 0;
    std::size_t true_at = 1;
    cd::FileLeg leg = tree.leg();
    leg.stop = [&polls, &true_at] { return ++polls == true_at; }; // answers true at one poll only
    const std::string position = hex64(1) + "|any";
    // the stop is asked before the first call: nothing is listed or read, and the position is handed back
    const cd::Source source = scan::container_layer_source(scan::kLayerStores[0], leg);
    const cd::Chunk cut = source.read(position, 256, 1u << 24);
    CHECK(cut.ok);
    CHECK(cut.interrupted);
    CHECK_FALSE(cut.finished);
    CHECK(cut.end_position == position);
    CHECK(cut.items.empty());
    CHECK(tree.listings == 0);
    CHECK(tree.reads.empty());
    // the next read of the same source resolves again, whole: the cut resolve left nothing behind
    const cd::Chunk again = source.read("", 256, 1u << 24);
    REQUIRE(again.ok);
    CHECK_FALSE(again.interrupted);
    CHECK(again.items.size() == 1);
    // asked before every call: a stop that answers at the second poll lets the first listing happen and no other call
    polls = 0;
    true_at = 2;
    tree.listings = 0;
    const cd::Source second = scan::container_layer_source(scan::kLayerStores[0], leg);
    const cd::Chunk cut_again = second.read(position, 256, 1u << 24);
    CHECK(cut_again.interrupted);
    CHECK(cut_again.end_position == position);
    CHECK(cut_again.items.empty());
    CHECK(tree.listings == 1);
}

TEST_CASE("carried layers: a metadata read the stop cuts is delivered as stopped, never as a failed read",
          "[certificates_carried][layers]") {
    Tree tree;
    as_root(tree);
    const std::string file = "/var/lib/docker/image/overlay2/repositories.json";
    tree.files[file] = "{\"Repositories\":{}}";
    const auto read = [&](bool stop_now) {
        const layers::StoreFs fs = scan::layer_store_fs(tree.leg(), [stop_now] { return stop_now; });
        return fs.read_small(file, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes);
    };
    CHECK(read(true).state == layers::ReadState::stopped);
    const layers::ReadSmall whole = read(false); // the control: the same read, not cut
    CHECK(whole.state == layers::ReadState::ok);
    CHECK_FALSE(whole.over);
    CHECK(whole.bytes == tree.files[file]);
}

TEST_CASE("carried layers: a metadata read the pace cut is delivered as stopped, never as a failed read",
          "[certificates_carried][layers]") {
    const std::string file = "/var/lib/docker/image/overlay2/repositories.json";
    const std::string body = "{\"Repositories\":{}}" + std::string(cd::kFileChunkBytes + cd::kFileChunkBytes / 2, ' ');
    // the pace sleeps past the action's deadline: the stop is up when it returns, and the paced read answers `busy` at once
    const auto run = [&](std::size_t pace_at) {
        Tree tree;
        as_root(tree);
        tree.files[file] = body;
        bool stop_now = false;
        std::size_t paces = 0;
        cd::FileLeg raw = tree.leg();
        raw.stop = [&stop_now] { return stop_now; };
        const cd::FileLeg leg = cd::paced(raw, [&] { stop_now = ++paces == pace_at; }, {});
        const layers::StoreFs fs = scan::layer_store_fs(leg, [&stop_now] { return stop_now; });
        return fs.read_small(file, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes).state;
    };
    CHECK(run(1) == layers::ReadState::stopped); // the first chunk call of the first read
    CHECK(run(3) == layers::ReadState::stopped); // the first chunk call of the second read, which compares the file
    CHECK(run(0) == layers::ReadState::ok);      // the control: the pace never cuts
}

TEST_CASE("carried layers: a metadata file of several chunk calls is read twice and compared (ADR-3010 D10f)",
          "[certificates_carried][layers]") {
    const std::string file = "/var/lib/docker/image/overlay2/repositories.json";
    const std::string body = "{\"Repositories\":{}}" + std::string(cd::kFileChunkBytes + cd::kFileChunkBytes / 2, ' ');
    const auto make = [&](Tree& tree, std::function<bool()> stop = [] { return false; }) {
        as_root(tree);
        tree.files[file] = body;
        return scan::layer_store_fs(tree.leg(), std::move(stop));
    };
    SECTION("the control: nothing moved, so the bytes are delivered after two reads") {
        Tree tree;
        const layers::StoreFs fs = make(tree);
        const layers::ReadSmall read = fs.read_small(file, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes);
        CHECK(read.state == layers::ReadState::ok);
        CHECK(read.bytes == body);
        CHECK(tree.reads_of(file) == 4); // two chunk calls per read, two reads
        CHECK(read.read_bytes == 2 * body.size()); // the store is charged for both
    }
    SECTION("a file of one chunk call is read once") {
        Tree tree;
        as_root(tree);
        tree.files[file] = "{\"Repositories\":{}}";
        const layers::StoreFs fs = scan::layer_store_fs(tree.leg(), [] { return false; });
        const layers::ReadSmall read = fs.read_small(file, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes);
        CHECK(read.state == layers::ReadState::ok);
        CHECK(tree.reads_of(file) == 1);
        CHECK(read.read_bytes == read.bytes.size());
    }
    SECTION("a byte the stamps do not show differing the second time is changed, and nothing is delivered") {
        Tree tree;
        const layers::StoreFs fs = make(tree);
        tree.change = [](std::uint64_t offset, std::size_t before, yuzu::shared::SecretBytes& bytes, cd::rd::FileStamp&) {
            if (offset == 0 && before == 1) // the second read's first chunk: same size and times, one byte spliced
                bytes[3] = 'X';
        };
        const layers::ReadSmall read = fs.read_small(file, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes);
        CHECK(read.state == layers::ReadState::changed);
        CHECK(read.bytes.empty());
        CHECK(read.read_bytes == 2 * body.size());
    }
    SECTION("a splice in the second read's last chunk is changed too") {
        Tree tree;
        const layers::StoreFs fs = make(tree);
        tree.change = [](std::uint64_t offset, std::size_t before, yuzu::shared::SecretBytes& bytes, cd::rd::FileStamp&) {
            if (offset != 0 && before == 1)
                bytes[bytes.size() - 1] = 'X';
        };
        CHECK(fs.read_small(file, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes).state == layers::ReadState::changed);
    }
    SECTION("a second read that finds the file gone or not a file is changed") {
        for (const auto status : {cd::rd::ReadStatus::not_found, cd::rd::ReadStatus::link, cd::rd::ReadStatus::not_regular,
                                  cd::rd::ReadStatus::changed}) {
            Tree tree;
            const layers::StoreFs fs = make(tree);
            tree.fail = [status](std::uint64_t offset, std::size_t before) -> std::optional<cd::rd::ReadStatus> {
                return offset == 0 && before == 1 ? std::optional{status} : std::nullopt;
            };
            CHECK(fs.read_small(file, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes).state == layers::ReadState::changed);
        }
    }
    SECTION("a second read that is refused or fails is that, never a change") {
        Tree tree;
        const layers::StoreFs fs = make(tree);
        auto answer = cd::rd::ReadStatus::permission_denied;
        tree.fail = [&answer](std::uint64_t offset, std::size_t before) -> std::optional<cd::rd::ReadStatus> {
            return offset == 0 && before == 1 ? std::optional{answer} : std::nullopt;
        };
        CHECK(fs.read_small(file, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes).state == layers::ReadState::permission_denied);
        for (const auto other : {cd::rd::ReadStatus::io, cd::rd::ReadStatus::busy}) {
            answer = other;
            tree.per_offset.clear();
            CHECK(fs.read_small(file, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes).state == layers::ReadState::failed);
        }
    }
    SECTION("a second read the stop cuts is stopped, never a change") {
        Tree tree;
        bool cut = false;
        const layers::StoreFs fs = make(tree, [&cut] { return cut; });
        tree.change = [&cut](std::uint64_t offset, std::size_t before, yuzu::shared::SecretBytes& bytes, cd::rd::FileStamp&) {
            if (offset == 0 && before == 1) {
                bytes[3] = 'X'; // it would differ, but the read is cut before it can be compared
                cut = true;
            }
        };
        const layers::ReadSmall read = fs.read_small(file, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes);
        CHECK(read.state == layers::ReadState::stopped);
        CHECK(read.bytes.empty());
    }
    SECTION("a first read that fails or is cut is classified before any second read") {
        Tree tree;
        const layers::StoreFs fs = make(tree);
        tree.fail = [](std::uint64_t offset, std::size_t) -> std::optional<cd::rd::ReadStatus> {
            return offset != 0 ? std::optional{cd::rd::ReadStatus::io} : std::nullopt; // the second chunk of the first read
        };
        CHECK(fs.read_small(file, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes).state == layers::ReadState::failed);
        CHECK(tree.reads_at(0) == 1); // no second read was made
    }
    SECTION("a second read that does not fit in the room is not made, and the file is over (ADR-3010 D10a)") {
        Tree tree;
        const layers::StoreFs fs = make(tree);
        const layers::ReadSmall tight = fs.read_small(file, layers::kMaxReadBytes, 2 * body.size()); // a byte short
        CHECK(tight.state == layers::ReadState::ok);
        CHECK(tight.over);
        CHECK(tight.bytes.empty());
        CHECK(tight.read_bytes == body.size());
        CHECK(tree.reads_of(file) == 2); // the first read's two chunk calls only
        Tree fits;
        const layers::StoreFs room = make(fits);
        const layers::ReadSmall whole = room.read_small(file, layers::kMaxReadBytes, 2 * body.size() + 1);
        CHECK(whole.state == layers::ReadState::ok);
        CHECK(whole.bytes == body);
        CHECK(whole.read_bytes == 2 * body.size());
    }
    SECTION("a read that fails after a chunk counts that chunk, and the failed chunk call is charged what it asked") {
        // the failed call delivers no byte but may have read them (ADR-3010 D10a): it is charged its asked size
        for (const auto status : {cd::rd::ReadStatus::io, cd::rd::ReadStatus::busy, cd::rd::ReadStatus::changed,
                                  cd::rd::ReadStatus::unanswered}) {
            Tree tree;
            const layers::StoreFs fs = make(tree);
            tree.fail = [status](std::uint64_t offset, std::size_t) -> std::optional<cd::rd::ReadStatus> {
                return offset != 0 ? std::optional{status} : std::nullopt;
            };
            const layers::ReadSmall read = fs.read_small(file, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes);
            CHECK(read.state == layers::ReadState::failed); // a first read's failed chunk is a failed read
            CHECK(read.read_bytes == 2 * cd::kFileChunkBytes);
        }
    }
    SECTION("a chunk call refused before any read is not charged") {
        Tree tree;
        const layers::StoreFs fs = make(tree);
        tree.fail = [](std::uint64_t offset, std::size_t) -> std::optional<cd::rd::ReadStatus> {
            return offset != 0 ? std::optional{cd::rd::ReadStatus::permission_denied} : std::nullopt;
        };
        const layers::ReadSmall read = fs.read_small(file, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes);
        CHECK(read.state == layers::ReadState::permission_denied);
        CHECK(read.read_bytes == cd::kFileChunkBytes);
    }
    SECTION("a file over its cap is dropped after one read: nothing is delivered, so nothing is compared") {
        Tree tree;
        const layers::StoreFs fs = make(tree);
        const layers::ReadSmall read = fs.read_small(file, 1024, layers::kMaxStoreMetaBytes);
        CHECK(read.state == layers::ReadState::ok);
        CHECK(read.over);
        CHECK(read.bytes.empty());
        CHECK(tree.reads_of(file) == 1);
    }
}

TEST_CASE("carried layers: every exit of a metadata read wipes the blocks it held", "[certificates_carried][layers][wipe]") {
    using yuzu::test::WipeProbe;
    const std::string file = "/var/lib/docker/image/overlay2/repositories.json";
    const std::string multi = "{\"Repositories\":{}}" + std::string(cd::kFileChunkBytes + cd::kFileChunkBytes / 2, ' ');
    const std::string single = "{\"Repositories\":{}}";
    struct Exit {
        const char* what;
        const std::string* body;
        std::size_t cap;
        std::size_t room;
        layers::ReadState state;
        bool delivers; // the bytes are handed on, so the caller's block is wiped when it lets go
        std::function<void(Tree&, bool& cut)> setup;
    };
    const std::vector<Exit> exits{
        {"a file of one chunk call", &single, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes, layers::ReadState::ok, true,
         [](Tree&, bool&) {}},
        {"a file of several chunk calls, read twice and equal", &multi, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes,
         layers::ReadState::ok, true, [](Tree&, bool&) {}},
        {"a second read that differs", &multi, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes, layers::ReadState::changed, false,
         [](Tree& t, bool&) {
             t.change = [](std::uint64_t offset, std::size_t before, yuzu::shared::SecretBytes& bytes, cd::rd::FileStamp&) {
                 if (offset == 0 && before == 1)
                     bytes[3] = 'X';
             };
         }},
        {"a second read that finds the file gone", &multi, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes,
         layers::ReadState::changed, false,
         [](Tree& t, bool&) {
             t.fail = [](std::uint64_t offset, std::size_t before) -> std::optional<cd::rd::ReadStatus> {
                 return offset == 0 && before == 1 ? std::optional{cd::rd::ReadStatus::not_found} : std::nullopt;
             };
         }},
        {"a second read that is refused", &multi, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes,
         layers::ReadState::permission_denied, false,
         [](Tree& t, bool&) {
             t.fail = [](std::uint64_t offset, std::size_t before) -> std::optional<cd::rd::ReadStatus> {
                 return offset == 0 && before == 1 ? std::optional{cd::rd::ReadStatus::permission_denied} : std::nullopt;
             };
         }},
        {"a second read the stop cuts", &multi, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes, layers::ReadState::stopped,
         false,
         [](Tree& t, bool& cut) {
             t.change = [&cut](std::uint64_t offset, std::size_t before, yuzu::shared::SecretBytes&, cd::rd::FileStamp&) {
                 if (offset == 0 && before == 1)
                     cut = true;
             };
         }},
        {"a first read that fails after a chunk", &multi, layers::kMaxReadBytes, layers::kMaxStoreMetaBytes,
         layers::ReadState::failed, false,
         [](Tree& t, bool&) {
             t.fail = [](std::uint64_t offset, std::size_t) -> std::optional<cd::rd::ReadStatus> {
                 return offset != 0 ? std::optional{cd::rd::ReadStatus::io} : std::nullopt;
             };
         }},
        {"a second read that does not fit in the room", &multi, layers::kMaxReadBytes, 2 * multi.size(), layers::ReadState::ok,
         false, [](Tree&, bool&) {}},
        {"a file over its cap", &multi, 1024, layers::kMaxStoreMetaBytes, layers::ReadState::ok, false, [](Tree&, bool&) {}},
    };
    for (const Exit& e : exits) {
        INFO(e.what);
        WipeProbe probe;
        Tree tree;
        as_root(tree);
        tree.files[file] = *e.body;
        bool cut = false;
        e.setup(tree, cut);
        std::vector<const void*> blocks;
        cd::FileLeg leg = tree.leg();
        const auto inner = leg.read_chunk;
        leg.read_chunk = [inner, &blocks](const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
            cd::rd::Chunk c = inner(path, offset, max_bytes);
            if (c.bytes.data() != nullptr)
                blocks.push_back(c.bytes.data());
            return c;
        };
        const layers::StoreFs fs = scan::layer_store_fs(leg, [&cut] { return cut; });
        const void* delivered = nullptr;
        {
            const layers::ReadSmall read = fs.read_small(file, e.cap, e.room);
            CHECK(read.state == e.state);
            CHECK((!read.over && read.bytes.size() != 0) == e.delivers);
            delivered = read.bytes.data();
        }
        REQUIRE_FALSE(blocks.empty());
        for (const void* b : blocks)
            CHECK(WipeProbe::wiped(b)); // every chunk the reader was handed
        if (e.delivers)
            CHECK(WipeProbe::wiped(delivered)); // and the block the caller was given
        CHECK(WipeProbe::every_record_zero());
        CHECK(WipeProbe::count() >= blocks.size() + 1); // the control: the assembled block was held too
    }
}

TEST_CASE("carried layers: a metadata file that changed between its two reads is partial store_changed_during_read, and unused",
          "[certificates_carried][layers]") {
    Tree tree;
    as_root(tree);
    docker_image(tree, 1, {{"etc/ssl/c.pem", layer_pem()}});
    const std::string file = kDockerRoot + "/image/overlay2/repositories.json";
    tree.files[file] = "{\"Repositories\":{\"app\":{\"app:1\":\"sha256:" + d_image(1) + "\"}}}" +
                       std::string(cd::kFileChunkBytes + 1, ' ');
    const Walked control = walk_store(tree);
    CHECK(control.gaps.empty());
    REQUIRE_FALSE(control.items.empty());
    CHECK(control.items.front().occ.props.end() !=
          std::ranges::find_if(control.items.front().occ.props, [](const auto& p) { return p.key == "image.name"; }));
    // the one file of more than a chunk: its first chunk is the only full-size chunk at offset 0, once per read
    std::size_t first_chunks = 0;
    tree.change = [&first_chunks](std::uint64_t offset, std::size_t, yuzu::shared::SecretBytes& bytes, cd::rd::FileStamp&) {
        if (offset == 0 && bytes.size() == cd::kFileChunkBytes && ++first_chunks == 2)
            bytes[2] = 'Z'; // the second read of the file, one byte spliced, the stamps unchanged
    };
    const Walked changed = walk_store(tree);
    CHECK(first_chunks >= 2);
    CHECK(std::ranges::any_of(changed.gaps, [](const cd::SourceStatus& g) {
        return g.state == cd::CoverageState::partial && g.reason.view() == "store_changed_during_read";
    }));
    // the file is not used: no tag reaches a layer, and the layers the rest of the metadata names are still read
    for (const cd::Item& item : changed.items)
        CHECK(std::ranges::none_of(item.occ.props, [](const auto& p) { return p.key == "image.name"; }));
}

TEST_CASE("carried layers: a resolve that spends its time budget moves nowhere, and the engine says so",
          "[certificates_carried][layers]") {
    Tree tree;
    as_root(tree);
    docker_image(tree, 1, {{"etc/ssl/c.pem", layer_pem()}});
    tree.on_list = [&tree] { tree.skew = std::chrono::seconds(11); }; // the first listing takes longer than the budget
    // the action's stop is not set, so the read is no interrupted chunk: it gives nothing and stays where it was
    const cd::Source source = scan::container_layer_source(scan::kLayerStores[0], tree.leg());
    const cd::Chunk chunk = source.read("", 256, 1u << 24);
    CHECK(chunk.ok);
    CHECK_FALSE(chunk.interrupted);
    CHECK_FALSE(chunk.finished);
    CHECK(chunk.end_position.empty());
    CHECK(chunk.items.empty());
    // and the engine's own rule for a read that moves nowhere ends that store, partial, never a loop of slices
    tree.skew = {};
    std::vector<cd::Source> plan;
    plan.push_back(scan::container_layer_source(scan::kLayerStores[0], tree.leg()));
    const Paged slice = run_plan(std::move(plan));
    CHECK(slice.exit_code == 0);
    CHECK(coverage_row_has(slice.rows, "|" + kDockerId + "|file|partial|no_progress|"));
    CHECK(slice.cursor.empty());
}

TEST_CASE("carried layers: the owner and link count are those of the read or listing that delivered the metadata",
          "[certificates_carried][layers]") {
    const std::string meta = kDockerRoot + "/image/overlay2/layerdb/sha256/" + d_chain(1);
    const auto run = [](Tree& tree) { return run_plan(layer_plan(tree)); };
    {
        // the control: every stamp and listing says root with one link, and the layer is read; no path is asked about on the side
        Tree tree;
        as_root(tree);
        docker_image(tree, 1, {{"etc/ssl/c.pem", layer_pem()}});
        const Paged slice = run(tree);
        CHECK(coverage_row_has(slice.rows, "|" + kDockerId + "|file|complete|"));
        CHECK(any_row_has(slice.rows, docker_root(1) + "/etc/ssl/c.pem"));
        CHECK(tree.opens == 0);
    }
    {
        // a metadata file whose own stamp says another owner is not used, though its directory's listing says root
        Tree tree;
        as_root(tree);
        docker_image(tree, 1, {{"etc/ssl/c.pem", layer_pem()}});
        tree.owner_at[meta + "/cache-id"] = 1000;
        const Paged slice = run(tree);
        CHECK(coverage_row_has(slice.rows, "|" + kDockerId + "|file|partial|owner_or_link_refused|"));
        CHECK_FALSE(any_row_has(slice.rows, docker_root(1) + "/etc/ssl/c.pem")); // no root came of it
        CHECK(tree.opens == 0);
    }
    {
        // and one whose stamp says two links
        Tree tree;
        as_root(tree);
        docker_image(tree, 1, {{"etc/ssl/c.pem", layer_pem()}});
        tree.nlink_at[meta + "/diff"] = 2;
        const Paged slice = run(tree);
        CHECK(coverage_row_has(slice.rows, "|" + kDockerId + "|file|partial|owner_or_link_refused|"));
        CHECK_FALSE(any_row_has(slice.rows, docker_root(1) + "/etc/ssl/c.pem"));
    }
    for (const std::string& dir : {kDockerRoot, kDockerRoot + "/overlay2"}) {
        // a directory whose own listing says another owner: the store is inaccessible and nothing of it is read
        Tree tree;
        as_root(tree);
        docker_image(tree, 1, {{"etc/ssl/c.pem", layer_pem()}});
        tree.owner_at[dir] = 1000;
        const Paged slice = run(tree);
        INFO(dir);
        CHECK(coverage_row_has(slice.rows, "|" + kDockerId + "|file|inaccessible|owner_or_link_refused|"));
        CHECK_FALSE(any_row_has(slice.rows, docker_root(1) + "/etc/ssl/c.pem"));
        CHECK(tree.reads.empty());
    }
    {
        // an owner the leg does not report is a refusal
        Tree tree;
        as_root(tree);
        docker_image(tree, 1, {{"etc/ssl/c.pem", layer_pem()}});
        tree.owner.reset();
        const Paged slice = run(tree);
        CHECK(coverage_row_has(slice.rows, "|" + kDockerId + "|file|inaccessible|owner_or_link_refused|"));
        CHECK(tree.reads.empty());
    }
}

TEST_CASE("carried layers: a store's state is on its own coverage row, and an absent store is complete with absent",
          "[certificates_carried][layers]") {
    {
        Tree tree;
        as_root(tree);
        const Paged slice = run_plan(layer_plan(tree));
        CHECK(coverage_row_has(slice.rows, "|" + kDockerId + "|file|complete|absent|"));
        CHECK(coverage_row_has(slice.rows, "|" + kStorageId + "|file|complete|absent|"));
    }
    {
        // a store root that cannot be listed is inaccessible; the other store is not touched by it
        Tree tree;
        as_root(tree);
        storage_store(tree);
        tree.deny_dirs.insert(kDockerRoot);
        const Paged slice = run_plan(layer_plan(tree));
        CHECK(coverage_row_has(slice.rows, "|" + kDockerId + "|file|inaccessible|permission_denied|"));
        CHECK(coverage_row_has(slice.rows, "|" + kStorageId + "|file|complete|"));
        CHECK(any_row_has(slice.rows, kStorageRoot + "/overlay/" + hex64(2) + "/diff/etc/ssl/c.pem"));
    }
    {
        // metadata that does not parse is partial, and the layers resolved from the rest are still read
        Tree tree;
        as_root(tree);
        docker_image(tree, 1, {{"etc/ssl/c.pem", layer_pem()}});
        tree.files[kDockerRoot + "/image/overlay2/repositories.json"] = "{not json";
        const Paged slice = run_plan(layer_plan(tree));
        CHECK(coverage_row_has(slice.rows, "|" + kDockerId + "|file|partial|format_unsupported|"));
        CHECK(coverage_row_has(slice.rows, "|" + kStorageId + "|file|complete|absent|"));
        CHECK(any_row_has(slice.rows, docker_root(1) + "/etc/ssl/c.pem"));
    }
}

TEST_CASE("carried layers: a layer whose root gives no answer is a gap on the store, and the read goes on",
          "[certificates_carried][layers]") {
    Tree tree;
    as_root(tree);
    for (const std::uint64_t n : {2, 3})
        docker_image(tree, n, {{"etc/ssl/c.pem", layer_pem()}});
    tree.root_at[docker_root(2)] = cd::fsw::RootState::is_link;
    const Walked w = walk_store(tree);
    CHECK(has_gap(w, "partial", "root_is_link"));
    CHECK(paths_of(w) == std::set<std::string>{docker_root(3) + "/etc/ssl/c.pem"});
}

TEST_CASE("carried layers: every occurrence carries the image properties of its layer, under the store's source id",
          "[certificates_carried][layers]") {
    Tree tree;
    as_root(tree);
    docker_image(tree, 1, {{"etc/ssl/c.pem", layer_pem()}});
    docker_tags(tree, {{1, "app:latest"}, {1, "app:v2"}});
    docker_container(tree, 1, 7, {{"etc/ssl/c.pem", layer_pem()}});
    storage_store(tree);
    // Docker: an image layer with two tags, and a container's writable layer
    const Walked docker = walk_store(tree, 0);
    REQUIRE(docker.items.size() == 2);
    const cd::Item* layer = item_at(docker, docker_root(1) + "/etc/ssl/c.pem");
    REQUIRE(layer != nullptr);
    CHECK(layer->occ.source_id == kDockerId);
    CHECK(layer->occ.source_kind == "file");
    CHECK(layer->occ.store_id == docker_root(1));
    CHECK(prop_of(*layer, "image.store") == "docker_overlay2");
    CHECK(prop_of(*layer, "image.id") == d_image(1));
    CHECK(prop_of(*layer, "image.name") == "app:latest");
    CHECK(prop_of(*layer, "image.refs") == "2");
    CHECK(prop_of(*layer, "image.layer") == d_diff(1));
    CHECK(prop_of(*layer, "image.path") == "/etc/ssl/c.pem");
    CHECK(image_props(*layer) == 6); // and no container
    const cd::Item* writable = item_at(docker, docker_root(7) + "/etc/ssl/c.pem");
    REQUIRE(writable != nullptr);
    CHECK(prop_of(*writable, "image.store") == "docker_overlay2");
    CHECK(prop_of(*writable, "image.container") == d_container(1));
    CHECK(prop_of(*writable, "image.layer") == hex64(7));
    CHECK(prop_of(*writable, "image.path") == "/etc/ssl/c.pem");
    CHECK(image_props(*writable) == 4); // no image: an empty value is no property
    // containers storage: the two layers of an image, and a container's layer over them
    const Walked storage = walk_store(tree, 1);
    REQUIRE(storage.items.size() == 3);
    const std::string overlay = kStorageRoot + "/overlay/";
    const cd::Item* top = item_at(storage, overlay + hex64(2) + "/diff/etc/ssl/c.pem");
    REQUIRE(top != nullptr);
    CHECK(top->occ.source_id == kStorageId);
    CHECK(prop_of(*top, "image.store") == "containers_storage");
    CHECK(prop_of(*top, "image.id") == d_image(1));
    CHECK(prop_of(*top, "image.name") == "localhost/app:1");
    CHECK(prop_of(*top, "image.refs") == "1");
    CHECK(prop_of(*top, "image.layer") == hex64(2));
    CHECK(prop_of(*top, "image.path") == "/etc/ssl/c.pem");
    CHECK(image_props(*top) == 6);
    const cd::Item* bottom = item_at(storage, overlay + hex64(1) + "/diff/usr/share/c.pem");
    REQUIRE(bottom != nullptr);
    CHECK(prop_of(*bottom, "image.id") == d_image(1)); // the parent chain below the top layer reaches the image too
    CHECK(prop_of(*bottom, "image.path") == "/usr/share/c.pem");
    const cd::Item* over = item_at(storage, overlay + hex64(3) + "/diff/root/c.pem");
    REQUIRE(over != nullptr);
    CHECK(prop_of(*over, "image.container") == d_container(1));
    CHECK(prop_of(*over, "image.id").empty());
    CHECK(image_props(*over) == 4);
    // as rows: the occurrence names the store's source and the layer's root, and the integer is an integer
    const Paged slice = run_plan(layer_plan(tree));
    CHECK(any_row_has(slice.rows, "|file|" + kDockerId + "|" + docker_root(1) + "|" + docker_root(1) + "/etc/ssl/c.pem|"));
    CHECK(any_row_has(slice.rows, "|image.refs|int|2|"));
    CHECK(any_row_has(slice.rows, "|image.path|text|/etc/ssl/c.pem|"));
    CHECK(any_row_has(slice.rows, "|image.store|text|containers_storage|"));
}

TEST_CASE("carried layers: a candidate inside .ssh in a layer is not opened, and only regular files are read",
          "[certificates_carried][layers]") {
    Tree tree;
    as_root(tree);
    const std::string root = docker_root(1);
    docker_image(tree, 1, {{"etc/ssl/c.pem", layer_pem()}, {"root/.ssh/ca.pem", layer_pem()}, {"etc/ssl/link.pem", layer_pem()}});
    tree.links.insert(root + "/etc/ssl/link.pem");
    // the control that a candidate outside a key directory is read
    const Walked w = walk_store(tree);
    CHECK(paths_of(w) == std::set<std::string>{root + "/etc/ssl/c.pem"});
    CHECK(tree.reads_of(root + "/etc/ssl/c.pem") > 0);
    // a name the key directory's own list does not allow is never opened; a link is never read
    CHECK(tree.reads_of(root + "/root/.ssh/ca.pem") == 0);
    CHECK(tree.reads_of(root + "/etc/ssl/link.pem") == 0);
    // and the link it skipped is a gap on the store, so the layer does not read complete; the control is a layer with no link
    CHECK(has_gap(w, "partial", "reparse_point_not_read"));
    Tree clean;
    as_root(clean);
    docker_image(clean, 1, {{"etc/ssl/c.pem", layer_pem()}});
    CHECK_FALSE(has_gap(walk_store(clean), "partial", "reparse_point_not_read"));
}

TEST_CASE("carried layers: a layer is walked to 6 directory levels and a file below that is not read",
          "[certificates_carried][layers]") {
    Tree tree;
    as_root(tree);
    const std::string root = docker_root(1);
    const std::string six = "a/b/c/d/e/f/";
    docker_image(tree, 1, {{six + "in.pem", layer_pem()}, {six + "g/out.pem", layer_pem()}});
    const Walked w = walk_store(tree);
    CHECK(paths_of(w) == std::set<std::string>{root + "/" + six + "in.pem"});
    CHECK(tree.reads_of(root + "/" + six + "g/out.pem") == 0);
    CHECK(has_gap(w, "partial", "walk_budget"));
    Tree shallow;
    as_root(shallow);
    docker_image(shallow, 1, {{six + "in.pem", layer_pem()}});
    CHECK_FALSE(has_gap(walk_store(shallow), "partial", "walk_budget"));
}

TEST_CASE("carried layers: the composed position of the deepest layer path fits kMaxPositionBytes",
          "[certificates_carried][layers]") {
    Tree tree;
    as_root(tree);
    // six directories of the longest name a file system allows, then two files with names of the longest too: the second
    // is read from a position that holds all seven names, and gives two certificates, so its item's position adds a stamp
    std::string below;
    for (const char c : std::string("abcdef"))
        below += std::string(255, c) + "/";
    const std::string first_name = std::string(251, 'a') + ".pem";
    const std::string second_name = std::string(251, 'b') + ".pem";
    docker_image(tree, 1, {{below + first_name, layer_pem()}, {below + second_name, layer_pem() + pem_of(raw_of(corpus::kRsaCaHex))}});
    // every stamp as long as the position's text lets it be
    tree.change = [](std::uint64_t, std::size_t, yuzu::shared::SecretBytes&, cd::rd::FileStamp& stamp) {
        stamp.dev = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
        stamp.id = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
        stamp.mtime_s = 9'999'999'999;
        stamp.mtime_ns = 999'999'999;
        stamp.ctime_s = 9'999'999'999;
        stamp.ctime_ns = 999'999'999;
    };
    const cd::Source source = scan::container_layer_source(scan::kLayerStores[0], tree.leg());
    std::size_t longest = 0;
    std::size_t objects = 0;
    std::string position;
    for (int guard = 0; guard < 100; ++guard) {
        const cd::Chunk chunk = source.read(position, 1, 1u << 24); // one file a read: the position holds all seven names
        REQUIRE(chunk.ok);
        longest = std::max(longest, chunk.end_position.size());
        for (const cd::Item& item : chunk.items)
            longest = std::max(longest, item.position_before.size());
        objects += chunk.items.size();
        if (chunk.finished)
            break;
        position = chunk.end_position;
    }
    INFO("longest composed position: " << longest);
    CHECK(objects == 3);
    CHECK(longest > 7 * 255); // the control: the seven names are in it
    CHECK(longest <= cd::kMaxPositionBytes);
    // and the slices of a run that ends inside the files seal such positions into their cursors
    std::string cursor;
    int slices = 0;
    do {
        const Paged paged = run_plan(layer_plan(tree), cursor, 24u << 10, 8u << 10);
        REQUIRE(paged.exit_code == 0);
        REQUIRE(paged.trailer.starts_with("discover|ok|"));
        cursor = paged.cursor;
    } while (!cursor.empty() && ++slices < 20);
    CHECK(cursor.empty());
}

TEST_CASE("carried layers: the container stores are one row of their own on macOS and Windows", "[certificates_carried][layers]") {
    const cd::Source source = scan::container_layers_unsupported_source();
    CHECK(source.id == "scan:container_layers");
    CHECK(source.kind == "file");
    const cd::Chunk chunk = source.read("", 256, 1u << 20);
    CHECK_FALSE(chunk.ok);
    CHECK(chunk.failure.state == cd::CoverageState::unsupported);
    CHECK(chunk.failure.reason.view() == "not_supported_here");
    CHECK(cd::known_reason(chunk.failure.reason.view()));
    std::vector<cd::Source> plan;
    plan.push_back(source);
    CHECK(coverage_row_has(rows_of(std::move(plan)), "|scan:container_layers|file|unsupported|not_supported_here|"));
}
