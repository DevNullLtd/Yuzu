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
 */

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include "certificates_discover.hpp"
#include "certificates_ssh_openpgp.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cd = yuzu::certificates_discover;
namespace sc = yuzu::shared::cert;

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
};

constexpr std::size_t kHeaderZone = 0x200; // a PE's headers end well before this

/// A PE32+ image with no sections: headers, `code_bytes` of code, then a certificate table holding one PKCS#7 entry
/// (`cms`). With no `cms` the table is absent (an unsigned image).
Image build_pe(const Bytes& cms, std::size_t code_bytes) {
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
    if (!cms.empty()) {
        put(table, 8 + cms.size(), 4, false);
        put(table, 0x0200, 2, false); // WIN_CERT_REVISION_2_0
        put(table, 2, 2, false);      // WIN_CERT_TYPE_PKCS_SIGNED_DATA
        table += cms;
        while (table.size() % 8 != 0)
            table.push_back('\0');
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
    std::function<void(std::uint64_t offset, std::size_t before, std::string& bytes, cd::rd::FileStamp& stamp)> change;
    /// Called before a chunk is served: a status to answer in place of the bytes (a file gone, a refusal).
    std::function<std::optional<cd::rd::ReadStatus>(std::uint64_t offset, std::size_t before)> fail;
    /// Added to the leg's clock: a test moves time on by setting it, so no case sleeps or reads a real deadline.
    std::chrono::steady_clock::duration skew{};

    [[nodiscard]] std::size_t reads_at(std::uint64_t offset) const {
        const auto it = per_offset.find(offset);
        return it == per_offset.end() ? 0 : it->second;
    }

    [[nodiscard]] std::size_t reads_of(const std::string& path) const {
        const auto it = per_path.find(path);
        return it == per_path.end() ? 0 : it->second;
    }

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
                    e.type = links.contains(path) ? cd::fsw::DirEntry::Type::link : cd::fsw::DirEntry::Type::file;
                }
                r.entries.push_back(std::move(e));
            }
            return r;
        };
        l.root_state = [this](const std::string& dir) { // a directory is there when a file lies below it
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
            c.bytes = whole.substr(at, n);
            c.eof = n < max_bytes; // a short read: fewer bytes than asked
            c.stamp.size = whole.size();
            c.stamp.mtime_s = 1;
            ++per_path[path];
            if (change)
                change(offset, before, c.bytes, c.stamp);
            reads.push_back({offset, c.bytes.size()});
            return c;
        };
        l.now = [this] { return std::chrono::steady_clock::now() + skew; };
        l.fs.now = l.now;
        return l;
    }
};


/// The parser of a signature blob in these cases: one object, the blob's own bytes. What a real signature holds (the
/// certificates and their roles) is the case of the next commit; here only the reads are under test.
cd::SignatureParser blob_parser() {
    return [](const std::string&, cd::BinaryFormat, std::string& blob) {
        cd::ParsedFile out;
        cd::FileObject o;
        o.der.assign(blob.begin(), blob.end());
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
    r.parse = [](const std::string&, std::string&) { return cd::ParsedFile{}; };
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
    return std::ranges::any_of(w.gaps, [&](const cd::SourceStatus& g) { return g.state == state && g.reason == reason; });
}

bool has_gap(const std::vector<cd::SourceStatus>& gaps, std::string_view state, std::string_view reason) {
    return std::ranges::any_of(gaps, [&](const cd::SourceStatus& g) { return g.state == state && g.reason == reason; });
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

/// A full discover-style slice over one reader, as the action writes it: the rows and the trailer.
std::vector<std::string> slice_rows(const cd::ReadFn& read) {
    const cd::Request req = cd::parse_request([](std::string_view) { return std::string{}; }, cd::kScanSourceKinds);
    cd::SliceEnv env;
    env.request = &req;
    env.make_plan = [&read] { return std::vector<cd::Source>{cd::Source{"test:/r", "file", read}}; };
    env.key.fill(0x42);
    env.slice_bytes = sc::kSliceBytes;
    env.tail_reserve = sc::kTailReserve;
    env.decode = yuzu::certificates_ssh_openpgp::decode_object;
    std::vector<std::string> rows;
    (void)cd::run_slice(env, [&](std::string_view row) { rows.emplace_back(row); });
    return rows;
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
        tree.change = [&](std::uint64_t offset, std::size_t before, std::string& bytes, cd::rd::FileStamp&) {
            if (offset == img.blob_off && before == 1)
                bytes[bytes.size() / 2] ^= 0x01;
        };
        const Walked w = walk_root(tree);
        CHECK(w.items.empty()); // nothing of a file that did not read through is delivered
        CHECK(has_gap(w, "partial", "store_changed_during_read"));
        CHECK(tree.reads_at(img.blob_off) == 2);
    }
    SECTION("the file's stamp moved after the sniff") {
        tree.change = [&](std::uint64_t offset, std::size_t, std::string&, cd::rd::FileStamp& stamp) {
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
    tree.change = [&](std::uint64_t offset, std::size_t before, std::string& bytes, cd::rd::FileStamp&) {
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
