// certificates_keystore_nss.hpp -- the NSS `cert9.db` reader of the certificates `scan` action (ADR-3010): the
// certificates of a Firefox, Thunderbird or shared NSS profile database, with the trust flags NSS keeps beside them.
//
// SQLITE NEVER OPENS A PATH. The file's bytes come through the bounded content reader like every other candidate and
// are handed to SQLite as an in-memory image (sqlite3_deserialize, read-only, not copied), so no journal, WAL or
// shm file is created or touched beside the profile, and the file cannot change under the reader once its bytes are
// in hand. The one thing that image cannot hold is a write-ahead log that has not been checkpointed into the file: a
// database whose header says WAL mode is reported `partial|format_unsupported` (`wal_mode`), and SQLite may refuse to
// read such an image at all: then nothing is read and that is the whole answer.
//
// UNTRUSTED DATABASE POSTURE (the one pkgdb_read.hpp uses for a foreign SQLite file): defensive mode, no trusted
// schema, no views and no triggers, a length limit on every value, `cell_size_check`, and a progress handler that
// stops a statement when the action's read budget halts (its stop or its deadline) or the read's own time budget is
// spent. The handler cannot throw (a C callback): a stop that throws counts as a stop. The budget is also asked
// between two rows, since a small table never reaches the handler's step interval. `nssPublic` must be a plain table in the
// image's own schema, never a view or a virtual table: the data query is prepared with SQLITE_PREPARE_NO_VTAB, so no
// virtual-table module is ever connected.
//
// WHAT IS READ. The certificate rows (CKA_CLASS CKO_CERTIFICATE: the DER in `a11`, the nickname in `a3`) and the
// trust rows (`a62c` server, `a62d` client, `a62e` code signing, `a62f` e-mail), joined by issuer and serial. Key
// rows are never selected, and the key database (`key4.db`) is not a candidate. The trust value mapping is the one
// `certutil -M` produced on NSS 3.134: 1 trusted peer, 2 trusted CA, 3 valid peer, 4 none; it is rendered as
// certutil's `SSL,email,object-signing` flags (C, P, p, and T for a trusted client CA). The `c` (valid CA) and
// `u` (user) flags are not carried by these columns and are never invented.
//
// BOUNDS. Each certificate is one object of the read budget (cert_budget.hpp: the one cap on certificates, and its
// octets), and as many trust rows as that cap are kept: one more of either ends the read `over_cap`.
// What the read retains (every DER, nickname and identity column it copies) is charged against a budget of the
// image's own size BEFORE each copy, because no legitimate database holds more than its own bytes: a table whose
// values are computed (a generated column, a function) cannot make the agent hold more, and the read ends `over_cap`
// when the budget is spent. A value over the length limit makes SQLite fail the statement, which ends
// the whole read `unreadable`. The class and the four trust columns are not copied: each is four bytes read from
// SQLite's own buffer after its size is tested.
//
// THE DATA QUERY HAS NO ORDER BY, ON PURPOSE (kNssDataQuery). On an image with no index on `id`, SQLite plans a
// temporary sorter for `ORDER BY id` (and for `ORDER BY rowid` when a column is named rowid): it materialises every
// row, and may spill to a temporary file, before the retained-byte budget can charge a single one. With no ORDER BY
// no sorter can be planned on any schema, so the rows are read in table order and the budget holds. Nothing needs
// `id` order: a trust row joins by issuer and serial, and a certificate's per-row index is its place in the table,
// which one SQLite build keeps for one image.
#pragma once

#include <cert_budget.hpp>

#include <sqlite3.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace yuzu::certificates_keystore {

/// One certificate of a cert9 database.
struct NssCert {
    std::string der;
    std::string nickname;
    /// `ssl,email,objsign` flags; empty when NSS records no trust row for the certificate; kNssTrustUnread when the
    /// read ended before the end of the table and no row for it was read.
    std::string trust;
};

inline constexpr std::string_view kNssTrustUnread = "unread";

enum class NssEnd {
    complete,
    unreadable,  ///< SQLite refused a page, a row or the schema
    stopped,     ///< the budget's stop or deadline, or the read's own time budget, ended the read
    over_cap,    ///< the cap on certificates or on trust rows, or the retained-byte charge
};

struct NssRead {
    std::vector<NssCert> certs;
    NssEnd end = NssEnd::complete;
    bool wal_mode = false; ///< the header says WAL mode: pages still in the log are not in the image, so the read is partial
};

inline constexpr std::string_view kSqliteMagic("SQLite format 3\0", 16);
inline constexpr std::chrono::seconds kNssReadBudget{5};
inline constexpr int kNssProgressSteps = 100;
inline constexpr int kNssValueLimit = 4 * 1024 * 1024 + 1024; // one value: a certificate is at most 4 MiB

/// Certificates (class 1) and trust records (class 0x0b) only: a key row is never selected. No ORDER BY (see the
/// banner): a test pins that its plan holds no temporary sorter.
inline constexpr std::string_view kNssDataQuery =
    "SELECT a0, a3, a11, a81, a82, a62c, a62d, a62e, a62f FROM nssPublic "
    "WHERE a0 = x'00000001' OR a0 = x'0000000b'";

namespace nss_detail {

struct DbCloser {
    void operator()(sqlite3* d) const noexcept { sqlite3_close_v2(d); }
};
struct StmtFinalizer {
    void operator()(sqlite3_stmt* s) const noexcept { sqlite3_finalize(s); }
};

/// When the read must end: the action's read budget halted, or the read's own time budget is spent.
struct Cutoff {
    ::yuzu::shared::cert::Budget* budget = nullptr;
    std::chrono::steady_clock::time_point deadline;

    /// True when the read must end. Never throws: a stop that does is a stop.
    [[nodiscard]] bool expired() const noexcept {
        try {
            return std::chrono::steady_clock::now() >= deadline || (budget != nullptr && budget->halted());
        } catch (...) {
            return true;
        }
    }
};

/// A column's bytes, charged against `left` BEFORE the copy: nullopt, and nothing copied, when the value is larger
/// than what the retained-byte budget has left.
[[nodiscard]] inline std::optional<std::string> charged_blob_of(sqlite3_stmt* s, int col, std::size_t& left) {
    const void* p = sqlite3_column_blob(s, col);
    const std::size_t n = static_cast<std::size_t>(std::max(sqlite3_column_bytes(s, col), 0));
    if (n > left)
        return std::nullopt;
    left -= n;
    return p != nullptr && n > 0 ? std::string(static_cast<const char*>(p), n) : std::string{};
}

/// A column of exactly four bytes as a big-endian integer, read from SQLite's own buffer (no copy); 0 for any
/// other size.
[[nodiscard]] inline std::uint32_t be32(sqlite3_stmt* s, int col) noexcept {
    const auto* p = static_cast<const unsigned char*>(sqlite3_column_blob(s, col));
    if (p == nullptr || sqlite3_column_bytes(s, col) != 4)
        return 0;
    return (std::uint32_t{p[0]} << 24) | (std::uint32_t{p[1]} << 16) | (std::uint32_t{p[2]} << 8) | std::uint32_t{p[3]};
}

/// A trust value as certutil's letter: 2 trusted CA, 1 trusted peer, 3 valid peer, anything else none.
[[nodiscard]] inline std::string_view letter(std::uint32_t v) noexcept {
    return v == 2 ? "C" : v == 1 ? "P" : v == 3 ? "p" : "";
}

/// The flags `ssl,email,objsign` of one trust row's four columns; a trusted client CA adds `T` to the first field.
[[nodiscard]] inline std::string trust_flags(std::uint32_t server, std::uint32_t client, std::uint32_t code,
                                             std::uint32_t email) {
    std::string out(letter(server));
    if (client == 2)
        out += 'T';
    out += ',';
    out += letter(email);
    out += ',';
    out += letter(code);
    return out;
}

/// The untrusted-image posture of a cert9 connection, set before any statement is prepared: the value length limit,
/// defensive mode, an untrusted schema, no views or triggers, a size-checked cell read and the cutoff's progress handler.
/// False when a setting is refused: the image is then never queried.
[[nodiscard]] inline bool harden(sqlite3* db, Cutoff& cutoff) {
    sqlite3_limit(db, SQLITE_LIMIT_LENGTH, kNssValueLimit);
    if (sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, nullptr) != SQLITE_OK ||
        sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, nullptr) != SQLITE_OK ||
        sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_VIEW, 0, nullptr) != SQLITE_OK ||
        sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_TRIGGER, 0, nullptr) != SQLITE_OK ||
        sqlite3_exec(db, "PRAGMA cell_size_check=ON", nullptr, nullptr, nullptr) != SQLITE_OK)
        return false;
    sqlite3_progress_handler(
        db, kNssProgressSteps, +[](void* p) noexcept -> int { return static_cast<const Cutoff*>(p)->expired() ? 1 : 0; },
        &cutoff);
    return true;
}

} // namespace nss_detail

/// The certificates of a cert9 database image, or nullopt when `bytes` does not open as a SQLite database at all.
/// A halt of `budget`, or the end of the read's own time budget `own`, ends the read between two rows or inside a
/// statement: only the halt leaves `budget` not ok.
[[nodiscard]] inline std::optional<NssRead> read_cert9(std::string_view bytes, ::yuzu::shared::cert::Budget& budget,
                                                       std::chrono::steady_clock::duration own = kNssReadBudget) {
    if (bytes.size() < 100 || bytes.substr(0, kSqliteMagic.size()) != kSqliteMagic ||
        bytes.size() > static_cast<std::size_t>(INT64_MAX))
        return std::nullopt;
    NssRead out;
    out.wal_mode = static_cast<unsigned char>(bytes[18]) == 2 && static_cast<unsigned char>(bytes[19]) == 2;

    // declared before the connection so the handler's context outlives it
    nss_detail::Cutoff cutoff{&budget, std::chrono::steady_clock::now() + own};
    sqlite3* raw = nullptr;
    const int open_rc =
        sqlite3_open_v2(":memory:", &raw, SQLITE_OPEN_READWRITE | SQLITE_OPEN_MEMORY | SQLITE_OPEN_NOMUTEX, nullptr);
    // owned from the call on: sqlite3_open_v2 hands back a handle to close even when it fails
    const std::unique_ptr<sqlite3, nss_detail::DbCloser> db(raw);
    if (open_rc != SQLITE_OK)
        return std::nullopt;
    // The image is read-only and not copied: `bytes` outlives the connection, which closes first.
    if (sqlite3_deserialize(db.get(), "main", reinterpret_cast<unsigned char*>(const_cast<char*>(bytes.data())),
                            static_cast<sqlite3_int64>(bytes.size()), static_cast<sqlite3_int64>(bytes.size()),
                            SQLITE_DESERIALIZE_READONLY) != SQLITE_OK)
        return std::nullopt;
    const auto fail = [&](NssEnd why) {
        if (out.end == NssEnd::complete)
            out.end = why;
    };
    if (!nss_detail::harden(db.get(), cutoff)) {
        out.end = NssEnd::unreadable;
        return out;
    }

    // nssPublic is a table of the image's own schema, never a view or a virtual table (the data query below is
    // prepared with virtual tables refused)
    sqlite3_stmt* raw_check = nullptr;
    const bool prepared =
        sqlite3_prepare_v2(db.get(), "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'nssPublic'", -1,
                           &raw_check, nullptr) == SQLITE_OK;
    const std::unique_ptr<sqlite3_stmt, nss_detail::StmtFinalizer> check(raw_check);
    if (!prepared || sqlite3_step(check.get()) != SQLITE_ROW) {
        out.end = NssEnd::unreadable; // not an NSS certificate database
        return out;
    }

    sqlite3_stmt* raw_stmt = nullptr;
    const int prepare_rc = sqlite3_prepare_v3(db.get(), kNssDataQuery.data(), static_cast<int>(kNssDataQuery.size()),
                                              SQLITE_PREPARE_NO_VTAB, &raw_stmt, nullptr);
    const std::unique_ptr<sqlite3_stmt, nss_detail::StmtFinalizer> stmt(raw_stmt); // owned from the call on
    if (prepare_rc != SQLITE_OK) {
        out.end = NssEnd::unreadable; // not an NSS certificate database, or one SQLite will not plan
        return out;
    }
    std::vector<std::pair<std::string, std::size_t>> keys; // issuer+serial of each certificate, by index in out.certs
    std::unordered_map<std::string, std::string> trust;    // issuer+serial -> flags
    std::size_t retained_left = bytes.size(); // charged before every copy: no honest image holds more than its own size
    for (;;) {
        if (cutoff.expired()) {
            fail(NssEnd::stopped);
            break;
        }
        const int rc = sqlite3_step(stmt.get());
        if (rc == SQLITE_DONE)
            break;
        if (rc != SQLITE_ROW) {
            fail((rc & 0xFF) == SQLITE_INTERRUPT ? NssEnd::stopped : NssEnd::unreadable);
            break;
        }
        const std::uint32_t klass = nss_detail::be32(stmt.get(), 0);
        const auto issuer = nss_detail::charged_blob_of(stmt.get(), 3, retained_left);
        const auto serial = nss_detail::charged_blob_of(stmt.get(), 4, retained_left);
        if (!issuer || !serial) {
            fail(NssEnd::over_cap);
            break;
        }
        // length-prefixed: no two (issuer, serial) pairs share a key
        const std::string identity = std::to_string(issuer->size()) + ':' + *issuer + *serial;
        if (klass == 1) {
            auto nickname = nss_detail::charged_blob_of(stmt.get(), 1, retained_left);
            auto der = nss_detail::charged_blob_of(stmt.get(), 2, retained_left);
            if (!nickname || !der) {
                fail(NssEnd::over_cap);
                break;
            }
            if (der->empty())
                continue; // a certificate row with no value is not a certificate
            if (!budget.admit_object(der->size())) { // the cap, or a stop the budget already holds
                const auto why = budget.stopped();
                fail(why == ::yuzu::shared::cert::BudgetStop::stop || why == ::yuzu::shared::cert::BudgetStop::deadline
                         ? NssEnd::stopped
                         : NssEnd::over_cap);
                break;
            }
            keys.emplace_back(identity, out.certs.size());
            out.certs.push_back({std::move(*der), std::move(*nickname), {}});
        } else if (klass == 0x0b) {
            if (trust.size() >= budget.limits().objects) { // a trust row dropped silently could hide a distrust record
                fail(NssEnd::over_cap);
                break;
            }
            const auto col = [&](int i) { return nss_detail::be32(stmt.get(), i); };
            trust.emplace(identity, nss_detail::trust_flags(col(5), col(6), col(7), col(8)));
        }
    }
    for (const auto& [identity, index] : keys) {
        if (const auto it = trust.find(identity); it != trust.end())
            out.certs[index].trust = it->second;
        else if (out.end != NssEnd::complete) // the row may be one the cut left unread, a distrust record included
            out.certs[index].trust = kNssTrustUnread;
    }
    return out;
}

} // namespace yuzu::certificates_keystore
