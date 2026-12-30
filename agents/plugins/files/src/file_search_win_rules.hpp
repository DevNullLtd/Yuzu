/**
 * file_search_win_rules.hpp -- every DECISION of the Windows leg, as pure functions. No OS header and no I/O:
 * attribute, tag and error values are spelled here (as fiemap_bits does), so every rule is unit-tested on
 * every OS; file_search_win.cpp only binds the Win32 and NT calls to them and decides nothing.
 *
 * THE PATH MODEL. One canonical '/'-joined LABEL, never handed to the OS: `/C:`, `/C:/Users/x`,
 * `/Volume{guid}/dir` (the drive letter upper-cased, the GUID lower-cased, components exactly as typed). The
 * leading '/' keeps the shared path tests, the volume plan and the walker's join untouched. The leg splits a
 * label, opens the volume root by its GUID path, then every hop parent-handle-relative with no reparse
 * followed.
 *
 * THE LISTING DECIDES FIRST. From the attributes and the reparse tag of a listing record (the same record,
 * no extra call) classify() says what an entry is, and extents_decision() whether it may be opened at all.
 * Nothing marked recall-on-open, recall-on-data-access or offline is ever opened, enumerated or read: that
 * is the invariant that keeps a search from bringing a cloud placeholder back. No open flag is relied on as
 * a recall barrier (FILE_OPEN_NO_RECALL was measured to protect nothing); what protects a file is that its
 * handle carries no data right, and what protects a directory is the listing decision plus the recheck of
 * its attributes on the opened handle before anything is enumerated.
 *
 * CLOUD VIEWS. The Cloud Files documentation says Windows shows the cloud reparse tag and the sparse and
 * offline bits only to a sync engine and to a process whose main image is under %systemroot%, and shows any
 * other process an entry with them cleared; RtlSetThreadPlaceholderCompatibilityMode is its thread-scoped
 * opt-in. The leg sets it on its own worker thread (os_in_worker_environment), never for the process.
 *
 * MEASURED VALUES, all from one Windows 11 build 26200 host and its synthetic cloud sync root (a real
 * provider callback round trip), as the interactive administrator and as SYSTEM. Seen from powershell.exe,
 * an image under %systemroot%: a populated folder is attributes 0x410 with tag 0x9000601A in sync and
 * 0x9000201A not in sync; the sync-root folder is 0x430 with 0x9000701A; a folder that is not populated is
 * 0x401410; an unhydrated file is 0x401620 (pinned variants 0x481620 and 0x501620); a hydrated cloud file is
 * 0x420 with 0x9000601A or 0x9000201A. Seen through this plugin in its default view (no switch) on the
 * same host: a hydrated file is 0x20 with no tag, an unhydrated file 0x400020, a populated folder 0x10, a
 * folder that is not populated 0x400010, and the sync-root folder, listed from its plain parent, 0x430 with
 * 0x9000701A. The recall-on-data-access bit (0x400000) was present in both views. With the switch on, on
 * that same host, this plugin's output was: a hydrated in-sync cloud file read `ok:cloud` with a real extent
 * when the search was rooted at the sync root's parent, at the sync-root folder or at the populated folder;
 * the populated folder was entered and its files listed; and the provider's data-fetch and placeholder-fetch
 * counters did not move in any of four plugin runs (those three roots and the not-populated folder). That
 * run did not capture the attribute and tag values the plugin itself read in the exposed view, so none are
 * claimed. Also measured on that host: an app-execution alias is 0x420 with 0x8000001B; a `compact
 * /exe` file is a plain file (0x20, no tag) whose retrieval pointers read as ONE hole; a sparse hole is an
 * lcn -1 run, a wholly sparse file answers success with one lcn -1 run, and a resident or empty file
 * answers ERROR_HANDLE_EOF; a buffer under 32 bytes answers ERROR_INSUFFICIENT_BUFFER, not
 * ERROR_MORE_DATA. NOT MEASURED, stated where each rule uses it: the switch on any other host or build, a
 * host without the call, a call that fails, EFS (the `encrypted` flag follows the documented attribute),
 * deduplication (detected by its tag), ReFS, a commercial sync client, and a recall-on-open directory.
 */
#pragma once

#include "file_search_extents.hpp"
#include "file_search_legs.hpp" // fsw: the walker vocabulary (DirEntry::Type, RootState, ListError)
#include "file_search_request.hpp"
#include "file_search_rows.hpp"
#include "file_search_volumes.hpp"

#include <file_content_stream.hpp> // StreamEnd, FileStamp
#include <fs_walk.hpp>
#include <fs_walk_win_rules.hpp>

#include <file_search_position.hpp>
#include <ntfs_usn_parsers.hpp> // valid_volume_name
#include <win_drive_letter.hpp> // yuzu::win::is_drive_letter
#include <wire_utf8.hpp>

#include <yuzu/agent/confined_fs_rules.hpp> // Reason, ReparseDirs and the cloud tag family: one definition
#include <yuzu/agent/win_ntfs_enum.hpp>     // NtfsVolume: the facts the source rule reads (no OS header)
#include <yuzu/agent/win_volumes.hpp>      // Volumes: the listing the volume table is built from (no OS header)

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::file_search::win_rules {

namespace cfs = yuzu::agent::confined_fs;

// ---- the values and the rules of the one Windows leg (agents/shared/fs_walk_win_rules.hpp), by name ----

using yuzu::shared::fs_walk::win_rules::kAttrCompressed;
using yuzu::shared::fs_walk::win_rules::kAttrEncrypted;
using yuzu::shared::fs_walk::win_rules::kTagSymlink;
using yuzu::shared::fs_walk::win_rules::kTagMountPoint;
using yuzu::shared::fs_walk::win_rules::kTagLxSymlink;
using yuzu::shared::fs_walk::win_rules::kTagAfUnix;
using yuzu::shared::fs_walk::win_rules::kTagLxFifo;
using yuzu::shared::fs_walk::win_rules::kTagLxChr;
using yuzu::shared::fs_walk::win_rules::kTagLxBlk;
using yuzu::shared::fs_walk::win_rules::kTagWof;
using yuzu::shared::fs_walk::win_rules::kTagDedup;
using yuzu::shared::fs_walk::win_rules::kTagAppExecLink;
using yuzu::shared::fs_walk::win_rules::kErrorInvalidFunction;
using yuzu::shared::fs_walk::win_rules::kErrorNotSupported;
using yuzu::shared::fs_walk::win_rules::kErrorHandleEof;
using yuzu::shared::fs_walk::win_rules::kErrorInvalidParameter;
using yuzu::shared::fs_walk::win_rules::kErrorMoreData;
using yuzu::shared::fs_walk::win_rules::kErrorObjectNotExternallyBacked;
using yuzu::shared::fs_walk::win_rules::split_label;
using yuzu::shared::fs_walk::win_rules::Label;
using yuzu::shared::fs_walk::win_rules::volume_root_path;
using yuzu::shared::fs_walk::win_rules::TagFamily;
using yuzu::shared::fs_walk::win_rules::Listed;
using yuzu::shared::fs_walk::win_rules::has_recall;
using yuzu::shared::fs_walk::win_rules::classify;
using yuzu::shared::fs_walk::win_rules::fs_has_stable_ids;
using yuzu::shared::fs_walk::win_rules::stable_id;
using yuzu::shared::fs_walk::win_rules::root_state_of;
using yuzu::shared::fs_walk::win_rules::list_error_of;



// ---- the root: normaliser and label ----

namespace detail {

[[nodiscard]] constexpr bool is_sep(char c) noexcept {
    return c == '\\' || c == '/';
}

[[nodiscard]] constexpr bool is_hex(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

/// One path component as the OS would see it relative to an open directory: not empty, not "." or "..",
/// no trailing '.' or ' ' (the rule of win_no_reparse_open.hpp), none of `< > : " | ? *` (':' is the
/// alternate-stream syntax and must never reach an NT open) and no byte below 0x20.
[[nodiscard]] constexpr bool valid_windows_component(std::string_view c) noexcept {
    if (c.empty() || c == "." || c == ".." || c.back() == '.' || c.back() == ' ')
        return false;
    for (const char ch : c) {
        const auto u = static_cast<unsigned char>(ch);
        if (u < 0x20 || ch == '<' || ch == '>' || ch == ':' || ch == '"' || ch == '|' || ch == '?' || ch == '*')
            return false;
    }
    return true;
}

/// `<8>-<4>-<4>-<4>-<12>` hex digits.
[[nodiscard]] constexpr bool is_guid_text(std::string_view g) noexcept {
    if (g.size() != 36)
        return false;
    for (std::size_t i = 0; i < g.size(); ++i) {
        const bool dash = i == 8 || i == 13 || i == 18 || i == 23;
        if (dash ? g[i] != '-' : !is_hex(g[i]))
            return false;
    }
    return true;
}

[[nodiscard]] constexpr bool starts_icase(std::string_view s, std::string_view prefix) noexcept {
    return s.size() >= prefix.size() && ascii_ieq(s.substr(0, prefix.size()), prefix);
}

/// `/Volume{<guid>}` with the GUID lower-cased: the label of a volume with no drive letter.
[[nodiscard]] inline std::string guid_label(std::string_view guid) {
    std::string label = "/Volume{";
    for (const char c : guid)
        label += ascii_lower(c);
    label += '}';
    return label;
}

/// The label a slash-spelled root starts with, `/<letter>:` or `/Volume{<guid>}` (the prefix case-insensitive),
/// with `rest` the text after it; false when `raw` begins with neither, or the label is glued to more text.
[[nodiscard]] inline bool slash_label(std::string_view raw, std::string& label, std::string_view& rest) {
    constexpr std::string_view kVolume = "/Volume{";
    if (raw.size() >= 3 && raw[0] == '/' && yuzu::win::is_drive_letter(raw[1]) && raw[2] == ':') {
        label = {'/', static_cast<char>(raw[1] >= 'a' ? raw[1] - 'a' + 'A' : raw[1]), ':'};
        rest = raw.substr(3);
    } else if (starts_icase(raw, kVolume) && raw.size() >= kVolume.size() + 37 && raw[kVolume.size() + 36] == '}' &&
               is_guid_text(raw.substr(kVolume.size(), 36))) {
        label = guid_label(raw.substr(kVolume.size(), 36));
        rest = raw.substr(kVolume.size() + 37);
    } else {
        return false;
    }
    return rest.empty() || is_sep(rest.front());
}

/// The components of `rest`, the text after a root prefix: empty, or a separator followed by components
/// separated by single separators, with ONE trailing separator ignored. A doubled separator, an empty
/// component and every component the OS could misread is root_bad_component.
[[nodiscard]] inline std::expected<std::vector<std::string>, RequestError> components_of(std::string_view rest) {
    std::vector<std::string> out;
    if (rest.empty())
        return out;
    if (!is_sep(rest.front()))
        return std::unexpected(RequestError::root_bad_component);
    rest.remove_prefix(1);
    if (rest.empty())
        return out; // the root alone, with its one separator
    std::vector<std::string> pieces;
    for (;;) {
        std::size_t end = 0;
        while (end < rest.size() && !is_sep(rest[end]))
            ++end;
        pieces.emplace_back(rest.substr(0, end));
        if (end == rest.size())
            break;
        rest.remove_prefix(end + 1);
    }
    if (pieces.back().empty())
        pieces.pop_back(); // one trailing separator; a doubled one leaves an empty piece behind, refused below
    for (auto& p : pieces) {
        if (!valid_windows_component(p))
            return std::unexpected(RequestError::root_bad_component);
        out.push_back(std::move(p));
    }
    return out;
}

} // namespace detail

/// The root a Windows request may carry, as the canonical label, or the reason it may not. Accepted forms:
/// `<letter>:\...` or `<letter>:/...`, `\\?\Volume{<guid>}\...` (the prefix case-insensitive), and the label's
/// own spelling `/<letter>:` or `/Volume{<guid>}`, bare or followed by `/components` and no backslash. A UNC or
/// network root is root_unc; any other `\\?\`, `\\.\` or `\??\` form (including `\\?\C:\` and a malformed
/// volume GUID) is root_device_path; everything else that is not absolute (`C:`, `C:foo`, `\foo`, `/foo`, a
/// relative path) is root_not_absolute. A byte that is not well-formed UTF-8 is root_bad_component: the
/// confinement primitive converts each component to UTF-16 leniently, and a malformed byte would open a
/// directory other than the one the root names, reports and hashes.
[[nodiscard]] inline std::expected<std::string, RequestError> normalise_windows_root(std::string_view raw) {
    using detail::is_sep;
    if (raw.empty())
        return std::unexpected(RequestError::missing_root);
    if (raw.size() > kMaxRootBytes)
        return std::unexpected(RequestError::root_too_long);
    if (raw.find('\0') != std::string_view::npos)
        return std::unexpected(RequestError::root_bad_component);
    if (yuzu::shared::count_invalid_wire_bytes(raw) != 0)
        return std::unexpected(RequestError::root_bad_component);

    std::string label;
    std::string_view rest;
    if (raw.starts_with("\\\\?\\")) {
        const std::string_view after = raw.substr(4);
        if (detail::starts_icase(after, "UNC") && (after.size() == 3 || is_sep(after[3])))
            return std::unexpected(RequestError::root_unc);
        constexpr std::string_view kVolume = "Volume{";
        if (!detail::starts_icase(after, kVolume) || after.size() < kVolume.size() + 37 ||
            after[kVolume.size() + 36] != '}')
            return std::unexpected(RequestError::root_device_path);
        const std::string_view guid = after.substr(kVolume.size(), 36);
        if (!detail::is_guid_text(guid))
            return std::unexpected(RequestError::root_device_path);
        rest = after.substr(kVolume.size() + 37);
        if (!rest.empty() && !is_sep(rest.front()))
            return std::unexpected(RequestError::root_device_path);
        label = detail::guid_label(guid);
    } else if (raw.starts_with("\\??\\") ||
               (raw.size() >= 4 && is_sep(raw[0]) && is_sep(raw[1]) && (raw[2] == '?' || raw[2] == '.') &&
                is_sep(raw[3]))) {
        // `\\.\`, `//?/`, `//./` and the mixed-separator spellings are device paths too, never a UNC root.
        // Only the exact `\\?\Volume{guid}\` spelling above is accepted.
        return std::unexpected(RequestError::root_device_path);
    } else if (raw.size() >= 2 && is_sep(raw[0]) && is_sep(raw[1])) {
        return std::unexpected(RequestError::root_unc); // \\server\share, //server/share
    } else if (raw.size() >= 3 && yuzu::win::is_drive_letter(raw[0]) && raw[1] == ':' && is_sep(raw[2])) {
        label = "/";
        label += static_cast<char>(raw[0] >= 'a' ? raw[0] - 'a' + 'A' : raw[0]);
        label += ':';
        rest = raw.substr(2);
    } else if (detail::slash_label(raw, label, rest)) {
        // The label's own spelling, `/C:/dir` or `/Volume{guid}/dir`: the form every row and cursor carries.
        // One separator only; a backslash anywhere in it is a component the OS would read as a separator.
        if (raw.find('\\') != std::string_view::npos)
            return std::unexpected(RequestError::root_bad_component);
    } else {
        return std::unexpected(RequestError::root_not_absolute);
    }

    auto comps = detail::components_of(rest);
    if (!comps)
        return std::unexpected(comps.error());
    for (const std::string& c : *comps) {
        label += '/';
        label += c;
    }
    if (label.size() > kMaxRootBytes)
        return std::unexpected(RequestError::root_too_long);
    return label;
}

/// The label of a profile directory inside the searched volume: the unit's mount point plus the components
/// of `profile_path` after `volume_mount_root` (both as the system answered them, UTF-8, either separator).
/// nullopt when the mount root is not an ASCII-case-insensitive prefix of the path (a profile path that
/// crosses a junction to another volume is answered with that volume's root: its components would label the
/// wrong directory), when a component is refused, or when there is none (a profile "at the volume root"
/// would read the whole volume as user data). Lexical on purpose: the leg opens nothing by path.
[[nodiscard]] inline std::optional<std::string> profile_root_label(std::string_view unit_mount_point,
                                                                    std::string_view volume_mount_root,
                                                                    std::string_view profile_path) {
    if (!detail::starts_icase(profile_path, volume_mount_root))
        return std::nullopt;
    std::string_view rest_on_volume = profile_path.substr(volume_mount_root.size());
    while (!rest_on_volume.empty() && detail::is_sep(rest_on_volume.front()))
        rest_on_volume.remove_prefix(1);
    std::string rest = "\\" + std::string(rest_on_volume);
    auto comps = detail::components_of(rest);
    if (!comps || comps->empty())
        return std::nullopt;
    std::string label(unit_mount_point);
    for (const std::string& c : *comps) {
        label += '/';
        label += c;
    }
    return label;
}

// ---- what a listed entry is ----

// ---- extents: the decision before any open, and the readings of the two ioctls ----

/// How the digest read of a listed file ends: `changed` when the file that was read whole is not the listed
/// one. File ids are compared only where they are stable and the listing gave one; the volume is not compared
/// (the stamp's serial is 32 bits).
[[nodiscard]] inline yuzu::shared::fs_read::StreamEnd
digest_end(yuzu::shared::fs_read::StreamEnd end, bool stable_ids, std::uint64_t listed_file_id,
           const std::optional<yuzu::shared::fs_read::FileStamp>& stamp) {
    using yuzu::shared::fs_read::StreamEnd;
    if (end == StreamEnd::ok && stable_ids && listed_file_id != 0 && stamp && stamp->id != listed_file_id)
        return StreamEnd::changed;
    return end;
}

/// The extents note of a file that CompactOS or another WOF provider backs: spelled once, read by the
/// decision from a listed tag and by the shell when FSCTL_GET_EXTERNAL_BACKING answers (a CompactOS file
/// lists with no tag at all).
inline constexpr std::string_view kNoteWofBacking = "wof_external_backing";

/// Whether a matched file is opened at all, whether the two ioctls are then asked, and the closed token the
/// extents row carries after its state (empty for an ordinary file).
struct ExtentsDecision {
    bool open{false};
    bool ioctl{false};
    std::string_view note{};
};

/// Decided from the LISTING attributes before any open. Any recall or offline bit: never opened, read as
/// `placeholder` (measured: an unhydrated file is 0x401620, pinned variants 0x481620 and 0x501620). WOF,
/// dedup and app-execution alias: opened for attributes, no ioctl, the note names the family
/// (`wof_external_backing`, `dedup_external_backing`, `app_exec_alias`). A cloud file with no recall bit is
/// fully local: opened, asked for extents, and flagged `cloud`. An ordinary file: opened, asked, no note.
[[nodiscard]] constexpr ExtentsDecision extents_decision(std::uint32_t attributes, TagFamily family) noexcept {
    if (has_recall(attributes))
        return {false, false, "placeholder"};
    switch (family) {
    case TagFamily::wof:
        return {true, false, kNoteWofBacking};
    case TagFamily::dedup:
        return {true, false, "dedup_external_backing"};
    case TagFamily::app_exec:
        return {true, false, "app_exec_alias"};
    case TagFamily::cloud:
        return {true, true, "cloud"};
    case TagFamily::none:
        break;
    }
    return {true, true, {}};
}

/// The decision taken again from the attributes and tag read on the OPENED handle: nullopt when the entry is
/// no longer a plain file-like entry (a link, a directory, an entry the leg cannot search, or any entry
/// whose type changed since it was listed): no ioctl, extents `failed`.
[[nodiscard]] constexpr std::optional<ExtentsDecision> handle_decision(std::uint32_t attributes,
                                                                       std::uint32_t reparse_tag) noexcept {
    const Listed now = classify(attributes, reparse_tag);
    if (now.type != fsw::DirEntry::Type::file || now.gap)
        return std::nullopt;
    return extents_decision(attributes, now.family);
}

/// The facts of a file opened for its attributes: the size and the write time the open read. A time the
/// filesystem keeps no valid value for stays UNKNOWN (absent: the row prints `-`) and is never defaulted: 0
/// is a real time (the epoch) and prints `0`. A template only because this header names no OS type: `Opened`
/// is the shell's confined_fs::OpenFileResult, or anything with a `size` and a `mtime`.
template <typename Opened>
[[nodiscard]] constexpr fsw::MatchFacts opened_facts(const Opened& o) {
    return {true, o.size, o.mtime};
}

/// The reading of FSCTL_GET_EXTERNAL_BACKING's answer, asked on every file whose decision says `ioctl`,
/// BEFORE retrieval pointers (a CompactOS/WOF file lists as a plain file and its retrieval pointers read as
/// one hole, so backing is ruled out before any extent is trusted). 0: backed. ERROR_OBJECT_NOT_EXTERNALLY_BACKED
/// (measured on a plain file) and the three codes that mean "not implemented here" (1, 50, 87): not backed.
/// Any other error: unknown, and the extents read `failed`: an extent list is never reported for a file whose
/// backing could not be ruled out. The answer's bytes are not parsed (either WOF provider reads
/// wof_external_backing). What a FAT-family volume answers is not measured; the live run's FAT control
/// proves an ordinary file there still gets extents.
enum class Backing : std::uint8_t { backed, not_backed, unknown };

[[nodiscard]] constexpr Backing external_backing_of(std::uint32_t win32_error) noexcept {
    if (win32_error == 0)
        return Backing::backed;
    if (win32_error == kErrorObjectNotExternallyBacked || win32_error == kErrorInvalidFunction ||
        win32_error == kErrorNotSupported || win32_error == kErrorInvalidParameter)
        return Backing::not_backed;
    return Backing::unknown;
}

/// One retrieval-pointer run as the call returns it: the VCN where the NEXT run starts, and the LCN of this
/// one (-1 for a hole).
struct Run {
    std::uint64_t next_vcn{0};
    std::int64_t lcn{0};
};

/// How many runs of a retrieval-pointer answer may be read: the count the answer states, held to what lies
/// inside the `bytes` the call returned (after `header` bytes, `run_size` each) and to `cap`. This is the
/// bound on a read of a kernel-filled buffer: a stated count the bytes cannot hold, an answer shorter than
/// its header and a zero run size all read none. The shell binds the sizes of the system's own structure and
/// reads that many runs.
[[nodiscard]] constexpr std::size_t retrieval_runs_to_read(std::size_t bytes, std::size_t header,
                                                           std::size_t run_size, std::uint64_t stated,
                                                           std::size_t cap) noexcept {
    if (bytes < header || run_size == 0)
        return 0;
    const std::size_t fit = (bytes - header) / run_size;
    const std::uint64_t n = stated < fit ? stated : fit;
    return n < cap ? static_cast<std::size_t>(n) : cap;
}

/// What the shell hands over. `win32_error` is GetLastError() verbatim (0 when the call succeeded), `runs`
/// only the runs that lie inside the bytes returned. The mapper owns EVERY status decision; there is no
/// separate more-data or end-of-file flag that could disagree with the code.
struct RetrievalInput {
    std::uint32_t win32_error{0};
    std::uint64_t starting_vcn{0};
    std::span<const Run> runs;
    std::uint64_t cluster_bytes{0};
    std::uint64_t file_size{0};
    std::uint32_t attributes{0};
    std::string_view note{};
};

/// The extents of one file from the answer of FSCTL_GET_RETRIEVAL_POINTERS, mapped onto the existing flag
/// bits only. A cluster size of 0 fails. ERROR_HANDLE_EOF (measured for a resident file, a 0-byte file and an
/// app-exec alias): size 0 is ok with no extents, size > 0 is one resident extent. The three unsupported
/// codes read unsupported. 0 and ERROR_MORE_DATA BOTH map the returned runs (a partial answer is an answer,
/// never a failure): logical = previous vcn * cluster, physical = lcn * cluster, length = (next - previous) *
/// cluster; lcn -1 is unallocated with physical 0 (a wholly sparse file answers success with ONE such run);
/// the compressed attribute marks every extent compressed (a LZNT1 file alternates data runs and lcn -1 runs,
/// which therefore read compressed AND unallocated); the encrypted attribute marks every extent encrypted
/// (the documented attribute, NOT MEASURED on a real EFS file: a unit-level mapping only). A multiplication
/// that overflows 64 bits, a non-increasing vcn, an lcn below -1 or no run at all fails. ERROR_MORE_DATA also
/// sets total = runs + 1 and total_exact false. Any other error fails, ERROR_INSUFFICIENT_BUFFER (122)
/// included: a buffer under 32 bytes answers it, and the shell's buffer size rules that out. ONE call, no
/// paging: the row lists at most kMaxExtents runs and already reads `>=33` for a longer file, and a bounded
/// page loop would still answer a lower bound for the files that need it. `note` is carried on the two
/// answered returns only (end of file, mapped runs): a fully local cloud file reads `ok:cloud`, and a failed
/// or unsupported answer carries none, so no `failed:cloud` or `unsupported:cloud` is ever printed (the
/// README lists exactly the tokens that remain).
[[nodiscard]] inline FileExtents map_retrieval_pointers(const RetrievalInput& in) {
    FileExtents out;
    out.state = ExtentsState::failed;
    if (in.cluster_bytes == 0)
        return out;
    if (in.win32_error == kErrorHandleEof) {
        out.state = ExtentsState::ok;
        out.note = in.note;
        if (in.file_size > 0)
            out.add({0, 0, in.file_size, kResident});
        return out;
    }
    if (in.win32_error == kErrorInvalidFunction || in.win32_error == kErrorNotSupported ||
        in.win32_error == kErrorInvalidParameter) {
        out.state = ExtentsState::unsupported;
        return out;
    }
    if ((in.win32_error != 0 && in.win32_error != kErrorMoreData) || in.runs.empty())
        return out;

    std::uint32_t flags = 0;
    if ((in.attributes & kAttrCompressed) != 0)
        flags |= kCompressed;
    if ((in.attributes & kAttrEncrypted) != 0)
        flags |= kEncrypted;
    constexpr std::uint64_t kMax = ~std::uint64_t{0};
    std::uint64_t vcn = in.starting_vcn;
    FileExtents mapped;
    for (const Run& run : in.runs) {
        if (run.next_vcn <= vcn || vcn > kMax / in.cluster_bytes || run.next_vcn > kMax / in.cluster_bytes)
            return out;
        Extent e;
        e.logical = vcn * in.cluster_bytes;
        e.length = (run.next_vcn - vcn) * in.cluster_bytes;
        e.flags = flags;
        if (run.lcn == -1) {
            e.flags |= kUnallocated;
        } else if (run.lcn < -1 || static_cast<std::uint64_t>(run.lcn) > kMax / in.cluster_bytes) {
            return out;
        } else {
            e.physical = static_cast<std::uint64_t>(run.lcn) * in.cluster_bytes;
        }
        mapped.add(e);
        vcn = run.next_vcn;
    }
    mapped.state = ExtentsState::ok;
    mapped.note = in.note;
    if (in.win32_error == kErrorMoreData) {
        ++mapped.total;
        mapped.total_exact = false;
    }
    return mapped;
}

// ---- identity: ONE policy ----

// ---- volumes ----

inline constexpr std::uint32_t kDriveUnknown = 0;
inline constexpr std::uint32_t kDriveNoRootDir = 1;
inline constexpr std::uint32_t kDriveRemovable = 2;
inline constexpr std::uint32_t kDriveFixed = 3;
inline constexpr std::uint32_t kDriveRemote = 4;
inline constexpr std::uint32_t kDriveCdrom = 5;
inline constexpr std::uint32_t kDriveRamdisk = 6;

/// The `fstype` of a volume's mount entry: the filesystem name for a fixed drive that has a volume GUID and
/// answered, else a drive-type token that is NOT on the allow-list, so the unchanged plan refuses the volume
/// (`remote` reads network_mount through one Os::windows clause).
[[nodiscard]] inline std::string fstype_token(std::uint32_t drive_type, std::string_view fs_name, bool has_volume_guid,
                                              bool info_ok) {
    switch (drive_type) {
    case kDriveFixed:
        if (!has_volume_guid)
            return "not_a_volume"; // a SUBST drive
        return info_ok ? std::string(fs_name) : std::string(kUnreadableVolume);
    case kDriveRemovable:
        return "removable";
    case kDriveCdrom:
        return "cdrom";
    case kDriveRamdisk:
        return "ramdisk";
    case kDriveRemote:
        return std::string(kWindowsRemoteDrive);
    case kDriveNoRootDir:
        return "no_volume";
    default:
        return "unknown";
    }
}

// ---- the source of a unit ----

// STORAGE_BUS_TYPE values refused for the NTFS source: unknown (not answered), and the buses a device is
// plugged and unplugged on, which can report a fixed drive with no seek penalty (a USB solid-state disk does).
inline constexpr std::uint32_t kBusUnknown = 0;
inline constexpr std::uint32_t kBus1394 = 4;
inline constexpr std::uint32_t kBusUsb = 7;
inline constexpr std::uint32_t kBusSd = 12;
inline constexpr std::uint32_t kBusMmc = 13;

/// Whether the volume's NTFS facts are worth asking: a whole-volume search of a fixed drive whose filesystem
/// answered NTFS (`fs_name` is empty when it did not answer), with no depth bound of the request's own
/// (`depth_limited`): the depth gap is the walk's, and a shallow search reads no whole volume's records.
[[nodiscard]] constexpr bool ntfs_source_candidate(std::uint32_t drive_type, std::string_view fs_name,
                                                   bool root_is_volume_root, bool depth_limited) noexcept {
    return !depth_limited && root_is_volume_root && drive_type == kDriveFixed && fs_name == "NTFS";
}

/// The ONE rule that picks a unit's source: kNtfsEnumSource, or empty for the walk. A candidate whose facts
/// read completed with no error (an agent that may not open the volume device answers 5), says NTFS, and
/// names a device with no seek penalty on a bus that is reported and is not on the refused list. Media with a
/// seek penalty, or that do not answer, are walked.
[[nodiscard]] inline std::string_view enum_source_token(std::uint32_t drive_type, std::string_view fs_name,
                                                        bool root_is_volume_root, bool depth_limited,
                                                        const yuzu::agent::win::NtfsVolume& facts) noexcept {
    const bool answered =
        facts.status == yuzu::agent::BoundedStatus::Completed && facts.win_error == 0 && facts.ntfs;
    const bool refused_bus = facts.bus_type == kBusUnknown || facts.bus_type == kBus1394 || facts.bus_type == kBusUsb ||
                             facts.bus_type == kBusSd || facts.bus_type == kBusMmc;
    return ntfs_source_candidate(drive_type, fs_name, root_is_volume_root, depth_limited) && answered &&
                   facts.seek_penalty == yuzu::agent::win::SeekPenalty::none && !refused_bus
               ? kNtfsEnumSource
               : std::string_view{};
}

/// The Windows leg's answer for a match whose path passes a folder the walk would never list (a recall-marked
/// or offline cloud folder): a hop to the match's folder was refused as dataless and nothing was opened for the
/// match. It rides the extents note of the leg's facts and is never printed: the driver drops the match and
/// reports that folder's gap.
inline constexpr std::string_view kNoteDatalessFolder = "dataless_folder";

/// The volume name the NTFS reads take (`Volume{guid}`) from a volume GUID path `\\?\Volume{guid}\`; empty
/// for anything else. The reads open by this name and never by a drive letter, so a letter re-pointed at
/// another volume cannot move them.
[[nodiscard]] inline std::string ntfs_volume_name(std::string_view guid_path) {
    constexpr std::string_view kPrefix = "\\\\?\\";
    if (!guid_path.starts_with(kPrefix) || !guid_path.ends_with('\\'))
        return {};
    const std::string_view name = guid_path.substr(kPrefix.size(), guid_path.size() - kPrefix.size() - 1);
    return name.starts_with("Volume{") && yuzu::shared::ntfs::valid_volume_name(name) ? std::string(name)
                                                                                      : std::string{};
}

// ---- the volumes of an all-volumes search ----

/// What one bounded volume query learns: strings and numbers only, because the closure that fills it outlives its
/// caller when the bound passes. `source` is enum_source_token's answer (empty is the walk).
struct VolumeFacts {
    bool has_guid{false};
    std::string guid_path; // `\\?\Volume{guid}\`
    std::uint32_t drive_type{kDriveUnknown};
    std::string fs_name;
    bool info_ok{false};
    std::uint32_t serial{0};
    std::string source;
};

/// The mount entry of the volume `volume` (`C:` or `Volume{guid}`) that answered `v`: the one place facts become an
/// entry. The plan reads `root` and `dev_minor` as the identity of the volume, and `source` only for its token.
[[nodiscard]] inline yuzu::shared::MountEntry mount_entry_of(const std::string& volume, const VolumeFacts& v) {
    yuzu::shared::MountEntry e;
    e.mount_point = "/" + volume;
    e.root = v.has_guid ? v.guid_path : "-";
    e.fstype = fstype_token(v.drive_type, v.fs_name, v.has_guid, v.info_ok);
    e.source = v.source.empty() ? e.root : v.source;
    e.dev_major = 0;
    e.dev_minor = v.serial;
    return e;
}

/// The entry of a volume that could not be read: nothing is known of it but its label, and its filesystem is the
/// unreadable token, which the plan reports as volume_unreadable.
[[nodiscard]] inline yuzu::shared::MountEntry unreadable_entry_of(const std::string& volume) {
    yuzu::shared::MountEntry e;
    e.mount_point = "/" + volume;
    e.root = "-";
    e.fstype = std::string(kUnreadableVolume);
    e.source = e.root;
    return e;
}

/// The label of a volume the system lists as `name` (`\\?\Volume{guid}\`) with `mount_points` (`C:\`, `D:\dir\`):
/// `C:` for its lowest drive-letter mount, else `Volume{guid}` with the GUID lower-cased. A folder mount is never a
/// label. nullopt for a name that is not a volume GUID path.
[[nodiscard]] inline std::optional<std::string> volume_label(std::string_view name,
                                                             std::span<const std::string> mount_points) {
    std::string guid = ntfs_volume_name(name);
    if (guid.empty())
        return std::nullopt;
    char lowest = 0;
    for (const std::string& mp : mount_points)
        if (mp.size() == 3 && yuzu::win::is_drive_letter(mp[0]) && mp[1] == ':' && mp[2] == '\\') {
            const char letter = static_cast<char>(ascii_lower(mp[0]) - 'a' + 'A');
            if (lowest == 0 || letter < lowest)
                lowest = letter;
        }
    if (lowest != 0)
        return std::string{lowest, ':'};
    for (std::size_t i = std::string_view{"Volume{"}.size(); i < guid.size(); ++i)
        guid[i] = ascii_lower(guid[i]); // the GUID only: the prefix keeps its spelling
    return guid;
}

/// What asking about one volume came to: its facts, a query that is blocked (it timed out, or an earlier attempt's
/// is still in the system), or no query at all (no worker to run it on).
enum class AskStatus { answered, blocked, not_asked };

struct Asked {
    AskStatus status{AskStatus::not_asked};
    VolumeFacts facts;
};

/// Asks about the volume `volume` (a label's volume) and returns inside `allowance`.
using VolumeAsk = std::function<Asked(const std::string& volume, std::chrono::milliseconds allowance)>;
using Clock = std::chrono::steady_clock;

/// The mount table of every volume of the host, from the listing and one bounded query per volume, all inside ONE
/// budget that ends at `until`. nullopt, never a partial table, when: the listing did not complete or was capped;
/// a volume name is malformed or two volumes would share a label; `stop` is set or no time is left before a
/// volume is asked about; or no worker could be asked. Each ask is given min(`per_volume`, the time left), so the
/// bound does not grow with the number of volumes. A volume whose mount points could not be read, whose query
/// blocked, or that answered with no root (a listed GUID that stopped resolving) is an entry of the unreadable
/// token, which the plan reports while the others are searched.
[[nodiscard]] inline std::optional<yuzu::shared::MountTable>
windows_mount_table(const yuzu::agent::win::Volumes& listing, const VolumeAsk& ask, std::chrono::milliseconds per_volume,
                    const std::function<Clock::time_point()>& now, Clock::time_point until,
                    const std::function<bool()>& stop) {
    if (listing.status != yuzu::agent::BoundedStatus::Completed ||
        listing.enum_end != yuzu::agent::win::VolumeEnumEnd::Complete)
        return std::nullopt;
    yuzu::shared::MountTable table;
    std::set<std::string> labels;
    for (const auto& listed : listing.volumes) {
        if (stop())
            return std::nullopt;
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(until - now());
        if (left <= std::chrono::milliseconds{0})
            return std::nullopt;
        const bool readable = !listed.unread && !listed.mounts_error;
        const auto label = volume_label(listed.name, readable ? std::span<const std::string>{listed.mount_points}
                                                              : std::span<const std::string>{});
        if (!label || !labels.insert(*label).second)
            return std::nullopt;
        if (!readable) {
            table.entries.push_back(unreadable_entry_of(*label));
            continue;
        }
        // Asked by the GUID the listing named, never by the label's drive letter: a letter moved between the listing
        // and the query would answer for another volume (or none) and drop this one with no row.
        const Asked asked = ask(ntfs_volume_name(listed.name), (std::min)(per_volume, left));
        switch (asked.status) {
        case AskStatus::answered:
            // A listed GUID that stopped resolving answers with no root: it is an unreadable volume, not a drive
            // type the plan would refuse as not allowed.
            table.entries.push_back(asked.facts.drive_type == kDriveNoRootDir || asked.facts.drive_type == kDriveUnknown
                                        ? unreadable_entry_of(*label)
                                        : mount_entry_of(*label, asked.facts));
            break;
        case AskStatus::blocked:
            // The volume's timeout is its own outcome even when it ends the budget; a volume still to ask finds no
            // time left at the top of the loop and drops the table there.
            table.entries.push_back(unreadable_entry_of(*label));
            break;
        case AskStatus::not_asked:
            return std::nullopt;
        }
    }
    return table;
}

/// The mount table of a named root: the ONE entry of the volume that holds it. nullopt for a malformed label, when
/// `stop` is set before the volume is asked about (no ask is made) or once the ask has returned, and when the ask did
/// not answer. A query in flight runs to its own bound.
[[nodiscard]] inline std::optional<yuzu::shared::MountTable>
named_root_mount_table(std::string_view root, const std::function<Asked(const Label&)>& ask,
                       const std::function<bool()>& stop) {
    const auto label = split_label(root);
    if (!label || stop())
        return std::nullopt;
    const Asked asked = ask(*label);
    if (stop() || asked.status != AskStatus::answered)
        return std::nullopt;
    yuzu::shared::MountTable table;
    table.entries.push_back(mount_entry_of(label->volume, asked.facts));
    return table;
}

} // namespace yuzu::file_search::win_rules
