// certificates_firmware.hpp -- the firmware sources of the certificates `discover` action: the certificates held in
// the UEFI Secure Boot variables (PK, KEK, db, dbx) and in the shim's MOK lists (MokListRT, MokListXRT), as sources
// of kind `firmware`, and the sources that say a leg cannot read them. Pure over an injected reader: the Linux shell
// (certificates_discover_linux.cpp) hands in the bounded agent-core read of a variable, and a test hands in fixture
// bytes, so no unit test opens a firmware path. The framing of a variable's signature lists is the pure extractor
// header agents/shared/cert_efi_siglist.hpp; each certificate it frames is read by the one X.509 decoder like any other.
//
// SOURCES. `firmware:secure_boot` reads PK, KEK, db and dbx in that order, `firmware:mok` reads MokListRT then
// MokListXRT. Each source is a list: it reads its variables whole on every call and positions by
// `<index>@<occurrence id>` (indexed_position, indexed_resume in certificates_discover.hpp), the occurrence id of the
// entry at the index, so a variable that changes between two slices moves the index and not the answer, and the
// same certificate under two owners is two places a resume never mixes up.
//
// WHAT A ROW SAYS. Every certificate is an x509 item. Its place is the variable: `store_id` and `store_or_path` are
// `efi:<variable>` (efi:PK, efi:KEK, efi:db, efi:dbx, efi:MokListRT, efi:MokListXRT), and its discriminator is
// `<owner GUID>#<n>`, where n counts the earlier entries of that variable with the same owner and the same bytes (0 for
// the first), so the same certificate in two variables, under two owners or twice under one owner is as many
// occurrences (the occurrence id hashes the source, the store, the path and the discriminator, and not the properties).
// Its properties `efi.variable` (PK, KEK, db, dbx, MokListRT or MokListXRT) and `efi.owner` (the owner GUID, as text)
// carry the same two values for filters. A hash in a signature list (a dbx is mostly hashes) is counted by the framing
// and gives no row. Nothing here says a certificate is trusted, enrolled or revoked: the variable it came from is the
// fact.
//
// COVERAGE, per variable, never an empty success for a variable that was not read. A call that did not complete is
// `inaccessible` with the cause agent core names for its BoundedStatus (the keychain and store readers map it alike):
// TimedOut and Rejected `deadline_exceeded`, Busy `call_in_progress`, Abandoned `abandoned_call_pending`. A completed
// call is judged by the variable's own status:
//   ok, every list framed, none of another type        read: complete (a hash-only dbx is complete with no rows)
//   ok, a list that does not frame to the end, or a list of a type this build does not read
//                                                       partial, `format_unsupported`; the certificates framed are kept
//   ok, more than kMaxCertsPerSource certificates       partial, `resource_exhausted`; the first kMaxCertsPerSource are kept
//   absent                                              no row and no gap
//   permission_denied                                   inaccessible, `permission_denied`
//   surface_unavailable (efivars is not efivarfs, or /sys/firmware is not sysfs or cannot be examined)
//                                                       inaccessible, `not_readable`
//   failed                                              inaccessible, `read_failed`
//   too_large (over the read's cap)                     partial, `walk_budget`; no row of that variable
//   unsupported (a read this OS does not have)          unsupported, `not_supported_here`
// PER SOURCE. Every variable ok or absent is complete, and every variable absent is complete with the reason `absent`.
// When NO variable of the source was ok or absent, the source does not answer (`chunk.ok` false) with the first
// variable's state and reason. Otherwise each variable that was not read is a gap with its state and reason, which makes
// the source partial, and the certificates of the variables that were read are still delivered. The first gap a source
// meets is the state its coverage row shows (the driver's rule); the others still count.
//
// NOT READ. The TPM endorsement certificate is unsupported on every OS (tpm_source). macOS and Windows have no
// firmware variable read: unsupported_firmware_sources says so for the two sources by name.
#pragma once

#include "certificates_discover.hpp"

#include <cert_efi_siglist.hpp>
#include <cert_object.hpp>

#include <yuzu/agent/efi_variable_read.hpp> // the types only: this header never calls the read

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::certificates_firmware {

namespace sc = ::yuzu::shared::cert;
namespace cd = ::yuzu::certificates_discover;
namespace ya = ::yuzu::agent;

/// The reader of one variable: agent core's bounded read in the Linux shell, a fake handing in fixture bytes in a test.
using EfiReadFn = std::function<ya::EfiVariableRead(ya::EfiVar)>;

namespace detail {

/// The variable's own name, as `efi.variable` and the occurrence's store show it.
[[nodiscard]] constexpr std::string_view variable_name(ya::EfiVar var) noexcept {
    switch (var) {
    case ya::EfiVar::pk: return "PK";
    case ya::EfiVar::kek: return "KEK";
    case ya::EfiVar::db: return "db";
    case ya::EfiVar::dbx: return "dbx";
    case ya::EfiVar::mok_list: return "MokListRT";
    case ya::EfiVar::mok_list_x: return "MokListXRT";
    }
    return {};
}

inline sc::Prop text_prop(const char* key, std::string value) {
    const std::size_t n = value.size();
    return {key, sc::FieldType::text, std::move(value), n, false};
}

/// One variable's certificates, as items without a position, and its gaps.
struct VariableResult {
    std::vector<cd::Item> items;
    std::vector<cd::SourceStatus> gaps;
    bool answered = false; ///< the variable was read (ok) or is not there (absent): the source has an answer for it
    bool absent = false;
};

[[nodiscard]] inline VariableResult read_variable(const EfiReadFn& read, ya::EfiVar var, const std::string& source_id,
                                                  const sc::Budget::StopFn& stop) {
    VariableResult out;
    const ya::EfiVariableRead got = read(var);
    // One switch over each enum and no default: a status added to either fails the compile, never reads as empty.
    switch (got.status) {
    case ya::BoundedStatus::Completed:
        break;
    case ya::BoundedStatus::TimedOut:
    case ya::BoundedStatus::Rejected:
    case ya::BoundedStatus::Busy:
    case ya::BoundedStatus::Abandoned:
        out.gaps.push_back({cd::CoverageState::inaccessible, cd::reason_of(ya::bounded_cause(got.status))});
        return out;
    }
    switch (got.variable) {
    case ya::EfiVariableStatus::absent:
        out.answered = out.absent = true;
        break;
    case ya::EfiVariableStatus::permission_denied:
        out.gaps.push_back({cd::CoverageState::inaccessible, "permission_denied"});
        break;
    case ya::EfiVariableStatus::surface_unavailable:
        out.gaps.push_back({cd::CoverageState::inaccessible, "not_readable"});
        break;
    case ya::EfiVariableStatus::failed:
        out.gaps.push_back({cd::CoverageState::inaccessible, "read_failed"});
        break;
    case ya::EfiVariableStatus::too_large:
        out.gaps.push_back({cd::CoverageState::partial, "walk_budget"});
        break;
    case ya::EfiVariableStatus::unsupported:
        out.gaps.push_back({cd::CoverageState::unsupported, "not_supported_here"});
        break;
    case ya::EfiVariableStatus::ok: {
        out.answered = true;
        sc::Budget budget = sc::production_budget({}, stop); // one for the variable, carrying the action's stop
        const sc::efi::SigLists lists = sc::efi::parse_signature_lists(got.data, budget);
        if (!lists.ok || lists.unknown_lists != 0)
            out.gaps.push_back({cd::CoverageState::partial, "format_unsupported"});
        if (lists.capped) // the walk stopped with input unread: never taken for the whole variable
            out.gaps.push_back({cd::CoverageState::partial, cd::reason_of(sc::budget_reason(budget.stopped()))});
        const std::string name{variable_name(var)};
        const std::string store = "efi:" + name;
        std::map<std::string, std::size_t> met; // owner + object id (fixed widths) -> entries of this variable already met
        for (const sc::efi::SigEntry& e : lists.x509) {
            cd::Item item;
            item.bytes.assign(e.der); // a copy: the entry is a view into `got.data`
            item.id = sc::object_id(e.der);
            item.der_len = item.bytes.size();
            item.over_object_bound = item.bytes.size() > sc::kMaxObjectBytes;
            if (item.over_object_bound)
                item.bytes.clear();
            item.occ.source_kind = "firmware";
            item.occ.source_id = source_id;
            item.occ.store_id = store;
            item.occ.store_or_path = store;
            item.occ.ordinal = out.items.size();
            item.occ.discriminator = e.owner + "#" + std::to_string(met[e.owner + item.id]++); // a repeat under one owner is a second place
            item.occ.props.push_back(text_prop("efi.variable", name));
            item.occ.props.push_back(text_prop("efi.owner", e.owner));
            out.items.push_back(std::move(item));
        }
        break;
    }
    }
    return out;
}

[[nodiscard]] inline cd::Source unsupported_source(std::string id) {
    cd::Source s;
    s.id = std::move(id);
    s.kind = "firmware";
    s.read = [](const std::string&, std::size_t, std::size_t) {
        cd::Chunk c;
        c.ok = false;
        c.failure = {cd::CoverageState::unsupported, "not_supported_here"};
        return c;
    };
    return s;
}

} // namespace detail

/// One firmware source over `vars`, read in order. `read` is the injected reader of one variable; the source holds a
/// copy of it. One call reads every variable and delivers every certificate from the resume index on in one chunk. `stop`
/// is the action's stop: each variable's budget asks it, so a stop that fires inside a variable leaves the lists read
/// before it in the chunk and names the cut as `partial` with `deadline_exceeded`.
[[nodiscard]] inline cd::Source firmware_source(std::string id, std::vector<ya::EfiVar> vars, EfiReadFn read,
                                                sc::Budget::StopFn stop = {}) {
    cd::Source s;
    s.id = id;
    s.kind = "firmware";
    s.read = [id = std::move(id), vars = std::move(vars), read = std::move(read), stop = std::move(stop)](
                 const std::string& position, std::size_t, std::size_t) {
        cd::Chunk chunk;
        std::vector<cd::Item> items;
        std::vector<std::string> ids;
        bool all_absent = true;
        bool answered = false;
        for (const ya::EfiVar var : vars) {
            detail::VariableResult v = detail::read_variable(read, var, id, stop);
            all_absent = all_absent && v.absent;
            answered = answered || v.answered;
            for (cd::SourceStatus& g : v.gaps)
                cd::detail::push_unique(chunk.gaps, std::move(g));
            for (cd::Item& item : v.items) {
                ids.push_back(sc::occ_id(item.id, item.occ));
                items.push_back(std::move(item));
            }
        }
        if (!answered && !chunk.gaps.empty()) { // no variable was read or absent: the source has no answer, and says why
            chunk.ok = false;
            chunk.failure = std::move(chunk.gaps.front()); // the first variable's state and reason
            chunk.gaps.clear();
            return chunk;
        }
        if (all_absent) // no firmware variable at all: the source is complete, and says why it is empty
            chunk.complete_reason = "absent";
        // the position names an index and the occurrence there: a list that shifted between two slices is found by occurrence id
        for (std::size_t index = cd::indexed_resume(position, ids); index < items.size(); ++index) {
            items[index].position_before = cd::indexed_position(index, ids[index]);
            chunk.items.push_back(std::move(items[index]));
        }
        return chunk;
    };
    return s;
}

/// The two sources of a leg that reads firmware variables (Linux).
[[nodiscard]] inline std::vector<cd::Source> firmware_sources(EfiReadFn read, sc::Budget::StopFn stop = {}) {
    std::vector<cd::Source> out;
    out.push_back(firmware_source("firmware:secure_boot", {ya::EfiVar::pk, ya::EfiVar::kek, ya::EfiVar::db, ya::EfiVar::dbx}, read, stop));
    out.push_back(firmware_source("firmware:mok", {ya::EfiVar::mok_list, ya::EfiVar::mok_list_x}, std::move(read), std::move(stop)));
    return out;
}

/// The same two sources for a leg with no firmware variable read (macOS, Windows): each says so.
[[nodiscard]] inline std::vector<cd::Source> unsupported_firmware_sources() {
    std::vector<cd::Source> out;
    out.push_back(detail::unsupported_source("firmware:secure_boot"));
    out.push_back(detail::unsupported_source("firmware:mok"));
    return out;
}

/// The TPM endorsement certificate: not read on any OS.
[[nodiscard]] inline cd::Source tpm_source() {
    return detail::unsupported_source("firmware:tpm_ek");
}

} // namespace yuzu::certificates_firmware
