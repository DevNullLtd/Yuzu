// certificates_firmware.hpp -- the firmware sources of the certificates `discover` action: the certificates held in
// the UEFI Secure Boot variables (PK, KEK, db, dbx) and in the shim's MOK lists (MokListRT, MokListXRT), as sources
// of kind `firmware`, and the sources that say a leg cannot read them. Pure over an injected reader: the Linux shell
// (certificates_discover_linux.cpp) hands in the bounded agent-core read of a variable, and a test hands in fixture
// bytes, so no unit test opens a firmware path. The framing of a variable's signature lists is the pure extractor
// header agents/shared/cert_efi_siglist.hpp; each certificate it frames is read by the one X.509 decoder like any other.
//
// SOURCES. `firmware:secure_boot` reads PK, KEK, db and dbx in that order, `firmware:mok` reads MokListRT then
// MokListXRT. Each source is a list: it reads its variables whole on every call and positions by
// `<index>@<object id>` (indexed_position, indexed_resume in certificates_discover.hpp), so a variable that changes
// between two slices moves the index and not the answer.
//
// WHAT A ROW SAYS. Every certificate is an x509 item. Its occurrence is the variable (`store_id`), and its
// properties are `efi.variable` (PK, KEK, db, dbx, MokListRT or MokListXRT) and `efi.owner` (the owner GUID of its
// signature entry, as text). A hash in a signature list (a dbx is mostly hashes) is counted by the framing and
// gives no row. Nothing here says a certificate is trusted, enrolled or revoked: the variable it came from is the fact.
//
// COVERAGE, per variable, never an empty success for a variable that was not read:
//   every variable absent                               complete, reason `absent`, no rows
//   read, every list framed, no list of another type    complete (a hash-only dbx is complete with no rows)
//   read, a list that does not frame to the end, or a list of a type this build does not read
//                                                       partial, `format_unsupported`; the certificates framed are kept
//   read, more than kMaxSigListCerts certificates       partial, `walk_budget`; the first kMaxSigListCerts are kept
//   too_large (over the read's cap)                     partial, `format_unsupported`; no row of that variable
//   permission_denied                                   inaccessible, `permission_denied`
//   timed_out (no answer inside the read's deadline)    partial, `deadline_exceeded`
//   not_efivarfs (a surface that is not efivarfs)       inaccessible, `not_readable`
//   io_error                                            partial, `read_failed`
//   unsupported (a read this OS does not have)          unsupported, `not_supported_here`
// The first gap a source meets is the state its coverage row shows (the driver's rule); the others still count.
//
// NOT READ. The TPM endorsement certificate is unsupported on every OS (tpm_source). macOS and Windows have no
// firmware variable read: unsupported_firmware_sources says so for the two sources by name.
#pragma once

#include "certificates_discover.hpp"

#include <cert_efi_siglist.hpp>
#include <cert_object.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::certificates_firmware {

namespace sc = ::yuzu::shared::cert;
namespace cd = ::yuzu::certificates_discover;

// The framing's certificate cap (agents/shared cannot name the plugin's constant) and the cap of one container are one
// number: a change to one that is not made to the other must fail the build, not drift.
static_assert(sc::efi::kMaxSigListCerts == cd::kMaxCertsPerContainer, "a signature list and a container are bounded alike");

/// The variables a source reads. The plugin's own copy of the agent-core read's set (efi_variable_read.hpp), so this
/// header and its tests need no agent-core type: the Linux shell maps one onto the other.
enum class EfiVar { pk, kek, db, dbx, mok_list, mok_list_x };

/// What reading one variable answered: the plugin's copy of the agent-core read's statuses, and its data.
enum class EfiStatus { ok, absent, permission_denied, too_large, not_efivarfs, timed_out, unsupported, io_error };

struct EfiRead {
    EfiStatus status = EfiStatus::timed_out; ///< the default fails closed: no answer is never an empty success
    std::vector<unsigned char> data;         ///< the variable's data, attribute octets removed; meaningful only when ok
};

using EfiReadFn = std::function<EfiRead(EfiVar)>;

namespace detail {

/// The variable's own name, as `efi.variable` and the occurrence's store show it.
[[nodiscard]] constexpr std::string_view variable_name(EfiVar var) noexcept {
    switch (var) {
    case EfiVar::pk: return "PK";
    case EfiVar::kek: return "KEK";
    case EfiVar::db: return "db";
    case EfiVar::dbx: return "dbx";
    case EfiVar::mok_list: return "MokListRT";
    case EfiVar::mok_list_x: return "MokListXRT";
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
    bool absent = false;
};

[[nodiscard]] inline VariableResult read_variable(const EfiReadFn& read, EfiVar var, const std::string& source_id) {
    VariableResult out;
    const EfiRead got = read(var);
    switch (got.status) {
    case EfiStatus::absent:
        out.absent = true;
        break;
    case EfiStatus::permission_denied:
        out.gaps.push_back({"inaccessible", "permission_denied"});
        break;
    case EfiStatus::timed_out:
        out.gaps.push_back({"partial", "deadline_exceeded"});
        break;
    case EfiStatus::too_large:
        out.gaps.push_back({"partial", "format_unsupported"});
        break;
    case EfiStatus::not_efivarfs:
        out.gaps.push_back({"inaccessible", "not_readable"});
        break;
    case EfiStatus::unsupported:
        out.gaps.push_back({"unsupported", "not_supported_here"});
        break;
    case EfiStatus::io_error:
        out.gaps.push_back({"partial", "read_failed"});
        break;
    case EfiStatus::ok: {
        const sc::efi::SigLists lists = sc::efi::parse_signature_lists(got.data);
        if (!lists.ok || lists.unknown_lists != 0)
            out.gaps.push_back({"partial", "format_unsupported"});
        if (lists.capped) // the walk stopped with input unread: never taken for the whole variable
            out.gaps.push_back({"partial", "walk_budget"});
        const std::string name{variable_name(var)};
        for (const sc::efi::SigEntry& e : lists.x509) {
            cd::Item item;
            item.bytes.assign(e.der.begin(), e.der.end()); // a copy: the entry is a view into `got.data`
            item.id = sc::object_id(e.der);
            item.der_len = item.bytes.size();
            item.over_object_bound = item.bytes.size() > sc::kMaxObjectBytes;
            if (item.over_object_bound)
                item.bytes.clear();
            item.occ.source_kind = "firmware";
            item.occ.source_id = source_id;
            item.occ.store_id = name;
            item.occ.store_or_path = name;
            item.occ.ordinal = out.items.size();
            item.occ.discriminator = std::to_string(out.items.size()); // two copies in one variable are two places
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
        c.failure = {"unsupported", "not_supported_here"};
        return c;
    };
    return s;
}

} // namespace detail

/// One firmware source over `vars`, read in order. `read` is the injected reader of one variable; the source holds a
/// copy of it. One call reads every variable and delivers every certificate from the resume index on in one chunk.
[[nodiscard]] inline cd::Source firmware_source(std::string id, std::vector<EfiVar> vars, EfiReadFn read) {
    cd::Source s;
    s.id = id;
    s.kind = "firmware";
    s.read = [id = std::move(id), vars = std::move(vars), read = std::move(read)](const std::string& position, std::size_t,
                                                                                   std::size_t) {
        cd::Chunk chunk;
        std::vector<cd::Item> items;
        std::vector<std::string> ids;
        bool all_absent = true;
        for (const EfiVar var : vars) {
            detail::VariableResult v = detail::read_variable(read, var, id);
            all_absent = all_absent && v.absent;
            for (cd::SourceStatus& g : v.gaps)
                cd::detail::push_unique(chunk.gaps, std::move(g));
            for (cd::Item& item : v.items) {
                ids.push_back(item.id);
                items.push_back(std::move(item));
            }
        }
        if (all_absent) // no firmware variable at all: the source is complete, and says why it is empty
            chunk.complete_reason = "absent";
        // the position names an index and the object there: a list that shifted between two slices is found by id
        for (std::size_t index = cd::indexed_resume(position, ids); index < items.size(); ++index) {
            items[index].position_before = cd::indexed_position(index, items[index].id);
            chunk.items.push_back(std::move(items[index]));
        }
        return chunk;
    };
    return s;
}

/// The two sources of a leg that reads firmware variables (Linux).
[[nodiscard]] inline std::vector<cd::Source> firmware_sources(EfiReadFn read) {
    std::vector<cd::Source> out;
    out.push_back(firmware_source("firmware:secure_boot", {EfiVar::pk, EfiVar::kek, EfiVar::db, EfiVar::dbx}, read));
    out.push_back(firmware_source("firmware:mok", {EfiVar::mok_list, EfiVar::mok_list_x}, std::move(read)));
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
