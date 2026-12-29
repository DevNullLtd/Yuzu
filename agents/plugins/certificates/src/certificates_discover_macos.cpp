// certificates_discover_macos.cpp -- the macOS shell of the certificates `discover` action (ADR-3010): the
// system keychains, every keychain the system and common search lists name and every `*.keychain` and
// `*.keychain-db` under /Library/Keychains (each a keyed source over the bounded keychain page read), the
// console user's login keychain through the plugin's existing argv hop, and the trust settings of the system
// and admin domains. The loop, the keyed adapter and the cursor are in certificates_discover.hpp.
//
// Other users' login keychains and the user trust domain need a user session and are never attempted: one
// coverage row each, `not_attempted: needs_user_session`.

#include "certificates_delete.hpp"
#include "certificates_discover.hpp"
#include "certificates_file_leg.hpp"
#include "certificates_firmware.hpp"
#include "certificates_keychain_page.hpp"
#include "certificates_login_keychain.hpp"
#include "certificates_ssh_openpgp.hpp"

#if defined(__APPLE__)

#include <fs_walk_posix.hpp>
#include <macos_network_mounts.hpp>
#include <macos_console_user.hpp> // the system and root keychain paths (override-aware, as the existing reads)

#include <yuzu/agent/account_name_read.hpp>
#include <yuzu/agent/keychain_read.hpp>
#include <yuzu/agent/passwd_lookup.hpp>

#include <unistd.h>

#include <algorithm>
#include <cstdlib>
#include <memory>

namespace yuzu::certificates_discover {

namespace {

namespace ya = ::yuzu::agent;

constexpr std::string_view kKeychainDir = "/Library/Keychains";

Source keychain_source(const std::string& path, const std::string& kind, const std::string& id) {
    Source s;
    s.id = id;
    s.kind = kind;
    s.read = keyed_reader([path, kind, id](const std::string& floor, std::size_t items, std::size_t bytes,
                                          const std::string& piece_id, std::size_t piece_offset) {
        return keyed_page_of(ya::read_keychain_page_bounded(path, floor, items, bytes, piece_id, piece_offset,
                                                            ya::kKeychainPageDeadline),
                             kind, id, path);
    });
    return s;
}

Source trust_source(ya::TrustDomain domain) {
    Source s;
    const std::string name = ya::trust_domain_name(domain);
    s.id = "mac:trust:" + name;
    s.kind = "trust";
    s.read = keyed_reader([domain, name, id = s.id](const std::string& floor, std::size_t items, std::size_t bytes, const std::string& piece_id,
                                           std::size_t piece_offset) {
        KeyedPage page;
        const ya::TrustSettingsRead read =
            ya::read_trust_settings_page_bounded(domain, floor, items, bytes, piece_id, piece_offset, ya::kTrustSettingsDeadline);
        if (read.status != ya::BoundedStatus::Completed) {
            page.ok = false;
            page.failure = *bounded_gap(read.status);
            return page;
        }
        if (read.os_status != 0) {
            page.ok = false;
            page.failure = {CoverageState::inaccessible, "read_failed"};
            return page;
        }
        page.more = read.more;
        page.changed = read.changed; // a certificate the page could not copy again: the page is read once more
        if (read.capped)
            page.gaps.push_back({CoverageState::partial, "walk_budget"});
        for (const ya::TrustSettingsItem& it : read.items) {
            page.items.push_back(trust_item(it, name, id));
            if (it.settings_unreadable)
                page.gaps.push_back({CoverageState::partial, "read_failed"});
            if (it.constraint_over_bound)
                page.gaps.push_back({CoverageState::partial, "prop_over_bound"});
        }
        return page;
    });
    return s;
}

/// The console user's login keychain: one chunk, the PEM output of the existing argv hop framed by scan_pem.
Source login_source(const PlatformCtx& ctx) {
    Source s;
    s.id = "mac:login";
    s.kind = "user";
    s.read = [login = ctx.login_keychain, stop = ctx.stop](const std::string& position, std::size_t, std::size_t) {
        Chunk chunk;
        if (!login) {
            chunk.ok = false;
            chunk.failure = {CoverageState::not_attempted, "needs_user_session"};
            return chunk;
        }
        LoginKeychain lk = login();
        if (lk.state == LoginKeychain::State::no_session) {
            chunk.ok = false;
            chunk.failure = {CoverageState::not_attempted, "needs_user_session"};
            return chunk;
        }
        if (lk.state != LoginKeychain::State::read) {
            chunk.ok = false;
            chunk.failure = {CoverageState::inaccessible, "read_failed"};
            return chunk;
        }
        sc::Budget budget = sc::production_budget(stop); // the login keychain's own read: one budget for its framing
        const sc::PemScan scan = sc::scan_pem(lk.pem, budget);
        if (scan.cut)
            chunk.gaps.push_back(budget_gap(budget));
        // the position names an index and the occurrence there: a list that shifted between two slices is found by id
        pem_list_chunk(chunk, scan, lk.pem, position, {"user", "mac:login", lk.path, lk.user});
        return chunk;
    };
    return s;
}

/// The account this process runs as and its home directory from the password database (never $HOME). Uid 0 has no login
/// keychain session of its own.
LoginTarget own_login_target() {
    const uid_t uid = ::geteuid();
    if (uid == 0)
        return {LoginTarget::Kind::superuser, {}};
    const ya::AccountNameRead names = ya::read_account_names({std::to_string(uid)}, ya::kAccountNameDeadline);
    if (names.status != ya::BoundedStatus::Completed || names.list.names.size() != 1 || !names.list.names.front().name)
        return {LoginTarget::Kind::unresolved, {}};
    const ya::PasswdLookupResult account = ya::resolve_passwd_bounded(*names.list.names.front().name, ya::kAccountNameDeadline);
    if (!account.ok())
        return {LoginTarget::Kind::unresolved, {}};
    return {LoginTarget::Kind::account, account.record.home_dir};
}

} // namespace

std::vector<Source> build_login_keychain_plan() {
    return login_plan(own_login_target(), [](const std::string& path) {
        return keychain_source(path, "user", std::string(kLoginSourceId));
    });
}

std::vector<Source> build_platform_plan(const PlatformCtx& ctx) {
    std::vector<Source> plan;
    const std::string root_keychain = yuzu::macos::root_keychain_path();
    std::vector<std::string> paths = {yuzu::macos::system_keychain_path(), root_keychain};
    const auto add_path = [&](std::string p) {
        if (std::ranges::find(paths, p) == paths.end())
            paths.push_back(std::move(p));
    };
    const ya::KeychainList list = ya::read_keychain_search_list_bounded(ya::kKeychainListDeadline);
    if (list.status != ya::BoundedStatus::Completed)
        plan.push_back(status_source("mac:search-list", "machine", *bounded_gap(list.status)));
    else if (list.os_status != 0)
        plan.push_back(failed_source("mac:search-list", "machine"));
    else {
        for (const std::string& p : list.paths)
            add_path(p);
        if (list.truncated)
            plan.push_back(status_source("mac:search-list:names", "machine", {CoverageState::partial, "walk_budget"}));
    }
    // every *.keychain and *.keychain-db under /Library/Keychains (links are not followed)
    ::yuzu::shared::fs_walk::PosixFs posix;
    const auto dir = posix.list(std::string(kKeychainDir), 1024);
    if (dir.error)
        plan.push_back(status_source("mac:/Library/Keychains", "machine", {CoverageState::partial, "unreadable_directory"}));
    else {
        std::vector<std::string> found;
        for (const auto& e : dir.entries)
            if (e.type == ::yuzu::shared::fs_walk::DirEntry::Type::file &&
                (e.name.ends_with(".keychain") || e.name.ends_with(".keychain-db")))
                found.push_back(std::string(kKeychainDir) + "/" + e.name);
        std::ranges::sort(found);
        for (auto& p : found)
            add_path(std::move(p));
        if (dir.truncated)
            plan.push_back(status_source("mac:/Library/Keychains:names", "machine", {CoverageState::partial, "walk_budget"}));
    }
    for (const std::string& p : paths)
        plan.push_back(keychain_source(p, p == root_keychain ? "trust" : "machine", "mac:" + p));

    plan.push_back(login_source(ctx));
    plan.push_back(status_source("mac:other-users-login-keychains", "user", {CoverageState::not_attempted, "needs_user_session"}));
    plan.push_back(trust_source(ya::TrustDomain::System));
    plan.push_back(trust_source(ya::TrustDomain::Admin));
    plan.push_back(status_source("mac:trust:user", "trust", {CoverageState::not_attempted, "needs_user_session"}));

    // The machine's SSH directory: the system known_hosts and the host public keys. There is no system OpenPGP keyring
    // location on macOS and none is read. An unreadable mount table leaves no leg: one failing source (key_source).
    namespace ko = ::yuzu::certificates_ssh_openpgp;
    auto mounts = ::yuzu::shared::read_macos_network_mounts();
    plan.push_back(ko::key_source("mac:ssh:" + std::string(ko::kMacosSshRoot), "machine", std::string(ko::kMacosSshRoot),
                                  ko::kKeyDirDepth, ko::ssh_machine_dir_admit, true,
                                  mounts ? std::optional<FileLeg>(
                                             paced(make_posix_file_leg(std::move(*mounts), ctx.stop), ctx.pace, ctx.yielding))
                                         : std::nullopt));

    // macOS has no firmware variable read: the two firmware sources and the TPM source each say so.
    namespace fw = ::yuzu::certificates_firmware;
    for (Source& s : fw::unsupported_firmware_sources())
        plan.push_back(std::move(s));
    plan.push_back(fw::tpm_source());
    return plan;
}

} // namespace yuzu::certificates_discover

namespace yuzu::certificates_delete {

/// The one place `delete` acts on under macOS: the System keychain, the same source `discover` reads it through (so an
/// occurrence id of `discover` is found here). The act removes the item by the SHA-1 of its bytes and proves the answer with
/// a second lookup over a fresh source of the same keychain (presence_in).
std::vector<DeleteTarget> build_delete_targets(const DeleteCtx& ctx) {
    namespace cd = ::yuzu::certificates_discover;
    const std::string path = yuzu::macos::system_keychain_path();
    DeleteTarget target;
    target.source = cd::keychain_source(path, "machine", "mac:" + path);
    target.act = [path, run = ctx.run_keychain_delete](const cd::Item& item, const std::function<bool()>& stop) {
        KeychainOps ops;
        ops.run_delete = run;
        ops.still_present = [&]() -> std::optional<bool> {
            DeleteTarget fresh;
            fresh.source = cd::keychain_source(path, "machine", "mac:" + path);
            return presence_in(find_occurrence(std::span<const DeleteTarget>(&fresh, 1), sc::occ_id(item.id, item.occ), stop));
        };
        return delete_keychain_item(item, ops);
    };
    std::vector<DeleteTarget> targets;
    targets.push_back(std::move(target));
    return targets;
}

} // namespace yuzu::certificates_delete

#endif // __APPLE__
