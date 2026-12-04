// certificates_discover_macos.cpp -- the macOS shell of the certificates `discover` action (ADR-3010): the
// system keychains, every keychain the system and common search lists name and every `*.keychain` and
// `*.keychain-db` under /Library/Keychains (each a keyed source over the bounded keychain page read), the
// console user's login keychain through the plugin's existing argv hop, and the trust settings of the system
// and admin domains. The loop, the keyed adapter and the cursor are in certificates_discover.hpp.
//
// Other users' login keychains and the user trust domain need a user session and are never attempted: one
// coverage row each, `not_attempted: needs_user_session`.

#include "certificates_discover.hpp"

#if defined(__APPLE__)

#include <fs_walk_posix.hpp>
#include <macos_console_user.hpp> // the system and root keychain paths (override-aware, as the existing reads)

#include <yuzu/agent/keychain_read.hpp>

#include <algorithm>
#include <cstdlib>
#include <memory>

namespace yuzu::certificates_discover {

namespace {

namespace ya = ::yuzu::agent;

constexpr std::string_view kKeychainDir = "/Library/Keychains";

SourceStatus bounded_failure(ya::BoundedStatus status) {
    return {"inaccessible", std::string(ya::bounded_cause(status))};
}

Source failing_source(std::string id, std::string kind, SourceStatus status) {
    Source s;
    s.id = std::move(id);
    s.kind = std::move(kind);
    s.read = [status](const std::string&, std::size_t, std::size_t) {
        Chunk c;
        c.ok = false;
        c.failure = status;
        return c;
    };
    return s;
}

void time_prop(sc::Occurrence& occ, const char* key, const std::optional<std::int64_t>& secs) {
    if (!secs)
        return;
    const std::string t = sc::der::rfc3339_from_epoch(*secs);
    occ.props.push_back({key, sc::FieldType::time, t, t.size(), false});
}

Source keychain_source(const std::string& path, const std::string& kind) {
    Source s;
    s.id = "mac:" + path;
    s.kind = kind;
    s.read = keyed_reader([path, kind, id = s.id](const std::string& floor, std::size_t items, std::size_t bytes) {
        KeyedPage page;
        const ya::KeychainPage read = ya::read_keychain_page_bounded(path, floor, items, bytes, ya::kKeychainPageDeadline);
        if (read.status != ya::BoundedStatus::Completed) {
            page.ok = false;
            page.failure = bounded_failure(read.status);
            return page;
        }
        if (read.keychain != ya::KeychainReadStatus::Completed) {
            page.ok = false;
            page.failure = {"inaccessible", read.keychain == ya::KeychainReadStatus::NotReadable ? "not_readable" : "open_failed"};
            return page;
        }
        page.more = read.more;
        if (read.capped)
            page.gaps.push_back({"partial", "walk_budget"});
        for (const ya::KeychainItem& it : read.items) {
            KeyedItem k;
            k.id = it.id;
            k.der.assign(it.der.begin(), it.der.end());
            k.der_len = it.der_len;
            k.over_object_bound = it.over_object_bound;
            k.dup_index = it.dup_index;
            k.occ.source_kind = kind;
            k.occ.source_id = id;
            k.occ.store_id = path;
            k.occ.store_or_path = path;
            k.occ.alias = it.label;
            k.occ.discriminator = std::to_string(it.dup_index);
            if (!it.label.empty())
                k.occ.props.push_back({"mac.label", sc::FieldType::text, it.label, it.label.size(), false});
            time_prop(k.occ, "occ.added", it.created);
            time_prop(k.occ, "occ.modified", it.modified);
            const char* association = it.key_association == ya::KeychainKeyAssociation::present
                                          ? "present"
                                          : (it.key_association == ya::KeychainKeyAssociation::none ? "none" : "unknown");
            for (auto& p : key_answer(association))
                k.occ.props.push_back(std::move(p));
            page.items.push_back(std::move(k));
        }
        return page;
    });
    return s;
}

Source trust_source(ya::TrustDomain domain) {
    Source s;
    const std::string name = ya::trust_domain_name(domain);
    s.id = "mac:trust:" + name;
    s.kind = "trust";
    s.read = keyed_reader([domain, name, id = s.id](const std::string& floor, std::size_t items, std::size_t) {
        KeyedPage page;
        const ya::TrustSettingsRead read = ya::read_trust_settings_page_bounded(domain, floor, items, ya::kTrustSettingsDeadline);
        if (read.status != ya::BoundedStatus::Completed) {
            page.ok = false;
            page.failure = bounded_failure(read.status);
            return page;
        }
        if (read.os_status != 0) {
            page.ok = false;
            page.failure = {"inaccessible", "read_failed"};
            return page;
        }
        page.more = read.more;
        if (read.capped)
            page.gaps.push_back({"partial", "walk_budget"});
        for (const ya::TrustSettingsItem& it : read.items) {
            KeyedItem k;
            k.id = it.id;
            k.der.assign(it.der.begin(), it.der.end());
            k.der_len = it.der_len;
            k.over_object_bound = it.over_object_bound;
            k.dup_index = it.dup_index;
            k.occ.source_kind = "trust";
            k.occ.source_id = id;
            k.occ.store_id = "TrustSettings\\" + name;
            k.occ.store_or_path = k.occ.store_id;
            k.occ.discriminator = std::to_string(it.dup_index);
            for (const std::string& c : it.constraints)
                k.occ.props.push_back({"mac.trust." + name, sc::FieldType::text, c, c.size(), false});
            if (it.settings_unreadable)
                page.gaps.push_back({"partial", "read_failed"});
            if (it.constraint_over_bound)
                page.gaps.push_back({"partial", "prop_over_bound"});
            page.items.push_back(std::move(k));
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
    s.read = [login = ctx.login_keychain](const std::string& position, std::size_t, std::size_t) {
        Chunk chunk;
        if (!login) {
            chunk.ok = false;
            chunk.failure = {"not_attempted", "needs_user_session"};
            return chunk;
        }
        LoginKeychain lk = login();
        if (lk.state == LoginKeychain::State::no_session) {
            chunk.ok = false;
            chunk.failure = {"not_attempted", "needs_user_session"};
            return chunk;
        }
        if (lk.state != LoginKeychain::State::read) {
            chunk.ok = false;
            chunk.failure = {"inaccessible", "read_failed"};
            return chunk;
        }
        const sc::PemScan scan = sc::scan_pem(lk.pem);
        std::vector<const sc::PemBlock*> blocks; // the blocks that frame, in order
        std::vector<std::string> ids;
        for (const sc::PemBlock& block : scan.blocks) {
            if (!block.der) {
                chunk.gaps.push_back({"partial", "unreadable_file"});
                continue;
            }
            blocks.push_back(&block);
            ids.push_back(sc::object_id({reinterpret_cast<const unsigned char*>(block.der->data()), block.der->size()}));
        }
        // the position names an index and the object there: a list that shifted between two slices is found by id
        for (std::size_t index = indexed_resume(position, ids); index < blocks.size(); ++index) {
            const sc::PemBlock& block = *blocks[index];
            Item item;
            item.id = ids[index];
            item.bytes.assign(block.der->begin(), block.der->end());
            item.der_len = item.bytes.size();
            item.over_object_bound = item.bytes.size() > sc::kMaxObjectBytes;
            if (item.over_object_bound)
                item.bytes.clear();
            item.occ.source_kind = "user";
            item.occ.source_id = "mac:login";
            item.occ.store_id = lk.path;
            item.occ.store_or_path = lk.path;
            item.occ.user = lk.user;
            item.occ.ordinal = index;
            item.occ.offset = block.offset;
            item.occ.discriminator = std::to_string(block.offset);
            for (auto& p : key_answer("unknown")) // the PEM output carries no key information
                item.occ.props.push_back(std::move(p));
            item.position_before = indexed_position(index, item.id);
            chunk.items.push_back(std::move(item));
        }
        return chunk;
    };
    return s;
}

} // namespace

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
        plan.push_back(failing_source("mac:search-list", "machine", bounded_failure(list.status)));
    else if (list.os_status != 0)
        plan.push_back(failing_source("mac:search-list", "machine", {"inaccessible", "read_failed"}));
    else {
        for (const std::string& p : list.paths)
            add_path(p);
        if (list.truncated)
            plan.push_back(failing_source("mac:search-list:names", "machine", {"partial", "walk_budget"}));
    }
    // every *.keychain and *.keychain-db under /Library/Keychains (links are not followed)
    ::yuzu::shared::fs_walk::PosixFs posix;
    const auto dir = posix.list(std::string(kKeychainDir), 1024);
    if (dir.error)
        plan.push_back(failing_source("mac:/Library/Keychains", "machine", {"partial", "unreadable_directory"}));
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
            plan.push_back(failing_source("mac:/Library/Keychains:names", "machine", {"partial", "walk_budget"}));
    }
    for (const std::string& p : paths)
        plan.push_back(keychain_source(p, p == root_keychain ? "trust" : "machine"));

    plan.push_back(login_source(ctx));
    plan.push_back(failing_source("mac:other-users-login-keychains", "user", {"not_attempted", "needs_user_session"}));
    plan.push_back(trust_source(ya::TrustDomain::System));
    plan.push_back(trust_source(ya::TrustDomain::Admin));
    plan.push_back(failing_source("mac:trust:user", "trust", {"not_attempted", "needs_user_session"}));
    return plan;
}

} // namespace yuzu::certificates_discover

#endif // __APPLE__
