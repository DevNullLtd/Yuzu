// certificates_keychain_page.hpp -- one bounded keychain page (agent-core's read_keychain_page_bounded) as the
// keyed page the certificates driver reads. Pure: the macOS shell makes the call, this maps its answer, so every
// status is tested with a page built by hand.
#pragma once

#include "certificates_discover.hpp"

#include <string>

namespace yuzu::certificates_discover {

/// The answer of one page read of the keychain at `path`, for the source `source_id` of kind `kind`. A call that did
/// not answer is `inaccessible` with its own cause, a keychain that could not be read is `inaccessible` with
/// `not_readable` or `open_failed`, a capped page says so, and anything else is the certificates themselves. `user` is
/// the account whose keychain this is (`occ.user`), empty for a keychain of the machine.
[[nodiscard]] inline KeyedPage keyed_page_of(const ya::KeychainPage& read, const std::string& kind,
                                             const std::string& source_id, const std::string& path,
                                             const std::string& user) {
    KeyedPage page;
    if (read.status != ya::BoundedStatus::Completed) {
        page.ok = false;
        page.failure = *bounded_gap(read.status);
        return page;
    }
    if (read.keychain != ya::KeychainReadStatus::Completed) {
        page.ok = false;
        page.failure = {CoverageState::inaccessible,
                        read.keychain == ya::KeychainReadStatus::NotReadable ? Reason{"not_readable"}
                                                                             : Reason{"open_failed"}};
        return page;
    }
    page.more = read.more;
    page.changed = read.changed; // a certificate the page could not copy again: the page is read once more
    if (read.capped)
        page.gaps.push_back({CoverageState::partial, "walk_budget"});
    for (const ya::KeychainItem& it : read.items) {
        page.items.push_back(keychain_item(it, kind, source_id, path));
        page.items.back().occ.user = user;
    }
    return page;
}

} // namespace yuzu::certificates_discover
