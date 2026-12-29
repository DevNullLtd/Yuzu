/**
 * test_certificates_login_keychain.cpp -- the pure parts of certificates.login_keychain: the keychain page mapping
 * (certificates_keychain_page.hpp) over pages built by hand and the limits one slice runs under. No OS call, no file,
 * no process.
 */

#include <catch2/catch_test_macros.hpp>

#include <certificates_keychain_page.hpp>

#include <chrono>
#include <string>
#include <vector>

namespace cd = yuzu::certificates_discover;
namespace ya = yuzu::agent;

namespace {

ya::KeychainPage readable_page() {
    ya::KeychainPage p;
    p.status = ya::BoundedStatus::Completed;
    p.keychain = ya::KeychainReadStatus::Completed;
    return p;
}

cd::KeyedPage map_page(const ya::KeychainPage& read) {
    return cd::keyed_page_of(read, "user", "mac:login", "/Users/sam/Library/Keychains/login.keychain-db");
}

} // namespace

TEST_CASE("keychain page mapping: each unanswered or unreadable read has its own coverage", "[certificates][login_keychain]") {
    using S = ya::BoundedStatus;
    for (const auto& [status, cause] : {std::pair{S::TimedOut, "deadline_exceeded"}, std::pair{S::Rejected, "deadline_exceeded"},
                                        std::pair{S::Busy, "call_in_progress"},
                                        std::pair{S::Abandoned, "abandoned_call_pending"}}) {
        ya::KeychainPage read = readable_page();
        read.status = status;
        const cd::KeyedPage page = map_page(read);
        CHECK_FALSE(page.ok);
        CHECK(page.failure.state == cd::CoverageState::inaccessible);
        CHECK(page.failure.reason == cause);
    }
    for (const auto& [keychain, reason] : {std::pair{ya::KeychainReadStatus::NotReadable, "not_readable"},
                                           std::pair{ya::KeychainReadStatus::OpenFailed, "open_failed"}}) {
        ya::KeychainPage read = readable_page();
        read.keychain = keychain;
        const cd::KeyedPage page = map_page(read);
        CHECK_FALSE(page.ok);
        CHECK(page.failure.state == cd::CoverageState::inaccessible);
        CHECK(page.failure.reason == reason);
    }
}

TEST_CASE("keychain page mapping: a completed page keeps its certificates, marks and source", "[certificates][login_keychain]") {
    const cd::KeyedPage empty = map_page(readable_page());
    CHECK(empty.ok);
    CHECK(empty.items.empty());
    CHECK(empty.gaps.empty());
    CHECK_FALSE(empty.more);

    ya::KeychainPage read = readable_page();
    read.more = true;
    read.changed = true;
    read.capped = true;
    ya::KeychainItem item;
    item.id = "ab";
    item.der = {1, 2, 3};
    item.der_len = 3;
    item.label = "one";
    read.items.push_back(item);
    const cd::KeyedPage page = map_page(read);
    CHECK(page.ok);
    CHECK(page.more);
    CHECK(page.changed);
    REQUIRE(page.gaps.size() == 1);
    CHECK(page.gaps[0].state == cd::CoverageState::partial);
    CHECK(page.gaps[0].reason == "walk_budget");
    REQUIRE(page.items.size() == 1);
    CHECK(page.items[0].id == "ab");
    CHECK(page.items[0].occ.source_kind == "user");
    CHECK(page.items[0].occ.source_id == "mac:login");
    CHECK(page.items[0].occ.store_or_path == "/Users/sam/Library/Keychains/login.keychain-db");
    CHECK(page.items[0].occ.alias == "one");
}

TEST_CASE("slice limits: a budget alone carries the default row bytes and apply_limits sets both", "[certificates][login_keychain]") {
    const cd::SliceLimits defaults{std::chrono::seconds{60}};
    CHECK(defaults.budget == std::chrono::seconds{60});
    CHECK(defaults.slice_bytes == cd::sc::kSliceBytes);
    CHECK(defaults.tail_reserve == cd::sc::kTailReserve);

    cd::SliceEnv env;
    cd::apply_limits(env, {std::chrono::seconds{1}, 4096, 512});
    CHECK(env.slice_bytes == 4096);
    CHECK(env.tail_reserve == 512);
}
