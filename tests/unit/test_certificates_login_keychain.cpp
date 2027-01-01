/**
 * test_certificates_login_keychain.cpp -- the pure parts of certificates.login_keychain: the keychain page mapping
 * (certificates_keychain_page.hpp) over pages built by hand, the limits one slice runs under, the slices themselves
 * over a fake keychain, and the plan of the one source (certificates_login_keychain.hpp). No OS call, no file, no
 * process, no clock.
 */

#include <catch2/catch_test_macros.hpp>

#include <certificates_keychain_page.hpp>
#include <certificates_login_keychain.hpp>

#include "certificates_counting_fakes.hpp" // counting_decode and test_key

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <functional>
#include <iterator>
#include <numeric>
#include <string>
#include <string_view>
#include <vector>

namespace cd = yuzu::certificates_discover;
namespace ya = yuzu::agent;
namespace st = yuzu::shared::sealed_token;
namespace tc = yuzu::test::certcount;

namespace {

ya::KeychainPage readable_page() {
    ya::KeychainPage p;
    p.status = ya::BoundedStatus::Completed;
    p.keychain = ya::KeychainReadStatus::Completed;
    return p;
}

constexpr const char* kPath = "/Users/sam/Library/Keychains/login.keychain-db";

cd::KeyedPage map_page(const ya::KeychainPage& read, const std::string& user = "sam") {
    return cd::keyed_page_of(read, "user", "mac:login", kPath, user);
}

struct Cert {
    std::string id, der;
};

/// A login keychain of `certs` (in id order), its pages mapped by keyed_page_of as the shell maps a real one.
cd::Source keychain_of(std::vector<Cert> certs, int* reads = nullptr, bool capped = false) {
    cd::Source s;
    s.id = "mac:login";
    s.kind = "user";
    s.read = cd::keyed_reader([certs = std::move(certs), reads, capped](const std::string& floor, std::size_t, std::size_t,
                                                                        const std::string&, std::size_t) {
        if (reads)
            ++*reads;
        ya::KeychainPage read = readable_page();
        read.capped = capped;
        std::uint32_t dup = 0;
        for (std::size_t i = 0; i < certs.size(); ++i) {
            dup = i && certs[i - 1].id == certs[i].id ? dup + 1 : 0;
            if (certs[i].id <= floor)
                continue;
            ya::KeychainItem item;
            item.id = certs[i].id;
            item.der.assign(certs[i].der.begin(), certs[i].der.end());
            item.der_len = item.der.size();
            item.dup_index = dup;
            read.items.push_back(std::move(item));
        }
        return map_page(read);
    });
    return s;
}

struct Slice {
    std::vector<std::string> rows;
    std::string status, reason, cursor;
    [[nodiscard]] std::size_t bytes() const {
        return std::accumulate(rows.begin(), rows.end(), std::size_t{0},
                               [](std::size_t n, const std::string& r) { return n + r.size() + 1; });
    }
    /// The rows of certificates: everything but the coverage rows, the cursor and the trailer.
    [[nodiscard]] std::vector<std::string> object_rows() const {
        std::vector<std::string> out;
        std::ranges::copy_if(rows, std::back_inserter(out), [](const std::string& r) {
            return !r.starts_with("coverage|") && !r.starts_with("cursor|") && !r.starts_with("discover|");
        });
        return out;
    }
    [[nodiscard]] std::size_t count(std::string_view part) const {
        return static_cast<std::size_t>(std::ranges::count_if(rows, [&](const std::string& r) { return r.find(part) != std::string::npos; }));
    }
};

struct SliceArgs {
    std::string cursor;
    std::function<bool()> stop;
    st::Key key = tc::test_key();
    cd::CursorShape shape = cd::kLoginKeychainCursor;
    std::vector<std::string>* written = nullptr; ///< the rows as they are written, for a stop that watches them
};

/// One slice as run_plan_slice builds it for login_keychain: the env from apply_limits over login_slice_limits.
Slice login_slice(const std::vector<cd::Source>& plan, const SliceArgs& args = {}) {
    const cd::Request req =
        cd::parse_request([&](std::string_view name) { return name == "cursor" ? args.cursor : std::string{}; });
    cd::SliceEnv env;
    cd::apply_limits(env, cd::login_slice_limits(-1));
    env.request = &req;
    env.make_plan = [&plan] { return plan; };
    env.key.value = args.key;
    env.decode = tc::counting_decode;
    env.cursor = args.shape;
    env.stop = args.stop;
    Slice out;
    const cd::SliceResult result = cd::run_slice(env, [&](std::string_view row) {
        out.rows.emplace_back(row);
        if (args.written)
            args.written->emplace_back(row);
    });
    out.status = result.status;
    out.reason = result.reason;
    for (const std::string& row : out.rows)
        if (row.starts_with("cursor|"))
            out.cursor = row.substr(7);
    return out;
}

/// Certificates of 40 KB each and a last one of `last` bytes, which is what moves the slice's boundary.
std::vector<cd::Source> keychain_of_size(std::size_t whole, std::size_t last) {
    std::vector<Cert> certs;
    for (std::size_t i = 0; i < whole; ++i)
        certs.push_back({"b" + std::to_string(100 + i), std::string(40'000, 'b') + std::to_string(i)});
    certs.push_back({"z100", std::string(last, 'z')});
    return {keychain_of(std::move(certs))};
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

TEST_CASE("keychain page mapping: every certificate names the account it was read for", "[certificates][login_keychain]") {
    ya::KeychainPage read = readable_page();
    read.items.resize(2);
    read.items[0].id = "a1";
    read.items[1].id = "b1";
    for (const std::string user : {"sam", ""}) { // empty: a keychain of the machine
        const cd::KeyedPage page = map_page(read, user);
        REQUIRE(page.items.size() == 2);
        CHECK(page.items[0].occ.user == user);
        CHECK(page.items[1].occ.user == user);
    }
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

TEST_CASE("login slice limits: the slice's bytes for every deadline, the budget from the time left", "[certificates][login_keychain]") {
    using std::chrono::milliseconds;
    for (const auto& [left, budget] : {std::pair{std::int64_t{-1}, milliseconds{60'000}}, std::pair{std::int64_t{0}, milliseconds{0}},
                                       std::pair{std::int64_t{1'999}, milliseconds{0}}, std::pair{std::int64_t{2'000}, milliseconds{0}},
                                       std::pair{std::int64_t{31'500}, milliseconds{29'500}},
                                       std::pair{std::int64_t{90'000}, milliseconds{60'000}}}) {
        const cd::SliceLimits limits = cd::login_slice_limits(left);
        CHECK(limits.budget == budget);
        CHECK(limits.slice_bytes == cd::kLoginSliceBytes);
        CHECK(limits.tail_reserve == cd::kLoginTailReserve);
    }
}

TEST_CASE("a login slice stays within one call's capture, and one byte more moves the last rows on",
          "[certificates][login_keychain]") {
    // as many 40 KB certificates as leave room for the last one, whose size is then searched
    const std::size_t one = login_slice(keychain_of_size(1, 1)).bytes();
    const std::size_t two = login_slice(keychain_of_size(2, 1)).bytes();
    const std::size_t whole = (cd::kLoginSliceBytes - cd::kLoginTailReserve - cd::sc::kCoverageRowBytes) / (two - one);
    INFO("bytes per certificate " << two - one << ", certificates " << whole);
    std::size_t fits = 1, over = 64'000;
    REQUIRE(login_slice(keychain_of_size(whole, fits)).cursor.empty());
    REQUIRE_FALSE(login_slice(keychain_of_size(whole, over)).cursor.empty());
    while (over - fits > 1) {
        const std::size_t mid = fits + (over - fits) / 2;
        (login_slice(keychain_of_size(whole, mid)).cursor.empty() ? fits : over) = mid;
    }

    const Slice full = login_slice(keychain_of_size(whole, fits));
    CHECK(full.cursor.empty());
    CHECK(full.bytes() <= cd::kLoginSliceBytes);
    CHECK(full.count("coverage|mac:login|user|complete|") == 1);

    const auto plan = keychain_of_size(whole, over);
    const Slice cut = login_slice(plan);
    CHECK(cut.bytes() <= cd::kLoginSliceBytes);
    CHECK(cut.count("coverage|mac:login|user|continuing|") == 1);
    REQUIRE_FALSE(cut.rows.empty());
    CHECK(cut.rows.back().find("|coverage=partial|") != std::string::npos);
    REQUIRE_FALSE(cut.cursor.empty());
    const Slice rest = login_slice(plan, {.cursor = cut.cursor});
    CHECK(rest.cursor.empty());
    // the rows the cut left out are the next slice's: none lost, none twice
    CHECK_FALSE(cut.object_rows().empty());
    CHECK_FALSE(rest.object_rows().empty());
    CHECK(cut.object_rows().size() + rest.object_rows().size() == full.object_rows().size());
}

TEST_CASE("a login slice with no time left ends in mac:login before its first read", "[certificates][login_keychain]") {
    int reads = 0;
    const Slice s = login_slice({keychain_of({{"a1", "alpha"}}, &reads)}, {.stop = [] { return true; }});
    CHECK(reads == 0);
    CHECK_FALSE(s.cursor.empty());
    CHECK(s.count("coverage|mac:login|user|continuing|") == 1);
    CHECK(s.count("cert|") == 0);
    CHECK(s.count("occ|") == 0);
    CHECK(s.rows.back().find("|coverage=partial|") != std::string::npos);
}

TEST_CASE("two equal certificates after the cut are both read, the one before it once", "[certificates][login_keychain]") {
    const std::vector<cd::Source> plan = {keychain_of({{"a1", "alpha"}, {"x1", "xray"}, {"x1", "xray"}})};
    std::vector<std::string> written;
    const Slice first = login_slice(plan, {.stop = [&written] {
                                               return std::ranges::any_of(written, [](const std::string& r) { return r.starts_with("occ|"); });
                                           },
                                           .written = &written});
    CHECK(first.count("CN=alpha") > 0);
    CHECK(first.count("CN=xray") == 0);
    REQUIRE_FALSE(first.cursor.empty());
    const Slice second = login_slice(plan, {.cursor = first.cursor});
    CHECK(second.count("CN=alpha") == 0);
    CHECK(static_cast<std::size_t>(std::ranges::count_if(second.rows, [](const std::string& r) { return r.starts_with("occ|"); })) == 2);
}

TEST_CASE("no row of a login slice starts with a key the session bridge keeps for itself", "[certificates][login_keychain]") {
    const Slice s = login_slice({keychain_of({{"a1", "alpha"}, {"b1", "bravo"}}, nullptr, /*capped=*/true)});
    CHECK(s.count("coverage|mac:login|user|partial|walk_budget") == 1);
    for (const std::string& row : s.rows) {
        const std::string key = row.substr(0, row.find('|'));
        for (std::string_view reserved : {"gap", "user", "session", "state", "trail", "stream_id", "expires_at"})
            CHECK(key != reserved);
    }
}

TEST_CASE("a cursor of another key or action reads nothing", "[certificates][login_keychain]") {
    int reads = 0;
    const std::vector<cd::Source> plan = {keychain_of({{"a1", "alpha"}}, &reads)};
    const auto stopped = [] { return true; };
    const std::string cursor = login_slice(plan, {.stop = stopped}).cursor;
    REQUIRE_FALSE(cursor.empty());
    st::Key other = tc::test_key();
    other[0] ^= 1;
    const Slice forged = login_slice(plan, {.cursor = cursor, .key = other});
    CHECK(forged.status == "invalid");
    CHECK(forged.reason == "bad_cursor");

    const std::string discover = login_slice(plan, {.stop = stopped, .shape = cd::CursorShape{}}).cursor;
    REQUIRE_FALSE(discover.empty());
    const Slice foreign = login_slice(plan, {.cursor = discover});
    CHECK(foreign.status == "invalid");
    CHECK(foreign.reason == "bad_cursor");
    CHECK(reads == 0);
}

TEST_CASE("the login plan reads the account's own keychain or says why it does not", "[certificates][login_keychain]") {
    using Kind = cd::LoginTarget::Kind;
    std::vector<std::string> asked;
    const auto make = [&asked](const std::string& path, const std::string& user) {
        asked.push_back(path);
        asked.push_back(user);
        return keychain_of({});
    };
    const auto plan = cd::login_plan({Kind::account, "/Users/sam", "sam"}, make);
    REQUIRE(plan.size() == 1);
    CHECK(plan[0].id == "mac:login");
    CHECK(plan[0].kind == "user");
    CHECK(asked == std::vector<std::string>{kPath, "sam"});

    const auto row_of = [&make](const cd::LoginTarget& target) {
        const auto one = cd::login_plan(target, make);
        REQUIRE(one.size() == 1);
        CHECK(one[0].id == "mac:login");
        CHECK(one[0].kind == "user");
        const cd::Chunk chunk = one[0].read("", 1, 1);
        CHECK_FALSE(chunk.ok);
        return std::pair{chunk.failure.state, chunk.failure.reason.str()};
    };
    asked.clear();
    const std::pair unresolved{cd::CoverageState::inaccessible, std::string{"read_failed"}};
    CHECK(row_of({Kind::unresolved, "/Users/sam"}) == unresolved);
    for (const char* home : {"", "Users/sam", "/Users/sam\nx", "/Users/sam|x", "/Users/sam\\x"})
        CHECK(row_of({Kind::account, home}) == unresolved);
    CHECK(row_of({Kind::superuser, ""}) == std::pair{cd::CoverageState::not_attempted, std::string{"needs_user_session"}});
    CHECK(asked.empty());
}
