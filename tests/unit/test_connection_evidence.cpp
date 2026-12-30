#include <catch2/catch_test_macros.hpp>
#include <yuzu/agent/connection_evidence.hpp>
#include <cstdint>
#include <vector>

TEST_CASE("Socket enrichment requires one stable process instance", "[agent][connections]") {
    using namespace yuzu::connections;
    yuzu::shared::ProcessDetailList list;
    list.listed = true;
    auto& first = list.rows.emplace_back();
    first.pid = 72;
    first.name = "service";
    REQUIRE_FALSE(find_process(list, 72));
    first.start_token = std::uint64_t{101};
    REQUIRE(find_process(list, 72) == &first);
    auto after = first;
    REQUIRE(same_instance(&first, &after));
    REQUIRE_FALSE(same_instance(&first, nullptr));
    after.start_token = std::uint64_t{102};
    REQUIRE_FALSE(same_instance(&first, &after));
    after = first;
    after.name = "different";
    REQUIRE_FALSE(same_instance(&first, &after));
    after = first;
    ++after.pid;
    REQUIRE_FALSE(same_instance(&first, &after));
    list.listed = false;
    REQUIRE_FALSE(find_process(list, 72));
}

TEST_CASE("A destroy event only corroborates a unique complete perf tuple",
          "[agent][connections]") {
    using namespace yuzu::connections;
    Observation e{"perf",      "established", "tcp",         "127.0.0.1", 35000,
                  "127.0.0.1", 443,           "ESTABLISHED", 72};
    Observation d{"netlink", "destroy", "tcp", "127.0.0.1", 35000, "127.0.0.1", 443, "", 0};
    std::vector<Observation> rows{d, e};
    SECTION("arrival order does not transfer the PID") {
        mark_peer_matches(rows);
        REQUIRE(rows.front().pid == 0);
        REQUIRE(rows.back().source == "perf+netlink");
        return;
    }
    SECTION("peer differs") {
        rows.front().remote_port = 80;
    }
    SECTION("multiple destroys") {
        rows.push_back(d);
    }
    SECTION("multiple callers") {
        ++e.pid;
        rows.push_back(e);
    }
    SECTION("missing source port") {
        rows[0].local_port = rows[1].local_port = 0;
    }
    SECTION("attempt only") {
        rows[1].event = "attempt";
    }
    SECTION("address family differs") {
        rows[0].proto = "tcp6";
    }
    mark_peer_matches(rows);
    REQUIRE(rows[1].source == "perf");
    REQUIRE(rows.front().pid == 0);
}

TEST_CASE("Tracepoint protocol width follows the kernel version", "[agent][connections]") {
    using yuzu::connections::tracepoint_protocol_width;
    // One byte before Linux 5.6.
    REQUIRE(tracepoint_protocol_width("4.18.0-553.el8_10.x86_64") == 1);
    REQUIRE(tracepoint_protocol_width("5.4.0-200-generic") == 1);
    REQUIRE(tracepoint_protocol_width("5.5.19") == 1);
    // Two bytes from 5.6. Minor versions compare as numbers, not text.
    REQUIRE(tracepoint_protocol_width("5.6.0") == 2);
    REQUIRE(tracepoint_protocol_width("5.6-rc1") == 2);
    REQUIRE(tracepoint_protocol_width("5.14.0-687.10.1.el9_8.0.1.x86_64") == 2);
    REQUIRE(tracepoint_protocol_width("6.1.0") == 2);
    REQUIRE(tracepoint_protocol_width("7.0.0-48-generic") == 2);
    // An unreadable version never guesses a width.
    for (auto release : {"", "5", "5.", "5.x", "linux", ".6", "-5.6", "99999999999.1"})
        REQUIRE(tracepoint_protocol_width(release) == 0);
}
