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

#include "../../agents/core/src/connection_batches.hpp"

TEST_CASE("History is bounded and repeatable even after an event burst", "[agent][connections]") {
    using namespace yuzu::connections;
    using namespace std::chrono_literals;
    Batches buffer;
    buffer.source(true);
    Observation row{"netlink", "destroy", "tcp", "127.0.0.1", 1, "127.0.0.1", 443, "", 0};
    for(std::size_t i=0;i<Batches::capacity+2;++i) {
        row.local_port=static_cast<int>(i+1);
        buffer.add(row);
    }
    const auto before=buffer.heartbeat();
    CHECK(before.starts_with("1,1,10002,0,10002,10002,2,0,10000,0,0,"));
    const auto batch=buffer.history(60s,0);
    REQUIRE(batch.rows.size()==1024);
    CHECK(batch.truncated);
    CHECK(batch.coverage=="history+partial+loss+page_limit");
    CHECK(batch.rows.front().local_port==8979);
    CHECK(batch.rows.back().local_port==10002);
    CHECK(buffer.history(60s,123).rows.empty());
    CHECK(buffer.history(60s,0).rows.size()==1024);
    CHECK(buffer.heartbeat()==before);
    row.pid=123;
    buffer.add(row);
    CHECK(buffer.history(60s,123).rows.size()==1);
    buffer.source(false,true);
    CHECK(buffer.history(60s,123).coverage=="history+source_unavailable+partial+loss");
}
