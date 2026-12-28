/**
 * test_mapped_file_read.cpp -- yuzu::agent::read_mapped_files (mapped_file_read.hpp).
 *
 * The injected-reader cases run on every OS over a slot of their own, so the one that blocks a
 * reader opens its gate with a ScopeExit and waits for the slot to recover. Ordering comes from
 * promises; anything an abandonable reader touches is captured BY VALUE. The real cases ask the
 * shipped reader about this process.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock and this process): the deadline on a
 * detached worker is the property under test (one 200 ms wait), and the real listing of one pid is
 * what an OS leg exists to answer. No process is spawned and no host-wide listing is taken.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/mapped_file_read.hpp>

#include "bounded_run.hpp" // new_slot (agents/core/src)
#include "mapped_file_read_seam.hpp"
#include "test_helpers.hpp"

#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <memory>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::read_mapped_files;
using yuzu::agent::read_mapped_files_for_test;
namespace sh = yuzu::shared;

static_assert(yuzu::agent::kMappedFilesDeadline == 30000ms);

namespace {

sh::OpenDescriptorList listed_with_one_process() {
    sh::OpenDescriptorList list;
    list.outcome = sh::ListOutcome::listed;
    list.processes.emplace_back().pid = 7;
    return list;
}

} // namespace

TEST_CASE("a spent deadline starts no mapped-file read", "[mapped_files][bounded_os_call][agent]") {
    const auto read = read_mapped_files(std::nullopt, -5ms);
    CHECK(read.status == BoundedStatus::TimedOut);
    CHECK(read.list.outcome == sh::ListOutcome::failed);
    CHECK(read.list.processes.empty());
}

TEST_CASE("a never-returning mapped-file reader times out, then Abandoned, then recovers",
          "[mapped_files][bounded_os_call][agent]") {
    yuzu::agent::SingleFlightSlot& slot = yuzu::agent::bounded_run::new_slot();
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // A failing REQUIRE must not leave a worker wedged.
    yuzu::test::ScopeExit opener{release};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const std::function<sh::OpenDescriptorList()> stalled =
        [opened = gate.get_future().share(), entered, calls] {
            if (++*calls == 1)
                entered->set_value();
            opened.wait();
            return listed_with_one_process();
        };

    const auto first = read_mapped_files_for_test(slot, stalled, 200ms);
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.list.processes.empty());
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);
    CHECK(read_mapped_files_for_test(slot, stalled, 5000ms).status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1);

    release();
    CHECK(yuzu::test::spin_until([&slot] {
        return read_mapped_files_for_test(slot, [] { return listed_with_one_process(); }, 5000ms)
                   .status == BoundedStatus::Completed;
    }));
    const auto done = read_mapped_files_for_test(slot, [] { return listed_with_one_process(); }, 5000ms);
    REQUIRE(done.list.processes.size() == 1);
    CHECK(done.list.processes[0].pid == 7);
}
