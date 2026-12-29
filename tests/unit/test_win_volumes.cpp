/**
 * test_win_volumes.cpp -- yuzu::agent::win::read_volumes (agent-core).
 *
 * The injected cases run on every OS and share the production process-wide slot, so the ones that
 * block a reader open their gate with a ScopeExit and wait for the slot to recover. Ordering comes
 * from promises; anything an abandonable reader touches is captured BY VALUE.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock and thread creation): the deadline on a
 * detached worker is the property under test (one 200 ms wait). The Windows-only real case is the
 * deadline measurement itself (ADR-3008 D6): it reads the host's own volumes once.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/win_volumes.hpp>

#include "test_bounded_return.hpp"
#include "test_helpers.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::win::kMaxVolumes;
using yuzu::agent::win::read_volumes;
using yuzu::agent::win::read_volume_names;
using yuzu::agent::win::read_volume_names_for_test;
using yuzu::agent::win::read_volumes_for_test;
using yuzu::agent::win::VolumeEnumEnd;
using yuzu::agent::win::VolumeFacts;
using yuzu::agent::win::Volumes;

namespace {
using List = std::function<Volumes()>;
using Read = std::function<VolumeFacts(const std::string&)>;
constexpr auto kNeverHit = 60s;

/// A listing of `count` volumes named v0, v1, ... that ended `end`.
List listing(std::size_t count, VolumeEnumEnd end = VolumeEnumEnd::Complete,
             std::uint32_t error = 0) {
    return [count, end, error] {
        Volumes v;
        v.enum_end = end;
        v.enum_error = error;
        for (std::size_t i = 0; i < count; ++i) {
            VolumeFacts f;
            f.name = "v" + std::to_string(i);
            v.volumes.push_back(std::move(f));
        }
        return v;
    };
}

/// A reader that echoes the volume it was asked about as its one mount point.
VolumeFacts echo_read(const std::string& name) {
    VolumeFacts f;
    f.mount_points = {name};
    return f;
}

/// True once the process-wide slot answers a read again (an abandoned worker has returned).
bool slot_recovered() {
    return yuzu::test::spin_until([] {
        return read_volumes_for_test(kNeverHit, listing(1), echo_read).status ==
               BoundedStatus::Completed;
    });
}

/// True once the names-only slot answers a read again (an abandoned worker has returned).
bool names_slot_recovered() {
    return yuzu::test::spin_until([] {
        return read_volume_names_for_test(kNeverHit, listing(1), echo_read).status ==
               BoundedStatus::Completed;
    });
}
} // namespace

TEST_CASE("read_volumes reads each listed volume in order and stops listing at kMaxVolumes",
          "[bounded_os_call][agent]") {
    auto asked = std::make_shared<std::vector<std::string>>(); // read after completion only
    const Read record = [asked](const std::string& name) {
        asked->push_back(name);
        return echo_read(name);
    };

    const auto few = read_volumes_for_test(kNeverHit, listing(3), record);
    REQUIRE(few.status == BoundedStatus::Completed);
    CHECK(few.enum_end == VolumeEnumEnd::Complete);
    CHECK(*asked == std::vector<std::string>{"v0", "v1", "v2"});
    REQUIRE(few.volumes.size() == 3);
    CHECK(few.volumes[2].name == "v2");
    CHECK(few.volumes[2].mount_points == std::vector<std::string>{"v2"}); // not another slot's

    asked->clear();
    const auto many = read_volumes_for_test(kNeverHit, listing(kMaxVolumes + 1), record);
    REQUIRE(many.status == BoundedStatus::Completed);
    CHECK(many.enum_end == VolumeEnumEnd::Capped);
    REQUIRE(many.volumes.size() == kMaxVolumes);
    CHECK(many.volumes.back().name == "v255");
    CHECK(asked->size() == kMaxVolumes);

    const auto exact = read_volumes_for_test(kNeverHit, listing(kMaxVolumes), echo_read);
    CHECK(exact.enum_end == VolumeEnumEnd::Complete); // a full list is not a capped one
    CHECK(exact.volumes.size() == kMaxVolumes);
}

TEST_CASE("read_volumes keeps the end and error the listing reported, with the names it read",
          "[bounded_os_call][agent]") {
    const auto first = read_volumes_for_test(kNeverHit, listing(0, VolumeEnumEnd::FirstFailed, 5),
                                             echo_read);
    REQUIRE(first.status == BoundedStatus::Completed);
    CHECK(first.enum_end == VolumeEnumEnd::FirstFailed);
    CHECK(first.enum_error == 5);
    CHECK(first.volumes.empty());

    const auto next = read_volumes_for_test(kNeverHit, listing(2, VolumeEnumEnd::NextFailed, 21),
                                            echo_read);
    REQUIRE(next.status == BoundedStatus::Completed);
    CHECK(next.enum_end == VolumeEnumEnd::NextFailed);
    CHECK(next.enum_error == 21);
    CHECK(next.volumes.size() == 2);
}

TEST_CASE("a volume whose read throws is kept as unread and the others still answer",
          "[bounded_os_call][agent]") {
    const auto r = read_volumes_for_test(kNeverHit, listing(3),
                                         [](const std::string& name) -> VolumeFacts {
                                             if (name == "v1")
                                                 throw std::runtime_error("volume read failed");
                                             return echo_read(name);
                                         });
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.enum_end == VolumeEnumEnd::Complete);
    REQUIRE(r.volumes.size() == 3);
    CHECK_FALSE(r.volumes[0].unread);
    CHECK(r.volumes[1].unread);
    CHECK(r.volumes[1].name == "v1");
    CHECK(r.volumes[1].mount_points.empty());
    CHECK_FALSE(r.volumes[2].unread);
    CHECK(r.volumes[2].mount_points == std::vector<std::string>{"v2"});
}

TEST_CASE("an enumeration that throws ends Threw with no volume and status Completed",
          "[bounded_os_call][agent]") {
    const auto r = read_volumes_for_test(
        kNeverHit, []() -> Volumes { throw std::runtime_error("listing failed"); }, echo_read);
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.enum_end == VolumeEnumEnd::Threw);
    CHECK(r.volumes.empty());
}

TEST_CASE("a never-returning volume read times out, then Abandoned, then recovers",
          "[bounded_os_call][agent]") {
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // A failing REQUIRE must not leave a worker wedged: it holds the process-wide slot.
    yuzu::test::ScopeExit opener{[&] {
        release();
        slot_recovered(); // a failing case must not leave the slot to the next one
    }};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto stalls = std::make_shared<std::atomic<int>>(0);
    // v0 answers; v1 never does. Whatever v0 read is not kept when the walk does not complete.
    const Read stalled = [opened = gate.get_future().share(), entered,
                          stalls](const std::string& name) -> VolumeFacts {
        if (name == "v1") {
            if (++*stalls == 1)
                entered->set_value();
            opened.wait();
        }
        return echo_read(name);
    };

    Volumes first;
    yuzu::test::must_return_within(10s, "volume read, never returns", [&] {
        first = read_volumes_for_test(200ms, listing(2), stalled);
    });
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.volumes.empty());
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    Volumes second;
    yuzu::test::must_return_within(10s, "volume read on an abandoned slot", [&] {
        second = read_volumes_for_test(kNeverHit, listing(2), stalled);
    });
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(second.volumes.empty());
    CHECK(stalls->load() == 1);

    release();
    REQUIRE(slot_recovered());
}

TEST_CASE("a volume read waits for a healthy one inside its deadline, then reads for itself",
          "[bounded_os_call][agent]") {
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // Declared BEFORE the guard: locals die in reverse order, so the guard opens the gate before an
    // async future's destructor waits for its call, and a failing REQUIRE fails at once.
    std::future<Volumes> first, second;
    yuzu::test::ScopeExit opener{[&] {
        release();
        slot_recovered();
    }};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto active = std::make_shared<std::atomic<int>>(0);
    auto most = std::make_shared<std::atomic<int>>(0);
    auto fast_calls = std::make_shared<std::atomic<int>>(0);
    const auto enter = [active, most] {
        const int now = ++*active;
        int seen = most->load();
        while (now > seen && !most->compare_exchange_weak(seen, now)) {}
    };
    const Read healthy = [opened = gate.get_future().share(), entered, active,
                          enter](const std::string& name) -> VolumeFacts {
        enter();
        entered->set_value();
        opened.wait();
        --*active;
        return echo_read(name);
    };
    const Read fast = [active, fast_calls, enter](const std::string& name) -> VolumeFacts {
        enter();
        ++*fast_calls;
        --*active;
        return echo_read(name);
    };

    first = std::async(std::launch::async,
                       [&] { return read_volumes_for_test(kNeverHit, listing(1), healthy); });
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    // A caller whose budget ends while the healthy read is still running is told Busy, keeps no
    // volume, and its reader never starts.
    Volumes short_budget;
    yuzu::test::must_return_within(10s, "volume read behind a healthy one, short budget", [&] {
        short_budget = read_volumes_for_test(200ms, listing(1), fast);
    });
    CHECK(short_budget.status == BoundedStatus::Busy);
    CHECK(short_budget.volumes.empty());
    CHECK(fast_calls->load() == 0);

    // One with budget waits for it and then reads for itself.
    second = std::async(std::launch::async,
                        [&] { return read_volumes_for_test(kNeverHit, listing(1), fast); });
    CHECK(second.wait_for(300ms) == std::future_status::timeout); // parked, not answered Busy
    release();
    const auto a = first.get();
    const auto b = second.get();
    REQUIRE(a.status == BoundedStatus::Completed);
    CHECK(a.volumes.size() == 1);
    REQUIRE(b.status == BoundedStatus::Completed);
    CHECK(b.volumes.size() == 1);
    CHECK(most->load() == 1); // never two readers at once
}

TEST_CASE("read_volume_names lists names with their mount points, and says how the listing ended",
          "[bounded_os_call][agent]") {
    const auto done = read_volume_names_for_test(kNeverHit, listing(3), echo_read);
    REQUIRE(done.status == BoundedStatus::Completed);
    CHECK(done.enum_end == VolumeEnumEnd::Complete);
    REQUIRE(done.volumes.size() == 3);
    CHECK(done.volumes[2].name == "v2");
    CHECK(done.volumes[2].mount_points == std::vector<std::string>{"v2"});

    const auto capped = read_volume_names_for_test(kNeverHit, listing(kMaxVolumes + 1), echo_read);
    REQUIRE(capped.status == BoundedStatus::Completed);
    CHECK(capped.enum_end == VolumeEnumEnd::Capped); // never a partial list that reads as the whole one
    CHECK(capped.volumes.size() == kMaxVolumes);
    CHECK(read_volume_names_for_test(kNeverHit, listing(kMaxVolumes), echo_read).enum_end == VolumeEnumEnd::Complete);

    const auto first = read_volume_names_for_test(kNeverHit, listing(0, VolumeEnumEnd::FirstFailed, 5), echo_read);
    REQUIRE(first.status == BoundedStatus::Completed);
    CHECK(first.enum_end == VolumeEnumEnd::FirstFailed);
    CHECK(first.enum_error == 5);
    CHECK(first.volumes.empty());

    const auto threw = read_volume_names_for_test(
        kNeverHit, []() -> Volumes { throw std::runtime_error("listing failed"); }, echo_read);
    CHECK(threw.status == BoundedStatus::Completed);
    CHECK(threw.enum_end == VolumeEnumEnd::Threw);
    CHECK(threw.volumes.empty());

    const auto unread = read_volume_names_for_test(
        kNeverHit, listing(2), [](const std::string& name) -> VolumeFacts {
            if (name == "v0")
                throw std::runtime_error("mount points failed");
            return echo_read(name);
        });
    REQUIRE(unread.volumes.size() == 2);
    CHECK(unread.volumes[0].unread); // one volume that throws is kept as unread, the other still answers
    CHECK(unread.volumes[1].mount_points == std::vector<std::string>{"v1"});
}

TEST_CASE("read_volume_names carries each volume's device name and its error through",
          "[bounded_os_call][agent]") {
    const auto done = read_volume_names_for_test(
        kNeverHit, listing(2), [](const std::string& name) {
            auto facts = echo_read(name);
            if (name == "v0")
                facts.device_name = "\\Device\\HarddiskVolume3";
            else
                facts.device_error = 2;
            return facts;
        });
    REQUIRE(done.status == BoundedStatus::Completed);
    REQUIRE(done.volumes.size() == 2);
    CHECK(done.volumes[0].device_name == "\\Device\\HarddiskVolume3");
    CHECK_FALSE(done.volumes[0].device_error.has_value());
    CHECK(done.volumes[1].device_name.empty());
    REQUIRE(done.volumes[1].device_error.has_value());
    CHECK(*done.volumes[1].device_error == 2);
}

TEST_CASE("read_volume_names keeps no volume past its deadline and its slot is not the volume walk's",
          "[bounded_os_call][agent]") {
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    yuzu::test::ScopeExit opener{[&] {
        release();
        names_slot_recovered();
        slot_recovered();
    }};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto stalls = std::make_shared<std::atomic<int>>(0);
    // v0 answers; v1 never does. What v0 read is not kept when the listing does not complete.
    const Read stalled = [opened = gate.get_future().share(), entered,
                          stalls](const std::string& name) -> VolumeFacts {
        if (name == "v1") {
            if (++*stalls == 1)
                entered->set_value();
            opened.wait();
        }
        return echo_read(name);
    };

    Volumes first;
    yuzu::test::must_return_within(10s, "volume names, never returns", [&] {
        first = read_volume_names_for_test(200ms, listing(2), stalled);
    });
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.volumes.empty());
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    Volumes second;
    yuzu::test::must_return_within(10s, "volume names on an abandoned slot", [&] {
        second = read_volume_names_for_test(kNeverHit, listing(2), stalled);
    });
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(second.volumes.empty());
    CHECK(stalls->load() == 1);

    // the volume walk has a slot of its own: a blocked names listing does not stop it
    CHECK(read_volumes_for_test(kNeverHit, listing(1), echo_read).status == BoundedStatus::Completed);

    release();
    REQUIRE(names_slot_recovered());
}

#ifndef _WIN32
TEST_CASE("read_volume_names answers Completed with no volume on a host that is not Windows",
          "[bounded_os_call][agent]") {
    const auto r = read_volume_names(yuzu::agent::win::kVolumeNamesDeadline);
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.enum_end == VolumeEnumEnd::Complete);
    CHECK(r.volumes.empty());
}

TEST_CASE("read_volumes answers Completed with no volume on a host that is not Windows",
          "[bounded_os_call][agent]") {
    const auto r = read_volumes(yuzu::agent::win::kVolumesDeadline);
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.enum_end == VolumeEnumEnd::Complete);
    CHECK(r.volumes.empty());
}
#endif

#ifdef _WIN32
// A smoke test of the real walk of this host's volumes. The D6 figure is a measurement made by hand
// on a real host and recorded in ADR-3008; a wall-clock assertion here would fail on a loaded runner.
TEST_CASE("read_volume_names lists this host's volumes by name and mount point and completes",
          "[bounded_os_call][agent]") {
    const auto r = read_volume_names(yuzu::agent::win::kVolumeNamesDeadline);
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.enum_end == VolumeEnumEnd::Complete);
    CHECK_FALSE(r.volumes.empty());
    bool named_letter = false;
    for (const auto& v : r.volumes) {
        CHECK_FALSE(v.name.empty());
        CHECK(v.extents.empty()); // no volume was opened
        CHECK(v.fstype.empty());
        // The object manager names the device of every volume that has a drive letter.
        const bool has_letter = std::any_of(v.mount_points.begin(), v.mount_points.end(), [](const auto& m) {
            return m.size() == 3 && m[1] == ':' && m[2] == '\\';
        });
        // A host may hold a lettered volume whose device query fails: it is reported, and the
        // case needs one lettered volume that does name its device.
        if (has_letter && v.device_error) {
            UNSCOPED_INFO(v.name << ": device query failed with " << *v.device_error);
        } else if (has_letter) {
            INFO(v.name);
            CHECK(v.device_name.starts_with("\\Device\\"));
            named_letter = true;
        }
    }
    CHECK(named_letter);
}

TEST_CASE("read_volumes reads this host's volumes and completes",
          "[bounded_os_call][agent]") {
    const auto r = read_volumes(yuzu::agent::win::kVolumesDeadline);
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.enum_end == VolumeEnumEnd::Complete);
    CHECK_FALSE(r.volumes.empty());
    for (const auto& v : r.volumes) {
        CHECK_FALSE(v.name.empty());
        CHECK(v.extents.size() <= yuzu::agent::win::kMaxVolumeExtents);
    }
}
#endif
