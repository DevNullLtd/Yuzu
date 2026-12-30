/**
 * test_certificates_governor.cpp -- the admission rule the certificates actions share (certificates_governor.hpp):
 * the family slot first, the device-load check second. Pure: the slot answer is a bool or a real hold of the
 * production slot, and the load check is a counting lambda. No clock, thread, file or sleep. Portable.
 *
 * The log cases capture spdlog into a string: the governor is a header compiled into this image, so the capture reaches it.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - the load check asked of a call the slot refused, or before the slot is judged, fails the slot-first case;
 *  - a device that reads busy but is not refused, or refused with the slot's reason, fails the device case;
 *  - a load check asked when none was supplied, or a call that is not admitted, fails the admitted case;
 *  - a slot refusal that carries the name of a coverage reason (`call_in_progress`), or a read's cause counted as a slot
 *    refusal, fails the counter cases; a device refusal that writes a second line beside the load line fails the
 *    one-line case;
 *  - a token that is not plain lower-case words logged as given, a failure not logged as a warning, or a start line at
 *    information level fails the log cases;
 *  - a trailer counted under another outcome, a total published for a key that did not change, a key that is left from an
 *    earlier process after `bind`, or a count published after `unbind` fails the counter cases.
 */
#include <catch2/catch_test_macros.hpp>

#include "certificates_governor.hpp"

#include "test_log_capture.hpp"

#include <yuzu/agent/action_slot.hpp>

#include <algorithm>
#include <cstddef>
#include <optional>
#include <chrono>
#include <future>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace cg = yuzu::certificates_governor;
using yuzu::agent::ActionSlotId;
using yuzu::agent::try_hold_action_slot;

TEST_CASE("governor admit: a refused slot answers action_in_progress before any load reading", "[certificates_governor]") {
    int load_readings = 0;
    const auto load = [&] {
        ++load_readings;
        return true;
    };
    CHECK(cg::admit(false, load) == "action_in_progress");
    CHECK(load_readings == 0);
    // the same through the production slot: the second hold of a family is the refused one
    const auto first = try_hold_action_slot(ActionSlotId::certificates_walk);
    REQUIRE(first);
    const auto second = try_hold_action_slot(ActionSlotId::certificates_walk);
    CHECK(cg::admit(static_cast<bool>(second), load) == "action_in_progress");
    CHECK(load_readings == 0);
    CHECK(cg::admit(static_cast<bool>(first), load) == "device_busy"); // the holder is admitted, then the load decides
    CHECK(load_readings == 1);
}

TEST_CASE("governor admit: a busy device answers device_busy once the slot admits", "[certificates_governor]") {
    int load_readings = 0;
    const auto busy = [&] {
        ++load_readings;
        return true;
    };
    CHECK(cg::admit(true, busy) == cg::busy::kDevice);
    CHECK(load_readings == 1);
}

TEST_CASE("governor admit: a call the slot and the load admit runs", "[certificates_governor]") {
    int load_readings = 0;
    const auto idle = [&] {
        ++load_readings;
        return false;
    };
    CHECK(cg::admit(true, idle).empty());
    CHECK(load_readings == 1);
    CHECK(cg::admit(true, {}).empty()); // no load check supplied: never busy
}

namespace {
/// What the governor logged while `fn` ran, at `level` and above.
template <class Fn> std::string logged_at(spdlog::level::level_enum level, Fn&& fn) {
    yuzu::test::LogCapture log(level);
    fn();
    log.stop();
    return log.text();
}
} // namespace

TEST_CASE("governor log: one fixed line per event, the action and the token only", "[certificates_governor][log]") {
    const std::string line = logged_at(spdlog::level::info, [] { cg::log_event("scan", "busy|action_in_progress"); });
    CHECK(line.find("certificates: scan busy|action_in_progress") != std::string::npos);
    // a reason is joined to its status, and "-" or nothing is no reason
    CHECK(logged_at(spdlog::level::info, [] { cg::log_answer("walk", "busy", "action_in_progress"); })
              .find("certificates: walk busy|action_in_progress") != std::string::npos);
    // no reason follows the status: the next character ends the line (a line feed, or a carriage return on Windows)
    const std::string bare = logged_at(spdlog::level::info, [] { cg::log_answer("walk", "busy", "-"); });
    const std::string head = "certificates: walk busy";
    const auto at = bare.find(head);
    REQUIRE(at != std::string::npos);
    REQUIRE(at + head.size() < bare.size());
    CHECK((bare[at + head.size()] == '\n' || bare[at + head.size()] == '\r'));
}

TEST_CASE("governor log: a slice a read of which did not answer writes one info line with the cause and nothing else",
          "[certificates_governor][log]") {
    for (const char* cause : {"deadline_exceeded", "call_in_progress", "abandoned_call_pending"}) {
        const std::string out = logged_at(spdlog::level::info, [&] { cg::log_unanswered("walk", cause); });
        INFO(cause);
        CHECK(out.find(std::string("certificates: walk unanswered|") + cause) != std::string::npos);
        CHECK(std::ranges::count(out, '\n') == 1);
    }
    // the cause is a log token: text that is not plain lower-case words is logged as `unlisted`
    CHECK(logged_at(spdlog::level::info, [] { cg::log_unanswered("walk", "/etc/passwd secret"); }).find("unlisted") != std::string::npos);
    CHECK(logged_at(spdlog::level::info, [] { cg::log_unanswered("walk", "/etc/passwd secret"); }).find("passwd") == std::string::npos);
}

TEST_CASE("governor load check: a reading that did not finish refuses the call, and a finished clear one admits it",
          "[certificates_governor][load]") {
    namespace fsr = yuzu::shared::file_search;
    using Reading = std::optional<yuzu::shared::DeviceLoadReading>;
    const auto sleep = [](std::chrono::milliseconds) {};
    const auto clear = [] {
        yuzu::shared::DeviceLoadReading r;
        r.cpu_pct = 5;
        r.disk_ms = 1;
        r.memory_pct = 10;
        return Reading{r};
    };
    // the check as the plugin makes it: a tracker over the watch's reader, then the watch's verdict
    struct Verdict {
        bool tracker_busy, refused, unfinished;
        std::string log;
    };
    const auto check = [&](cg::LoadWatch::Read read) {
        Verdict v{};
        v.log = logged_at(spdlog::level::info, [&] {
            cg::LoadWatch watch(std::move(read));
            fsr::LoadTracker load(fsr::LoadLimits{}, watch.reader(), 0);
            v.tracker_busy = load.precheck(sleep);
            v.refused = cg::refused_by_load("scan", v.tracker_busy, watch);
            v.unfinished = watch.unfinished();
        });
        return v;
    };

    // a reader that never finishes: the tracker reads it as every signal unchecked (not busy), the watch refuses the call
    const Verdict hung = check([] { return Reading{}; });
    CHECK_FALSE(hung.tracker_busy);
    CHECK(hung.unfinished);
    CHECK(hung.refused);
    CHECK(hung.log.find("certificates: scan device busy, load reading unfinished, answered busy") != std::string::npos);
    CHECK(std::ranges::count(hung.log, '\n') == 1); // the refusal's one line

    // the control: a reader that finishes and reads clear admits the call and writes nothing
    const Verdict fine = check(clear);
    CHECK_FALSE(fine.tracker_busy);
    CHECK_FALSE(fine.unfinished);
    CHECK_FALSE(fine.refused);
    CHECK(fine.log.empty());

    // the last reading decides: a baseline reading that did not finish, then one that did, admits the call
    int reads = 0;
    const Verdict recovered = check([&] { return ++reads == 1 ? Reading{} : clear(); });
    CHECK(reads == 2);
    CHECK_FALSE(recovered.refused);
    // ... and the reverse: a first reading that finished and a second that did not refuses it
    reads = 0;
    const Verdict lost = check([&] {
        ++reads;
        if (reads == 1) {
            yuzu::shared::DeviceLoadReading r;
            r.memory_pct = 10; // no rates: the baseline, so the check takes a second reading
            return Reading{r};
        }
        return Reading{};
    });
    CHECK(reads == 2);
    CHECK(lost.refused);

    // a busy device is refused by the tracker, and its line is the load line the caller writes, not this one
    const Verdict busy = check([] {
        yuzu::shared::DeviceLoadReading r;
        r.cpu_pct = 99;
        r.disk_ms = 1;
        r.memory_pct = 10;
        return Reading{r};
    });
    CHECK(busy.tracker_busy);
    CHECK(busy.refused);
    CHECK(busy.log.empty());

    // admission: a call the slot admitted whose load reading did not finish is answered busy|device_busy
    cg::LoadWatch watch([] { return Reading{}; });
    fsr::LoadTracker load(fsr::LoadLimits{}, watch.reader(), 0);
    CHECK(cg::admit(true, [&] { return cg::refused_by_load("walk", load.precheck(sleep), watch); }) == cg::busy::kDevice);
}

TEST_CASE("governor hold stamp: a refused call reads how long the holder has had the slot", "[certificates_governor]") {
    using std::chrono::milliseconds;
    using std::chrono::seconds;
    cg::HeldSince since;
    const auto t0 = cg::SteadyClock::time_point(std::chrono::hours(1));
    CHECK_FALSE(cg::HoldStamp(since, false, t0).held_for().has_value()); // no stamp: no age
    {
        const cg::HoldStamp holder(since, true, t0);
        CHECK_FALSE(holder.held_for().has_value()); // the holder reports no age of its own
        CHECK(cg::HoldStamp(since, false, t0 + seconds(61)).held_for() == std::optional<milliseconds>{seconds(61)});
        CHECK(since.age(t0 + seconds(90)) == std::optional<milliseconds>{seconds(90)}); // a refused call leaves the stamp
        CHECK(since.age(t0 - seconds(1)) == std::optional<milliseconds>{milliseconds(0)}); // never negative
    }
    CHECK_FALSE(since.age(t0 + seconds(90)).has_value()); // the holder cleared it on its way out
}

TEST_CASE("governor log: a held slot's busy line carries held_ms as a number, and no other line does",
          "[certificates_governor][log]") {
    const std::optional<std::chrono::milliseconds> held{61000};
    const auto line = [&](const char* status, const char* reason, std::optional<std::chrono::milliseconds> h) {
        return logged_at(spdlog::level::info, [&] { cg::log_answer("walk", status, reason, h); });
    };
    CHECK(line("busy", "action_in_progress", held).find("certificates: walk busy|action_in_progress held_ms=61000") !=
          std::string::npos);
    CHECK(line("busy", "action_in_progress", std::nullopt).find("held_ms") == std::string::npos);
    CHECK(line("busy", "call_in_progress", held).find("held_ms") == std::string::npos); // a read's cause, not the slot
    CHECK(line("invalid", "bad_cursor", held).find("held_ms") == std::string::npos);
}

TEST_CASE("governor log: a refusal is one line, whichever check refused", "[certificates_governor][log]") {
    namespace fsr = yuzu::shared::file_search;
    const auto lines = [](const std::string& text) {
        return static_cast<int>(std::count(text.begin(), text.end(), '\n'));
    };
    // the slot refused: the answer line is the one line
    CHECK(lines(logged_at(spdlog::level::trace,
                          [] { cg::log_answer("scan", "busy", "action_in_progress", std::chrono::milliseconds(5)); })) == 1);
    // the load check refused: the load line names the answer and the signals, and the answer writes none
    fsr::LoadReport busy;
    busy.refused = true;
    busy.busy = fsr::kLoadCpu;
    busy.last_busy = fsr::kLoadCpu;
    busy.last_busy_reading.cpu_pct = 95.0;
    const std::string both = logged_at(spdlog::level::trace, [&] {
        cg::log_load("scan", busy, "busy");
        cg::log_answer("scan", "busy", "device_busy");
    });
    CHECK(lines(both) == 1);
    CHECK(both.find("device busy") != std::string::npos);
    CHECK(both.find("busy|device_busy") == std::string::npos);
}

TEST_CASE("governor log: a path, a cursor, a row or an exception's text is never logged", "[certificates_governor][log]") {
    for (const char* text : {"/etc/ssl/certs/ca.pem", "cd1.AAAA.00000000000000000000000000000000", "cert|abcd|CN=Example|12",
                             "C:\\Users\\jsmith\\b.pfx", "an exception what()", ""}) {
        INFO(text);
        const std::string out = logged_at(spdlog::level::trace, [&] {
            cg::log_event("discover", text);
            cg::log_answer("discover", "internal_error", text);
            cg::log_event(text, "start");
        });
        if (*text != '\0')
            CHECK(out.find(text) == std::string::npos);
        CHECK(out.find("certificates: discover unlisted") != std::string::npos);
    }
}

TEST_CASE("governor log: a failure and an undelivered secret are warnings, a busy answer information, a start a debug line",
          "[certificates_governor][log]") {
    const auto at_warn = [](auto&& event) { return logged_at(spdlog::level::warn, event); };
    CHECK(at_warn([] { cg::log_answer("walk", "internal_error", "slice_failed"); }).find("internal_error|slice_failed") !=
          std::string::npos);
    CHECK(at_warn([] { cg::log_answer("scan", "invalid", "secret_not_delivered"); }).find("invalid|secret_not_delivered") !=
          std::string::npos);
    CHECK(at_warn([] { cg::log_answer("scan", "invalid", "bad_cursor"); }).empty()); // the caller's own mistake
    CHECK(at_warn([] { cg::log_answer("walk", "busy", "action_in_progress"); }).empty());
    const auto at_info = [](auto&& event) { return logged_at(spdlog::level::info, event); };
    CHECK_FALSE(at_info([] { cg::log_answer("walk", "busy", "action_in_progress"); }).empty());
    CHECK(at_info([] { cg::log_event("walk", "start"); }).empty());
    CHECK(at_info([] { cg::log_answer("walk", "ok", ""); }).empty()); // a plain ok answer is a debug line
    CHECK_FALSE(logged_at(spdlog::level::debug, [] { cg::log_event("walk", "start"); }).empty());
}

TEST_CASE("governor log: a load check that refused or slowed a slice logs its signals, and a quiet one logs nothing",
          "[certificates_governor][log]") {
    namespace fsr = yuzu::shared::file_search;
    fsr::LoadReport busy;
    busy.refused = true;
    busy.busy = fsr::kLoadCpu;
    busy.last_busy = fsr::kLoadCpu;
    busy.last_busy_reading.cpu_pct = 95.0;
    const std::string line = logged_at(spdlog::level::info, [&] { cg::log_load("walk", busy, "busy"); });
    CHECK(line.find("certificates: walk device busy, not started, answered busy: cpu (cpu=95.0") != std::string::npos);
    CHECK(logged_at(spdlog::level::trace, [] { cg::log_load("walk", fsr::LoadReport{}, "ok"); }).empty());
}

TEST_CASE("governor counters: every trailer is counted under the one outcome it names, and a pair the trailer does not make under none",
          "[certificates_governor][counters]") {
    using O = cg::Outcome;
    CHECK(cg::outcome_of("ok", "", true) == O::ok);
    CHECK(cg::outcome_of("ok", "", false) == O::gapped);
    CHECK(cg::outcome_of("busy", "action_in_progress", false) == O::busy_slot);
    CHECK(cg::outcome_of("busy", "device_busy", false) == O::busy_device);
    CHECK(cg::outcome_of("invalid", "bad_cursor", false) == O::invalid);
    CHECK(cg::outcome_of("invalid", "secret_not_delivered", false) == O::secret_refused);
    CHECK(cg::outcome_of("internal_error", "slice_failed", false) == O::failed);
    CHECK(cg::outcome_of("internal_error", "action_failed", false) == O::failed);
    CHECK(cg::outcome_of("refused", "place_changed", false) == O::invalid); // a delete that changed nothing
    CHECK(cg::outcome_of("failed", "delete_unverified", false) == O::failed); // a delete the OS did not answer as asked
    CHECK_FALSE(cg::outcome_of("busy", "something_else", false).has_value());
    for (const char* cause : {"call_in_progress", "deadline_exceeded", "abandoned_call_pending"})
        CHECK_FALSE(cg::outcome_of("busy", cause, false).has_value()); // a read's cause is no admission
    CHECK_FALSE(cg::outcome_of("partial", "", false).has_value());
    CHECK_FALSE(cg::outcome_of("", "", true).has_value());
}

TEST_CASE("governor counters: eight keys the host's bridge accepts, one total per outcome, published only when it changes",
          "[certificates_governor][counters]") {
    // the bridge's caps (docs/observability-conventions.md): at most eight keys, `heartbeat.` and [a-z0-9_]{1,32}
    std::set<std::string> distinct;
    for (const char* key : cg::kHeartbeatKeys) {
        const std::string k(key);
        REQUIRE(k.rfind("heartbeat.", 0) == 0);
        const std::string tail = k.substr(10);
        CHECK((tail.size() >= 1 && tail.size() <= 32));
        for (const char c : tail)
            CHECK(((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'));
        distinct.insert(k);
    }
    CHECK(distinct.size() == cg::kOutcomeCount);

    std::map<std::string, std::string> kv{{"heartbeat.ok", "41"}, {"heartbeat.failed", "9"}}; // left by an earlier process
    std::vector<std::string> writes;
    const cg::Heartbeat::SetFn set = [&](const char* key, const std::string& value) {
        kv[key] = value;
        writes.push_back(std::string(key) + "=" + value);
        return true;
    };
    const cg::Heartbeat::DeleteFn remove = [&](const char* key) { kv.erase(key); };
    cg::Heartbeat beat;
    beat.bind(set, remove);
    CHECK(kv.empty()); // a key is absent until its event happens
    CHECK(writes.empty());

    beat.count_answer("ok", "", true);
    beat.count_answer("ok", "", true);
    beat.count_answer("ok", "", false);
    beat.count_answer("busy", "action_in_progress", false);
    beat.count_answer("busy", "device_busy", false);
    beat.count_answer("invalid", "bad_cursor", false);
    beat.count_answer("invalid", "secret_not_delivered", false);
    beat.count_answer("internal_error", "slice_failed", false);
    beat.count(cg::Outcome::load_yield);
    beat.count_answer("partial", "", false); // not a trailer of this plugin: nothing counted
    CHECK(kv.size() == cg::kOutcomeCount);
    CHECK(kv["heartbeat.ok"] == "2");
    for (const char* key : {"heartbeat.gapped", "heartbeat.busy_slot", "heartbeat.busy_device", "heartbeat.invalid",
                            "heartbeat.secret_refused", "heartbeat.failed", "heartbeat.load_yields"})
        CHECK(kv[key] == "1");
    CHECK(writes.size() == 9); // one write per counted event, none for the pair that is not counted
    CHECK(beat.total(cg::Outcome::ok) == 2);
    // a value is a decimal number and fits the bridge's 64 bytes
    for (const auto& [key, value] : kv)
        CHECK((!value.empty() && value.size() <= 64 && value.find_first_not_of("0123456789") == std::string::npos));

    // a stopped plugin publishes nothing, and a new `bind` restarts at zero
    beat.unbind();
    const std::size_t before = writes.size();
    beat.count(cg::Outcome::ok);
    CHECK(writes.size() == before);
    beat.bind(set, remove);
    CHECK(kv.empty());
    CHECK(beat.total(cg::Outcome::ok) == 0);
    beat.count(cg::Outcome::failed);
    CHECK(kv.size() == 1);
    CHECK(kv["heartbeat.failed"] == "1");
}

TEST_CASE("governor counters: a write the host refuses is made again with the next count", "[certificates_governor][counters]") {
    std::map<std::string, std::string> kv;
    int refusals = 1;
    cg::Heartbeat beat;
    beat.bind(
        [&](const char* key, const std::string& value) {
            if (refusals > 0) {
                --refusals;
                return false;
            }
            kv[key] = value;
            return true;
        },
        {});
    beat.count(cg::Outcome::ok);
    CHECK(kv.empty());
    beat.count(cg::Outcome::failed); // the refused total goes out with the next one
    CHECK(kv["heartbeat.ok"] == "1");
    CHECK(kv["heartbeat.failed"] == "1");
}

TEST_CASE("governor counters: a host write that blocks holds back its own thread only, and the keys go out in key order",
          "[certificates_governor][counters]") {
    std::vector<std::string> writes;
    std::promise<void> in_write, release;
    std::shared_future<void> released = release.get_future().share();
    bool first = true;
    cg::Heartbeat beat;
    beat.bind(
        [&](const char* key, const std::string& value) {
            if (std::exchange(first, false)) {
                in_write.set_value(); // the publisher is inside the host's write
                released.wait();
            }
            writes.push_back(std::string(key) + "=" + value);
            return true;
        },
        {});
    std::future<void> publisher = std::async(std::launch::async, [&] { beat.count(cg::Outcome::busy_slot); });
    in_write.get_future().wait();
    // the publisher is blocked in the host: counts from other threads add to their totals and return, whatever they follow
    std::future<void> others = std::async(std::launch::async, [&] {
        beat.count(cg::Outcome::failed); // key 6, counted before key 0 ...
        beat.count(cg::Outcome::ok);
        beat.count(cg::Outcome::failed);
    });
    REQUIRE(others.wait_for(std::chrono::seconds(30)) == std::future_status::ready); // a hang guard, not a measured time
    CHECK(beat.total(cg::Outcome::failed) == 2);
    CHECK(beat.total(cg::Outcome::ok) == 1);
    CHECK(writes.empty());
    release.set_value();
    publisher.get();
    others.get();
    // the running publisher wrote what was counted meanwhile, in the order of the keys: busy_slot first (its own pass),
    // then ok before failed, each at its latest total
    CHECK(writes == std::vector<std::string>{"heartbeat.busy_slot=1", "heartbeat.ok=1", "heartbeat.failed=2"});
    // the control: the same counts made one after the other write one key each
    writes.clear();
    first = false;
    beat.count(cg::Outcome::gapped);
    CHECK(writes == std::vector<std::string>{"heartbeat.gapped=1"});
}
