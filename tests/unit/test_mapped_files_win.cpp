/**
 * test_mapped_files_win.cpp -- the Windows side of the mapped-file read: the local-disk name
 * predicate, the returned-length name decode, and one process assembled over injected queries
 * (agents/shared/mapped_files_win.hpp). Fixtures only, so it runs on every host.
 */

#include <catch2/catch_test_macros.hpp>

#include <mapped_files_win.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

using namespace yuzu::shared;
using Status = WinRegion::Status;

namespace {

constexpr std::uint32_t kPid = 4242;
constexpr std::string_view kVolume = "\\Device\\HarddiskVolume3\\";

std::string on_disk(std::string_view leaf) { return std::string{kVolume} + std::string{leaf}; }

WinRegion image(std::uint64_t base, std::uint64_t allocation = 0) {
    return {.status = Status::ok, .base = base, .size = 0x1000, .image = true,
            .allocation_base = allocation != 0 ? allocation : base};
}

/// One process: regions in address order, then end of space; the name answers per allocation base
/// in order (the last repeats); the identity per name.
struct FakeProc {
    std::vector<WinRegion> regions{image(0x1000)};
    std::map<std::uint64_t, std::vector<std::optional<std::string>>> names{
        {0x1000, {on_disk("a.dll")}}};
    std::map<std::string, WinFileIdentity> identities{{on_disk("a.dll"), {11, 5}}};
    std::vector<WinLife> lives{{.created = 7}};
    std::uint32_t open_error{0};
    std::size_t life_calls{0}, region_calls{0}, name_calls{0};
    std::vector<std::string> opened;

    WinMappedSource source() {
        return {
            [this](std::uint32_t) { return open_error; },
            [this] { return lives[std::min(life_calls++, lives.size() - 1)]; },
            [this](std::uint64_t address) {
                ++region_calls;
                for (const auto& r : regions)
                    if (r.status == Status::failed || r.base >= address)
                        return r;
                return WinRegion{.status = Status::end_of_space};
            },
            [this](std::uint64_t base) {
                ++name_calls;
                auto& answers = names.at(base);
                auto answer = answers.front();
                if (answers.size() > 1)
                    answers.erase(answers.begin());
                return answer;
            },
            [this](const std::string& name) -> std::optional<WinFileIdentity> {
                opened.push_back(name);
                const auto it = identities.find(name);
                return it == identities.end() ? std::nullopt : std::optional{it->second};
            }};
    }
};

ProcessDescriptors run(FakeProc& fake, DescriptorBudget& budget) {
    return assemble_windows_mapped(kPid, std::uint64_t{7}, fake.source(), budget);
}

ProcessDescriptors run(FakeProc& fake) {
    DescriptorBudget budget;
    return run(fake, budget);
}

} // namespace

TEST_CASE("Windows mapped: only a HarddiskVolume name is on a local disk", "[mapped_files][agent]") {
    static_assert(nt_name_on_local_disk("\\Device\\HarddiskVolume3\\Windows\\a.dll"));
    static_assert(nt_name_on_local_disk("\\DEVICE\\harddiskvolume12\\a"));
    static_assert(!nt_name_on_local_disk("\\Device\\HarddiskVolume\\a"));
    static_assert(!nt_name_on_local_disk("\\Device\\HarddiskVolume3"));
    static_assert(!nt_name_on_local_disk("\\Device\\HarddiskVolume3x\\a"));
    static_assert(!nt_name_on_local_disk("\\Device\\Mup\\server\\share\\a.dll"));
    static_assert(!nt_name_on_local_disk("C:\\Windows\\a.dll"));
    static_assert(!nt_name_on_local_disk(""));
}

TEST_CASE("Windows mapped: a refused attribute open is permission_denied, any other failure is not",
          "[mapped_files][agent]") {
    CHECK(win_refused_open_outcome(0xC0000022u) == DescriptorHashOutcome::permission_denied);
    // Object name not found, and sharing violation.
    CHECK(win_refused_open_outcome(0xC0000034u) == DescriptorHashOutcome::path_unavailable);
    CHECK(win_refused_open_outcome(0xC0000043u) == DescriptorHashOutcome::path_unavailable);
}

TEST_CASE("Windows mapped: a name is decoded by the returned length", "[mapped_files][agent]") {
    const std::u16string buffer{u"\\a\u00e9\0zz", 6};
    CHECK(decode_mapped_name(buffer, 3) == "\\a\xc3\xa9");
    CHECK_FALSE(decode_mapped_name(buffer, 0));             // the call failed
    CHECK_FALSE(decode_mapped_name(buffer, buffer.size())); // full: maybe cut
    CHECK_FALSE(decode_mapped_name(buffer, 100));           // more than the buffer holds
    CHECK_FALSE(decode_mapped_name(buffer, 4));             // an embedded NUL
    const char16_t lone[] = {u'a', char16_t{0xD800}, u'b', u'c'};
    CHECK_FALSE(decode_mapped_name(std::u16string_view{lone, 4}, 3));
}

TEST_CASE("Windows mapped: two equal name reads record the identity", "[mapped_files][agent]") {
    FakeProc fake;
    fake.regions = {image(0x1000), image(0x2000, 0x1000), image(0x3000, 0x1000)};
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::complete);
    CHECK(p.start_token == 7);
    REQUIRE(p.rows.size() == 1);
    CHECK(*p.rows[0].name == on_disk("a.dll"));
    CHECK(p.rows[0].kind == DescriptorKind::mapped);
    CHECK(p.rows[0].object_id == 11);
    CHECK(p.rows[0].object_dev == 5);
    CHECK(fake.name_calls == 2); // regions of one allocation base ask the name once, twice to bind
    // A region that is not an image is not asked about.
    FakeProc data;
    data.regions[0].image = false;
    CHECK(run(data).rows.empty());
    CHECK(data.name_calls == 0);
}

TEST_CASE("Windows mapped: a name that is not bound to one file keeps identity 0",
          "[mapped_files][agent]") {
    FakeProc renamed; // the second name read differs
    renamed.names[0x1000] = {on_disk("a.dll"), on_disk("b.dll")};
    FakeProc unread_second;
    unread_second.names[0x1000] = {on_disk("a.dll"), std::nullopt};
    FakeProc no_identity;
    no_identity.identities.clear();
    FakeProc remote;
    remote.names[0x1000] = {std::string{"\\Device\\Mup\\server\\share\\a.dll"}};
    for (FakeProc* fake : {&renamed, &unread_second, &no_identity, &remote}) {
        const auto p = run(*fake);
        REQUIRE(p.rows.size() == 1);
        CHECK(p.rows[0].name.has_value());
        CHECK(p.rows[0].object_id == 0);
        CHECK(p.rows[0].object_dev == 0);
    }
    CHECK(remote.opened.empty()); // a remote name is never opened
}

TEST_CASE("Windows mapped: no identity is carried between processes", "[mapped_files][agent]") {
    FakeProc fake;
    DescriptorBudget budget;
    run(fake, budget);
    run(fake, budget);
    CHECK(fake.opened == std::vector<std::string>{on_disk("a.dll"), on_disk("a.dll")});
}

TEST_CASE("Windows mapped: one row per distinct file", "[mapped_files][agent]") {
    FakeProc fake;
    fake.regions = {image(0x1000), image(0x2000)};
    fake.names[0x2000] = {on_disk("a.dll")};
    CHECK(run(fake).rows.size() == 1);
}

TEST_CASE("Windows mapped: a failed first name read counts an unlisted mapping",
          "[mapped_files][agent]") {
    FakeProc fake;
    fake.names[0x1000] = {std::nullopt};
    const auto p = run(fake);
    CHECK(p.outcome == ProcessOutcome::partial_enumeration_error);
    CHECK(p.unlisted == 1);
    CHECK(p.rows.empty());
}

TEST_CASE("Windows mapped: a walk that cannot advance is an enumeration error with rows kept",
          "[mapped_files][agent]") {
    for (const std::uint64_t size : {std::uint64_t{0}, ~std::uint64_t{0} - 0x500}) {
        FakeProc fake;
        fake.regions = {image(0x1000), WinRegion{.status = Status::ok, .base = 0x2000, .size = size}};
        const auto p = run(fake);
        CHECK(p.outcome == ProcessOutcome::partial_enumeration_error);
        CHECK(p.unlisted == 1);
        CHECK(p.rows.size() == 1);
        CHECK(fake.region_calls == 2);
    }
}

TEST_CASE("Windows mapped: a failed region query is judged by the closing read",
          "[mapped_files][agent]") {
    FakeProc alive;
    auto source = alive.source();
    int calls = 0;
    source.region = [&](std::uint64_t) {
        return ++calls == 1 ? image(0x1000) : WinRegion{.status = Status::failed, .error = 87};
    };
    DescriptorBudget budget;
    const auto kept = assemble_windows_mapped(kPid, std::uint64_t{7}, source, budget);
    CHECK(kept.outcome == ProcessOutcome::partial_enumeration_error);
    CHECK(kept.unlisted == 1);
    CHECK(kept.rows.size() == 1);

    calls = 0;
    FakeProc gone;
    gone.lives = {{.created = 7}, {.created = 7, .exited = 1}};
    auto after_exit = gone.source();
    after_exit.region = source.region;
    DescriptorBudget left;
    const auto dropped = assemble_windows_mapped(kPid, std::uint64_t{7}, after_exit, left);
    CHECK(dropped.outcome == ProcessOutcome::changed_during_read);
    CHECK(dropped.rows.empty());
    CHECK(left.rows_left == kMaxDescriptorRows);
}

TEST_CASE("Windows mapped: the step cap and the deadline at step 64", "[mapped_files][agent]") {
    FakeProc fake;
    auto source = fake.source();
    std::size_t calls = 0;
    source.region = [&calls](std::uint64_t address) {
        ++calls;
        return WinRegion{.status = Status::ok, .base = address, .size = 1};
    };
    DescriptorBudget budget;
    CHECK(assemble_windows_mapped(kPid, std::uint64_t{7}, source, budget).outcome ==
          ProcessOutcome::partial_descriptor_cap);
    CHECK(calls == kMaxRegionSteps);

    calls = 0;
    DescriptorBudget late;
    int asked = 0;
    late.out_of_time = [&asked] { return ++asked > 1; };
    CHECK(assemble_windows_mapped(kPid, std::uint64_t{7}, source, late).outcome ==
          ProcessOutcome::partial_time_budget);
    CHECK(calls == 64);
    CHECK(late.stopped == ListOutcome::cut_time_budget);
}

TEST_CASE("Windows mapped: a spent deadline opens no file", "[mapped_files][agent]") {
    FakeProc fake;
    DescriptorBudget budget;
    int asked = 0;
    budget.out_of_time = [&asked] { return ++asked > 1; }; // spent before the identity read
    const auto p = run(fake, budget);
    CHECK(p.outcome == ProcessOutcome::partial_time_budget);
    CHECK(fake.opened.empty());
    CHECK(budget.stopped == ListOutcome::cut_time_budget);
}

TEST_CASE("Windows mapped: a name of 4,096 bytes is cut, one of 4,095 is not",
          "[mapped_files][agent]") {
    for (const std::size_t bytes : {kDescriptorNameCap - 1, kDescriptorNameCap}) {
        INFO(bytes);
        const bool cut = bytes == kDescriptorNameCap;
        FakeProc fake;
        fake.names = {{0x1000, {on_disk(std::string(bytes - kVolume.size(), 'a'))}}};
        const auto p = run(fake);
        CHECK(p.outcome == (cut ? ProcessOutcome::partial_name_cap : ProcessOutcome::complete));
        REQUIRE(p.rows.size() == 1);
        CHECK(p.rows[0].name.has_value() != cut);
    }
}

TEST_CASE("Windows mapped: refused, exited and the creation-time bracket",
          "[mapped_files][agent]") {
    FakeProc denied;
    denied.open_error = kWinAccessDenied;
    const auto refused = run(denied);
    CHECK(refused.outcome == ProcessOutcome::refused);
    CHECK(refused.refused == 1);
    CHECK(denied.region_calls == 0);

    FakeProc gone;
    gone.open_error = kWinInvalidParameter;
    CHECK(run(gone).outcome == ProcessOutcome::exited);

    FakeProc recycled;
    recycled.lives = {{.created = 8}};
    CHECK(run(recycled).outcome == ProcessOutcome::exited);
    CHECK(recycled.region_calls == 0);

    FakeProc changed;
    changed.lives = {{.created = 7}, {.created = 8}};
    DescriptorBudget budget;
    CHECK(run(changed, budget).outcome == ProcessOutcome::changed_during_read);
    CHECK(budget.rows_left == kMaxDescriptorRows);

    FakeProc unlisted;
    DescriptorBudget none;
    CHECK(assemble_windows_mapped(kPid, std::nullopt, unlisted.source(), none).outcome ==
          ProcessOutcome::exited);
}
