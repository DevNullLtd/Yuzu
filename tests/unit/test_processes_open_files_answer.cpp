/**
 * test_processes_open_files_answer.cpp -- what the processes plugin's `open_files` action decides
 * from a descriptor listing and the hashes of its files (processes_open_files_answer.hpp).
 */

#include <catch2/catch_test_macros.hpp>

#include <processes_open_files_answer.hpp>

#include <chrono>
#include <map>
#include <string>
#include <vector>

namespace pr = yuzu::processes;
using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::DescriptorHashRead;
using yuzu::shared::DescriptorHashOutcome;

namespace {

DescriptorHashRead digest(std::string hex) {
    DescriptorHashRead read;
    read.status = BoundedStatus::Completed;
    read.outcome = DescriptorHashOutcome::ok;
    read.hex = std::move(hex);
    return read;
}

DescriptorHashRead refused(DescriptorHashOutcome outcome) {
    DescriptorHashRead read;
    read.status = BoundedStatus::Completed;
    read.outcome = outcome;
    return read;
}

DescriptorHashRead unanswered(BoundedStatus status) {
    DescriptorHashRead read;
    read.status = status;
    return read;
}

/// What a call was asked.
struct Asked {
    std::uint64_t max_bytes{0};
    std::chrono::milliseconds deadline{0};
};

} // namespace

TEST_CASE("open_files hash: a digest passes through and costs nothing", "[processes][agent]") {
    yuzu::shared::HelperBudget budget{2};
    std::vector<Asked> asked;
    const auto hash = pr::hash_descriptor_within(budget, 120000ms, [&](std::uint64_t bytes,
                                                                          std::chrono::milliseconds d) {
        asked.push_back({bytes, d});
        return digest(std::string(64, 'a'));
    });
    CHECK(hash.field == std::string(64, 'a'));
    CHECK_FALSE(hash.budget_cut);
    REQUIRE(asked.size() == 1);
    CHECK(budget.stuck() == 0);
}

TEST_CASE("open_files hash: the deadline is the core's rule for the limit, never more than the time left",
          "[processes][agent]") {
    for (const auto left : {2001ms, 3000ms, 30000ms, 120000ms, 130000ms, 600000ms}) {
        yuzu::shared::HelperBudget budget{2};
        std::vector<Asked> asked;
        (void)pr::hash_descriptor_within(budget, left, [&](std::uint64_t bytes, std::chrono::milliseconds d) {
            asked.push_back({bytes, d});
            return digest(std::string(64, 'b'));
        });
        INFO(left.count());
        REQUIRE(asked.size() == 1);
        CHECK(asked[0].max_bytes == yuzu::agent::descriptor_hash_bytes_within(left));
        CHECK(asked[0].deadline == yuzu::agent::descriptor_hash_deadline(asked[0].max_bytes));
        CHECK(asked[0].deadline <= left);
        CHECK(asked[0].max_bytes <= yuzu::agent::kDescriptorHashByteCeiling);
    }
    // A fresh 120 s action: 472 MiB.
    yuzu::shared::HelperBudget budget{2};
    std::uint64_t limit = 0;
    (void)pr::hash_descriptor_within(budget, 120000ms, [&](std::uint64_t bytes, std::chrono::milliseconds) {
        limit = bytes;
        return digest(std::string(64, 'c'));
    });
    CHECK(limit == std::uint64_t{472} * 1024 * 1024);
}

TEST_CASE("open_files hash: at or under the base deadline nothing starts", "[processes][agent]") {
    for (const auto left : {-5ms, 0ms, 1ms, 1999ms, 2000ms}) {
        yuzu::shared::HelperBudget budget{2};
        bool called = false;
        const auto hash = pr::hash_descriptor_within(budget, left, [&](std::uint64_t, std::chrono::milliseconds) {
            called = true;
            return digest(std::string(64, 'd'));
        });
        INFO(left.count());
        CHECK_FALSE(called);
        CHECK(hash.field == "hash_unavailable:skipped");
        CHECK(hash.budget_cut);
        CHECK(budget.stuck() == 0);
    }
}

TEST_CASE("open_files hash: the third call is never made after two that did not complete",
          "[processes][agent]") {
    yuzu::shared::HelperBudget budget{2};
    int calls = 0;
    const auto call = [&](std::uint64_t, std::chrono::milliseconds) {
        ++calls;
        return unanswered(BoundedStatus::TimedOut);
    };
    CHECK(pr::hash_descriptor_within(budget, 120000ms, call).field == "hash_unavailable:deadline_exceeded");
    CHECK(pr::hash_descriptor_within(budget, 120000ms, call).field == "hash_unavailable:deadline_exceeded");
    CHECK(calls == 2);
    const auto third = pr::hash_descriptor_within(budget, 120000ms, call);
    CHECK(calls == 2);
    CHECK(third.field == "hash_unavailable:skipped");
    CHECK(third.budget_cut);
}

TEST_CASE("open_files hash: a call that was refused or abandoned carries its bounded cause",
          "[processes][agent]") {
    struct Case {
        BoundedStatus status;
        const char* field;
    };
    for (const Case c : {Case{BoundedStatus::Busy, "hash_unavailable:call_in_progress"},
                         Case{BoundedStatus::Abandoned, "hash_unavailable:abandoned_call_pending"},
                         Case{BoundedStatus::Rejected, "hash_unavailable:deadline_exceeded"}}) {
        yuzu::shared::HelperBudget budget{2};
        const auto hash = pr::hash_descriptor_within(budget, 120000ms, [&](std::uint64_t, std::chrono::milliseconds) {
            return unanswered(c.status);
        });
        CHECK(hash.field == c.field);
        CHECK_FALSE(hash.budget_cut);
        CHECK(budget.stuck() == 1);
    }
}

TEST_CASE("open_files hash: a refusal that completed costs the cap nothing", "[processes][agent]") {
    yuzu::shared::HelperBudget budget{2};
    for (int i = 0; i < 5; ++i) {
        const auto hash = pr::hash_descriptor_within(budget, 120000ms, [](std::uint64_t, std::chrono::milliseconds) {
            return refused(DescriptorHashOutcome::permission_denied);
        });
        CHECK(hash.field == "hash_unavailable:permission_denied");
        CHECK_FALSE(hash.budget_cut);
    }
    CHECK(budget.stuck() == 0);
}

TEST_CASE("open_files hash: too_large under a limit the time left set is a budget cut, not under the ceiling's",
          "[processes][agent]") {
    yuzu::shared::HelperBudget budget{2};
    const auto too_large = [](std::uint64_t, std::chrono::milliseconds) {
        return refused(DescriptorHashOutcome::too_large);
    };
    const auto reduced = pr::hash_descriptor_within(budget, 30000ms, too_large);
    CHECK(reduced.field == "hash_unavailable:too_large");
    CHECK(reduced.budget_cut);
    // With the time for the ceiling, a file over it is simply too large.
    const auto whole = pr::hash_descriptor_within(budget, 130000ms, too_large);
    CHECK(whole.field == "hash_unavailable:too_large");
    CHECK_FALSE(whole.budget_cut);
}

// ── the answer from a listing ───────────────────────────────────────────────

namespace {

using yuzu::shared::DescriptorKind;
using yuzu::shared::EndpointState;
using yuzu::shared::FieldCause;
using yuzu::shared::LinkState;
using yuzu::shared::ListOutcome;
using yuzu::shared::OpenDescriptor;
using yuzu::shared::OpenDescriptorList;
using yuzu::shared::ProcessDescriptors;
using yuzu::shared::ProcessOutcome;
using V = pr::FilterVerdict;

const std::string kDigest(64, 'a');
const std::string kOther(64, 'b');

std::vector<std::string> fields_of(std::string_view row) {
    std::vector<std::string> out(1);
    for (std::size_t i = 0; i < row.size(); ++i) {
        if (row[i] == '\\' && i + 1 < row.size() && row[i + 1] == '|')
            out.back() += row[++i];
        else if (row[i] == '|')
            out.emplace_back();
        else
            out.back() += row[i];
    }
    return out;
}

OpenDescriptor file(std::uint64_t number, std::string name) {
    OpenDescriptor d;
    d.number = number;
    d.kind = DescriptorKind::file;
    d.name = std::move(name);
    d.link_state = LinkState::linked;
    return d;
}

OpenDescriptor other_kind(std::uint64_t number, DescriptorKind kind, std::string name) {
    OpenDescriptor d = file(number, std::move(name));
    d.kind = kind;
    return d;
}

ProcessDescriptors process(std::uint32_t pid, std::vector<OpenDescriptor> rows,
                           ProcessOutcome outcome = ProcessOutcome::complete) {
    ProcessDescriptors p;
    p.pid = pid;
    p.start_token = 1000 + pid;
    p.outcome = outcome;
    p.rows = std::move(rows);
    return p;
}

OpenDescriptorList listing(std::vector<ProcessDescriptors> processes) {
    OpenDescriptorList list;
    list.outcome = ListOutcome::listed;
    list.processes = std::move(processes);
    return list;
}

pr::DosPath as_is(std::string_view name) { return {std::string{name}, false}; }

/// The hash a test file answers: the digest of its descriptor number when `by_number` holds one,
/// else `field`.
struct Hashes {
    std::string field = kDigest;
    bool budget_cut = false;
    std::map<std::uint64_t, std::string> by_number;
    std::vector<std::uint64_t> asked;
    pr::DescriptorHash operator()(const ProcessDescriptors&, const OpenDescriptor& d) {
        asked.push_back(d.number);
        const auto own = by_number.find(d.number);
        return {own == by_number.end() ? field : own->second, budget_cut};
    }
};

pr::OpenFilesAnswer answer(const OpenDescriptorList& list, const pr::Filters& filters, Hashes& hashes,
                           bool map_complete = true,
                           BoundedStatus status = BoundedStatus::Completed,
                           std::size_t max_bytes = pr::kOpenFilesMaxBytes) {
    return pr::build_open_files_answer(status, list, filters, map_complete, as_is,
                                       [&hashes](const ProcessDescriptors& p, const OpenDescriptor& d) {
                                           return hashes(p, d);
                                       },
                                       max_bytes);
}

pr::Filters filters_of(std::initializer_list<std::pair<const char*, std::string>> pairs) {
    const auto parsed = pr::parse_filters(
        [&pairs](std::string_view key) -> std::string_view {
            for (const auto& [k, v] : pairs)
                if (key == k)
                    return v;
            return {};
        },
        pr::kFilterKeys);
    REQUIRE(parsed.has_value());
    return *parsed;
}

std::vector<std::string> summary_of(const pr::OpenFilesAnswer& out) {
    REQUIRE_FALSE(out.rows.empty());
    return fields_of(out.rows.back());
}

} // namespace

TEST_CASE("open_files answer: a complete listing writes every row and a complete summary",
          "[processes][agent]") {
    Hashes hashes;
    const auto list = listing({process(10, {file(3, "/etc/hosts"),
                                            other_kind(4, DescriptorKind::pipe, "pipe:[1]")}),
                               process(11, {file(5, "/tmp/x")})});
    const auto out = answer(list, {}, hashes);
    REQUIRE(out.rows.size() == 4);
    CHECK(out.rows[0].starts_with("descriptor|10|3|file|/etc/hosts|linked|" + kDigest));
    CHECK(out.rows[1].starts_with("descriptor|10|4|pipe|pipe:[1]|linked||")); // not hashed
    CHECK(out.rows[2].starts_with("descriptor|11|5|file|/tmp/x|"));
    const auto summary = summary_of(out);
    CHECK(summary[0] == "summary");
    CHECK(summary[14] == "complete");
    CHECK(summary[15].empty());
    CHECK(summary[16] == "2");
    CHECK(summary[17] == "0");
    CHECK(summary[18] == "3");
    CHECK(summary[19] == "0");
    CHECK(out.provenance.empty());
    CHECK(hashes.asked == std::vector<std::uint64_t>{3, 5}); // only files are hashed
}

TEST_CASE("open_files answer: an empty match on a complete listing is a complete answer",
          "[processes][agent]") {
    Hashes hashes;
    const auto out = answer(listing({process(10, {file(3, "/etc/hosts")})}),
                            filters_of({{"path", "/nowhere"}}), hashes);
    REQUIRE(out.rows.size() == 1);
    CHECK(summary_of(out)[14] == "complete");
    CHECK(out.provenance.empty());
    CHECK(hashes.asked.empty()); // the path filter ruled the file out before any hash
}

TEST_CASE("open_files answer: the pid, kind and path filters run before any hash", "[processes][agent]") {
    Hashes hashes;
    const auto list = listing({process(10, {file(3, "/var/log/a.log"), file(4, "/etc/b.conf"),
                                            other_kind(5, DescriptorKind::directory, "/var")}),
                               process(11, {file(6, "/var/log/c.log")})});
    auto out = answer(list, filters_of({{"path", "/VAR/log"}}), hashes);
    REQUIRE(out.rows.size() == 3);
    CHECK(out.rows[0].starts_with("descriptor|10|3|"));
    CHECK(out.rows[1].starts_with("descriptor|11|6|"));
    CHECK(hashes.asked == std::vector<std::uint64_t>{3, 6});

    hashes.asked.clear();
    out = answer(list, filters_of({{"kind", "directory"}}), hashes);
    REQUIRE(out.rows.size() == 2);
    CHECK(out.rows[0].starts_with("descriptor|10|5|directory|/var|"));
    CHECK(hashes.asked.empty());

    out = answer(list, filters_of({{"pid", "11"}}), hashes);
    REQUIRE(out.rows.size() == 2);
    CHECK(out.rows[0].starts_with("descriptor|11|6|"));
    CHECK(summary_of(out)[16] == "1");
}

TEST_CASE("open_files answer: a path or a digest finds its row in the other process", "[processes][agent]") {
    Hashes hashes;
    hashes.by_number = {{3, kDigest}, {5, kOther}, {6, std::string(64, 'c')}};
    const auto list = listing({process(10, {file(3, "/var/a")}),
                               process(11, {file(5, "/var/b"), file(6, "/var/c")})});

    // The path finds descriptor 5 of the second process, and nothing else is hashed.
    auto out = answer(list, filters_of({{"path", "/var/b"}}), hashes);
    REQUIRE(out.rows.size() == 2);
    CHECK(out.rows[0].starts_with("descriptor|11|5|file|/var/b|linked|" + kOther));
    CHECK(hashes.asked == std::vector<std::uint64_t>{5});
    CHECK(summary_of(out)[14] == "complete");

    // The digest finds the same row through the hash each file answers.
    hashes.asked.clear();
    out = answer(list, filters_of({{"sha256", kOther}}), hashes);
    REQUIRE(out.rows.size() == 2);
    CHECK(out.rows[0].starts_with("descriptor|11|5|file|/var/b|linked|" + kOther));
    CHECK(hashes.asked == std::vector<std::uint64_t>{3, 5, 6});
    CHECK(summary_of(out)[14] == "complete");
}

TEST_CASE("open_files answer: one cause in two processes is named once", "[processes][agent]") {
    Hashes hashes;
    auto list = listing({process(10, {file(3, "/a")}), process(11, {file(4, "/b")})});
    list.processes[0].stalled = 1;
    list.processes[1].stalled = 2;
    auto out = answer(list, {}, hashes);
    CHECK(summary_of(out)[15] == "handles_stalled");
    CHECK(out.provenance == "processes:open_files:handles_stalled");

    list = listing({process(10, {}, ProcessOutcome::refused), process(11, {}, ProcessOutcome::refused)});
    out = answer(list, {}, hashes);
    CHECK(summary_of(out)[15] == "process_refused");
    CHECK(out.provenance == "processes:open_files:process_refused");
}

TEST_CASE("open_files answer: a descriptor whose kind could not be read never makes a filtered answer complete",
          "[processes][agent]") {
    // An I/O error on one descriptor: the row is kept as kind other with a name error, and the reader marks
    // the process partial_enumeration_error.
    OpenDescriptor unread = other_kind(4, DescriptorKind::other, "");
    unread.name = std::unexpected(yuzu::shared::FieldCause::unreadable);
    const auto list = listing({process(10, {file(3, "/a"), unread}, ProcessOutcome::partial_enumeration_error)});
    for (const auto& filter : {filters_of({{"kind", "file"}}), filters_of({{"sha256", kDigest}})}) {
        Hashes hashes;
        const auto out = answer(list, filter, hashes);
        const auto summary = summary_of(out);
        CHECK(summary[14] == "partial");
        CHECK(summary[15] == "process_enumeration_error");
        CHECK(out.provenance == "processes:open_files:process_enumeration_error");
    }
    // The same process read whole is a definite answer.
    Hashes hashes;
    const auto whole = listing({process(10, {file(3, "/a"), other_kind(4, DescriptorKind::pipe, "")})});
    CHECK(summary_of(answer(whole, filters_of({{"kind", "file"}}), hashes))[14] == "complete");
}

TEST_CASE("open_files answer: a file whose path was not judged is not hashed unless a digest filter needs it",
          "[processes][agent]") {
    OpenDescriptor nameless = file(3, "");
    nameless.name = std::unexpected(yuzu::shared::FieldCause::unreadable);
    const auto list = listing({process(10, {nameless, file(4, "/a/b")})});
    Hashes hashes;
    auto out = answer(list, filters_of({{"path", "/a"}}), hashes);
    CHECK(hashes.asked == std::vector<std::uint64_t>{4}); // the unnamed file spent no hash
    CHECK(summary_of(out)[14] == "partial");
    CHECK(summary_of(out)[15] == "filter_unevaluated");
    Hashes with_digest;
    out = answer(list, filters_of({{"path", "/a"}, {"sha256", kOther}}), with_digest);
    CHECK(with_digest.asked == std::vector<std::uint64_t>{3, 4}); // a digest can still rule it out
}

TEST_CASE("open_files answer: the sha256 filter regards regular files only", "[processes][agent]") {
    Hashes hashes;
    const auto list = listing({process(10, {file(3, "/a"), other_kind(4, DescriptorKind::socket, "socket:[1]"),
                                            other_kind(5, DescriptorKind::pipe, ""),
                                            other_kind(6, DescriptorKind::device, "/dev/null"),
                                            other_kind(7, DescriptorKind::directory, "/var"),
                                            other_kind(8, DescriptorKind::other, "anon_inode:[eventfd]")})});
    auto out = answer(list, filters_of({{"sha256", kDigest}}), hashes);
    REQUIRE(out.rows.size() == 2);
    CHECK(out.rows[0].starts_with("descriptor|10|3|file|/a|"));
    CHECK(summary_of(out)[14] == "complete"); // the rows that are no file are a definite no
    CHECK(hashes.asked == std::vector<std::uint64_t>{3});

    hashes.field = kOther;
    out = answer(list, filters_of({{"sha256", kDigest}}), hashes);
    REQUIRE(out.rows.size() == 1);
    CHECK(summary_of(out)[14] == "complete");

    // A file the hash answered not_regular or memfd for is no file.
    for (const char* marker : {"hash_unavailable:not_regular", "hash_unavailable:memfd"}) {
        Hashes none;
        none.field = marker;
        out = answer(list, filters_of({{"sha256", kDigest}}), none);
        INFO(marker);
        REQUIRE(out.rows.size() == 1);
        CHECK(summary_of(out)[14] == "complete");
        CHECK(summary_of(out)[20] == "0"); // and no gap in the hashes
    }
}

TEST_CASE("open_files answer: a file whose digest could not be had is unevaluated under sha256",
          "[processes][agent]") {
    Hashes hashes;
    hashes.field = "hash_unavailable:permission_denied";
    const auto list = listing({process(10, {file(3, "/a"), file(4, "/b")})});
    const auto out = answer(list, filters_of({{"sha256", kDigest}}), hashes);
    REQUIRE(out.rows.size() == 1);
    const auto summary = summary_of(out);
    CHECK(summary[14] == "partial");
    CHECK(summary[15] == "hash_unavailable,filter_unevaluated");
    CHECK(summary[20] == "2");
    CHECK(summary[21] == "2");
    CHECK(out.provenance == "processes:open_files:hash_unavailable,filter_unevaluated");
}

TEST_CASE("open_files answer: a file row with no digest and no filter is written and the answer is partial",
          "[processes][agent]") {
    Hashes hashes;
    hashes.field = "hash_unavailable:timeout";
    auto out = answer(listing({process(10, {file(3, "/a")})}), {}, hashes);
    REQUIRE(out.rows.size() == 2);
    CHECK(out.rows[0].find("|hash_unavailable:timeout|") != std::string::npos);
    CHECK(summary_of(out)[15] == "hash_unavailable");

    // Skipped or cut by the limit the time left set: the budget's cause.
    hashes.field = "hash_unavailable:skipped";
    hashes.budget_cut = true;
    out = answer(listing({process(10, {file(3, "/a")})}), {}, hashes);
    CHECK(summary_of(out)[15] == "hash_budget");
    CHECK(summary_of(out)[20] == "1");

    // A file that is no file holds no gap.
    hashes.budget_cut = false;
    hashes.field = "hash_unavailable:memfd";
    out = answer(listing({process(10, {file(3, "/a")})}), {}, hashes);
    CHECK(summary_of(out)[14] == "complete");
}

TEST_CASE("open_files answer: a name that was not read is unevaluated under path and written without it",
          "[processes][agent]") {
    Hashes hashes;
    OpenDescriptor unnamed = file(3, "");
    unnamed.name = std::unexpected(FieldCause::permission_denied);
    const auto list = listing({process(10, {unnamed, file(4, "/etc/hosts")})});

    auto out = answer(list, filters_of({{"path", "hosts"}}), hashes);
    REQUIRE(out.rows.size() == 2);
    CHECK(out.rows[0].starts_with("descriptor|10|4|"));
    CHECK(summary_of(out)[15] == "filter_unevaluated");
    CHECK(summary_of(out)[21] == "1");

    out = answer(list, {}, hashes); // no filter: it is written with its cause
    REQUIRE(out.rows.size() == 3);
    CHECK(fields_of(out.rows[0])[4] == "permission_denied");
    CHECK(summary_of(out)[14] == "complete");

    // An empty name is a name: it is judged, and does not match.
    const auto pipe = listing({process(10, {other_kind(3, DescriptorKind::pipe, "")})});
    out = answer(pipe, filters_of({{"path", "x"}}), hashes);
    CHECK(out.rows.size() == 1);
    CHECK(summary_of(out)[14] == "complete");
}

TEST_CASE("open_files answer: a path in device form under an incomplete volume map is not a no",
          "[processes][agent]") {
    Hashes hashes;
    const auto list = listing({process(4, {file(8, "\\Device\\HarddiskVolume9\\Windows\\a.dll"),
                                           file(9, "\\Device\\HarddiskVolume9\\Users\\b.txt")})});
    // Complete map: a path no volume names is not under the filter's text.
    auto out = answer(list, filters_of({{"path", "windows"}}), hashes, true);
    REQUIRE(out.rows.size() == 2);
    CHECK(out.rows[0].starts_with("descriptor|4|8|"));
    CHECK(summary_of(out)[14] == "complete");
    // Incomplete map: the row that holds the text matches; the other cannot be ruled out.
    out = answer(list, filters_of({{"path", "windows"}}), hashes, false);
    REQUIRE(out.rows.size() == 2);
    CHECK(out.rows[0].starts_with("descriptor|4|8|"));
    CHECK(summary_of(out)[15] == "filter_unevaluated,volume_names");
    CHECK(summary_of(out)[21] == "1");
    // A mapped path, and a path outside device form, is judged as usual.
    const auto display = [](std::string_view name) {
        return name.starts_with("\\Device\\") ? pr::DosPath{"C:" + std::string{name.substr(23)}, true}
                                              : pr::DosPath{std::string{name}, false};
    };
    const auto mapped = pr::build_open_files_answer(
        BoundedStatus::Completed, list, filters_of({{"path", "windows"}}), false, display,
        [](const ProcessDescriptors&, const OpenDescriptor&) {
            return pr::DescriptorHash{kDigest, false};
        },
        pr::kOpenFilesMaxBytes);
    REQUIRE(mapped.rows.size() == 2);
    CHECK(mapped.rows[0].find("|C:\\Windows\\a.dll|") != std::string::npos);
    CHECK(summary_of(mapped)[14] == "complete");
}

TEST_CASE("open_files answer: a drive-root path filter matches the row that shows the root", "[processes][agent]") {
    Hashes hashes;
    const auto list = listing({process(4, {file(8, "\\Device\\HarddiskVolume9\\")})});
    const auto display = [](std::string_view) { return pr::DosPath{"C:\\", true}; };
    const auto out = pr::build_open_files_answer(
        BoundedStatus::Completed, list, filters_of({{"path", "C:/"}}), true, display,
        [](const ProcessDescriptors&, const OpenDescriptor&) { return pr::DescriptorHash{kDigest, false}; },
        pr::kOpenFilesMaxBytes);
    REQUIRE(out.rows.size() == 2); // the descriptor row and the summary
    CHECK(out.rows[0].find("|C:/|") != std::string::npos);
}

TEST_CASE("open_files answer: a drive-root path filter matches in the OS spelling and the shown spelling",
          "[processes][agent]") {
    const auto list = listing({process(4, {file(8, "\\Device\\HarddiskVolume9\\")})});
    const auto display = [](std::string_view) { return pr::DosPath{"C:\\", true}; };
    for (const char* spelling : {"C:\\", "C:/", "C:"}) {
        const auto out = pr::build_open_files_answer(
            BoundedStatus::Completed, list, filters_of({{"path", spelling}}), true, display,
            [](const ProcessDescriptors&, const OpenDescriptor&) { return pr::DescriptorHash{kDigest, false}; },
            pr::kOpenFilesMaxBytes);
        INFO(spelling);
        CHECK(out.rows.size() == 2); // the descriptor row and the summary
    }
}

TEST_CASE("open_files answer: a path filter matches the OS text and the folded text the row shows",
          "[processes][agent]") {
    using namespace std::string_literals;
    const auto list = listing({process(4, {file(8, "/tmp/a\rb\nc\0d"s)})});
    for (const std::string& wanted : {"a b c d"s, "a\rb\nc"s, "c\0d"s}) {
        Hashes hashes;
        const auto out = answer(list, filters_of({{"path", wanted}}), hashes);
        INFO(wanted);
        REQUIRE(out.rows.size() == 2); // the descriptor row and the summary
        CHECK(out.rows[0].find("|/tmp/a b c d|") != std::string::npos);
    }
}

TEST_CASE("open_files answer: a listing that did not read is one summary row with its cause",
          "[processes][agent]") {
    Hashes hashes;
    for (const auto& [status, cause] :
         {std::pair{BoundedStatus::TimedOut, "deadline_exceeded"},
          std::pair{BoundedStatus::Rejected, "deadline_exceeded"},
          std::pair{BoundedStatus::Busy, "call_in_progress"},
          std::pair{BoundedStatus::Abandoned, "abandoned_call_pending"}}) {
        const auto out = answer(listing({process(10, {file(3, "/a")})}), {}, hashes, true, status);
        REQUIRE(out.rows.size() == 1);
        const auto summary = fields_of(out.rows[0]);
        CHECK(summary[14] == "not_listed");
        CHECK(summary[15] == std::string{"not_listed:"} + cause);
        CHECK(out.provenance == std::string{"processes:open_files:not_listed:"} + cause);
    }
    OpenDescriptorList failed;
    failed.outcome = ListOutcome::failed;
    failed.list_error = 13;
    auto out = answer(failed, {}, hashes);
    CHECK(fields_of(out.rows.at(0))[15] == "not_listed:os_error_13");
    failed.list_error = 0;
    out = answer(failed, {}, hashes);
    CHECK(fields_of(out.rows.at(0))[15] == "not_listed:empty");
    CHECK(hashes.asked.empty());
}

TEST_CASE("open_files answer: every way a listing falls short is a cause and makes it partial",
          "[processes][agent]") {
    Hashes hashes;
    struct Case {
        const char* cause;
        std::function<void(OpenDescriptorList&)> shape;
    };
    const auto base = [] { return listing({process(10, {file(3, "/a")}), process(11, {file(4, "/b")})}); };
    const std::vector<Case> cases{
        {"list_process_cap", [](auto& l) { l.outcome = ListOutcome::cut_process_cap; }},
        {"list_row_cap", [](auto& l) { l.outcome = ListOutcome::cut_list_cap; }},
        {"list_time_budget", [](auto& l) { l.outcome = ListOutcome::cut_time_budget; }},
        {"processes_not_read", [](auto& l) { l.not_read = 4; }},
        {"endpoint_tables", [](auto& l) { l.endpoint_tables_complete = false; }},
        {"descriptors_vanished", [](auto& l) { l.processes[0].vanished = 2; }},
        {"descriptors_refused", [](auto& l) { l.processes[0].refused = 2; }},
        {"handles_stalled", [](auto& l) { l.processes[0].stalled = 2; }},
        {"process_descriptor_cap", [](auto& l) { l.processes[0].outcome = ProcessOutcome::partial_descriptor_cap; }},
        {"process_row_cap", [](auto& l) { l.processes[0].outcome = ProcessOutcome::partial_list_cap; }},
        {"process_time_budget", [](auto& l) { l.processes[0].outcome = ProcessOutcome::partial_time_budget; }},
        {"process_enumeration_error", [](auto& l) { l.processes[0].outcome = ProcessOutcome::partial_enumeration_error; }},
        {"process_name_cap", [](auto& l) { l.processes[0].outcome = ProcessOutcome::partial_name_cap; }},
        {"process_refused", [](auto& l) { l.processes[0].outcome = ProcessOutcome::refused; }},
        {"process_exited", [](auto& l) { l.processes[0].outcome = ProcessOutcome::exited; }},
        {"process_changed", [](auto& l) { l.processes[0].outcome = ProcessOutcome::changed_during_read; }},
        {"process_leader_exited", [](auto& l) { l.processes[0].outcome = ProcessOutcome::leader_exited; }},
        {"process_unreadable", [](auto& l) { l.processes[0].outcome = ProcessOutcome::unreadable; }},
    };
    for (const Case& c : cases) {
        auto list = base();
        c.shape(list);
        const auto out = answer(list, {}, hashes);
        INFO(c.cause);
        const auto summary = summary_of(out);
        CHECK(summary[14] == "partial");
        CHECK(summary[15] == c.cause);
        CHECK(out.provenance == std::string{"processes:open_files:"} + c.cause);
    }
    // A process that gave no rows is counted as unread, and its rows are not written.
    auto list = base();
    list.processes[0].outcome = ProcessOutcome::refused;
    list.not_read = 2;
    list.processes[1].vanished = 1;
    list.processes[1].stalled = 3;
    list.processes[1].refused = 2;  // a refused query keeps its row
    list.processes[1].unlisted = 1; // a refused duplicate gives none
    const auto out = answer(list, {}, hashes);
    REQUIRE(out.rows.size() == 2);
    const auto summary = summary_of(out);
    CHECK(summary[16] == "1");  // processes read
    CHECK(summary[17] == "3");  // processes unread: the refused one and the two never reached
    CHECK(summary[18] == "1");  // descriptors read
    CHECK(summary[19] == "2");  // descriptors unread: the vanished one and the unlisted one
    CHECK(summary[15] ==
          "process_refused,descriptors_vanished,descriptors_refused,handles_stalled,processes_not_read");
}

TEST_CASE("open_files answer: an endpoint no handle is tied to is a row of its own", "[processes][agent]") {
    Hashes hashes;
    auto list = listing({process(4, {})});
    yuzu::shared::SocketEndpoint endpoint;
    endpoint.proto = "tcp";
    endpoint.local_addr = "0.0.0.0";
    endpoint.local_port = 445;
    endpoint.state = "LISTEN";
    list.endpoints.push_back(endpoint);
    list.processes[0].pid_endpoints = {0};

    auto out = answer(list, {}, hashes);
    REQUIRE(out.rows.size() == 2);
    CHECK(out.rows[0].starts_with("descriptor|4||socket|||"));
    CHECK(summary_of(out)[18] == "1");
    CHECK(out.rows.size() == 2);

    // It is no file and has no path: path and sha256 rule it out, and kind socket keeps it.
    CHECK(answer(list, filters_of({{"path", "x"}}), hashes).rows.size() == 1);
    CHECK(answer(list, filters_of({{"sha256", kDigest}}), hashes).rows.size() == 1);
    CHECK(answer(list, filters_of({{"kind", "file"}}), hashes).rows.size() == 1);
    CHECK(answer(list, filters_of({{"kind", "socket"}}), hashes).rows.size() == 2);
    // A row that points past the endpoints is not written and does not crash.
    list.processes[0].pid_endpoints = {7};
    CHECK(answer(list, {}, hashes).rows.size() == 1);
}

TEST_CASE("open_files answer: a joined socket row carries its endpoint", "[processes][agent]") {
    Hashes hashes;
    OpenDescriptor socket = other_kind(9, DescriptorKind::socket, "socket:[55]");
    socket.endpoint_state = EndpointState::joined;
    socket.endpoint_index = 0;
    auto list = listing({process(10, {socket})});
    yuzu::shared::SocketEndpoint endpoint;
    endpoint.proto = "tcp";
    endpoint.local_addr = "127.0.0.1";
    endpoint.local_port = 80;
    endpoint.remote_addr = "127.0.0.1";
    endpoint.remote_port = 5000;
    endpoint.state = "ESTABLISHED";
    list.endpoints.push_back(endpoint);
    auto out = answer(list, {}, hashes);
    REQUIRE(out.rows.size() == 2);
    const auto row = fields_of(out.rows[0]);
    CHECK(row[7] == "joined");
    CHECK(row[8] == "tcp");
    CHECK(row[13] == "ESTABLISHED");
    // An endpoint index past the endpoints reads as no endpoint rather than out of range.
    list.processes[0].rows[0].endpoint_index = 5;
    out = answer(list, {}, hashes);
    CHECK(fields_of(out.rows[0])[8].empty());
}

TEST_CASE("open_files answer: rows stop at the byte cap, and no row after the first refused one is hashed",
          "[processes][agent]") {
    Hashes hashes;
    const auto list = listing({process(10, {file(3, "/a"), file(4, "/b"), file(5, "/c")})});
    const auto whole = answer(list, {}, hashes);
    REQUIRE(whole.rows.size() == 4);
    const std::size_t row_bytes = whole.rows[0].size() + 1; // the three rows are one size
    REQUIRE(whole.rows[1].size() + 1 == row_bytes);
    REQUIRE(whole.rows[2].size() + 1 == row_bytes);

    // Exactly two rows fit: the third is hashed, then refused.
    hashes.asked.clear();
    auto out = answer(list, {}, hashes, true, BoundedStatus::Completed,
                      pr::kSummaryReserveBytes + 2 * row_bytes);
    REQUIRE(out.rows.size() == 3);
    CHECK(hashes.asked == std::vector<std::uint64_t>{3, 4, 5}); // 5 was hashed, then refused
    CHECK(summary_of(out)[14] == "partial");
    CHECK(summary_of(out)[15] == "byte_budget");
    CHECK(out.provenance == "processes:open_files:byte_budget");

    // One row fits: the second is hashed and refused, and the third is not hashed.
    hashes.asked.clear();
    out = answer(list, {}, hashes, true, BoundedStatus::Completed, pr::kSummaryReserveBytes + row_bytes);
    REQUIRE(out.rows.size() == 2);
    CHECK(hashes.asked == std::vector<std::uint64_t>{3, 4});

    // A cap that holds them all, to the byte, is complete.
    hashes.asked.clear();
    out = answer(list, {}, hashes, true, BoundedStatus::Completed,
                 pr::kSummaryReserveBytes + 3 * row_bytes);
    REQUIRE(out.rows.size() == 4);
    CHECK(summary_of(out)[14] == "complete");

    // A cap below the reserve writes no row and still ends with its summary.
    out = answer(list, {}, hashes, true, BoundedStatus::Completed, 10);
    REQUIRE(out.rows.size() == 1);
    CHECK(summary_of(out)[15] == "byte_budget");
}

TEST_CASE("open_files answer: a row the path cannot judge is counted after the byte cut too",
          "[processes][agent]") {
    OpenDescriptor unread = file(5, "");
    unread.name = std::unexpected(FieldCause::permission_denied);
    OpenDescriptor mapped_off = file(6, "\\Device\\HarddiskVolume9\\other");
    const auto list = listing(
        {process(10, {file(3, "/a/1"), file(4, "/a/2"), unread, mapped_off})});
    Hashes hashes;
    const auto whole = answer(list, filters_of({{"path", "/a/"}}), hashes);
    const std::size_t row_bytes = whole.rows[0].size() + 1;

    // One row fits: the second is refused, and the two after it are unevaluated (one for its
    // unread name, one for a device path under an incomplete volume map).
    hashes.asked.clear();
    const auto out = answer(list, filters_of({{"path", "/a/"}}), hashes, false,
                            BoundedStatus::Completed, pr::kSummaryReserveBytes + row_bytes);
    REQUIRE(out.rows.size() == 2);
    CHECK(hashes.asked == std::vector<std::uint64_t>{3, 4});
    const auto summary = summary_of(out);
    CHECK(summary[21] == "2"); // filter_unevaluated
    CHECK(summary[15] == "byte_budget,filter_unevaluated,volume_names");
}

TEST_CASE("open_files answer: a path filter in server form matches a file on a share",
          "[processes][agent]") {
    const auto list = listing({process(4, {file(8, "\\Device\\Mup\\server\\share\\a.txt")})});
    for (const char* wanted : {"\\\\server\\share", "\\Device\\Mup", "share\\a.txt"}) {
        Hashes hashes;
        INFO(wanted);
        CHECK(answer(list, filters_of({{"path", wanted}}), hashes).rows.size() == 2);
    }
    // A redirector's own form names no server: a miss is not a no.
    const auto own = listing(
        {process(4, {file(8, "\\Device\\Mup\\;LanmanRedirector\\;Z:0\\server\\share\\a.txt")})});
    Hashes hashes;
    const auto out = answer(own, filters_of({{"path", "\\\\server\\share"}}), hashes);
    REQUIRE(out.rows.size() == 1);
    CHECK(summary_of(out)[14] == "partial");
    CHECK(summary_of(out)[21] == "1");
    CHECK(hashes.asked.empty());
    // A name on a local disk is judged as it reads.
    const auto local = listing({process(4, {file(8, "\\Device\\HarddiskVolume3\\a.txt")})});
    const auto missed = answer(local, filters_of({{"path", "\\\\server\\share"}}), hashes);
    CHECK(missed.rows.size() == 1);
    CHECK(summary_of(missed)[14] == "complete");
}

// ── mapped rows ─────────────────────────────────────────────────────────────

namespace {

/// A mapped row. The number is only what the fixture's hash is keyed on: a listing has none.
OpenDescriptor mapping(std::uint64_t key, std::string name) {
    return other_kind(key, DescriptorKind::mapped, std::move(name));
}

OpenDescriptor unnamed_mapping(std::uint64_t key, FieldCause why) {
    OpenDescriptor d = mapping(key, "");
    d.name = std::unexpected(why);
    return d;
}

} // namespace

TEST_CASE("open_files answer: a mapped row has no descriptor number and its file is hashed",
          "[processes][agent]") {
    Hashes hashes;
    hashes.by_number = {{2, "hash_unavailable:path_unavailable"}};
    auto first = process(10, {mapping(1, "/usr/lib/a.so (deleted)"),
                              unnamed_mapping(2, FieldCause::oversized)});
    first.unlisted = 1;
    const auto list = listing({first, process(11, {}, ProcessOutcome::refused)});

    const auto out = answer(list, filters_of({{"kind", "mapped"}}), hashes);
    REQUIRE(out.rows.size() == 3);
    const auto row = fields_of(out.rows[0]);
    REQUIRE(row.size() == pr::kOpenFilesColumns.size());
    CHECK(row[0] == "descriptor");
    CHECK(row[2].empty());
    CHECK(row[3] == "mapped");
    CHECK(row[4] == "/usr/lib/a.so (deleted)");
    CHECK(row[6] == kDigest);
    CHECK(hashes.asked == std::vector<std::uint64_t>{1, 2});
    const auto summary = summary_of(out);
    CHECK(summary[14] == "partial");
    CHECK(summary[16] == "1"); // processes
    CHECK(summary[17] == "1"); // processes_unread
    CHECK(summary[18] == "2"); // descriptors
    CHECK(summary[19] == "1"); // descriptors_unread
    CHECK(summary[20] == "1"); // hash_unavailable
}

TEST_CASE("open_files answer: a path filter finds a mapped file by the text its row shows",
          "[processes][agent]") {
    const auto list = listing({process(4, {mapping(1, "/tmp/my lib\n.so (deleted)")})});
    for (const char* wanted : {" (deleted)", "/tmp/my lib", "lib\n.so", "lib .so"}) {
        Hashes hashes;
        INFO(wanted);
        CHECK(answer(list, filters_of({{"path", wanted}}), hashes).rows.size() == 2);
    }
    const auto windows = listing({process(4, {mapping(1, "\\Device\\HarddiskVolume9\\a.dll")})});
    const auto out = pr::build_open_files_answer(
        BoundedStatus::Completed, windows, filters_of({{"path", "C:\\a.dll"}}), true,
        [](std::string_view) { return pr::DosPath{"C:\\a.dll", true}; },
        [](const ProcessDescriptors&, const OpenDescriptor&) {
            return pr::DescriptorHash{kDigest, false};
        },
        pr::kOpenFilesMaxBytes);
    CHECK(out.rows.size() == 2);
    // A row no path filter keeps is not hashed.
    Hashes hashes;
    CHECK(answer(list, filters_of({{"path", "/elsewhere"}}), hashes).rows.size() == 1);
    CHECK(hashes.asked.empty());
    // A name that ends in a backslash is kept by either spelling of that last character.
    const auto trailing = listing({process(4, {mapping(1, "/tmp/odd\\")})});
    for (const char* wanted : {"odd\\", "odd/"}) {
        Hashes either;
        INFO(wanted);
        CHECK(answer(trailing, filters_of({{"path", wanted}}), either).rows.size() == 2);
    }
}

TEST_CASE("open_files answer: what a mapped listing could not read is never a complete answer",
          "[processes][agent]") {
    auto failed_region = process(12, {mapping(1, "/usr/lib/a.so")}, ProcessOutcome::partial_enumeration_error);
    const std::vector<OpenDescriptorList> lists{
        listing({process(10, {unnamed_mapping(1, FieldCause::permission_denied)})}),
        listing({process(11, {}, ProcessOutcome::refused)}), listing({failed_region})};
    for (std::size_t i = 0; i < lists.size(); ++i) {
        INFO(i);
        Hashes hashes;
        if (i == 0)
            hashes.field = "hash_unavailable:path_unavailable";
        CHECK(summary_of(answer(lists[i], filters_of({{"kind", "mapped"}}), hashes))[14] == "partial");
        CHECK(summary_of(answer(lists[i], filters_of({{"kind", "mapped"}, {"sha256", kOther}}),
                                hashes))[14] == "partial");
    }
}

TEST_CASE("open_files answer: a mapped row with no digest is unevaluated under sha256, never a no",
          "[processes][agent]") {
    Hashes hashes;
    hashes.field = "hash_unavailable:path_unavailable"; // what an identity of 0 answers
    const auto list = listing({process(10, {mapping(1, "/usr/lib/a.so")})});
    const auto out = answer(list, filters_of({{"sha256", kDigest}}), hashes);
    REQUIRE(out.rows.size() == 1);
    const auto summary = summary_of(out);
    CHECK(summary[14] == "partial");
    CHECK(summary[20] == "1"); // hash_unavailable
    CHECK(summary[21] == "1"); // filter_unevaluated

    Hashes matching;
    CHECK(answer(list, filters_of({{"sha256", kDigest}}), matching).rows.size() == 2);
    Hashes other;
    const auto none = answer(list, filters_of({{"sha256", kOther}}), other);
    CHECK(none.rows.size() == 1);
    CHECK(summary_of(none)[14] == "complete");
}

TEST_CASE("open_files answer: a time budget with room hashes a mapped row", "[processes][agent]") {
    yuzu::shared::HelperBudget budget{2};
    const auto list = listing({process(10, {mapping(1, "/usr/lib/a.so")})});
    auto left = 120000ms; // a clock the fixture moves
    std::chrono::milliseconds given{0}; // the deadline the hash was handed
    const auto run = [&] {
        return pr::build_open_files_answer(
            BoundedStatus::Completed, list, {}, true, as_is,
            [&](const ProcessDescriptors&, const OpenDescriptor&) {
                return pr::hash_descriptor_within(budget, left, [&](std::uint64_t, std::chrono::milliseconds d) {
                    given = d;
                    return digest(std::string(64, 'e'));
                });
            },
            pr::kOpenFilesMaxBytes);
    };
    CHECK(fields_of(run().rows[0])[6] == std::string(64, 'e'));
    CHECK(given > 0ms);
    CHECK(given <= left);
    left = 2000ms;
    CHECK(fields_of(run().rows[0])[6] == "hash_unavailable:skipped");
}
