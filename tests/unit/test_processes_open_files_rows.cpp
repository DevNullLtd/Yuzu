/**
 * test_processes_open_files_rows.cpp -- the text of the processes plugin's `open_files` rows
 * (processes_open_files_rows.hpp).
 */

#include <catch2/catch_test_macros.hpp>

#include <processes_open_files_rows.hpp>

#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

namespace pr = yuzu::processes;
using yuzu::shared::DescriptorKind;
using yuzu::shared::EndpointState;
using yuzu::shared::FieldCause;
using yuzu::shared::LinkState;
using yuzu::shared::OpenDescriptor;
using yuzu::shared::SocketEndpoint;

namespace {

/// One row's fields, split on every '|' that is not escaped.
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

OpenDescriptor descriptor(std::uint64_t number, DescriptorKind kind, std::string name) {
    OpenDescriptor d;
    d.number = number;
    d.kind = kind;
    d.name = std::move(name);
    d.link_state = LinkState::linked;
    return d;
}

} // namespace

TEST_CASE("open_files rows: a descriptor row fills the descriptor columns and no summary column",
          "[processes][agent]") {
    CHECK(pr::kOpenFilesColumns.size() == 22);
    const OpenDescriptor d = descriptor(3, DescriptorKind::file, "/etc/hosts");
    const auto row = fields_of(pr::format_descriptor_row(10, d, d.name, std::string(64, 'a'), nullptr));
    REQUIRE(row.size() == pr::kOpenFilesColumns.size());
    CHECK(row[0] == "descriptor");
    CHECK(row[1] == "10");
    CHECK(row[2] == "3");
    CHECK(row[3] == "file");
    CHECK(row[4] == "/etc/hosts");
    CHECK(row[5] == "linked");
    CHECK(row[6] == std::string(64, 'a'));
    CHECK(row[7] == "none");
    for (std::size_t i = 8; i < pr::kOpenFilesDescriptorColumns; ++i)
        CHECK(row[i].empty()); // no endpoint
    for (std::size_t i = pr::kOpenFilesDescriptorColumns; i < row.size(); ++i)
        CHECK(row[i].empty()); // the summary's columns
}

TEST_CASE("open_files rows: every kind, link state and endpoint state has its own token",
          "[processes][agent]") {
    using K = DescriptorKind;
    std::vector<std::string_view> kinds;
    for (const K kind : {K::file, K::directory, K::pipe, K::socket, K::device, K::other})
        kinds.push_back(pr::descriptor_kind_token(kind));
    CHECK(kinds == std::vector<std::string_view>{"file", "directory", "pipe", "socket", "device",
                                                 "other"});
    // They are the vocabulary of the `kind` filter.
    for (const auto kind : kinds)
        CHECK(std::find(pr::kKindValues.begin(), pr::kKindValues.end(), kind) !=
              pr::kKindValues.end());
    CHECK(pr::link_state_token(LinkState::linked) == "linked");
    CHECK(pr::link_state_token(LinkState::unlinked) == "unlinked");
    CHECK(pr::link_state_token(LinkState::unknown) == "unknown");
    using E = EndpointState;
    std::vector<std::string_view> states;
    for (const E state : {E::none, E::joined, E::not_ip, E::not_in_tables, E::unavailable, E::pid_only})
        states.push_back(pr::endpoint_state_token(state));
    CHECK(states == std::vector<std::string_view>{"none", "joined", "not_ip", "not_in_tables",
                                                  "unavailable", "pid_only"});
}

TEST_CASE("open_files rows: a name that was not read shows its cause, and an empty name is a value",
          "[processes][agent]") {
    OpenDescriptor d = descriptor(4, DescriptorKind::file, "");
    d.name = std::unexpected(FieldCause::permission_denied);
    auto row = fields_of(pr::format_descriptor_row(7, d, d.name, "", nullptr));
    CHECK(row[4] == "permission_denied");
    d.name = std::unexpected(FieldCause::oversized);
    row = fields_of(pr::format_descriptor_row(7, d, d.name, "", nullptr));
    CHECK(row[4] == "oversized");

    OpenDescriptor pipe = descriptor(5, DescriptorKind::pipe, "");
    row = fields_of(pr::format_descriptor_row(7, pipe, pipe.name, "", nullptr));
    CHECK(row[3] == "pipe");
    CHECK(row[4].empty());
}

TEST_CASE("open_files rows: a name cannot add a column or a row", "[processes][agent]") {
    const OpenDescriptor d = descriptor(3, DescriptorKind::file, "/tmp/a|b\nc\r\nd\\");
    const std::string text = pr::format_descriptor_row(1, d, d.name, "", nullptr);
    CHECK(text.find('\n') == std::string::npos);
    CHECK(text.find('\r') == std::string::npos);
    const auto row = fields_of(text);
    REQUIRE(row.size() == pr::kOpenFilesColumns.size());
    CHECK(row[4].starts_with("/tmp/a|b"));
    CHECK_FALSE(row[4].ends_with('\\')); // a trailing backslash would glue onto the delimiter
}

TEST_CASE("open_files rows: a joined socket carries its endpoint", "[processes][agent]") {
    OpenDescriptor d = descriptor(9, DescriptorKind::socket, "socket:[123]");
    d.endpoint_state = EndpointState::joined;
    SocketEndpoint endpoint;
    endpoint.proto = "tcp";
    endpoint.local_addr = "10.0.0.1";
    endpoint.local_port = 22;
    endpoint.remote_addr = "10.0.0.2";
    endpoint.remote_port = 51000;
    endpoint.state = "ESTABLISHED";
    const auto row = fields_of(pr::format_descriptor_row(77, d, d.name, "", &endpoint));
    REQUIRE(row.size() == pr::kOpenFilesColumns.size());
    CHECK(row[7] == "joined");
    CHECK(row[8] == "tcp");
    CHECK(row[9] == "10.0.0.1");
    CHECK(row[10] == "22");
    CHECK(row[11] == "10.0.0.2");
    CHECK(row[12] == "51000");
    CHECK(row[13] == "ESTABLISHED");

    SocketEndpoint udp;
    udp.proto = "udp6";
    udp.local_addr = "::";
    udp.local_port = 5353;
    udp.remote_addr = "::";
    const auto udp_row = fields_of(pr::format_descriptor_row(77, d, d.name, "", &udp));
    CHECK(udp_row[13].empty()); // UDP has no TCP state
}

TEST_CASE("open_files rows: an endpoint a process owns that no handle is tied to has no descriptor",
          "[processes][agent]") {
    SocketEndpoint endpoint;
    endpoint.proto = "tcp";
    endpoint.local_addr = "0.0.0.0";
    endpoint.local_port = 445;
    endpoint.remote_addr = "0.0.0.0";
    endpoint.state = "LISTEN";
    const auto row = fields_of(pr::format_endpoint_row(4, endpoint));
    REQUIRE(row.size() == pr::kOpenFilesColumns.size());
    CHECK(row[0] == "descriptor");
    CHECK(row[1] == "4");
    CHECK(row[2].empty());
    CHECK(row[3] == "socket");
    CHECK(row[4].empty());
    CHECK(row[5].empty());
    CHECK(row[6].empty());
    CHECK(row[7] == "pid_only");
    CHECK(row[10] == "445");
    CHECK(row[13] == "LISTEN");
    for (std::size_t i = pr::kOpenFilesDescriptorColumns; i < row.size(); ++i)
        CHECK(row[i].empty());
}

TEST_CASE("open_files rows: the summary row fills the summary columns and none of the descriptor's",
          "[processes][agent]") {
    pr::OpenFilesSummary summary;
    const auto complete = fields_of(pr::open_files_summary_row(summary));
    REQUIRE(complete.size() == pr::kOpenFilesColumns.size());
    CHECK(complete[0] == "summary");
    for (std::size_t i = 1; i < pr::kOpenFilesDescriptorColumns; ++i)
        CHECK(complete[i].empty());
    CHECK(complete[14] == "complete");
    CHECK(complete[15].empty());
    for (std::size_t i = 16; i < complete.size(); ++i)
        CHECK(complete[i] == "0");

    summary.verdict = "partial";
    summary.causes = "process_refused,handles_stalled";
    summary.processes = 40;
    summary.processes_unread = 3;
    summary.descriptors = 1200;
    summary.descriptors_unread = 17;
    summary.hash_unavailable = 2;
    summary.filter_unevaluated = 5;
    const auto row = fields_of(pr::open_files_summary_row(summary));
    REQUIRE(row.size() == pr::kOpenFilesColumns.size());
    CHECK(row[14] == "partial");
    CHECK(row[15] == "process_refused,handles_stalled");
    CHECK(row[16] == "40");
    CHECK(row[17] == "3");
    CHECK(row[18] == "1200");
    CHECK(row[19] == "17");
    CHECK(row[20] == "2");
    CHECK(row[21] == "5");

    summary.verdict = "not_listed";
    summary.causes = "not_listed:deadline_exceeded";
    CHECK(fields_of(pr::open_files_summary_row(summary))[15] == "not_listed:deadline_exceeded");
}

TEST_CASE("open_files rows: every outcome that is not complete has its own cause",
          "[processes][agent]") {
    using yuzu::shared::ListOutcome;
    using yuzu::shared::ProcessOutcome;
    std::vector<std::string_view> causes;
    for (const ProcessOutcome outcome :
         {ProcessOutcome::complete, ProcessOutcome::partial_descriptor_cap,
          ProcessOutcome::partial_list_cap, ProcessOutcome::partial_time_budget,
          ProcessOutcome::partial_enumeration_error, ProcessOutcome::partial_name_cap,
          ProcessOutcome::refused, ProcessOutcome::exited, ProcessOutcome::changed_during_read,
          ProcessOutcome::leader_exited, ProcessOutcome::unreadable})
        causes.push_back(pr::process_outcome_cause(outcome));
    CHECK(causes.front().empty());
    causes.erase(causes.begin());
    for (const auto cause : causes)
        CHECK_FALSE(cause.empty());
    std::sort(causes.begin(), causes.end());
    CHECK(std::adjacent_find(causes.begin(), causes.end()) == causes.end()); // all distinct

    CHECK(pr::list_outcome_cause(ListOutcome::listed).empty());
    CHECK(pr::list_outcome_cause(ListOutcome::failed).empty()); // answered not_listed instead
    CHECK(pr::list_outcome_cause(ListOutcome::cut_process_cap) == "list_process_cap");
    CHECK(pr::list_outcome_cause(ListOutcome::cut_list_cap) == "list_row_cap");
    CHECK(pr::list_outcome_cause(ListOutcome::cut_time_budget) == "list_time_budget");
}
