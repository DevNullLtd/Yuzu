/**
 * test_outbound_submit_ticket.cpp -- PR 1.8: the MCP submit's argument parser, the approval
 * ticket's subject and the checks the approval gate makes before it mints or consumes a ticket
 * (outbound_submit_ticket.hpp). Pure: the enqueue service is a fake port, no database.
 */
#include "outbound_submit_ticket.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <chrono>
#include <cstdint>
#include <expected>
#include <optional>
#include <stdexcept>
#include <string>
#include <variant>

namespace ob = yuzu::server::outbound;
using json = nlohmann::json;
using namespace std::chrono_literals;

namespace {

json good_args() {
    return {{"connection_id", 7},
            {"pack", "fixture"},
            {"definition_id", "create_ticket"},
            {"variables", {{"summary", "VALUE-MARKER-ONE"}, {"priority", "2"}}},
            {"caller_key", "KEY-MARKER-TWO"}};
}

ob::Sha256Digest digest_of(std::uint8_t first) {
    ob::Sha256Digest d{};
    d[0] = first;
    d[31] = 0x5a;
    return d;
}

/// A fake dry-run port: counts its calls, answers what the test sets.
struct FakePorts {
    int calls = 0;
    std::optional<ob::RequestError> error;
    std::optional<ob::KeyMatch> existing;
    ob::Sha256Digest digest = digest_of(0x11);
    bool throws = false;
    std::string seen_principal;
    std::string seen_caller_key;
    std::optional<std::string> seen_ordering_key;
    std::chrono::seconds seen_ttl{0};

    ob::OutboundRequestPorts ports() {
        ob::OutboundRequestPorts p;
        p.dry_run =
            [this](
                const ob::SubmitRequest& r) -> std::expected<ob::DryRunResult, ob::RequestError> {
            ++calls;
            seen_principal = r.submitter;
            seen_caller_key = r.caller_key.value_or("");
            seen_ordering_key = r.ordering_key;
            seen_ttl = r.ttl.value_or(0s);
            if (throws)
                throw std::runtime_error("port threw");
            if (error)
                return std::unexpected(*error);
            ob::DryRunResult out;
            out.payload_digest = digest;
            out.existing = existing;
            return out;
        };
        return p;
    }
};

const ob::GateRefusal& refusal_of(const ob::GateResult& r) {
    REQUIRE(std::holds_alternative<ob::GateRefusal>(r));
    return std::get<ob::GateRefusal>(r);
}

} // namespace

TEST_CASE("submit ticket: the arguments parse, and the caller key is mandatory",
          "[outbound_submit_ticket]") {
    const auto ok = ob::parse_submit_arguments(good_args());
    REQUIRE(ok.has_value());
    CHECK(ok->connection_id == 7);
    CHECK(ok->pack == "fixture");
    CHECK(ok->definition_id == "create_ticket");
    CHECK(ok->variables.size() == 2);
    CHECK(ok->caller_key == "KEY-MARKER-TWO");
    CHECK_FALSE(ok->ttl.has_value());
    CHECK(ob::requested_ttl(*ok) == ob::kMcpMaxTtl);
    CHECK_FALSE(ok->approval_id.has_value());

    auto no_key = good_args();
    no_key.erase("caller_key");
    CHECK(ob::parse_submit_arguments(no_key).error().reason == "bad_caller_key");

    auto bad_key = good_args();
    bad_key["caller_key"] = "has space";
    CHECK(ob::parse_submit_arguments(bad_key).error().reason == "bad_caller_key");

    auto with_ticket = good_args();
    with_ticket["approval_id"] = "abc123";
    const auto t = ob::parse_submit_arguments(with_ticket);
    REQUIRE(t.has_value());
    CHECK(t->approval_id == "abc123");
}

TEST_CASE("submit ticket: the ordering key is optional, and one the store would refuse is refused",
          "[outbound_submit_ticket][outbound_ordering]") {
    const auto plain = ob::parse_submit_arguments(good_args());
    REQUIRE(plain.has_value());
    CHECK_FALSE(plain->ordering_key.has_value());

    auto keyed = good_args();
    keyed["ordering_key"] = "record:42";
    const auto ok = ob::parse_submit_arguments(keyed);
    REQUIRE(ok.has_value());
    CHECK(ok->ordering_key == "record:42");
    CHECK(ob::make_submit_request(*ok, "alice", "corr", "", 60s).ordering_key == "record:42");
    CHECK_FALSE(ob::make_submit_request(*plain, "alice", "corr", "", 60s).ordering_key.has_value());

    for (const json& bad : {json("has space"), json(""), json(std::string(129, 'k')), json(5),
                            json(true), json(nullptr), json::array(), json::object()}) {
        INFO(bad.dump());
        auto a = good_args();
        a["ordering_key"] = bad;
        const auto r = ob::parse_submit_arguments(a);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().reason == "bad_ordering_key");
        // The fixed text names the field, never the value.
        CHECK(r.error().message.find("ordering_key") != std::string_view::npos);
        CHECK(r.error().message.find("has space") == std::string_view::npos);
    }
}

TEST_CASE("submit ticket: a malformed argument is refused with a fixed token and no value",
          "[outbound_submit_ticket]") {
    SECTION("an unknown key") {
        auto a = good_args();
        a["extra"] = 1;
        CHECK(ob::parse_submit_arguments(a).error().reason == "bad_arguments");
    }
    SECTION("arguments that are not an object") {
        CHECK(ob::parse_submit_arguments(json::array()).error().reason == "bad_arguments");
        CHECK(ob::parse_submit_arguments(json(nullptr)).error().reason == "bad_arguments");
    }
    SECTION("a connection id that is not a positive integer") {
        for (const json& v : {json(0), json(-3), json("7"), json(1.5), json(nullptr)}) {
            auto a = good_args();
            a["connection_id"] = v;
            INFO(v.dump());
            CHECK(ob::parse_submit_arguments(a).error().reason == "bad_arguments");
        }
    }
    SECTION("a variable value that is not a string") {
        for (const json& v : {json(5), json(true), json(nullptr), json::object()}) {
            auto a = good_args();
            a["variables"]["n"] = v;
            INFO(v.dump());
            CHECK(ob::parse_submit_arguments(a).error().reason == "bad_variables");
        }
    }
    SECTION("variables that are not an object") {
        auto a = good_args();
        a["variables"] = json::array();
        CHECK(ob::parse_submit_arguments(a).error().reason == "bad_variables");
    }
    SECTION("too many variables, and a value over the bound") {
        auto many = good_args();
        many["variables"] = json::object();
        for (std::size_t i = 0; i <= ob::kMcpMaxVariables; ++i)
            many["variables"]["v" + std::to_string(i)] = "x";
        CHECK(ob::parse_submit_arguments(many).error().reason == "bad_variables");
        auto big = good_args();
        big["variables"]["summary"] = std::string(ob::kMcpMaxVariableValueBytes + 1, 'a');
        CHECK(ob::parse_submit_arguments(big).error().reason == "bad_variables");
        big["variables"]["summary"] = std::string(ob::kMcpMaxVariableValueBytes, 'a');
        CHECK(ob::parse_submit_arguments(big).has_value());
    }
    SECTION("an empty or oversized pack or definition id") {
        auto a = good_args();
        a["pack"] = "";
        CHECK(ob::parse_submit_arguments(a).error().reason == "bad_arguments");
        a = good_args();
        a["definition_id"] = std::string(ob::kMcpMaxIdBytes + 1, 'd');
        CHECK(ob::parse_submit_arguments(a).error().reason == "bad_arguments");
    }
    SECTION("no message holds an argument value") {
        auto a = good_args();
        a["variables"]["n"] = 5;
        a["caller_key"] = "KEY-MARKER-TWO";
        const auto e = ob::parse_submit_arguments(a);
        REQUIRE_FALSE(e.has_value());
        CHECK(std::string{e.error().message}.find("MARKER") == std::string::npos);
    }
}

TEST_CASE("submit ticket: a lifetime over 24 hours is refused, never clamped",
          "[outbound_submit_ticket]") {
    auto a = good_args();
    a["ttl_seconds"] = 86400;
    const auto at_cap = ob::parse_submit_arguments(a);
    REQUIRE(at_cap.has_value());
    CHECK(ob::requested_ttl(*at_cap) == 86400s);

    a["ttl_seconds"] = 86401;
    const auto over = ob::parse_submit_arguments(a);
    REQUIRE_FALSE(over.has_value());
    CHECK(over.error().reason == "bad_ttl");

    for (const json& v : {json(0), json(-1), json("60"), json(1.5)}) {
        a["ttl_seconds"] = v;
        INFO(v.dump());
        CHECK(ob::parse_submit_arguments(a).error().reason == "bad_ttl");
    }
    a["ttl_seconds"] = 1;
    CHECK(ob::requested_ttl(*ob::parse_submit_arguments(a)) == 1s);
}

TEST_CASE("submit ticket: the lifetime that remains is counted from the approval's creation",
          "[outbound_submit_ticket]") {
    CHECK(ob::remaining_ttl(3600s, 0s) == 3600s);
    CHECK(ob::remaining_ttl(3600s, 600s) == 3000s);
    CHECK(ob::remaining_ttl(3600s, 3599s) == 1s);
    CHECK_FALSE(ob::remaining_ttl(3600s, 3600s).has_value());
    CHECK_FALSE(ob::remaining_ttl(3600s, 7200s).has_value());
    // A ticket that looks created in the future (clock skew) loses nothing.
    CHECK(ob::remaining_ttl(3600s, -50s) == 3600s);
    CHECK(ob::remaining_ttl(ob::kMcpMaxTtl, 1h) == ob::kMcpMaxTtl - 1h);
}

TEST_CASE("submit ticket: the subject names ids, lengths and presence, never a value or the key",
          "[outbound_submit_ticket]") {
    const auto args = *ob::parse_submit_arguments(good_args());
    const auto subject = ob::build_ticket_subject(args, digest_of(0x11));
    REQUIRE(subject.has_value());
    CHECK(ob::is_submit_subject(*subject));
    CHECK(subject->rfind(std::string{ob::kSubjectHeader}, 0) == 0);
    CHECK(subject->find("connection_id: 7") != std::string::npos);
    CHECK(subject->find("pack: fixture") != std::string::npos);
    CHECK(subject->find("definition_id: create_ticket") != std::string::npos);
    CHECK(subject->find("caller_key: present") != std::string::npos);
    // Each variable: its name and its length in bytes.
    CHECK(subject->find("summary: 16 bytes") != std::string::npos);
    CHECK(subject->find("priority: 1 bytes") != std::string::npos);
    // The digest the ticket binds, in full.
    CHECK(subject->find(ob::to_hex(digest_of(0x11))) != std::string::npos);
    // Never a value and never the key.
    CHECK(subject->find("VALUE-MARKER-ONE") == std::string::npos);
    CHECK(subject->find("KEY-MARKER-TWO") == std::string::npos);
    CHECK(subject->find("MARKER") == std::string::npos);
}

TEST_CASE("submit ticket: the subject is deterministic and binds payload, key and lifetime",
          "[outbound_submit_ticket]") {
    const auto args = *ob::parse_submit_arguments(good_args());
    const auto base = *ob::build_ticket_subject(args, digest_of(0x11));
    CHECK(*ob::build_ticket_subject(args, digest_of(0x11)) == base);

    // The recall carries approval_id: the subject does not change.
    auto with_ticket = good_args();
    with_ticket["approval_id"] = "ticket-1";
    CHECK(*ob::build_ticket_subject(*ob::parse_submit_arguments(with_ticket), digest_of(0x11)) ==
          base);

    // Another payload digest (another variable value, pack version or definition) differs.
    CHECK(*ob::build_ticket_subject(args, digest_of(0x12)) != base);

    // Another caller key differs, though the key itself is not shown.
    auto other_key = good_args();
    other_key["caller_key"] = "KEY-MARKER-OTHER";
    const auto other_key_subject =
        *ob::build_ticket_subject(*ob::parse_submit_arguments(other_key), digest_of(0x11));
    CHECK(other_key_subject != base);
    CHECK(other_key_subject.find("OTHER") == std::string::npos);

    // Another lifetime differs.
    auto other_ttl = good_args();
    other_ttl["ttl_seconds"] = 60;
    CHECK(*ob::build_ticket_subject(*ob::parse_submit_arguments(other_ttl), digest_of(0x11)) !=
          base);

    // Another connection differs.
    auto other_connection = good_args();
    other_connection["connection_id"] = 8;
    CHECK(*ob::build_ticket_subject(*ob::parse_submit_arguments(other_connection),
                                    digest_of(0x11)) != base);
}

TEST_CASE("submit ticket: the subject shows an ordering key as present and binds it twice over",
          "[outbound_submit_ticket][outbound_ordering]") {
    const auto plain_args = *ob::parse_submit_arguments(good_args());
    const auto plain = *ob::build_ticket_subject(plain_args, digest_of(0x11));
    // Without a key the subject has no such line.
    CHECK(plain.find("ordering_key") == std::string::npos);

    auto a = good_args();
    a["ordering_key"] = "ORDER-MARKER-A";
    const auto keyed_args = *ob::parse_submit_arguments(a);
    const auto keyed = *ob::build_ticket_subject(keyed_args, digest_of(0x11));
    CHECK(keyed.find("caller_key: present\nordering_key: present") != std::string::npos);
    CHECK(keyed.find("ORDER-MARKER") == std::string::npos);
    CHECK(keyed != plain);
    CHECK(*ob::build_ticket_subject(keyed_args, digest_of(0x11)) == keyed);

    // Another ordering key differs even when the payload digest passed in is the same: the key is
    // bound in the subject's own binding line, not only through the digest.
    auto b = good_args();
    b["ordering_key"] = "ORDER-MARKER-B";
    const auto other = *ob::build_ticket_subject(*ob::parse_submit_arguments(b), digest_of(0x11));
    CHECK(other != keyed);
    CHECK(other.find("ORDER-MARKER") == std::string::npos);
    // And the payload digest, which covers the key in a real submit, still moves the subject.
    CHECK(*ob::build_ticket_subject(keyed_args, digest_of(0x12)) != keyed);
}

TEST_CASE("submit ticket: control bytes in a shown name are folded and a long name is cut",
          "[outbound_submit_ticket]") {
    auto a = good_args();
    a["variables"] = json::object();
    a["variables"][std::string{"na\nme\x01x\xc3\xa9"}] = "v";
    a["variables"][std::string(ob::kSubjectNameClip + 20, 'n')] = "v";
    const auto args = *ob::parse_submit_arguments(a);
    const auto subject = *ob::build_ticket_subject(args, digest_of(0x11));
    CHECK(subject.find("na_me_x__") != std::string::npos);
    // Every line break in the subject is one this builder wrote: one header line, one line per
    // field and per variable.
    std::size_t lines = 1;
    for (const char c : subject)
        lines += (c == '\n') ? 1 : 0;
    CHECK(lines == 7 + args.variables.size() + 2);
    for (const char c : subject) {
        const auto u = static_cast<unsigned char>(c);
        CHECK((u == '\n' || (u >= 0x20 && u < 0x7f)));
    }
    CHECK(subject.find(std::string(ob::kSubjectNameClip, 'n') + "...") != std::string::npos);
    CHECK(subject.find(std::string(ob::kSubjectNameClip + 1, 'n')) == std::string::npos);
}

TEST_CASE("operator ticket subject: shows ids and lengths, binds note and reference by digest only",
          "[outbound_submit_ticket]") {
    const json resolve{{"id", "0b0c4f60-1111-4222-8333-000000000001"},
                       {"action", "delivered"},
                       {"expected_attempt_no", 2},
                       {"note", "NOTE-TEXT-MARKER"},
                       {"external_ref", "REF-TEXT-MARKER"}};
    const auto subject = ob::build_operator_ticket_subject("resolve_outbound_request", resolve);
    REQUIRE(subject.has_value());
    CHECK(subject->rfind(std::string{ob::kOperatorSubjectHeader}, 0) == 0);
    CHECK(subject->find("id: 0b0c4f60-1111-4222-8333-000000000001") != std::string::npos);
    CHECK(subject->find("action: delivered") != std::string::npos);
    CHECK(subject->find("expected_attempt_no: 2") != std::string::npos);
    CHECK(subject->find("note: present, 16 bytes") != std::string::npos);
    CHECK(subject->find("external_ref: present, 15 bytes") != std::string::npos);
    CHECK(subject->find("NOTE-TEXT-MARKER") == std::string::npos);
    CHECK(subject->find("REF-TEXT-MARKER") == std::string::npos);

    const auto base = *subject;
    CHECK(*ob::build_operator_ticket_subject("resolve_outbound_request", resolve) == base);
    // The approval id is control-plane: it is not part of the subject.
    auto with_ticket = resolve;
    with_ticket["approval_id"] = "ap-1";
    CHECK(*ob::build_operator_ticket_subject("resolve_outbound_request", with_ticket) == base);
    // A change to any bound argument, including a same-length note or reference, differs.
    const auto differs = [&](const char* key, const json& value) {
        auto changed = resolve;
        changed[key] = value;
        return *ob::build_operator_ticket_subject("resolve_outbound_request", changed) != base;
    };
    CHECK(differs("note", "NOTE-TEXT-MARKEX"));
    CHECK(differs("external_ref", "REF-TEXT-MARKEX"));
    CHECK(differs("expected_attempt_no", 3));
    CHECK(differs("action", "abandon"));
    CHECK(differs("confirm_duplicate_risk", true));
    CHECK(differs("id", "0b0c4f60-1111-4222-8333-000000000002"));
    auto without_note = resolve;
    without_note.erase("note");
    CHECK(*ob::build_operator_ticket_subject("resolve_outbound_request", without_note) != base);
    // The same arguments under the other tool do not match.
    CHECK(*ob::build_operator_ticket_subject("cancel_outbound_request", resolve) != base);
    CHECK_FALSE(ob::build_operator_ticket_subject("resolve_outbound_request", json::array())
                    .has_value());
    CHECK(ob::is_operator_tool("cancel_outbound_request"));
    CHECK(ob::is_operator_tool("resolve_outbound_request"));
    CHECK(ob::is_operator_tool("replay_outbound_request"));
    CHECK(ob::is_operator_tool("preview_outbound_request"));
    CHECK_FALSE(ob::is_operator_tool("submit_outbound_request"));
}

TEST_CASE("operator ticket subject of a replay: the action reads replay and the preview token is "
          "bound by digest, never shown",
          "[outbound_submit_ticket]") {
    const json replay{{"id", "0b0c4f60-1111-4222-8333-000000000001"},
                      {"expected_attempt_no", 2},
                      {"preview_token", "0123456789abcdef0123456789abcdef"},
                      {"note", "NOTE-TEXT-MARKER"}};
    const auto subject = ob::build_operator_ticket_subject("replay_outbound_request", replay);
    REQUIRE(subject.has_value());
    CHECK(subject->rfind(std::string{ob::kOperatorSubjectHeader}, 0) == 0);
    CHECK(subject->find("tool: replay_outbound_request") != std::string::npos);
    CHECK(subject->find("id: 0b0c4f60-1111-4222-8333-000000000001") != std::string::npos);
    CHECK(subject->find("action: replay") != std::string::npos);
    CHECK(subject->find("expected_attempt_no: 2") != std::string::npos);
    CHECK(subject->find("preview_token: present") != std::string::npos);
    CHECK(subject->find("0123456789abcdef") == std::string::npos);
    CHECK(subject->find("NOTE-TEXT-MARKER") == std::string::npos);

    const auto base = *subject;
    CHECK(*ob::build_operator_ticket_subject("replay_outbound_request", replay) == base);
    // The approval id is control-plane.
    auto with_ticket = replay;
    with_ticket["approval_id"] = "ap-1";
    CHECK(*ob::build_operator_ticket_subject("replay_outbound_request", with_ticket) == base);
    // A call with another preview token is another approval, and so is any other bound argument.
    const auto differs = [&](const char* key, const json& value) {
        auto changed = replay;
        changed[key] = value;
        return *ob::build_operator_ticket_subject("replay_outbound_request", changed) != base;
    };
    CHECK(differs("preview_token", "0123456789abcdef0123456789abcdee"));
    CHECK(differs("expected_attempt_no", 3));
    CHECK(differs("id", "0b0c4f60-1111-4222-8333-000000000002"));
    CHECK(differs("note", "NOTE-TEXT-MARKEX"));
    auto without_token = replay;
    without_token.erase("preview_token");
    const auto bare = ob::build_operator_ticket_subject("replay_outbound_request", without_token);
    REQUIRE(bare.has_value());
    CHECK(*bare != base);
    CHECK(bare->find("preview_token") == std::string::npos);
    // The same arguments under another tool do not match.
    CHECK(*ob::build_operator_ticket_subject("resolve_outbound_request", replay) != base);
}

TEST_CASE("operator ticket subject of a preview: the action reads preview and another request is "
          "another approval",
          "[outbound_submit_ticket]") {
    const json preview{{"id", "0b0c4f60-1111-4222-8333-000000000001"}};
    const auto subject = ob::build_operator_ticket_subject("preview_outbound_request", preview);
    REQUIRE(subject.has_value());
    CHECK(subject->rfind(std::string{ob::kOperatorSubjectHeader}, 0) == 0);
    CHECK(subject->find("tool: preview_outbound_request") != std::string::npos);
    CHECK(subject->find("id: 0b0c4f60-1111-4222-8333-000000000001") != std::string::npos);
    CHECK(subject->find("action: preview") != std::string::npos);
    const auto base = *subject;
    // The approval id is control-plane.
    auto with_ticket = preview;
    with_ticket["approval_id"] = "ap-1";
    CHECK(*ob::build_operator_ticket_subject("preview_outbound_request", with_ticket) == base);
    auto other = preview;
    other["id"] = "0b0c4f60-1111-4222-8333-000000000002";
    CHECK(*ob::build_operator_ticket_subject("preview_outbound_request", other) != base);
    // The same arguments under another tool do not match.
    CHECK(*ob::build_operator_ticket_subject("cancel_outbound_request", preview) != base);
}

TEST_CASE("operator ticket subject: a resolve with a preview token binds it, one without shows "
          "no token line",
          "[outbound_submit_ticket]") {
    const json plain{{"id", "0b0c4f60-1111-4222-8333-000000000001"},
                     {"action", "send_again"},
                     {"expected_attempt_no", 2},
                     {"confirm_duplicate_risk", true}};
    auto with_token = plain;
    with_token["preview_token"] = "0123456789abcdef0123456789abcdef";
    const auto a = *ob::build_operator_ticket_subject("resolve_outbound_request", plain);
    const auto b = *ob::build_operator_ticket_subject("resolve_outbound_request", with_token);
    CHECK(a != b);
    CHECK(a.find("preview_token") == std::string::npos);
    CHECK(b.find("preview_token: present") != std::string::npos);
    CHECK(b.find("0123456789abcdef") == std::string::npos);
    auto other = with_token;
    other["preview_token"] = "ffffffffffffffffffffffffffffffff";
    CHECK(*ob::build_operator_ticket_subject("resolve_outbound_request", other) != b);
}

TEST_CASE("submit gate: a federated principal is refused before anything else runs",
          "[outbound_submit_ticket]") {
    FakePorts fake;
    for (const char* principal :
         {"oidc:https://idp.example/sub-1", "saml:alice", "ad:corp\\bob", "engine:worker"}) {
        INFO(principal);
        const auto r = ob::evaluate_submit_gate(good_args(), principal, fake.ports());
        const auto& g = refusal_of(r);
        CHECK(g.code == ob::GateCode::PermissionDenied);
        CHECK(g.reason == "federated_principal");
        CHECK(g.retry_after_ms < 0);
        CHECK(g.remediation.find("local administrator") != std::string::npos);
    }
    CHECK(fake.calls == 0);
}

TEST_CASE("submit gate: bad arguments are refused before the service is asked",
          "[outbound_submit_ticket]") {
    FakePorts fake;
    auto no_key = good_args();
    no_key.erase("caller_key");
    const auto r = ob::evaluate_submit_gate(no_key, "alice", fake.ports());
    const auto& g = refusal_of(r);
    CHECK(g.code == ob::GateCode::InvalidParams);
    CHECK(g.reason == "bad_caller_key");
    CHECK(g.caller_fault);
    CHECK(g.retry_after_ms < 0);
    CHECK(g.remediation.find("no approval was created or consumed") != std::string::npos);
    CHECK(fake.calls == 0);
}

TEST_CASE("submit gate: a bad ordering key is refused before the service is asked; a good one "
          "reaches it and the subject",
          "[outbound_submit_ticket][outbound_ordering]") {
    FakePorts bad;
    auto a = good_args();
    a["ordering_key"] = "has space";
    const auto refused = ob::evaluate_submit_gate(a, "alice", bad.ports());
    const auto& g = refusal_of(refused);
    CHECK(g.code == ob::GateCode::InvalidParams);
    CHECK(g.reason == "bad_ordering_key");
    CHECK(g.caller_fault);
    CHECK(g.retry_after_ms < 0);
    CHECK(g.remediation.find("no approval was created or consumed") != std::string::npos);
    CHECK(bad.calls == 0);

    FakePorts fake;
    fake.digest = digest_of(0x42);
    a["ordering_key"] = "record:42";
    const auto r = ob::evaluate_submit_gate(a, "alice", fake.ports());
    REQUIRE(std::holds_alternative<ob::GateProceed>(r));
    CHECK(fake.seen_ordering_key == "record:42");
    const auto expected = ob::build_ticket_subject(*ob::parse_submit_arguments(a), digest_of(0x42));
    REQUIRE(expected.has_value());
    CHECK(std::get<ob::GateProceed>(r).subject == *expected);
    CHECK(std::get<ob::GateProceed>(r).subject.find("ordering_key: present") != std::string::npos);

    // The dry run's own refusal for a key conflict is passed on like any other.
    FakePorts conflict;
    conflict.error = ob::RequestError::KeyConflict;
    const auto c = ob::evaluate_submit_gate(a, "alice", conflict.ports());
    CHECK(refusal_of(c).reason == "key_conflict");
}

TEST_CASE("submit gate: the dry run's refusals are caller faults or carry the fixed wait",
          "[outbound_submit_ticket]") {
    using E = ob::RequestError;
    FakePorts fake;
    struct Row {
        E error;
        ob::GateCode code;
        std::int64_t retry_ms;
        const char* reason;
    };
    const Row rows[] = {
        {E::UnknownDefinition, ob::GateCode::InvalidParams, -1, "unknown_definition"},
        {E::UnknownConnection, ob::GateCode::InvalidParams, -1, "unknown_connection"},
        {E::BadVariables, ob::GateCode::InvalidParams, -1, "bad_variables"},
        {E::BodyTooLarge, ob::GateCode::InvalidParams, -1, "body_too_large"},
        {E::KeyConflict, ob::GateCode::InvalidParams, -1, "key_conflict"},
        {E::ConnectionPaused, ob::GateCode::InvalidParams, -1, "connection_paused"},
        {E::DefinitionNotAllowed, ob::GateCode::InvalidParams, -1, "definition_not_allowed"},
        {E::QueueFull, ob::GateCode::Internal, 30000, "queue_full"},
        {E::AuditUnavailable, ob::GateCode::Internal, 5000, "audit_unavailable"},
        {E::Unavailable, ob::GateCode::Internal, 5000, "unavailable"},
        {E::Busy, ob::GateCode::Internal, 5000, "busy"},
        {E::DbError, ob::GateCode::Internal, 5000, "db_error"},
    };
    for (const auto& row : rows) {
        INFO(row.reason);
        fake.error = row.error;
        const auto r = ob::evaluate_submit_gate(good_args(), "alice", fake.ports());
        const auto& g = refusal_of(r);
        CHECK(g.code == row.code);
        CHECK(g.reason == row.reason);
        CHECK(g.retry_after_ms == row.retry_ms);
        CHECK(g.caller_fault == (row.code == ob::GateCode::InvalidParams));
        // No refusal text holds a variable value or the key.
        CHECK(g.message.find("MARKER") == std::string::npos);
        CHECK(g.remediation.find("MARKER") == std::string::npos);
    }
}

TEST_CASE("submit gate: the service is asked for the principal, the key and the lifetime asked for",
          "[outbound_submit_ticket]") {
    FakePorts fake;
    auto a = good_args();
    a["ttl_seconds"] = 120;
    const auto r = ob::evaluate_submit_gate(a, "alice", fake.ports());
    REQUIRE(std::holds_alternative<ob::GateProceed>(r));
    CHECK(fake.calls == 1);
    CHECK(fake.seen_principal == "alice");
    CHECK(fake.seen_caller_key == "KEY-MARKER-TWO");
    CHECK(fake.seen_ttl == 120s);
}

TEST_CASE(
    "submit gate: a stored request with the same key and payload is the answer, with no ticket",
    "[outbound_submit_ticket]") {
    FakePorts fake;
    fake.existing =
        ob::KeyMatch{"0b0c4f60-aaaa-bbbb-cccc-000000000001", ob::RequestState::RetryWait};
    const auto r = ob::evaluate_submit_gate(good_args(), "alice", fake.ports());
    REQUIRE(std::holds_alternative<ob::GateExisting>(r));
    const auto& e = std::get<ob::GateExisting>(r);
    CHECK(e.request_id == "0b0c4f60-aaaa-bbbb-cccc-000000000001");
    CHECK(e.state == ob::RequestState::RetryWait);
}

TEST_CASE("submit gate: a call that may go on carries the subject of its payload digest",
          "[outbound_submit_ticket]") {
    FakePorts fake;
    fake.digest = digest_of(0x42);
    const auto r = ob::evaluate_submit_gate(good_args(), "alice", fake.ports());
    REQUIRE(std::holds_alternative<ob::GateProceed>(r));
    const auto expected =
        ob::build_ticket_subject(*ob::parse_submit_arguments(good_args()), digest_of(0x42));
    REQUIRE(expected.has_value());
    CHECK(std::get<ob::GateProceed>(r).subject == *expected);
    // The mint and the recall compute one string: the recall's extra approval_id changes nothing.
    auto recall = good_args();
    recall["approval_id"] = "ticket-1";
    const auto again = ob::evaluate_submit_gate(recall, "alice", fake.ports());
    REQUIRE(std::holds_alternative<ob::GateProceed>(again));
    CHECK(std::get<ob::GateProceed>(again).subject == *expected);
}

TEST_CASE("submit gate: an unwired or throwing service fails closed", "[outbound_submit_ticket]") {
    const ob::OutboundRequestPorts unwired;
    const auto a = ob::evaluate_submit_gate(good_args(), "alice", unwired);
    const auto& g = refusal_of(a);
    CHECK(g.code == ob::GateCode::Internal);
    CHECK(g.reason == "not_wired");
    CHECK(g.retry_after_ms < 0);

    FakePorts fake;
    fake.throws = true;
    const auto t = ob::evaluate_submit_gate(good_args(), "alice", fake.ports());
    const auto& gt = refusal_of(t);
    CHECK(gt.code == ob::GateCode::Internal);
    CHECK(gt.reason == "internal");
    CHECK(gt.retry_after_ms == 5000);
    CHECK_FALSE(gt.caller_fault);
}

TEST_CASE("submit ticket: the approver table names the one extra permission",
          "[outbound_submit_ticket]") {
    const auto* row = ob::approver_permission_for("mcp.submit_outbound_request");
    REQUIRE(row != nullptr);
    CHECK(row->securable == "OutboundRequest");
    CHECK(row->operation == "Execute");
    // A batch ticket has a row of its own: without it, anyone who may approve anything could
    // approve a batch.
    const auto* batch = ob::approver_permission_for("mcp.submit_outbound_request_batch");
    REQUIRE(batch != nullptr);
    CHECK(batch->securable == "OutboundRequest");
    CHECK(batch->operation == "Execute");
    CHECK(ob::approver_permission_for("submit_outbound_request_batch") == nullptr);
    CHECK(ob::approver_permission_for("mcp.execute_instruction") == nullptr);
    CHECK(ob::approver_permission_for("submit_outbound_request") == nullptr);
    CHECK(ob::approver_permission_for("") == nullptr);
    for (const char* id : {"mcp.cancel_outbound_request", "mcp.resolve_outbound_request",
                           "mcp.replay_outbound_request", "mcp.preview_outbound_request"}) {
        const auto* w = ob::approver_permission_for(id);
        REQUIRE(w != nullptr);
        CHECK(w->securable == "OutboundRequest");
        CHECK(w->operation == "Write");
    }
    // The Guardian Baseline lifecycle tools: the approver holds the permission the call needs.
    const auto* deploy = ob::approver_permission_for("mcp.deploy_guardian_baseline");
    REQUIRE(deploy != nullptr);
    CHECK(deploy->securable == "GuaranteedState");
    CHECK(deploy->operation == "Push");
    const auto* del = ob::approver_permission_for("mcp.delete_guardian_baseline");
    REQUIRE(del != nullptr);
    CHECK(del->securable == "GuaranteedState");
    CHECK(del->operation == "Delete");
    CHECK(ob::approver_permission_for("deploy_guardian_baseline") == nullptr);
    CHECK(ob::kBaselineDeployApproverRemediation.find("GuaranteedState:Push") !=
          std::string_view::npos);
    CHECK(ob::kBaselineDeployApproverRemediation.find("member_state_sha256") != std::string_view::npos);
    CHECK(ob::kBaselineDeleteApproverRemediation.find("GuaranteedState:Delete") !=
          std::string_view::npos);
    for (const auto text : {ob::kBaselineDeployApproverRemediation, ob::kBaselineDeleteApproverRemediation}) {
        CHECK(text.find("second administrator") != std::string_view::npos);
        CHECK(text.find("MFA") != std::string_view::npos);
    }
    CHECK(std::size(ob::kApproverPermissions) == 8);
}

TEST_CASE("submit ticket: the answers a ticket gives are fixed text that names no value",
          "[outbound_submit_ticket]") {
    CHECK(ob::kApproverRemediation.find("second administrator") != std::string_view::npos);
    CHECK(ob::kApproverRemediation.find("MFA") != std::string_view::npos);
    CHECK(ob::kApproverRemediation.find("OutboundRequest:Execute") != std::string_view::npos);
    CHECK(ob::kApproverRemediation.find("not the send") != std::string_view::npos);
    CHECK(ob::kDigestMismatchRemediation.find("not consumed") != std::string_view::npos);
    CHECK(ob::kDigestMismatchReason == "request_changed");
}

TEST_CASE("submit ticket: the MCP lifetime cap is the day the schema states",
          "[outbound_submit_ticket]") {
    CHECK(ob::kMcpMaxTtl == 86400s);
    const json schema = json::parse(ob::kMcpSubmitOutputSchema);
    CHECK(schema["required"] == json::array({"request_id", "state", "existing"}));
}

TEST_CASE("submit ticket: the subject text folds a name to one line of ASCII and cuts a long one",
          "[outbound_submit_ticket]") {
    CHECK(ob::fold_for_subject("plain-name", 48) == "plain-name");
    CHECK(ob::fold_for_subject("a\nb\tc\x01"
                               "d\x7f",
                               48) == "a_b_c_d_");
    // Each byte outside ASCII is folded alone, so the text is valid UTF-8 whatever was typed.
    CHECK(ob::fold_for_subject("caf\xc3\xa9", 48) == "caf__");
    CHECK(ob::fold_for_subject(std::string(10, 'x'), 10) == std::string(10, 'x'));
    CHECK(ob::fold_for_subject(std::string(11, 'x'), 10) == std::string(10, 'x') + "...");
    CHECK(ob::fold_for_subject("", 10).empty());
}

TEST_CASE("submit ticket: a refused request or refused arguments answer as the gate does",
          "[outbound_submit_ticket]") {
    const auto key = ob::refusal_for(ob::RequestError::KeyConflict);
    CHECK(key.code == ob::GateCode::InvalidParams);
    CHECK(key.caller_fault);
    CHECK(key.reason == "key_conflict");
    CHECK(key.retry_after_ms == -1);
    CHECK_FALSE(key.remediation.empty());

    const auto full = ob::refusal_for(ob::RequestError::QueueFull);
    CHECK(full.code == ob::GateCode::Internal);
    CHECK_FALSE(full.caller_fault);
    CHECK(full.retry_after_ms == 30000);

    const auto lost = ob::refusal_for(ob::RequestError::OutcomeUnknown);
    CHECK(lost.code == ob::GateCode::Internal);
    CHECK(lost.retry_after_ms == -1);

    const auto fault =
        ob::refusal_for(ob::ArgumentFault{"bad_ttl", "ttl_seconds must be at least 1"});
    CHECK(fault.code == ob::GateCode::InvalidParams);
    CHECK(fault.caller_fault);
    CHECK(fault.reason == "bad_ttl");
    CHECK(fault.message == "ttl_seconds must be at least 1");
    CHECK(fault.remediation.find("no approval was created or consumed") != std::string::npos);
    CHECK(fault.retry_after_ms == -1);
}
