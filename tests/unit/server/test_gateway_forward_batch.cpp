// Batched gateway command forwarding: the planner, the per-batch tally, and the executor driven
// against a real in-process ManagementService (a scripted fake gateway).
//
// What these pin (gateway_forward_executor.hpp's invariants):
//   - identical commands to one cluster share a SendCommand call, chunked at the batch bounds;
//     an agent never appears twice in one call and a batch is never empty (empty = broadcast);
//   - a batch is never re-sent once its RPC has started, whatever the stream does;
//   - every agent gets exactly one terminal outcome: its own, or one synthetic failure;
//   - a frame for an agent the batch did not target is refused and counted;
//   - at most `max_workers` batches are in flight;
//   - stop() cancels in-flight RPCs, joins the workers and resolves what was queued.

#include "gateway_forward_batch.hpp"
#include "gateway_forward_executor.hpp"

#include <catch2/catch_test_macros.hpp>

#include <grpcpp/grpcpp.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

namespace apb = ::yuzu::agent::v1;
namespace mgmt = ::yuzu::server::v1;
using namespace yuzu::server;
using namespace std::chrono_literals;

namespace {

struct Pending {
    std::string agent_id;
    apb::CommandRequest cmd;
    std::optional<std::string> cluster_id;
};

apb::CommandRequest make_cmd(const std::string& id, const std::string& param = "v") {
    apb::CommandRequest c;
    c.set_command_id(id);
    c.set_plugin("p");
    c.set_action("a");
    (*c.mutable_parameters())["k"] = param;
    return c;
}

// A route with a fake, never-dereferenced stub pointer, for the pure planner tests.
GatewayForwardRoute fake_route(std::uintptr_t n, std::string label) {
    return {reinterpret_cast<mgmt::ManagementService::Stub*>(n), nullptr, std::move(label)};
}

mgmt::SendCommandResponse frame(const std::string& agent, const std::string& cmd,
                                apb::CommandResponse::Status st, const std::string& out = "ok") {
    mgmt::SendCommandResponse r;
    r.set_agent_id(agent);
    r.mutable_response()->set_command_id(cmd);
    r.mutable_response()->set_status(st);
    r.mutable_response()->set_output(out);
    return r;
}

} // namespace

// ── Planner ──────────────────────────────────────────────────────────────────────────────────

TEST_CASE("plan_gateway_forward: identical commands share batches, chunked at max_agents",
          "[gateway_forward_batch]") {
    std::vector<Pending> pending;
    for (int i = 0; i < 2500; ++i)
        pending.push_back({"agent-" + std::to_string(i), make_cmd("c1"), std::nullopt});
    GatewayForwardPlan plan;
    plan_gateway_forward(
        pending, [](const auto&) { return fake_route(1, "default"); }, GatewayForwardLimits{},
        plan);
    REQUIRE(plan.unroutable.empty());
    REQUIRE(plan.batches.size() == 3);
    CHECK(plan.batches[0].agent_ids.size() == 1000);
    CHECK(plan.batches[1].agent_ids.size() == 1000);
    CHECK(plan.batches[2].agent_ids.size() == 500);
    std::set<std::string> all;
    for (const auto& b : plan.batches) {
        CHECK(b.cmd.command_id() == "c1");
        CHECK(b.route.label == "default");
        for (const auto& a : b.agent_ids)
            CHECK(all.insert(a).second);
    }
    CHECK(all.size() == 2500);
    // The input is untouched (a throw part-way must leave it resolvable).
    CHECK(pending[0].agent_id == "agent-0");
    CHECK(pending[0].cmd.command_id() == "c1");
}

TEST_CASE("plan_gateway_forward: different commands, clusters and parameters never share a batch",
          "[gateway_forward_batch]") {
    std::vector<Pending> pending{{"a1", make_cmd("c1"), "east"},
                                 {"a2", make_cmd("c1"), "west"},
                                 {"a3", make_cmd("c2"), "east"},
                                 {"a4", make_cmd("c1", "other"), "east"},
                                 {"a5", make_cmd("c1"), "east"}};
    GatewayForwardPlan plan;
    plan_gateway_forward(
        pending,
        [](const std::optional<std::string>& c) {
            return *c == "east" ? fake_route(1, "east") : fake_route(2, "west");
        },
        GatewayForwardLimits{}, plan);
    REQUIRE(plan.batches.size() == 4);
    CHECK(plan.batches[0].agent_ids == std::vector<std::string>{"a1", "a5"});
    CHECK(plan.batches[1].agent_ids == std::vector<std::string>{"a2"});
    CHECK(plan.batches[2].agent_ids == std::vector<std::string>{"a3"});
    CHECK(plan.batches[3].agent_ids == std::vector<std::string>{"a4"});
    CHECK(plan.batches[3].cmd.parameters().at("k") == "other");
}

TEST_CASE("plan_gateway_forward: map order does not split a group", "[gateway_forward_batch]") {
    apb::CommandRequest x = make_cmd("c1");
    apb::CommandRequest y;
    y.set_command_id("c1");
    y.set_plugin("p");
    y.set_action("a");
    (*y.mutable_parameters())["z"] = "1";
    (*y.mutable_parameters())["k"] = "v";
    (*x.mutable_parameters())["z"] = "1";
    std::vector<Pending> pending{{"a1", x, std::nullopt}, {"a2", y, std::nullopt}};
    GatewayForwardPlan plan;
    plan_gateway_forward(
        pending, [](const auto&) { return fake_route(1, "default"); }, GatewayForwardLimits{},
        plan);
    REQUIRE(plan.batches.size() == 1);
    CHECK(plan.batches[0].agent_ids.size() == 2);
}

TEST_CASE("plan_gateway_forward: a duplicate agent goes to another batch, never the same one",
          "[gateway_forward_batch]") {
    std::vector<Pending> pending{{"a1", make_cmd("c1"), std::nullopt},
                                 {"a2", make_cmd("c1"), std::nullopt},
                                 {"a1", make_cmd("c1"), std::nullopt}};
    GatewayForwardPlan plan;
    plan_gateway_forward(
        pending, [](const auto&) { return fake_route(1, "default"); }, GatewayForwardLimits{},
        plan);
    REQUIRE(plan.batches.size() == 2);
    CHECK(plan.batches[0].agent_ids == std::vector<std::string>{"a1", "a2"});
    CHECK(plan.batches[1].agent_ids == std::vector<std::string>{"a1"});
}

TEST_CASE("plan_gateway_forward: the byte budget splits batches; an oversize command still goes "
          "one agent per call",
          "[gateway_forward_batch]") {
    std::vector<Pending> pending;
    for (int i = 0; i < 10; ++i)
        pending.push_back(
            {std::string(100, static_cast<char>('a' + i)), make_cmd("c1"), std::nullopt});
    GatewayForwardPlan plan;
    GatewayForwardLimits limits;
    limits.max_request_bytes = 400; // the command is ~20 bytes; ~3 ids of 106 bytes fit
    plan_gateway_forward(
        pending, [](const auto&) { return fake_route(1, "default"); }, limits, plan);
    REQUIRE(plan.batches.size() > 1);
    std::size_t total = 0;
    for (const auto& b : plan.batches) {
        CHECK(!b.agent_ids.empty());
        CHECK(b.agent_ids.size() <= 3);
        total += b.agent_ids.size();
    }
    CHECK(total == 10);

    GatewayForwardPlan tiny;
    limits.max_request_bytes = 1;
    plan_gateway_forward(
        pending, [](const auto&) { return fake_route(1, "default"); }, limits, tiny);
    CHECK(tiny.batches.size() == 10);
}

TEST_CASE("plan_gateway_forward: an unroutable cluster is reported by index, never batched",
          "[gateway_forward_batch]") {
    std::vector<Pending> pending{{"a1", make_cmd("c1"), "nowhere"}, {"a2", make_cmd("c1"), "east"}};
    GatewayForwardPlan plan;
    plan_gateway_forward(
        pending,
        [](const std::optional<std::string>& c) {
            return *c == "east" ? fake_route(1, "east")
                                : GatewayForwardRoute{nullptr, nullptr, "unknown"};
        },
        GatewayForwardLimits{}, plan);
    REQUIRE(plan.unroutable.size() == 1);
    CHECK(plan.unroutable[0].index == 0);
    CHECK(plan.unroutable[0].label == "unknown");
    REQUIRE(plan.batches.size() == 1);
    CHECK(plan.batches[0].agent_ids == std::vector<std::string>{"a2"});
}

// ── Tally ────────────────────────────────────────────────────────────────────────────────────

TEST_CASE("GatewayBatchTally: frames for agents outside the batch or other commands are refused",
          "[gateway_forward_batch]") {
    GatewayBatchTally t("c1", {"a1", "a2"});
    CHECK(t.on_frame(frame("intruder", "c1", apb::CommandResponse::SUCCESS)).action ==
          GatewayBatchTally::Action::kRefuseNotInBatch);
    CHECK(t.on_frame(frame("a1", "c-other", apb::CommandResponse::SUCCESS)).action ==
          GatewayBatchTally::Action::kRefuseCommandMismatch);
    CHECK(t.on_frame(frame("a1", "", apb::CommandResponse::SUCCESS)).action ==
          GatewayBatchTally::Action::kRefuseCommandMismatch);
    auto v = t.on_frame(frame("a1", "c1", apb::CommandResponse::RUNNING));
    CHECK(v.action == GatewayBatchTally::Action::kApply);
    CHECK_FALSE(v.terminal);
    v = t.on_frame(frame("a1", "c1", apb::CommandResponse::SUCCESS));
    CHECK(v.action == GatewayBatchTally::Action::kApply);
    CHECK(v.terminal);
    CHECK(t.on_frame(frame("a1", "c1", apb::CommandResponse::SUCCESS)).action ==
          GatewayBatchTally::Action::kRefuseAfterTerminal);

    const auto out = t.finish(GatewayBatchEnd::kOk);
    CHECK(out.ok_count == 1);
    REQUIRE(out.resolutions.size() == 1);
    CHECK(out.resolutions[0].agent_id == "a2");
    CHECK(out.resolutions[0].reason_code == "gateway_no_response");
    CHECK(out.resolutions[0].metric_status == "no_response");
}

TEST_CASE("GatewayBatchTally: a not_connected frame with no command id is repaired and terminal",
          "[gateway_forward_batch]") {
    GatewayBatchTally t("c1", {"a1"});
    auto f = frame("a1", "", apb::CommandResponse::FAILURE, "not_connected");
    f.mutable_response()->set_exit_code(-1);
    const auto v = t.on_frame(f);
    CHECK(v.action == GatewayBatchTally::Action::kApplyRepaired);
    CHECK(v.not_connected);
    CHECK(v.terminal);
    const auto out = t.finish(GatewayBatchEnd::kOk);
    CHECK(out.ok_count == 0); // counted as not_connected, never "ok"
    CHECK(out.resolutions.empty());
}

TEST_CASE("GatewayBatchTally: only foreign frames on a clean end read as agent mismatch",
          "[gateway_forward_batch]") {
    GatewayBatchTally t("c1", {"a1"});
    (void)t.on_frame(frame("intruder", "c1", apb::CommandResponse::SUCCESS));
    const auto out = t.finish(GatewayBatchEnd::kOk);
    REQUIRE(out.resolutions.size() == 1);
    CHECK(out.resolutions[0].reason_code == "gateway_agent_mismatch");
    CHECK(out.resolutions[0].metric_status.empty()); // counted per refused frame
}

TEST_CASE("GatewayBatchTally: a failed stream resolves only the agents without a terminal answer",
          "[gateway_forward_batch]") {
    for (auto [end, code, status] :
         std::vector<std::tuple<GatewayBatchEnd, std::string, std::string>>{
             {GatewayBatchEnd::kUnauthenticated, "gateway_unauthenticated", "unauthenticated"},
             {GatewayBatchEnd::kUnavailableSent, "gateway_unavailable", "unavailable"},
             {GatewayBatchEnd::kOtherSent, "gateway_forward_failed", "other"},
             {GatewayBatchEnd::kNeverSent, "gateway_unreachable", "unavailable"},
             {GatewayBatchEnd::kShutdownNotSent, "gateway_forward_shutdown", "shutdown"},
             {GatewayBatchEnd::kNotStarted, "gateway_forward_spawn_failed", ""}}) {
        GatewayBatchTally t("c1", {"a1", "a2", "a3"});
        (void)t.on_frame(frame("a1", "c1", apb::CommandResponse::SUCCESS));
        (void)t.on_frame(frame("a2", "c1", apb::CommandResponse::RUNNING));
        const auto out = t.finish(end, 14);
        CHECK(out.ok_count == 0);
        std::set<std::string> got;
        for (const auto& r : out.resolutions) {
            CHECK(r.reason_code == code);
            CHECK(std::string(r.metric_status) == status);
            got.insert(r.agent_id);
        }
        CHECK(got == std::set<std::string>{"a2", "a3"});
    }
}

TEST_CASE("GatewayBatchTally: an agent's frames past its frame budget are dropped, its terminal "
          "frame is not, and its batch-mates are untouched",
          "[gateway_forward_batch][frame_budget]") {
    FrameCapLimits cap;
    cap.output_frames = 3;
    GatewayBatchTally t("c1", {"flood", "mate"}, cap);
    for (int i = 0; i < 3; ++i)
        CHECK(t.on_frame(frame("flood", "c1", apb::CommandResponse::RUNNING)).action ==
              GatewayBatchTally::Action::kApply);
    for (int i = 0; i < 50; ++i) {
        const auto v = t.on_frame(frame("flood", "c1", apb::CommandResponse::RUNNING));
        CHECK(v.action == GatewayBatchTally::Action::kDropCapped);
        CHECK(v.cap == FrameCapVerdict::kDropOutput);
        CHECK(v.budget != nullptr);
    }
    CHECK(t.on_frame(frame("mate", "c1", apb::CommandResponse::RUNNING)).action ==
          GatewayBatchTally::Action::kApply);
    const auto term = t.on_frame(frame("flood", "c1", apb::CommandResponse::SUCCESS, ""));
    CHECK(term.action == GatewayBatchTally::Action::kApply);
    CHECK(term.terminal);
    // Keepalive cadence is its own budget; timing frames too.
    const auto ka = t.on_frame(frame("mate", "c1", apb::CommandResponse::RUNNING, "__keepalive__"));
    CHECK(ka.action == GatewayBatchTally::Action::kApply);
    const auto ka2 = t.on_frame(frame("mate", "c1", apb::CommandResponse::RUNNING, "__keepalive__"));
    CHECK(ka2.action == GatewayBatchTally::Action::kDropCapped);
    CHECK(ka2.cap == FrameCapVerdict::kDropKeepalive);
    const auto out = t.finish(GatewayBatchEnd::kOk);
    CHECK(out.ok_count == 1);
    REQUIRE(out.resolutions.size() == 1);
    CHECK(out.resolutions[0].agent_id == "mate");
}

// ── Executor against an in-process fake gateway ──────────────────────────────────────────────

namespace {

// A scripted ManagementService. `script` decides, per request, which frames to send and the
// final status; it may block (it runs on the server's handler thread).
class FakeGateway final : public mgmt::ManagementService::Service {
public:
    using Script = std::function<grpc::Status(grpc::ServerContext*, const mgmt::SendCommandRequest&,
                                              grpc::ServerWriter<mgmt::SendCommandResponse>*)>;
    Script script;
    std::atomic<int> calls{0};
    std::atomic<int> concurrent{0};
    std::atomic<int> max_concurrent{0};
    std::mutex mu;
    std::vector<std::vector<std::string>> requests;

    grpc::Status SendCommand(grpc::ServerContext* ctx, const mgmt::SendCommandRequest* req,
                             grpc::ServerWriter<mgmt::SendCommandResponse>* w) override {
        ++calls;
        const int now = ++concurrent;
        int prev = max_concurrent.load();
        while (now > prev && !max_concurrent.compare_exchange_weak(prev, now)) {}
        {
            std::lock_guard lock(mu);
            requests.emplace_back(req->agent_ids().begin(), req->agent_ids().end());
        }
        auto st = script(ctx, *req, w);
        --concurrent;
        return st;
    }
};

// Answers every agent with SUCCESS.
grpc::Status answer_all(grpc::ServerContext*, const mgmt::SendCommandRequest& req,
                        grpc::ServerWriter<mgmt::SendCommandResponse>* w) {
    for (const auto& a : req.agent_ids())
        w->Write(frame(a, req.command().command_id(), apb::CommandResponse::SUCCESS));
    return grpc::Status::OK;
}

struct Harness {
    FakeGateway gw;
    int port = 0;
    std::unique_ptr<grpc::Server> server;
    std::shared_ptr<grpc::Channel> channel;
    std::unique_ptr<mgmt::ManagementService::Stub> stub;

    std::mutex mu;
    std::map<std::string, std::vector<apb::CommandResponse>> applied; // agent -> frames
    std::map<std::string, double> counted;                            // status -> n
    std::map<std::string, int> capped;                                // agent -> frames

    Harness() {
        grpc::ServerBuilder b;
        b.AddListeningPort("127.0.0.1:0", grpc::InsecureServerCredentials(), &port);
        b.RegisterService(&gw);
        server = b.BuildAndStart();
        REQUIRE(server != nullptr);
        channel = grpc::CreateChannel("127.0.0.1:" + std::to_string(port),
                                      grpc::InsecureChannelCredentials());
        stub = mgmt::ManagementService::NewStub(channel);
    }
    ~Harness() {
        if (server)
            server->Shutdown(std::chrono::system_clock::now() + 2s);
    }

    GatewayForwardIo io() {
        return {.apply =
                    [this](const std::string& a, const apb::CommandResponse& r, bool) {
                        std::lock_guard lock(mu);
                        applied[a].push_back(r);
                    },
                .apply_synthetic = {},
                .count =
                    [this](const std::string&, std::string_view s, double n) {
                        std::lock_guard lock(mu);
                        counted[std::string(s)] += n;
                    },
                .depth = {},
                .capped =
                    [this](const std::string& a, const apb::CommandResponse&, FrameCapVerdict,
                           PairFrameBudget&) {
                        std::lock_guard lock(mu);
                        ++capped[a];
                    }};
    }

    GatewayForwardBatch batch(const std::string& cmd_id, int n, const std::string& prefix = "a") {
        GatewayForwardBatch b;
        b.route = {stub.get(), channel.get(), "default"};
        b.cmd = make_cmd(cmd_id);
        for (int i = 0; i < n; ++i)
            b.agent_ids.push_back(prefix + std::to_string(i));
        return b;
    }

    // Every agent has exactly one terminal frame applied. Returns the terminal frames by agent.
    std::map<std::string, apb::CommandResponse> one_terminal_each(int n,
                                                                  const std::string& prefix = "a") {
        std::lock_guard lock(mu);
        std::map<std::string, apb::CommandResponse> out;
        for (int i = 0; i < n; ++i) {
            const auto it = applied.find(prefix + std::to_string(i));
            REQUIRE(it != applied.end());
            int terminals = 0;
            for (const auto& r : it->second) {
                if (r.status() != apb::CommandResponse::RUNNING) {
                    ++terminals;
                    out[it->first] = r;
                }
            }
            CHECK(terminals == 1);
        }
        return out;
    }
};

GatewayForwardTiming fast_timing() {
    GatewayForwardTiming t;
    t.timeout_seconds = 5;
    t.deadline_slack = 5s;
    t.connect_attempts = 2;
    t.connect_wait = 300ms;
    t.backoff_base = 10ms;
    return t;
}

} // namespace

TEST_CASE("GatewayForwardExecutor: a 2500-agent command is three SendCommand calls, one terminal "
          "each",
          "[gateway_forward_batch][grpc]") {
    Harness h;
    h.gw.script = answer_all;
    GatewayForwardExecutor ex(4, h.io(), fast_timing());

    std::vector<Pending> pending;
    for (int i = 0; i < 2500; ++i)
        pending.push_back({"a" + std::to_string(i), make_cmd("c1"), std::nullopt});
    GatewayForwardPlan plan;
    plan_gateway_forward(
        pending,
        [&](const auto&) { return GatewayForwardRoute{h.stub.get(), h.channel.get(), "default"}; },
        GatewayForwardLimits{}, plan);
    for (auto& b : plan.batches)
        REQUIRE(ex.submit(std::move(b)));
    REQUIRE(ex.wait_idle(20s));
    CHECK(h.gw.calls == 3);
    const auto terminals = h.one_terminal_each(2500);
    for (const auto& [a, r] : terminals)
        CHECK(r.status() == apb::CommandResponse::SUCCESS);
    CHECK(h.counted["ok"] == 2500);
    CHECK(ex.workers() <= 4);
}

TEST_CASE("GatewayForwardExecutor: a stream that fails part-way is NOT re-sent; the unanswered "
          "agents are resolved once",
          "[gateway_forward_batch][grpc]") {
    Harness h;
    h.gw.script = [](grpc::ServerContext*, const mgmt::SendCommandRequest& req,
                     grpc::ServerWriter<mgmt::SendCommandResponse>* w) {
        int i = 0;
        for (const auto& a : req.agent_ids()) {
            if (i++ == 4)
                break;
            w->Write(frame(a, req.command().command_id(), apb::CommandResponse::SUCCESS));
        }
        return grpc::Status(grpc::StatusCode::UNAVAILABLE, "connection reset");
    };
    GatewayForwardExecutor ex(2, h.io(), fast_timing());
    REQUIRE(ex.submit(h.batch("c1", 10)));
    REQUIRE(ex.wait_idle(20s));
    CHECK(h.gw.calls == 1); // never re-sent
    const auto terminals = h.one_terminal_each(10);
    int real = 0, synth = 0;
    for (const auto& [a, r] : terminals) {
        if (r.status() == apb::CommandResponse::SUCCESS) {
            ++real;
        } else {
            ++synth;
            CHECK(r.error().code() == "gateway_unavailable");
            CHECK(r.command_id() == "c1");
            CHECK(r.exit_code() == -1);
        }
    }
    CHECK(real == 4);
    CHECK(synth == 6);
    CHECK(h.counted["unavailable"] == 6);
    CHECK(h.counted["ok"] == 0);
}

TEST_CASE("GatewayForwardExecutor: a frame for an agent the batch did not target is refused",
          "[gateway_forward_batch][grpc]") {
    Harness h;
    h.gw.script = [](grpc::ServerContext*, const mgmt::SendCommandRequest& req,
                     grpc::ServerWriter<mgmt::SendCommandResponse>* w) {
        w->Write(
            frame("victim-elsewhere", req.command().command_id(), apb::CommandResponse::SUCCESS));
        w->Write(
            frame(req.agent_ids(0), req.command().command_id(), apb::CommandResponse::SUCCESS));
        return grpc::Status::OK; // a1 never answered: the gateway's time limit ran out
    };
    GatewayForwardExecutor ex(1, h.io(), fast_timing());
    REQUIRE(ex.submit(h.batch("c1", 2)));
    REQUIRE(ex.wait_idle(20s));
    {
        std::lock_guard lock(h.mu);
        CHECK_FALSE(h.applied.contains("victim-elsewhere"));
    }
    const auto terminals = h.one_terminal_each(2);
    CHECK(terminals.at("a0").status() == apb::CommandResponse::SUCCESS);
    CHECK(terminals.at("a1").error().code() == "gateway_no_response");
    CHECK(h.counted["agent_mismatch"] == 1);
    CHECK(h.counted["ok"] == 1);
    CHECK(h.counted["no_response"] == 1);
}

TEST_CASE("GatewayForwardExecutor: UNAUTHENTICATED resolves every agent, once",
          "[gateway_forward_batch][grpc]") {
    Harness h;
    h.gw.script = [](grpc::ServerContext*, const mgmt::SendCommandRequest&,
                     grpc::ServerWriter<mgmt::SendCommandResponse>*) {
        return grpc::Status(grpc::StatusCode::UNAUTHENTICATED, "unauthenticated");
    };
    GatewayForwardExecutor ex(1, h.io(), fast_timing());
    REQUIRE(ex.submit(h.batch("c1", 3)));
    REQUIRE(ex.wait_idle(20s));
    CHECK(h.gw.calls == 1);
    for (const auto& [a, r] : h.one_terminal_each(3))
        CHECK(r.error().code() == "gateway_unauthenticated");
    CHECK(h.counted["unauthenticated"] == 3);
}

TEST_CASE("GatewayForwardExecutor: a gateway that is never reachable is not sent to and resolves "
          "as not delivered",
          "[gateway_forward_batch][grpc]") {
    Harness h;
    // A channel to a port nothing listens on: bind an ephemeral port, then close it.
    int dead_port = 0;
    {
        const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        REQUIRE(fd >= 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        REQUIRE(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        socklen_t len = sizeof(addr);
        REQUIRE(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
        dead_port = ntohs(addr.sin_port);
        ::close(fd);
    }
    auto ch = grpc::CreateChannel("127.0.0.1:" + std::to_string(dead_port),
                                  grpc::InsecureChannelCredentials());
    auto stub = mgmt::ManagementService::NewStub(ch);
    GatewayForwardExecutor ex(1, h.io(), fast_timing());
    auto b = h.batch("c1", 3);
    b.route = {stub.get(), ch.get(), "default"};
    REQUIRE(ex.submit(std::move(b)));
    REQUIRE(ex.wait_idle(20s));
    for (const auto& [a, r] : h.one_terminal_each(3))
        CHECK(r.error().code() == "gateway_unreachable");
    CHECK(h.counted["unavailable"] == 3);
}

TEST_CASE("GatewayForwardExecutor: in-flight batches never exceed the worker bound",
          "[gateway_forward_batch][grpc]") {
    Harness h;
    h.gw.script = [](grpc::ServerContext* ctx, const mgmt::SendCommandRequest& req,
                     grpc::ServerWriter<mgmt::SendCommandResponse>* w) {
        std::this_thread::sleep_for(50ms);
        return answer_all(ctx, req, w);
    };
    GatewayForwardExecutor ex(3, h.io(), fast_timing());
    for (int i = 0; i < 12; ++i)
        REQUIRE(ex.submit(h.batch("c" + std::to_string(i), 1, "b" + std::to_string(i) + "-")));
    REQUIRE(ex.wait_idle(30s));
    CHECK(h.gw.calls == 12);
    CHECK(h.gw.max_concurrent <= 3);
    CHECK(ex.workers() <= 3);
}

TEST_CASE("GatewayForwardExecutor: stop() cancels in flight, joins, and resolves queued batches",
          "[gateway_forward_batch][grpc]") {
    Harness h;
    std::atomic<bool> release{false};
    h.gw.script = [&](grpc::ServerContext* ctx, const mgmt::SendCommandRequest& req,
                      grpc::ServerWriter<mgmt::SendCommandResponse>* w) {
        w->Write(
            frame(req.agent_ids(0), req.command().command_id(), apb::CommandResponse::RUNNING));
        while (!ctx->IsCancelled() && !release)
            std::this_thread::sleep_for(5ms);
        return grpc::Status::OK;
    };
    auto ex = std::make_unique<GatewayForwardExecutor>(1, h.io(), fast_timing());
    REQUIRE(ex->submit(h.batch("c1", 2, "x")));
    REQUIRE(ex->submit(h.batch("c2", 2, "y"))); // queued behind the blocked one
    for (int i = 0; i < 200 && h.gw.calls == 0; ++i)
        std::this_thread::sleep_for(5ms);
    REQUIRE(h.gw.calls == 1);
    ex->stop();
    CHECK(ex->workers() == 0);
    CHECK_FALSE(ex->submit(h.batch("c3", 1, "z")));
    release = true;
    CHECK(h.gw.calls == 1); // the queued batch was never sent
    for (const auto& [a, r] : h.one_terminal_each(2, "x"))
        CHECK(r.error().code() == "gateway_forward_failed"); // CANCELLED, after it was sent
    for (const auto& [a, r] : h.one_terminal_each(2, "y"))
        CHECK(r.error().code() == "gateway_forward_shutdown");
    CHECK(h.counted["shutdown"] == 2);
}

TEST_CASE("GatewayForwardExecutor: an empty batch is refused (it would be a gateway broadcast)",
          "[gateway_forward_batch]") {
    GatewayForwardExecutor ex(1, GatewayForwardIo{}, fast_timing());
    GatewayForwardBatch b;
    b.route = fake_route(1, "default");
    b.cmd = make_cmd("c1");
    CHECK_FALSE(ex.submit(std::move(b)));
    CHECK(ex.workers() == 0);
}

TEST_CASE("GatewayForwardExecutor: a flooding agent's frames past its budget are never applied; "
          "every batch-mate is answered",
          "[gateway_forward_batch][grpc][frame_budget]") {
    Harness h;
    // agent a0 floods 2,000 RUNNING frames before its terminal; the others answer once.
    h.gw.script = [](grpc::ServerContext*, const mgmt::SendCommandRequest& req,
                     grpc::ServerWriter<mgmt::SendCommandResponse>* w) {
        const auto& cmd = req.command().command_id();
        for (int i = 0; i < 2000; ++i)
            w->Write(frame(req.agent_ids(0), cmd, apb::CommandResponse::RUNNING, "row"));
        for (const auto& a : req.agent_ids())
            w->Write(frame(a, cmd, apb::CommandResponse::SUCCESS, ""));
        return grpc::Status::OK;
    };
    GatewayForwardPolicy policy;
    policy.frame_cap.output_frames = 256;
    GatewayForwardExecutor ex(1, h.io(), fast_timing(), policy);
    REQUIRE(ex.submit(h.batch("c1", 10)));
    REQUIRE(ex.wait_idle(20s));
    const auto terminals = h.one_terminal_each(10);
    for (const auto& [a, r] : terminals)
        CHECK(r.status() == apb::CommandResponse::SUCCESS);
    std::lock_guard lock(h.mu);
    CHECK(h.applied["a0"].size() == 256 + 1); // the budget, then its own terminal frame
    CHECK(h.capped["a0"] == 2000 - 256);
    CHECK(h.capped.size() == 1);
    CHECK(h.counted["ok"] == 10);
}

// ── Protective lane (ADR-2005's pattern, on the server's gateway forwarder) ──────────────────

TEST_CASE("GatewayForwardExecutor: a protective batch dispatches at once while every ordinary "
          "worker is held by a long batch",
          "[gateway_forward_batch][grpc][protective_lane]") {
    Harness h;
    std::atomic<bool> release{false};
    std::atomic<int> protective_seen{0};
    h.gw.script = [&](grpc::ServerContext* ctx, const mgmt::SendCommandRequest& req,
                      grpc::ServerWriter<mgmt::SendCommandResponse>* w) {
        if (req.command().plugin() == "firewall") {
            ++protective_seen;
            return answer_all(ctx, req, w);
        }
        while (!release && !ctx->IsCancelled())
            std::this_thread::sleep_for(5ms);
        return answer_all(ctx, req, w);
    };
    GatewayForwardPolicy policy;
    policy.reserved_protective = 1;
    GatewayForwardExecutor ex(4, h.io(), fast_timing(), policy);
    // Six long fleet batches: three run (4 workers - 1 reserved), three queue.
    for (int i = 0; i < 6; ++i)
        REQUIRE(ex.submit(h.batch("fleet" + std::to_string(i), 1, "f" + std::to_string(i) + "-")));
    for (int i = 0; i < 400 && h.gw.concurrent < 3; ++i)
        std::this_thread::sleep_for(5ms);
    REQUIRE(h.gw.concurrent == 3);
    std::this_thread::sleep_for(50ms);
    CHECK(h.gw.concurrent == 3); // the reserved worker never took an ordinary batch

    auto q = h.batch("quarantine-1", 1, "q");
    q.cmd.set_plugin("firewall");
    q.cmd.set_action("quarantine");
    REQUIRE(ex.submit(std::move(q)));
    for (int i = 0; i < 400 && protective_seen == 0; ++i)
        std::this_thread::sleep_for(5ms);
    CHECK(protective_seen == 1); // dispatched while every fleet batch still runs or waits
    {
        std::lock_guard lock(h.mu);
        CHECK(h.applied.contains("q0"));
    }
    release = true;
    REQUIRE(ex.wait_idle(20s));
    CHECK(h.gw.calls == 7);
    CHECK(h.gw.max_concurrent <= 4);
}

TEST_CASE("GatewayForwardExecutor: protective batches are taken before queued ordinary ones and "
          "may use every worker",
          "[gateway_forward_batch][grpc][protective_lane]") {
    Harness h;
    std::mutex order_mu;
    std::vector<std::string> order;
    std::atomic<bool> release{false};
    h.gw.script = [&](grpc::ServerContext* ctx, const mgmt::SendCommandRequest& req,
                      grpc::ServerWriter<mgmt::SendCommandResponse>* w) {
        {
            std::lock_guard lock(order_mu);
            order.push_back(req.command().command_id());
        }
        while (req.command().command_id() == "hold" && !release && !ctx->IsCancelled())
            std::this_thread::sleep_for(5ms);
        return answer_all(ctx, req, w);
    };
    GatewayForwardPolicy policy;
    policy.reserved_protective = 1;
    GatewayForwardExecutor ex(2, h.io(), fast_timing(), policy);
    REQUIRE(ex.submit(h.batch("hold", 1, "h")));
    for (int i = 0; i < 400 && h.gw.calls == 0; ++i)
        std::this_thread::sleep_for(5ms);
    REQUIRE(ex.submit(h.batch("ordinary", 1, "o"))); // waits: the one ordinary worker is busy
    auto g = h.batch("guard", 1, "g");
    g.cmd.set_plugin("__guard__");
    g.cmd.set_action("push_rules");
    REQUIRE(ex.submit(std::move(g)));
    REQUIRE(ex.wait_idle(200ms) == false);
    {
        std::lock_guard lock(order_mu);
        REQUIRE(order.size() == 2);
        CHECK(order[1] == "guard");
    }
    release = true;
    REQUIRE(ex.wait_idle(20s));
    std::lock_guard lock(order_mu);
    CHECK(order == std::vector<std::string>{"hold", "guard", "ordinary"});
}

TEST_CASE("GatewayForwardExecutor: the reserve never takes the last worker, and ordinary "
          "plugins with protective-sounding names are not protective",
          "[gateway_forward_batch][protective_lane]") {
    CHECK(gateway_forward_reserved_protective(1, 8) == 0);
    CHECK(gateway_forward_reserved_protective(2, 8) == 1);
    CHECK(gateway_forward_reserved_protective(64, 8) == 8);
    CHECK(gateway_forward_reserved_protective(64, 0) == 0);
    apb::CommandRequest c = make_cmd("x");
    c.set_plugin("firewall");
    c.set_action("rules");
    CHECK_FALSE(is_protective_forward(c));
    c.set_action("Quarantine");
    CHECK(is_protective_forward(c));
    c.set_plugin("__guard__");
    c.set_action("push_rules");
    CHECK(is_protective_forward(c));
}

TEST_CASE("GatewayForwardExecutor: stop() resolves queued protective and ordinary batches alike",
          "[gateway_forward_batch][grpc][protective_lane]") {
    Harness h;
    h.gw.script = [](grpc::ServerContext* ctx, const mgmt::SendCommandRequest&,
                     grpc::ServerWriter<mgmt::SendCommandResponse>*) {
        while (!ctx->IsCancelled())
            std::this_thread::sleep_for(5ms);
        return grpc::Status::OK;
    };
    GatewayForwardPolicy fixed; // the fixed pool: no protective overflow thread
    fixed.protective_overflow = 0;
    GatewayForwardExecutor ex(1, h.io(), fast_timing(),
                              fixed); // one worker: the reserve clamps to 0
    CHECK(ex.reserved_protective() == 0);
    REQUIRE(ex.submit(h.batch("hold", 1, "h")));
    for (int i = 0; i < 400 && h.gw.calls == 0; ++i)
        std::this_thread::sleep_for(5ms);
    REQUIRE(ex.submit(h.batch("ordinary", 2, "o")));
    auto q = h.batch("release", 2, "q");
    q.cmd.set_plugin("firewall");
    q.cmd.set_action("release");
    REQUIRE(ex.submit(std::move(q)));
    CHECK(ex.queued() == 2);
    ex.stop();
    CHECK(ex.queued() == 0);
    CHECK(h.gw.calls == 1); // neither queued batch was sent
    for (const auto& [a, r] : h.one_terminal_each(2, "o"))
        CHECK(r.error().code() == "gateway_forward_shutdown");
    for (const auto& [a, r] : h.one_terminal_each(2, "q"))
        CHECK(r.error().code() == "gateway_forward_shutdown");
    CHECK(h.counted["shutdown"] == 4);
}

// Governance F1 (2026-12-13): a few compromised, quarantined agents that accept protective
// commands and never answer must not delay a NEW protective action for another device. Before
// the fix each unanswered protective batch held a worker for the whole router timeout, so as
// many such agents as there were reserved workers (here two, the reconciler's status read and
// re-apply for each) left a new quarantine queued until one of them timed out.
TEST_CASE("GatewayForwardExecutor: unanswered protective batches never delay a new protective "
          "action for another device",
          "[gateway_forward_batch][grpc][protective_lane][f1]") {
    Harness h;
    std::atomic<bool> release{false};
    std::atomic<int> victim_seen{0};
    h.gw.script = [&](grpc::ServerContext* ctx, const mgmt::SendCommandRequest& req,
                      grpc::ServerWriter<mgmt::SendCommandResponse>* w) {
        if (req.agent_ids(0) == "victim0") {
            ++victim_seen;
            return answer_all(ctx, req, w);
        }
        // Ordinary fleet batches and the compromised agents' protective batches: accepted,
        // never answered (until the test ends or the RPC is cancelled).
        while (!release && !ctx->IsCancelled())
            std::this_thread::sleep_for(5ms);
        return grpc::Status::OK;
    };
    GatewayForwardPolicy policy;
    policy.reserved_protective = 2;
    GatewayForwardExecutor ex(4, h.io(), fast_timing(), policy);
    // The ordinary lane is full: two long fleet questions on the two ordinary workers.
    for (int i = 0; i < 2; ++i)
        REQUIRE(ex.submit(h.batch("fleet" + std::to_string(i), 1, "f" + std::to_string(i) + "-")));
    // Two compromised agents, each sent the reconciler's status read and a re-apply.
    for (int e = 0; e < 2; ++e) {
        for (const char* action : {"quarantine_status", "quarantine"}) {
            auto b = h.batch(std::string(action) + "-evil" + std::to_string(e), 1,
                             "evil" + std::to_string(e) + "-");
            b.cmd.set_plugin("firewall");
            b.cmd.set_action(action);
            REQUIRE(ex.submit(std::move(b)));
        }
    }
    for (int i = 0; i < 400 && h.gw.concurrent < 4; ++i)
        std::this_thread::sleep_for(5ms);

    // An operator quarantines another device.
    auto q = h.batch("quarantine-victim", 1, "victim");
    q.cmd.set_plugin("firewall");
    q.cmd.set_action("quarantine");
    REQUIRE(ex.submit(std::move(q)));
    for (int i = 0; i < 200 && victim_seen == 0; ++i)
        std::this_thread::sleep_for(5ms);
    CHECK(victim_seen == 1); // sent within one second, not after the router timeout
    release = true;
    REQUIRE(ex.wait_idle(30s));
    const auto t = h.one_terminal_each(1, "victim");
    CHECK(t.at("victim0").status() == apb::CommandResponse::SUCCESS);
}

TEST_CASE("GatewayForwardExecutor: at most one protective batch is in flight per agent; a batch "
          "naming a busy agent sends its other agents at once",
          "[gateway_forward_batch][grpc][protective_lane][f1]") {
    Harness h;
    std::atomic<bool> release{false};
    std::mutex seen_mu;
    std::vector<std::vector<std::string>> seen;
    h.gw.script = [&](grpc::ServerContext* ctx, const mgmt::SendCommandRequest& req,
                      grpc::ServerWriter<mgmt::SendCommandResponse>* w) {
        {
            std::lock_guard lock(seen_mu);
            seen.emplace_back(req.agent_ids().begin(), req.agent_ids().end());
        }
        if (req.agent_ids(0) == "evil0") {
            while (!release && !ctx->IsCancelled())
                std::this_thread::sleep_for(5ms);
            return grpc::Status::OK; // never answered
        }
        return answer_all(ctx, req, w);
    };
    GatewayForwardExecutor ex(8, h.io(), fast_timing());
    auto first = h.batch("status-1", 1, "evil");
    first.cmd.set_plugin("firewall");
    first.cmd.set_action("quarantine_status");
    REQUIRE(ex.submit(std::move(first)));
    for (int i = 0; i < 400 && h.gw.calls == 0; ++i)
        std::this_thread::sleep_for(5ms);
    // The reconciler's re-apply to the same device, and a release naming it and two others.
    for (int i = 0; i < 3; ++i) {
        auto again = h.batch("reapply-" + std::to_string(i), 1, "evil");
        again.cmd.set_plugin("firewall");
        again.cmd.set_action("quarantine");
        REQUIRE(ex.submit(std::move(again)));
    }
    GatewayForwardBatch rel;
    rel.route = {h.stub.get(), h.channel.get(), "default"};
    rel.cmd = make_cmd("release-1");
    rel.cmd.set_plugin("firewall");
    rel.cmd.set_action("release");
    rel.agent_ids = {"evil0", "ok0", "ok1"};
    REQUIRE(ex.submit(std::move(rel)));
    for (int i = 0; i < 400 && h.gw.calls < 2; ++i)
        std::this_thread::sleep_for(5ms);
    std::this_thread::sleep_for(100ms);
    {
        std::lock_guard lock(seen_mu);
        REQUIRE(seen.size() == 2); // the first status read, and the release's two free agents
        CHECK(seen[1] == std::vector<std::string>{"ok0", "ok1"});
    }
    CHECK(h.gw.concurrent == 1);
    CHECK(ex.protective_agents_in_flight() == 1);
    release = true;
    REQUIRE(ex.wait_idle(30s));
    // Every command still reached evil0, one at a time, and every agent has one outcome each.
    CHECK(h.gw.calls == 2 + 3 + 1);
    CHECK(h.gw.max_concurrent == 2);
    for (const auto& [a, r] : h.one_terminal_each(2, "ok"))
        CHECK(r.status() == apb::CommandResponse::SUCCESS);
    std::lock_guard lock(h.mu);
    CHECK(h.applied["evil0"].size() == 5); // one synthetic no-answer outcome per command
}

TEST_CASE("GatewayForwardExecutor: a protective batch is sent with the short time limit",
          "[gateway_forward_batch][grpc][protective_lane][f1]") {
    Harness h;
    std::mutex mu;
    std::map<std::string, int> timeouts;
    h.gw.script = [&](grpc::ServerContext* ctx, const mgmt::SendCommandRequest& req,
                      grpc::ServerWriter<mgmt::SendCommandResponse>* w) {
        {
            std::lock_guard lock(mu);
            timeouts[req.command().command_id()] = req.timeout_seconds();
        }
        return answer_all(ctx, req, w);
    };
    GatewayForwardTiming t = fast_timing();
    t.protective_timeout_seconds = 2;
    GatewayForwardExecutor ex(2, h.io(), t);
    CHECK(GatewayForwardTiming{}.protective_timeout_seconds == 60);
    CHECK(GatewayForwardTiming{}.protective_deadline_slack == 15s);
    REQUIRE(ex.submit(h.batch("fleet", 1, "f")));
    auto g = h.batch("push", 1, "g");
    g.cmd.set_plugin("__guard__");
    g.cmd.set_action("push_rules");
    REQUIRE(ex.submit(std::move(g)));
    REQUIRE(ex.wait_idle(20s));
    std::lock_guard lock(mu);
    CHECK(timeouts["fleet"] == 5);
    CHECK(timeouts["push"] == 2);
}

TEST_CASE("GatewayForwardExecutor: the protective overflow is bounded and never raises the "
          "ordinary bound",
          "[gateway_forward_batch][grpc][protective_lane][f1]") {
    Harness h;
    std::atomic<bool> release{false};
    h.gw.script = [&](grpc::ServerContext* ctx, const mgmt::SendCommandRequest& req,
                      grpc::ServerWriter<mgmt::SendCommandResponse>* w) {
        while (!release && !ctx->IsCancelled())
            std::this_thread::sleep_for(5ms);
        return answer_all(ctx, req, w);
    };
    GatewayForwardPolicy policy;
    policy.reserved_protective = 1;
    policy.protective_overflow = 2;
    GatewayForwardExecutor ex(2, h.io(), fast_timing(), policy);
    for (int i = 0; i < 3; ++i)
        REQUIRE(ex.submit(h.batch("fleet" + std::to_string(i), 1, "f" + std::to_string(i) + "-")));
    for (int i = 0; i < 6; ++i) {
        auto q = h.batch("q" + std::to_string(i), 1, "q" + std::to_string(i) + "-");
        q.cmd.set_plugin("firewall");
        q.cmd.set_action("quarantine");
        REQUIRE(ex.submit(std::move(q)));
    }
    for (int i = 0; i < 400 && h.gw.concurrent < 4; ++i)
        std::this_thread::sleep_for(5ms);
    std::this_thread::sleep_for(100ms);
    CHECK(ex.workers() == 4);        // 2 + overflow 2, never more
    CHECK(h.gw.concurrent == 4);     // one ordinary (2 - 1 reserved) and three protective
    CHECK(ex.queued() == 2 + 3);     // two ordinary and three protective wait
    release = true;
    REQUIRE(ex.wait_idle(30s));
    CHECK(h.gw.calls == 9);
}

TEST_CASE("GatewayForwardExecutor: a batch end's synthetic outcomes are applied in ONE call, on "
          "the protective route for a protective batch",
          "[gateway_forward_batch][grpc][f3]") {
    Harness h;
    h.gw.script = [](grpc::ServerContext*, const mgmt::SendCommandRequest&,
                     grpc::ServerWriter<mgmt::SendCommandResponse>*) {
        return grpc::Status::OK; // nobody answered
    };
    std::mutex mu;
    std::vector<std::pair<std::size_t, bool>> calls;
    auto io = h.io();
    io.apply_synthetic = [&](const std::vector<GatewaySyntheticOutcome>& out, bool protective,
                             const std::atomic<bool>& abandon) {
        CHECK_FALSE(abandon.load());
        std::lock_guard lock(mu);
        calls.emplace_back(out.size(), protective);
        for (const auto& o : out)
            CHECK(o.response.error().code() == "gateway_no_response");
    };
    GatewayForwardExecutor ex(2, std::move(io), fast_timing());
    REQUIRE(ex.submit(h.batch("fleet", 500, "f")));
    auto q = h.batch("q", 3, "q");
    q.cmd.set_plugin("firewall");
    q.cmd.set_action("release");
    REQUIRE(ex.submit(std::move(q)));
    REQUIRE(ex.wait_idle(20s));
    std::lock_guard lock(mu);
    REQUIRE(calls.size() == 2);
    std::sort(calls.begin(), calls.end());
    CHECK(calls[0] == std::pair<std::size_t, bool>{3, true});
    CHECK(calls[1] == std::pair<std::size_t, bool>{500, false});
    CHECK(h.counted["no_response"] == 503);
}

TEST_CASE("GatewayForwardExecutor: an agent's terminal frame of a protective batch is marked for "
          "the protective route; RUNNING frames and ordinary batches are not",
          "[gateway_forward_batch][grpc][f2]") {
    Harness h;
    h.gw.script = [](grpc::ServerContext*, const mgmt::SendCommandRequest& req,
                     grpc::ServerWriter<mgmt::SendCommandResponse>* w) {
        const auto& cmd = req.command().command_id();
        w->Write(frame(req.agent_ids(0), cmd, apb::CommandResponse::RUNNING, "row"));
        w->Write(frame(req.agent_ids(0), cmd, apb::CommandResponse::SUCCESS));
        return grpc::Status::OK;
    };
    std::mutex mu;
    std::vector<std::tuple<std::string, bool, bool>> seen; // command, terminal, protective
    GatewayForwardIo io = h.io();
    io.apply = [&](const std::string&, const apb::CommandResponse& r, bool protective_terminal) {
        std::lock_guard lock(mu);
        seen.emplace_back(r.command_id(), r.status() != apb::CommandResponse::RUNNING,
                          protective_terminal);
    };
    GatewayForwardExecutor ex(2, std::move(io), fast_timing());
    REQUIRE(ex.submit(h.batch("fleet", 1, "f")));
    auto q = h.batch("q", 1, "q");
    q.cmd.set_plugin("firewall");
    q.cmd.set_action("quarantine");
    REQUIRE(ex.submit(std::move(q)));
    REQUIRE(ex.wait_idle(20s));
    std::lock_guard lock(mu);
    REQUIRE(seen.size() == 4);
    for (const auto& [cmd, terminal, protective] : seen)
        CHECK(protective == (cmd == "q" && terminal));
}
