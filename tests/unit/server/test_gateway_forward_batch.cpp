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
#include "response_ingest_gate.hpp"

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
#include <optional>
#include <set>
#include <stdexcept>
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

TEST_CASE("GatewayBatchTally: plugin sentinels consume only the output budget",
          "[gateway_forward_batch][frame_budget][response_provenance]") {
    FrameCapLimits cap;
    cap.output_frames = 2;
    cap.timing_frames = 1;
    GatewayBatchTally tally("c1", {"device"}, cap);
    using Action = GatewayBatchTally::Action;
    auto heartbeat = frame("device", "c1", apb::CommandResponse::RUNNING, "__keepalive__");
    auto timing = frame("device", "c1", apb::CommandResponse::RUNNING, "__timing__|exec=12");
    REQUIRE(tally.on_frame(heartbeat).action == Action::kApply);
    REQUIRE(tally.on_frame(timing).action == Action::kApply);

    // A numbered output and an unnumbered plugin answer can both contain these exact bytes.
    heartbeat.mutable_response()->set_response_attempt_id("12345678-1234-4123-8123-123456789000");
    heartbeat.mutable_response()->set_response_frame_position(1);
    timing.mutable_response()->set_action("query");
    CHECK(tally.on_frame(heartbeat).action == Action::kApply);
    CHECK(tally.on_frame(timing).action == Action::kApply);
    const auto over = tally.on_frame(heartbeat);
    CHECK(over.action == Action::kDropCapped);
    CHECK(over.cap == FrameCapVerdict::kDropOutput);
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

// Blocks a fake gateway handler until `release` or cancellation, bounded at 30 s so a broken test
// can never hang the run.
void hold(grpc::ServerContext* ctx, const std::atomic<bool>& release) {
    for (int i = 0; i < 6000 && !release && !ctx->IsCancelled(); ++i)
        std::this_thread::sleep_for(5ms);
}

// Polls `pred` every 5 ms for up to `limit`; returns its last value. Replaces fixed sleeps.
template <class Pred> bool eventually(Pred&& pred, std::chrono::milliseconds limit = 5s) {
    const auto until = std::chrono::steady_clock::now() + limit;
    while (!pred() && std::chrono::steady_clock::now() < until)
        std::this_thread::sleep_for(5ms);
    return pred();
}

const std::atomic<bool> kNever{false}; // hold() until cancelled (or the 30 s cap)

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
        hold(ctx, release);
        return grpc::Status::OK;
    };
    auto ex = std::make_unique<GatewayForwardExecutor>(1, h.io(), fast_timing());
    REQUIRE(ex->submit(h.batch("c1", 2, "x")));
    REQUIRE(ex->submit(h.batch("c2", 2, "y"))); // queued behind the blocked one
    (void)eventually([&] { return !(h.gw.calls == 0); });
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
        hold(ctx, release);
        return answer_all(ctx, req, w);
    };
    GatewayForwardPolicy policy;
    policy.reserved_protective = 1;
    GatewayForwardExecutor ex(4, h.io(), fast_timing(), policy);
    // Six long fleet batches: three run (4 workers - 1 reserved), three queue.
    for (int i = 0; i < 6; ++i)
        REQUIRE(ex.submit(h.batch("fleet" + std::to_string(i), 1, "f" + std::to_string(i) + "-")));
    REQUIRE(eventually([&] { return h.gw.concurrent == 3 && ex.queued() == 3; }));
    CHECK(ex.in_flight() == 3); // the reserved worker never took an ordinary batch

    auto q = h.batch("quarantine-1", 1, "q");
    q.cmd.set_plugin("firewall");
    q.cmd.set_action("quarantine");
    REQUIRE(ex.submit(std::move(q)));
    (void)eventually([&] { return !(protective_seen == 0); });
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
        if (req.command().command_id() == "hold")
            hold(ctx, release);
        return answer_all(ctx, req, w);
    };
    GatewayForwardPolicy policy;
    policy.reserved_protective = 2; // a rule push may use reserve/2 = 1 reserved worker (7d)
    GatewayForwardExecutor ex(3, h.io(), fast_timing(), policy);
    REQUIRE(ex.submit(h.batch("hold", 1, "h")));
    (void)eventually([&] { return !(h.gw.calls == 0); });
    REQUIRE(ex.submit(h.batch("ordinary", 1, "o"))); // waits: the one ordinary worker is busy
    auto g = h.batch("guard", 1, "g");
    g.cmd.set_plugin("__guard__");
    g.cmd.set_action("push_rules");
    REQUIRE(ex.submit(std::move(g)));
    REQUIRE(eventually([&] {
        std::lock_guard lock(order_mu);
        return order.size() == 2;
    }));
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
        hold(ctx, kNever);
        return grpc::Status::OK;
    };
    GatewayForwardPolicy fixed; // the fixed pool: no protective overflow thread
    fixed.protective_overflow = 0;
    GatewayForwardExecutor ex(1, h.io(), fast_timing(),
                              fixed); // one worker: the reserve clamps to 0
    CHECK(ex.reserved_protective() == 0);
    REQUIRE(ex.submit(h.batch("hold", 1, "h")));
    (void)eventually([&] { return !(h.gw.calls == 0); });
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
        hold(ctx, release);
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
    // The precondition: both ordinary workers and both reserved workers are held.
    REQUIRE(eventually([&] { return h.gw.concurrent == 4; }));

    // An operator quarantines another device.
    auto q = h.batch("quarantine-victim", 1, "victim");
    q.cmd.set_plugin("firewall");
    q.cmd.set_action("quarantine");
    REQUIRE(ex.submit(std::move(q)));
    // Sent within one second (polled), not after the router timeout.
    CHECK(eventually([&] { return victim_seen == 1; }, 1s));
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
            hold(ctx, release);
            return grpc::Status::OK; // never answered
        }
        return answer_all(ctx, req, w);
    };
    GatewayForwardExecutor ex(8, h.io(), fast_timing());
    auto first = h.batch("status-1", 1, "evil");
    first.cmd.set_plugin("firewall");
    first.cmd.set_action("quarantine_status");
    REQUIRE(ex.submit(std::move(first)));
    (void)eventually([&] { return !(h.gw.calls == 0); });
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
    // Settled: the status read and the release's two free agents are sent; the three re-applies
    // and the release's evil0 part wait (polled, no fixed sleep).
    REQUIRE(eventually([&] { return h.gw.calls == 2 && ex.queued() == 4; }));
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

TEST_CASE("GatewayForwardExecutor: a protective batch's deadline grows with its agents, one device "
          "keeps the short one",
          "[gateway_forward_batch][grpc][protective_lane]") {
    Harness h;
    std::mutex mu;
    std::map<std::string, double> left; // seconds until the RPC deadline, by command id
    h.gw.script = [&](grpc::ServerContext* ctx, const mgmt::SendCommandRequest& req,
                      grpc::ServerWriter<mgmt::SendCommandResponse>* w) {
        {
            std::lock_guard lock(mu);
            left[req.command().command_id()] =
                std::chrono::duration<double>(ctx->deadline() - std::chrono::system_clock::now())
                    .count();
        }
        return answer_all(ctx, req, w);
    };
    GatewayForwardTiming t = fast_timing();
    t.protective_timeout_seconds = 60;
    t.protective_deadline_slack = 15s;
    t.protective_read_per_agent = 2s; // large, so one agent too many shows in the bounds
    t.connect_wait = 5s;              // a loaded machine may connect slowly
    CHECK(GatewayForwardTiming{}.protective_read_per_agent == 150ms);
    GatewayForwardExecutor ex(2, h.io(), t);
    for (const auto& [id, n] : {std::pair{"one", 1}, std::pair{"many", 101}}) {
        auto b = h.batch(id, n, id);
        b.cmd.set_plugin("firewall");
        b.cmd.set_action("quarantine");
        REQUIRE(ex.submit(std::move(b)));
    }
    REQUIRE(ex.wait_idle(20s));
    std::lock_guard lock(mu);
    CHECK(left["one"] > 60);
    CHECK(left["one"] <= 76);
    // 60 + 15 + 100 * 2 = 275. Kept under 1,000 s: gRPC rounds a longer timeout up to 10 s steps.
    CHECK(left["many"] > 260);
    CHECK(left["many"] <= 276);
}

TEST_CASE("GatewayForwardExecutor: the protective overflow is bounded and never raises the "
          "ordinary bound",
          "[gateway_forward_batch][grpc][protective_lane][f1]") {
    Harness h;
    std::atomic<bool> release{false};
    h.gw.script = [&](grpc::ServerContext* ctx, const mgmt::SendCommandRequest& req,
                      grpc::ServerWriter<mgmt::SendCommandResponse>* w) {
        hold(ctx, release);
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
    REQUIRE(eventually([&] { return h.gw.concurrent == 4 && ex.queued() == 5; }));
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
    bool saw_abandon = false; // recorded on the worker, asserted on the test thread
    std::size_t wrong_code = 0;
    auto io = h.io();
    io.apply_synthetic = [&](const std::vector<GatewaySyntheticOutcome>& out, bool protective,
                             const std::atomic<bool>& abandon) {
        std::lock_guard lock(mu);
        saw_abandon = saw_abandon || abandon.load();
        calls.emplace_back(out.size(), protective);
        for (const auto& o : out)
            wrong_code += o.response.error().code() == "gateway_no_response" ? 0 : 1;
    };
    GatewayForwardExecutor ex(2, std::move(io), fast_timing());
    REQUIRE(ex.submit(h.batch("fleet", 500, "f")));
    auto q = h.batch("q", 3, "q");
    q.cmd.set_plugin("firewall");
    q.cmd.set_action("release");
    REQUIRE(ex.submit(std::move(q)));
    REQUIRE(ex.wait_idle(20s));
    std::lock_guard lock(mu);
    CHECK_FALSE(saw_abandon);
    CHECK(wrong_code == 0);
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

// ── Gate 3 (2026-12-13) ──────────────────────────────────────────────────────────────────────

namespace {

// A CommandResponse whose encoding is exactly `bytes` long: the largest frame the gateway's agent
// listener accepts is 4,194,304 bytes (`max_message_bytes`).
apb::CommandResponse frame_of_size(const std::string& cmd, std::size_t bytes) {
    apb::CommandResponse r;
    r.set_command_id(cmd);
    r.set_status(apb::CommandResponse::SUCCESS);
    std::size_t len = bytes - 64;
    for (int i = 0; i < 8; ++i) {
        r.set_output(std::string(len, 'x'));
        const std::size_t now = r.ByteSizeLong();
        if (now == bytes)
            break;
        len = now > bytes ? len - (now - bytes) : len + (bytes - now);
    }
    return r;
}

grpc::Status big_frame_mid_batch(grpc::ServerContext*, const mgmt::SendCommandRequest& req,
                                 grpc::ServerWriter<mgmt::SendCommandResponse>* w) {
    const auto& cmd = req.command().command_id();
    int i = 0;
    for (const auto& a : req.agent_ids()) {
        mgmt::SendCommandResponse f;
        f.set_agent_id(a);
        if (i++ == 25)
            *f.mutable_response() = frame_of_size(cmd, std::size_t{4} << 20);
        else
            *f.mutable_response() = frame(a, cmd, apb::CommandResponse::SUCCESS).response();
        if (!w->Write(f))
            break;
    }
    return grpc::Status::OK;
}

std::shared_ptr<grpc::Channel> production_args_channel(int port) {
    return GatewayMgmtStubPool::channel_via(
        [](const std::string& a, std::shared_ptr<grpc::ChannelCredentials> c,
           const grpc::ChannelArguments& args) {
            return grpc::CreateCustomChannel(a, std::move(c), args);
        },
        "127.0.0.1:" + std::to_string(port), grpc::InsecureChannelCredentials());
}

} // namespace

TEST_CASE("GatewayForwardExecutor: a full-size agent frame inside a 50-agent batch is received; "
          "every batch-mate keeps its own answer",
          "[gateway_forward_batch][grpc][g3f1]") {
    REQUIRE(frame_of_size("c1", std::size_t{4} << 20).ByteSizeLong() == (std::size_t{4} << 20));
    SECTION("the production channel arguments receive it") {
        Harness h;
        h.gw.script = big_frame_mid_batch;
        auto ch = production_args_channel(h.port);
        auto stub = mgmt::ManagementService::NewStub(ch);
        GatewayForwardExecutor ex(1, h.io(), fast_timing());
        auto b = h.batch("c1", 50);
        b.route = {stub.get(), ch.get(), "default"};
        REQUIRE(ex.submit(std::move(b)));
        REQUIRE(ex.wait_idle(30s));
        const auto t = h.one_terminal_each(50);
        for (const auto& [a, r] : t)
            CHECK(r.status() == apb::CommandResponse::SUCCESS);
        CHECK(t.at("a25").output().size() > (std::size_t{4} << 20) - 64);
        CHECK(h.counted["ok"] == 50);
    }
    SECTION("control: at the gRPC default receive limit the stream fails and batch-mates lose "
            "their answers (the defect)") {
        Harness h; // grpc::CreateChannel: default 4 MiB receive limit
        h.gw.script = big_frame_mid_batch;
        GatewayForwardExecutor ex(1, h.io(), fast_timing());
        REQUIRE(ex.submit(h.batch("c1", 50)));
        REQUIRE(ex.wait_idle(30s));
        const auto t = h.one_terminal_each(50);
        int failed = 0;
        for (const auto& [a, r] : t)
            failed += r.error().code() == "gateway_forward_failed" ? 1 : 0;
        CHECK(failed == 25); // a25 and every agent after it
    }
}

TEST_CASE("GatewayMgmtStubPool: the management channels receive 5 MiB, and the protective "
          "channel has its own connection",
          "[gateway_forward_batch][grpc][g3f1][g3f3]") {
    CHECK(GatewayMgmtStubPool::kMaxReceiveMessageBytes == (5 << 20));
    Harness h;
    std::mutex mu;
    std::map<std::string, std::string> peer_of; // command -> client address
    h.gw.script = [&](grpc::ServerContext* ctx, const mgmt::SendCommandRequest& req,
                      grpc::ServerWriter<mgmt::SendCommandResponse>* w) {
        {
            std::lock_guard lock(mu);
            peer_of[req.command().command_id()] = ctx->peer();
        }
        return answer_all(ctx, req, w);
    };
    GatewayMgmtStubPool pool("127.0.0.1:" + std::to_string(h.port), {},
                             grpc::InsecureChannelCredentials());
    const auto r = pool.resolve(std::nullopt);
    REQUIRE(r.stub != nullptr);
    REQUIRE(r.protective_stub != nullptr);
    CHECK(r.protective_stub != r.stub);
    CHECK(r.protective_channel != r.channel);
    const GatewayForwardRoute route{r.stub, r.channel, r.label, r.protective_stub,
                                    r.protective_channel};
    GatewayForwardExecutor ex(4, h.io(), fast_timing());
    auto ord = h.batch("ordinary", 1, "o");
    ord.route = route;
    REQUIRE(ex.submit(std::move(ord)));
    REQUIRE(ex.wait_idle(20s));
    for (const char* plugin : {"firewall", "__guard__"}) {
        auto p = h.batch(std::string("prot-") + plugin, 1, std::string("p-") + plugin);
        p.route = route;
        p.cmd.set_plugin(plugin);
        p.cmd.set_action(std::string(plugin) == "firewall" ? "quarantine" : "push_rules");
        REQUIRE(ex.submit(std::move(p)));
        REQUIRE(ex.wait_idle(20s));
    }
    std::lock_guard lock(mu);
    REQUIRE(peer_of.size() == 3);
    // Two connections: the protective batches share one, never the ordinary one's.
    CHECK(peer_of["prot-firewall"] == peer_of["prot-__guard__"]);
    CHECK(peer_of["prot-firewall"] != peer_of["ordinary"]);
}

TEST_CASE("GatewayForwardExecutor: lanes and the rule-push bounds (invariant 7c/7d)",
          "[gateway_forward_batch][protective_lane][g3f2]") {
    apb::CommandRequest c = make_cmd("x");
    c.set_plugin("firewall");
    for (const char* a : {"quarantine", "release", "quarantine_status", "quarantine_allow"}) {
        c.set_action(a);
        CHECK(gateway_forward_lane(c) == GatewayForwardLane::kContainment);
    }
    c.set_action("rules");
    CHECK(gateway_forward_lane(c) == GatewayForwardLane::kOrdinary);
    c.set_plugin("__guard__");
    c.set_action("push_rules");
    CHECK(gateway_forward_lane(c) == GatewayForwardLane::kGuard);
    GatewayForwardExecutor ex(kGatewayForwardDefaultWorkers, GatewayForwardIo{});
    CHECK(ex.reserved_protective() == 8);
    CHECK(ex.guard_reserve() == 4);
    CHECK(ex.guard_spill_cap() == 28);
}

// Gate 3 F2: a fleet rule push is one one-agent protective batch per device. 40,000 of them,
// every one held unanswered by the gateway, must neither delay a new quarantine nor stall
// ordinary forwarding, and never run more than reserve/2 + half the ordinary bound at once.
TEST_CASE("GatewayForwardExecutor: 40,000 queued rule pushes never delay a quarantine or "
          "ordinary forwarding",
          "[gateway_forward_batch][grpc][protective_lane][g3f2]") {
    constexpr int kN = 40000;
    Harness h;
    std::atomic<bool> release{false};
    std::atomic<int> push_now{0};
    std::atomic<int> push_max{0};
    h.gw.script = [&](grpc::ServerContext* ctx, const mgmt::SendCommandRequest& req,
                      grpc::ServerWriter<mgmt::SendCommandResponse>* w) {
        if (req.command().plugin() != "__guard__")
            return answer_all(ctx, req, w);
        const int now = ++push_now;
        int prev = push_max.load();
        while (now > prev && !push_max.compare_exchange_weak(prev, now)) {}
        hold(ctx, release); // compromised or slow: never answered
        --push_now;
        return grpc::Status::OK;
    };
    GatewayForwardExecutor ex(kGatewayForwardDefaultWorkers, h.io(), fast_timing());
    for (int i = 0; i < kN; ++i) {
        auto g = h.batch("push-" + std::to_string(i), 1, "g" + std::to_string(i) + "-");
        g.cmd.set_plugin("__guard__");
        g.cmd.set_action("push_rules");
        REQUIRE(ex.submit(std::move(g)));
    }
    const int bound = static_cast<int>(ex.guard_reserve() + ex.guard_spill_cap()); // 32
    REQUIRE(eventually([&] { return push_now.load() == bound; }, 10s));

    auto q = h.batch("quarantine-victim", 1, "victim");
    q.cmd.set_plugin("firewall");
    q.cmd.set_action("quarantine");
    REQUIRE(ex.submit(std::move(q)));
    REQUIRE(ex.submit(h.batch("fleet-question", 1, "fleet")));
    const auto answered = [&](const std::string& agent) {
        std::lock_guard lock(h.mu);
        return h.applied.contains(agent);
    };
    CHECK(eventually([&] { return answered("victim0"); }, 2s));
    CHECK(eventually([&] { return answered("fleet0"); }, 2s));
    CHECK(push_max.load() == bound);
    CHECK(ex.queued() == static_cast<std::size_t>(kN - bound));

    ex.stop(); // resolves the held pushes (cancelled) and the queued ones (shutdown)
    std::lock_guard lock(h.mu);
    CHECK(h.applied.size() == static_cast<std::size_t>(kN + 2));
    std::size_t multi = 0;
    for (const auto& [a, frames] : h.applied)
        multi += frames.size() == 1 ? 0 : 1;
    CHECK(multi == 0); // one outcome each
    CHECK(h.counted["shutdown"] == kN - bound);
}

TEST_CASE("plan_gateway_forward: large fleets plan in linear time (Gate 3 F8)",
          "[gateway_forward_batch][g3f8]") {
    const auto t0 = std::chrono::steady_clock::now();
    {
        std::vector<Pending> pending;
        for (int i = 0; i < 200000; ++i)
            pending.push_back({"a" + std::to_string(i), make_cmd("c1"), std::nullopt});
        GatewayForwardPlan plan;
        plan_gateway_forward(
            pending, [](const auto&) { return fake_route(1, "default"); }, GatewayForwardLimits{},
            plan);
        REQUIRE(plan.batches.size() == 200);
        for (const auto& b : plan.batches)
            CHECK(b.agent_ids.size() == 1000);
    }
    const auto t1 = std::chrono::steady_clock::now();
    {
        // A command over the byte budget goes one agent per call: 20,000 calls, each chunk
        // closed by bytes at once (it used to be rescanned by every later entry).
        // (A 4 KiB byte budget stands in for the 1 MiB one, so the test copies megabytes, not
        // gigabytes.)
        std::vector<Pending> pending;
        const auto big = make_cmd("big", std::string(5000, 'p'));
        for (int i = 0; i < 20000; ++i)
            pending.push_back({"a" + std::to_string(i), big, std::nullopt});
        GatewayForwardPlan plan;
        plan_gateway_forward(
            pending, [](const auto&) { return fake_route(1, "default"); },
            GatewayForwardLimits{.max_agents = 1000, .max_request_bytes = 4096}, plan);
        REQUIRE(plan.batches.size() == 20000);
    }
    const auto t2 = std::chrono::steady_clock::now();
    WARN("planned 200,000 agents in " << std::chrono::duration<double>(t1 - t0).count()
                                     << " s and 20,000 one-agent calls in "
                                     << std::chrono::duration<double>(t2 - t1).count() << " s");
    // Loose: the quadratic planner rescanned every earlier one-agent chunk (2e8 set lookups for
    // the second case).
    CHECK(t2 - t0 < 30s);
}

// Item 9: stop() while a worker waits for a full ingest gate returns within its budget and
// counts what it could not apply.
TEST_CASE("GatewayForwardExecutor: stop() while a worker waits in a full ingest gate returns "
          "within budget and counts the drops",
          "[gateway_forward_batch][grpc][g3]") {
    Harness h;
    h.gw.script = [](grpc::ServerContext* ctx, const mgmt::SendCommandRequest&,
                     grpc::ServerWriter<mgmt::SendCommandResponse>*) {
        hold(ctx, kNever);
        return grpc::Status::OK;
    };
    ResponseIngestGate gate(1, 300ms); // capacity 0 would admit everyone
    // Both protective permits held by their own threads (re-entry on one thread reuses a permit).
    std::atomic<bool> release_holders{false};
    std::atomic<int> holders_in{0};
    std::vector<std::jthread> holders; // joined (bounded) even if a REQUIRE unwinds
    for (int k = 0; k < 2; ++k)
        holders.emplace_back([&] {
            auto p = gate.enter(IngestPath::kProtective);
            if (p.admitted())
                ++holders_in;
            for (int i = 0; i < 6000 && !release_holders; ++i)
                std::this_thread::sleep_for(5ms);
        });
    REQUIRE(eventually([&] { return holders_in.load() == 2; }));
    std::atomic<std::size_t> dropped{0};
    std::atomic<std::size_t> applied{0};
    auto io = h.io();
    io.apply_synthetic = [&](const std::vector<GatewaySyntheticOutcome>& out, bool protective,
                             const std::atomic<bool>& abandon) {
        auto p = gate.enter_until_admitted(
            protective ? IngestPath::kProtective : IngestPath::kGateway, abandon);
        (p.admitted() ? applied : dropped) += out.size();
    };
    GatewayForwardPolicy fixed;
    fixed.protective_overflow = 0;
    GatewayForwardExecutor ex(1, std::move(io), fast_timing(), fixed);
    auto q1 = h.batch("q1", 3, "x");
    q1.cmd.set_plugin("firewall");
    q1.cmd.set_action("quarantine");
    REQUIRE(ex.submit(std::move(q1)));
    REQUIRE(eventually([&] { return h.gw.calls == 1; }));
    auto q2 = h.batch("q2", 2, "y");
    q2.cmd.set_plugin("firewall");
    q2.cmd.set_action("release");
    REQUIRE(ex.submit(std::move(q2))); // queued: the one worker is busy
    const auto t0 = std::chrono::steady_clock::now();
    ex.stop();
    const auto took = std::chrono::steady_clock::now() - t0;
    release_holders = true;
    for (auto& t : holders)
        t.join();
    CHECK(took < 5s); // two lane waits of one 300 ms budget each, plus the cancel
    CHECK(dropped.load() == 5);
    CHECK(applied.load() == 0);
    CHECK(ex.workers() == 0);
}

// Gate 3: a second stop() caller must not return before the first has joined the workers.
TEST_CASE("GatewayForwardExecutor: a concurrent second stop() returns only after the workers are "
          "joined",
          "[gateway_forward_batch][grpc][g3]") {
    Harness h;
    h.gw.script = [](grpc::ServerContext* ctx, const mgmt::SendCommandRequest&,
                     grpc::ServerWriter<mgmt::SendCommandResponse>*) {
        hold(ctx, kNever);
        return grpc::Status::OK;
    };
    std::atomic<bool> resolved{false};
    auto io = h.io();
    io.apply_synthetic = [&](const std::vector<GatewaySyntheticOutcome>&, bool,
                             const std::atomic<bool>&) {
        std::this_thread::sleep_for(300ms); // the in-flight batch resolves slowly
        resolved = true;
    };
    GatewayForwardExecutor ex(1, std::move(io), fast_timing());
    REQUIRE(ex.submit(h.batch("c1", 2)));
    REQUIRE(eventually([&] { return h.gw.calls == 1; }));
    std::jthread first([&] { ex.stop(); });
    REQUIRE(eventually([&] { return ex.stopped(); }));
    std::atomic<bool> second_saw_resolved{false};
    std::jthread second([&] {
        ex.stop();
        second_saw_resolved = resolved.load();
    });
    first.join();
    second.join();
    CHECK(second_saw_resolved.load());
}

// ── Gate 4 ──────────────────────────────────────────────────────────────────────────────────────

namespace {

// A port nothing listens on: bind an ephemeral port, then close it.
int closed_port() {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    REQUIRE(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    socklen_t len = sizeof(addr);
    REQUIRE(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
    const int port = ntohs(addr.sin_port);
    ::close(fd);
    return port;
}

// A channel whose reconnect backoff is short, so a gateway that comes back is seen at once.
std::shared_ptr<grpc::Channel> quick_channel(int port) {
    grpc::ChannelArguments args;
    args.SetInt(GRPC_ARG_INITIAL_RECONNECT_BACKOFF_MS, 50);
    args.SetInt(GRPC_ARG_MIN_RECONNECT_BACKOFF_MS, 50);
    args.SetInt(GRPC_ARG_MAX_RECONNECT_BACKOFF_MS, 100);
    return grpc::CreateCustomChannel("127.0.0.1:" + std::to_string(port),
                                     grpc::InsecureChannelCredentials(), args);
}

bool resolved_with(Harness& h, const std::string& agent, const std::string& code) {
    std::lock_guard lock(h.mu);
    const auto it = h.applied.find(agent);
    if (it == h.applied.end())
        return false;
    for (const auto& r : it->second) {
        if (r.status() != apb::CommandResponse::RUNNING && r.error().code() == code)
            return true;
    }
    return false;
}

bool answered(Harness& h, const std::string& agent) {
    std::lock_guard lock(h.mu);
    const auto it = h.applied.find(agent);
    return it != h.applied.end() && !it->second.empty() &&
           it->second.back().status() == apb::CommandResponse::SUCCESS;
}

} // namespace

TEST_CASE("GatewayForwardExecutor: an unreachable cluster costs one probing worker; containment "
          "and ordinary batches on a healthy cluster go at once (Gate 4 UP-1)",
          "[gateway_forward_batch][grpc][g4]") {
    Harness h;
    h.gw.script = answer_all;
    auto dead_ch = grpc::CreateChannel("127.0.0.1:" + std::to_string(closed_port()),
                                       grpc::InsecureChannelCredentials());
    auto dead_stub = mgmt::ManagementService::NewStub(dead_ch);
    auto t = fast_timing();
    t.connect_attempts = 2;
    t.connect_wait = 2s; // each probe holds its worker about 4 s
    t.unreachable_hold = 30s;
    // 4 workers, no overflow: before UP-1 the dead cluster's batches took all four for 4 s.
    GatewayForwardExecutor ex(4, h.io(), t, GatewayForwardPolicy{.reserved_protective = 2,
                                                                .protective_overflow = 0});
    auto dead = [&](const std::string& id, const std::string& agent, bool containment) {
        auto b = h.batch(id, 1, agent);
        b.route = {dead_stub.get(), dead_ch.get(), "dead"};
        if (containment) {
            b.cmd.set_plugin("firewall");
            b.cmd.set_action("quarantine");
        }
        return b;
    };
    for (int i = 0; i < 6; ++i) {
        REQUIRE(ex.submit(dead("dq" + std::to_string(i), "dq" + std::to_string(i) + "-", true)));
        REQUIRE(ex.submit(dead("do" + std::to_string(i), "do" + std::to_string(i) + "-", false)));
    }
    const auto start = std::chrono::steady_clock::now();
    auto q = h.batch("healthy-q", 1, "hq");
    q.cmd.set_plugin("firewall");
    q.cmd.set_action("quarantine");
    REQUIRE(ex.submit(std::move(q)));
    REQUIRE(ex.submit(h.batch("healthy-o", 1, "ho")));
    REQUIRE(eventually([&] { return answered(h, "hq0") && answered(h, "ho0"); }, 1500ms));
    CHECK(std::chrono::steady_clock::now() - start < 1500ms);
    // The dead cluster: one probe fails (about 4 s), then every queued batch fails fast.
    REQUIRE(ex.wait_idle(15s));
    for (int i = 0; i < 6; ++i) {
        CHECK(resolved_with(h, "dq" + std::to_string(i) + "-0", "gateway_unreachable"));
        CHECK(resolved_with(h, "do" + std::to_string(i) + "-0", "gateway_unreachable"));
    }
    CHECK(std::chrono::steady_clock::now() - start < 9s); // one probe, not six rounds of waits
    CHECK(h.gw.calls == 2);
}

TEST_CASE("GatewayForwardExecutor: an open circuit fails fast, and the probe after the hold "
          "reconnects (Gate 4 UP-1)",
          "[gateway_forward_batch][grpc][g4]") {
    Harness h;
    const int port = closed_port();
    auto ch = quick_channel(port);
    auto stub = mgmt::ManagementService::NewStub(ch);
    auto t = fast_timing();
    t.connect_attempts = 1;
    t.connect_wait = 1s;
    t.unreachable_hold = 1500ms;
    GatewayForwardExecutor ex(2, h.io(), t);
    auto on_dead = [&](const std::string& id) {
        auto b = h.batch(id, 1, id + "-");
        b.route = {stub.get(), ch.get(), "flaky"};
        return b;
    };
    REQUIRE(ex.submit(on_dead("p1")));
    REQUIRE(ex.wait_idle(10s));
    CHECK(resolved_with(h, "p1-0", "gateway_unreachable"));
    // Within the hold: no wait at all.
    const auto t0 = std::chrono::steady_clock::now();
    REQUIRE(ex.submit(on_dead("p2")));
    REQUIRE(ex.wait_idle(10s));
    CHECK(std::chrono::steady_clock::now() - t0 < 500ms);
    CHECK(resolved_with(h, "p2-0", "gateway_unreachable"));
    // The gateway comes back on the same port; after the hold the next batch probes and sends.
    FakeGateway gw2;
    gw2.script = answer_all;
    grpc::ServerBuilder b;
    b.AddListeningPort("127.0.0.1:" + std::to_string(port), grpc::InsecureServerCredentials());
    b.RegisterService(&gw2);
    auto server = b.BuildAndStart();
    REQUIRE(server != nullptr);
    std::this_thread::sleep_for(1600ms); // the hold, on purpose: the circuit's own clock
    REQUIRE(ex.submit(on_dead("p3")));
    REQUIRE(ex.wait_idle(10s));
    CHECK(answered(h, "p3-0"));
    CHECK(gw2.calls == 1);
    server->Shutdown(std::chrono::system_clock::now() + 2s);
}

TEST_CASE("GatewayForwardExecutor: a batch whose execution was cancelled, or whose command "
          "expired, while queued is not sent (Gate 4 UP-2)",
          "[gateway_forward_batch][grpc][g4]") {
    Harness h;
    h.gw.script = answer_all;
    auto io = h.io();
    io.cancelled = [](const std::string& cmd) { return cmd == "c-cancelled"; };
    GatewayForwardExecutor ex(2, io, fast_timing());
    REQUIRE(ex.submit(h.batch("c-cancelled", 2, "x")));
    auto expired = h.batch("c-expired", 2, "y");
    const auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::system_clock::now().time_since_epoch())
                            .count();
    expired.cmd.mutable_expires_at()->set_millis_epoch(now_ms - 1000);
    REQUIRE(ex.submit(std::move(expired)));
    auto live = h.batch("c-live", 1, "z");
    live.cmd.mutable_expires_at()->set_millis_epoch(now_ms + 60000);
    REQUIRE(ex.submit(std::move(live)));
    REQUIRE(ex.wait_idle(10s));
    for (const auto& [a, r] : h.one_terminal_each(2, "x"))
        CHECK(r.error().code() == "gateway_forward_cancelled");
    for (const auto& [a, r] : h.one_terminal_each(2, "y"))
        CHECK(r.error().code() == "gateway_forward_expired");
    CHECK(answered(h, "z0"));
    CHECK(h.gw.calls == 1);
    CHECK(h.counted["cancelled"] == 2);
    CHECK(h.counted["expired"] == 2);
    // Both are "not delivered".
    ::yuzu::agent::v1::CommandResponse r;
    {
        std::lock_guard lock(h.mu);
        r = h.applied.at("x0").back();
    }
    CHECK(gateway_delivery_outcome(r) == "not_delivered");
}

TEST_CASE("GatewayForwardExecutor: a request the gateway refuses as too large is not delivered; "
          "another RESOURCE_EXHAUSTED may have run (Gate 4 UP-10)",
          "[gateway_forward_batch][grpc][g4]") {
    Harness h; // the in-process server keeps gRPC's default 4 MiB receive limit
    h.gw.script = answer_all;
    GatewayForwardExecutor ex(1, h.io(), fast_timing());
    auto big = h.batch("c-big", 1, "big");
    (*big.cmd.mutable_parameters())["k"] = std::string(kGatewayMaxRequestBytes + 1024, 'x');
    REQUIRE(ex.submit(std::move(big)));
    REQUIRE(ex.wait_idle(20s));
    CHECK(h.gw.calls == 0);
    const auto t1 = h.one_terminal_each(1, "big");
    CHECK(t1.at("big0").error().code() == "gateway_command_too_large");
    CHECK(gateway_delivery_outcome(t1.at("big0")) == "not_delivered");
    // A small request the gateway answers RESOURCE_EXHAUSTED: it may have run.
    h.gw.script = [](grpc::ServerContext*, const mgmt::SendCommandRequest&,
                     grpc::ServerWriter<mgmt::SendCommandResponse>*) {
        return grpc::Status(grpc::StatusCode::RESOURCE_EXHAUSTED, "busy");
    };
    REQUIRE(ex.submit(h.batch("c-small", 1, "small")));
    REQUIRE(ex.wait_idle(20s));
    CHECK(h.one_terminal_each(1, "small").at("small0").error().code() == "gateway_forward_failed");
}

TEST_CASE("GatewayForwardExecutor: idle overflow threads end; the pool returns to max_workers "
          "(Gate 4 UP-11)",
          "[gateway_forward_batch][grpc][g4]") {
    Harness h;
    std::atomic<bool> release{false};
    h.gw.script = [&](grpc::ServerContext* ctx, const mgmt::SendCommandRequest& req,
                      grpc::ServerWriter<mgmt::SendCommandResponse>* w) {
        hold(ctx, release);
        return answer_all(ctx, req, w);
    };
    auto t = fast_timing();
    t.overflow_idle_retire = 200ms;
    GatewayForwardExecutor ex(2, h.io(), t, GatewayForwardPolicy{.reserved_protective = 1,
                                                                .protective_overflow = 2});
    for (int i = 0; i < 4; ++i) {
        auto q = h.batch("q" + std::to_string(i), 1, "q" + std::to_string(i) + "-");
        q.cmd.set_plugin("firewall");
        q.cmd.set_action("quarantine");
        REQUIRE(ex.submit(std::move(q)));
    }
    REQUIRE(eventually([&] { return h.gw.concurrent.load() == 4; }));
    CHECK(ex.workers() == 4);
    release = true;
    REQUIRE(ex.wait_idle(10s));
    REQUIRE(eventually([&] { return ex.workers() == 2; }, 5s));
    // The retired threads are joined by the next submit (and by stop()).
    REQUIRE(ex.submit(h.batch("after", 1, "after")));
    REQUIRE(ex.wait_idle(10s));
    CHECK(answered(h, "after0"));
}

// ── Gate 5 / Gate 6 ─────────────────────────────────────────────────────────────────────────────

TEST_CASE("GatewayForwardExecutor: a connection that is READY again during the hold is sent on, "
          "not failed fast (Gate 5 M1)",
          "[gateway_forward_batch][grpc][g5]") {
    Harness h;
    const int port = closed_port();
    auto ch = quick_channel(port);
    auto stub = mgmt::ManagementService::NewStub(ch);
    auto t = fast_timing();
    t.connect_attempts = 1;
    t.connect_wait = 1s;
    t.unreachable_hold = 60s; // far longer than the test: only READY can end it
    GatewayForwardExecutor ex(2, h.io(), t);
    auto on = [&](const std::string& id) {
        auto b = h.batch(id, 1, id + "-");
        b.route = {stub.get(), ch.get(), "flaky"};
        return b;
    };
    REQUIRE(ex.submit(on("m1")));
    REQUIRE(ex.wait_idle(10s));
    CHECK(resolved_with(h, "m1-0", "gateway_unreachable")); // the circuit is open now
    FakeGateway gw2;
    gw2.script = answer_all;
    grpc::ServerBuilder b;
    b.AddListeningPort("127.0.0.1:" + std::to_string(port), grpc::InsecureServerCredentials());
    b.RegisterService(&gw2);
    auto server = b.BuildAndStart();
    REQUIRE(server != nullptr);
    // The connection recovers (something else on the channel connected it) inside the hold.
    REQUIRE(ch->WaitForConnected(std::chrono::system_clock::now() + 5s));
    REQUIRE(ch->GetState(false) == GRPC_CHANNEL_READY);
    REQUIRE(ex.submit(on("m2")));
    REQUIRE(ex.wait_idle(10s));
    CHECK(answered(h, "m2-0"));
    CHECK(gw2.calls == 1);
    server->Shutdown(std::chrono::system_clock::now() + 2s);
}

TEST_CASE("GatewayForwardExecutor: a protective batch is never given the cancel read; an "
          "unreadable cancel check sends the batch and is counted (Gate 5 D1, Gate 6 C6-3)",
          "[gateway_forward_batch][grpc][g5]") {
    Harness h;
    h.gw.script = answer_all;
    auto io = h.io();
    std::mutex mu;
    std::vector<std::string> asked;
    io.cancelled = [&](const std::string& cmd) -> std::optional<bool> {
        std::lock_guard lock(mu);
        asked.push_back(cmd);
        if (cmd == "unreadable")
            return std::nullopt;
        if (cmd == "throws")
            throw std::runtime_error("store down");
        return true; // everything asked is "cancelled"
    };
    std::atomic<int> unreadable{0};
    io.cancel_unreadable = [&] { ++unreadable; };
    GatewayForwardExecutor ex(2, io, fast_timing());
    auto q = h.batch("quarantine-1", 2, "q");
    q.cmd.set_plugin("firewall");
    q.cmd.set_action("quarantine");
    REQUIRE(ex.submit(std::move(q)));
    auto g = h.batch("push-1", 1, "g");
    g.cmd.set_plugin("__guard__");
    g.cmd.set_action("push_rules");
    REQUIRE(ex.submit(std::move(g)));
    REQUIRE(ex.submit(h.batch("unreadable", 1, "u")));
    REQUIRE(ex.submit(h.batch("throws", 1, "t")));
    REQUIRE(ex.wait_idle(10s));
    // Protective: sent although the hook would answer "cancelled", and the hook was not asked.
    CHECK(answered(h, "q0"));
    CHECK(answered(h, "q1"));
    CHECK(answered(h, "g0"));
    // Unreadable (nullopt or a throw): sent, and counted once per batch.
    CHECK(answered(h, "u0"));
    CHECK(answered(h, "t0"));
    CHECK(unreadable.load() == 2);
    std::lock_guard lock(mu);
    std::ranges::sort(asked);
    CHECK(asked == std::vector<std::string>{"throws", "unreadable"});
}
