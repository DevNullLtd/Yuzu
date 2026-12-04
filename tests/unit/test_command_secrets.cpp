// Pins the agent side of per-command secret delivery (agents/core/src/command_secrets.hpp,
// ADR-3011): the owning bag, the validation, the thread-scoped lookup. Pure: no process, file or
// network.

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <thread>

#include "agent.pb.h"

#include <yuzu/plugin.h>

#include "command_secrets.hpp"
#include "local_dispatcher.hpp"

using yuzu::agent::CommandSecrets;
using yuzu::agent::ScopedCommandSecrets;
using yuzu::agent::current_command_secret;
using yuzu::agent::take_command_secrets;
using Req = ::yuzu::agent::v1::CommandRequest;

namespace {
CommandSecrets bag_with(std::string_view key, std::string value) {
    CommandSecrets b;
    b.add(key, value);
    return b;
}
} // namespace

TEST_CASE("command secrets: the value is reachable only inside a scope, for that plugin",
          "[command_secrets]") {
    const auto bag = bag_with("k", "s3cret-value");
    CHECK(current_command_secret("example", "k") == nullptr);
    {
        ScopedCommandSecrets scope("example", bag);
        REQUIRE(current_command_secret("example", "k") != nullptr);
        CHECK(std::string(current_command_secret("example", "k")) == "s3cret-value");
        // To no other plugin.
        CHECK(current_command_secret("status", "k") == nullptr);
        CHECK(current_command_secret("Example", "k") == nullptr);
        // Exact key, no fallback to another.
        CHECK(current_command_secret("example", "other") == nullptr);
        CHECK(current_command_secret("example", "") == nullptr);
        // Another thread sees no scope.
        const char* seen = "unset";
        std::thread([&] { seen = current_command_secret("example", "k"); }).join();
        CHECK(seen == nullptr);
    }
    CHECK(current_command_secret("example", "k") == nullptr);
}

TEST_CASE("command secrets: yuzu_ctx_get_secret answers the exact value to the dispatched plugin only",
          "[command_secrets]") {
    yuzu::agent::StandalonePluginContext example("example", {});
    yuzu::agent::StandalonePluginContext other("status", {});
    const auto bag = bag_with("it_a", "s3cret-value");

    // No scope: NULL, as before delivery existed.
    CHECK(yuzu_ctx_get_secret(example.get(), "it_a") == nullptr);
    {
        ScopedCommandSecrets scope("example", bag);
        const char* got = yuzu_ctx_get_secret(example.get(), "it_a");
        REQUIRE(got != nullptr);
        CHECK(std::string(got) == "s3cret-value");
        CHECK(yuzu_ctx_get_secret(example.get(), "nope") == nullptr);
        CHECK(yuzu_ctx_get_secret(example.get(), nullptr) == nullptr);
        CHECK(yuzu_ctx_get_secret(nullptr, "it_a") == nullptr);
        // A context named for another plugin gets NULL: to no other plugin.
        CHECK(yuzu_ctx_get_secret(other.get(), "it_a") == nullptr);
        // Another thread sees nothing.
        const char* seen = "unset";
        std::thread([&] { seen = yuzu_ctx_get_secret(example.get(), "it_a"); }).join();
        CHECK(seen == nullptr);
    }
    CHECK(yuzu_ctx_get_secret(example.get(), "it_a") == nullptr);
}

TEST_CASE("command secrets: a nested scope restores the previous one on exit", "[command_secrets]") {
    const auto outer = bag_with("a", "outer-a");
    const auto inner = bag_with("b", "inner-b");
    ScopedCommandSecrets s1("example", outer);
    {
        ScopedCommandSecrets s2("example", inner);
        CHECK(current_command_secret("example", "a") == nullptr);
        CHECK(current_command_secret("example", "b") != nullptr);
    }
    REQUIRE(current_command_secret("example", "a") != nullptr);
    CHECK(std::string(current_command_secret("example", "a")) == "outer-a");
    CHECK(current_command_secret("example", "b") == nullptr);
}

TEST_CASE("command secrets: zero wipes the stored bytes and the source string", "[command_secrets]") {
    CommandSecrets bag;
    std::string source(48, 'x'); // past any small-string buffer: the bag copies, never steals
    bag.add("k", source);
    CHECK(source.empty()); // the source is wiped, not left holding the plaintext
    const char* p = bag.find("k");
    REQUIRE(p != nullptr);
    CHECK(std::string(p) == std::string(48, 'x'));
    bag.zero(); // the destructor is this call; the entry keeps its capacity, so the bytes stay readable
    for (int i = 0; i < 48; ++i)
        CHECK(p[i] == '\0');
    bag.wipe();
    CHECK(bag.empty());
    CHECK(bag.find("k") == nullptr);
}

TEST_CASE("command secrets: a moved-from bag is empty and the move wipes the target's old values",
          "[command_secrets]") {
    CommandSecrets a = bag_with("k", "v1");
    CommandSecrets b = bag_with("j", "v2");
    b = std::move(a);
    CHECK(a.empty());
    REQUIRE(b.find("k") != nullptr);
    CHECK(b.find("j") == nullptr);
}

TEST_CASE("command secrets: take moves the secrets out of the message and clears the field",
          "[command_secrets]") {
    Req req;
    auto* s = req.add_secrets();
    s->set_key("it_a");
    s->set_value(std::string(40, 'q'));
    CommandSecrets bag;
    REQUIRE(take_command_secrets(req, bag));
    CHECK(req.secrets_size() == 0);
    REQUIRE(bag.find("it_a") != nullptr);
    CHECK(std::string(bag.find("it_a")) == std::string(40, 'q'));
    CHECK(req.SerializeAsString().find("qqqq") == std::string::npos);
}

TEST_CASE("command secrets: take refuses a malformed delivery and still clears the message",
          "[command_secrets]") {
    auto one = [](std::string key, std::string value) {
        Req r;
        auto* s = r.add_secrets();
        s->set_key(std::move(key));
        s->set_value(std::move(value));
        return r;
    };
    const std::string nul("a\0b", 3);
    struct Case {
        const char* what;
        Req req;
    };
    Case cases[] = {
        {"NUL in the key", one(nul, "v")},
        {"NUL in the value", one("k", nul)},
        {"empty key", one("", "v")},
        {"key over 128 bytes", one(std::string(129, 'k'), "v")},
        {"value over 64 KiB", one("k", std::string(64 * 1024 + 1, 'v'))},
    };
    for (auto& c : cases) {
        INFO(c.what);
        CommandSecrets bag;
        CHECK_FALSE(take_command_secrets(c.req, bag));
        CHECK(bag.empty());
        CHECK(c.req.secrets_size() == 0);
    }
    {
        INFO("the exact limits are accepted");
        Req r = one(std::string(128, 'k'), std::string(64 * 1024, 'v'));
        CommandSecrets bag;
        CHECK(take_command_secrets(r, bag));
    }
    {
        INFO("17 secrets");
        Req r;
        for (int i = 0; i < 17; ++i) {
            auto* s = r.add_secrets();
            s->set_key("k" + std::to_string(i));
            s->set_value("v");
        }
        CommandSecrets bag;
        CHECK_FALSE(take_command_secrets(r, bag));
        CHECK(bag.empty());
        CHECK(r.secrets_size() == 0);
    }
    {
        INFO("16 secrets");
        Req r;
        for (int i = 0; i < 16; ++i) {
            auto* s = r.add_secrets();
            s->set_key("k" + std::to_string(i));
            s->set_value("v");
        }
        CommandSecrets bag;
        CHECK(take_command_secrets(r, bag));
    }
}
