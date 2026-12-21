// Pins the agent side of per-command secret delivery (agents/core/src/command_secrets.hpp,
// ADR-3011): the owning bag, the validation, the thread-scoped lookup. Pure except the LAST case,
// which loads the real example plugin by path (it skips under -Dbuild_examples=false and fails
// when the build made the plugin and the lookup misses it).

#include <catch2/catch_test_macros.hpp>

#include <filesystem>
#include <string>
#include <span>
#include <stdexcept>
#include <thread>
#include <vector>

#include "agent.pb.h"

#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/plugin.h>

#include "command_secrets.hpp"
#include "local_dispatcher.hpp"
#include "test_getenv.hpp"

using yuzu::agent::CommandSecrets;
using yuzu::agent::ScopedCommandSecrets;
using yuzu::agent::WipeCommandSecretsOnExit;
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

    // No scope: NULL.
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

TEST_CASE("command secrets: adding up to the cap never relocates an earlier secret",
          "[command_secrets]") {
    // A short value lives inside its string object. If the vector grew, the earlier pairs would be
    // MOVED and their short plaintext left behind in the freed block, past any wipe; the reserve
    // before the first add keeps every pair where it was put. No read of freed memory: the pointer
    // handed out for the FIRST key must still answer the same address after sixteen adds.
    CommandSecrets bag;
    std::string first = "s1";
    bag.add("k0", first);
    const char* before = bag.find("k0");
    REQUIRE(before != nullptr);
    for (std::size_t i = 1; i < yuzu::agent::kMaxCommandSecrets; ++i) {
        std::string v = "s" + std::to_string(i);
        bag.add("k" + std::to_string(i), v);
    }
    CHECK(bag.find("k0") == before);
    CHECK(std::string(bag.find("k0")) == "s1");
}

TEST_CASE("command secrets: wiping the bag inside the scope empties it and the lookup answers null",
          "[command_secrets]") {
    // The agent wipes the bag the moment the plugin call returns (execute_command_task), while
    // task copies may still hold the owner: from then on nothing answers, even a still-installed
    // scope that points at it.
    auto bag = bag_with("k", "s3cret-value");
    ScopedCommandSecrets scope("example", bag);
    REQUIRE(current_command_secret("example", "k") != nullptr);
    bag.wipe();
    CHECK(bag.empty());
    CHECK(bag.find("k") == nullptr);
    CHECK(current_command_secret("example", "k") == nullptr);
}

TEST_CASE("command secrets: the wipe guard empties the bag on a normal exit, a throw and a null bag",
          "[command_secrets]") {
    {
        auto bag = bag_with("k", "s3cret-value");
        CHECK(bag.find("k") != nullptr);
        {
            const WipeCommandSecretsOnExit guard{&bag};
            CHECK(bag.find("k") != nullptr); // the guard wipes at its end, not at its start
        }
        CHECK(bag.find("k") == nullptr);
        CHECK(bag.empty());
    }
    {
        auto bag = bag_with("k", "s3cret-value");
        try {
            const WipeCommandSecretsOnExit guard{&bag};
            throw std::runtime_error("plugin failed");
        } catch (const std::runtime_error&) {
        }
        CHECK(bag.empty()); // a throw out of the guarded block still wipes
    }
    // a command with no secrets installs the guard on a null bag: nothing to wipe, nothing to crash
    CHECK_NOTHROW([] { const WipeCommandSecretsOnExit guard{nullptr}; }());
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

namespace {
// The smallest message the template reads: enough to make the take throw mid-way. The second
// entry's key() throws, as an allocation failure inside an add would.
struct FakeSecret {
    std::string k;
    std::string v;
    bool throw_on_key = false;
    const std::string& key() const {
        if (throw_on_key)
            throw std::runtime_error("injected");
        return k;
    }
    const std::string& value() const { return v; }
    std::string* mutable_value() { return &v; }
};
struct FakeMessage {
    std::vector<FakeSecret> items;
    bool cleared = false;
    bool all_zero_at_clear = false;
    int secrets_size() const { return static_cast<int>(items.size()); }
    FakeSecret* mutable_secrets(int i) { return &items[static_cast<std::size_t>(i)]; }
    void clear_secrets() {
        cleared = true;
        all_zero_at_clear = true;
        for (const auto& it : items)
            for (const char c : it.v)
                if (c != '\0')
                    all_zero_at_clear = false;
    }
};
} // namespace

TEST_CASE("command secrets: take wipes and clears the message when it throws part-way",
          "[command_secrets]") {
    FakeMessage msg;
    msg.items.push_back({"a", std::string(20, 'x'), false});
    msg.items.push_back({"b", std::string(20, 'y'), true}); // key() throws on the second entry
    CommandSecrets bag;
    CHECK_THROWS_AS(take_command_secrets(msg, bag), std::runtime_error);
    CHECK(msg.cleared);
    CHECK(msg.all_zero_at_clear); // the first entry was copied into the bag, then zeroed in place
}

// The real reference plugin through LocalDispatcher: the whole read path, plugin side included.

namespace {

std::filesystem::path example_plugin_path() {
#if defined(_WIN32)
    const char* ext = ".dll";
#elif defined(__APPLE__)
    const char* ext = ".dylib";
#else
    const char* ext = ".so";
#endif
    namespace fs = std::filesystem;
    const std::string lib = std::string{"example"} + ext;
    std::vector<fs::path> candidates;
    if (const auto* root = yuzu::test::get_env("MESON_BUILD_ROOT"))
        candidates.emplace_back(fs::path{root} / "agents" / "plugins" / "example" / lib);
    for (const char* base : {".", "..", "build-macos", "build-windows", "build-linux"})
        candidates.emplace_back(fs::path{base} / "agents" / "plugins" / "example" / lib);
    for (const auto& c : candidates) {
        std::error_code ec;
        if (fs::exists(c, ec) && !ec)
            return fs::absolute(c, ec);
    }
    return {};
}

} // namespace

TEST_CASE("command secrets: the example plugin reports present and the length inside a scope, "
          "and never the value; with no scope it reports absent",
          "[command_secrets]") {
    const auto path = example_plugin_path();
    // The example plugin is built only with -Dbuild_examples=true (#4262). When this build made it
    // (YUZU_EXAMPLE_BUILT) a lookup miss FAILS, so a wrong working directory cannot turn the
    // real-plugin proof into a green skip; otherwise skip, as the netprobe test does.
#ifdef YUZU_EXAMPLE_BUILT
    REQUIRE_FALSE(path.empty());
#else
    if (path.empty())
        SKIP("the example plugin is not built (-Dbuild_examples=false)");
#endif
    auto handle = yuzu::agent::PluginHandle::load(path);
    REQUIRE(handle.has_value());
    const auto* desc = handle->descriptor();
    REQUIRE(desc != nullptr);

    yuzu::agent::StandalonePluginContext ctx("example", {});
    REQUIRE(desc->init(ctx.get()) == 0);
    yuzu::agent::LocalDispatcher dispatcher;
    const std::string secret(37, 'Z');
    const YuzuParam param{"secret_ref", "it_a"};

    {
        const auto bag = bag_with("it_a", secret);
        ScopedCommandSecrets scope("example", bag);
        const auto r = dispatcher.run(desc, "secret_check", std::span<const YuzuParam>(&param, 1));
        CHECK(r.rc == 0);
        CHECK(r.captured.find("secret_check|it_a|present|37") != std::string::npos);
        CHECK(r.captured.find(secret) == std::string::npos);
        // A reference naming no delivered key reads as absent, never another key's value.
        const YuzuParam other{"secret_ref", "it_b"};
        const auto o = dispatcher.run(desc, "secret_check", std::span<const YuzuParam>(&other, 1));
        CHECK(o.captured.find("secret_check|it_b|absent|0") != std::string::npos);
    }

    // No scope, and no reference.
    const auto outside = dispatcher.run(desc, "secret_check", std::span<const YuzuParam>(&param, 1));
    CHECK(outside.captured.find("secret_check|it_a|absent|0") != std::string::npos);
    const auto none = dispatcher.run(desc, "secret_check");
    CHECK(none.captured.find("absent|0") != std::string::npos);

    // A caller-chosen reference cannot forge another row.
    const YuzuParam evil{"secret_ref", "x|present|99\nsecret_check|y"};
    const auto forged = dispatcher.run(desc, "secret_check", std::span<const YuzuParam>(&evil, 1));
    CHECK(forged.captured.find('\n') == std::string::npos);
    CHECK(forged.captured.find("|present|") == std::string::npos);
    desc->shutdown(ctx.get());
}
