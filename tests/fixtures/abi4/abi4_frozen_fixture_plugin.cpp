/**
 * tests/fixtures/abi4/abi4_frozen_fixture_plugin.cpp — a REAL old-layout ABI4
 * plugin shared library, compiled against the FROZEN plugin_abi4.h and never
 * against the live SDK header. tests/unit/test_capability_descriptor.cpp loads
 * it to prove today's host accepts an ABI4 descriptor and finds no session
 * tables in it.
 */

#include "plugin_abi4.h"

#include <cstring>

namespace {

const char* const kActions[] = {"ping", nullptr};

int fixture_init(YuzuPluginContext* /*ctx*/) { return 0; }

void fixture_shutdown(YuzuPluginContext* /*ctx*/) {}

int fixture_execute(YuzuCommandContext* /*ctx*/, const char* action, const YuzuParam* /*params*/,
                    size_t /*param_count*/) {
    return action != nullptr && std::strcmp(action, "ping") == 0 ? 0 : 1;
}

const YuzuActionDescriptor kActionDescriptors[] = {
    {"ping",
     {YUZU_SUPPORT_SUPPORTED, 1, "fixture", nullptr},
     {YUZU_SUPPORT_SUPPORTED, 1, "fixture", nullptr},
     {YUZU_SUPPORT_SUPPORTED, 1, "fixture", nullptr}},
};

const YuzuPluginDescriptor kDescriptor = {
    /* .abi_version             = */ 4,
    /* .name                    = */ "abi4_frozen_fixture",
    /* .version                 = */ "1.0.0",
    /* cutover-ok: the fixture's own name for the ABI 4 plugin load tests it serves */
    /* .description             = */ "Frozen ABI4-layout fixture plugin for loader backward-compat tests",
    /* .actions                 = */ kActions,
    /* .init                    = */ fixture_init,
    /* .shutdown                = */ fixture_shutdown,
    /* .execute                 = */ fixture_execute,
    /* .sdk_version             = */ YUZU_PLUGIN_SDK_VERSION,
    /* .action_descriptors      = */ kActionDescriptors,
    /* .action_descriptor_count = */ 1,
};

} // namespace

extern "C" YUZU_PLUGIN_API const YuzuPluginDescriptor* yuzu_plugin_descriptor(void) {
    return &kDescriptor;
}
