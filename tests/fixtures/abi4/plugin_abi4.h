/**
 * tests/fixtures/abi4/plugin_abi4.h — FROZEN snapshot of the pre-ABI5
 * YuzuPluginDescriptor layout.
 *
 * A deliberate, permanent fork of sdk/include/yuzu/plugin.h as it read at ABI
 * version 4, BEFORE the ABI5 append (the session-action and session-collector
 * tables and the session storage keys). It exists ONLY so
 * abi4_frozen_fixture_plugin.cpp can build a real shared library whose
 * descriptor ends at action_descriptor_count, proving that today's host loads it
 * and reads nothing past that field.
 *
 * DO NOT update this file when sdk/include/yuzu/plugin.h changes. It uses its
 * own include guard with the real type names, and must never be included in the
 * same translation unit as yuzu/plugin.h. Same shape as
 * tests/fixtures/abi3/plugin_abi3.h.
 */

#ifndef YUZU_TEST_FIXTURES_ABI4_PLUGIN_H
#define YUZU_TEST_FIXTURES_ABI4_PLUGIN_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>
#include <stdint.h>

/* ── Version (frozen at 4 — never bump this file) ────────────────────────── */

#define YUZU_PLUGIN_ABI_VERSION 4
#define YUZU_PLUGIN_SDK_VERSION "0.1.0"
#define YUZU_PLUGIN_ABI_VERSION_MIN 1

/* ── Forward declarations ────────────────────────────────────────────────── */

typedef struct YuzuPluginContext YuzuPluginContext;
typedef struct YuzuCommandContext YuzuCommandContext;

/* ── Key/value parameter bag ─────────────────────────────────────────────── */

typedef struct {
    const char* key;
    const char* value;
} YuzuParam;

/* ── Command handler signature ───────────────────────────────────────────── */

typedef int (*YuzuCommandHandler)(YuzuCommandContext* ctx, const char* action,
                                  const YuzuParam* params, size_t param_count);

/* ── OS capability descriptor (ABI v4) ───────────────────────────────────── */

typedef enum {
    YUZU_SUPPORT_UNDECLARED = 0,
    YUZU_SUPPORT_UNSUPPORTED = 1,
    YUZU_SUPPORT_PLANNED = 2,
    YUZU_SUPPORT_CONSTRAINED = 3,
    YUZU_SUPPORT_SUPPORTED = 4
} YuzuSupportLevel;

typedef struct {
    YuzuSupportLevel support;
    uint8_t rung;
    const char* mechanism;
    const char* fallback;
} YuzuOsLeg;

typedef struct {
    const char* action;
    YuzuOsLeg linux_leg;
    YuzuOsLeg macos_leg;
    YuzuOsLeg windows_leg;
} YuzuActionDescriptor;

/* ── Plugin descriptor — FROZEN ABI4 LAYOUT, never append/reorder here ──── */

typedef struct {
    uint32_t abi_version;
    const char* name;
    const char* version;
    const char* description;
    const char* const* actions;
    int (*init)(YuzuPluginContext* ctx);
    void (*shutdown)(YuzuPluginContext* ctx);
    YuzuCommandHandler execute;
    const char* sdk_version;
    const YuzuActionDescriptor* action_descriptors;
    size_t action_descriptor_count;
} YuzuPluginDescriptor;

/* ── Required export symbol ──────────────────────────────────────────────── */

typedef const YuzuPluginDescriptor* (*yuzu_plugin_descriptor_fn)(void);

#ifdef _WIN32
#define YUZU_PLUGIN_API __declspec(dllexport)
#else
#define YUZU_PLUGIN_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* YUZU_TEST_FIXTURES_ABI4_PLUGIN_H */
