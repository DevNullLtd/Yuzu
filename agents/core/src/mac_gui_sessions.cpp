// mac_gui_sessions.cpp -- the bounded read of the macOS graphical sessions. See mac_gui_sessions.hpp.

#include "mac_gui_sessions.hpp"

#include "bounded_run.hpp" // the shared single-flight shell

#if defined(__APPLE__)
#include <yuzu/agent/scoped_cfref.hpp>

#include <SystemConfiguration/SystemConfiguration.h>

#include <limits>
#endif

namespace yuzu::agent {

namespace {

// Process-wide: one read in flight.
SingleFlightSlot& g_gui_sessions_slot = bounded_run::new_slot();

#if defined(__APPLE__)

bool cf_u32(CFDictionaryRef row, CFStringRef key, std::uint32_t& out) {
    const void* value = CFDictionaryGetValue(row, key);
    std::int64_t n = 0;
    if (value == nullptr || CFGetTypeID(value) != CFNumberGetTypeID() ||
        !CFNumberGetValue(static_cast<CFNumberRef>(value), kCFNumberSInt64Type, &n) || n < 0 ||
        n > static_cast<std::int64_t>(std::numeric_limits<std::uint32_t>::max()))
        return false;
    out = static_cast<std::uint32_t>(n);
    return true;
}

bool cf_bool(CFDictionaryRef row, CFStringRef key, bool& out) {
    const void* value = CFDictionaryGetValue(row, key);
    if (value == nullptr || CFGetTypeID(value) != CFBooleanGetTypeID())
        return false;
    out = CFBooleanGetValue(static_cast<CFBooleanRef>(value));
    return true;
}

bool cf_text(CFDictionaryRef row, CFStringRef key, std::string& out) {
    const void* value = CFDictionaryGetValue(row, key);
    if (value == nullptr || CFGetTypeID(value) != CFStringGetTypeID())
        return false;
    const auto text = static_cast<CFStringRef>(value);
    const CFIndex room = CFStringGetMaximumSizeForEncoding(CFStringGetLength(text), kCFStringEncodingUTF8) + 1;
    std::string buffer(static_cast<std::size_t>(room), '\0');
    if (!CFStringGetCString(text, buffer.data(), room, kCFStringEncodingUTF8))
        return false;
    buffer.resize(std::char_traits<char>::length(buffer.c_str()));
    out = std::move(buffer);
    return true;
}

/// One `SessionInfo` entry, every key present and of its type.
bool read_row(CFDictionaryRef row, GuiSession& out) {
    return cf_u32(row, CFSTR("kCGSSessionUserIDKey"), out.uid) &&
           cf_u32(row, CFSTR("kCGSSessionAuditIDKey"), out.asid) &&
           cf_text(row, CFSTR("kCGSSessionUserNameKey"), out.user) &&
           cf_bool(row, CFSTR("kCGSSessionOnConsoleKey"), out.on_console) &&
           cf_bool(row, CFSTR("kCGSessionLoginDoneKey"), out.login_done);
}

/// The `SessionInfo` rows, every key of every row present and of its type, at most kMaxGuiRows of them.
/// Anything else is "unknown" (not well formed, no rows). The status is the driver's to stamp.
GuiSessionsRead parse_rows(CFArrayRef rows) {
    GuiSessionsRead out;
    const CFIndex count = CFArrayGetCount(rows);
    if (count < 0 || static_cast<std::size_t>(count) > kMaxGuiRows)
        return out;
    for (CFIndex i = 0; i < count; ++i) {
        const void* item = CFArrayGetValueAtIndex(rows, i);
        GuiSession session;
        if (item == nullptr || CFGetTypeID(item) != CFDictionaryGetTypeID() ||
            !read_row(static_cast<CFDictionaryRef>(item), session)) {
            out.sessions.clear();
            return out;
        }
        out.sessions.push_back(std::move(session));
    }
    out.well_formed = true;
    return out;
}

GuiSessionsRead read_raw() {
    GuiSessionsRead out;
    ScopedCFRef<SCDynamicStoreRef> store{
        SCDynamicStoreCreate(kCFAllocatorDefault, CFSTR("yuzu-session-bridge"), nullptr, nullptr)};
    if (!store)
        return out;
    ScopedCFRef<CFPropertyListRef> value{
        SCDynamicStoreCopyValue(store.get(), CFSTR("State:/Users/ConsoleUser"))}; // personal-data-ok: a SystemConfiguration key name, not a home path
    if (!value) {
        // No key: nobody is signed in (the login window). Any other error: the list is unknown.
        out.well_formed = SCError() == kSCStatusNoKey;
        return out;
    }
    if (CFGetTypeID(value.get()) != CFDictionaryGetTypeID())
        return out;
    const void* info = CFDictionaryGetValue(static_cast<CFDictionaryRef>(value.get()), CFSTR("SessionInfo"));
    if (info == nullptr || CFGetTypeID(info) != CFArrayGetTypeID())
        return out;
    return parse_rows(static_cast<CFArrayRef>(info));
}

#endif // __APPLE__

} // namespace

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

GuiSessionsRead read_gui_sessions(std::chrono::milliseconds deadline) {
#if defined(__APPLE__)
    return bounded_run::run_bounded_read<GuiSessionsRead>(g_gui_sessions_slot, deadline, "gui_sessions",
                                                          [] { return read_raw(); });
#else
    (void)deadline;
    return GuiSessionsRead{}; // status Rejected: this OS has no such sessions
#endif
}

GuiSessionsRead parse_gui_sessions_for_test(const void* cf_array) {
#if defined(__APPLE__)
    if (cf_array == nullptr || CFGetTypeID(cf_array) != CFArrayGetTypeID())
        return GuiSessionsRead{};
    return parse_rows(static_cast<CFArrayRef>(cf_array));
#else
    (void)cf_array;
    return GuiSessionsRead{};
#endif
}

GuiSessionsRead read_gui_sessions_for_test(std::chrono::milliseconds deadline,
                                           const std::function<GuiSessionsRead()>& reader) {
    return bounded_run::run_bounded_read<GuiSessionsRead>(g_gui_sessions_slot, deadline, "gui_sessions",
                                                          reader);
}

} // namespace yuzu::agent
