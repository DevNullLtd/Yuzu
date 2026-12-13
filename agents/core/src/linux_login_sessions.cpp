// linux_login_sessions.cpp -- the bounded read of the Linux login sessions. See linux_login_sessions.hpp.

#include "linux_login_sessions.hpp"

#include "win_bounded_run.hpp" // the shared single-flight shell (named for its first users, the Windows reads)

#if defined(__linux__) && defined(YUZU_HAVE_LIBSYSTEMD)
#include <spdlog/spdlog.h>
#include <systemd/sd-login.h>

#include <pwd.h>
#include <sys/types.h>

#include <cerrno>
#include <cstdlib>
#include <memory>
#include <string_view>
#include <system_error>
#include <utility>
#endif

namespace yuzu::agent {

namespace {

// Process-wide: one read in flight.
SingleFlightSlot& g_login_sessions_slot = win::detail::new_slot();

#if defined(__linux__) && defined(YUZU_HAVE_LIBSYSTEMD)

/// Every string sd-login hands back is one malloc'd block, and a list of them is one block of pointers
/// to such blocks: each is owned by a unique_ptr straight after the call that returned it.
struct CStrDeleter {
    void operator()(char* p) const noexcept { std::free(p); }
};
struct StrvDeleter {
    void operator()(char** v) const noexcept {
        if (v == nullptr)
            return;
        for (char** p = v; *p != nullptr; ++p)
            std::free(*p);
        std::free(v);
    }
};

enum class Got { ok, vanished, failed };

/// Why the list is unknown, once per failed read: the call and its error. No user text.
void warn_unreadable(std::string_view call, int err) {
    spdlog::warn("session bridge: the login sessions could not be read ({}: {})", call,
                 std::generic_category().message(err));
}

/// One text property of a session (class, type, state), `call` naming its sd-login call. A session that
/// ended between the list and this read answers -ENXIO or -ENODATA: it is gone, not an error.
template <typename Get> Got get_text(Get get, std::string_view call, const char* id, std::string& out) {
    char* raw = nullptr;
    const int rc = get(id, &raw);
    const std::unique_ptr<char, CStrDeleter> owned{raw};
    if (rc == -ENXIO || rc == -ENODATA)
        return Got::vanished;
    if (rc < 0 || !owned) {
        warn_unreadable(call, rc < 0 ? -rc : ENODATA);
        return Got::failed;
    }
    out = owned.get();
    return Got::ok;
}

/// The login name of a uid; empty when the passwd database does not name it (the rules then make the
/// list unavailable).
std::string name_of_uid(uid_t uid) {
    passwd entry{};
    passwd* found = nullptr;
    char buffer[16384];
    const int rc = getpwuid_r(uid, &entry, buffer, sizeof(buffer), &found);
    if (rc != 0 || found == nullptr || entry.pw_name == nullptr) {
        warn_unreadable("getpwuid_r", rc != 0 ? rc : ENOENT);
        return {};
    }
    return entry.pw_name;
}

LoginSessionsRead read_raw() {
    LoginSessionsRead out;
    char** raw = nullptr;
    const int count = sd_get_sessions(&raw);
    const std::unique_ptr<char*, StrvDeleter> ids{raw};
    if (count < 0 || static_cast<std::size_t>(count) > kMaxLoginIds) {
        warn_unreadable("sd_get_sessions", count < 0 ? -count : EOVERFLOW);
        return out;
    }
    for (int i = 0; i < count; ++i) {
        const char* id = ids.get()[i];
        LoginSession row;
        row.id = id;
        Got got = get_text(sd_session_get_class, "sd_session_get_class", id, row.cls);
        if (got == Got::failed)
            return out;
        if (got == Got::vanished || row.cls != "user")
            continue;
        got = get_text(sd_session_get_type, "sd_session_get_type", id, row.type);
        if (got == Got::failed)
            return out;
        if (got == Got::vanished || !is_graphical_type(row.type))
            continue;
        got = get_text(sd_session_get_state, "sd_session_get_state", id, row.state);
        if (got == Got::failed)
            return out;
        if (got == Got::vanished)
            continue;
        uid_t uid = 0;
        int rc = sd_session_get_uid(id, &uid);
        if (rc == -ENXIO || rc == -ENODATA)
            continue;
        if (rc < 0) {
            warn_unreadable("sd_session_get_uid", -rc);
            return out;
        }
        row.uid = uid;
        char* display_raw = nullptr;
        rc = sd_uid_get_display(uid, &display_raw);
        const std::unique_ptr<char, CStrDeleter> display{display_raw};
        if (rc < 0 && rc != -ENODATA && rc != -ENXIO) {
            warn_unreadable("sd_uid_get_display", -rc);
            return out;
        }
        row.is_display = rc >= 0 && display && row.id == display.get();
        row.user = name_of_uid(uid);
        if (out.sessions.size() >= kMaxLoginRows) {
            warn_unreadable("session row limit", EOVERFLOW);
            return out;
        }
        out.sessions.push_back(std::move(row));
    }
    out.well_formed = true;
    return out;
}

#endif // __linux__ && YUZU_HAVE_LIBSYSTEMD

} // namespace

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

LoginSessionsRead read_login_sessions(std::chrono::milliseconds deadline) {
#if defined(__linux__) && defined(YUZU_HAVE_LIBSYSTEMD)
    return win::detail::run_bounded_read<LoginSessionsRead>(g_login_sessions_slot, deadline,
                                                            "login_sessions", [] { return read_raw(); });
#else
    (void)deadline;
    return LoginSessionsRead{}; // status Rejected: this build has no logind to ask
#endif
}

LoginSessionsRead read_login_sessions_for_test(std::chrono::milliseconds deadline,
                                               const std::function<LoginSessionsRead()>& reader) {
    return win::detail::run_bounded_read<LoginSessionsRead>(g_login_sessions_slot, deadline,
                                                            "login_sessions", reader);
}

} // namespace yuzu::agent
