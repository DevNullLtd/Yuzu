// session_bridge_win.cpp -- the Windows side of the user-session bridge: which users are signed in,
// the named pipe to a helper started in one user's session, and the helper's end of that pipe. The
// decisions (which strings may enter a security descriptor, which owner a helper accepts, how the
// three reads become a session list) are in session_bridge_win_rules.hpp and are tested on every OS;
// this file holds the calls.
//
// Bounds. Every call that can block has its own deadline here (overlapped pipe I/O with
// CancelIoEx at the caller's deadline, a bounded wait for the connection) or runs on the bounded
// driver in agent-core (win_wts_sessions, win_account_sid, win_registry_read, win_session_task). No
// unbounded blocking call is made. The one process-wide name this file creates, the pipe, is made
// with FILE_FLAG_FIRST_PIPE_INSTANCE and one instance, with a random name.
//
// Trust. The daemon owns the pipe and its descriptor names only the daemon and the target user, with
// no right to create an instance. The helper opens it with SECURITY_ANONYMOUS, so the daemon cannot
// act as the helper's user through it, and checks that the pipe's owner is the daemon and that the
// server is in session 0. The daemon accepts a connection only from the target's session. The check
// proves user and session, not which program: any process of that user in that session can connect
// first (docs/user-session-bridge.md). No process id is used (R4).

#include "session_bridge.hpp"
#include "session_bridge_win_rules.hpp"
#include "session_helper.hpp"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include "guard_win_handle.hpp" // detail::ScopedWinHandle
#include "hard_exit.hpp"
#include "service_win.hpp"      // kServiceName
#include "win_session_task.hpp"
#include "win_str.hpp" // yuzu::win::to_wide / from_wide (agents/shared)

#include <spdlog/spdlog.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <format>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::agent {

namespace {

using SteadyTime = std::chrono::steady_clock::time_point;
using PipeHandle = detail::ScopedWinHandle<&detail::close_handle_>;

constexpr std::chrono::seconds kConnectBound{10};
constexpr DWORD kPipeBufferBytes = 64 * 1024;
constexpr std::wstring_view kPipePrefix = L"\\\\.\\pipe\\yuzu-sh-";

// What the helper process answers with when it cannot start serving (its exit code).
constexpr int kExitBadArguments = 2;
constexpr int kExitPipeRefused = 3;
constexpr int kExitProtocolError = 4;
constexpr int kExitWedged = 5;

/// Milliseconds a wait may last before `until`: 0 when it has passed, INFINITE for no deadline.
DWORD wait_ms(SteadyTime until) {
    if (until == SteadyTime::max())
        return INFINITE;
    const auto left = until - std::chrono::steady_clock::now();
    if (left <= std::chrono::steady_clock::duration::zero())
        return 0;
    const auto ms = std::chrono::ceil<std::chrono::milliseconds>(left).count();
    return static_cast<DWORD>((std::min)(static_cast<long long>(ms), 0xFFFFFFFELL));
}

std::chrono::milliseconds time_left(SteadyTime until) {
    return (std::max)(std::chrono::milliseconds::zero(),
                      std::chrono::duration_cast<std::chrono::milliseconds>(
                          until - std::chrono::steady_clock::now()));
}

struct LocalFreeDeleter {
    void operator()(void* p) const noexcept { ::LocalFree(p); }
};
using LocalMemory = std::unique_ptr<void, LocalFreeDeleter>;

std::string sid_to_string(PSID sid) {
    LPWSTR text = nullptr;
    if (sid == nullptr || !::ConvertSidToStringSidW(sid, &text))
        return {};
    const LocalMemory owned{text};
    return yuzu::win::from_wide(text);
}

/// The SID of the account this process runs as (a local call on its own token).
std::string own_user_sid() {
    HANDLE raw = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw))
        return {};
    const PipeHandle token{raw};
    DWORD bytes = 0;
    ::GetTokenInformation(token.get(), TokenUser, nullptr, 0, &bytes);
    if (bytes == 0)
        return {};
    std::vector<BYTE> buffer(bytes);
    if (!::GetTokenInformation(token.get(), TokenUser, buffer.data(), bytes, &bytes))
        return {};
    // The vector's storage comes from operator new, which is aligned for any object, and the size
    // GetTokenInformation asked for holds a whole TOKEN_USER: viewing it as one is sound.
    return sid_to_string(reinterpret_cast<const TOKEN_USER*>(buffer.data())->User.Sid);
}

std::wstring pipe_path(std::string_view suffix) {
    return std::wstring{kPipePrefix} + yuzu::win::to_wide(suffix);
}

// ── The pipe ─────────────────────────────────────────────────────────────────

/// One end of the helper pipe, with its own deadlines. The two directions each have an operation in
/// flight at most once: a mutex orders concurrent callers of one direction. The handle is closed
/// only by the destructor, so close() can be called from any thread while an operation is waiting.
class PipeChannel final : public HelperChannel {
public:
    PipeChannel(PipeHandle pipe, bool server_end)
        : pipe_{std::move(pipe)}, server_end_{server_end} {
        send_event_.reset(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
        recv_event_.reset(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
    }
    ~PipeChannel() override { close(); }

    std::optional<std::uint32_t> peer_session_id() override {
        ULONG session = 0;
        const BOOL ok = server_end_ ? ::GetNamedPipeClientSessionId(pipe_.get(), &session)
                                    : ::GetNamedPipeServerSessionId(pipe_.get(), &session);
        if (!ok)
            return std::nullopt;
        return static_cast<std::uint32_t>(session);
    }

    ChannelStatus send(std::span<const std::byte> data, SteadyTime until) override {
        const std::lock_guard lock(send_mu_);
        std::size_t sent = 0;
        while (sent < data.size()) {
            const DWORD want = static_cast<DWORD>((std::min)(data.size() - sent, std::size_t{1} << 20));
            DWORD done = 0;
            // io() takes one void* for both directions; WriteFile only reads through it, so the
            // const that is cast away is never written to.
            const Io result =
                io(send_event_.get(), true,
                   const_cast<std::byte*>(data.data() + sent), want, until, done);
            if (result == Io::timeout)
                return ChannelStatus::timeout;
            if (result == Io::closed || done == 0)
                return ChannelStatus::closed;
            sent += done;
        }
        return ChannelStatus::ok;
    }

    ChannelRead recv(std::span<std::byte> buffer, SteadyTime until) override {
        if (buffer.empty())
            return {ChannelStatus::closed, 0}; // a caller bug, and a loop on it must end
        const std::lock_guard lock(recv_mu_);
        DWORD done = 0;
        const DWORD want = static_cast<DWORD>((std::min)(buffer.size(), std::size_t{1} << 20));
        const Io result = io(recv_event_.get(), false, buffer.data(), want, until, done);
        if (result == Io::timeout)
            return {ChannelStatus::timeout, 0};
        if (result == Io::closed || done == 0) // no bytes from a byte pipe: the writer has gone
            return {ChannelStatus::closed, 0};
        return {ChannelStatus::ok, done};
    }

    void close() noexcept override {
        closed_.store(true);
        if (!pipe_)
            return;
        ::CancelIoEx(pipe_.get(), nullptr); // every operation now in flight returns
        if (server_end_)
            ::DisconnectNamedPipe(pipe_.get()); // the helper sees its pipe end, whoever holds this
    }

private:
    enum class Io { done, closed, timeout };

    /// One overlapped read or write of at most `size` bytes. Done: `transferred` bytes moved. Peer
    /// loss and close() are both `closed`. The wait for a cancelled operation is bounded: a
    /// cancelled pipe operation completes at once.
    Io io(HANDLE event, bool write, void* buffer, DWORD size, SteadyTime until,
          DWORD& transferred) {
        transferred = 0;
        if (closed_.load() || event == nullptr)
            return Io::closed;
        OVERLAPPED overlapped{};
        overlapped.hEvent = event;
        ::ResetEvent(event);
        const BOOL started = write ? ::WriteFile(pipe_.get(), buffer, size, nullptr, &overlapped)
                                   : ::ReadFile(pipe_.get(), buffer, size, nullptr, &overlapped);
        if (!started) {
            if (::GetLastError() != ERROR_IO_PENDING)
                return Io::closed; // broken pipe, no data: the peer is gone
            if (closed_.load())
                ::CancelIoEx(pipe_.get(), &overlapped); // close() ran between the check and now
            if (::WaitForSingleObject(event, wait_ms(until)) != WAIT_OBJECT_0)
                ::CancelIoEx(pipe_.get(), &overlapped); // the deadline, or a wait that failed
        }
        // Finished, or being cancelled: either way this returns promptly. An operation that finished
        // as the deadline passed keeps its bytes.
        if (::GetOverlappedResult(pipe_.get(), &overlapped, &transferred, TRUE))
            return Io::done;
        return ::GetLastError() == ERROR_OPERATION_ABORTED && !closed_.load() ? Io::timeout
                                                                              : Io::closed;
    }

    PipeHandle pipe_;
    const bool server_end_;
    detail::EventHandle send_event_;
    detail::EventHandle recv_event_;
    std::mutex send_mu_;
    std::mutex recv_mu_;
    std::atomic<bool> closed_{false};
};

// ── The daemon's side ────────────────────────────────────────────────────────

/// A pending ConnectNamedPipe, ended before its OVERLAPPED goes away on every path out.
struct ConnectOp {
    HANDLE pipe{nullptr};
    detail::EventHandle event{::CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    OVERLAPPED overlapped{};
    bool pending{false};

    ConnectOp(const ConnectOp&) = delete;
    ConnectOp& operator=(const ConnectOp&) = delete;
    explicit ConnectOp(HANDLE pipe_handle) : pipe{pipe_handle} { overlapped.hEvent = event.get(); }
    ~ConnectOp() { cancel(); }

    /// Cancel the connect, and wait for the system to finish with the OVERLAPPED. True when the
    /// connection had completed.
    bool cancel() {
        if (!pending)
            return true;
        pending = false;
        ::CancelIoEx(pipe, &overlapped);
        DWORD ignored = 0;
        return ::GetOverlappedResult(pipe, &overlapped, &ignored, TRUE) != FALSE;
    }
};

std::unexpected<StartError> start_error(std::string provenance) {
    return std::unexpected{StartError{std::move(provenance)}};
}

std::string hex8(std::int32_t value) {
    return std::format("{:08x}", static_cast<std::uint32_t>(value));
}

class WindowsSessionBackend final : public SessionBackend {
public:
    SessionListing list_sessions(SteadyTime until) override {
        // Each phase gets the smaller of its own bound and the time left, and none is called with
        // no time left. A phase that is skipped leaves its default result, which no rule trusts.
        const auto phase = [until](std::chrono::milliseconds bound) {
            return (std::min)(bound, time_left(until));
        };
        win::WtsSessionsRead wts;
        if (const auto bound = phase(win::kWtsSessionsDeadline); bound.count() > 0)
            wts = win::read_wts_sessions(bound);

        win::AccountSidsRead sids;
        if (wts.status == BoundedStatus::Completed && wts.enumerated && !wts.truncated) {
            std::vector<std::string> names;
            for (const auto& s : wts.sessions)
                if (is_active_user_session(s) && names.size() <= kMaxCallSessions)
                    names.push_back(session_account(s));
            if (const auto bound = phase(win::kAccountSidDeadline);
                !names.empty() && bound.count() > 0)
                sids = win::read_account_sids(names, bound);
        }

        win::RegRead registry;
        if (registry_needed(wts, sids))
            if (const auto bound = phase(win::kRegistryReadDeadline); bound.count() > 0)
                registry = win::read_hklm_values(
                    win::RegRequest{std::string{kSessionDataKey},
                                    {std::string{kRegValueUserSid}, std::string{kRegValueSamUser}},
                                    /*each_child=*/true,
                                    /*wow64_32=*/false},
                    bound);
        return resolve_sessions(wts, sids, registry);
    }

    std::expected<std::unique_ptr<HelperChannel>, StartError>
    start_helper(const SessionTarget& target, SteadyTime until) override {
        const std::string daemon_sid = own_user_sid();
        const auto sddl = pipe_sddl(daemon_sid, target.user_key);
        if (!sddl)
            return start_error("windows:no_user_sid");

        std::uint8_t random[16];
        std::string suffix;
        try {
            system_bridge_env({}).random(random, sizeof(random));
            suffix = yuzu::shared::session_wire::hex_lower(random);
        } catch (const std::exception& e) {
            spdlog::error("session bridge: no random pipe name: {}", e.what());
            return start_error("windows:pipe_setup_failed");
        }

        // The pipe first, and the connect pending, so the helper finds it when the task starts it.
        PSECURITY_DESCRIPTOR raw_descriptor = nullptr;
        if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                yuzu::win::to_wide(*sddl).c_str(), SDDL_REVISION_1, &raw_descriptor, nullptr)) {
            spdlog::error("session bridge: pipe descriptor refused ({})", ::GetLastError());
            return start_error("windows:pipe_setup_failed");
        }
        const LocalMemory descriptor{raw_descriptor};
        SECURITY_ATTRIBUTES attributes{sizeof(attributes), raw_descriptor, FALSE};
        PipeHandle pipe{::CreateNamedPipeW(
            pipe_path(suffix).c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1,
            kPipeBufferBytes, kPipeBufferBytes, 0, &attributes)};
        if (!pipe) {
            spdlog::error("session bridge: pipe not created ({})", ::GetLastError());
            return start_error("windows:pipe_setup_failed");
        }
        ConnectOp connect{pipe.get()};
        if (!connect.event) {
            spdlog::error("session bridge: no event ({})", ::GetLastError());
            return start_error("windows:pipe_setup_failed");
        }
        bool connected = false;
        if (::ConnectNamedPipe(pipe.get(), &connect.overlapped)) {
            connected = true;
        } else {
            const DWORD error = ::GetLastError();
            if (error == ERROR_PIPE_CONNECTED)
                connected = true; // the helper was there before the call
            else if (error == ERROR_IO_PENDING)
                connect.pending = true;
            else {
                spdlog::error("session bridge: connect not started ({})", error);
                return start_error("windows:pipe_setup_failed");
            }
        }

        // Start the task in the target's session.
        const auto run_bound = (std::min)(win::kSessionTaskRunDeadline, time_left(until));
        if (run_bound.count() <= 0)
            return start_error("windows:start_timeout");
        const win::SessionTaskResult run =
            win::run_session_task(target.session_id, suffix, run_bound);
        if (run.status != BoundedStatus::Completed)
            return start_error("windows:session_task:" +
                               std::string{bounded_cause(run.status)});
        if (run.hresult == win::kHresultFileNotFound)
            return start_error("windows:session_task_missing");
        if (run.hresult < 0)
            return start_error("windows:session_task_run_failed:" + hex8(run.hresult));

        // Wait for the helper to open the pipe.
        if (!connected) {
            const SteadyTime bound =
                (std::min)(until, std::chrono::steady_clock::now() + kConnectBound);
            if (::WaitForSingleObject(connect.event.get(), wait_ms(bound)) != WAIT_OBJECT_0 &&
                !connect.cancel()) // a connection that completed as the bound passed still counts
                return start_error("windows:helper_connect_timeout");
            connect.pending = false;
            DWORD ignored = 0;
            if (!::GetOverlappedResult(pipe.get(), &connect.overlapped, &ignored, FALSE))
                return start_error("windows:helper_connect_timeout");
        }

        auto channel = std::make_unique<PipeChannel>(std::move(pipe), /*server_end=*/true);
        if (channel->peer_session_id() != target.session_id)
            return start_error("windows:wrong_session"); // the channel's destructor closes the pipe
        return std::unique_ptr<HelperChannel>{std::move(channel)};
    }
};

} // namespace

std::unique_ptr<SessionBackend> make_platform_session_backend() {
    return std::make_unique<WindowsSessionBackend>();
}

// ── The helper's side ────────────────────────────────────────────────────────

int run_windows_session_helper(std::string_view pipe_suffix) {
    if (!valid_pipe_suffix(pipe_suffix))
        return kExitBadArguments;

    // SECURITY_ANONYMOUS: the daemon cannot act as this user through the pipe.
    PipeHandle pipe{::CreateFileW(pipe_path(pipe_suffix).c_str(), GENERIC_READ | FILE_WRITE_DATA, 0,
                                  nullptr, OPEN_EXISTING,
                                  FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
                                  nullptr)};
    if (!pipe)
        return kExitPipeRefused;

    // The pipe must be the daemon's: owned by LocalSystem or the service, served from session 0.
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR raw_descriptor = nullptr;
    if (::GetSecurityInfo(pipe.get(), SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr,
                          nullptr, nullptr, &raw_descriptor) != ERROR_SUCCESS)
        return kExitPipeRefused;
    const LocalMemory descriptor{raw_descriptor};
    if (!accepted_pipe_owner(sid_to_string(owner),
                             service_sid(yuzu::win::from_wide(win::kServiceName))))
        return kExitPipeRefused;
    ULONG server_session = 0;
    if (!::GetNamedPipeServerSessionId(pipe.get(), &server_session) || server_session != 0)
        return kExitPipeRefused;

    PipeChannel channel{std::move(pipe), /*server_end=*/false};
    HelperExit ended = run_session_helper(channel, HelperTimes{});
    int code = 0;
    switch (ended.end) {
    case HelperEnd::idle:
    case HelperEnd::channel_closed:
        code = 0;
        break;
    case HelperEnd::protocol_error:
        code = kExitProtocolError;
        break;
    case HelperEnd::wedged:
        code = kExitWedged;
        break;
    }
    // A worker still running (a form on screen, a wedged plugin call) cannot be stopped from
    // outside its own thread, and a std::thread destroyed while joinable ends the process badly.
    // The helper's whole job is over: end the process, which takes the workers with it. Not
    // ExitProcess: a worker still inside plugin code may hold the loader lock, which the
    // DLL_PROCESS_DETACH calls of ExitProcess would then wait on. hard_exit.hpp says why
    // TerminateProcess is the primitive.
    if (!ended.workers.empty())
        hard_exit(code);
    return code;
}

} // namespace yuzu::agent

#endif // _WIN32
