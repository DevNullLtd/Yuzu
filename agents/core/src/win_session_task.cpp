// win_session_task.cpp -- bounded Task Scheduler calls for the session helper. See
// win_session_task.hpp for why this lives in agent-core and why the header is internal.
//
// Every interface pointer, BSTR and SAFEARRAY below is created, used and released inside the one
// worker function, on the worker thread, so a worker that outlives its caller's deadline touches
// nothing the caller owns. No CoInitializeSecurity: it is process-wide and may be called once, and
// the process's own choice stands (win_vss_snapshots.cpp has the same rule).

#include "win_session_task.hpp"

#include "session_bridge_win_rules.hpp" // valid_pipe_suffix, task_sddl
#include "bounded_run.hpp"

#include <algorithm>
#include <utility>

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <oleauto.h>
#include <taskschd.h>

#include "win_com.hpp" // yuzu::shared::win::ComInit / ComPtr / BStr (agents/shared)
#include "win_str.hpp" // yuzu::win::to_wide (agents/shared)

#endif

namespace yuzu::agent::win {

namespace {

// Process-wide: one run in flight, and one registration or removal in flight.
SingleFlightSlot& g_run_slot = bounded_run::new_slot();
SingleFlightSlot& g_register_slot = bounded_run::new_slot();

constexpr std::size_t kMaxTaskNameBytes = 256;
constexpr std::size_t kMaxHelperPathBytes = 1024;

SessionTaskResult refused() {
    SessionTaskResult out;
    out.status = BoundedStatus::Completed;
    out.hresult = kHresultInvalidArg;
    return out;
}

bool plain_text(const std::string& s, std::size_t max_bytes) {
    return !s.empty() && s.size() <= max_bytes &&
           std::ranges::none_of(s, [](char c) {
               return static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) == 0x7f;
           });
}

bool run_request_valid(const std::string& task_name, const std::string& pipe_suffix) {
    return plain_text(task_name, kMaxTaskNameBytes) && valid_pipe_suffix(pipe_suffix);
}

#ifdef _WIN32

using yuzu::shared::win::BStr;
using yuzu::shared::win::ComInit;
using yuzu::shared::win::ComPtr;

constexpr HRESULT kComNotInitialized = static_cast<HRESULT>(0x800401F0L); // CO_E_NOTINITIALIZED

SessionTaskResult hresult_of(HRESULT hr) {
    SessionTaskResult out;
    out.hresult = static_cast<std::int32_t>(hr);
    return out;
}

/// Clears a VARIANT (and what it owns) on every path out.
struct VariantOwner {
    VARIANT v;
    VariantOwner() { VariantInit(&v); }
    ~VariantOwner() { VariantClear(&v); }
    VariantOwner(const VariantOwner&) = delete;
    VariantOwner& operator=(const VariantOwner&) = delete;
};

/// The Task Scheduler service, connected to the local machine, and its root folder.
HRESULT open_root(ComPtr<ITaskService>& service, ComPtr<ITaskFolder>& root) {
    HRESULT hr = ::CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                                    IID_ITaskService, reinterpret_cast<void**>(service.put()));
    if (FAILED(hr))
        return hr;
    VARIANT none;
    ::VariantInit(&none); // VT_EMPTY: this machine, this account
    hr = service->Connect(none, none, none, none);
    if (FAILED(hr))
        return hr;
    const BStr path{L"\\"};
    if (!path)
        return E_OUTOFMEMORY;
    return service->GetFolder(path.get(), root.put());
}

SessionTaskResult run_raw(const std::string& task_name, std::uint32_t session_id,
                          const std::string& pipe_suffix) {
    const ComInit com;
    if (!com.ok())
        return hresult_of(kComNotInitialized);
    ComPtr<ITaskService> service;
    ComPtr<ITaskFolder> root;
    HRESULT hr = open_root(service, root);
    if (FAILED(hr))
        return hresult_of(hr);
    const BStr name{yuzu::win::to_wide(task_name)};
    if (!name)
        return hresult_of(E_OUTOFMEMORY);
    ComPtr<IRegisteredTask> task;
    hr = root->GetTask(name.get(), task.put());
    if (FAILED(hr))
        return hresult_of(hr);

    // The task's one argument, $(Arg0): a one-dimensional array of one BSTR. The VARIANT owns the
    // array, and the array owns the string put into it (SafeArrayPutElement copies).
    VariantOwner params;
    SAFEARRAY* const array = ::SafeArrayCreateVector(VT_BSTR, 0, 1);
    if (array == nullptr)
        return hresult_of(E_OUTOFMEMORY);
    params.v.vt = VT_ARRAY | VT_BSTR; // from here the VARIANT owns the array
    params.v.parray = array;
    const BStr argument{yuzu::win::to_wide(pipe_suffix)};
    if (!argument)
        return hresult_of(E_OUTOFMEMORY);
    LONG index = 0;
    hr = ::SafeArrayPutElement(params.v.parray, &index, argument.get());
    if (FAILED(hr))
        return hresult_of(hr);

    ComPtr<IRunningTask> running;
    hr = task->RunEx(params.v, TASK_RUN_USE_SESSION_ID, static_cast<LONG>(session_id), nullptr,
                     running.put());
    return hresult_of(hr); // S_OK reads as hresult 0
}

SessionTaskResult register_raw(const std::string& helper_exe_utf8, const std::string& sddl) {
    const ComInit com;
    if (!com.ok())
        return hresult_of(kComNotInitialized);
    ComPtr<ITaskService> service;
    ComPtr<ITaskFolder> root;
    HRESULT hr = open_root(service, root);
    if (FAILED(hr))
        return hresult_of(hr);

    ComPtr<ITaskDefinition> definition;
    hr = service->NewTask(0, definition.put());
    if (FAILED(hr))
        return hresult_of(hr);

    // Run as the signed-in user of the session it is started in: principal group Users, a group
    // logon, the least privilege level.
    ComPtr<IPrincipal> principal;
    hr = definition->get_Principal(principal.put());
    if (FAILED(hr))
        return hresult_of(hr);
    const BStr users{L"S-1-5-32-545"};
    if (!users)
        return hresult_of(E_OUTOFMEMORY);
    if (FAILED(hr = principal->put_GroupId(users.get())) ||
        FAILED(hr = principal->put_LogonType(TASK_LOGON_GROUP)) ||
        FAILED(hr = principal->put_RunLevel(TASK_RUNLEVEL_LUA)))
        return hresult_of(hr);

    // Started on demand only, never by a trigger, and never limited in time: the helper ends itself.
    ComPtr<ITaskSettings> settings;
    hr = definition->get_Settings(settings.put());
    if (FAILED(hr))
        return hresult_of(hr);
    const BStr no_limit{L"PT0S"};
    if (!no_limit)
        return hresult_of(E_OUTOFMEMORY);
    if (FAILED(hr = settings->put_AllowDemandStart(VARIANT_TRUE)) ||
        FAILED(hr = settings->put_Hidden(VARIANT_TRUE)) ||
        FAILED(hr = settings->put_DisallowStartIfOnBatteries(VARIANT_FALSE)) ||
        FAILED(hr = settings->put_StopIfGoingOnBatteries(VARIANT_FALSE)) ||
        FAILED(hr = settings->put_ExecutionTimeLimit(no_limit.get())) ||
        FAILED(hr = settings->put_MultipleInstances(TASK_INSTANCES_PARALLEL)))
        return hresult_of(hr);

    // The one action. The path is quoted: it holds spaces under Program Files.
    ComPtr<IActionCollection> actions;
    hr = definition->get_Actions(actions.put());
    if (FAILED(hr))
        return hresult_of(hr);
    ComPtr<IAction> action;
    hr = actions->Create(TASK_ACTION_EXEC, action.put());
    if (FAILED(hr))
        return hresult_of(hr);
    ComPtr<IExecAction> exec;
    hr = action->QueryInterface(IID_IExecAction, reinterpret_cast<void**>(exec.put()));
    if (FAILED(hr))
        return hresult_of(hr);
    const BStr path{L"\"" + yuzu::win::to_wide(helper_exe_utf8) + L"\""};
    const BStr arguments{L"$(Arg0)"};
    if (!path || !arguments)
        return hresult_of(E_OUTOFMEMORY);
    if (FAILED(hr = exec->put_Path(path.get())) || FAILED(hr = exec->put_Arguments(arguments.get())))
        return hresult_of(hr);

    const BStr name{yuzu::win::to_wide(std::string{kSessionTaskName})};
    if (!name)
        return hresult_of(E_OUTOFMEMORY);
    VariantOwner user; // VT_EMPTY: the group on the principal is the account
    VariantOwner password;
    VariantOwner descriptor;
    descriptor.v.vt = VT_BSTR;
    descriptor.v.bstrVal = ::SysAllocString(yuzu::win::to_wide(sddl).c_str());
    if (descriptor.v.bstrVal == nullptr)
        return hresult_of(E_OUTOFMEMORY);
    ComPtr<IRegisteredTask> registered;
    // TASK_DONT_ADD_PRINCIPAL_ACE: without it the scheduler adds a read ACE for the task's principal
    // (the Users group) to the descriptor given here; with it the stored descriptor is the one given.
    hr = root->RegisterTaskDefinition(name.get(), definition.get(),
                                      TASK_CREATE_OR_UPDATE | TASK_DONT_ADD_PRINCIPAL_ACE, user.v,
                                      password.v, TASK_LOGON_GROUP, descriptor.v, registered.put());
    return hresult_of(hr);
}

SessionTaskResult unregister_raw() {
    const ComInit com;
    if (!com.ok())
        return hresult_of(kComNotInitialized);
    ComPtr<ITaskService> service;
    ComPtr<ITaskFolder> root;
    HRESULT hr = open_root(service, root);
    if (FAILED(hr))
        return hresult_of(hr);
    const BStr name{yuzu::win::to_wide(std::string{kSessionTaskName})};
    if (!name)
        return hresult_of(E_OUTOFMEMORY);
    hr = root->DeleteTask(name.get(), 0);
    if (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
        hr = S_OK; // not registered: already removed
    return hresult_of(hr);
}

#else

SessionTaskResult not_implemented() {
    SessionTaskResult out;
    out.hresult = kHresultNotImpl; // no Task Scheduler on this OS
    return out;
}

SessionTaskResult run_raw(const std::string&, std::uint32_t, const std::string&) {
    return not_implemented();
}
SessionTaskResult register_raw(const std::string&, const std::string&) { return not_implemented(); }
SessionTaskResult unregister_raw() { return not_implemented(); }

#endif

} // namespace

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

SessionTaskResult run_session_task(std::uint32_t session_id, const std::string& pipe_suffix,
                                   std::chrono::milliseconds deadline) {
    if (!run_request_valid(std::string{kSessionTaskName}, pipe_suffix))
        return refused();
    // The worker owns copies: it can outlive this call.
    return bounded_run::run_bounded_read<SessionTaskResult>(
        g_run_slot, deadline, "session_task_run",
        [name = std::string{kSessionTaskName}, session_id, suffix = pipe_suffix] {
            return run_raw(name, session_id, suffix);
        });
}

SessionTaskResult run_session_task_for_test(std::chrono::milliseconds deadline,
                                            const std::function<SessionTaskResult()>& runner) {
    return bounded_run::run_bounded_read<SessionTaskResult>(g_run_slot, deadline, "session_task_run",
                                                       runner);
}

SessionTaskResult run_named_session_task_for_test(const std::string& task_name,
                                                  std::uint32_t session_id,
                                                  const std::string& pipe_suffix,
                                                  std::chrono::milliseconds deadline) {
    if (!run_request_valid(task_name, pipe_suffix))
        return refused();
    return bounded_run::run_bounded_read<SessionTaskResult>(
        g_run_slot, deadline, "session_task_run",
        [name = task_name, session_id, suffix = pipe_suffix] {
            return run_raw(name, session_id, suffix);
        });
}

SessionTaskResult register_session_task(const std::string& helper_exe_utf8,
                                        const std::string& service_sid_text,
                                        std::chrono::milliseconds deadline) {
    // A quote or control byte cannot be put inside the quoted action path.
    if (!plain_text(helper_exe_utf8, kMaxHelperPathBytes) ||
        helper_exe_utf8.find('"') != std::string::npos)
        return refused();
    // The descriptor is built here, from a SID that passed valid_sid_string, and nowhere else.
    auto sddl = task_sddl(service_sid_text);
    if (!sddl)
        return refused();
    return bounded_run::run_bounded_read<SessionTaskResult>(
        g_register_slot, deadline, "session_task_register",
        [path = helper_exe_utf8, descriptor = std::move(*sddl)] {
            return register_raw(path, descriptor);
        });
}

SessionTaskResult unregister_session_task(std::chrono::milliseconds deadline) {
    return bounded_run::run_bounded_read<SessionTaskResult>(g_register_slot, deadline,
                                                       "session_task_unregister",
                                                       [] { return unregister_raw(); });
}

} // namespace yuzu::agent::win
