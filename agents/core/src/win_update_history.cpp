// win_update_history.cpp -- bounded read of the Windows Update Agent install history. See
// yuzu/agent/win_update_history.hpp for why this lives in agent-core.

#include <yuzu/agent/win_update_history.hpp>

#include "bounded_run.hpp"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <objbase.h>
#include <oleauto.h> // SysFreeString (the BSTR guard's deleter)
#include <wuapi.h>

#include <algorithm>
#include <memory>
#include <type_traits>
#include <utility>

#include <win_com.hpp> // yuzu::shared::win::ComInit / ComPtr (agents/shared)
#include <win_str.hpp> // yuzu::win::from_wide (agents/shared)

// The numeric values windows_updates_parsers.hpp names; the entry fields below copy them verbatim.
static_assert(uoInstallation == 1);
static_assert(orcSucceeded == 2);
static_assert(orcSucceededWithErrors == 3);

#endif

namespace yuzu::agent::win {

namespace {

// One slot per read: the production read and the seam never share, so a test that blocks its reader
// cannot make the production read answer Abandoned.
SingleFlightSlot& g_history_slot = bounded_run::new_slot();
SingleFlightSlot& g_history_test_slot = bounded_run::new_slot();

#ifdef _WIN32

using BStrGuard = std::unique_ptr<std::remove_pointer_t<BSTR>, decltype(&::SysFreeString)>;

/// The text of a BSTR out-parameter getter, freed on every exit. A failed or null answer is empty.
template <class Entry>
std::string bstr_text(Entry* entry, HRESULT (STDMETHODCALLTYPE Entry::*getter)(BSTR*),
                      HRESULT& hr) {
    BSTR raw = nullptr;
    hr = (entry->*getter)(&raw);
    const BStrGuard guard(raw, &::SysFreeString);
    if (FAILED(hr) || !raw)
        return {};
    return yuzu::win::from_wide(raw, static_cast<int>(::SysStringLen(raw)));
}

// The walk. The apartment and every interface live and die in this frame, on the worker thread:
// nothing COM crosses the return. No CoInitializeSecurity: it is a process-wide once-only setting
// that one read must not impose on the agent.
UpdateHistoryRead read_raw() {
    UpdateHistoryRead out;
    const auto fail = [&out](UpdateHistoryStage stage, HRESULT hr) {
        out.stage = stage;
        out.hresult = static_cast<std::int32_t>(hr);
        out.entries.clear();
        return out;
    };

    const yuzu::shared::win::ComInit com; // declared first: uninitialised after every Release
    if (!com.ok()) {
        out.stage = UpdateHistoryStage::com_init;
        return out;
    }

    yuzu::shared::win::ComPtr<IUpdateSession> session;
    HRESULT hr = ::CoCreateInstance(CLSID_UpdateSession, nullptr, CLSCTX_INPROC_SERVER,
                                    IID_IUpdateSession, reinterpret_cast<void**>(session.put()));
    if (FAILED(hr) || !session)
        return fail(UpdateHistoryStage::create_session, hr);

    yuzu::shared::win::ComPtr<IUpdateSearcher> searcher;
    hr = session->CreateUpdateSearcher(searcher.put());
    if (FAILED(hr) || !searcher)
        return fail(UpdateHistoryStage::create_searcher, hr);

    LONG total = 0;
    hr = searcher->GetTotalHistoryCount(&total);
    if (FAILED(hr) || total < 0)
        return fail(UpdateHistoryStage::count, FAILED(hr) ? hr : E_UNEXPECTED);
    out.total = static_cast<std::uint32_t>(total);
    if (total == 0)
        return out;

    const auto wanted = static_cast<LONG>(std::min<std::size_t>(total, kMaxUpdateHistoryEntries));
    out.truncated = static_cast<std::size_t>(total) > kMaxUpdateHistoryEntries;
    yuzu::shared::win::ComPtr<IUpdateHistoryEntryCollection> history;
    hr = searcher->QueryHistory(0, wanted, history.put());
    if (FAILED(hr) || !history)
        return fail(UpdateHistoryStage::query, hr);

    LONG count = 0;
    hr = history->get_Count(&count);
    if (FAILED(hr) || count < 0)
        return fail(UpdateHistoryStage::entry, FAILED(hr) ? hr : E_UNEXPECTED);
    out.entries.reserve(static_cast<std::size_t>(std::min(count, wanted)));

    for (LONG i = 0; i < count && i < wanted; ++i) {
        yuzu::shared::win::ComPtr<IUpdateHistoryEntry> item;
        hr = history->get_Item(i, item.put());
        if (FAILED(hr) || !item)
            return fail(UpdateHistoryStage::entry, FAILED(hr) ? hr : E_UNEXPECTED);

        UpdateHistoryEntry e;
        UpdateOperation op = uoInstallation;
        OperationResultCode rc = orcNotStarted;
        LONG entry_hr = 0;
        DATE date = 0.0;
        if (FAILED(hr = item->get_Operation(&op)) || FAILED(hr = item->get_ResultCode(&rc)) ||
            FAILED(hr = item->get_HResult(&entry_hr)) || FAILED(hr = item->get_Date(&date)))
            return fail(UpdateHistoryStage::entry, hr);
        e.operation = static_cast<std::uint32_t>(op);
        e.result_code = static_cast<std::uint32_t>(rc);
        e.hresult = static_cast<std::int32_t>(entry_hr);
        e.date = date;

        e.title = bstr_text(item.get(), &IUpdateHistoryEntry::get_Title, hr);
        if (FAILED(hr))
            return fail(UpdateHistoryStage::entry, hr);

        // An entry without an update identity (some definition-update records) has an empty id.
        yuzu::shared::win::ComPtr<IUpdateIdentity> identity;
        if (SUCCEEDED(item->get_UpdateIdentity(identity.put())) && identity) {
            HRESULT id_hr = S_OK;
            e.update_id = bstr_text(identity.get(), &IUpdateIdentity::get_UpdateID, id_hr);
        }
        out.entries.push_back(std::move(e));
    }
    return out;
}

#else

UpdateHistoryRead read_raw() {
    UpdateHistoryRead out;
    out.api_available = false; // not Windows
    return out;
}

#endif

} // namespace

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

UpdateHistoryRead read_update_history(std::chrono::milliseconds deadline) {
    return bounded_run::run_bounded_read<UpdateHistoryRead>(g_history_slot, deadline,
                                                            "update_history", [] { return read_raw(); });
}

UpdateHistoryRead
read_update_history_for_test(std::chrono::milliseconds deadline,
                             const std::function<UpdateHistoryRead()>& reader) {
    return bounded_run::run_bounded_read<UpdateHistoryRead>(g_history_test_slot, deadline,
                                                            "update_history", reader);
}

} // namespace yuzu::agent::win
