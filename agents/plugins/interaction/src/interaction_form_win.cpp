// interaction_form_win.cpp -- the Win32 shell of the native form (message_box, input, survey) the
// interaction plugin draws inside the user-session helper. Everything the form decides -- limits,
// layout, scroll arithmetic, answer cleaning, what an ending means, how long it may stay up -- is in
// interaction_form_model.hpp and tested on every OS; this file only makes windows from it.
//
// Threads. show_form() runs entirely on the calling thread, which is the helper worker thread that
// runs the action or the collector: it creates the window, pumps that window's messages, and
// destroys it. No thread is started here. The one call that crosses threads is the daemon's cancel,
// which arrives through yuzu_stream_on_cancel() on another thread and does nothing but PostMessageW.
//
// Waiting. One MsgWaitForMultipleObjectsEx with the time left against one end time: no timer, no
// polling, so a form on screen costs no wake-ups until the user or the daemon acts.
//
// Focus. The form is shown topmost with SWP_NOACTIVATE and never takes the keyboard, so a keystroke
// meant for another program cannot submit it. It is activated by a click or by Alt+Tab, and then
// puts focus on its first control.

#ifdef _WIN32

#include "interaction_form_model.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <commctrl.h> // InitCommonControlsEx

#include <win_str.hpp> // yuzu::win::to_wide / from_wide (agents/shared)

#include <algorithm>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace yuzu::interaction {

namespace {

// The model's ids are the system's, which is what IsDialogMessage keys on.
static_assert(kIdOk == IDOK && kIdCancel == IDCANCEL && kIdYes == IDYES && kIdNo == IDNO);
static_assert(kKeyTab == VK_TAB && kKeyReturn == VK_RETURN && kKeyEscape == VK_ESCAPE);

constexpr UINT kMsgCancel = WM_APP + 1; ///< posted by the daemon's cancel callback
constexpr wchar_t kClassName[] = L"YuzuInteractionForm";
constexpr int kDropDownDip = 160; ///< what a drop-down list may show below its closed combo box
constexpr wchar_t kYes[] = L"Yes";

/// Deletes a GDI font; the form's font is held by one of these, so no path out can leak it.
struct FontDeleter {
    void operator()(HFONT font) const noexcept { ::DeleteObject(font); }
};
using FontOwner = std::unique_ptr<std::remove_pointer_t<HFONT>, FontDeleter>;

struct FormState {
    const FormSpec* spec{nullptr};
    FormWait wait;
    HWND hwnd{nullptr};  ///< the form itself
    HWND panel{nullptr}; ///< the scrolling panel that holds the questions
    FontOwner font;
    UINT dpi{96};
    FormLayout layout;
    std::vector<HWND> controls; ///< one per layout item, in the same order
    int scroll{0};
    bool finished{false};
    FormAnswers result;

    FormState() = default;
    FormState(const FormState&) = delete;
    FormState& operator=(const FormState&) = delete;
};

HINSTANCE this_module() {
    static const HMODULE module = [] {
        HMODULE found = nullptr;
        ::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                 GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                             reinterpret_cast<LPCWSTR>(&this_module), &found);
        return found;
    }();
    return module;
}

std::wstring wide(std::string_view s) { return yuzu::win::to_wide(s); }

std::string window_text(HWND control) {
    const int length = ::GetWindowTextLengthW(control);
    if (length <= 0)
        return {};
    std::wstring text(static_cast<std::size_t>(length) + 1, L'\0');
    const int copied = ::GetWindowTextW(control, text.data(), length + 1);
    return yuzu::win::from_wide(text.c_str(), copied);
}

std::string combo_text(HWND combo) {
    const LRESULT selected = ::SendMessageW(combo, CB_GETCURSEL, 0, 0);
    if (selected == CB_ERR)
        return {};
    const LRESULT length = ::SendMessageW(combo, CB_GETLBTEXTLEN, static_cast<WPARAM>(selected), 0);
    if (length == CB_ERR || length <= 0)
        return {};
    std::wstring text(static_cast<std::size_t>(length) + 1, L'\0');
    ::SendMessageW(combo, CB_GETLBTEXT, static_cast<WPARAM>(selected),
                   reinterpret_cast<LPARAM>(text.data()));
    return yuzu::win::from_wide(text.c_str());
}

RECT work_area_of(HMONITOR monitor) {
    MONITORINFO info{};
    info.cbSize = sizeof(info);
    if (::GetMonitorInfoW(monitor, &info))
        return info.rcWork;
    return RECT{0, 0, 1024, 768};
}

RECT primary_work_area() {
    return work_area_of(::MonitorFromPoint(POINT{0, 0}, MONITOR_DEFAULTTOPRIMARY));
}

int px(const FormState& st, int dip) { return scale_dip(dip, static_cast<int>(st.dpi)); }

// ── Class ────────────────────────────────────────────────────────────────────

LRESULT CALLBACK form_proc(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam);

std::mutex g_class_mutex;
bool g_class_registered = false;

bool ensure_class() {
    const std::lock_guard lock(g_class_mutex);
    if (g_class_registered)
        return true;
    INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_STANDARD_CLASSES};
    ::InitCommonControlsEx(&controls);
    WNDCLASSEXW cls{};
    cls.cbSize = sizeof(cls);
    cls.lpfnWndProc = &form_proc;
    cls.hInstance = this_module();
    // IDC_ARROW (32512), spelled for the wide call whatever UNICODE says.
    cls.hCursor = ::LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    cls.hbrBackground = reinterpret_cast<HBRUSH>(static_cast<INT_PTR>(COLOR_BTNFACE) + 1);
    cls.lpszClassName = kClassName;
    // A second load of this module in the process finds the class already there.
    if (::RegisterClassExW(&cls) == 0 && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS)
        return false;
    g_class_registered = true;
    return true;
}

// ── Pieces ───────────────────────────────────────────────────────────────────

HFONT make_font(UINT dpi) {
    NONCLIENTMETRICSW metrics{};
    metrics.cbSize = sizeof(metrics);
    if (!::SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof(metrics), &metrics, 0, dpi))
        return nullptr;
    return ::CreateFontIndirectW(&metrics.lfMessageFont);
}

/// The window's device context with `font` selected into it, given back on every path out (the
/// layout and the wide-string conversion allocate and may throw).
struct FontSelection {
    FontSelection(HWND window, HFONT font)
        : hwnd{window}, dc{::GetDC(window)}, previous{::SelectObject(dc, font)} {}
    ~FontSelection() {
        ::SelectObject(dc, previous);
        ::ReleaseDC(hwnd, dc);
    }
    FontSelection(const FontSelection&) = delete;
    FontSelection& operator=(const FontSelection&) = delete;

    HWND hwnd;
    HDC dc;
    HGDIOBJ previous;
};

/// Lay the form out at the current DPI with the real font's label heights, within `work`.
void relayout(FormState& st, const RECT& work) {
    const FontSelection selected{st.hwnd, st.font.get()};
    const auto measure = [dc = selected.dc](std::string_view text, int width_px) {
        const std::wstring w = wide(text);
        RECT box{0, 0, width_px, 0};
        ::DrawTextW(dc, w.c_str(), -1, &box, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
        return static_cast<int>(box.bottom - box.top);
    };
    st.layout = layout_form(*st.spec, static_cast<int>(st.dpi), measure, work.bottom - work.top);
}

SIZE outer_size(const FormState& st) {
    RECT box{0, 0, st.layout.client_w, st.layout.client_h};
    const DWORD style = static_cast<DWORD>(::GetWindowLongPtrW(st.hwnd, GWL_STYLE));
    const DWORD ex_style = static_cast<DWORD>(::GetWindowLongPtrW(st.hwnd, GWL_EXSTYLE));
    ::AdjustWindowRectExForDpi(&box, style, FALSE, ex_style, st.dpi);
    return SIZE{box.right - box.left, box.bottom - box.top};
}

void update_scroll_bar(FormState& st) {
    ::ShowScrollBar(st.panel, SB_VERT, st.layout.scrollable ? TRUE : FALSE);
    SCROLLINFO info{};
    info.cbSize = sizeof(info);
    info.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
    info.nMin = 0;
    info.nMax = (std::max)(0, st.layout.content_height - 1);
    info.nPage = static_cast<UINT>(st.layout.viewport_height);
    info.nPos = st.scroll;
    ::SetScrollInfo(st.panel, SB_VERT, &info, TRUE);
}

/// Put every child where the layout and the scroll offset say. The panel's children are in the
/// panel's coordinates, moved up by the offset; the buttons are in the form's.
void place_children(FormState& st) {
    for (std::size_t i = 0; i < st.layout.items.size(); ++i) {
        const FormItem& item = st.layout.items[i];
        const bool in_panel = item.kind != ItemKind::button;
        int height = item.rect.h;
        if (item.kind == ItemKind::combo)
            height += px(st, kDropDownDip); // the drop-down list's room; the closed box stays closed
        ::SetWindowPos(st.controls[i], nullptr, item.rect.x, item.rect.y - (in_panel ? st.scroll : 0),
                       item.rect.w, height, SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOREDRAW);
    }
    ::SetWindowPos(st.panel, nullptr, 0, 0, st.layout.client_w, st.layout.viewport_height,
                   SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOMOVE);
    update_scroll_bar(st);
    ::RedrawWindow(st.hwnd, nullptr, nullptr,
                   RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW);
}

void scroll_to(FormState& st, int position) {
    const int max_position =
        (std::max)(0, st.layout.content_height - st.layout.viewport_height);
    position = std::clamp(position, 0, max_position);
    if (position == st.scroll)
        return;
    st.scroll = position;
    place_children(st);
}

/// After a key: keep the question that has the focus in view.
void reveal_focus(FormState& st) {
    if (!st.layout.scrollable)
        return;
    const HWND focus = ::GetFocus();
    if (focus == nullptr || !::IsChild(st.panel, focus))
        return;
    for (std::size_t i = 0; i < st.controls.size(); ++i) {
        if (st.controls[i] != focus || st.layout.items[i].question < 0)
            continue;
        int top = st.layout.content_height;
        int bottom = 0;
        for (const FormItem& item : st.layout.items)
            if (item.question == st.layout.items[i].question && item.kind != ItemKind::button) {
                top = (std::min)(top, item.rect.y);
                bottom = (std::max)(bottom, item.rect.bottom());
            }
        scroll_to(st, scroll_to_reveal(st.scroll, st.layout.viewport_height,
                                       st.layout.content_height, top, bottom));
        return;
    }
}

std::vector<std::string> collect_answers(const FormState& st) {
    std::vector<std::string> answers;
    const FormSpec& spec = *st.spec;
    const auto control_of = [&st](int question) -> HWND {
        for (std::size_t i = 0; i < st.layout.items.size(); ++i)
            if (st.layout.items[i].id == control_id(question))
                return st.controls[i];
        return nullptr;
    };
    if (spec.kind == FormKind::input) {
        answers.push_back(clean_answer(window_text(control_of(0)), kMaxInputBytes));
        return answers;
    }
    for (std::size_t i = 0; i < spec.questions.size(); ++i) {
        const HWND control = control_of(static_cast<int>(i));
        switch (drawn_type(spec.questions[i])) {
        case QuestionType::text:
            answers.push_back(clean_answer(window_text(control), kMaxAnswerBytes));
            break;
        case QuestionType::yesno:
            answers.push_back(::SendMessageW(control, BM_GETCHECK, 0, 0) == BST_CHECKED ? "yes"
                                                                                       : "no");
            break;
        case QuestionType::choice:
            answers.push_back(clean_answer(combo_text(control), kMaxAnswerBytes));
            break;
        }
    }
    return answers;
}

/// The first ending wins.
void finish(FormState& st, FormEnd end, FormButton button = FormButton::none) {
    if (st.finished)
        return;
    st.result.end = end;
    st.result.button = button;
    if (end == FormEnd::submitted && st.spec->kind != FormKind::message)
        st.result.answers = collect_answers(st);
    st.finished = true;
}

void on_command(FormState& st, int id) {
    const FormSpec& spec = *st.spec;
    switch (id) {
    case kIdOk:
        finish(st, FormEnd::submitted, FormButton::ok);
        break;
    case kIdYes:
        finish(st, FormEnd::submitted, FormButton::yes);
        break;
    case kIdNo:
        finish(st, FormEnd::submitted, FormButton::no);
        break;
    case kIdCancel: // the Cancel button, or Esc
        if (!form_is_closable(spec))
            break;
        if (spec.kind == FormKind::message && spec.buttons == FormButtons::ok_cancel)
            finish(st, FormEnd::submitted, FormButton::cancel);
        else
            finish(st, FormEnd::dismissed);
        break;
    default:
        break; // a control's own notification
    }
}

void on_dpi_changed(FormState& st, UINT new_dpi, const RECT& suggested) {
    st.dpi = new_dpi;
    FontOwner fresh{make_font(new_dpi)};
    if (!fresh)
        return; // keep the old font and layout: wrong size is better than no form
    st.font.swap(fresh); // `fresh` now holds the old font and deletes it when this function ends,
                         // after every control has been given the new one
    for (const HWND control : st.controls)
        ::SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(st.font.get()), FALSE);
    const RECT work =
        work_area_of(::MonitorFromRect(&suggested, MONITOR_DEFAULTTONEAREST));
    relayout(st, work);
    st.scroll = std::clamp(st.scroll, 0,
                           (std::max)(0, st.layout.content_height - st.layout.viewport_height));
    const SIZE size = outer_size(st);
    ::SetWindowPos(st.hwnd, nullptr, suggested.left, suggested.top, size.cx, size.cy,
                   SWP_NOZORDER | SWP_NOACTIVATE);
    place_children(st);
}

void on_vscroll(FormState& st, WPARAM wparam) {
    const int line = px(st, kScrollLineDip);
    const int page = (std::max)(line, st.layout.viewport_height - line);
    const int max_position =
        (std::max)(0, st.layout.content_height - st.layout.viewport_height);
    int target = st.scroll;
    switch (LOWORD(wparam)) {
    case SB_LINEUP:
        target -= line;
        break;
    case SB_LINEDOWN:
        target += line;
        break;
    case SB_PAGEUP:
        target -= page;
        break;
    case SB_PAGEDOWN:
        target += page;
        break;
    case SB_TOP:
        target = 0;
        break;
    case SB_BOTTOM:
        target = max_position;
        break;
    case SB_THUMBTRACK:
    case SB_THUMBPOSITION: {
        SCROLLINFO info{};
        info.cbSize = sizeof(info);
        info.fMask = SIF_TRACKPOS;
        if (::GetScrollInfo(st.panel, SB_VERT, &info))
            target = info.nTrackPos;
        break;
    }
    default:
        return;
    }
    scroll_to(st, target);
}

void on_wheel(FormState& st, WPARAM wparam) {
    UINT lines = 3;
    ::SystemParametersInfoW(SPI_GETWHEELSCROLLLINES, 0, &lines, 0);
    const int line = px(st, kScrollLineDip);
    const int step = lines == WHEEL_PAGESCROLL ? (std::max)(line, st.layout.viewport_height - line)
                                               : line * static_cast<int>(lines);
    scroll_to(st, st.scroll - GET_WHEEL_DELTA_WPARAM(wparam) * step / WHEEL_DELTA);
}

LRESULT handle(FormState& st, HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam) {
    const bool is_form = hwnd == st.hwnd;
    switch (message) {
    case WM_COMMAND:
        // A control notifies its parent: the panel's controls reach the form through the panel.
        if (!is_form)
            return ::SendMessageW(st.hwnd, message, wparam, lparam);
        if (HIWORD(wparam) == BN_CLICKED)
            on_command(st, LOWORD(wparam));
        return 0;
    case WM_CLOSE:
        if (is_form && form_is_closable(*st.spec))
            finish(st, FormEnd::dismissed);
        return 0; // never DefWindowProc: the window is destroyed by show_form, after the loop
    case DM_GETDEFID:
        return is_form ? MAKELRESULT(default_button_id(*st.spec), DC_HASDEFID) : 0;
    case WM_QUERYENDSESSION:
        return TRUE; // do not hold the sign-out up
    case WM_ENDSESSION:
        if (wparam != 0)
            finish(st, FormEnd::session_ending);
        return 0;
    case kMsgCancel:
        finish(st, FormEnd::cancelled);
        return 0;
    case WM_DPICHANGED:
        if (is_form && st.panel != nullptr)
            on_dpi_changed(st, HIWORD(wparam), *reinterpret_cast<const RECT*>(lparam));
        return 0;
    case WM_VSCROLL:
        if (!is_form)
            on_vscroll(st, wparam);
        return 0;
    case WM_MOUSEWHEEL:
        if (!st.layout.scrollable)
            break;
        if (is_form)
            return ::SendMessageW(st.panel, message, wparam, lparam);
        on_wheel(st, wparam);
        return 0;
    case WM_ACTIVATE:
        if (is_form && LOWORD(wparam) != WA_INACTIVE) {
            const LRESULT result = ::DefWindowProcW(hwnd, message, wparam, lparam);
            const HWND focus = ::GetFocus();
            if ((focus == nullptr || focus == hwnd) && !st.controls.empty()) {
                // The first thing the user can answer, or the default button of a message.
                for (std::size_t i = 0; i < st.layout.items.size(); ++i) {
                    const FormItem& item = st.layout.items[i];
                    const bool answerable = item.kind == ItemKind::edit ||
                                            item.kind == ItemKind::check ||
                                            item.kind == ItemKind::combo;
                    if (answerable || (item.kind == ItemKind::button &&
                                       item.id == default_button_id(*st.spec))) {
                        ::SetFocus(st.controls[i]);
                        break;
                    }
                }
            }
            return result;
        }
        break;
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLORBTN: {
        const HDC dc = reinterpret_cast<HDC>(wparam);
        ::SetBkMode(dc, TRANSPARENT);
        ::SetTextColor(dc, ::GetSysColor(COLOR_BTNTEXT));
        return reinterpret_cast<LRESULT>(::GetSysColorBrush(COLOR_BTNFACE));
    }
    default:
        break;
    }
    return ::DefWindowProcW(hwnd, message, wparam, lparam);
}

LRESULT CALLBACK form_proc(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam) {
    FormState* st = nullptr;
    if (message == WM_NCCREATE) {
        st = static_cast<FormState*>(reinterpret_cast<CREATESTRUCTW*>(lparam)->lpCreateParams);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        if (st != nullptr && st->hwnd == nullptr)
            st->hwnd = hwnd; // the first window made is the form; the panel follows
    } else {
        st = reinterpret_cast<FormState*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    }
    if (st == nullptr)
        return ::DefWindowProcW(hwnd, message, wparam, lparam);
    if (message == WM_NCDESTROY)
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
    try {
        return handle(*st, hwnd, message, wparam, lparam);
    } catch (...) { // nothing may unwind through the window procedure
        finish(*st, FormEnd::unavailable);
        return ::DefWindowProcW(hwnd, message, wparam, lparam);
    }
}

// ── Making the window ────────────────────────────────────────────────────────

std::string_view label_text(const FormSpec& spec, int question) {
    return spec.kind == FormKind::survey ? std::string_view{spec.questions[static_cast<std::size_t>(question)].prompt}
                                         : std::string_view{spec.body};
}

const wchar_t* button_text(int id) {
    switch (id) {
    case kIdOk:
        return L"OK";
    case kIdCancel:
        return L"Cancel";
    case kIdYes:
        return L"Yes";
    default:
        return L"No";
    }
}

HWND make_control(FormState& st, const FormItem& item) {
    const FormSpec& spec = *st.spec;
    const HINSTANCE module = this_module();
    const HWND parent = item.kind == ItemKind::button ? st.hwnd : st.panel;
    const HMENU id = reinterpret_cast<HMENU>(static_cast<INT_PTR>(item.id));
    // A combo box is made as tall as its drop-down list may be; the closed box stays closed.
    const int height = item.rect.h + (item.kind == ItemKind::combo ? px(st, kDropDownDip) : 0);
    const auto make = [&](DWORD ex_style, const wchar_t* cls, const wchar_t* text, DWORD style) {
        return ::CreateWindowExW(ex_style, cls, text, WS_CHILD | WS_VISIBLE | style, item.rect.x,
                                 item.rect.y, item.rect.w, height, parent, id, module, nullptr);
    };
    switch (item.kind) {
    case ItemKind::label: {
        const std::wstring text = wide(label_text(spec, item.question));
        return make(0, L"STATIC", text.c_str(), SS_LEFT | SS_NOPREFIX);
    }
    case ItemKind::edit: {
        const bool multi_line = spec.kind == FormKind::survey;
        const std::wstring text = wide(spec.kind == FormKind::input ? spec.default_value : std::string{});
        // A text answer wraps and has no ES_WANTRETURN: Enter is the default button's, as in a dialog.
        const HWND edit = make(WS_EX_CLIENTEDGE, L"EDIT", text.c_str(),
                               WS_TABSTOP | (multi_line ? (ES_MULTILINE | ES_AUTOVSCROLL | WS_VSCROLL)
                                                        : ES_AUTOHSCROLL));
        if (edit != nullptr)
            ::SendMessageW(edit, EM_SETLIMITTEXT, multi_line ? kMaxAnswerUnits : kMaxInputUnits, 0);
        return edit;
    }
    case ItemKind::check:
        return make(0, L"BUTTON", kYes, WS_TABSTOP | BS_AUTOCHECKBOX);
    case ItemKind::combo: {
        const HWND combo = make(0, L"COMBOBOX", L"", WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST);
        if (combo == nullptr)
            return nullptr;
        for (const auto& choice : spec.questions[static_cast<std::size_t>(item.question)].choices) {
            const std::wstring text = wide(choice);
            ::SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(text.c_str()));
        }
        ::SendMessageW(combo, CB_SETCURSEL, 0, 0);
        return combo;
    }
    case ItemKind::button:
        return make(0, L"BUTTON", button_text(item.id),
                    WS_TABSTOP | (item.id == default_button_id(spec) ? BS_DEFPUSHBUTTON
                                                                     : BS_PUSHBUTTON));
    }
    return nullptr;
}

bool make_controls(FormState& st) {
    st.panel = ::CreateWindowExW(WS_EX_CONTROLPARENT, kClassName, L"",
                                 WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_CLIPCHILDREN, 0, 0,
                                 st.layout.client_w, st.layout.viewport_height, st.hwnd, nullptr,
                                 this_module(), &st);
    if (st.panel == nullptr)
        return false;
    // In layout order: each label before its control, which is the tab order and the order a screen
    // reader reads; the buttons last.
    for (const FormItem& item : st.layout.items) {
        const HWND control = make_control(st, item);
        if (control == nullptr)
            return false;
        ::SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(st.font.get()), FALSE);
        st.controls.push_back(control);
    }
    return true;
}

void cancel_hook(void* form) {
    // Another thread, and the only thing it may do: wake the form's own thread.
    ::PostMessageW(static_cast<HWND>(form), kMsgCancel, 0, 0);
}

/// Ends the cancel callback before the window goes, then destroys the window, on every path out.
struct WindowGuard {
    explicit WindowGuard(FormState& state) : st{state} {}
    ~WindowGuard() {
        if (hooked)
            yuzu_stream_on_cancel(st.wait.stream, nullptr, nullptr); // returns once none is running
        if (st.hwnd != nullptr)
            ::DestroyWindow(st.hwnd);
    }
    WindowGuard(const WindowGuard&) = delete;
    WindowGuard& operator=(const WindowGuard&) = delete;

    FormState& st;
    bool hooked{false};
};

/// The layout item a control of this form belongs to, or null.
const FormItem* item_of(const FormState& st, HWND control) {
    for (std::size_t i = 0; i < st.controls.size(); ++i)
        if (st.controls[i] == control)
            return &st.layout.items[i];
    return nullptr;
}

/// The control the Tab key moves to from `from`, in layout order (the tab order), wrapping at both
/// ends. A tab stop is a visible, enabled control with WS_TABSTOP, as in a dialog.
HWND next_tab_stop(const FormState& st, HWND from, bool backwards) {
    std::vector<HWND> stops;
    std::size_t at = 0;
    for (const HWND control : st.controls) {
        const auto style = static_cast<DWORD>(::GetWindowLongPtrW(control, GWL_STYLE));
        if ((style & WS_TABSTOP) == 0 || (style & WS_VISIBLE) == 0 || (style & WS_DISABLED) != 0)
            continue;
        if (control == from)
            at = stops.size();
        stops.push_back(control);
    }
    return stops.empty() ? nullptr : stops[tab_step(stops.size(), at, backwards)];
}

/// As a dialog does when the focus moves: a focused push button is the default one, and any other
/// control leaves the form's own default (the one DM_GETDEFID names) in place. Enter then clicks the
/// button that shows the default border.
void restyle_default_button(const FormState& st, HWND focused) {
    const FormItem* at = item_of(st, focused);
    const int want = (at != nullptr && at->kind == ItemKind::button) ? at->id
                                                                     : default_button_id(*st.spec);
    for (std::size_t i = 0; i < st.controls.size(); ++i)
        if (st.layout.items[i].kind == ItemKind::button)
            ::SendMessageW(st.controls[i], BM_SETSTYLE,
                           st.layout.items[i].id == want ? BS_DEFPUSHBUTTON : BS_PUSHBUTTON, TRUE);
}

/// A key typed in a survey's multi-line text box, which IsDialogMessage does not answer for Tab,
/// Shift+Tab, Esc or Enter. The effects are those the keys have elsewhere on the form: Tab and
/// Shift+Tab move the focus, Esc is IDCANCEL, Enter is the default button. True when the key was
/// handled; the caller then neither translates nor dispatches it, so the box never sees a tab or a
/// line break as a character.
bool handle_text_answer_key(FormState& st, const MSG& msg) {
    if (msg.message != WM_KEYDOWN || st.spec->kind != FormKind::survey)
        return false;
    const FormItem* item = item_of(st, msg.hwnd);
    if (item == nullptr || item->kind != ItemKind::edit)
        return false;
    const auto down = [](int key) { return (::GetKeyState(key) & 0x8000) != 0; };
    const auto move_focus = [&](bool backwards) {
        const HWND next = next_tab_stop(st, msg.hwnd, backwards);
        if (next == nullptr)
            return;
        ::SetFocus(next);
        restyle_default_button(st, next);
        const FormItem* target = item_of(st, next);
        if (target != nullptr && target->kind == ItemKind::edit)
            ::SendMessageW(next, EM_SETSEL, 0, -1); // as a dialog: arriving selects the text
    };
    switch (multiline_edit_key(static_cast<unsigned>(msg.wParam), down(VK_SHIFT), down(VK_CONTROL),
                               down(VK_MENU))) {
    case EditKeyAction::next_tab:
        move_focus(false);
        return true;
    case EditKeyAction::previous_tab:
        move_focus(true);
        return true;
    case EditKeyAction::decline:
        on_command(st, kIdCancel);
        return true;
    case EditKeyAction::default_button:
        on_command(st, default_button_id(*st.spec));
        return true;
    case EditKeyAction::none:
        break;
    }
    return false;
}

void pump(FormState& st) {
    const ULONGLONG end =
        ::GetTickCount64() + static_cast<ULONGLONG>((std::max)(st.wait.deadline.count(), 0LL));
    for (;;) {
        MSG msg;
        while (!st.finished && ::PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) {
                finish(st, FormEnd::cancelled);
                break;
            }
            if (handle_text_answer_key(st, msg)) {
                reveal_focus(st);
                continue;
            }
            if (!::IsDialogMessageW(st.hwnd, &msg)) {
                ::TranslateMessage(&msg);
                ::DispatchMessageW(&msg);
            }
            if (msg.message == WM_KEYDOWN || msg.message == WM_KEYUP)
                reveal_focus(st);
        }
        if (st.finished)
            return;
        const ULONGLONG now = ::GetTickCount64();
        if (now >= end) {
            finish(st, FormEnd::timed_out);
            return;
        }
        ::MsgWaitForMultipleObjectsEx(
            0, nullptr, static_cast<DWORD>((std::min<ULONGLONG>)(end - now, 0xFFFFFFFEull)),
            QS_ALLINPUT, MWMO_INPUTAVAILABLE);
    }
}

FormAnswers run(FormState& st) {
    const FormSpec& spec = *st.spec;
    if (!ensure_class())
        return {};
    const RECT work = primary_work_area();
    const DWORD style = WS_POPUP | WS_CAPTION | (form_is_closable(spec) ? WS_SYSMENU : 0);
    const std::wstring title = wide(spec.title);
    // Made hidden and empty at the work area's corner: its window then says which monitor's DPI the
    // form is laid out at.
    ::CreateWindowExW(WS_EX_TOPMOST | WS_EX_APPWINDOW | WS_EX_DLGMODALFRAME, kClassName,
                      title.c_str(), style, work.left, work.top, 0, 0, nullptr, nullptr,
                      this_module(), &st);
    if (st.hwnd == nullptr)
        return {};
    WindowGuard guard{st};

    st.dpi = ::GetDpiForWindow(st.hwnd);
    if (st.dpi == 0)
        st.dpi = 96;
    st.font.reset(make_font(st.dpi));
    if (!st.font)
        return {};
    relayout(st, work);
    if (!make_controls(st))
        return {};

    const SIZE size = outer_size(st);
    const int x = work.left + (std::max)(0L, (work.right - work.left - size.cx) / 2);
    const int y = work.top + (std::max)(0L, (work.bottom - work.top - size.cy) / 2);
    ::SetWindowPos(st.hwnd, nullptr, x, y, size.cx, size.cy, SWP_NOZORDER | SWP_NOACTIVATE);
    place_children(st);

    // A cancel from the daemon closes the form from here on (at once if it came already).
    if (st.wait.stream != nullptr)
        guard.hooked = yuzu_stream_on_cancel(st.wait.stream, &cancel_hook, st.hwnd) == 0;

    // Never rely on ShowWindow's first call: a process the task scheduler started can have it
    // overridden. Topmost, shown, and not activated: it must not take the keyboard.
    ::SetWindowPos(st.hwnd, HWND_TOPMOST, x, y, size.cx, size.cy, SWP_SHOWWINDOW | SWP_NOACTIVATE);
    FLASHWINFO flash{};
    flash.cbSize = sizeof(flash);
    flash.hwnd = st.hwnd;
    flash.dwFlags = FLASHW_TRAY;
    flash.uCount = 3;
    ::FlashWindowEx(&flash);

    pump(st);
    return st.result;
}

} // namespace

FormAnswers show_form(const FormSpec& spec, const FormWait& wait) {
    try {
        FormState st;
        st.spec = &spec;
        st.wait = wait;
        return run(st);
    } catch (...) {
        return {}; // unavailable
    }
}

void release_form_resources() noexcept {
    const std::lock_guard lock(g_class_mutex);
    if (g_class_registered && ::UnregisterClassW(kClassName, this_module()))
        g_class_registered = false;
}

} // namespace yuzu::interaction

#endif // _WIN32
