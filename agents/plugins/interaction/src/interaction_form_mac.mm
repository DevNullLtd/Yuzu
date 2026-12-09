// interaction_form_mac.mm -- the macOS shell of show_form and show_notify: a native AppKit panel for a
// message, an input or a survey, drawn from the shared form model (interaction_form_model.hpp), and a
// transient panel for a notification. It runs in the user-session helper (the plugin is also loaded by
// the daemon, which shows nothing on macOS: its main queue runs no blocks).
//
// Threads. show_form is called on the helper's worker thread; every AppKit call runs on the main queue,
// which the helper's main thread serves with [NSApp run] (session_helper_mac_main.mm). The plugin pumps
// no events and starts no thread. One FormRun (interaction_form_run.hpp) per call ties the worker, the
// blocks queued to the main thread and the panel together: the first ending wins, and a block that runs
// after the worker has returned still owns it.
//
// One call, in order:
//   1. the worker queues a create block, then arms the stream's cancel hook straight after it, through a
//      guard that clears the hook before show_form returns (a clear waits for a running hook call);
//   2. the create block makes the panel only while the run is unsettled;
//   3. the run ends once: a button or the close box (main thread), the cancel hook (another thread), or
//      the worker's one timed wait reaching its deadline (no timer, no polling);
//   4. a guard built straight after the create block is queued ends every call the same way, on the
//      normal path and on an exception: its destructor queues one close block, the one main-thread
//      teardown of the run, and waits for it a bounded time.
// Every panel on screen has a C++ owner (OpenPanel); its destructor is the one caller of -teardown, and
// the owners are destroyed only by the close block of their run and by release_form_resources, which
// queues one last block that destroys them all and waits for it a bounded time; the main queue is first in,
// first out, so every earlier block has run when it has.
//
// ARC owns every Objective-C object here. Every block body and action method is contained(): nothing
// thrown reaches AppKit or the dispatch queue.

#import <AppKit/AppKit.h>

#include "interaction_form_model.hpp"
#include "interaction_form_run.hpp"

#include <yuzu/plugin.h>

#include <atomic>
#include <chrono>
#include <cmath>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::interaction;

namespace {

using Clock = std::chrono::steady_clock;

/// How long the worker waits for the close block (and release_form_resources for its last block). A
/// main-queue block ran in 29 us at the median (stand-in measurement, one Mac); the bound only covers a
/// main thread that is stuck.
constexpr std::chrono::seconds kFormCloseBound{5};

/// Run `body`; if it throws, run `on_fail`; nothing escapes. The same contract as agent-core's
/// contained() (session_bridge_mac_state.hpp, which is not a plugin header). An Objective-C exception
/// is caught by catch (...) as well.
template <typename Body, typename OnFail> void contained(Body&& body, OnFail&& on_fail) noexcept {
    try {
        body();
    } catch (...) {
        try {
            on_fail();
        } catch (...) { // NOLINT(bugprone-empty-catch) -- the failure action itself failed: nothing left to do
        }
    }
}

/// Set once, from any thread, when a form or a notice is first asked for in this process: a process that
/// never showed one (the daemon) has nothing to release.
std::atomic<bool> g_showed{false};

NSString* ns(std::string_view text) {
    NSString* s = [[NSString alloc] initWithBytes:text.data()
                                           length:text.size()
                                         encoding:NSUTF8StringEncoding];
    return s != nil ? s : @"";
}

std::string utf8(NSString* s) {
    const char* c = s.UTF8String;
    return c != nullptr ? c : "";
}

FormAnswers ended_as(FormEnd end) {
    FormAnswers a;
    a.end = end;
    return a;
}

NSRect visible_frame() {
    NSScreen* screen = NSScreen.mainScreen;
    return screen != nil ? screen.visibleFrame : NSMakeRect(0, 0, 1440, 900);
}

/// The height of `text` wrapped to `width_px`, in the system font the labels are drawn in.
int measure_text(std::string_view text, int width_px) {
    NSDictionary* attributes = @{NSFontAttributeName : [NSFont systemFontOfSize:NSFont.systemFontSize]};
    const NSRect box = [ns(text) boundingRectWithSize:NSMakeSize(width_px, CGFLOAT_MAX)
                                              options:NSStringDrawingUsesLineFragmentOrigin
                                           attributes:attributes];
    return static_cast<int>(std::ceil(box.size.height));
}

/// The text of a label: a survey question's prompt, or the message or prompt of the other kinds.
std::string_view label_text(const FormSpec& spec, int question) {
    return spec.kind == FormKind::survey
               ? std::string_view{spec.questions[static_cast<std::size_t>(question)].prompt}
               : std::string_view{spec.body};
}

NSString* button_title(int id) {
    switch (id) {
    case kIdOk:
        return @"OK";
    case kIdCancel:
        return @"Cancel";
    case kIdYes:
        return @"Yes";
    default:
        return @"No";
    }
}

} // namespace

// ── The views ────────────────────────────────────────────────────────────────

/// Layout coordinates run down from the top, as the model's do.
@interface YuzuInteractionFlippedView : NSView
@end
@implementation YuzuInteractionFlippedView
- (BOOL)isFlipped {
    return YES;
}
@end

/// A panel that takes the keyboard when the user clicks into it, never when it appears (the helper is an
/// accessory application: a form must not steal what the user is typing), and sends Esc to its owner.
@interface YuzuInteractionPanel : NSPanel
@property(nonatomic, copy) void (^onCancel)(void);
@end
@implementation YuzuInteractionPanel
- (BOOL)canBecomeKeyWindow {
    return YES;
}
- (BOOL)canBecomeMainWindow {
    return NO;
}
- (void)cancelOperation:(id)sender {
    if (self.onCancel != nil)
        self.onCancel();
}
@end

/// Holds an edit control to a number of UTF-16 units as the user types or pastes, as EM_SETLIMITTEXT
/// does on Windows: what does not fit is cut off at once (on a character boundary, by the shared model's
/// cut), so nothing the user typed is dropped later without their seeing it.
@interface YuzuInteractionLimitFormatter : NSFormatter
- (instancetype)initWithLimit:(std::size_t)limit;
@end
@implementation YuzuInteractionLimitFormatter {
    std::size_t _limit;
}
- (instancetype)initWithLimit:(std::size_t)limit {
    if ((self = [super init]))
        _limit = limit;
    return self;
}
- (NSString*)stringForObjectValue:(id)object {
    return [object isKindOfClass:NSString.class] ? object : nil;
}
- (BOOL)getObjectValue:(id*)object forString:(NSString*)string errorDescription:(NSString**)error {
    *object = string;
    return YES;
}
- (BOOL)isPartialStringValid:(NSString*)partial
            newEditingString:(NSString**)replacement
            errorDescription:(NSString**)error {
    BOOL fits = YES;
    contained(
        [&] {
            const std::string text = utf8(partial);
            const std::string_view kept = cut_to_utf16_units(text, _limit);
            if (kept.size() != text.size()) {
                *replacement = ns(kept);
                fits = NO;
            }
        },
        [&] {});
    return fits;
}
@end

/// What an open panel offers its owner: the one teardown, called only by OpenPanel's destructor.
@protocol YuzuInteractionOpen <NSObject>
- (void)teardown;
@end

namespace {

/// A panel on screen, owned by C++: the destructor is the only caller of -teardown, so a panel goes when
/// its owner does and never by a hand call. `run` is the key of the call that made it. Main queue only
/// (every AppKit call is).
class OpenPanel {
public:
    OpenPanel(const void* run, id<YuzuInteractionOpen> panel) : run_{run}, panel_{panel} {}
    OpenPanel(const OpenPanel&) = delete;
    OpenPanel& operator=(const OpenPanel&) = delete;
    ~OpenPanel() {
        contained([&] { [panel_ teardown]; }, [&] {});
    }

    [[nodiscard]] bool belongs_to(const void* run) const { return run_ == run; }

private:
    const void* run_;
    id<YuzuInteractionOpen> panel_;
};

/// The panels on screen. Main queue only. Never destroyed: an owner's destructor calls AppKit, and none may
/// run from a static destructor at process exit (the bounded driver's slots are left the same way).
std::vector<std::unique_ptr<OpenPanel>>& g_open = *new std::vector<std::unique_ptr<OpenPanel>>();

void remember(const void* run, id<YuzuInteractionOpen> panel) {
    g_open.push_back(std::make_unique<OpenPanel>(run, panel));
}
} // namespace

// ── A form ───────────────────────────────────────────────────────────────────

@interface YuzuInteractionForm : NSObject <NSWindowDelegate, YuzuInteractionOpen>
- (instancetype)initWithRun:(std::shared_ptr<FormRun>)run spec:(std::shared_ptr<const FormSpec>)spec;
- (BOOL)build;
- (void)show;
- (void)decline;
@end

@implementation YuzuInteractionForm {
    std::shared_ptr<FormRun> _run;
    std::shared_ptr<const FormSpec> _spec;
    FormLayout _layout;
    YuzuInteractionPanel* _panel;
    NSMutableArray<NSView*>* _controls; // one per layout item, in the same order
}

- (instancetype)initWithRun:(std::shared_ptr<FormRun>)run spec:(std::shared_ptr<const FormSpec>)spec {
    if ((self = [super init])) {
        _run = std::move(run);
        _spec = std::move(spec);
        _controls = [NSMutableArray array];
    }
    return self;
}

- (NSView*)controlForItem:(const FormItem&)item {
    const FormSpec& spec = *_spec;
    const NSRect frame = NSMakeRect(item.rect.x, item.rect.y, item.rect.w, item.rect.h);
    switch (item.kind) {
    case ItemKind::label: {
        NSTextField* label = [NSTextField labelWithString:ns(label_text(spec, item.question))];
        label.frame = frame;
        label.lineBreakMode = NSLineBreakByWordWrapping;
        label.maximumNumberOfLines = 0;
        label.preferredMaxLayoutWidth = frame.size.width;
        return label;
    }
    case ItemKind::edit: {
        NSTextField* field = [[NSTextField alloc] initWithFrame:frame];
        field.formatter = [[YuzuInteractionLimitFormatter alloc]
            initWithLimit:spec.kind == FormKind::input ? kMaxInputUnits : kMaxAnswerUnits];
        field.stringValue = ns(spec.kind == FormKind::input ? std::string_view{spec.default_value}
                                                            : std::string_view{});
        if (spec.kind == FormKind::survey) { // a text answer wraps: three lines, no Return in it
            field.usesSingleLineMode = NO;
            field.lineBreakMode = NSLineBreakByWordWrapping;
        }
        return field;
    }
    case ItemKind::check:
        return [self sized:[NSButton checkboxWithTitle:@"Yes" target:nil action:nil] to:frame];
    case ItemKind::combo: {
        NSPopUpButton* combo = [[NSPopUpButton alloc] initWithFrame:frame pullsDown:NO];
        // The menu, not addItemWithTitle:, which drops an earlier item of the same title.
        for (const auto& choice : spec.questions[static_cast<std::size_t>(item.question)].choices)
            [combo.menu addItemWithTitle:ns(choice) action:nil keyEquivalent:@""];
        [combo selectItemAtIndex:0];
        return combo;
    }
    case ItemKind::button: {
        NSButton* button = [NSButton buttonWithTitle:button_title(item.id)
                                              target:self
                                              action:@selector(press:)];
        button.tag = item.id;
        if (item.id == default_button_id(spec))
            button.keyEquivalent = @"\r";
        if (item.id == kIdCancel)
            button.keyEquivalent = @"\033";
        return [self sized:button to:frame];
    }
    }
    return nil;
}

- (NSView*)sized:(NSView*)view to:(NSRect)frame {
    view.frame = frame;
    return view;
}

- (BOOL)build {
    const FormSpec& spec = *_spec;
    const NSRect work = visible_frame();
    _layout = layout_form(spec, 96, measure_text, static_cast<int>(work.size.height));

    NSWindowStyleMask mask = NSWindowStyleMaskTitled | NSWindowStyleMaskNonactivatingPanel;
    if (form_is_closable(spec))
        mask |= NSWindowStyleMaskClosable;
    _panel = [[YuzuInteractionPanel alloc]
        initWithContentRect:NSMakeRect(0, 0, _layout.client_w, _layout.client_h)
                  styleMask:mask
                    backing:NSBackingStoreBuffered
                      defer:NO];
    if (_panel == nil)
        return NO;
    _panel.releasedWhenClosed = NO;
    _panel.floatingPanel = YES;
    _panel.level = NSFloatingWindowLevel;
    _panel.hidesOnDeactivate = NO; // the helper is never the active application
    _panel.worksWhenModal = YES;
    _panel.collectionBehavior =
        NSWindowCollectionBehaviorCanJoinAllSpaces | NSWindowCollectionBehaviorFullScreenAuxiliary;
    _panel.title = ns(spec.title);
    _panel.delegate = self;
    __weak YuzuInteractionForm* weak_self = self;
    _panel.onCancel = ^{
        contained([&] { [weak_self decline]; }, [&] {});
    };

    YuzuInteractionFlippedView* root =
        [[YuzuInteractionFlippedView alloc] initWithFrame:NSMakeRect(0, 0, _layout.client_w, _layout.client_h)];
    // The questions scroll when the form is taller than the work area; the buttons stay fixed below.
    const int document_w = _layout.client_w - (_layout.scrollable ? scale_dip(kScrollBarDip, 96) : 0);
    NSScrollView* scroll = [[NSScrollView alloc]
        initWithFrame:NSMakeRect(0, 0, _layout.client_w, _layout.viewport_height)];
    scroll.hasVerticalScroller = _layout.scrollable;
    scroll.drawsBackground = NO;
    scroll.borderType = NSNoBorder;
    YuzuInteractionFlippedView* document =
        [[YuzuInteractionFlippedView alloc] initWithFrame:NSMakeRect(0, 0, document_w, _layout.content_height)];
    scroll.documentView = document;
    [root addSubview:scroll];

    // In layout order: each label before its control, the order a screen reader reads; buttons last.
    for (const FormItem& item : _layout.items) {
        NSView* control = [self controlForItem:item];
        if (control == nil)
            return NO;
        [(item.kind == ItemKind::button ? root : document) addSubview:control];
        [_controls addObject:control];
    }
    _panel.contentView = root;
    _panel.autorecalculatesKeyViewLoop = YES;
    return YES;
}

/// Shown on screen without taking the keyboard.
- (void)show {
    [_panel center];
    [_panel orderFrontRegardless];
}

- (void)teardown {
    _panel.delegate = nil;   // floor-ok: OpenPanel's destructor is the only caller of -teardown
    [_panel orderOut:nil];   // floor-ok: OpenPanel's destructor is the only caller of -teardown
}

/// What the answer controls hold, as the rows the model cleans.
- (std::vector<std::string>)collect {
    [_panel makeFirstResponder:nil]; // commits a text field that is still being edited
    const FormSpec& spec = *_spec;
    const auto control_of = [&](int question) -> NSView* {
        for (std::size_t i = 0; i < _layout.items.size(); ++i)
            if (_layout.items[i].id == control_id(question))
                return _controls[i];
        return nil;
    };
    std::vector<std::string> answers;
    if (spec.kind == FormKind::input) {
        answers.push_back(clean_answer(
            cut_to_utf16_units(utf8(((NSTextField*)control_of(0)).stringValue), kMaxInputUnits),
            kMaxInputBytes));
        return answers;
    }
    for (std::size_t i = 0; i < spec.questions.size(); ++i) {
        NSView* control = control_of(static_cast<int>(i));
        switch (drawn_type(spec.questions[i])) {
        case QuestionType::text:
            answers.push_back(clean_answer(
                cut_to_utf16_units(utf8(((NSTextField*)control).stringValue), kMaxAnswerUnits),
                kMaxAnswerBytes));
            break;
        case QuestionType::yesno:
            answers.push_back(((NSButton*)control).state == NSControlStateValueOn ? "yes" : "no");
            break;
        case QuestionType::choice:
            answers.push_back(
                clean_answer(utf8(((NSPopUpButton*)control).titleOfSelectedItem), kMaxAnswerBytes));
            break;
        }
    }
    return answers;
}

/// A button: the first ending wins, as on every OS.
- (void)press:(id)sender {
    contained(
        [&] {
            FormAnswers a;
            a.end = FormEnd::submitted;
            switch (static_cast<int>(((NSControl*)sender).tag)) {
            case kIdOk:
                a.button = FormButton::ok;
                break;
            case kIdYes:
                a.button = FormButton::yes;
                break;
            case kIdNo:
                a.button = FormButton::no;
                break;
            case kIdCancel:
                [self decline];
                return;
            default:
                return;
            }
            if (_spec->kind != FormKind::message)
                a.answers = [self collect];
            (void)_run->settle(std::move(a));
        },
        [&] { (void)_run->settle(ended_as(FormEnd::unavailable)); });
}

/// Cancel, Esc and the close box: the user declines. A yes/no form has no way out but its buttons.
- (void)decline {
    contained(
        [&] {
            const FormSpec& spec = *_spec;
            if (!form_is_closable(spec))
                return;
            if (spec.kind == FormKind::message && spec.buttons == FormButtons::ok_cancel) {
                FormAnswers a;
                a.end = FormEnd::submitted;
                a.button = FormButton::cancel;
                (void)_run->settle(std::move(a));
            } else {
                (void)_run->settle(ended_as(FormEnd::dismissed));
            }
        },
        [&] { (void)_run->settle(ended_as(FormEnd::unavailable)); });
}

- (BOOL)windowShouldClose:(NSWindow*)sender {
    [self decline];
    return NO; // the close block takes the panel down once the run has ended
}

@end

// ── A notice ─────────────────────────────────────────────────────────────────

/// A transient panel in the corner of the screen: it takes no click and no key, and goes when its hold
/// ends.
@interface YuzuInteractionNotice : NSObject <YuzuInteractionOpen>
- (instancetype)initWithTitle:(NSString*)title message:(NSString*)message;
- (BOOL)show;
@end

@implementation YuzuInteractionNotice {
    NSPanel* _panel;
    NSString* _title;
    NSString* _message;
}

- (instancetype)initWithTitle:(NSString*)title message:(NSString*)message {
    if ((self = [super init])) {
        _title = title;
        _message = message;
    }
    return self;
}

- (BOOL)show {
    constexpr int kWidth = 340;
    constexpr int kPad = 12;
    constexpr int kGap = 4;
    constexpr int kEdge = 16;
    const int text_w = kWidth - 2 * kPad;
    NSFont* title_font = [NSFont boldSystemFontOfSize:NSFont.systemFontSize];
    NSFont* body_font = [NSFont systemFontOfSize:NSFont.systemFontSize];
    const auto height_of = [&](NSString* text, NSFont* font) {
        const NSRect box = [text boundingRectWithSize:NSMakeSize(text_w, CGFLOAT_MAX)
                                              options:NSStringDrawingUsesLineFragmentOrigin
                                           attributes:@{NSFontAttributeName : font}];
        return static_cast<int>(std::ceil(box.size.height));
    };
    const int title_h = height_of(_title, title_font);
    const int body_h = height_of(_message, body_font);
    const int height = 2 * kPad + title_h + kGap + body_h;

    const NSRect work = visible_frame();
    const NSRect frame = NSMakeRect(NSMaxX(work) - kWidth - kEdge, NSMaxY(work) - height - kEdge, kWidth, height);
    _panel = [[NSPanel alloc] initWithContentRect:frame
                                        styleMask:NSWindowStyleMaskBorderless | NSWindowStyleMaskNonactivatingPanel
                                          backing:NSBackingStoreBuffered
                                            defer:NO];
    if (_panel == nil)
        return NO;
    _panel.releasedWhenClosed = NO;
    _panel.floatingPanel = YES;
    _panel.level = NSStatusWindowLevel;
    _panel.hidesOnDeactivate = NO;
    _panel.ignoresMouseEvents = YES;
    _panel.opaque = NO;
    _panel.backgroundColor = NSColor.clearColor;
    _panel.hasShadow = YES;
    _panel.collectionBehavior =
        NSWindowCollectionBehaviorCanJoinAllSpaces | NSWindowCollectionBehaviorFullScreenAuxiliary;

    NSVisualEffectView* backdrop = [[NSVisualEffectView alloc] initWithFrame:NSMakeRect(0, 0, kWidth, height)];
    backdrop.material = NSVisualEffectMaterialPopover;
    backdrop.blendingMode = NSVisualEffectBlendingModeBehindWindow;
    backdrop.state = NSVisualEffectStateActive;
    backdrop.wantsLayer = YES;
    backdrop.layer.cornerRadius = 10;
    backdrop.layer.masksToBounds = YES;
    // Not flipped: the title sits at the top, so its origin is the larger y.
    NSTextField* title = [NSTextField labelWithString:_title];
    title.font = title_font;
    title.frame = NSMakeRect(kPad, kPad + body_h + kGap, text_w, title_h);
    NSTextField* body = [NSTextField labelWithString:_message];
    body.font = body_font;
    body.lineBreakMode = NSLineBreakByWordWrapping;
    body.maximumNumberOfLines = 0;
    body.preferredMaxLayoutWidth = text_w;
    body.frame = NSMakeRect(kPad, kPad, text_w, body_h);
    [backdrop addSubview:title];
    [backdrop addSubview:body];
    _panel.contentView = backdrop;
    [_panel orderFrontRegardless];
    return YES;
}

- (void)teardown {
    [_panel orderOut:nil]; // floor-ok: OpenPanel's destructor is the only caller of -teardown
}

@end

// ── The blocks ───────────────────────────────────────────────────────────────

namespace {

/// Main queue: make the form's panel, if the run is still open.
void create_form(const std::shared_ptr<FormRun>& run, const std::shared_ptr<const FormSpec>& spec) {
    if (!run->may_create())
        return; // the run ended before this block ran
    YuzuInteractionForm* form = [[YuzuInteractionForm alloc] initWithRun:run spec:spec];
    if (![form build]) {
        (void)run->settle(ended_as(FormEnd::unavailable));
        return;
    }
    remember(run.get(), form);
    [form show];
}

/// Main queue: make the notice's panel, if the run is still open, and say it was shown.
void create_notice(const std::shared_ptr<FormRun>& run, const std::shared_ptr<std::atomic<bool>>& shown,
                   NSString* title, NSString* message) {
    if (!run->may_create())
        return;
    YuzuInteractionNotice* notice = [[YuzuInteractionNotice alloc] initWithTitle:title message:message];
    if (![notice show]) {
        (void)run->settle(ended_as(FormEnd::unavailable));
        return;
    }
    remember(run.get(), notice);
    shown->store(true);
}

/// Main queue: take down what belongs to `run`, by destroying its owners. Safe to run twice and when
/// nothing was made.
void close_run(const std::shared_ptr<FormRun>& run) {
    std::erase_if(g_open, [&](const std::unique_ptr<OpenPanel>& open) { return open->belongs_to(run.get()); });
}

/// The end of one call, on every path out of it: the destructor queues the one teardown block for `run`
/// and waits for it a bounded time. The block owns the run, so one that runs after the wait has given up
/// still finds it. Built straight after the create block is queued, and before the CancelHook, so the hook
/// is cleared first and the panel goes second.
class PanelGuard {
public:
    explicit PanelGuard(std::shared_ptr<FormRun> run) : run_{std::move(run)} {}
    PanelGuard(const PanelGuard&) = delete;
    PanelGuard& operator=(const PanelGuard&) = delete;
    ~PanelGuard() {
        try {
            const std::shared_ptr<FormRun> run = run_;
            dispatch_async(dispatch_get_main_queue(), ^{
                contained(
                    [&] {
                        close_run(run);
                        run->mark_closed();
                    },
                    [&] { run->mark_closed(); });
            });
            (void)run->wait_closed(Clock::now() + kFormCloseBound);
        } catch (...) { // NOLINT(bugprone-empty-catch) -- the call is over: nothing more to do
        }
    }

private:
    std::shared_ptr<FormRun> run_;
};

/// The stream's cancel hook, armed in the constructor and cleared before the run's state goes. The hook
/// runs on another thread and may only settle the run.
class CancelHook {
public:
    CancelHook(YuzuStreamContext* stream, FormRun* run) : stream_{stream} {
        if (stream_ != nullptr)
            armed_ = yuzu_stream_on_cancel(stream_, &CancelHook::fire, run) == 0;
    }
    CancelHook(const CancelHook&) = delete;
    CancelHook& operator=(const CancelHook&) = delete;
    ~CancelHook() {
        if (armed_)
            yuzu_stream_on_cancel(stream_, nullptr, nullptr); // returns once no call is running
    }

private:
    static void fire(void* run) {
        try { // C ABI: nothing unwinds into the host
            (void)static_cast<FormRun*>(run)->settle(ended_as(FormEnd::cancelled));
        } catch (...) { // NOLINT(bugprone-empty-catch) -- nothing more to do on this thread
        }
    }

    YuzuStreamContext* stream_;
    bool armed_{false};
};

} // namespace

namespace yuzu::interaction {

FormAnswers show_form(const FormSpec& spec, const FormWait& wait) {
    try {
        const auto until = Clock::now() + wait.deadline;
        const auto run = std::make_shared<FormRun>();
        const auto owned = std::make_shared<const FormSpec>(spec);
        g_showed.store(true);
        dispatch_async(dispatch_get_main_queue(), ^{
            contained([&] { create_form(run, owned); },
                      [&] { (void)run->settle(ended_as(FormEnd::unavailable)); });
        });
        std::optional<FormAnswers> ended;
        {
            const PanelGuard panel{run};                   // built straight after the create block
            const CancelHook hook{wait.stream, run.get()}; // armed straight after it too
            ended = run->wait_settled(until);
            if (!ended)
                ended = run->settle(ended_as(FormEnd::timed_out)); // the one timed wait ran out
        } // the hook is cleared here, then the panel goes
        return *ended;
    } catch (...) {
        return {}; // unavailable
    }
}

bool show_notify(std::string_view title, std::string_view message, std::chrono::milliseconds hold) {
    try {
        const auto until = Clock::now() + hold;
        const auto run = std::make_shared<FormRun>();
        const auto shown = std::make_shared<std::atomic<bool>>(false);
        NSString* shown_title = ns(title);
        NSString* shown_message = ns(message);
        g_showed.store(true);
        dispatch_async(dispatch_get_main_queue(), ^{
            contained([&] { create_notice(run, shown, shown_title, shown_message); },
                      [&] { (void)run->settle(ended_as(FormEnd::unavailable)); });
        });
        {
            const PanelGuard panel{run};
            // The hold is the notice's whole life: only a panel that could not be made ends it sooner.
            if (!run->wait_settled(until))
                (void)run->settle(ended_as(FormEnd::timed_out));
        } // the notice goes here, after every earlier main-queue block has run
        return shown->load();
    } catch (...) {
        return false;
    }
}

void release_form_resources() noexcept {
    try {
        if (!g_showed.load())
            return; // nothing was ever shown here: no main queue to ask
        const auto done = std::make_shared<std::promise<void>>();
        std::future<void> finished = done->get_future();
        dispatch_async(dispatch_get_main_queue(), ^{
            contained(
                [&] {
                    @autoreleasepool {
                        g_open.clear(); // every owner goes, and with it its panel
                    }
                },
                [&] {});
            done->set_value();
        });
        (void)finished.wait_for(kFormCloseBound);
    } catch (...) { // NOLINT(bugprone-empty-catch) -- shutdown: nothing more to do
    }
}

} // namespace yuzu::interaction
