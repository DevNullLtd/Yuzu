#pragma once

/**
 * guardian_emit_decider.hpp - the shared per-rule compliant-edge + drift-debounce
 * decision tail for the Guardian spark consumer (ADR-0021 Stage 2 rung 2 slice 2b).
 *
 * Every guard's emit path ends the same way: decide whether an observation is a
 * compliant edge (emit guard.compliant once), steady compliant (silent), or a
 * drift (emit now, or fold into a debounce-collapsed count). The legacy guards
 * each carry their own copy of that tail (guard_file `report`/`report_compliant`,
 * guard_registry's inline emit lambda, service_classify_edge, systemd_decide_emit).
 * The spark consumer evaluates all three types through ONE handler, so it shares
 * ONE decision tail here instead of three copies. The legacy IGuard classes keep
 * theirs (the --spark-disable path); this is the spark tail only.
 *
 * Generalized from the proven systemd_decide_emit commit rule (guard_systemd.hpp)
 * over a plain compliant-bool, so it is type-agnostic: File / Registry / Service
 * consumer evals compute `compliant` their own way, then feed it here.
 *
 * PURE and clock-injected (pass `now`), so it is fully unit-tested off-platform.
 * Header-only inline: no state crosses a DLL boundary, and the state struct lives
 * per-rule inside the consumer.
 *
 * Dedup note: unlike systemd_decide_emit this carries NO last-terminal-state
 * NoChange dedup. It is not needed at the consumer - the Service mechanism already
 * emits one event per terminal edge, and File/Registry re-read on each change with
 * the debounce window folding rapid repeats - so a plain compliant-bool suffices.
 * The window folds repeated drifts only: a drift after the server was told "compliant"
 * (a reported compliant edge, or a successful fix write: see mark_told_compliant) is
 * never folded (that clears the window anchor). That is a deliberate divergence from
 * the legacy guards and systemd_decide_emit, none of which clear their window on a
 * compliant edge.
 */

#include <chrono>
#include <cstdint>
#include <optional>

namespace yuzu::agent {

/// What decide_emit decided for one observation.
enum class EmitKind {
    Silent,        ///< steady compliant, OR a debounce-suppressed drift (folded into the count)
    CompliantEdge, ///< transition INTO compliant - emit guard.compliant ONCE
    Drift,         ///< emit drift.detected now; collapsed_count carries the folded suppressed count
};

struct EmitResult {
    EmitKind kind{EmitKind::Silent};
    std::uint64_t collapsed_count{0}; ///< meaningful only when kind == Drift
};

/// Mutable per-rule dedup + debounce state. One instance lives per rule_id in the
/// consumer. `last_compliant == nullopt` means the rule has never been evaluated
/// (so the first compliant observation is an edge). `last_emit`/`suppressed`
/// implement the H3/#1209 collapse-with-count debounce.
struct EmitDeciderState {
    std::optional<bool> last_compliant;
    std::optional<std::chrono::steady_clock::time_point> last_emit;
    std::uint64_t suppressed{0};
};

/// The server has been (or is about to be) told "compliant" for this rule: the next drift
/// is news, so a window opened by an earlier drift must not fold it (Ruling 108, #9907
/// item 1, #10543). Clears the anchor only; `suppressed` stays so the next reported drift
/// still carries the count folded before. The ONE home for that pair: the compliant edge
/// below and the three successful-fix-write sites in GuardianSparkRuntime (`mark_fixed`,
/// the `report_fix` success branch, the commit's `mine->fixed` branch) all call it, so
/// they cannot drift apart. A FAILED write does not call it (persistent drift under a
/// failing fix is the flood the window exists for).
inline void mark_told_compliant(EmitDeciderState& state) {
    state.last_compliant = true;
    state.last_emit.reset();
}

/// Decide what to emit for one observation of `compliant`, mutating `state`.
///
/// - `emit_compliant_edge` true: a transition into compliant yields CompliantEdge
///   (File / Registry / Windows-Service behaviour). false: compliant is always
///   Silent (legacy systemd parity - it never emitted guard.compliant).
/// - Drift debounce: within `debounce_ms` of the last drift EMIT, fold into
///   `suppressed` and stay Silent; otherwise emit Drift carrying the folded count.
///   The first drift (no prior emit) always emits.
///
/// Commit rule (from systemd_decide_emit, load-bearing): `last_compliant` commits on
/// every evaluation; `last_emit` moves only on an actual Drift emit, never on a suppressed
/// drift, so the window is measured from the emit and a unit that flaps back into the same
/// drift resurfaces (with its collapsed_count) instead of being lost. `suppressed` counts
/// folded drifts and zeroes on a Drift emit. Where Spark differs from systemd_decide_emit
/// (Ruling 108): returning CompliantEdge clears `last_emit` (never `suppressed`), so the
/// first drift after a reported compliant edge always emits; a successful fix write does
/// the same through mark_told_compliant.
[[nodiscard]] inline EmitResult decide_emit(bool compliant, EmitDeciderState& state,
                                            std::uint64_t debounce_ms,
                                            std::chrono::steady_clock::time_point now,
                                            bool emit_compliant_edge = true) {
    if (compliant) {
        const bool edge = (state.last_compliant != true);
        if (edge && emit_compliant_edge) {
            // Tied to the RETURNED edge: with emit_compliant_edge=false nothing was
            // reported, so nothing resets the anchor.
            mark_told_compliant(state);
            return {EmitKind::CompliantEdge, 0};
        }
        state.last_compliant = true;
        return {EmitKind::Silent, 0};
    }
    state.last_compliant = false;
    if (state.last_emit && (now - *state.last_emit) < std::chrono::milliseconds(debounce_ms)) {
        ++state.suppressed; // fold; do NOT move last_emit (so the drift can resurface)
        return {EmitKind::Silent, 0};
    }
    const std::uint64_t collapsed = state.suppressed;
    state.suppressed = 0;
    state.last_emit = now;
    return {EmitKind::Drift, collapsed};
}

} // namespace yuzu::agent
