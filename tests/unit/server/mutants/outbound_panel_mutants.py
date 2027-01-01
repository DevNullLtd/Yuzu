#!/usr/bin/env python3
"""Mutation suite for the outbound connections panel (PR 2.7).

Covers the health builder (outbound_connection_health.cpp), the panel renderer
(outbound_panel_render.cpp) and the panel routes (outbound_panel_routes.cpp). Two kinds of mutant.

Core mutants are one text patch (or a few) applied to a COPY of the server sources in a fresh
temporary directory. The three sources under test and the three test files that cover them
(test_outbound_connection_health.cpp, test_outbound_panel_render.cpp,
test_outbound_panel_routes.cpp) are compiled with the compile commands of an existing meson build
directory, with the runner's own main, and linked against that build's libraries; only those objects
come from the copy. The run is limited to CASE_FILTER, so the whole server test binary is never
built or run. The real files are only ever read: their SHA-256 is checked before and after.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A core mutant is KILLED when the build succeeds, the run reports the baseline's case count and
    at least one case fails. A compile failure, a timeout, a crash, a different case count or a patch
    whose anchor is not found exactly once is an ERROR, never a kill. (A compile failure whose first
    error is a static assertion in a header is the one reported exception: "killed (compile)".)

Script mutants patch the text of static/yuzu-integrations-outbound.js in memory and are judged by
the panel's lexical gate (tests/test_outbound_panel_lexical.py): killed when the gate, clean on the
real tree, reports a finding on the patched text. That is a TEXT kill, not a behaviour kill: the
behaviour of the script is not run by this suite (no browser), and the text pins in
test_outbound_panel_routes.cpp are not judged here. The headline says which is which.

The routes test pins the script bundle linked into the build directory's server library, which is
the real script: the script mutants never reach the build.

Not a meson test: it builds one binary per core mutant plus the baseline, so it is run by hand, one
C++ build at a time, at nice 19:
  nice -n 19 python3 <this file> --build DIR --report FILE
Baseline only (no mutant):  nice -n 19 python3 <this file> --build DIR --only baseline-only
  (this name matches no mutant and is accepted as the baseline-only request)

usage: outbound_panel_mutants.py [--build DIR] [--only SUBSTR] [--jobs N] [--report FILE]
                                 [--dry-run] [--show]
  --build    a configured and built meson directory whose source tree is at the commit under test
             (it must hold the three new sources and tests in compile_commands.json)
  --only     run only the mutants whose name contains SUBSTR ("baseline-only" runs the baseline
             alone). No match exits 2 before building; a filtered run prints "PARTIAL RUN", never
             "ALL MUTANTS KILLED".
  --report   refused (exit 2) when it is one of the hashed inputs, this script, or under server/.
  --dry-run  apply every patch to the real text and check each anchor is found exactly once and
             changes the text; build nothing; also judges the script mutants (they need no build);
             exit 0 only when every anchor is fine and every script mutant is killed.
  --show     with --dry-run, print each patch as a unified diff.
Exit 0 only when the baseline passes and every selected mutant is killed.
"""
import argparse
import concurrent.futures
import difflib
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
SRC = "server/core/src"
JS_REL = "server/core/static/yuzu-integrations-outbound.js"
GATE_REL = "tests/test_outbound_panel_lexical.py"
SOURCES = tuple(f"{SRC}/{n}.cpp" for n in (
    "outbound_connection_health", "outbound_panel_render", "outbound_panel_routes"))
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(f"tests/unit/server/{n}.cpp" for n in (
    "test_outbound_connection_health", "test_outbound_panel_render", "test_outbound_panel_routes"))
# The three test files' own tags: the health cases, and the render, routes and script cases (the
# last three carry both [outbound] and [panel]; [panel] alone is also used by an unrelated file).
CASE_FILTER = "[outbound_health],[outbound][panel]"

HEALTH = "outbound_connection_health.cpp"
RENDER = "outbound_panel_render.cpp"
ROUTES = "outbound_panel_routes.cpp"

# ---- shared anchors: health ------------------------------------------------------------------
PAUSED = "    if (c.paused) {\n        return Health::Paused;\n    }\n"
OPEN = ("    if (c.circuit.known && c.circuit.state == CircuitState::Open) {\n"
        "        return Health::CircuitOpen;\n    }\n")
HALF = ("    if (c.circuit.known && c.circuit.state == CircuitState::HalfOpen) {\n"
        "        return Health::CircuitHalfOpen;\n    }\n")
HELD = (
    "    // A request whose check is open waits for the sender, not for an operator: it does not make the\n"
    "    // connection read as held. `checking` is a part of `needs_resolution`.\n"
    "    if (c.queue.needs_resolution - c.queue.checking > 0) {\n        return Health::NeedsResolution;\n"
    "    }\n")
UNKNOWN = "    if (!circuit_known) {\n        return Health::Unknown;\n    }\n"
OPENFLAG = "        if (circuit_known) {\n            h.circuit.known = true;\n"

# name, file, [(old, new), ...]
CORE_MUTANTS = [
    # ---- the health rule (paused, open, half-open, held, ok, unknown)
    ("h01-paused-ignored", HEALTH, [(PAUSED, "")]),
    ("h02-paused-after-open", HEALTH, [(PAUSED + OPEN, OPEN + PAUSED)]),
    ("h03-open-ignored", HEALTH, [(OPEN, "")]),
    ("h04-half-open-ignored", HEALTH, [(HALF, "")]),
    ("h05-held-before-half-open", HEALTH, [(HALF + HELD, HELD + HALF)]),
    ("h06-held-before-open", HEALTH, [(PAUSED + OPEN + HALF + HELD,
                                       PAUSED + HELD + OPEN + HALF)]),
    ("h07-held-after-unknown", HEALTH, [(HELD + UNKNOWN, UNKNOWN + HELD)]),
    ("h08-held-ignored", HEALTH, [(HELD, "")]),
    ("h09-unknown-reads-ok", HEALTH, [(UNKNOWN, "    if (!circuit_known) {\n        return Health::Ok;\n    }\n")]),
    ("h10-unknown-dropped", HEALTH, [(UNKNOWN, "")]),
    ("h11-circuit-known-always", HEALTH, [(OPENFLAG, "        {\n            h.circuit.known = true;\n")]),
    # ---- the figures
    ("h12-retry-in-not-copied", HEALTH, [
        ("                h.circuit.retry_in = found->second->retry_in;\n", "")]),
    ("h13-failures-not-copied", HEALTH, [
        ("                h.circuit.failures = found->second->failures;\n", "")]),
    ("h14-state-not-copied", HEALTH, [
        ("                h.circuit.state = found->second->state;\n", "")]),
    ("h15-count-dropped", HEALTH, [("        d.retry_wait += row.depth.retry_wait;\n", "")]),
    ("h16-count-double-counted", HEALTH, [
        ("d.pending += row.depth.pending;", "d.pending += 2 * row.depth.pending;")]),
    ("h17-counts-not-added-up", HEALTH, [
        ("d.pending += row.depth.pending;", "d.pending = row.depth.pending;")]),
    ("h18-origin-gains-path", HEALTH, [
        ('h.origin = "https://" + c.host_port();',
         'h.origin = "https://" + c.host_port() + c.spec.path_prefix;')]),
    ("h19-paused-flag-not-copied", HEALTH, [("h.paused = c.paused;", "h.paused = false;")]),
    ("h20-quota-group-not-copied", HEALTH, [
        ("        h.quota_group = c.spec.quota_group;\n", "")]),
    ("h21-json-unknown-reads-closed", HEALTH, [
        ('circuit = json{{"state", "unavailable"}};', 'circuit = json{{"state", "closed"}};')]),
    ("h22-json-total-off", HEALTH, [
        ('{"total", report.connections.size()}', '{"total", report.connections.size() + 1}')]),
    ("h23-json-queue-total-short", HEALTH, [
        ('{"total", queue_total(c.queue)}', '{"total", c.queue.pending}')]),
    ("h24-json-circuit-known-true", HEALTH, [
        ('{"circuit_known", report.circuit_known}', '{"circuit_known", true}')]),
    # ---- the renderer: a value printed raw (text node)
    ("r01-slug-raw", RENDER, [('text(c.slug) + "</b>', 'c.slug + "</b>')]),
    ("r02-origin-raw", RENDER, [("text(c.origin)", "c.origin")]),
    ("r03-quota-group-raw", RENDER, [(": text(c.quota_group))", ": c.quota_group)")]),
    ("r04-definition-id-raw", RENDER, [("text(r.definition_id)", "r.definition_id")]),
    ("r05-pack-raw", RENDER, [("text(r.pack)", "r.pack")]),
    ("r06-request-id-raw", RENDER, [("text(r.id) +", "r.id +")]),
    ("r07-reason-raw", RENDER, [
        ('out += "<span class=\\"mono\\">" + text(shown)', 'out += "<span class=\\"mono\\">" + std::string{shown}')]),
    ("r28-reason-not-neutral", RENDER, [
        ('out += "<span class=\\"mono\\">" + text(shown)', 'out += "<span class=\\"mono\\">" + text(*r.outcome_reason)')]),
    ("r08-held-slug-raw", RENDER, [("return text(it->second->slug);", "return it->second->slug;")]),
    # ---- the renderer: a value printed raw (attribute)
    ("r09-slug-attribute-raw", RENDER, [("attr(c.slug)", "c.slug")]),
    ("r10-id-attribute-raw", RENDER, [("attr(id)", "id")]),
    # ---- the renderer: what must stay out, and the cap
    ("r11-external-ref-printed", RENDER, [
        ("text(r.id) +", 'text(r.id) + text(r.external_ref.value_or(std::string{})) +')]),
    ("r12-submitter-printed", RENDER, [("text(r.id) +", "text(r.id) + text(r.submitter) +")]),
    ("r13-held-cap-off-by-one", RENDER, [("if (++shown > kHeldShown)", "if (++shown >= kHeldShown)")]),
    ("r14-more-note-at-the-cap", RENDER, [
        ("if (held->size() > kHeldShown)", "if (held->size() >= kHeldShown)")]),
    # ---- the renderer: states and buttons
    ("r15-not-known-reads-closed", RENDER, [("if (!c.circuit.known) {", "if (false) {")]),
    ("r16-paused-offers-pause", RENDER, [('c.paused ? action_button("resume"',
                                           '!c.paused ? action_button("resume"')]),
    ("r17-pause-action-renamed", RENDER, [('action_button("pause",', 'action_button("stop",')]),
    ("r18-resolve-action-renamed", RENDER, [
        ('action_button("resolve",', 'action_button("resolve_all",')]),
    ("r19-resume-action-renamed", RENDER, [('action_button("resume",', 'action_button("start",')]),
    ("r20-attempt-attribute-fixed", RENDER, [
        ('" data-attempt=\\"" + num(r.attempt_no)', '" data-attempt=\\"" + num(1)')]),
    ("r21-held-badge-always", RENDER, [
        ("if (held > 0)", "if (held >= 0)")]),
    ("r22-empty-list-note-dropped", RENDER, [
        ('out += "This is not an empty list.</div>";', 'out += "</div>";')]),
    ("r23-removed-connection-unnamed", RENDER, [("connection removed</span>", "unknown</span>")]),
    ("r24-wait-unit-wrong", RENDER, [('return num(mins) + " min";', 'return num(mins) + " h";')]),
    # ---- the renderer: markup that the page policy forbids
    ("r25-style-attribute", RENDER, [
        ('"<span class=\\"pill " + std::string{cls}',
         '"<span style=\\"x\\" class=\\"pill " + std::string{cls}')]),
    ("r26-inline-handler", RENDER, [
        ('type="button" data-ob-action="', 'type="button" onclick="go" data-ob-action="')]),
    ("r27-action-url-written", RENDER, [
        ('type="button" data-ob-action="',
         'type="button" hx-post="/api/x" data-ob-action="')]),
    # ---- the routes: the gate
    ("p01-admin-gate-skipped", ROUTES, [
        ("if (!d->admin_fn(req, res))", "if (false && !d->admin_fn(req, res))")]),
    ("p02-admin-denial-ignored", ROUTES, [
        ("if (!d->admin_fn(req, res))", "if (!d->admin_fn(req, res) && false)")]),
    ("p03-connection-read-skipped", ROUTES, [
        ('if (!d->perm_fn(req, res, "OutboundConnection", "Read"))',
         'if (false && !d->perm_fn(req, res, "OutboundConnection", "Read"))')]),
    ("p04-request-read-skipped", ROUTES, [
        ('if (!d->perm_fn(req, res, "OutboundRequestAll", "Read"))',
         'if (false && !d->perm_fn(req, res, "OutboundRequestAll", "Read"))')]),
    ("p05-request-gate-asks-write", ROUTES, [
        ('"OutboundRequestAll", "Read"', '"OutboundRequest", "Write"')]),
    ("p06-connection-gate-asks-request", ROUTES, [
        ('"OutboundConnection", "Read"', '"OutboundRequestAll", "Read"')]),
    ("p06b-request-gate-asks-own-requests", ROUTES, [
        ('"OutboundRequestAll", "Read"', '"OutboundRequest", "Read"')]),
    ("p07-securable-gates-before-admin", ROUTES, [
        ("if (!d->admin_fn(req, res))", "@@ADMIN@@"),
        ('if (!d->perm_fn(req, res, "OutboundConnection", "Read"))',
         "if (!d->admin_fn(req, res))"),
        ("@@ADMIN@@", 'if (!d->perm_fn(req, res, "OutboundConnection", "Read"))')]),
    ("p08-data-read-before-the-gate", ROUTES, [
        ("if (!d->admin_fn(req, res))",
         "const HealthResult early = d->health_fn();\n                 (void)early;\n"
         "                 if (!d->admin_fn(req, res))")]),
    # ---- the routes: the answer
    ("p09-no-store-removed", ROUTES, [('res.set_header("Cache-Control", "no-store");', "")]),
    ("p10-no-store-becomes-public", ROUTES, [
        ('res.set_header("Cache-Control", "no-store");',
         'res.set_header("Cache-Control", "public, max-age=60");')]),
    ("p11-script-cacheable", ROUTES, [
        ('"no-cache, no-store, must-revalidate"', '"public, max-age=3600"')]),
    ("p12-fragment-not-html", ROUTES, [('"text/html; charset=utf-8"', '"text/plain"')]),
    ("p13-held-read-without-the-extra-row", ROUTES, [
        ("d->held_fn(kHeldShown + 1)", "d->held_fn(kHeldShown)")]),
    ("p14-clock-not-read", ROUTES, [("d->now_fn()", "std::int64_t{0}")]),
    # ---- the routes: registration refuses a missing closure
    ("p15-registration-admin-not-required", ROUTES, [("!deps.admin_fn", "false")]),
    ("p16-registration-perm-not-required", ROUTES, [("!deps.perm_fn", "false")]),
    ("p17-registration-health-not-required", ROUTES, [("!deps.health_fn", "false")]),
    ("p18-registration-held-not-required", ROUTES, [("!deps.held_fn", "false")]),
    ("p19-registration-clock-not-required", ROUTES, [("!deps.now_fn", "false")]),
]

# Script mutants: (name, [(old, new)]) on the text of the page script, judged by the lexical gate.
BOX = "    box.textContent = text;\n"
HIDDEN = "    box.hidden = false;\n"
SCRIPT_MUTANTS = [
    ("j01-inner-html", [(BOX, "    box.innerHTML = text;\n")]),
    ("j02-outer-html", [(BOX, "    box.outerHTML = text;\n")]),
    ("j03-insert-adjacent-html", [(BOX, "    box.insertAdjacentHTML('beforeend', text);\n")]),
    ("j04-eval", [(HIDDEN, HIDDEN + "    eval(text);\n")]),
    ("j05-new-function", [(HIDDEN, HIDDEN + "    new Function(text)();\n")]),
    ("j06-document-write", [(HIDDEN, HIDDEN + "    document.write(text);\n")]),
    ("j07-blocking-confirm", [("D.confirm({", "window.confirm({")]),
    ("j08-blocking-alert", [(HIDDEN, HIDDEN + "    window.alert(text);\n")]),
    ("j09-own-network-call", [
        ("return D.request('POST', path).then(function (r) {",
         "return fetch(path, { method: 'POST' }).then(function (r) {")]),
    ("j10-delete-method", [
        ("D.request('POST', path, { json: resolveBody(v, attempt) })",
         "D.request('DELETE', path, { json: resolveBody(v, attempt) })")]),
    ("j11-other-api-prefix", [
        ("var REQUESTS = '/api/v1/outbound/requests/';",
         "var REQUESTS = '/api/v1/outbound/webhooks/';")]),
    ("j12-extra-url", [("  var inFlight = false;\n",
                        "  var inFlight = false;\n  var OTHER = '/api/v1/other/';\n")]),
    ("j13-external-url", [("  var inFlight = false;\n",
                           "  var inFlight = false;\n  var OTHER = 'https://example.invalid/x';\n")]),
    ("j14-hex-colour", [("  var inFlight = false;\n",
                         "  var inFlight = false;\n  var COLOUR = '#c0ffee';\n")]),
    ("j15-inline-handler-property", [(HIDDEN, HIDDEN + "    box.onclick = refresh;\n")]),
    ("j16-hx-on-attribute", [(HIDDEN, HIDDEN + "    box.setAttribute('hx-on:click', 'x');\n")]),
    ("j17-template-literal", [(HIDDEN, HIDDEN + "    var t = `${text}`;\n")]),
    ("j18-resume-route-dropped", [(" + (pausing ? '/pause' : '/resume')", " + '/pause'")]),
    ("j19-method-from-a-variable", [
        ("D.request('POST', path, { json: resolveBody(v, attempt) })",
         "D.request(method, path, { json: resolveBody(v, attempt) })")]),
]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def hashes():
    files = [REPO / SRC / n for n in sorted(os.listdir(REPO / SRC)) if n.startswith("outbound_")]
    files += [REPO / t for t in TESTS] + [REPO / JS_REL, REPO / GATE_REL]
    return {str(p): sha256(p) for p in files if p.is_file()}


def patched(text, patches, name):
    for old, new in patches:
        n = text.count(old)
        if n != 1:
            raise ValueError(f"{name}: anchor found {n} times: {old[:70]!r}")
        text = text.replace(old, new)
    return text


def load_gate():
    """The panel's lexical gate, imported from its file (never run as a test here)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("panel_gate", REPO / GATE_REL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def cell(s):
    return str(s).replace("|", "\\|")


def row(*cells):
    return "| " + " | ".join(cell(c) for c in cells) + " |"


# ---- the script mutants: judged by the gate --------------------------------------------------
def run_script_mutants(selected, show):
    """Returns (rows, ok). The gate must be clean on the real tree."""
    gate = load_gate()
    real = gate.sources()
    clean = gate.problems(real)
    if clean:
        print("ERROR: the lexical gate reports findings on the real tree:")
        print("\n".join(clean))
        return [row("(none)", "gate baseline", "**ERROR**", "; ".join(clean)[:300])], False
    rows, ok = [], True
    for name, patches in selected:
        try:
            text = patched(real[gate.JS], patches, name)
        except ValueError as e:
            ok = False
            rows.append(row(name, "**ERROR**", e))
            print(rows[-1], flush=True)
            continue
        if text == real[gate.JS]:
            ok = False
            rows.append(row(name, "**ERROR**", "the patch does not change the text"))
            print(rows[-1], flush=True)
            continue
        if show:
            diff = difflib.unified_diff(real[gate.JS].splitlines(), text.splitlines(),
                                        lineterm="", n=1)
            print("\n".join(diff))
            print()
        mutated = dict(real)
        mutated[gate.JS] = text
        found = gate.problems(mutated)
        if found:
            rows.append(row(name, "killed (gate, text)", found[0]))
        else:
            ok = False
            rows.append(row(name, "**SURVIVED**", "the gate reports nothing"))
        print(rows[-1], flush=True)
    return rows, ok


def dry_run(selected, script_selected, show):
    names = [m[0] for m in CORE_MUTANTS] + [m[0] for m in SCRIPT_MUTANTS]
    ok = len(names) == len(set(names))
    if not ok:
        print("ERROR: duplicate mutant names")
    for name, target, patches in selected:
        src = (REPO / SRC / target).read_text(encoding="utf-8")
        try:
            text = patched(src, patches, name)
        except ValueError as e:
            ok = False
            print(f"ERROR {e}")
            continue
        if text == src:
            ok = False
            print(f"ERROR {name}: the patch does not change the text")
            continue
        print(f"ok    {name} ({target}, {len(patches)} patch(es))")
        if show:
            diff = difflib.unified_diff(src.splitlines(), text.splitlines(), lineterm="", n=1)
            print("\n".join(diff))
            print()
    print(f"{len(selected)} core mutants, "
          f"{'all anchors found exactly once' if ok else 'NOT OK'}")
    _, sok = run_script_mutants(script_selected, show)
    print(f"{len(script_selected)} script mutants, "
          f"{'all killed by the gate (text kills)' if sok else 'NOT OK'}")
    return ok and sok


# ---- the build: compile commands of an existing meson directory, retargeted to a copy ----------
class CompileFailed(RuntimeError):
    def __init__(self, rel, stderr):
        super().__init__(f"compile of {rel} failed:\n{stderr[:3000]}")
        self.rel, self.stderr = rel, stderr


class Killed(Exception):
    """The mutant was caught by something other than a counted failing case."""


class Build:
    def __init__(self, build):
        self.dir = build.resolve()
        db = json.loads((self.dir / "compile_commands.json").read_text())
        root = None
        self.commands = {}
        for entry in db:
            path = Path(os.path.normpath(os.path.join(entry["directory"], entry["file"])))
            if path.name == "server.cpp" and path.parent.name == "src":
                root = path.parents[3]
        if root is None:
            raise RuntimeError("server.cpp is not in compile_commands.json")
        self.root = root
        for entry in db:
            path = Path(os.path.normpath(os.path.join(entry["directory"], entry["file"])))
            if path.is_relative_to(root):
                self.commands.setdefault(path.relative_to(root).as_posix(), entry)
        for rel in SOURCES + TESTS:
            if rel not in self.commands:
                raise RuntimeError(f"{rel} is not in compile_commands.json: configure and build "
                                   "the directory at the commit under test first")
        lines = (self.dir / "build.ninja").read_text().split("\n")
        start = next(i for i, ln in enumerate(lines) if ln.startswith("build tests/yuzu_server_tests:"))
        args = next(ln for ln in lines[start + 1:] if ln.lstrip().startswith("LINK_ARGS"))
        self.link_args = shlex.split(args.split("=", 1)[1])

    def compile(self, rel, tree, out):
        entry = self.commands[rel]
        args = shlex.split(entry["command"])
        if Path(args[0]).name == "ccache":
            args = args[1:]
        cmd, skip = [], False
        for a in args:
            if skip:
                skip = False
            elif a in ("-o", "-MF", "-MQ", "-MT"):
                skip = True
            elif a in ("-c", "-MD", "-MMD", entry["file"]):
                continue
            else:
                # include paths of the copied directories point at the copy
                for d in (SRC, "tests/unit"):
                    a = re.sub(rf"^(-I|-iquote|-isystem)?(\.\./)+{d}(?=$|/)",
                               lambda m: (m.group(1) or "") + str(tree / d), a)
                cmd.append(a)
        cmd += ["-g0", "-c", str(tree / rel), "-o", str(out)]
        done = subprocess.run(cmd, cwd=entry["directory"], capture_output=True, text=True,
                              timeout=1800)
        if done.returncode != 0:
            raise CompileFailed(rel, done.stderr)

    def link(self, objects, out):
        cmd = ["c++", "-o", str(out), *map(str, objects), *self.link_args]
        done = subprocess.run(cmd, cwd=self.dir, capture_output=True, text=True, timeout=1800)
        if done.returncode != 0:
            raise RuntimeError(f"link failed:\n{done.stderr[:3000]}")


def build_and_run(build, args, work, name, target, patches, cache):
    """(case count, failed count, skipped count) of the patched copy; raises otherwise. `cache`
    holds the baseline objects, reused for every unit the patch cannot reach."""
    tree = work / name
    shutil.copytree(REPO / SRC, tree / SRC)
    shutil.copytree(REPO / "tests/unit", tree / "tests/unit",
                    ignore=shutil.ignore_patterns("*.cpp"))
    for rel in TESTS:
        shutil.copy(REPO / rel, tree / rel)
    if target:
        path = tree / SRC / target
        path.write_text(patched(path.read_text(encoding="utf-8"), patches, name), encoding="utf-8")
    objects, todo = [], []
    for rel in SOURCES + TESTS:
        reuse = rel in cache and (target is None or (rel.startswith(SRC) and
                                                     Path(rel).name != target))
        out = cache[rel] if reuse else tree / (Path(rel).stem + ".o")
        objects.append(out)
        if not reuse:
            todo.append((rel, out))
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for f in [pool.submit(build.compile, rel, tree, out) for rel, out in todo]:
            try:
                f.result()
            except CompileFailed as e:
                text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", e.stderr)
                hit = re.search(r"([\w.-]+\.hpp):\d+:\d+: error: static assertion failed", text)
                if target and e.rel in TESTS and hit:
                    raise Killed(f"compile: static_assert in {hit.group(1)}") from e
                raise
    if target is None:
        cache.update(dict(zip(SOURCES + TESTS, objects)))
    exe = tree / "t"
    build.link(objects, exe)
    run = subprocess.run([str(exe), CASE_FILTER], capture_output=True, text=True, timeout=900)
    out = run.stdout + run.stderr
    ok = re.search(r"^All tests passed \(\d+ assertions? in (\d+) test cases?\)", out, re.M)
    if ok and run.returncode == 0:
        return int(ok.group(1)), 0, 0
    bad = re.search(r"^test cases:\s+(\d+) \|.*$", out, re.M)
    if bad and run.returncode >= 0:
        line = bad.group(0)
        failed = re.search(r"(\d+) failed", line)
        skipped = re.search(r"(\d+) skipped", line)
        return (int(bad.group(1)), int(failed.group(1)) if failed else 0,
                int(skipped.group(1)) if skipped else 0)
    if target and run.returncode < 0 and re.search(r"^.*FAILED:", out, re.M):
        raise Killed("run, aborted after a failed assertion")
    raise RuntimeError(f"{name}: no usable test summary (rc {run.returncode}):\n{out[-2000:]}")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build", type=Path)
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--report")
    ap.add_argument("--dry-run", action="store_true", help="check the anchors; build nothing")
    ap.add_argument("--show", action="store_true", help="with --dry-run, print each patch")
    args = ap.parse_args()

    baseline_only = args.only == "baseline-only"
    selected = [m for m in CORE_MUTANTS if not baseline_only and args.only in m[0]]
    script_sel = [m for m in SCRIPT_MUTANTS if not baseline_only and args.only in m[0]]
    if not baseline_only and not selected and not script_sel:
        print(f"error: --only {args.only!r} matches no mutant", file=sys.stderr)
        return 2
    if args.dry_run:
        return 0 if dry_run(selected, script_sel, args.show) else 1
    if args.build is None:
        print("error: --build DIR is required (or --dry-run)", file=sys.stderr)
        return 2
    if args.report:
        rp = Path(args.report).resolve()
        ins = [Path(p).resolve() for p in hashes()] + [Path(__file__).resolve()]
        if rp in ins or (REPO / "server").resolve() in rp.parents:
            print(f"error: --report {args.report} is one of the inputs or under server/",
                  file=sys.stderr)
            return 2
    before = hashes()
    commit = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True,
                            text=True).stdout.strip()
    dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain", "--untracked-files=no"],
                           capture_output=True, text=True).stdout.strip()
    lines = [f"commit {commit}" + (" (tree NOT clean)" if dirty else " (clean tree)"),
             "", "| Mutant | Result | Killing cases / note |", "|---|---|---|"]

    def note(line):
        print(line, flush=True)
        lines.append(line)

    build = Build(args.build)
    ok = True
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="yuzu_test_panel_mut_") as td:
        work, cache = Path(td), {}
        cases, failed, skipped = build_and_run(build, args, work, "baseline", None, [], cache)
        base_ok = failed == 0 and skipped == 0 and cases >= 1
        note(row("(none)", "baseline " + ("passes" if base_ok else "**FAILS**"),
                 f"{cases} test cases, {failed} failed, {skipped} skipped, "
                 f"{time.monotonic() - t0:.0f} s"))
        ok = base_ok
        for name, target, patches in (selected if base_ok else []):
            t1 = time.monotonic()
            try:
                n, nf, ns = build_and_run(build, args, work, name, target, patches, cache)
            except Killed as e:
                note(row(name, "killed (compile or abort)", e))
                continue
            except (ValueError, RuntimeError, subprocess.TimeoutExpired) as e:
                ok = False
                note(row(name, "**ERROR**", str(e)[:300]))
                continue
            if n != cases:
                ok = False
                note(row(name, "**ERROR**", f"ran {n} test cases, the baseline ran {cases}"))
            elif nf > 0:
                note(row(name, "killed (run)", f"{nf} case(s) failed, {time.monotonic() - t1:.0f} s"))
            else:
                ok = False
                note(row(name, "**SURVIVED**", "all cases pass"))
            shutil.rmtree(work / name, ignore_errors=True)
        srows = []
        if base_ok and script_sel:
            srows, sok = run_script_mutants(script_sel, False)
            lines += srows
            ok = ok and sok
    after = hashes()
    if after != before:
        print("FATAL: a real file changed during the run", file=sys.stderr)
        return 2
    partial = len(selected) < len(CORE_MUTANTS) or len(script_sel) < len(SCRIPT_MUTANTS)
    if not base_ok:
        headline = "**NOT OK**: the baseline did not pass; no mutant was run"
    elif partial:
        headline = (f"PARTIAL RUN (--only {args.only}): {len(selected)} of {len(CORE_MUTANTS)} core "
                    f"and {len(script_sel)} of {len(SCRIPT_MUTANTS)} script mutants run, "
                    + ("all killed" if ok else "**NOT OK**") + "; not a full result")
    else:
        headline = (f"ALL MUTANTS KILLED ({len(selected)} core, baseline passes {cases} test "
                    f"cases; {len(script_sel)} script)" if ok else "**NOT OK**")
    summary = (f"core mutants: {len(selected)} judged by building and running the cases tagged "
               f"{CASE_FILTER}; script mutants: {len(script_sel)} judged by the lexical gate on "
               "the patched script text (a text kill, not a behaviour kill)")
    txt = "\n".join(lines) + "\n\n" + headline + "\n" + summary + "\n"
    print("\n" + headline + "\n" + summary)
    if args.report:
        Path(args.report).write_text(
            f"# panel mutation run {time.strftime('%Y-%m-%dT%H:%M:%S')}\n\n" + txt,
            encoding="utf-8")
    return 0 if ok else 1


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main())
