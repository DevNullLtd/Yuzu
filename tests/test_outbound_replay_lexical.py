#!/usr/bin/env python3
"""PR 2.4 lexical gate: the preview of a request's next send opens no credential and sends nothing,
the store's replay moves only a `dead` request that still holds its payload and never touches the
ordering position, the replay route needs a fresh MFA proof, the credential header of a preview
never carries a value, and the replay audit action has one spelling.

What it reads: server/core/src/outbound_replay_preview.{hpp,cpp}, outbound_request_store.cpp (the
body of `replay_dead`), step_up_policy.hpp (the table of mutating routes), outbound_resolution_
service.{hpp,cpp}, outbound_resolution_routes.cpp, and every other server/core/src/outbound_*.{hpp,
cpp} (check 5). Comments are dropped and string literals are kept: every check below runs on
tokens, so a comment satisfies nothing and trips nothing. A source scan: it says nothing about what
runs; the behavioural proof is test_outbound_replay_preview.cpp, the replay cases of
test_outbound_resolution_service.cpp and test_outbound_request_store_resolution.cpp, and the
mutation suite tests/unit/server/mutants/outbound_replay_mutants.py.

  1. outbound_replay_preview.{hpp,cpp} include no transport, credential-injection or store header
     (`outbound_transport.hpp`, `outbound_credential_injection.hpp`, any `*_store.hpp`), and name
     no `open_credential` or `inject_credential` and call no `send(`. `outbound_prepare.hpp` is
     allowed: it turns a rendered request into a prepared one and opens nothing.
  2. The one UPDATE of `OutboundRequestStore::replay_dead` carries `state = 'dead'`,
     `payload_dropped_at IS NULL` and the guard on `attempt_no = $2::integer`, raises the
     generation (`generation = generation + 1`) and never assigns `ordering_seq` or
     `ordering_key`: a replayed request keeps its place in the order of its key.
  3. The replay route has a `StepUpClass::kRequired` row in `kStepUpPolicy`, with the label the
     handler passes (`POST /api/v1/outbound/requests/{id}/replay`).
  4. The credential header of a preview carries the fixed text `[credential]`: the constant
     `kCredentialPlaceholder` in outbound_replay_preview.cpp is that text, the one
     `PreviewHeader{...}` built with `true` (the credential flag) takes its value from that
     constant and no other does, and `preview_view` in outbound_resolution_routes.cpp forces the
     text for a header marked `credential`, whatever the preview held.
  5. The audit action of a replay is `"outbound.request.replay"`: `kReplayAuditAction` in
     outbound_resolution_service.hpp, used by outbound_resolution_service.cpp, and every string
     literal of an outbound_* source that starts with that text is exactly that text.

Each check has a planted-bad case in the self-test, which mutates synthetic in-memory copies of the
real files only; the real-tree test runs the live checks over the tree this file sits in.
"""
import importlib.util
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = "server/core/src/"
PREVIEW_HPP = SRC + "outbound_replay_preview.hpp"
PREVIEW_CPP = SRC + "outbound_replay_preview.cpp"
STORE_CPP = SRC + "outbound_request_store.cpp"
STEP_UP_HPP = SRC + "step_up_policy.hpp"
SERVICE_HPP = SRC + "outbound_resolution_service.hpp"
SERVICE_CPP = SRC + "outbound_resolution_service.cpp"
ROUTES_CPP = SRC + "outbound_resolution_routes.cpp"
RETENTION_GATE = "tests/test_outbound_retention_lexical.py"

REPLAY_FN = "OutboundRequestStore::replay_dead"
FORBIDDEN_HEADERS = {"outbound_transport.hpp", "outbound_credential_injection.hpp"}
FORBIDDEN_NAMES = {"open_credential", "inject_credential"}
ROUTE_LABEL = "POST /api/v1/outbound/requests/{id}/replay"
ROUTE_PATH_END = "/replay"
ROUTE_PATH_START = "/api/v1/outbound/requests/"
PLACEHOLDER_CONST = "kCredentialPlaceholder"
PLACEHOLDER_TEXT = "[credential]"
AUDIT_CONST = "kReplayAuditAction"
AUDIT_TEXT = "outbound.request.replay"


def _load_retention_gate(root=ROOT):
    spec = importlib.util.spec_from_file_location("outbound_retention_gate_for_replay",
                                                  pathlib.Path(root) / RETENTION_GATE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


G = _load_retention_gate()
tokenize, base, match_close, enclosing_open, str_groups, const_defs, Values = (
    G.tokenize, G.base, G.match_close, G.enclosing_open, G.str_groups, G.const_defs, G.Values)


def nospace(s):
    return re.sub(r"\s+", "", s)


def method_body(toks, qualified):
    """(open, close) token indices of the brace body of the definition of `qualified`
    (`Class::name`, spelled whole), or None. A call is not a definition: it has no class name."""
    for i, t in enumerate(toks):
        if t.kind == "id" and t.text == qualified and i + 1 < len(toks) and toks[i + 1].text == "(":
            j = match_close(toks, i + 1) + 1
            while j < len(toks) and toks[j].text not in ("{", ";"):
                j += 1
            if j < len(toks) and toks[j].text == "{":
                return j, match_close(toks, j)
    return None


def is_scanned(rel):
    name = rel.rsplit("/", 1)[-1]
    return rel.startswith(SRC) and name.startswith("outbound_") and name.endswith((".hpp", ".cpp"))


# --- check 1: the preview opens no credential and sends nothing -----------------------------------
def includes_of(toks):
    """The quoted names of the `#include "..."` lines of a file."""
    return [toks[i + 2].text for i in range(len(toks) - 2)
            if toks[i].text == "#" and toks[i + 1].text == "include" and toks[i + 2].kind == "str"]


def check1(files):
    probs = []
    for rel in (PREVIEW_HPP, PREVIEW_CPP):
        toks = tokenize(files[rel])
        for name in includes_of(toks):
            if name in FORBIDDEN_HEADERS or name.endswith("_store.hpp"):
                probs.append(f"{rel}: includes {name}: the preview opens no credential, makes no "
                             "send and reads no store")
        for i, t in enumerate(toks):
            if t.kind != "id":
                continue
            b = base(t.text)
            if b in FORBIDDEN_NAMES:
                probs.append(f"{rel}: names {b}: the preview never opens or injects a credential")
            elif b == "send" and i + 1 < len(toks) and toks[i + 1].text == "(":
                probs.append(f"{rel}: calls send(): the preview sends nothing")
    return probs


# --- check 2: the replay UPDATE ------------------------------------------------------------------
def check2(files):
    toks = tokenize(files[STORE_CPP])
    body = method_body(toks, REPLAY_FN)
    if body is None:
        return [f"{STORE_CPP}: no {REPLAY_FN}() definition"]
    updates = [text for _, text in str_groups(toks[body[0]:body[1]])
               if re.search(r"\bUPDATE\s+outbound_request_store\.request\b", text)]
    if len(updates) != 1:
        return [f"{STORE_CPP}: {REPLAY_FN}() holds {len(updates)} UPDATE statement(s) of the "
                "request table; the replay is exactly one guarded UPDATE"]
    sql = nospace(updates[0])
    probs = []
    for needle, what in (("state='dead'", "the state guard `state = 'dead'`"),
                         ("payload_dropped_atISNULL", "the payload guard `payload_dropped_at IS NULL`"),
                         ("attempt_no=$2::integer", "the attempt guard `attempt_no = $2::integer`"),
                         ("generation=generation+1", "the new generation `generation = generation + 1`")):
        if needle not in sql:
            probs.append(f"{STORE_CPP}: the UPDATE of {REPLAY_FN}() does not carry {what}")
    if re.search(r"\bordering_(seq|key)=", sql):
        probs.append(f"{STORE_CPP}: the UPDATE of {REPLAY_FN}() assigns ordering_seq or "
                     "ordering_key: a replayed request keeps its place in the order of its key")
    return probs


# --- check 3: the replay route has a step-up row --------------------------------------------------
def check3(files):
    toks = tokenize(files[STEP_UP_HPP])
    rows = []
    for i, t in enumerate(toks):
        if (t.kind == "str" and t.text.startswith(ROUTE_PATH_START)
                and t.text.endswith(ROUTE_PATH_END)):
            open_ = enclosing_open(toks, i)
            if open_ is not None:
                rows.append(toks[open_ + 1:match_close(toks, open_)])
    if len(rows) != 1:
        return [f"{STEP_UP_HPP}: {len(rows)} row(s) for the replay route "
                f"({ROUTE_PATH_START}.../replay); there must be exactly one"]
    row = rows[0]
    probs = []
    if not row or row[0].kind != "str" or row[0].text != "POST":
        probs.append(f"{STEP_UP_HPP}: the replay row is not a POST row")
    if not any(t.kind == "id" and t.text == "StepUpClass::kRequired" for t in row):
        probs.append(f"{STEP_UP_HPP}: the replay row is not StepUpClass::kRequired: a replay needs "
                     "a fresh MFA proof")
    if not any(t.kind == "str" and t.text == ROUTE_LABEL for t in row):
        probs.append(f"{STEP_UP_HPP}: the replay row does not carry the label {ROUTE_LABEL!r} "
                     "that the handler passes")
    routes = tokenize(files[ROUTES_CPP])
    if not any(t.kind == "str" and t.text == ROUTE_LABEL for t in routes):
        probs.append(f"{ROUTES_CPP}: the replay handler does not pass the label {ROUTE_LABEL!r} "
                     "to the step-up gate")
    return probs


# --- check 4: the credential header carries the fixed text ---------------------------------------
def check4(files):
    probs = []
    toks = tokenize(files[PREVIEW_CPP])
    defs, types = const_defs(toks)
    text = Values(defs, types).string_of(defs.get(PLACEHOLDER_CONST, []))
    if text is None:
        probs.append(f"{PREVIEW_CPP}: no {PLACEHOLDER_CONST} string constant")
    elif text != PLACEHOLDER_TEXT:
        probs.append(f"{PREVIEW_CPP}: {PLACEHOLDER_CONST} is not the fixed text "
                     f"{PLACEHOLDER_TEXT!r}")
    flagged = 0
    for i, t in enumerate(toks):
        if t.kind != "id" or base(t.text) != "PreviewHeader":
            continue
        if i + 1 >= len(toks) or toks[i + 1].text != "{":
            continue
        close = match_close(toks, i + 1)
        args = toks[i + 2:close]
        is_flagged = bool(args) and args[-1].text == "true"
        uses_placeholder = any(a.kind == "id" and base(a.text) == PLACEHOLDER_CONST for a in args)
        if is_flagged:
            flagged += 1
        if is_flagged != uses_placeholder:
            probs.append(f"{PREVIEW_CPP}: a PreviewHeader built with the credential flag must take "
                         f"its value from {PLACEHOLDER_CONST}, and no other header may")
    if flagged != 1:
        probs.append(f"{PREVIEW_CPP}: {flagged} PreviewHeader(s) built with the credential flag; "
                     "there is exactly one")
    routes = tokenize(files[ROUTES_CPP])
    fn = None
    for i, t in enumerate(routes):
        if t.kind == "id" and t.text == "preview_view" and i + 1 < len(routes) \
                and routes[i + 1].text == "(":
            j = match_close(routes, i + 1) + 1
            if j < len(routes) and routes[j].text == "{":
                fn = (j, match_close(routes, j))
                break
    if fn is None:
        probs.append(f"{ROUTES_CPP}: no preview_view() definition")
    else:
        inner = routes[fn[0]:fn[1]]
        forced = any(t.kind == "str" and t.text == PLACEHOLDER_TEXT for t in inner)
        conditional = any(t.kind == "id" and base(t.text) == "credential" for t in inner)
        if not (forced and conditional):
            probs.append(f"{ROUTES_CPP}: preview_view() does not force the text "
                         f"{PLACEHOLDER_TEXT!r} for a header marked credential")
    return probs


# --- check 5: one spelling of the replay audit action --------------------------------------------
def check5(files):
    probs = []
    defs, types = const_defs(tokenize(files[SERVICE_HPP]))
    text = Values(defs, types).string_of(defs.get(AUDIT_CONST, []))
    if text is None:
        probs.append(f"{SERVICE_HPP}: no {AUDIT_CONST} string constant")
    elif text != AUDIT_TEXT:
        probs.append(f"{SERVICE_HPP}: {AUDIT_CONST} is not {AUDIT_TEXT!r}")
    if not any(t.kind == "id" and base(t.text) == AUDIT_CONST
               for t in tokenize(files[SERVICE_CPP])):
        probs.append(f"{SERVICE_CPP}: does not use {AUDIT_CONST}")
    for rel in sorted(files):
        if not is_scanned(rel):
            continue
        for t in tokenize(files[rel]):
            if t.kind == "str" and t.text.startswith(AUDIT_TEXT) and t.text != AUDIT_TEXT:
                probs.append(f"{rel}: a string literal {t.text!r} starts with the replay audit "
                             f"action {AUDIT_TEXT!r} and is not exactly it")
    return probs


def problems(files):
    out = []
    for check in (check1, check2, check3, check4, check5):
        out += check(files)
    return out


def read_real(root=ROOT):
    root = pathlib.Path(root)
    rels = sorted(str(p.relative_to(root)) for p in (root / SRC).glob("*")
                  if is_scanned(str(p.relative_to(root))))
    for rel in (PREVIEW_HPP, PREVIEW_CPP, STORE_CPP, STEP_UP_HPP, SERVICE_HPP, SERVICE_CPP,
                ROUTES_CPP):
        if rel not in rels:
            rels.append(rel)
    return {rel: (root / rel).read_text(encoding="utf-8", errors="replace") for rel in rels}


class RealTree(unittest.TestCase):
    def test_the_tree_passes(self):
        probs = problems(read_real())
        self.assertEqual(probs, [], "\n".join(probs))

    def test_the_files_the_gate_reads_exist(self):
        for rel in (PREVIEW_HPP, PREVIEW_CPP, STORE_CPP, STEP_UP_HPP, SERVICE_HPP, SERVICE_CPP,
                    ROUTES_CPP, RETENTION_GATE):
            self.assertTrue((ROOT / rel).is_file(), f"{rel} is missing")

    def test_the_gate_reads_real_things(self):
        files = read_real()
        # Check 1 sees the preview's includes, so an empty list would be a blind gate.
        self.assertIn("outbound_prepare.hpp", includes_of(tokenize(files[PREVIEW_CPP])))
        self.assertIsNotNone(method_body(tokenize(files[STORE_CPP]), REPLAY_FN))
        toks = tokenize(files[PREVIEW_CPP])
        flagged = [i for i, t in enumerate(toks) if t.kind == "id" and t.text == "PreviewHeader"]
        self.assertGreaterEqual(len(flagged), 2)


def replace_once(text, old, new):
    assert text.count(old) == 1, f"{old!r} found {text.count(old)} times"
    return text.replace(old, new)


def replace_after(text, anchor, old, new):
    """`text` with the first `old` after the first `anchor` replaced by `new`."""
    at = text.index(anchor)
    pos = text.index(old, at)
    return text[:pos] + new + text[pos + len(old):]


class SelfTest(unittest.TestCase):
    """Each planted fault in a copy of the real text must be flagged, or the gate is decorative."""

    @classmethod
    def setUpClass(cls):
        cls.real = read_real()

    def mutate(self, name, fn):
        files = dict(self.real)
        before = files[name]
        files[name] = fn(before)
        self.assertNotEqual(before, files[name], "the mutation did not change the text")
        return problems(files)

    def flagged(self, got, needle):
        self.assertTrue(any(needle in g for g in got), f"{needle!r} not flagged: {got}")

    def test_the_real_tree_is_clean_before_mutating(self):
        self.assertEqual(problems(self.real), [])

    # check 1
    def test_a_forbidden_include_is_flagged(self):
        for header in ("outbound_transport.hpp", "outbound_credential_injection.hpp",
                       "outbound_request_store.hpp", "outbound_connection_store.hpp"):
            for rel in (PREVIEW_CPP, PREVIEW_HPP):
                got = self.mutate(rel, lambda t, h=header: t.replace(
                    "#include", f'#include "{h}"\n#include', 1))
                self.flagged(got, f"includes {header}")

    def test_a_credential_name_is_flagged(self):
        for name in sorted(FORBIDDEN_NAMES):
            got = self.mutate(PREVIEW_CPP, lambda t, n=name: t + f"\nvoid f() {{ {n}(1); }}\n")
            self.flagged(got, f"names {name}")

    def test_a_send_call_is_flagged(self):
        got = self.mutate(PREVIEW_CPP, lambda t: t + "\nvoid f() { transport.send(request); }\n")
        self.flagged(got, "calls send()")

    def test_the_prepare_header_and_comments_are_not_flagged(self):
        got = self.mutate(PREVIEW_CPP, lambda t: t + '\n// open_credential, inject_credential, send(\n'
                                                     '// #include "outbound_transport.hpp"\n')
        self.assertEqual(got, [])
        self.assertIn("outbound_prepare.hpp", includes_of(tokenize(self.real[PREVIEW_CPP])))

    # check 2
    def test_a_dropped_guard_is_flagged(self):
        for old, new, needle in (
                ("AND payload_dropped_at IS NULL ", "", "payload guard"),
                ("AND state = 'dead' ", "AND true ", "state guard"),
                ("AND attempt_no = $2::integer ", "AND true ", "attempt guard"),
                ("generation = generation + 1", "generation = generation", "new generation")):
            got = self.mutate(STORE_CPP, lambda t, o=old, n=new: replace_after(
                t, REPLAY_FN, o, n))
            self.flagged(got, needle)

    def test_an_assigned_ordering_column_is_flagged(self):
        for column in ("ordering_seq", "ordering_key"):
            got = self.mutate(STORE_CPP, lambda t, c=column: replace_after(
                t, REPLAY_FN, "SET state = 'pending', outcome_reason = $3, ",
                f"SET state = 'pending', outcome_reason = $3, {column} = NULL, "))
            self.flagged(got, "assigns ordering_seq or ordering_key")

    def test_a_missing_or_second_update_is_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: replace_after(
            t, REPLAY_FN, "UPDATE outbound_request_store.request SET",
            "UPDATE outbound_request_store.attempt SET"))
        self.flagged(got, "0 UPDATE statement(s)")
        got = self.mutate(STORE_CPP, lambda t: replace_after(
            t, REPLAY_FN, "const pg::PgResult res = pg::exec_params(",
            'const pg::PgResult extra = pg::exec_params(conn, "UPDATE '
            'outbound_request_store.request SET updated_at = now()", {});\n'
            "        const pg::PgResult res = pg::exec_params("))
        self.flagged(got, "2 UPDATE statement(s)")

    def test_the_ordering_columns_read_in_the_select_are_not_flagged(self):
        got = self.mutate(STORE_CPP, lambda t: replace_after(
            t, REPLAY_FN, '"SELECT state,', '"SELECT ordering_seq, ordering_key, state,'))
        self.assertEqual(got, [])

    # check 3
    def test_a_missing_or_weaker_step_up_row_is_flagged(self):
        got = self.mutate(STEP_UP_HPP, lambda t: re.sub(
            r'\n    \{"POST",\s+R"\(/api/v1/outbound/requests/\(\[0-9A-Za-z-\]\{1,64\}\)/replay\)",'
            r'[^\n]*', "", t, count=1))
        self.flagged(got, "0 row(s) for the replay route")
        got = self.mutate(STEP_UP_HPP, lambda t: replace_after(
            t, "/replay)", "StepUpClass::kRequired", "StepUpClass::kPendingRuling"))
        self.flagged(got, "not StepUpClass::kRequired")

    def test_a_wrong_label_is_flagged(self):
        got = self.mutate(STEP_UP_HPP, lambda t: replace_once(
            t, '"POST /api/v1/outbound/requests/{id}/replay"',
            '"POST /api/v1/outbound/requests/{id}/replay2"'))
        self.flagged(got, "does not carry the label")
        got = self.mutate(ROUTES_CPP, lambda t: replace_once(
            t, '"POST /api/v1/outbound/requests/{id}/replay"',
            '"POST /api/v1/outbound/requests/{id}/resolve"'))
        self.flagged(got, "does not pass the label")

    # check 4
    def test_a_changed_placeholder_is_flagged(self):
        got = self.mutate(PREVIEW_CPP, lambda t: replace_once(
            t, 'kCredentialPlaceholder = "[credential]";', 'kCredentialPlaceholder = "[cred]";'))
        self.flagged(got, "is not the fixed text")

    def test_a_credential_header_with_another_value_is_flagged(self):
        got = self.mutate(PREVIEW_CPP, lambda t: replace_once(
            t, "PreviewHeader{std::move(header), std::string{kCredentialPlaceholder}, true}",
            'PreviewHeader{std::move(header), std::string{"abc"}, true}'))
        self.flagged(got, "must take its value from")
        got = self.mutate(PREVIEW_CPP, lambda t: replace_once(
            t, "PreviewHeader{std::move(header_name), std::move(header_value), false}",
            "PreviewHeader{std::move(header_name), std::string{kCredentialPlaceholder}, false}"))
        self.flagged(got, "must take its value from")

    def test_a_second_credential_flag_is_flagged(self):
        got = self.mutate(PREVIEW_CPP, lambda t: replace_once(
            t, "PreviewHeader{std::move(header_name), std::move(header_value), false}",
            "PreviewHeader{std::move(header_name), std::string{kCredentialPlaceholder}, true}"))
        self.flagged(got, "2 PreviewHeader(s) built with the credential flag")

    def test_the_route_not_forcing_the_text_is_flagged(self):
        got = self.mutate(ROUTES_CPP, lambda t: replace_once(
            t, '{"value", h.credential ? std::string{"[credential]"} : h.value},',
            '{"value", h.value},'))
        self.flagged(got, "does not force the text")

    # check 5
    def test_a_changed_audit_action_is_flagged(self):
        got = self.mutate(SERVICE_HPP, lambda t: replace_once(
            t, '"outbound.request.replay"', '"outbound.request.resend"'))
        self.flagged(got, "is not 'outbound.request.replay'")

    def test_an_unused_constant_is_flagged(self):
        got = self.mutate(SERVICE_CPP, lambda t: t.replace("kReplayAuditAction", "kResolveAuditAction"))
        self.flagged(got, "does not use kReplayAuditAction")

    def test_another_spelling_in_a_source_is_flagged(self):
        got = self.mutate(ROUTES_CPP, lambda t: replace_after(
            t, "refuse_audited(req, res,", '"outbound.request.replay"', '"outbound.request.replay.x"'))
        self.flagged(got, "starts with the replay audit action")

    def test_the_audit_action_in_a_comment_is_not_flagged(self):
        got = self.mutate(ROUTES_CPP, lambda t: t + '\n// "outbound.request.replay.x"\n')
        self.assertEqual(got, [])


if __name__ == "__main__":
    unittest.main()
