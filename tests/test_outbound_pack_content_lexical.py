#!/usr/bin/env python3
"""Outbound REST engine: lexical gate over the shipped ServiceNow pack files.

Scope: every `content/packs/servicenow-*.json`. The build parses a pack with the strict parser and
the definition validator (`T-PACK every shipped pack parses`), so this gate does not repeat that.
It pins seven facts about the pack's bytes that the parser either does not check or that a later
edit could change without a test noticing. It is lexical: a floor under the unit tests, not a
proof.

  1. strict JSON: the file parses, with no duplicate key at any depth, no NaN or Infinity, bytes
     all ASCII, no carriage return. (`embed_content.py` checks bytes only, so a duplicate key
     reaches the build's parser; this check names it first.)
  2. guarantee class: the file declares at least one definition, and every definition whose
     `effect` is `mutation` has `"guarantee": {"class": "none"}` exactly and no `repeat_safe` key.
     The pack ships as class D; moving it to the probe-and-reconcile class is a change of its own
     that needs recorded evidence from the vendor's developer instance, and this check fails the
     day an edit changes the declaration.
  3. no credential and no host: no key at any depth is named like a credential (`authorization`,
     `password`, `secret`, `token`, `bearer`, `api_key`, matched as a case-insensitive
     substring), and no string value holds `://` or a `.service-now.com` host name. Host, port and
     credential belong to the connection, never to the pack.
  4. constant path: every entry of every `path_segments` array is a plain string. A `{"$var": ...}`
     entry (or any other non-string) would let a submitted value choose the table.
  5. request id placeholder only as a whole body value: no `$request_id` key anywhere in a
     definition's `path_segments`, `query` or `headers`, and in `body_template` every object that
     holds a `$request_id` key is exactly `{"$request_id": true}`. The parser refuses a misplaced
     one too; this check names it first and keeps it from rotting.
  6. 403 and 404 stay ambiguous: in every definition, at least one rule covers each of the two
     statuses with no `pointer` and no `when` (a rule that has either can fail to match) and every
     rule that covers one names outcome `ambiguous`. A record may have been
     created before the vendor answered either; changing this needs an owner decision, not a
     routine edit.
  7. registry version: the file states 6, unless a definition uses `when` or a `first_element`
     extraction, which need 7, or a `job` block, a `job_started` rule or a `$job_ref` part, which
     need 8. The number is part of the pack's digest, so raising it for nothing ends every queued
     request of the pack.

The self-test mutates synthetic in-memory inputs only, so each check is shown to fire and cannot
rot; the live tests run the checks over the tree this file sits in.
"""
import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PACK_DIR = "content/packs"
PACK_GLOB = "servicenow-*.json"

CREDENTIAL_WORDS = ("authorization", "password", "secret", "token", "bearer", "api_key")
HOST_RE = re.compile(r"\.service-now\.com", re.IGNORECASE)


class _Fault(Exception):
    """A parse-time refusal carrying the message a check reports."""


def _no_duplicates(pairs):
    seen = set()
    for key, _ in pairs:
        if key in seen:
            raise _Fault(f"duplicate key {key!r}")
        seen.add(key)
    return dict(pairs)


def _no_constant(name):
    raise _Fault(f"non-finite number {name}")


def parse_pack(text):
    """(parsed value, None) on success, else (None, message)."""
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant), None
    except _Fault as e:
        return None, str(e)
    except ValueError as e:
        return None, f"not valid JSON: {e}"


def walk(value):
    """Yield (kind, item) for every key ("key") and every string value ("str") at any depth."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield "key", k
            yield from walk(v)
    elif isinstance(value, list):
        for v in value:
            yield from walk(v)
    elif isinstance(value, str):
        yield "str", value


def check1(text):
    """Strict-JSON faults: bytes (ASCII, no CR), then parse, duplicates and NaN."""
    faults = []
    if any(ord(c) > 127 for c in text):
        faults.append("a non-ASCII character")
    if "\r" in text:
        faults.append("a carriage return (LF only)")
    _, err = parse_pack(text)
    if err:
        faults.append(err)
    return faults


def check2(obj):
    """Class D faults: no definitions, or a mutation that is not exactly class `none`."""
    defs = obj.get("definitions") if isinstance(obj, dict) else None
    if not isinstance(defs, list) or not defs:
        return ["the pack declares no definition, so nothing pins its class"]
    faults = []
    for i, d in enumerate(defs):
        if not isinstance(d, dict) or d.get("effect") != "mutation":
            continue
        name = d.get("id", f"definitions[{i}]")
        if d.get("guarantee") != {"class": "none"}:
            faults.append(f"{name}: a mutation must declare guarantee class none (class D); "
                          "moving it to the probe-and-reconcile class is a separate change")
        if "repeat_safe" in d:
            faults.append(f"{name}: repeat_safe is not declared on a class D mutation")
    return faults


def check3(obj):
    """Credential-named keys and host-bearing strings, anywhere in the pack."""
    faults = []
    for kind, item in walk(obj):
        if kind == "key":
            low = item.lower()
            for word in CREDENTIAL_WORDS:
                if word in low:
                    faults.append(f"key {item!r} is named like a credential ({word})")
        elif "://" in item:
            faults.append(f"string {item!r} holds a URL scheme separator")
        elif HOST_RE.search(item):
            faults.append(f"string {item!r} holds a host name")
    return faults


def check4(obj):
    """Path segments that are not plain constant strings."""
    faults = []
    defs = obj.get("definitions") if isinstance(obj, dict) else None
    for i, d in enumerate(defs if isinstance(defs, list) else []):
        segs = d.get("path_segments", []) if isinstance(d, dict) else []
        name = d.get("id", f"definitions[{i}]") if isinstance(d, dict) else f"definitions[{i}]"
        for j, s in enumerate(segs if isinstance(segs, list) else []):
            if not isinstance(s, str):
                faults.append(f"{name}: path_segments[{j}] is not a constant string")
    return faults


TRACE_KEY = "$request_id"


def _keys(value):
    """Every object key at any depth."""
    return [item for kind, item in walk(value) if kind == "key"]


def check5(obj):
    """A `$request_id` anywhere but as a whole body value."""
    faults = []
    defs = obj.get("definitions") if isinstance(obj, dict) else None
    for i, d in enumerate(defs if isinstance(defs, list) else []):
        if not isinstance(d, dict):
            continue
        name = d.get("id", f"definitions[{i}]")
        for part in ("path_segments", "query", "headers"):
            if TRACE_KEY in _keys(d.get(part)):
                faults.append(f"{name}: {TRACE_KEY} in {part}; it is valid only as a whole "
                              "body value")
        for msg in _trace_faults(d.get("body_template")):
            faults.append(f"{name}: body_template: {msg}")
        for other in d:
            if other not in ("path_segments", "query", "headers", "body_template") \
                    and TRACE_KEY in _keys(d[other]):
                faults.append(f"{name}: {TRACE_KEY} in {other}; it is valid only as a whole "
                              "body value")
    return faults


def _trace_faults(node):
    """Faults of the `$request_id` objects inside one body template."""
    faults = []
    if isinstance(node, dict):
        if TRACE_KEY in node:
            if node != {TRACE_KEY: True} or node[TRACE_KEY] is not True:
                faults.append(f"{TRACE_KEY} must be the only key of its object, with the "
                              "value true")
        else:
            for v in node.values():
                faults.extend(_trace_faults(v))
    elif isinstance(node, list):
        for v in node:
            faults.extend(_trace_faults(v))
    return faults


AMBIGUOUS_STATUSES = (403, 404)


def check6(obj):
    """A definition whose 403 or 404 is not read as ambiguous by every rule that covers it."""
    faults = []
    defs = obj.get("definitions") if isinstance(obj, dict) else None
    for i, d in enumerate(defs if isinstance(defs, list) else []):
        if not isinstance(d, dict):
            continue
        name = d.get("id", f"definitions[{i}]")
        rules = d.get("rules")
        rules = rules if isinstance(rules, list) else []
        for status in AMBIGUOUS_STATUSES:
            covering = [r for r in rules if isinstance(r, dict) and _covers(r, status)]
            if not any("pointer" not in r and "when" not in r for r in covering):
                faults.append(f"{name}: no unconditional rule covers status {status}; it must be ambiguous "
                              "(a change needs an owner decision)")
            for r in covering:
                if r.get("outcome") != "ambiguous":
                    faults.append(f"{name}: a rule covering status {status} names outcome "
                                  f"{r.get('outcome')!r}, not 'ambiguous' (a change needs an "
                                  "owner decision)")
    return faults


def _covers(rule, status):
    lo, hi = rule.get("status_lo"), rule.get("status_hi")
    ok = all(isinstance(x, int) and not isinstance(x, bool) for x in (lo, hi))
    return ok and lo <= status <= hi


LOWEST_REGISTRY_VERSION = 6
CONDITIONS_REGISTRY_VERSION = 7
JOBS_REGISTRY_VERSION = 8


def _template_parts(d):
    """Every template part of a definition's path, query values and header values."""
    parts = list(d["path_segments"]) if isinstance(d.get("path_segments"), list) else []
    for q in d["query"] if isinstance(d.get("query"), list) else []:
        if isinstance(q, dict):
            parts.append(q.get("value"))
    for h in d["headers"] if isinstance(d.get("headers"), list) else []:
        if isinstance(h, dict) and isinstance(h.get("value"), list):
            parts.extend(h["value"])
    return parts


def _uses_jobs(d):
    """A `job` block, a `job_started` rule or a `$job_ref` part."""
    rules = d["rules"] if isinstance(d.get("rules"), list) else []
    return ("job" in d
            or any(isinstance(r, dict) and r.get("outcome") == "job_started" for r in rules)
            or any(isinstance(p, dict) and "$job_ref" in p for p in _template_parts(d)))


def check7(obj):
    """A stated registry version that is not the lowest one that has what the pack uses."""
    if not isinstance(obj, dict):
        return ["the pack is not an object"]
    defs = [d for d in (obj.get("definitions") if isinstance(obj.get("definitions"), list) else [])
            if isinstance(d, dict)]
    parts = [p for d in defs
             for key in ("rules", "extraction") if isinstance(d.get(key), list)
             for p in d[key] if isinstance(p, dict)]
    uses = any("when" in p or p.get("source") == "first_element" for p in parts)
    want = LOWEST_REGISTRY_VERSION
    if any(_uses_jobs(d) for d in defs):
        want = JOBS_REGISTRY_VERSION
    elif uses:
        want = CONDITIONS_REGISTRY_VERSION
    got = obj.get("registry_version")
    return [] if got == want else [f"registry_version is {got!r}, not {want}: another number "
                                   "changes the pack's digest and ends its queued requests"]


CHECKS = (1, 2, 3, 4, 5, 6, 7)


def check_all(text):
    """{check number: faults} for one pack file's text; checks 2 to 7 need a parse."""
    out = {1: check1(text)}
    obj, err = parse_pack(text)
    if err is None:
        out[2] = check2(obj)
        out[3] = check3(obj)
        out[4] = check4(obj)
        out[5] = check5(obj)
        out[6] = check6(obj)
        out[7] = check7(obj)
    return out


def read_packs(root=ROOT):
    base = pathlib.Path(root) / PACK_DIR
    return {p.name: p.read_bytes().decode("utf-8", errors="replace")
            for p in sorted(base.glob(PACK_GLOB))}


class LiveTree(unittest.TestCase):

    def test_a_servicenow_pack_exists(self):
        self.assertTrue(read_packs(), f"no {PACK_DIR}/{PACK_GLOB} file: the gate would pass vacuously")

    def test_every_check_is_clean(self):
        for name, text in read_packs().items():
            for number, faults in check_all(text).items():
                self.assertEqual([], faults, f"{name}: check {number}")
            self.assertEqual(set(CHECKS), set(check_all(text)), f"{name}: a check did not run")


GOOD = """{
  "pack_format": 1,
  "registry_version": 6,
  "name": "demo_pack",
  "version": 1,
  "definitions": [
    {
      "id": "create_thing",
      "effect": "mutation",
      "method": "post",
      "path_segments": ["api", "table", "thing"],
      "variables": [{"name": "text", "type": "string", "data_class": "personal", "max_len": 8}],
      "body_template": {"text": {"$var": "text"}},
      "rules": [
        {"status_lo": 201, "status_hi": 201, "outcome": "delivered"},
        {"status_lo": 400, "status_hi": 400, "outcome": "rejected"},
        {"status_lo": 403, "status_hi": 404, "outcome": "ambiguous"}
      ],
      "guarantee": {"class": "none"}
    }
  ]
}
"""


class SelfTest(unittest.TestCase):

    def faults(self, text):
        return {n: f for n, f in check_all(text).items() if f}

    def test_good_input_passes(self):
        self.assertEqual(set(CHECKS), set(check_all(GOOD)))
        self.assertEqual({}, self.faults(GOOD))

    def test_check1_bytes_and_parse(self):
        self.assertIn(1, self.faults(GOOD.replace("demo_pack", "demoé")))
        self.assertIn(1, self.faults(GOOD.replace("\n", "\r\n")))
        self.assertIn(1, self.faults(GOOD.replace('"version": 1,', '"version": 1, "version": 2,')))
        self.assertIn(1, self.faults(GOOD.replace('"version": 1', '"version": NaN')))
        self.assertIn(1, self.faults(GOOD.replace('"version": 1', '"version": Infinity')))
        self.assertIn(1, self.faults(GOOD[:-3]))
        self.assertIn(1, self.faults(GOOD.replace('"name": "demo_pack",',
                                                  '"name": "a", "name": "b",')))

    def test_check1_duplicate_key_at_depth(self):
        dup = GOOD.replace('"body_template": {"text": {"$var": "text"}}',
                           '"body_template": {"text": 1, "text": 2}')
        self.assertIn(1, self.faults(dup))

    def test_check2_class(self):
        self.assertIn(2, self.faults(GOOD.replace('{"class": "none"}',
                                                  '{"class": "receiver_dedup"}')))
        self.assertIn(2, self.faults(GOOD.replace(',\n      "guarantee": {"class": "none"}', "")))
        self.assertIn(2, self.faults(GOOD.replace('"guarantee": {"class": "none"}',
                                                  '"guarantee": {"class": "none"}, '
                                                  '"repeat_safe": true')))
        self.assertIn(2, self.faults(GOOD.replace('{"class": "none"}',
                                                  '{"class": "none", "extra": 1}')))

    def test_check2_a_read_is_not_pinned(self):
        read = GOOD.replace('"mutation"', '"read"').replace(
            ',\n      "guarantee": {"class": "none"}', "")
        self.assertNotIn(2, self.faults(read))

    def test_check2_empty_definitions_fail(self):
        empty = '{"pack_format": 1, "definitions": []}\n'
        self.assertIn(2, self.faults(empty))
        self.assertIn(2, self.faults('{"pack_format": 1}\n'))

    def test_check3_credential_key(self):
        for word in ("Authorization", "password", "client_secret", "access_token", "Bearer",
                     "api_key"):
            bad = GOOD.replace('"max_len": 8', f'"max_len": 8, "{word}": "x"')
            self.assertIn(3, self.faults(bad), word)

    def test_check3_host_and_scheme(self):
        self.assertIn(3, self.faults(GOOD.replace('"thing"]', '"thing"], "note": "https://a.b"')))
        self.assertIn(3, self.faults(GOOD.replace('"demo_pack"', '"x.service-now.com"')))
        self.assertIn(3, self.faults(GOOD.replace('"demo_pack"', '"X.Service-Now.COM"')))

    def test_check4_variable_path_segment(self):
        bad = GOOD.replace('["api", "table", "thing"]', '["api", "table", {"$var": "text"}]')
        self.assertIn(4, self.faults(bad))
        self.assertIn(4, self.faults(GOOD.replace('["api", "table", "thing"]',
                                                  '["api", 3, "thing"]')))

    def test_check5_placeholder_only_as_a_whole_body_value(self):
        body = '"body_template": {"text": {"$var": "text"}}'
        ok = GOOD.replace(body, '"body_template": {"text": {"$var": "text"}, '
                                '"trace": {"$request_id": true}}')
        self.assertEqual({}, self.faults(ok))
        nested = GOOD.replace(body, '"body_template": {"a": [{"b": {"$request_id": true}}]}')
        self.assertEqual({}, self.faults(nested))
        for bad in ('{"$request_id": false}', '{"$request_id": "true"}', '{"$request_id": 1}',
                    '{"$request_id": true, "x": 1}'):
            text = GOOD.replace(body, f'"body_template": {{"trace": {bad}}}')
            self.assertIn(5, self.faults(text), bad)
        self.assertIn(5, self.faults(GOOD.replace('["api", "table", "thing"]',
                                                  '["api", "table", {"$request_id": true}]')))
        self.assertIn(5, self.faults(GOOD.replace(
            '"path_segments"', '"query": [{"name": "q", "value": {"$request_id": true}}], '
                               '"path_segments"')))
        self.assertIn(5, self.faults(GOOD.replace(
            '"path_segments"', '"headers": [{"name": "X-T", "value": [{"$request_id": true}]}], '
                               '"path_segments"')))

    def test_check6_403_and_404_stay_ambiguous(self):
        both = '{"status_lo": 403, "status_hi": 404, "outcome": "ambiguous"}'
        self.assertIn(both, GOOD)
        self.assertIn(6, self.faults(GOOD.replace(both, both.replace("ambiguous", "rejected"))))
        # One of the two statuses moved out of the rule: 404 has no rule, then 403 has none.
        self.assertIn(6, self.faults(GOOD.replace('"status_hi": 404', '"status_hi": 403')))
        self.assertIn(6, self.faults(GOOD.replace('"status_lo": 403', '"status_lo": 404')))
        # No rule at all, and a rule list that is not a list.
        self.assertIn(6, self.faults(GOOD.replace(both, '{"status_lo": 500, "status_hi": 500, '
                                                        '"outcome": "ambiguous"}')))
        self.assertIn(6, self.faults(GOOD.replace('"rules"', '"not_rules"')))
        # A wider rule that covers them and says something else.
        wide = '{"status_lo": 400, "status_hi": 499, "outcome": "rejected"}'
        self.assertIn(6, self.faults(GOOD.replace(both, both + ", " + wide)))
        # A second, earlier rule that is ambiguous does not excuse a later one that is not.
        self.assertIn(6, self.faults(GOOD.replace(
            both, '{"status_lo": 403, "status_hi": 403, "outcome": "rejected"}, ' + both)))
        # The same rule split in two stays clean when both name ambiguous.
        split = ('{"status_lo": 403, "status_hi": 403, "outcome": "ambiguous"}, '
                 '{"status_lo": 404, "status_hi": 404, "outcome": "ambiguous"}')
        self.assertNotIn(6, self.faults(GOOD.replace(both, split)))
        # A rule with a pointer or conditions may not match, so it is no cover by itself.
        for extra in ('"pointer": "/x"', '"when": [{"pointer": "/x", "op": "eq", "value": 1}]'):
            conditional = both.replace('"outcome"', extra + ', "outcome"')
            self.assertIn(6, self.faults(GOOD.replace(both, conditional)), extra)
            self.assertNotIn(6, self.faults(GOOD.replace(both, conditional + ", " + both)), extra)
        # A boolean is not a status.
        self.assertIn(6, self.faults(GOOD.replace('"status_lo": 403', '"status_lo": true')))

    def test_check7_registry_version(self):
        seven = GOOD.replace('"registry_version": 6', '"registry_version": 7')
        self.assertIn(7, self.faults(seven))
        self.assertIn(7, self.faults(GOOD.replace('  "registry_version": 6,\n', "")))
        for old, new in (
                ('"status_hi": 201,', '"status_hi": 201, "when": [],'),
                ('"rules": [', '"extraction": [{"name": "r", "source": "first_element"}], "rules": [')):
            self.assertIn(7, self.faults(GOOD.replace(old, new)), new)
            self.assertNotIn(7, self.faults(seven.replace(old, new)), new)
        # A pack that uses nothing newer than 7 states 7 for nothing at 8.
        self.assertIn(7, self.faults(GOOD.replace('"registry_version": 6', '"registry_version": 8')))

    def test_check7_jobs_need_registry_version_8(self):
        eight = GOOD.replace('"registry_version": 6', '"registry_version": 8')
        seven = GOOD.replace('"registry_version": 6', '"registry_version": 7')
        for old, new in (
                ('"outcome": "rejected"', '"outcome": "job_started"'),
                ('"guarantee": {"class": "none"}', '"guarantee": {"class": "none"}, "job": {}'),
                ('["api", "table", "thing"]', '["api", {"$job_ref": true}, "thing"]'),
                ('"rules": [', '"query": [{"name": "t", "value": {"$job_ref": true}}], "rules": ['),
                ('"rules": [', '"headers": [{"name": "X-J", "value": [{"$job_ref": true}]}], '
                               '"rules": [')):
            self.assertIn(7, self.faults(GOOD.replace(old, new)), new)
            self.assertIn(7, self.faults(seven.replace(old, new)), new)
            self.assertNotIn(7, self.faults(eight.replace(old, new)), new)

    def test_a_check_that_cannot_run_is_missing_not_clean(self):
        self.assertEqual({1}, set(check_all("{")))


if __name__ == "__main__":
    unittest.main()
