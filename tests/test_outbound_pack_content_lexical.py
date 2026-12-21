#!/usr/bin/env python3
"""Outbound REST engine: lexical gate over the shipped ServiceNow pack files.

Scope: every `content/packs/servicenow-*.json`. The build parses a pack with the strict parser and
the definition validator (`T-PACK every shipped pack parses`), so this gate does not repeat that.
It pins four facts about the pack's bytes that the parser either does not check or that a later
edit could change without a test noticing. It is lexical: a floor under the unit tests, not a
proof.

  1. strict JSON: the file parses, with no duplicate key at any depth, no NaN or Infinity, bytes
     all ASCII, no carriage return. (`embed_content.py` checks bytes only, so a duplicate key
     reaches the build's parser; this check names it first.)
  2. guarantee class: the file declares at least one definition, and every definition whose
     `effect` is `mutation` has `"guarantee": {"class": "none"}` exactly and no `repeat_safe` key.
     The pack ships as class D; a switch to class C needs probe-and-lookup support first, and this
     check fails the day an edit changes the declaration.
  3. no credential and no host: no key at any depth is named like a credential (`authorization`,
     `password`, `secret`, `token`, `bearer`, `api_key`, matched as a case-insensitive
     substring), and no string value holds `://` or a `.service-now.com` host name. Host, port and
     credential belong to the connection, never to the pack.
  4. constant path: every entry of every `path_segments` array is a plain string. A `{"$var": ...}`
     entry (or any other non-string) would let a submitted value choose the table.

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
            faults.append(f"{name}: a mutation must declare guarantee class none (class D); a "
                          "switch to class C waits for probe-and-lookup support")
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


def check_all(text):
    """{check number: faults} for one pack file's text; checks 2 to 4 need a parse."""
    out = {1: check1(text)}
    obj, err = parse_pack(text)
    if err is None:
        out[2] = check2(obj)
        out[3] = check3(obj)
        out[4] = check4(obj)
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
            self.assertEqual({1, 2, 3, 4}, set(check_all(text)), f"{name}: a check did not run")


GOOD = """{
  "pack_format": 1,
  "registry_version": 4,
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
      "guarantee": {"class": "none"}
    }
  ]
}
"""


class SelfTest(unittest.TestCase):

    def faults(self, text):
        return {n: f for n, f in check_all(text).items() if f}

    def test_good_input_passes(self):
        self.assertEqual({1, 2, 3, 4}, set(check_all(GOOD)))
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

    def test_a_check_that_cannot_run_is_missing_not_clean(self):
        self.assertEqual({1}, set(check_all("{")))


if __name__ == "__main__":
    unittest.main()
