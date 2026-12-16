#!/usr/bin/env python3
"""Inventory fleet-read wiring pin (lexical, no build required).

The generic inventory reads (`InventoryStore::list_tables/get/query/get_agent_inventory`) take a
REQUIRED `InventoryAgentScope`: `std::nullopt` means "unrestricted", present-empty means deny-all.
Two properties are easy to lose in a refactor and no unit test sees them, because every unit test
injects its own gate and its own scope:

  1. server.cpp hands the legacy `/api/inventory/*` routes (`register_data_inventory_routes`) the
     LOUD fleet-read gate `fleet_read_fn` (never `draw_fleet_read_fn`, the no-audit panel variant)
     and the `deny_service_scoped_fn` closure.
  2. Every production call of those four store methods on an inventory store passes the scope
     through `inventory_read::effective_agent_set(...)`, except the allow-listed sites below, each
     of which is unrestricted on purpose and says why next to the call.

`//` and block comments are stripped before matching, so prose cannot satisfy a check.

WHAT THIS DOES NOT PROVE (a lexical gate is not a C++ parser): it sees the argument text, not the
type of the receiver; an alias of the store under another name, a call through a helper that
forwards a scope, or a scope variable that was assigned `std::nullopt` earlier are not seen; that
the gate admitting the caller is the right one is pinned by the real-gate tests
(`test_rest_inventory_real_gate_authz.cpp`, `[pg][mcp][inventory]`).

Usage: python3 -I tests/test_inventory_scope_wiring_lexical.py
"""
import functools
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "server" / "core" / "src"

_RAW_OPEN = re.compile(r'"([^ ()\\\t\v\f\n"]{0,16})\(')

# Receivers that are an InventoryStore. `deps.store` counts only in data_inventory_routes.cpp
# (other route files have their own `deps.store` of another type).
_RECEIVER = r"(?P<recv>\binventory_store_?|\bdeps\s*\.\s*store)"
_CALL = re.compile(_RECEIVER + r"\s*->\s*(?P<method>list_tables|get_agent_inventory|get|query)\s*\(")
# `list_tables` and `get_agent_inventory` exist only on InventoryStore: a call on ANY other receiver
# is an unclassified caller.
_UNIQUE_CALL = re.compile(r"(?P<recv>[\w.\]\)]+)\s*(?:->|\.)\s*(?P<method>list_tables|get_agent_inventory)\s*\(")

_RELEVANT = re.compile(r"inventory_store|list_tables|get_agent_inventory|deps\s*\.\s*store")
SCOPE_ARG = {"list_tables": 0, "get": 2, "query": 1, "get_agent_inventory": 1}
SAFE_PREFIX = "inventory_read::effective_agent_set("

# (file, method, scope argument text): unrestricted on purpose. Exactly one hit each.
ALLOW_UNRESTRICTED = {
    # The Software page's "Inventory sources" panel: a GLOBAL Inventory:Read probe precedes it.
    ("server.cpp", "list_tables", "std::nullopt"),
}
_MIN_SCOPED_SITES = 13  # 3 legacy + 5 REST v1 + 4 MCP + 1 allow-listed, at the time of writing


@functools.lru_cache(maxsize=64)
def strip_comments(text: str) -> str:
    """Remove // and /* */ comments, leaving string literals (ordinary and raw) untouched."""
    out = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"' and i > 0 and text[i - 1] == "R":
            m = _RAW_OPEN.match(text, i)
            if m:
                close = ")" + m.group(1) + '"'
                k = text.find(close, m.end())
                end = n if k < 0 else k + len(close)
                out.append(text[i:end])
                i = end
                continue
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i : j + 1])
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def balanced(text: str, open_idx: int, open_ch: str = "{", close_ch: str = "}"):
    """Return the text from the bracket at `open_idx` to its match, or None."""
    depth = 0
    i, n = open_idx, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            i = j
        elif c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return text[open_idx : i + 1]
        i += 1
    return None


def split_args(inner: str) -> list:
    """Split call arguments at top-level commas."""
    args, depth, cur = [], 0, []
    i, n = 0, len(inner)
    while i < n:
        c = inner[i]
        if c == '"':
            j = i + 1
            while j < n and inner[j] != '"':
                j += 2 if inner[j] == "\\" else 1
            cur.append(inner[i : j + 1])
            i = j + 1
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        args.append(tail)
    return args


def norm(s: str) -> str:
    return re.sub(r"\s+", "", s)


def scoped_calls(files: dict):
    """Yield (file, method, scope_arg_text_or_None) for every inventory-store read call."""
    for name, raw in files.items():
        code = strip_comments(raw)
        for m in _CALL.finditer(code):
            recv = re.sub(r"\s+", "", m.group("recv"))
            if recv == "deps.store" and name != "data_inventory_routes.cpp":
                continue
            args_txt = balanced(code, m.end() - 1, "(", ")")
            args = split_args(args_txt[1:-1]) if args_txt else []
            idx = SCOPE_ARG[m.group("method")]
            yield name, m.group("method"), (args[idx] if idx < len(args) else None)


def problems(files: dict) -> list:
    """`files` maps a basename under server/core/src to its raw text."""
    found = []

    # 1. The legacy routes' gate wiring.
    server = strip_comments(files["server.cpp"])
    reg = re.search(r"register_data_inventory_routes\s*\(", server)
    block = None
    if reg:
        deps = re.search(r"data_inventory::Deps\s*\{", server[reg.end():])
        if deps:
            block = balanced(server, reg.end() + deps.end() - 1)
    if block is None:
        found.append("server.cpp: register_data_inventory_routes(... data_inventory::Deps{...}) "
                     "not found (renamed? the pin must follow it)")
    else:
        given = dict((n, norm(e)) for n, e in re.findall(r"\.(\w+)\s*=\s*([^,}]+)", block))
        if given.get("fleet_read_fn") != "fleet_read_fn":
            found.append("server.cpp: the legacy inventory routes' .fleet_read_fn must be exactly "
                         f"`fleet_read_fn` (the loud gate), got {given.get('fleet_read_fn')!r}")
        if given.get("deny_service_scoped_fn") != "deny_service_scoped_fn":
            found.append("server.cpp: the legacy inventory routes' .deny_service_scoped_fn must be "
                         f"`deny_service_scoped_fn`, got {given.get('deny_service_scoped_fn')!r}")

    # 2. Every scope argument.
    seen_allowed = {}
    total = 0
    for name, method, arg in scoped_calls(files):
        total += 1
        if arg is None:
            found.append(f"{name}: {method}(...) has no scope argument at position "
                         f"{SCOPE_ARG[method]}")
            continue
        text = norm(arg)
        if text.startswith(norm(SAFE_PREFIX)):
            continue
        key = (name, method, text)
        if key in ALLOW_UNRESTRICTED:
            seen_allowed[key] = seen_allowed.get(key, 0) + 1
            continue
        found.append(f"{name}: {method}(...) passes scope `{arg[:60]}`, which is neither "
                     f"{SAFE_PREFIX}...) nor an allow-listed unrestricted site")
    for key in ALLOW_UNRESTRICTED:
        if seen_allowed.get(key, 0) != 1:
            found.append(f"allow-listed unrestricted site {key} found {seen_allowed.get(key, 0)} "
                         "times (expected exactly 1): update the allow-list in the same change")
    if total < _MIN_SCOPED_SITES:
        found.append(f"only {total} inventory-store read calls recognised (expected at least "
                     f"{_MIN_SCOPED_SITES}): the call pattern no longer matches the sources")

    # 3. list_tables / get_agent_inventory on a receiver this gate does not recognise.
    known = {"inventory_store", "inventory_store_", "deps.store"}
    for name, raw in files.items():
        if name.startswith("inventory_store."):
            continue
        for m in _UNIQUE_CALL.finditer(strip_comments(raw)):
            recv = re.sub(r"\s+", "", m.group("recv"))
            if recv not in known:
                found.append(f"{name}: {m.group('method')}(...) called on `{recv}`, a receiver "
                             "this gate does not classify: add it to the pin")
    return found


def load() -> dict:
    files = {p.name: p.read_text(encoding="utf-8")
             for p in sorted(SRC.iterdir()) if p.suffix in (".cpp", ".hpp")}
    # Only a file that can name one of the calls is worth stripping.
    return {n: t for n, t in files.items() if _RELEVANT.search(t) or n == "server.cpp"}


class InventoryScopeWiring(unittest.TestCase):
    def test_tree_is_clean(self):
        self.assertEqual(problems(load()), [])

    def test_selftest_mutations_are_reported(self):
        base = load()

        def mutated(name, old, new):
            files = dict(base)
            self.assertGreaterEqual(files[name].count(old), 1, f"mutation anchor missing: {old!r}")
            files[name] = files[name].replace(old, new, 1)
            return files

        legacy = "yuzu::server::data_inventory::Deps{\n                             .fleet_read_fn = fleet_read_fn,"
        cases = {
            "legacy routes get the no-audit draw gate": mutated(
                "server.cpp", legacy, legacy.replace("= fleet_read_fn", "= draw_fleet_read_fn")),
            "legacy routes lose the service-scope deny": mutated(
                "server.cpp", ".deny_service_scoped_fn = deny_service_scoped_fn,\n"
                "                             .store = inventory_store_.get(),",
                ".store = inventory_store_.get(),"),
            "REST list_tables goes unrestricted": mutated(
                "rest_api_v1.cpp",
                "inventory_store->list_tables(\n            inventory_read::effective_agent_set(gate.scope, std::string()));",
                "inventory_store->list_tables(std::nullopt);"),
            "REST query goes unrestricted": mutated(
                "rest_api_v1.cpp",
                "q, inventory_read::effective_agent_set(gate.scope, q.agent_id), &inventory_truncated,",
                "q, std::nullopt, &inventory_truncated,"),
            "MCP get_agent_inventory goes unrestricted": mutated(
                "mcp_server.cpp",
                "iq, inventory_read::effective_agent_set(gate.scope, agent_id),",
                "iq, {},"),
            "legacy single read goes unrestricted": mutated(
                "data_inventory_routes.cpp",
                "inventory_read::effective_agent_set(scope, agent_id));",
                "std::nullopt);"),
            "the allow-listed site is removed (stale allow-list)": mutated(
                "server.cpp", "inventory_store_->list_tables(std::nullopt)",
                "inventory_store_->list_tables(inventory_read::effective_agent_set(std::nullopt, std::string()))"),
            "a second unrestricted site appears": mutated(
                "server.cpp", "inventory_store_->list_tables(std::nullopt);",
                "inventory_store_->list_tables(std::nullopt); inventory_store_->list_tables(std::nullopt);"),
            "a read on an unclassified receiver": mutated(
                "server.cpp", "inventory_store_->list_tables(std::nullopt);",
                "inventory_store_->list_tables(std::nullopt); other_store_->list_tables({});"),
            "a wiring line survives only in a comment": mutated(
                "rest_api_v1.cpp", "inventory_store->list_tables(\n            inventory_read::effective_agent_set(gate.scope, std::string()));",
                "inventory_store->list_tables(std::nullopt); // inventory_read::effective_agent_set("),
        }
        for label, files in cases.items():
            self.assertTrue(problems(files), f"mutation not reported: {label}")

        # Benign control: whitespace in the allow-listed site must stay clean.
        spaced = mutated("server.cpp", "inventory_store_->list_tables(std::nullopt)",
                         "inventory_store_->list_tables(  std::nullopt  )")
        self.assertEqual(problems(spaced), [], "whitespace change reported as a problem")


if __name__ == "__main__":
    unittest.main()
