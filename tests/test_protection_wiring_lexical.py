#!/usr/bin/env python3
"""AM-12 wiring pin for the `protection` daily-sync source (lexical, no build required).

Every unit test of the protection source builds its own seam, so a seam left unconnected in
production stays green: a handler that never calls the ingest helper acknowledges nothing for the
source, a store that writes without the per-agent lock races the decommission delete, a store that
fails to open without refusing boot leaves every report un-acked, and an agent that never looks up
the two plugins never sends a row. Properties checked here (`//` and block comments are stripped
and whitespace is normalised before matching, so prose cannot satisfy a check):

  1. Both server entry points (`ReportInventory` in agent_service_impl.cpp and `ProxyInventory`
     in gateway_service_impl.cpp) call `ingest_protection_report` behind an open-store guard and
     nack with `add_need_full("protection")` when it throws.
  2. protection_store.cpp takes `pg_advisory_xact_lock(hashtextextended('protection:' || $1, 0))`
     in `replace_report` and in `delete_agent`, exactly once each, nowhere else in the file, and
     never in `touch_if_current` (a hash-only touch is one lock-free statement).
  3. server.cpp refuses to start (`startup_failed_ = true`) when the protection store does not open,
     and hands the store to both services; health_routes.cpp carries the `protection_store`
     readiness row.
  4. agent.cpp looks the three plugins up by name into the ProtectionPlugins record and registers
     the source once, with the shared collector workers, the fleet switch and the callback that
     reads the applied watch list under settings_mu_.

WHAT THIS DOES NOT PROVE (a lexical gate is not a C++ parser): it does not see that a guard is the
right store, a later branch that returns before the call, or a second ingest built elsewhere; the
runtime outcome of each is pinned by the unit suites (test_protection_ingestion.cpp,
test_protection_store.cpp, test_sync_source_protection.cpp).

Usage: python3 tests/test_protection_wiring_lexical.py
"""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_decommission_wiring_lexical import balanced, strip_comments  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SERVER_SRC = ROOT / "server" / "core" / "src"
AGENT_SRC = ROOT / "agents" / "core" / "src"

FILES = {
    "agent_service_impl.cpp": SERVER_SRC,
    "gateway_service_impl.cpp": SERVER_SRC,
    "protection_store.cpp": SERVER_SRC,
    "server.cpp": SERVER_SRC,
    "health_routes.cpp": SERVER_SRC,
    "agent.cpp": AGENT_SRC,
}


def sq(text: str) -> str:
    """Whitespace removed: a needle and the code it is looked for in are compared squashed."""
    return re.sub(r"\s+", "", text)


def code(text: str) -> str:
    """Comments stripped, then squashed, so a reflow cannot hide or fake a match."""
    return sq(strip_comments(text))


_LOCK = sq("pg_advisory_xact_lock(hashtextextended('protection:' || $1, 0))")


def function_body(src: str, signature: str):
    k = src.find(signature)
    if k < 0:
        return None
    paren = src.find("(", k)
    depth = 0
    for i in range(paren, len(src)):
        if src[i] == "(":
            depth += 1
        elif src[i] == ")":
            depth -= 1
            if depth == 0:
                b = src.find("{", i)
                return balanced(src, b) if b >= 0 else None
    return None


def problems(files: dict) -> list:
    """`files` maps a basename to its raw text."""
    found = []
    c = {name: code(text) for name, text in files.items()}

    # 1. Both server entry points call the ingest helper behind the open-store guard and nack.
    for name, metrics in (("agent_service_impl.cpp", "&metrics_"), ("gateway_service_impl.cpp", "metrics_")):
        call = sq("if (protection_store_ && protection_store_->is_open()) { try { "
                  "ingest_protection_report(*protection_store_, agent_id, *request, *response, "
                  + metrics + "); } catch (const std::exception& ")
        tail = sq('response->add_need_full("protection");')
        k = c[name].find(call)
        if k < 0 or not re.match(r"\w+\)\{" + re.escape(tail), c[name][k + len(call):]):
            found.append(f"{name}: the protection ingest call is not guarded by an open store and "
                         "nacked with need_full(\"protection\") on a throw")
        if c[name].count("ingest_protection_report(") != 1:
            found.append(f"{name}: ingest_protection_report must be called exactly once")

    # 2. The per-agent advisory lock: replace and delete take it once each; touch never.
    store = c["protection_store.cpp"]
    if store.count(_LOCK) != 2:
        found.append(f"protection_store.cpp: expected the per-agent advisory lock in exactly two "
                     f"statements, found {store.count(_LOCK)}")
    for sig, want in (("bool ProtectionStore::replace_report(", 1),
                      ("bool ProtectionStore::delete_agent(", 1),
                      ("ProtectionTouch ProtectionStore::touch_if_current(", 0)):
        body = function_body(store, sq(sig))
        if body is None:
            found.append(f"protection_store.cpp: {sig[:-1]} not found (renamed? the pin must "
                         "follow it)")
        elif body.count(_LOCK) != want:
            found.append(f"protection_store.cpp: {sig[:-1]} takes the per-agent lock "
                         f"{body.count(_LOCK)} time(s), expected {want}")
        elif want == 0 and "advisory" in body:
            found.append(f"protection_store.cpp: {sig[:-1]} takes an advisory lock of its own")

    # 3. Boot refuses a store that did not open; both services get the store; readiness row.
    server = c["server.cpp"]
    opens = sq("protection_store_ = std::make_unique<ProtectionStore>(*pg_pool_); "
               "if (!protection_store_->is_open()) {")
    if not re.search(re.escape(opens) + r"[^}]*startup_failed_=true;\}", server):
        found.append("server.cpp: a protection store that does not open must set "
                     "startup_failed_")
    for needle in ("agent_service_.set_protection_store(protection_store_.get());",
                   "gateway_service_->set_protection_store(protection_store_.get());",
                   ".protection = protection_store_.get(),"):
        if sq(needle) not in server:
            found.append(f"server.cpp: the store is not handed over: {needle}")
    if sq('{"protection_store", deps.protection_store && deps.protection_store->is_open()}') \
            not in c["health_routes.cpp"]:
        found.append("health_routes.cpp: the protection_store readiness row is missing")

    # 4. The agent looks the plugins up and registers the source once.
    agent = c["agent.cpp"]
    for pname in ("antivirus", "bitlocker", "services"):
        if sq(f'pname == "{pname}") protection_plugins.{pname} = handle.descriptor();') not in agent:
            found.append(f"agent.cpp: the {pname} plugin descriptor is not stored in "
                         f"protection_plugins.{pname}")
    registers = re.findall(r"scheduler\.add_source\(make_protection_source\(([^)]*)\)", agent)
    if len(registers) != 1:
        found.append(f"agent.cpp: expected one make_protection_source registration, found "
                     f"{len(registers)}")
    elif registers[0].split(",") != ["protection_plugins", "collector_workers_",
                                     "collector_enabled_", "watched_services"]:
        found.append("agent.cpp: make_protection_source is not given the plugins, the shared "
                     "collector workers, the fleet switch and the watch list")
    if sq("const auto watched_services = [this]() -> std::optional<std::vector<std::string>> { "
          "std::lock_guard<std::mutex> lk(settings_mu_); if (!applied_settings_) "
          "return std::nullopt; return applied_settings_->watched_services; };") not in agent:
        found.append("agent.cpp: watched_services does not read the applied watch list under "
                     "settings_mu_, or answers a list while no document is applied")
    return found


def load() -> dict:
    return {n: (d / n).read_text(encoding="utf-8") for n, d in FILES.items()}


class ProtectionWiring(unittest.TestCase):
    def test_tree_is_clean(self):
        self.assertEqual(problems(load()), [])

    def test_selftest_mutations_are_reported(self):
        base = load()

        def mutated(name, old, new, count=1):
            files = dict(base)
            self.assertGreaterEqual(files[name].count(old), 1, f"mutation anchor missing: {old!r}")
            files[name] = files[name].replace(old, new, count)
            return files

        direct = "ingest_protection_report(*protection_store_, agent_id, *request, *response, &metrics_);"
        proxy = "ingest_protection_report(*protection_store_, agent_id, *request, *response, metrics_);"
        lock = "SELECT pg_advisory_xact_lock(hashtextextended('protection:' || $1, 0))"
        cases = {
            "the direct handler does not ingest": mutated(
                "agent_service_impl.cpp", direct, "(void)0;"),
            "the gateway handler does not ingest": mutated(
                "gateway_service_impl.cpp", proxy, "(void)0;"),
            "the direct handler ingests only in a comment": mutated(
                "agent_service_impl.cpp", direct, "// " + direct),
            "the direct handler does not nack a throw": mutated(
                "agent_service_impl.cpp", 'response->add_need_full("protection");', ""),
            "the gateway handler does not nack a throw": mutated(
                "gateway_service_impl.cpp", 'response->add_need_full("protection");', ""),
            "the handler ingests without the open-store guard": mutated(
                "agent_service_impl.cpp",
                "if (protection_store_ && protection_store_->is_open()) {\n        try {\n"
                "            ingest_protection_report(",
                "{\n        try {\n            ingest_protection_report("),
            "a replace takes no lock": mutated("protection_store.cpp", lock, "SELECT 1"),
            "a delete takes no lock": mutated(
                "protection_store.cpp",
                "The lock is the one the writes take (decommission against an in-flight replace).\n"
                "    const bool committed = pool_.with_txn_for(kIngestAcquireTimeout, [&](PGconn* c) -> bool {\n"
                "        if (pg::exec_params(\n"
                "                c, \"" + lock + "\"",
                "The lock is the one the writes take (decommission against an in-flight replace).\n"
                "    const bool committed = pool_.with_txn_for(kIngestAcquireTimeout, [&](PGconn* c) -> bool {\n"
                "        if (pg::exec_params(\n"
                "                c, \"SELECT 1\""),
            "a third statement takes the lock": mutated(
                "protection_store.cpp", "std::optional<std::int64_t> ProtectionStore::count_stale_agents(",
                'static const char* kStray = "' + lock + '";\n'
                "std::optional<std::int64_t> ProtectionStore::count_stale_agents("),
            "the touch takes the lock": mutated(
                "protection_store.cpp",
                "ProtectionTouch ProtectionStore::touch_if_current(std::string_view agent_id,\n"
                "                                                  std::string_view content_hash) {",
                "ProtectionTouch ProtectionStore::touch_if_current(std::string_view agent_id,\n"
                "                                                  std::string_view content_hash) {\n"
                '    const char* stray = "' + lock + '";'),
            "a store that fails to open does not refuse boot": mutated(
                "server.cpp",
                "created/opened)\");\n                startup_failed_ = true;\n            } else {\n"
                "                protection_store_->set_metrics",
                "created/opened)\");\n            } else {\n                protection_store_->set_metrics"),
            "the direct service is not given the store": mutated(
                "server.cpp", "agent_service_.set_protection_store(protection_store_.get());", ""),
            "the gateway service is not given the store": mutated(
                "server.cpp", "gateway_service_->set_protection_store(protection_store_.get());", ""),
            "the decommission cascade is not given the store": mutated(
                "server.cpp", ".protection = protection_store_.get(),", ""),
            "the readiness row is missing": mutated(
                "health_routes.cpp",
                '{"protection_store", deps.protection_store && deps.protection_store->is_open()},', ""),
            "the antivirus plugin is not looked up": mutated(
                "agent.cpp", "protection_plugins.antivirus = handle.descriptor();", ""),
            "the bitlocker plugin is not looked up": mutated(
                "agent.cpp", "protection_plugins.bitlocker = handle.descriptor();", ""),
            "the services plugin is not looked up": mutated(
                "agent.cpp", "protection_plugins.services = handle.descriptor();", ""),
            "the watch list is not read": mutated(
                "agent.cpp", "applied_settings_->watched_services", "std::vector<std::string>{}"),
            "no applied settings reads as an empty list": mutated(
                "agent.cpp", "if (!applied_settings_)", "if (false)"),
            "the source is not registered": mutated(
                "agent.cpp", "make_protection_source(protection_plugins",
                "make_other_source(protection_plugins"),
            "the source loses the fleet switch": mutated(
                "agent.cpp", "collector_enabled_, watched_services));",
                "nullptr, watched_services));"),
        }
        for label, files in cases.items():
            self.assertTrue(problems(files), f"mutation not reported: {label}")

        reflowed = mutated("agent_service_impl.cpp", direct,
                           "ingest_protection_report(\n                *protection_store_, agent_id, "
                           "*request, *response, &metrics_);")
        self.assertEqual(problems(reflowed), [], "a reflow reported as a problem")


if __name__ == "__main__":
    unittest.main()
