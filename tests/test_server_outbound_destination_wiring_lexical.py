#!/usr/bin/env python3
"""#8277 lexical gate (server side): every outbound connection construct under server/core/src is
classified, and every GUARDED one is wired to the shared destination guard.

The server destination guard is `server/core/src/outbound_destination_guard.hpp`
(`vet_delivery_destination`, resolve ONCE, judge ALL, connect pinned to a judged address through
httplib `set_hostname_addr_map`). A file that connects to a destination an operator names must go
through it, or be listed here with the reason it does not. A NEW sink fails until it is classified.
The agent twin is tests/test_outbound_destination_wiring_lexical.py; this file extends the same
idea to the server and does not duplicate it.

What it checks (comments and string literals are blanked first, offsets preserved):
  1. Every file under server/core/src that contains an outbound construct (an httplib client type,
     getaddrinfo, connect(, WinHttpConnect, curl_easy_*, a gRPC CreateChannel / CreateCustomChannel,
     PQconnect*) is a key of TABLE. An unlisted file fails; a listed file that has no construct or no
     longer exists fails (stale table).
  2. A `guarded` entry contains every required call in BLANKED text (so a comment or a string cannot
     satisfy it): `vet_delivery_destination(` and `set_hostname_addr_map(`; the ClickHouse sink also
     `set_follow_location(false)` and `post_status_with_body_prefix(`; the outbound transport
     (outbound_transport.cpp, PR 0.2) also `set_follow_location(false)`.
  3. `own-policy` and `intentional` entries carry a non-empty reason.

Lexical only: it cannot prove the verdict is honoured. The behavioural proofs are
tests/unit/server/test_analytics_sink_destination.cpp, test_outbound_destination_guard.cpp and the
webhook / offload delivery tests. The self-test mutates in-memory copies of the real sources
(remove a required call, add an unlisted client, empty a reason) and requires each flagged.
"""
import functools
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "server" / "core" / "src"
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_agent_http_no_decompress_lexical as nd  # noqa: E402  (blank(): shared helper)


@functools.lru_cache(maxsize=None)
def blank(text):
    return nd.blank(text)


CONSTRUCT = re.compile(
    r"httplib\s*::\s*(?:Client|SSLClient|ClientImpl)\b|\bgetaddrinfo\s*\(|(?<![\w.>])connect\s*\(|"
    r"\bWinHttpConnect\b|\bcurl_easy_\w+|\bCreateCustomChannel\s*\(|\bCreateChannel\s*\(|\bPQconnect\w*\s*\(")

G, O, I = "guarded", "own-policy", "intentional"
GUARD_CALLS = ["vet_delivery_destination(", "set_hostname_addr_map("]

# file -> (class, extra required calls, reason)
TABLE = {
    # Operator-named destinations the server delivers to: vetted under DestinationPolicy::legacy_delivery().
    "webhook_store.cpp": (G, [], ""),
    "offload_target_store.cpp": (G, [], ""),
    "analytics_sinks.cpp": (G, ["set_follow_location(false)", "post_status_with_body_prefix("], ""),
    # The outbound HTTP transport (PR 0.2): it vets once, connects each attempt to a vetted address
    # only (the hostname map), and never follows a redirect. The close guard and the classifier are
    # separate headers that construct no client (they are not listed: no construct).
    "outbound_transport.cpp": (G, ["set_follow_location(false)"], ""),
    # A different, reviewed policy.
    "oidc_provider.cpp": (O, [], "OIDC egress policy (oidc_egress_policy.hpp, --oidc-allow-private-networks, --oidc-nat64-prefix)"),
    # Intentionally fixed or operator-set, with the reason.
    "nvd_client.cpp": (I, [], "the base URL is the constant NVD host; the optional proxy is an operator CLI/config value on the "
                              "operator's own network, so vetting it is not planned (#772 tracks the proxy question)"),
    "nvd_client.hpp": (I, [], "declares the NVD client; the connection is in nvd_client.cpp"),
    "directory_sync.cpp": (I, [], "hosts are the constants graph.microsoft.com / login.microsoftonline.com; the only operator "
                                  "string is the tenant id, shape-checked by is_valid_entra_tenant_id"),
    "healthcheck_probe.cpp": (I, [], "the server's own listener, by design"),
    "healthcheck_probe.hpp": (I, [], "the server's own listener, by design"),
    "bounded_resolver.hpp": (I, [], "the resolver itself: it looks a name up and never connects"),
    "outbound_destination_guard.hpp": (I, [], "the guard itself: AI_NUMERICHOST parse only, never connects"),
    "outbound_http_client.hpp": (I, [], "the response-policy helper: constructs no client of its own"),
    "pg_reachability_probe.cpp": (I, [], "the operator's Postgres DSN (substrate, fail-closed at boot, ADR-0006/0012)"),
    "pg/pg_pool.cpp": (I, [], "the operator's Postgres DSN (substrate, fail-closed at boot, ADR-0006/0012)"),
    "pg/canary_main.cpp": (I, [], "a Postgres canary tool against the operator's DSN"),
    "gateway_mgmt_stub_pool.hpp": (I, [], "gRPC channel to the operator-configured gateway management address, covered by the "
                                          "gateway mgmt-plane peer authorization rows (peer pins / identity)"),
}


def sources():
    out = {}
    for ext in ("*.cpp", "*.hpp", "*.h"):
        for p in SRC.rglob(ext):
            out[str(p.relative_to(SRC))] = p.read_text(encoding="utf-8", errors="replace")
    return out


# Cheap raw-text prefilter: a file with none of these tokens cannot hold a construct, so it is never
# blanked (keeps the runtime and the mutation loop short).
PREFILTER = re.compile(r"httplib|connect|getaddrinfo|WinHttp|curl_easy|CreateChannel|CreateCustomChannel")


def has_construct(text):
    return bool(PREFILTER.search(text)) and bool(CONSTRUCT.search(blank(text)))


def problems(srcs, table=TABLE):
    found = []
    for name, text in sorted(srcs.items()):
        if has_construct(text) and name not in table:
            found.append(f"{name}: has an outbound construct and is not classified in TABLE")
    for name, (cls, extra, reason) in sorted(table.items()):
        if name not in srcs:
            found.append(f"{name}: listed but missing (stale table)")
            continue
        text = srcs[name]
        if not has_construct(text):
            found.append(f"{name}: listed but has no outbound construct (stale table)")
        if cls in (O, I) and not reason.strip():
            found.append(f"{name}: {cls} entry without a reason")
        if cls == G:
            b = blank(text)
            for call in GUARD_CALLS + extra:
                if call not in b:
                    found.append(f"{name}: guarded but does not contain `{call}`")
    return found


class ServerOutboundDestinationWiring(unittest.TestCase):
    def setUp(self):
        self.srcs = sources()

    def test_table_matches_the_tree(self):
        self.assertEqual(problems(self.srcs), [])

    def test_clickhouse_sink_uses_the_parsed_target_and_never_the_raw_url(self):
        b = blank(self.srcs["analytics_sinks.cpp"])
        self.assertIn("legacy_delivery()", b)
        self.assertIn("post_status_with_body_prefix(", b)
        self.assertNotIn("post_status_only(", b)  # one response policy per call site
        self.assertRegex(b, r"httplib::Client\s+\w+\s*\(\s*target_\.origin\s*\)")

    def test_selftest_each_guard_call_removal_is_caught(self):
        for name, (cls, extra, _) in TABLE.items():
            if cls != G:
                continue
            for call in GUARD_CALLS + extra:
                mutated = dict(self.srcs)
                mutated[name] = self.srcs[name].replace(call, "x_removed(")
                self.assertTrue(problems(mutated), (name, call))

    def test_the_outbound_transport_is_guarded_and_follows_no_redirect(self):
        # PR 0.2: the transport's own classification. Guarded (vet + hostname map), and a redirect
        # is never followed. Dropping either call, or the table entry, must be flagged.
        cls, extra, _ = TABLE["outbound_transport.cpp"]
        self.assertEqual(cls, G)
        self.assertIn("set_follow_location(false)", extra)
        text = self.srcs["outbound_transport.cpp"]
        for call in GUARD_CALLS + ["set_follow_location(false)"]:
            mutated = dict(self.srcs)
            mutated["outbound_transport.cpp"] = text.replace(call, "x_removed(")
            self.assertTrue(problems(mutated), call)
        unlisted = {k: v for k, v in TABLE.items() if k != "outbound_transport.cpp"}
        self.assertTrue(problems(self.srcs, unlisted))

    def test_selftest_unlisted_client_is_caught(self):
        mutated = dict(self.srcs)
        mutated["new_sink.cpp"] = "void f(){ httplib::Client c(h); c.Get(p); }"
        self.assertTrue(problems(mutated))
        for body in ("int r = getaddrinfo(h, 0, 0, &p);", "int r = connect(fd, a, n);",
                     "auto c = grpc::CreateChannel(a, cr);", "auto* c = PQconnectdb(d);",
                     "auto h = WinHttpConnect(s, h, p, 0);"):
            mutated["new_sink.cpp"] = "void f(){ " + body + " }"
            self.assertTrue(problems(mutated), body)

    def test_selftest_a_comment_or_string_does_not_satisfy_or_trigger(self):
        mutated = dict(self.srcs)
        mutated["quiet.cpp"] = '// httplib::Client c(h);\nconst char* s = "connect(";\n'
        self.assertEqual(problems(mutated), [])
        mutated = dict(self.srcs)
        mutated["analytics_sinks.cpp"] = self.srcs["analytics_sinks.cpp"].replace(
            "vet_delivery_destination(", "// vet_delivery_destination(\n  x(", 1)
        self.assertTrue(problems(mutated))

    def test_selftest_empty_reason_and_stale_entry_are_caught(self):
        t = dict(TABLE)
        t["nvd_client.cpp"] = (I, [], "")
        self.assertTrue(problems(self.srcs, t))
        t = dict(TABLE)
        t["gone.cpp"] = (I, [], "x")
        self.assertTrue(problems(self.srcs, t))


if __name__ == "__main__":
    unittest.main()
