#!/usr/bin/env python3
"""#8277 lexical gate: every outbound connection construct under agents/ is classified, and every
GUARDED one is wired to the shared destination guard.

The agent destination guard is `agents/shared/outbound_address_policy.hpp` (pure rule) plus
`agents/shared/outbound_destination.hpp` (resolve ONCE, judge ALL, connect to a judged address).
A plugin that opens a connection to a destination a caller names must go through it, or be listed
here as intentionally fixed/local/operator-set with the reason. This test makes a NEW sink fail
until someone classifies it.

What it checks (comments and string literals are blanked first, offsets preserved):
  1. Every file under agents/ that contains an outbound construct (an httplib client type, a call
     to connect / sendto / getaddrinfo / WinHttpConnect / curl_easy_* / IcmpSendEcho /
     IcmpCreateFile) or that includes the shared socket helper `icmp_probe.hpp` is a key of TABLE.
     An unlisted file fails.
  2. A `guarded` entry contains every required call (`vet_destination(` etc.) in BLANKED text, so a
     comment or a string cannot satisfy it. A file that is listed but is missing fails (stale table).
  3. In a guarded file flagged `follow_false`, every httplib client construction sets
     `set_follow_location(false)` in its own brace scope before its first request (a redirect would
     hop to an address that was never judged).
  4. An `intentional` entry must carry a non-empty reason.

Lexical only: it cannot prove the verdict is honoured. The behavioural proofs are
tests/unit/test_outbound_address_policy_agent.cpp, test_netprobe_destination.cpp,
test_outbound_sinks_dispatch.cpp and test_content_dist_actions.cpp. The self-test mutates an
in-memory copy of the real sources (remove a required call, add an unlisted client, drop
set_follow_location, add an unlisted icmp_probe consumer) and requires each mutation flagged.

The server side is not scanned here: `tests/test_server_outbound_destination_wiring_lexical.py`
classifies every outbound construct under server/core/src (webhook, offload and the ClickHouse
analytics sink are guarded; OIDC has its own policy; NVD, directory sync and the rest are listed with
the reason they take no caller-named host).
"""
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_agent_http_no_decompress_lexical as nd  # noqa: E402  (blank() and sites(): shared helpers)

import functools

# Cheap raw-text prefilter: a file with none of these tokens cannot contain a construct, so it is
# never blanked (keeps the runtime and the mutation loop short).
PREFILTER = re.compile(r"httplib|connect|sendto|getaddrinfo|WinHttp|curl_easy|Icmp|InternetConnect|icmp_probe")


@functools.lru_cache(maxsize=None)
def blank(text):
    return nd.blank(text)


# --- the classification table ----------------------------------------------------------------
G = "guarded"
I = "intentional"
P = "plugins"

TABLE = {
    # Caller-named destinations: wired to the shared guard.
    "agents/plugins/netprobe/src/netprobe_plugin.cpp": (G, ["vet_destination("], False, ""),
    "agents/plugins/wol/src/wol_plugin.cpp": (G, ["vet_destination("], False, ""),
    "agents/plugins/network_actions/src/network_actions_plugin.cpp": (G, ["vet_destination("], False, ""),
    "agents/plugins/discovery/src/discovery_plugin.cpp": (G, ["filter_hosts_by_policy("], False, ""),
    "agents/plugins/content_dist/src/content_dist_plugin.cpp": (
        G, ["vet_destination(", "set_hostname_addr_map("], True, ""),
    # Pre-existing guards, kept on their own rules (public-only / never-probeable).
    "agents/plugins/http_client/src/http_client_plugin.cpp": (G, ["vet_host(", "set_hostname_addr_map("], False, ""),
    "agents/plugins/windows_updates/src/windows_updates_plugin.cpp": (G, ["address_never_probeable("], False, ""),
    # The guard itself and its shared socket helper (consumers are checked individually).
    "agents/shared/outbound_destination.hpp": (I, [], False,
        "the guard's own resolve-once glue: it resolves in order to judge, it never connects"),
    "agents/shared/icmp_probe.hpp": (I, [], False,
        "shared socket helper: sends only to a sockaddr its consumer hands in; every consumer is a "
        "table entry (the icmp_probe.hpp include rule)"),
    # Fixed, local or operator-set destinations.
    "agents/plugins/firewall/src/firewall_plugin.cpp": (I, [], False,
        "quarantine probe_target: an operator-supplied IP LITERAL (no name resolution), loopback "
        "refused by parse_probe_target; the parser also re-reads STORED containment state, so a "
        "refusal there would make a stored record unreadable (device-quarantine routed row, "
        "clauses 4 and 5)"),
    "agents/plugins/firewall/src/firewall_snapshot_reader.hpp": (I, [], False,
        "unix-socket connect to the local firewall snapshot broker"),
    "agents/plugins/printing/src/printing_plugin.cpp": (I, [], False,
        "local CUPS: a unix socket path or the constant localhost:631"),
    "agents/plugins/virtualization/src/virtualization_linux.cpp": (I, [], False,
        "the ONE operator-provided runtime unix socket (--container-runtime-endpoint), own routed row"),
    "agents/plugins/echo/src/echo_netqual_nstat.cpp": (I, [], False,
        "connect to the local kernel NetworkStatistics control socket"),
    "agents/plugins/echo/src/echo_network_collector.cpp": (I, [], False,
        "getaddrinfo on addresses observed on this host (resolve-only, nothing is connected)"),
    "agents/plugins/device_identity/src/device_identity_plugin.cpp": (I, [], False,
        "getaddrinfo of this host's own name (canonical-name lookup, nothing is connected)"),
    "agents/core/src/cloud_identity.cpp": (I, [], False,
        "the fixed cloud instance-metadata address by design (it reads this VM's own identity)"),
    "agents/core/src/server_address_resolver.cpp": (I, [], False,
        "resolves the agent's own configured server address for quarantine containment"),
    "agents/core/src/session_bridge_linux.cpp": (I, [], False,
        "the session helper's dial to the daemon's own per-start unix socket under "
        "/run/yuzu-agent-session: a fixed local path, no name resolution, never a caller-named destination"),
}

# Constructs that open or aim an outbound connection (searched in BLANKED text).
CONSTRUCTS = re.compile(
    r"httplib\s*::\s*(?:SSLClient|ClientImpl|Client)\b"
    r"|(?<![\w.>])(?:::)?connect\s*\("
    r"|(?<![\w.>])(?:::)?sendto\s*\("
    r"|\bgetaddrinfo\s*\("
    r"|\bWinHttpConnect\b|\bcurl_easy_\w+|\bIcmpSendEcho\w*\s*\(|\bIcmpCreateFile\s*\(|\bInternetConnect\w*\s*\("
)
ICMP_INCLUDE = re.compile(r'#\s*include\s*[<"][^>"]*icmp_probe\.hpp[>"]')
INCLUDE_LINE = re.compile(r"#\s*include\b[^\n]*")


def sources():
    out = {}
    for ext in ("*.cpp", "*.hpp", "*.mm", "*.h"):
        for p in (ROOT / "agents").rglob(ext):
            out[p.relative_to(ROOT).as_posix()] = p.read_text(encoding="utf-8", errors="replace")
    return out


def follow_problems(text):
    """Each httplib client construction must set_follow_location(false) in its own scope."""
    probs = []
    t, ss = nd.sites(text)
    ends = [s[1] for s in ss if s[2] is None]
    for var, end, err in ss:
        if err:
            probs.append(f"`{var}`: {err}")
            continue
        depth, stop = 0, len(t)
        for i in range(end, len(t)):
            if t[i] == "{":
                depth += 1
            elif t[i] == "}":
                depth -= 1
                if depth < 0:
                    stop = i
                    break
        nxt = [e for e in ends if e > end]
        if nxt:
            stop = min(stop, nxt[0])
        win = t[end:stop]
        v = re.escape(var)
        setm = re.search(r"\b" + v + r"\s*(?:\.|->)\s*set_follow_location\s*\(\s*false\s*\)", win)
        reqm = re.search(r"\b" + v + r"\s*(?:\.|->)\s*" + nd.REQ + r"\s*\(", win)
        if not setm:
            probs.append(f"`{var}`: no set_follow_location(false) in the construction's own scope")
        elif reqm and reqm.start() < setm.start():
            probs.append(f"`{var}`: set_follow_location(false) comes AFTER a request on the client")
    return probs


def problems(srcs, table=TABLE):
    found = []
    # TABLE keys are forward-slash paths; a native Windows Python hands back backslashes.
    srcs = {k.replace("\\", "/"): v for k, v in srcs.items()}
    for name, text in sorted(srcs.items()):
        if not PREFILTER.search(text):
            continue
        b = blank(text)
        # the include line carries a string literal; test it on the RAW text
        uses = bool(CONSTRUCTS.search(b)) or bool(ICMP_INCLUDE.search(text))
        if uses and name not in table:
            found.append(f"{name}: opens or aims an outbound connection but is not classified in "
                         f"tests/test_outbound_destination_wiring_lexical.py TABLE (route it through "
                         f"agents/shared/outbound_destination.hpp, or list it with a reason)")
    for name, (kind, required, follow, reason) in sorted(table.items()):
        if name not in srcs:
            found.append(f"{name}: listed in TABLE but the file does not exist (stale entry)")
            continue
        text = srcs[name]
        b = blank(text)
        if kind == "intentional" and not reason.strip():
            found.append(f"{name}: an intentional entry needs a reason")
        for call in required:
            if call not in b:
                found.append(f"{name}: guarded file does not call `{call}` (comments and strings do not count)")
        if follow:
            for p in follow_problems(text):
                found.append(f"{name}: {p}")
    return found


class OutboundDestinationWiring(unittest.TestCase):
    def test_tree_is_classified_and_wired(self):
        probs = problems(sources())
        self.assertEqual(probs, [], "\n".join(probs))

    def test_table_has_guarded_files(self):
        self.assertGreaterEqual(sum(1 for v in TABLE.values() if v[0] == G), 7, "stale table")


class MutationSelfTest(unittest.TestCase):
    """Each mutation of the real sources must be flagged, or the gate is decorative."""

    def setUp(self):
        self.srcs = sources()
        self.assertEqual(problems(self.srcs), [], "the real tree must be clean before mutating it")

    def mutate(self, name, fn):
        s = dict(self.srcs)
        before = s[name]
        s[name] = fn(before)
        self.assertNotEqual(before, s[name], "the mutation did not change the source")
        return problems(s)

    def test_removing_a_required_call_is_flagged(self):
        for name, (kind, required, _f, _r) in TABLE.items():
            for call in required:
                got = self.mutate(name, lambda t, c=call: t.replace(c, "noop_" + c.rstrip("("), ))
                self.assertTrue(any(name in g and call in g for g in got),
                                f"removing {call} from {name} was not flagged: {got}")

    def test_a_call_only_in_a_comment_does_not_satisfy_it(self):
        name = "agents/plugins/netprobe/src/netprobe_plugin.cpp"
        got = self.mutate(name, lambda t: t.replace("vet_destination(", "// vet_destination(\nnoop("))
        self.assertTrue(any("vet_destination(" in g for g in got), got)

    def test_a_new_unlisted_client_is_flagged(self):
        s = dict(self.srcs)
        s["agents/plugins/example/src/new_sink.cpp"] = (
            'void f(){ httplib::Client c("evil.example", 80); c.set_follow_location(false); c.Get("/"); }')
        got = problems(s)
        self.assertTrue(any("new_sink.cpp" in g for g in got), got)

    def test_a_new_raw_connect_is_flagged(self):
        s = dict(self.srcs)
        s["agents/plugins/example/src/raw.cpp"] = "int f(int s, const sockaddr* a){ return ::connect(s, a, 16); }"
        self.assertTrue(any("raw.cpp" in g for g in problems(s)))

    def test_a_new_icmp_probe_consumer_is_flagged(self):
        s = dict(self.srcs)
        s["agents/plugins/example/src/pinger.cpp"] = '#include "icmp_probe.hpp"\nvoid f(){}'
        self.assertTrue(any("pinger.cpp" in g for g in problems(s)))

    def test_a_connect_only_in_a_comment_or_string_is_not_flagged(self):
        s = dict(self.srcs)
        s["agents/plugins/example/src/quiet.cpp"] = '// connect(x)\nconst char* k = "getaddrinfo(";\n'
        self.assertEqual(problems(s), [])

    def test_dropping_set_follow_location_in_content_dist_is_flagged(self):
        name = "agents/plugins/content_dist/src/content_dist_plugin.cpp"
        got = self.mutate(name, lambda t: t.replace("cli.set_follow_location(false);", "", 1))
        self.assertTrue(any(name in g and "set_follow_location" in g for g in got), got)

    def test_follow_after_the_request_is_flagged(self):
        s = dict(self.srcs)
        name = "agents/plugins/content_dist/src/content_dist_plugin.cpp"
        s[name] = s[name] + (
            "\nvoid late(){ httplib::Client cli(\"h\", 80); cli.Get(\"/\"); cli.set_follow_location(false); }\n")
        got = problems(s)
        self.assertTrue(any("AFTER a request" in g for g in got), got)

    def test_an_intentional_entry_without_a_reason_is_flagged(self):
        t = dict(TABLE)
        name = "agents/core/src/cloud_identity.cpp"
        t[name] = (I, [], False, "")
        self.assertTrue(any("needs a reason" in g for g in problems(self.srcs, t)))

    def test_backslash_paths_are_classified_like_forward_slash_paths(self):
        # A native Windows Python yields backslash keys: the gate must see the same tree.
        s = {k.replace("/", "\\"): v for k, v in self.srcs.items()}
        self.assertEqual(problems(s), [])
        s["agents\\plugins\\example\\src\\new_sink.cpp"] = 'void f(){ httplib::Client c("h", 80); }'
        self.assertTrue(any("new_sink.cpp" in g for g in problems(s)))

    def test_sources_keys_are_posix(self):
        self.assertTrue(all("\\" not in k for k in self.srcs))

    def test_a_stale_table_entry_is_flagged(self):
        t = dict(TABLE)
        t["agents/plugins/gone/src/gone.cpp"] = (I, [], False, "x")
        self.assertTrue(any("stale entry" in g for g in problems(self.srcs, t)))


if __name__ == "__main__":
    unittest.main()
