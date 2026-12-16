#!/usr/bin/env python3
"""#8209 lexical gate: every outbound httplib client in server/core/src goes through
`harden_outbound_client` (outbound_http_client.hpp) before its first request.

The server build defines CPPHTTPLIB_BROTLI_SUPPORT, so a client that is not hardened decodes
`Content-Encoding: br` from an operator-named peer, sends `Accept-Encoding: br` itself and reads an
unbounded body. The helper is the ONLY place the three knobs are set.

Rules (comments and string literals are blanked first, offsets preserved):
  1. Every client construction (httplib::Client / SSLClient / ClientImpl, direct, make_unique,
     make_shared, new) is followed, INSIDE ITS OWN BRACE SCOPE and before the first request call on
     the variable, by `harden_outbound_client(<var>, OutboundBodyCap::<Name>)` (`*<var>` for a
     smart pointer). A bare `<var>.set_decompress(false)` is NOT accepted.
  2. A FUNCTION returning a client (`std::unique_ptr<httplib::SSLClient> make_tls_client(...)`) is
     a declarator, not a construction: it is skipped as a variable, its own body is judged by rule 1
     (it constructs one), and every `<var> = <that function>(...)` call is a site judged like a
     construction (the caller hardens inside its branch). A declaration with no initialiser
     (`std::unique_ptr<httplib::ClientImpl> client;`) is not a construction either.
  3. Outside outbound_http_client.hpp: `set_decompress(`, `set_default_headers(`, a client's
     `set_payload_max_length(`, `open_stream(` (a StreamHandle decodes regardless), a using-namespace
     or alias of an httplib client type, `WINHTTP_OPTION_DECOMPRESSION`, and any way to forge an
     `OutboundBodyCap` from an integer (`OutboundBodyCap(`/`{`, `static_cast<OutboundBodyCap>`).
  4. The helper header still sets all three knobs and the cap enum has a closed, nonzero set.

Reuses `blank` and `sites` from the agent gate (test_agent_http_no_decompress_lexical.py), which is
left unchanged; `sites` over-reports function declarators and empty declarations, which this file
filters out and self-tests. Lexical only; the behavioural proof is test_outbound_http_client.cpp.
"""
import importlib.util
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "server" / "core" / "src"
HELPER = SRC / "outbound_http_client.hpp"

_spec = importlib.util.spec_from_file_location("agent_gate", ROOT / "tests" / "test_agent_http_no_decompress_lexical.py")
_agent = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_agent)
blank, sites = _agent.blank, _agent.sites

REQ = r"(?:Get|Post|Put|Patch|Delete|Head|Options|send|Send|open_stream)"
FN_DECL = re.compile(
    r"(?:std::)?(?:unique_ptr|shared_ptr)\s*<\s*httplib::(?:SSLClient|ClientImpl|Client)\s*>\s*(\w+)\s*\(")
FLOOR = 11  # analytics, offload, webhook, directory_sync x2, nvd, oidc x2, healthcheck x2, make_tls_client call
# The outbound transport (PR 0.2, A-NB3) is the twelfth client construction; the floor stays a
# minimum, and `test_the_outbound_transport_client_is_hardened_once` names the transport itself.
TRANSPORT = "server/core/src/outbound_transport.cpp"


def sources():
    out = {}
    for ext in ("*.cpp", "*.hpp", "*.h"):
        for p in SRC.rglob(ext):
            out[str(p.relative_to(ROOT))] = p.read_text(encoding="utf-8", errors="replace")
    return out


def construction_sites(text):
    """Return (blanked_text, [(var, end, err|None)]) with function declarators and empty
    declarations removed and factory calls added."""
    b, ss = sites(text)
    factories = set(FN_DECL.findall(b))
    out = []
    for var, end, err in ss:
        if err:
            out.append((var, end, err))
            continue
        nxt = b[end:end + 40].lstrip()[:1]
        if var in factories and nxt == "(":
            continue                      # the function itself
        if nxt == ";" and re.search(r"(?:unique_ptr|shared_ptr)\s*<[^>]*>\s*" + re.escape(var) + r"\s*$",
                                    b[max(0, end - 120):end]):
            continue                      # `unique_ptr<..> name;`: no initialiser, not a construction
        out.append((var, end, None))
    for f in factories:
        for m in re.finditer(r"(\w+)\s*=\s*" + re.escape(f) + r"\s*\(", b):
            out.append((m.group(1), m.end(), None))
    return b, sorted(out, key=lambda r: r[1])


def check(text):
    """Return [(var, problem|None, span|None)] per construction site."""
    b, ss = construction_sites(text)
    ends = [s[1] for s in ss if s[2] is None]
    res = []
    for var, end, err in ss:
        if err:
            res.append((var, err, None))
            continue
        depth, stop = 0, len(b)
        for i in range(end, len(b)):
            c = b[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth < 0:
                    stop = i
                    break
        nxt = [e for e in ends if e > end]
        if nxt:
            stop = min(stop, nxt[0])
        win = b[end:stop]
        v = re.escape(var)
        hm = re.search(r"\bharden_outbound_client\s*\(\s*\*?\s*" + v + r"\s*,\s*OutboundBodyCap::\w+\s*\)", win)
        rm = re.search(r"\b" + v + r"\s*(?:\.|->)\s*" + REQ + r"\s*\(", win)
        if not hm:
            res.append((var, "no harden_outbound_client(<var>, OutboundBodyCap::<Name>) in the construction's own scope", None))
        elif rm and rm.start() < hm.start():
            res.append((var, "harden_outbound_client comes AFTER a request on the client", None))
        else:
            res.append((var, None, (end + hm.start(), end + hm.end())))
    return res


def bans(name, text):
    if name.endswith("outbound_http_client.hpp"):
        return []
    b = blank(text)
    out = []
    for pat, why in (
        (r"\bset_decompress\s*\(", "set_decompress( outside the helper"),
        (r"\bset_default_headers\s*\(", "set_default_headers( outside the helper"),
        (r"\bopen_stream\s*\(", "open_stream() (a StreamHandle decodes regardless of decompress_)"),
        (r"\bWINHTTP_OPTION_DECOMPRESSION\b", "WinHTTP decompression enabled"),
        (r"\bOutboundBodyCap\s*[({]|static_cast\s*<\s*(?:yuzu::server::)?OutboundBodyCap\s*>",
         "an OutboundBodyCap forged from an integer"),
    ):
        if re.search(pat, b):
            out.append(f"{name}: {why}")
    _, ss = construction_sites(text)
    for var, _, err in ss:
        if err is None and re.search(r"\b" + re.escape(var) + r"\s*(?:\.|->)\s*set_payload_max_length\s*\(", b):
            out.append(f"{name}: `{var}` sets set_payload_max_length outside the helper")
    return out


def helper_problems(text):
    b = blank(text)
    out = []
    for pat, why in ((r"set_decompress\s*\(\s*false\s*\)", "set_decompress(false)"),
                     (r"set_default_headers\s*\(", "set_default_headers"),
                     (r"set_payload_max_length\s*\(", "set_payload_max_length")):
        if not re.search(pat, b):
            out.append("helper lost " + why)
    if not re.search(r'"Accept-Encoding"\s*,\s*"identity"', text):
        out.append("helper no longer sends Accept-Encoding: identity")
    m = re.search(r"enum\s+class\s+OutboundBodyCap\s*:\s*std::size_t\s*\{(.*?)\}", b, re.S)
    if not m:
        out.append("OutboundBodyCap is not a strong std::size_t enum")
    else:
        for val in re.findall(r"=\s*([^,}]+)", m.group(1)):
            if re.fullmatch(r"\s*0\s*", val):
                out.append("an OutboundBodyCap enumerator is 0 (httplib reads 0 as unbounded)")
    return out


def problems(srcs, floor=FLOOR):
    found, total = [], 0
    for name, text in sorted(srcs.items()):
        if "httplib" not in text and "OutboundBodyCap" not in text:
            continue
        found += bans(name, text)
        for var, prob, _ in check(text):
            total += 1
            if prob:
                found.append(f"{name}: `{var}`: {prob}")
    if total < floor:
        found.append(f"only {total} client constructions found (floor {floor}): stale pattern")
    return found


class ServerNoDecompress(unittest.TestCase):
    def test_every_client_is_hardened(self):
        self.assertEqual(problems(sources()), [])

    def test_the_outbound_transport_client_is_hardened_once(self):
        # PR 0.2: the transport has exactly one client construction (A-NB3), hardened in its own
        # scope with the closed cap member before the request, and no ban applies to it. The
        # floor alone would not notice the transport dropping out of the scan.
        srcs = sources()
        self.assertIn(TRANSPORT, srcs)
        text = srcs[TRANSPORT]
        res = check(text)
        self.assertEqual(len(res), 1, res)
        var, prob, span = res[0]
        self.assertIsNone(prob, res)
        self.assertEqual(bans(TRANSPORT, text), [])
        b = blank(text)
        mutated = b[:span[0]] + " " * (span[1] - span[0]) + b[span[1]:]
        self.assertEqual([v for v, pr, _ in check(mutated) if pr], [var])

    def test_helper_still_sets_all_knobs(self):
        self.assertEqual(helper_problems(HELPER.read_text(encoding="utf-8")), [])

    def test_selftest_each_site_removal_is_caught(self):
        hit = 0
        for name, text in sources().items():
            if "httplib" not in text:
                continue
            b = blank(text)
            for idx, (var, prob, span) in enumerate(check(text)):
                if prob:
                    continue
                mutated = b[:span[0]] + " " * (span[1] - span[0]) + b[span[1]:]
                self.assertIn(var, [v for v, pr, _ in check(mutated) if pr], (name, var, idx))
                hit += 1
        self.assertGreaterEqual(hit, FLOOR)

    def test_selftest_blind_spot_shapes(self):
        bad = {
            "bare":    "void f(){ httplib::Client c(h); c.set_decompress(false); c.Get(p); }",
            "none":    "void f(){ httplib::Client c(h); c.Get(p); }",
            "after":   "void f(){ httplib::Client c(h); c.Get(p); harden_outbound_client(c, OutboundBodyCap::Token); }",
            "sibling": "void f(){ if(a){ httplib::SSLClient c(h); c.Get(p);} else { httplib::Client c(h);"
                       " harden_outbound_client(c, OutboundBodyCap::Token); } }",
            "make":    "void f(){ auto c = std::make_unique<httplib::Client>(h); c->Get(p); }",
            "new":     "void f(){ auto* c = new httplib::SSLClient(h); c->Get(p); }",
            "impl":    "void f(){ httplib::ClientImpl c(h); c.Get(p); }",
            "literal":  "void f(){ httplib::Client c(h); harden_outbound_client(c, 0); c.Get(p); }",
            "alias":   "using namespace httplib; void f(){ Client c(h); c.Get(p); }",
            "factory": "std::unique_ptr<httplib::SSLClient> mk(int t){ auto c = std::make_unique<httplib::SSLClient>(t);"
                       " harden_outbound_client(*c, OutboundBodyCap::StatusOnly); return c; }"
                       " void g(){ std::unique_ptr<httplib::ClientImpl> cl; cl = mk(1); cl->Get(p); }",
        }
        for k, v in bad.items():
            self.assertTrue(problems_for(v), k)
        for k, v in {
            "defaultheaders": "void f(){ httplib::Client c(h); harden_outbound_client(c, OutboundBodyCap::Token);"
                              " c.set_default_headers({}); c.Get(p); }",
            "payload":        "void f(){ httplib::Client c(h); harden_outbound_client(c, OutboundBodyCap::Token);"
                              " c.set_payload_max_length(5); c.Get(p); }",
            "openstream":     "void f(){ httplib::Client c(h); harden_outbound_client(c, OutboundBodyCap::Token);"
                              " c.open_stream(m, p); }",
            "forge":          "void f(){ auto k = static_cast<OutboundBodyCap>(5); }",
        }.items():
            self.assertTrue(bans_for(v), k)

    def test_selftest_accepted_shapes(self):
        ok = ("std::unique_ptr<httplib::SSLClient> mk(int t);"
              " std::unique_ptr<httplib::SSLClient> mk(int t){ auto c = std::make_unique<httplib::SSLClient>(t);"
              " harden_outbound_client(*c, OutboundBodyCap::StatusOnly); return c; }"
              " void g(bool tls){ std::unique_ptr<httplib::ClientImpl> cl;"
              " if(tls){ cl = mk(1); harden_outbound_client(*cl, OutboundBodyCap::StatusOnly); }"
              " else { cl = std::make_unique<httplib::ClientImpl>(h);"
              " harden_outbound_client(*cl, OutboundBodyCap::StatusOnly); } cl->Get(p); }"
              " void h2(){ httplib::Client c(u); harden_outbound_client(c, OutboundBodyCap::Token); c.Get(p); }")
        self.assertEqual(problems_for(ok), [])
        # the TLS branch of g() alone, without its harden call, must be flagged
        no_tls = ok.replace(" harden_outbound_client(*cl, OutboundBodyCap::StatusOnly); }"
                            " else {", " } else {", 1)
        self.assertTrue(problems_for(no_tls))

    def test_selftest_helper_hollowing(self):
        good = HELPER.read_text(encoding="utf-8")
        for old in ("client.set_decompress(false);", 'client.set_default_headers({{"Accept-Encoding", "identity"}});',
                    "client.set_payload_max_length(static_cast<std::size_t>(cap));"):
            self.assertIn(old, good)
            self.assertTrue(helper_problems(good.replace(old, "")), old)
        self.assertTrue(helper_problems(good.replace("StatusOnly = 1024 * 1024", "StatusOnly = 0")))


def problems_for(text):
    return problems({"mem.cpp": text}, floor=0)


def bans_for(text):
    return bans("mem.cpp", text)


if __name__ == "__main__":
    unittest.main()
