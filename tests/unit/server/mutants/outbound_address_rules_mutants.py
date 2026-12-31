#!/usr/bin/env python3
"""Mutation suite for the outbound address rules: the declared-prefix judgement and the
own-address check of outbound_destination_guard.hpp, the own-address comparison, set and reader of
server_own_addresses.{hpp,cpp}, the transport's, the admin check's and the routes' use of them, the
CRL source check's read of the set, and the classifier twins' metadata addresses.

Each mutant is one text patch applied to a COPY of the sources in a fresh temporary directory.
The sources under test and the guard, own-address, classifier-parity and egress-policy test files
are compiled with the compile commands of an existing build directory, the runner's own main, and
linked against that build's libraries; only those objects come from the copy. The real files are
only ever read: their SHA-256 is checked before and after the run.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A compile failure whose error is a static assertion in a header, or a
    run that aborts after a failed Catch2 assertion, also counts as a kill and is reported as
    such. Any other build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill.
  * Postgres. The route and CRL source cases carry the `[pg]` tag and skip without a database.
    Without YUZU_TEST_POSTGRES_DSN in the environment the run excludes the `[pg]` cases
    (`~[pg]`) and does NOT run the mutants listed in NEEDS_PG (they are reported `NOT RUN`, the
    run ends `PARTIAL RUN` and exits 1). With the variable set every case runs, the baseline
    counts the `[pg]` cases and all mutants are run.

Not covered by any mutant, because no test can make the OS call fail: the interface enumeration
failure of server_own_addresses.cpp.

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_address_rules_mutants.py [--check-anchors] [--baseline-only] --build DIR
                                         [--only SUBSTR] [--jobs N] [--report FILE]
--build is a configured and built meson directory whose source tree is at the commit under test.
--check-anchors only reads the real sources and reports every patch anchor that does not occur
exactly once; it builds and runs nothing.
--baseline-only builds, links and runs the unmodified copy, prints its case count, and stops (no
mutant). Run it as soon as the suite is written or changed, before a final run.
Exit 0 only when the baseline passes and every selected mutant is killed.
The PG-gated cases need YUZU_TEST_POSTGRES_DSN in the environment; without it those cases are
excluded and the mutants in NEEDS_PG are not run.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
SRC = "server/core/src"
COPIED_DIRS = (SRC, "tests/unit", "agents/shared")
SOURCES = tuple(f"{SRC}/{n}.cpp" for n in (
    "server_own_addresses", "outbound_transport", "outbound_connection_admin",
    "outbound_connection_routes", "revocation_source_service"))
# Test support compiled into the same binary: the loopback fake vendor the transport, admin and
# routes cases use.
SUPPORT = ("tests/unit/server/fake_vendor/fake_vendor.cpp",)
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(f"tests/unit/server/{n}.cpp" for n in (
    "test_server_own_addresses", "test_outbound_destination_guard", "test_egress_classifier_parity",
    "test_oidc_egress_policy", "test_outbound_transport", "test_outbound_connection_admin",
    "test_outbound_connection_routes", "test_revocation_source_surface")) + SUPPORT
# A unit missing from an older build's compile database borrows the command of a sibling.
BORROW = {"tests": "tests/unit/server/test_outbound_destination_guard.cpp",
          "src": f"{SRC}/revocation_source_service.cpp"}

GUARD = f"{SRC}/outbound_destination_guard.hpp"
OWN_H = f"{SRC}/server_own_addresses.hpp"
OWN_C = f"{SRC}/server_own_addresses.cpp"
EGRESS = f"{SRC}/oidc_egress_policy.hpp"
AGENT = "agents/shared/outbound_address_policy.hpp"

OWN_BEFORE_CLASS = (
    "    if (rules != nullptr && rules->own_addresses) {\n"
    "        if (const auto early = rules->own_addresses()) {\n"
    "            for (const auto& a : addrs)\n"
    "                if (const auto q = net::parse_ip_addr(a);\n"
    "                    q && net::is_own_address(*q, *early, prefixes)) {\n"
    "                    out.verdict = DestinationVerdict::Refused;\n"
    "                    out.refused_class = \"own-address\";\n"
    "                    return out;\n"
    "                }\n"
    "        }\n"
    "    }\n")
CLASS_LOOP = ("    for (const auto& a : addrs) {\n"
              "        const auto judged = judge_address(policy, a, prefixes);\n")
UNKNOWN_READ = ("        const auto own = rules->own_addresses();\n"
                "        if (!own)\n"
                "            return out;\n")
ONLY_FOR_WILDCARD = (
    "    return [specs = std::move(listen_specs)]() {\n"
    "        return own_address_set(interface_addresses(), specs);\n")
THROTTLE = "    if (throttle.admit(static_cast<std::int64_t>(std::hash<std::string>{}(host))))\n"
HOST_ARM = ("                   \"the host did not resolve to a public address\", true, false, {});\n"
            "            return false;\n"
            "        case ob::HostVerdict::OwnAddressesUnknown:\n"
            "            warn_own_addresses_unavailable(spec.slug);\n"
            "            refuse(req, res, action, target, \"own_addresses_unavailable\", spec.slug, 503,\n"
            "                   \"this server's own addresses could not be determined\", false, true, {});\n")
TOKEN_ARM = ("                   \"the token host did not resolve to a public address\", true, false, {});\n"
             "            return false;\n"
             "        case ob::HostVerdict::OwnAddressesUnknown:\n"
             "            warn_own_addresses_unavailable(spec.slug);\n"
             "            refuse(req, res, action, target, \"own_addresses_unavailable\", spec.slug, 503,\n"
             "                   \"this server's own addresses could not be determined\", false, true, {});\n")
TRANSPORT = f"{SRC}/outbound_transport.cpp"
ADMIN = f"{SRC}/outbound_connection_admin.cpp"
ROUTES = f"{SRC}/outbound_connection_routes.cpp"
CRL = f"{SRC}/revocation_source_service.cpp"

# name, file, [(old, new)]
MUTANTS = [
    # -- declared prefixes
    ("01-prefix-check-skipped", GUARD, [
        ("            if (const auto v4 = oidc::egress::embedded_ipv4(*v6, p)) {",
         "            if (const auto v4 = std::optional<oidc::egress::Ipv4>{}) {")]),
    ("02-a-prefix-may-permit", GUARD, [
        ("    if (class_ruling(policy.tier(), *cls) != ClassRuling::Allow)\n"
         "        return AddressJudgement{false, *cls};",
         "    if (prefixes.empty() && class_ruling(policy.tier(), *cls) != ClassRuling::Allow)\n"
         "        return AddressJudgement{false, *cls};")]),
    ("03-literal-host-skips-the-rules", GUARD, [
        ("        out = detail::vet_answers(out.host, policy, {out.host}, rules);",
         "        out = detail::vet_answers(out.host, policy, {out.host}, nullptr);")]),
    # -- the own-address check in the guard
    ("04-own-check-skipped", GUARD, [
        ("    if (rules != nullptr) {\n        // Every address passed by class",
         "    if (false) {\n        // Every address passed by class")]),
    ("05-unknown-treated-as-empty", GUARD, [
        (UNKNOWN_READ, "        const auto own = rules->own_addresses().value_or(std::set<net::IpAddr>{});\n"),
        ("            if (net::is_own_address(*parsed, *own, prefixes)) {",
         "            if (net::is_own_address(*parsed, own, prefixes)) {")]),
    ("06-unset-reader-allows", GUARD, [
        ("        if (!rules->own_addresses)\n            return out;",
         "        if (!rules->own_addresses)\n"
         "            return vet_answers(host, policy, addrs, nullptr);")]),
    ("07-own-check-before-class-check", GUARD, [(CLASS_LOOP, OWN_BEFORE_CLASS + CLASS_LOOP)]),
    ("08-only-the-first-address-compared", GUARD, [
        ("        for (const auto& a : addrs) {\n            const auto parsed = net::parse_ip_addr(a);",
         "        for (const auto& a : std::span<const std::string>(addrs).first(1)) {\n"
         "            const auto parsed = net::parse_ip_addr(a);")]),
    ("09-embedded-form-not-compared", OWN_H, [
        ("    const auto forms = embedded_ipv4_forms(a, prefixes);",
         "    const std::vector<IpAddr> forms{};")]),
    ("10-declared-prefixes-not-used-for-the-own-check", GUARD, [
        ("            if (net::is_own_address(*parsed, *own, prefixes)) {",
         "            if (net::is_own_address(*parsed, *own, std::span<const oidc::egress::Nat64Prefix>{})) {")]),
    ("11-own-set-read-twice", GUARD, [
        ("        const auto own = rules->own_addresses();",
         "        (void)rules->own_addresses();\n"
         "        const auto own = rules->own_addresses();")]),
    ("12-unknown-reported-as-refused", GUARD, [
        ("        out.verdict = DestinationVerdict::OwnAddressesUnknown;\n        if (!rules->own_addresses)",
         "        out.verdict = DestinationVerdict::Refused;\n        if (!rules->own_addresses)")]),
    ("13-unknown-label-reused", GUARD, [
        ('        return "destination_own_addresses_unknown";', '        return "destination_unresolved";')]),
    ("14-own-refusal-class-wrong", GUARD, [
        ('out.refused_class = "own-address";', 'out.refused_class = "private";')]),
    # -- the comparison
    ("15-6to4-not-decoded", OWN_H, [
        ("    if (a.b[0] == 0x20 && a.b[1] == 0x02) // 6to4", "    if (false) // 6to4")]),
    ("16-siit-not-decoded", OWN_H, [
        ("    if (siit || zero(0, 12)) // SIIT, IPv4-compatible",
         "    if (zero(0, 12)) // SIIT, IPv4-compatible")]),
    ("17-ipv4-compatible-not-decoded", OWN_H, [
        ("    if (siit || zero(0, 12)) // SIIT, IPv4-compatible",
         "    if (siit) // SIIT, IPv4-compatible")]),
    ("18-well-known-nat64-not-decoded", OWN_H, [
        ("    if (const auto v = eg::embedded_ipv4(raw, wk))",
         "    if (const std::optional<eg::Ipv4> v = std::nullopt)")]),
    ("19-declared-prefix-not-decoded", OWN_H, [
        ("    for (const auto& p : prefixes)\n        if (const auto v = eg::embedded_ipv4(raw, p))",
         "    for (const auto& p : std::span<const eg::Nat64Prefix>{})\n"
         "        if (const auto v = eg::embedded_ipv4(raw, p))")]),
    ("20-mapped-not-folded", OWN_H, [("        if (mapped) {", "        if (false) {")]),
    ("21-zone-not-stripped", OWN_H, [
        ("    if (const auto pct = s.find('%'); pct != std::string::npos)",
         "    if (const auto pct = s.find('%'); false && pct != std::string::npos)")]),
    # -- the set and the reader
    ("22-interfaces-read-only-for-a-wildcard", OWN_C, [
        (ONLY_FOR_WILDCARD,
         "    return [specs = std::move(listen_specs)]() {\n"
         "        const bool wildcard = std::any_of(specs.begin(), specs.end(), [](const std::string& s) {\n"
         "            const auto h = spec_host(s);\n"
         "            return h.empty() || h == \"0.0.0.0\" || h == \"::\";\n"
         "        });\n"
         "        return own_address_set(wildcard ? interface_addresses()\n"
         "                                       : std::optional<std::vector<std::string>>{\n"
         "                                             std::vector<std::string>{\"198.51.100.1\"}},\n"
         "                               specs);\n")]),
    ("23-empty-interface-list-accepted", OWN_H, [
        ("    if (!interface_texts || interface_texts->empty())\n        return std::nullopt;",
         "    if (!interface_texts)\n        return std::nullopt;")]),
    ("24-unreadable-interfaces-read-as-empty", OWN_H, [
        ("    if (!interface_texts || interface_texts->empty())\n        return std::nullopt;\n",
         ""),
        ("    for (const auto& t : *interface_texts) {",
         "    for (const auto& t : interface_texts.value_or(std::vector<std::string>{})) {")]),
    ("25-empty-set-accepted", OWN_H, [
        ("    if (own.empty())\n        return std::nullopt;\n    return own;",
         "    return own;")]),
    ("26-all-zero-address-kept", OWN_H, [
        ("        if (!std::ranges::all_of(a.b, [](std::uint8_t x) { return x == 0; }))\n"
         "            own.insert(a);",
         "        own.insert(a);")]),
    ("27-bad-interface-entry-skipped", OWN_H, [
        ("        if (!a)\n            return std::nullopt;\n        add(*a);",
         "        if (!a)\n            continue;\n        add(*a);")]),
    ("28-numeric-listen-address-dropped", OWN_H, [
        ("    for (const auto& spec : listen_specs)\n"
         "        if (const auto a = parse_ip_addr(spec_host(spec)))\n"
         "            add(*a);",
         "    for (const auto& spec : listen_specs)\n"
         "        static_cast<void>(spec);")]),
    # -- the transport, the admin check and the routes
    ("29-transport-maps-unknown-to-a-refusal", TRANSPORT, [
        ("        warn_own_addresses_unknown(request.url);\n"
         "        out.core = core_of(OutcomeReason::DestinationResolverBusy);",
         "        warn_own_addresses_unknown(request.url);\n"
         "        out.core = core_of(OutcomeReason::DestinationRefused);")]),
    ("30-transport-drops-the-rules", TRANSPORT, [
        ("lookup, pool, cfg.address_rules.get());", "lookup, pool, nullptr);")]),
    ("31-refused-warning-not-throttled", TRANSPORT, [
        (THROTTLE + "        spdlog::warn(\"OutboundTransport: send to {}: destination refused",
         "    if (true)\n        spdlog::warn(\"OutboundTransport: send to {}: destination refused")]),
    ("32-unknown-warning-not-throttled", TRANSPORT, [
        (THROTTLE + "        spdlog::warn(\"OutboundTransport: send to {}: this server's network interfaces",
         "    if (true)\n        spdlog::warn(\"OutboundTransport: send to {}: this server's network interfaces")]),
    ("33-judge-host-drops-the-rules", ADMIN, [
        ("    return judge_origin(host_port_of(spec), std::move(lookup), pool, rules);",
         "    return judge_origin(host_port_of(spec), std::move(lookup), pool, nullptr);")]),
    ("34-judge-token-host-drops-the-rules", ADMIN, [
        ("    return judge_origin(host_port(spec.oauth.token_host, spec.oauth.token_port), std::move(lookup),\n"
         "                        pool, rules);",
         "    return judge_origin(host_port(spec.oauth.token_host, spec.oauth.token_port), std::move(lookup),\n"
         "                        pool, nullptr);")]),
    ("35-route-judges-the-host-without-rules", ROUTES, [
        ("ob::judge_host(spec, deps_.lookup, deps_.resolver_pool, deps_.address_rules.get())",
         "ob::judge_host(spec, deps_.lookup, deps_.resolver_pool, nullptr)")]),
    ("36-route-judges-the-token-host-without-rules", ROUTES, [
        ("ob::judge_token_host(spec, deps_.lookup, deps_.resolver_pool,\n"
         "                                     deps_.address_rules.get())",
         "ob::judge_token_host(spec, deps_.lookup, deps_.resolver_pool,\n"
         "                                     nullptr)")]),
    ("37-route-unknown-set-is-not-a-503", ROUTES, [
        (HOST_ARM, HOST_ARM.replace("spec.slug, 503,", "spec.slug, 400,")),
        (TOKEN_ARM, TOKEN_ARM.replace("spec.slug, 503,", "spec.slug, 400,"))]),
    ("38-route-unknown-set-is-not-retryable", ROUTES, [
        (HOST_ARM, HOST_ARM.replace("false, true, {});", "false, false, {});")),
        (TOKEN_ARM, TOKEN_ARM.replace("false, true, {});", "false, false, {});"))]),
    ("39-route-unknown-set-not-logged", ROUTES, [
        (HOST_ARM, HOST_ARM.replace("            warn_own_addresses_unavailable(spec.slug);\n", ""))]),
    ("40-route-warning-not-throttled", ROUTES, [
        ("        static RefusalThrottle throttle;\n"
         "        if (throttle.admit(static_cast<std::int64_t>(std::hash<std::string>{}(slug))))",
         "        static RefusalThrottle throttle;\n"
         "        if (true)")]),
    # -- the CRL source check
    ("41-crl-unknown-set-read-as-empty", CRL, [
        ("    if (!addrs) {\n        spdlog::error(\"revocation source: this server's own addresses",
         "    if (false) {\n        spdlog::error(\"revocation source: this server's own addresses"),
        ("    ctx.own = std::move(*addrs);",
         "    ctx.own = addrs ? std::move(*addrs) : std::set<net::IpAddr>{};")]),
    ("42-crl-unknown-set-counted-as-dns-busy", CRL, [
        ('        ctx.degrade("own_addresses_unavailable");', '        ctx.degrade("dns_busy");')]),
    # -- the classifier twins
    ("43-metadata-block-narrowed-back", EGRESS, [
        ("        const bool aws = a[0] == 0xfd && a[1] == 0x00 && a[2] == 0x0e && a[3] == 0xc2;",
         "        const bool aws = a[0] == 0xfd && a[1] == 0x00 && a[2] == 0x0e && a[3] == 0xc2 &&\n"
         "                         zeros(4, 14) && a[14] == 0x02 && a[15] == 0x54;")]),
    ("44-server-and-agent-differ", AGENT, [
        ("    if (a0 == 192 && a1 == 0 && a2 == 0 && a[3] == 192)",
         "    if (a0 == 192 && a1 == 0 && a2 == 0 && a[3] == 193)")]),
]
# Mutants whose killing case needs Postgres: they run only when YUZU_TEST_POSTGRES_DSN is set.
NEEDS_PG = {"37-route-unknown-set-is-not-a-503", "38-route-unknown-set-is-not-retryable",
            "39-route-unknown-set-not-logged", "40-route-warning-not-throttled",
            "35-route-judges-the-host-without-rules", "36-route-judges-the-token-host-without-rules",
            "41-crl-unknown-set-read-as-empty", "42-crl-unknown-set-counted-as-dns-busy"}


class CompileFailed(RuntimeError):
    def __init__(self, rel, stderr):
        super().__init__(f"compile of {rel} failed:\n{stderr[:3000]}")
        self.rel, self.stderr = rel, stderr


class Killed(Exception):
    """The mutant was caught by something other than a counted failing case."""


class Build:
    """The compile and link commands of an existing build directory, retargeted to a copy."""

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
        lines = (self.dir / "build.ninja").read_text().split("\n")
        start = next(i for i, ln in enumerate(lines) if ln.startswith("build tests/yuzu_server_tests:"))
        args = next(ln for ln in lines[start + 1:] if ln.lstrip().startswith("LINK_ARGS"))
        self.link_args = shlex.split(args.split("=", 1)[1])

    def compile(self, rel, tree, out):
        entry = self.commands.get(rel) or self.commands[BORROW["tests" if rel.startswith("tests/") else "src"]]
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
                for d in COPIED_DIRS:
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


_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*[<"]([^">]+)[">]', re.M)
_header_index = {}
_closures = {}


def include_closure(rel):
    """The basenames of every project include of `rel` (quoted or in angle brackets), transitively:
    a cheap text scan of the real tree, enough to tell which units a header patch can reach."""
    if not _header_index:
        for d in COPIED_DIRS:
            for path in (REPO / d).rglob("*"):
                if path.suffix in (".hpp", ".h"):
                    _header_index.setdefault(path.name, []).append(path)
    if rel in _closures:
        return _closures[rel]
    seen, todo = set(), [(REPO / rel).read_text(errors="replace")]
    while todo:
        for name in _INCLUDE_RE.findall(todo.pop()):
            base = Path(name).name
            if base in seen:
                continue
            seen.add(base)
            todo.extend(p.read_text(errors="replace") for p in _header_index.get(base, []))
    _closures[rel] = seen
    return seen


def affected_units(target):
    """The units a patch to `target` can change: that file itself for a .cpp, every unit that
    includes it (transitively) for a header."""
    if target.endswith(".cpp"):
        return {target}
    return {rel for rel in SOURCES + TESTS if Path(target).name in include_closure(rel)}


def patch(text, patches, name):
    for old, new in patches:
        if text.count(old) != 1:
            raise ValueError(f"{name}: anchor found {text.count(old)} times: {old[:60]!r}")
        text = text.replace(old, new)
    return text


def hashes():
    files = [REPO / t for t in TESTS + SOURCES]
    files += [REPO / f for f in {m[1] for m in MUTANTS}]
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def check_anchors():
    """Read-only: every anchor must occur exactly once in the real file."""
    bad = 0
    for name, target, patches in MUTANTS:
        path = REPO / target
        text = path.read_text() if path.exists() else None
        for old, _ in patches:
            n = -1 if text is None else text.count(old)
            if n != 1:
                bad += 1
                print(f"{name}: anchor found {n} times in {target}: {old[:70]!r}")
    print("anchors ok" if not bad else f"{bad} anchor(s) wrong")
    return 0 if not bad else 1


def build_and_run(build, args, work, name, target, patches, cache, run_args=()):
    """(case count, failed count, skipped count) of the patched copy; raises otherwise. `cache`
    holds the baseline objects, reused for every unit the patch cannot reach."""
    tree = work / name
    for d in COPIED_DIRS:
        shutil.copytree(REPO / d, tree / d, ignore=shutil.ignore_patterns("*.cpp") if d == "tests/unit" else None)
    for rel in TESTS:
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / rel, tree / rel)
    if target:
        path = tree / target
        path.write_text(patch(path.read_text(), patches, name))
    objects, todo = [], []
    affected = affected_units(target) if target else set(SOURCES + TESTS)
    for rel in SOURCES + TESTS:
        reuse = rel in cache and target is not None and rel not in affected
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
    run = subprocess.run([str(exe), *run_args], capture_output=True, text=True, timeout=900)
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
    ap = argparse.ArgumentParser()
    ap.add_argument("--check-anchors", action="store_true")
    ap.add_argument("--baseline-only", action="store_true",
                    help="build and run the unmodified copy only, then stop")
    ap.add_argument("--build", type=Path)
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--report")
    args = ap.parse_args()
    if args.check_anchors:
        return check_anchors()
    if args.build is None:
        ap.error("--build is required")
    before = hashes()
    selected = [m for m in MUTANTS if args.only in m[0]]
    if not selected and not args.baseline_only:
        print("no mutant matches --only")
        return 2
    commit = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True,
                            text=True).stdout.strip()
    dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain"], capture_output=True,
                           text=True).stdout.strip()
    lines = [f"commit {commit}" + (" (tree NOT clean)" if dirty else " (clean tree)")]

    def note(line):
        print(line, flush=True)
        lines.append(line)

    build = Build(args.build)
    dsn = bool(os.environ.get("YUZU_TEST_POSTGRES_DSN"))
    run_args = () if dsn else ("~[pg]",)
    ok = True
    not_run = 0
    with tempfile.TemporaryDirectory(prefix="yuzu_test_mut_") as td:
        work, cache = Path(td), {}
        cases, failed, skipped = build_and_run(build, args, work, "baseline", None, [], cache,
                                               run_args)
        note(f"baseline: {cases} cases, {failed} failed, {skipped} skipped"
             + ("" if dsn else " (the [pg] cases are excluded: YUZU_TEST_POSTGRES_DSN is not set)"))
        if failed or skipped or not cases:
            ok = False
        elif args.baseline_only:
            note("BASELINE ONLY: no mutant was run")
        else:
            for name, target, patches in selected:
                if name in NEEDS_PG and not dsn:
                    not_run += 1
                    note(f"{name}: NOT RUN (its killing case needs YUZU_TEST_POSTGRES_DSN)")
                    continue
                try:
                    n, f, _ = build_and_run(build, args, work, name, target, patches, cache,
                                            run_args)
                    verdict = (f"KILLED (run, {f} cases failed)" if n == cases and f
                               else f"SURVIVED ({n} cases, {f} failed)")
                except Killed as e:
                    verdict = f"KILLED ({e})"
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
                    verdict = f"ERROR: {e}"
                ok = ok and verdict.startswith("KILLED")
                note(f"{name}: {verdict}")
                shutil.rmtree(work / name, ignore_errors=True)
    if hashes() != before:
        note("ERROR: a real source file changed during the run")
        ok = False
    scope = ("BASELINE ONLY" if args.baseline_only
             else "PARTIAL RUN" if args.only or not_run else "ALL MUTANTS KILLED")
    if not_run:
        ok = False
        note(f"PARTIAL RUN: {not_run} mutant(s) not run, they need YUZU_TEST_POSTGRES_DSN")
    note(scope if ok else "FAILED")
    if args.report:
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
