#!/usr/bin/env python3
"""#11194 tripwire: no shipped code calls OpenSSL's "classic" CONF API.

OpenSSL's CONF_set_nconf sets the static default_CONF_method on first use with
no lock (crypto/conf/conf_lib.c, 3.6.5). X509V3_EXT_conf_nid and its siblings
call it on every use, so two threads building a certificate or a CRL at once
race on that static. The X509V3_EXT_nconf_* functions take a CONF directly and
never touch it.

A unit test cannot guard this: TSan reports the race only when the first use in
the process is itself concurrent, and any earlier single-threaded call hides it.
Hence a text check, which does not depend on test order.

Scope: the trees that ship (server, agents, common, sdk, gateway). Test fixtures under
tests/ still use the classic calls. This is a name check only: it cannot see an
OpenSSL function that calls CONF_set_nconf internally and is not listed here.
Only a line that starts with `//` is skipped: a name in a block comment, or in a
comment after code, still fails. Wired into tests/meson.build (suite
'docs') and docs-lint.yml.
"""
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts" / "ci"))
import bounded_git  # noqa: E402  (bounded git listing, #9637)

ROOTS = ["server", "agents", "common", "sdk", "gateway"]
EXTS = (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hxx", ".mm", ".m", ".ipp")
# The public functions that call CONF_set_nconf in normal use in 3.6.5, and
# CONF_set_default_method, which writes the static itself. Not covered: NCONF_load* calls
# CONF_free when a file does not parse.
PATTERN = re.compile(
    r"\b(?:X509V3_EXT_(?:conf|conf_nid|add_conf|CRL_add_conf|REQ_add_conf)"
    r"|X509V3_set_conf_lhash"
    r"|CONF_(?:set_nconf|set_default_method|load|load_fp|load_bio|get_section|get_string"
    r"|get_number|free|dump_fp|dump_bio))\b"
)
# The file with both real call sites: it must be among the files read.
MUST_READ = "server/core/src/x509_ca.cpp"


def hits_in(text: str) -> list[int]:
    return [
        n
        for n, line in enumerate(text.splitlines(), 1)
        if not line.lstrip().startswith("//") and PATTERN.search(line)
    ]


def unread_roots(read) -> list[str]:
    """The ROOTS with no file in `read`: a root missing from the listing is not a clean root."""
    return [r for r in ROOTS if not any(rel.startswith(r + "/") for rel in read)]


def _selfcheck() -> None:
    # Explicit raises, not `assert`: python3 -O strips asserts.
    for s in (
        "ext{X509V3_EXT_conf_nid(nullptr, ctx, nid, v)};",
        "X509V3_EXT_conf (a, b, c, d);",
        "X509V3_EXT_add_conf(a, b, c, d);",
        "X509V3_EXT_CRL_add_conf(a, b, c, d);",
        "X509V3_EXT_REQ_add_conf(a, b, c, d);",
        "auto fp = &CONF_set_nconf; // trailing comment",
        "CONF_load(nullptr, path, &eline);",
        "CONF_free(lhash);",
        "CONF_set_default_method(m);",
    ):
        if hits_in(s) != [1]:
            raise SystemExit(f"selfcheck: failed to match {s!r}")
    for s in (
        "X509V3_EXT_nconf_nid(nullptr, ctx, nid, v)",
        "X509V3_EXT_nconf(nullptr, ctx, name, v)",
        "X509V3_EXT_add_nconf(conf, ctx, section, cert)",
        "NCONF_load(conf, path, &eline); NCONF_free(conf);",
        "  // X509V3_EXT_conf_nid is not used here",
    ):
        if hits_in(s):
            raise SystemExit(f"selfcheck: wrongly matched {s!r}")
    # `sdkx/` and `server/sdk/` are not the `sdk` root.
    if unread_roots([f"{r}/a.cpp" for r in ROOTS]) or unread_roots(
        ["server/sdk/a.h", "agents/a.h", "common/a.h", "sdkx/a.h", "gateway/a.h"]
    ) != ["sdk"]:
        raise SystemExit("selfcheck: unread_roots is wrong")


def main() -> int:
    _selfcheck()
    tracked = bounded_git.ls_files(REPO_ROOT, "--", *ROOTS, reads=lambda rel: rel.endswith(EXTS))
    read = set()
    hits = []
    for rel in tracked:
        p = REPO_ROOT / rel
        if not rel.endswith(EXTS) or not p.is_file():
            continue
        lines = p.read_text(encoding="utf-8", errors="replace")
        read.add(rel)
        hits += [f"{rel}:{n}" for n in hits_in(lines)]
    if MUST_READ not in read:
        print(f"FAIL: {MUST_READ} was not read; if it moved, update MUST_READ")
        return 1
    if missing := unread_roots(read):
        print(f"FAIL: no source file was read under {missing}; if a root moved, update ROOTS")
        return 1
    if hits:
        print(
            "FAIL: OpenSSL classic CONF call(s) in shipped code. They set an\n"
            "unsynchronised static on first use, a data race when certificates are\n"
            "built concurrently (#11194). Use the X509V3_EXT_nconf_* or NCONF_* form:"
        )
        print("\n".join(hits))
        return 1
    print(f"OK: no OpenSSL classic CONF calls in {len(read)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
