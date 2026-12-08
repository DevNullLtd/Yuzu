#!/usr/bin/env python3
"""Tripwire: only `auth_db.cpp` may WRITE the OIDC administrator-group fact (#5182).

`auth.users.idp_admin_group` / `idp_admin_asserted_at` record whether the user's last OIDC
sign-in resolved administrator by group (and when, on the database clock). The fact is meaningful
only because ONE statement writes it: the `upsert_sso_identity` upsert in
`server/core/src/auth_db.cpp`, run on every OIDC sign-in, in both the insert arm and the
`ON CONFLICT ... DO UPDATE` arm. A second writer (an admin route, a SCIM handler, a fixture
helper shipped in production code, a second upsert in another store) could assert the fact
without a sign-in, so this test fails when either half regresses:

  1. A string literal under server/ other than `server/core/src/auth_db.cpp` writes either
     column: an `UPDATE [auth.]users ... SET` whose SET list names it, an
     `INSERT INTO [auth.]users (...)` whose column list names it, the SET list of an
     `INSERT ... ON CONFLICT ... DO UPDATE SET`, or a MERGE / ALTER TABLE / COPY of the users
     table that names it. READS (a SELECT, a WHERE clause) are not writes and are allowed:
     a later consumer reads the fact through its own query owner.
  2. `auth_db.cpp` no longer writes the fact in both arms (an INSERT column list AND an
     `ON CONFLICT ... DO UPDATE SET` list, each naming both columns). A tripwire that scans
     nothing is a green light for a deleted write.

Comments and prose are ignored (only string literals are scanned, by the tokenizer of
tests/test_rbac_query_owner_seam.py). UNDETECTED (known gaps): SQL assembled from fragments at
runtime, a stored procedure or trigger, an `INSERT ... SELECT` whose column list is built
elsewhere, a table name built from a `{}` format argument, and a write from a file outside
server/. Run `--selftest` to run only the fixtures. Wired into tests/meson.build (suite 'docs')
and docs-lint.yml.
"""
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_rbac_query_owner_seam as seam  # noqa: E402  (tokenizer and users-table patterns)

REPO_ROOT = Path(__file__).resolve().parent.parent
WRITER = "server/core/src/auth_db.cpp"
COLUMNS = ("idp_admin_group", "idp_admin_asserted_at")
_COL = re.compile(r'(?<![\w])(?:' + "|".join(COLUMNS) + r')(?![\w])', re.IGNORECASE)
_INSERT_COLS = re.compile(
    r"INSERT\s+INTO\s+" + seam._USERS_TABLE + r"\s*\((?P<cols>[^)]*)\)", re.IGNORECASE
)
_OTHER_WRITES = re.compile(
    r"(?:MERGE\s+INTO|ALTER\s+TABLE|COPY)\s+" + seam._USERS_TABLE + r"[^;]*", re.IGNORECASE
)


def _names(text: str) -> set:
    return {m.group(0).lower() for m in _COL.finditer(text)}


def _set_lists(lit: str):
    for pattern in (seam._UPDATE_USERS, seam._UPSERT_USERS):
        for m in pattern.finditer(lit):
            yield seam._SET_LIST_END.split(m.group("set"), maxsplit=1)[0]


def fact_writes(lit: str) -> dict:
    """The kinds of write to the fact columns a literal contains: a dict kind -> columns."""
    lit = seam.strip_sql_comments(lit.replace('\\"', '"'))
    found = {}
    for set_list in _set_lists(lit):
        if _names(set_list):
            found.setdefault("update_set", set()).update(_names(set_list))
    for m in _INSERT_COLS.finditer(lit):
        if _names(m.group("cols")):
            found.setdefault("insert_columns", set()).update(_names(m.group("cols")))
    for m in _OTHER_WRITES.finditer(lit):
        if _names(m.group(0)):
            found.setdefault("ddl_or_bulk", set()).update(_names(m.group(0)))
    return found


def file_writes(text: str) -> dict:
    out = {}
    for lit in seam.literals(text):
        for kind, cols in fact_writes(lit).items():
            out.setdefault(kind, set()).update(cols)
    return out


def _selfcheck() -> None:
    # Explicit raises, not `assert`: python3 -O strips asserts.
    writes = {
        "update": 'UPDATE auth.users SET idp_admin_group = $1 WHERE id = $2',
        "update, second column": 'UPDATE auth.users SET a = 1, idp_admin_asserted_at = now()',
        "update, bare table, alias": 'UPDATE users u SET u.idp_admin_group = NULL',
        "update, tuple": 'UPDATE auth.users SET (idp_admin_group, idp_admin_asserted_at) = '
                        '(NULL, NULL)',
        "update, quoted": 'UPDATE "auth"."users" SET "idp_admin_group" = $1',
        "update, comment inside": 'UPDATE auth.users /* c */ SET idp_admin_group = $1',
        "insert": 'INSERT INTO auth.users(username, idp_admin_group) VALUES ($1, $2)',
        "insert, spaced": 'INSERT INTO auth.users ( username , idp_admin_asserted_at ) '
                          'VALUES ($1, now())',
        "upsert set": 'INSERT INTO auth.users(username) VALUES ($1) ON CONFLICT (username) '
                      'DO UPDATE SET idp_admin_group = excluded.idp_admin_group',
        "merge": 'MERGE INTO auth.users u USING t ON u.id = t.id WHEN MATCHED THEN UPDATE SET '
                 'idp_admin_group = t.g',
        "alter": 'ALTER TABLE auth.users ADD COLUMN idp_admin_group TEXT',
        "copy": 'COPY auth.users (username, idp_admin_group) FROM STDIN',
    }
    for name, text in writes.items():
        if not fact_writes(text):
            raise SystemExit(f"selfcheck: the fact-write scan missed: {name}")
    reads = (
        'SELECT idp_admin_group FROM auth.users WHERE id = $1',
        'SELECT 1 FROM auth.users WHERE idp_admin_group = $1 AND idp_admin_asserted_at > now()',
        'UPDATE auth.users SET last_login_at = now() WHERE idp_admin_group = $1',
        'UPDATE auth.users SET role = $1 WHERE idp_admin_asserted_at IS NOT NULL',
        'UPDATE auth.users SET last_login_at = now() RETURNING idp_admin_group',
        'UPDATE auth.users SET last_login_at = now() /* idp_admin_group = $1 */ WHERE id = $2',
        'UPDATE auth.users SET last_login_at = now() -- idp_admin_group = $1\n WHERE id = $2',
        'INSERT INTO auth.users(username) VALUES ($1) RETURNING idp_admin_group',
        'UPDATE auth.user_prefs SET idp_admin_group = $1',
        'UPDATE auth.users SET not_idp_admin_group = $1',
        'SELECT u.idp_admin_group FROM auth.users u FOR UPDATE',
    )
    for text in reads:
        if fact_writes(text):
            raise SystemExit(f"selfcheck: the fact-write scan over-matched: {text!r}")
    src = (
        '// UPDATE auth.users SET idp_admin_group = $1\n'
        '/* INSERT INTO auth.users(idp_admin_group) */\n'
        'const char* a = "SELECT idp_admin_group FROM auth.users";\n'
    )
    if file_writes(src):
        raise SystemExit("selfcheck: a comment or a read was counted as a write")
    adjacent = 'const char* a = "UPDATE auth.users SET " "idp_admin_group = $1";\n'
    if "update_set" not in file_writes(adjacent):
        raise SystemExit("selfcheck: the fact-write scan must see adjacent literals")
    raw = 'const char* a = R"sql(UPDATE auth.users SET idp_admin_asserted_at = now())sql";\n'
    if "update_set" not in file_writes(raw):
        raise SystemExit("selfcheck: the fact-write scan must see raw string literals")
    # The writer file's own shape: both arms name both columns.
    good = (
        'const char* a = "INSERT INTO auth.users(username, idp_admin_group, idp_admin_asserted_at) '
        'VALUES ($1, $2, now()) ON CONFLICT (username) DO UPDATE SET idp_admin_group = '
        'excluded.idp_admin_group, idp_admin_asserted_at = excluded.idp_admin_asserted_at";\n'
    )
    if writer_problem(file_writes(good)) is not None:
        raise SystemExit("selfcheck: a complete writer was refused")
    if writer_problem({}) is None:
        raise SystemExit("selfcheck: a writer with no fact write was accepted")
    one_arm = (
        'const char* a = "INSERT INTO auth.users(username, idp_admin_group, idp_admin_asserted_at) '
        'VALUES ($1, $2, now())";\n'
    )
    if writer_problem(file_writes(one_arm)) is None:
        raise SystemExit("selfcheck: a writer with only the insert arm was accepted")


def writer_problem(writes: dict):
    """Why `auth_db.cpp`'s own writes are not the two-arm, two-column upsert; None when they are."""
    for kind, label in (("insert_columns", "INSERT column list"),
                        ("update_set", "ON CONFLICT ... DO UPDATE SET list")):
        missing = set(COLUMNS) - writes.get(kind, set())
        if missing:
            return f"no {label} naming {sorted(missing)!r}"
    return None


def main() -> int:
    _selfcheck()
    if "--selftest" in sys.argv[1:]:
        print("OK: selftest")
        return 0
    failures = []
    tracked = subprocess.run(
        ["git", "ls-files", "--", "server"],
        cwd=REPO_ROOT, capture_output=True, text=True, check=True,
    ).stdout.splitlines()
    if WRITER not in tracked:
        failures.append(f"{WRITER} is not tracked; the seam scan has nothing to check")
    scanned = 0
    for rel in tracked:
        if not rel.endswith((".cpp", ".hpp", ".h", ".cc")):
            continue
        scanned += 1
        writes = file_writes((REPO_ROOT / rel).read_text(encoding="utf-8", errors="replace"))
        if rel == WRITER:
            problem = writer_problem(writes)
            if problem:
                failures.append(
                    f"{rel}: the OIDC sign-in upsert must write the administrator-group fact in "
                    f"both arms; {problem}"
                )
        elif writes:
            failures.append(
                f"{rel}: writes the OIDC administrator-group fact "
                f"({sorted(k for k in writes)!r}, columns "
                f"{sorted(set().union(*writes.values()))!r}); only {WRITER} may (#5182)"
            )
    if failures:
        print("FAIL: the OIDC administrator-group fact write seam regressed (#5182):")
        print("\n".join("  " + f for f in failures))
        return 1
    print(f"OK: only {WRITER} writes {', '.join(COLUMNS)} ({scanned} source file(s) scanned)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
