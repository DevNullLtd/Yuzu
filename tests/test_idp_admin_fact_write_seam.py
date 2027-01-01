#!/usr/bin/env python3
"""Tripwire: who may WRITE the OIDC administrator-group fact (#5182).

`auth.users.idp_admin_group` / `idp_admin_asserted_at` record whether an OIDC sign-in
resolved the user administrator by group (and when, on the database clock). The fact is meaningful
only because ONE statement writes it: the `upsert_sso_identity` upsert in
`server/core/src/auth_db.cpp`, run on every OIDC sign-in, in both the insert arm and the
`ON CONFLICT ... DO UPDATE` arm. A second writer (an admin route, a SCIM handler, a fixture
helper shipped in production code, a second upsert in another store) could assert the fact
without a sign-in. The other allowed writes are CLEARs: `clear_sso_admin_fact` (auth_db.cpp, a
sign-in that resolved `user`) and, on deactivation, the soft delete
`soft_delete_user_in_txn` in `server/core/src/auth_db_sql_helpers.hpp` sets both columns to NULL.
This test fails when any of four parts regresses:

  1. A string literal under server/ other than those two files writes either
     column: an `UPDATE [auth.]users ... SET` whose SET list names it, an
     `INSERT INTO [auth.]users (...)` whose column list names it, the SET list of an
     `INSERT ... ON CONFLICT ... DO UPDATE SET`, or a MERGE / ALTER TABLE / COPY of the users
     table that names it. READS (a SELECT, a WHERE clause) are not writes and are allowed:
     a later consumer reads the fact through its own query owner.
  2. `auth_db.cpp` no longer writes the fact in both arms (an INSERT column list AND an
     `ON CONFLICT ... DO UPDATE SET` list, each naming both columns). A tripwire that scans
     nothing is a green light for a deleted write.
  3. `auth_db_sql_helpers.hpp` writes the fact anywhere but inside `soft_delete_user_in_txn`,
     writes anything but NULL there, or no longer clears both columns there.
  4. `AuthDB::upsert_sso_identity` has other than exactly TWO non-test production calls under
     server/, both in `server/core/src/auth.cpp` (the definition in auth_db.cpp and the
     declaration in auth_db.hpp excluded), or either call passes other than all six arguments.
     The two are `AuthManager::provision_sso_identity` (OIDC, passing the resolved group) and
     `AuthManager::provision_saml_identity` (SAML, passing an explicit empty string because a SAML
     sign-in asserts no administrator-group fact). The sixth (`idp_admin_group`) defaults to
     empty, which CLEARS the fact, so a caller that omits it rather than passing it on purpose
     would silently demote the stored record on every sign-in it handles.

Comments and prose are ignored (only string literals are scanned for the writes, and only code
for the callers, by the tokenizer of tests/test_rbac_query_owner_seam.py). A literal's escaped
whitespace (`\\n`, `\\t`, `\\r`) is read as the whitespace it is. UNDETECTED (known gaps): SQL
assembled from fragments at runtime, a stored procedure or trigger, an `INSERT ... SELECT` whose
column list is built elsewhere, a table name built from a `{}` format argument, a write from a
file outside server/ or with an extension this scan does not list, a second writer inside
`auth_db.cpp` itself (only the file as a whole is checked for the two arms), and a call through a
wrapper that renames `upsert_sso_identity`. The caller scan also misses a non-direct reference to
the method (`(db->upsert_sso_identity)(...)`, `std::invoke(&AuthDB::upsert_sso_identity, ...)`,
`std::bind`), and the argument check counts arguments only: a literal `""` sixth argument passes
and clears the fact. Run `--selftest` to run only the fixtures. Wired
into tests/meson.build (suite 'docs') and docs-lint.yml.
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_rbac_query_owner_seam as seam  # noqa: E402  (tokenizer and users-table patterns)

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts" / "ci"))
import bounded_git  # noqa: E402  (bounded git listing, #9637)
WRITER = "server/core/src/auth_db.cpp"
CLEARER = "server/core/src/auth_db_sql_helpers.hpp"
CLEARER_FUNCTION = "std::optional<bool> soft_delete_user_in_txn("
SOURCE_SUFFIXES = (".cpp", ".hpp", ".h", ".cc", ".cxx", ".ipp", ".inl", ".mm")
UPSERT_CALLER = "server/core/src/auth.cpp"
UPSERT_ARGC = 6  # principal, iss, sub, display_name, source, idp_admin_group
UPSERT_CALLS = 2  # the OIDC provisioner and the SAML provisioner, both in UPSERT_CALLER
_UPSERT_CALL = re.compile(r"\bupsert_sso_identity\s*\(")
COLUMNS = ("idp_admin_group", "idp_admin_asserted_at")
_COL = re.compile(r'(?<![\w])(?:' + "|".join(COLUMNS) + r')(?![\w])', re.IGNORECASE)
_INSERT_COLS = re.compile(
    r"INSERT\s+INTO\s+" + seam._USERS_TABLE + r"""(?:\s+AS\s+"?\w+"?)?\s*\((?P<cols>[^)]*)\)""",
    re.IGNORECASE,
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
    lit = lit.replace('\\"', '"')
    # An escaped newline, tab or carriage return in a C++ literal is whitespace to the SQL parser;
    # read it as such before the comment strip so a `--` comment still ends at the escaped newline.
    lit = lit.replace("\\n", "\n").replace("\\r", "\n").replace("\\t", " ")
    lit = seam.strip_sql_comments(lit)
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


def _arg_count(text: str, open_paren: int) -> int:
    """Top-level arguments of the call whose `(` is at `open_paren`; 0 when it never closes."""
    depth, count, seen = 0, 0, False
    for ch in text[open_paren:]:
        if ch in "([{":
            depth += 1
            if depth == 1:
                continue
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return count + 1 if seen else 0
        elif ch == "," and depth == 1:
            count += 1
            continue
        if depth >= 1 and not ch.isspace():
            seen = True
    return 0


def upsert_calls(src: str) -> list:
    """Argument counts of every CALL of `upsert_sso_identity` in code (comments and string
    literals dropped); a definition (`AuthDB::name(`) or a declaration (`<return type> name(`)
    is not a call."""
    text = seam.code(src)
    out = []
    for m in _UPSERT_CALL.finditer(text):
        before = text[:m.start()].rstrip()
        if before.endswith("::") or (before.endswith(">") and not before.endswith("->")):
            continue
        out.append(_arg_count(text, m.end() - 1))
    return out


def caller_problems(files: dict) -> list:
    """`files` maps a repo-relative path to its text; why the production callers of
    `upsert_sso_identity` are not exactly two (the OIDC and SAML provisioners), in
    UPSERT_CALLER, passing every argument."""
    calls = [(rel, argc) for rel, text in sorted(files.items()) for argc in upsert_calls(text)]
    if calls == [(UPSERT_CALLER, UPSERT_ARGC)] * UPSERT_CALLS:
        return []
    if not calls:
        return [f"no call of upsert_sso_identity found; {UPSERT_CALLER} must make the "
                f"{UPSERT_CALLS} calls"]
    return [
        f"upsert_sso_identity must have exactly {UPSERT_CALLS} production calls, both in "
        f"{UPSERT_CALLER}, each passing all {UPSERT_ARGC} arguments (the last, idp_admin_group, defaults to empty and CLEARS the "
        f"stored fact); found {calls!r}"
    ]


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
        "insert, alias": 'INSERT INTO auth.users AS u (username, idp_admin_group) VALUES ($1, $2)',
        "insert, alias, bare table": 'INSERT INTO users AS u(idp_admin_asserted_at) VALUES (now())',
        "insert, quoted alias": 'INSERT INTO "auth"."users" AS "u" (username, idp_admin_group) '
                                'VALUES ($1, $2)',
        "update, escaped newline": 'UPDATE auth.users\\nSET idp_admin_group = $1',
        "update, escaped tab": 'UPDATE\\tauth.users\\tSET\\tidp_admin_group = $1',
        "update, escaped newline after a comment":
            'UPDATE auth.users SET a = 1 -- note\\n, idp_admin_group = $1',
        "insert, escaped newline":
            'INSERT INTO auth.users\\n(username, idp_admin_group)\\nVALUES ($1, $2)',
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
        'INSERT INTO auth.users AS u (username) VALUES ($1) RETURNING u.idp_admin_group',
        'UPDATE auth.users SET last_login_at = now() -- idp_admin_group = $1\\n WHERE id = $2',
        'UPDATE auth.users SET last_login_at = now()\\nWHERE idp_admin_group = $1',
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
    _selfcheck_clearer()
    _selfcheck_callers()


def _selfcheck_clearer() -> None:
    def helper(set_list: str, outside: str = "") -> str:
        return (
            "inline std::optional<bool> soft_delete_user_in_txn(PGconn* c) {\n"
            f'    q("UPDATE auth.users SET is_active = FALSE, " "{set_list} " "WHERE username = $1");\n'
            "    return true;\n}\n" + outside
        )

    cleared = "idp_admin_group = NULL, idp_admin_asserted_at = NULL"
    if clearer_problem(helper(cleared)) is not None:
        raise SystemExit("selfcheck: the clear in the soft delete was refused")
    stray = 'const char* x = "UPDATE auth.users SET idp_admin_group = NULL";\n'
    refused = {
        "one column only": helper("idp_admin_group = NULL"),
        "no clear": helper("updated_at = now()"),
        "an asserted group": helper("idp_admin_group = $2, idp_admin_asserted_at = NULL"),
        "an asserted time": helper("idp_admin_group = NULL, idp_admin_asserted_at = now()"),
        "a write outside the function": helper(cleared, stray),
        "no function": stray,
    }
    for name, text in refused.items():
        if clearer_problem(text) is None:
            raise SystemExit(f"selfcheck: the clear scan accepted {name}")


def _selfcheck_callers() -> None:
    good = (
        'void f() { auto r = auth_db_->upsert_sso_identity(principal, iss, sub, display_name,\n'
        '                                                  "oidc", idp_admin_group); }\n'
    )
    saml = (
        'void g() { auto r = auth_db_->upsert_sso_identity(principal, entity, name_id, display,\n'
        '                                                  "saml", std::string()); }\n'
    )
    definition = (
        'std::expected<void, AuthDBError> AuthDB::upsert_sso_identity(const std::string& p,\n'
        '    const std::string& iss, const std::string& sub, const std::string& d,\n'
        '    const std::string& s, const std::string& g) { return {}; }\n'
    )
    declaration = (
        'std::expected<void, AuthDBError> upsert_sso_identity(const std::string& p,\n'
        '    const std::string& iss, const std::string& sub, const std::string& d,\n'
        '    const std::string& s, const std::string& g = {});\n'
    )
    prose = (
        '// auth_db_->upsert_sso_identity(a, b, c);\n'
        '/* db.upsert_sso_identity(a); */\n'
        'const char* t = "upsert_sso_identity(x)";\n'
    )
    base = {UPSERT_CALLER: good + saml, WRITER: definition,
            "server/core/include/yuzu/server/auth_db.hpp": declaration,
            "server/core/src/notes.cpp": prose}
    if caller_problems(base):
        raise SystemExit("selfcheck: the one allowed caller was refused")
    five = good.replace('"oidc", idp_admin_group', '"oidc"') + saml
    saml_five = good + saml.replace(', std::string()', '')
    nested = good.replace("idp_admin_group)", "pick({a, b}, f(c, d)))") + saml
    if caller_problems({**base, UPSERT_CALLER: nested}):
        raise SystemExit("selfcheck: nested commas were counted as arguments")
    refused = {
        "the OIDC call omits the defaulted argument": {**base, UPSERT_CALLER: five},
        "the SAML call omits the defaulted argument": {**base, UPSERT_CALLER: saml_five},
        "a third caller in another file": {**base, "server/core/src/other.cpp": good},
        "a third call in the one file": {**base, UPSERT_CALLER: good + saml + good},
        "only one of the two calls": {**base, UPSERT_CALLER: good},
        "the callers moved": {**{k: v for k, v in base.items() if k != UPSERT_CALLER},
                              "server/core/src/other.cpp": good + saml},
        "no caller at all": {k: v for k, v in base.items() if k != UPSERT_CALLER},
        "a dot call with one argument": {**base, "server/core/src/o.cpp":
                                         'void g() { db.upsert_sso_identity(p); }\n'},
        "an unterminated call": {**base, UPSERT_CALLER: 'void g() { x->upsert_sso_identity(a, b'},
    }
    for name, files in refused.items():
        if not caller_problems(files):
            raise SystemExit(f"selfcheck: the caller scan accepted {name}")


def clearer_problem(text: str):
    """Why the helper header's writes are not exactly the clear inside the soft delete; None when
    they are."""
    start = text.find(CLEARER_FUNCTION)
    end = text.find("\n}\n", start) if start >= 0 else -1
    if end < 0:
        return f"{CLEARER_FUNCTION}...) not found"
    body, rest = text[start:end], text[:start] + text[end:]
    if file_writes(rest):
        return "writes the fact outside soft_delete_user_in_txn"
    writes = file_writes(body)
    if writes != {"update_set": set(COLUMNS)}:
        return f"soft_delete_user_in_txn must clear {sorted(COLUMNS)!r} and nothing else; {writes!r}"
    for lit in seam.literals(body):
        if not fact_writes(lit):
            continue
        for col in COLUMNS:
            values = re.findall(r"\b" + col + r"\s*=\s*([^,]*?)\s*(?=,|\bWHERE\b|$)", lit)
            if values != ["NULL"]:
                return f"soft_delete_user_in_txn must set {col} to NULL; found {values!r}"
    return None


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
    # Only the source files are read, so only a skip-worktree one of them is refused.
    tracked = bounded_git.ls_files(REPO_ROOT, "--", "server", reads=lambda rel: rel.endswith(SOURCE_SUFFIXES))
    if WRITER not in tracked:
        failures.append(f"{WRITER} is not tracked; the seam scan has nothing to check")
    scanned = 0
    sources = {}
    for rel in tracked:
        if not rel.endswith(SOURCE_SUFFIXES):
            continue
        scanned += 1
        text = (REPO_ROOT / rel).read_text(encoding="utf-8", errors="replace")
        sources[rel] = text
        writes = file_writes(text)
        if rel == WRITER:
            problem = writer_problem(writes)
            if problem:
                failures.append(
                    f"{rel}: the OIDC sign-in upsert must write the administrator-group fact in "
                    f"both arms; {problem}"
                )
        elif rel == CLEARER:
            problem = clearer_problem(text)
            if problem:
                failures.append(f"{rel}: {problem}")
        elif writes:
            failures.append(
                f"{rel}: writes the OIDC administrator-group fact "
                f"({sorted(k for k in writes)!r}, columns "
                f"{sorted(set().union(*writes.values()))!r}); only {WRITER} (and the clear in "
                f"{CLEARER}) may (#5182)"
            )
    if CLEARER not in sources:
        failures.append(f"{CLEARER} is not tracked; the clear on deactivation is unchecked")
    failures.extend(caller_problems(sources))
    if failures:
        print("FAIL: the OIDC administrator-group fact write seam regressed (#5182):")
        print("\n".join("  " + f for f in failures))
        return 1
    print(f"OK: only {WRITER} writes {', '.join(COLUMNS)} and only the soft delete in {CLEARER} "
          f"clears them ({scanned} source file(s) scanned)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
