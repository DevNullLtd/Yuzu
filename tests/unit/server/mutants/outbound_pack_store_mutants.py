#!/usr/bin/env python3
"""Mutation suite for the store of outbound request packs: the migration (the checks, keys and
triggers of the two tables and the guard function), the schema check at open (each probe line), the
one recording call `record_shipped` (the look-up before the insert, the insert, the definitions, the
look-up after it, the comparison of what is stored with the server's copy, the answer for each
outcome, the faults, the isolation level, the commit), the start call `record_shipped_packs` (what
counts as a mismatch, the gauge, the log lines, what stops the start), the two reads `list` and `get`
(the order, the limit and the total, the digest comparison, the definition rows, the check of every
column of a row and what the log names of an odd one, the time in UTC) and the views of the stored
packs (outbound_pack_admin.cpp: the fields of each audience, the comparison of the stored columns
and definition rows with the pack, what the log names of a damaged version, the fault code, the
names and refusals of the read errors, `source_note`).

The import of a pack file has three parts, and each is mutated: the store's `import_pack` with its
look-up and `holds_pack` (the name rule, the lock, the look-up, the limit, the insert, the read
back, the commit), the checks and texts of an import in outbound_pack_admin.cpp
(`check_pack_import`, the refusal table, the audit details) and the POST handler in
outbound_pack_routes.cpp (the gates in their order, the checks, the two administrator decisions, the
audit rows, the answers).

Each mutant is one patch (or a few, in one file) applied to a COPY of the server sources in a fresh
temporary directory. The source under test (the pack store) and the test file that judges it are
compiled with the compile commands of an existing build directory, the runner's own main, and
linked against that build's libraries; only those objects come from the copy. The real files are
only ever read: their SHA-256 is checked before and after.

The binary runs only the cases that carry the tag of the suite (the case filter below). The
baseline is run with the same filter, so a mutant's case count is compared with the baseline's
count for the SAME filter.

One binary holds every suite: the three pack sources (store, admin, routes), the runner's main and
the three test files (test_outbound_pack_store.cpp, test_outbound_pack_admin.cpp,
test_outbound_pack_routes.cpp) are compiled with the compile commands of the build directory and
linked with the LINK_ARGS of its `yuzu_server_tests` target, which name the archives
`libyuzu_server_routes.a` and `libyuzu_server_core.a` in one link group. The objects of the copy
come first on the link line, so each symbol a patched source defines is taken from it and the
archive member of the same name is never pulled. The routes test builds real gates (AuthRoutes
over Postgres, an RBAC store, an API token store) from its own headers, and every other symbol it
needs is in those two archives, so no other test file is compiled or linked. A mutant of
outbound_pack_routes.cpp recompiles that one file; every other object is the baseline's.


  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill. The test case each mutant is expected to be killed by
    is named in the list below and printed with its verdict; a mutant killed by another case is
    still killed, and the name is then the one to fix.

Left out, and why:
  * Removing any ONE of the three terms that compare a stored pack with the server's copy (the
    digest, the bytes, the digest being the bytes' own) changes nothing: any two imply the third.
    The three mutants that keep one term only are in the list.
  * A key's valid-index test in the keys-and-checks probe (`indisvalid`): an invalid index on a
    constraint cannot be made without a superuser, so no test reaches it.
  * The plpgsql language test of the trigger probe: no other language is installed on the test
    database.
  * `NOT a.attisdropped` in the columns probe: a dropped column's row is renamed, so no expected
    text matches it, and the probe is not exact.
  * The look-up's row-count bound (`rows <= 2`): three rows imply more than one row of the version
    or of the digest, which the next test refuses, so the bound changes nothing.
  * The insert answering more than one row or another column count, and the look-ups answering
    other columns than the statements name: no database state does it (the suite header says so).
  * The isolation level of `get`: the pack row and its definition rows are read in one snapshot, and
    no test can make a writer commit between the two statements, so no mutant of it is killed.
  * A fault while the import handler builds the answer of a stored pack: a case reaches the
    handler's catch through a store that raises (206), and no seam makes the answer's own code
    raise, so that the building is inside the try block is pinned by the source scan 23 of
    tests/test_outbound_seam_lexical.py, which carries its own mutants.
  * The `Location` header removed in that catch: no case sets it before a throw.
  * The not-open test at the start of `list` and `get`: a store that is not open has no usable
    connection either, so the steps after it give the same answer.
  * A check replaced by another expression under the same name: the keys-and-checks probe reads only
    that a validated check of the name exists, so no test closes the store on it.
  * `holds_pack`: the terms for the source, the name and the version are implied by the look-up's
    own flag (`flag(0, 13)` is "the imported row of this name and version", and a row for which it
    is false is Damaged before `holds_pack` is asked); the digest term is implied by `same`, which
    is the digest's own comparison; the size term is implied by the bytes (`size_bytes` is
    octet_length of the content, and the row's digest is the digest of its content and equals the
    import's, so the bytes are the import's). Removing any one of them changes nothing.
  * The look-up's `(digest && !flag(0, 15))`: a row whose digest is the import's and whose bytes
    are not, while the digest is the bytes' own (`flag(0, 16)`), needs a SHA-256 collision.
  * The insert's `!id` and `*id < 1` after RETURNING: the statement answers one numeric row, and an
    identity column starts at 1.
  * The foreign-key trigger probe being exact: the database makes exactly the four internal
    triggers of that constraint and no statement adds a fifth, so no test reaches it. The probe's
    test of the function's schema is covered (a superuser repoints one to a function of the same
    name in another schema).
  * The parser answering `Internal` in the stored-pack view (`pack_view` then answers
    StoreUnavailable and logs it): no input makes `parse_pack` fail inside, and the view has no seam
    to make it, so no case reaches it and its test is not mutated.
  * The form of the list's total (a scalar subquery, not a window): both answer the same, and only
    the plan differs, so no case tells them apart.
  * The whole-number test of the id in the log of an odd row: the id column is a bigint, so its text
    is always a whole number; the test is defence against a changed statement. The `Z` test of the
    time is the same: the statement's format fixes the last character.
  * The bytes read for one version not fitting the row's length, the commit's own message in `get`,
    and a statement of `list` or `get` that answers another number of columns or rows: no database
    state makes them happen.
  * The row-count test of the definition rows in `get` (`PQntuples(rows) != definition_count`:
    the count is a subquery of the same snapshot) and the test that the list's total is not below
    the rows read (`*total >= rows`: a count of the whole table cannot be below a LIMITed read): no
    database state makes either fail, so neither is mutated.
  * A column with no check of its own and no value that fails it (`definition_count`, the name, the
    source reference, the recorder, the build): the odd-row check reads the other columns only.

The cases need Postgres: YUZU_TEST_POSTGRES_DSN must be set whenever a selected mutant (or the
baseline) runs, as the cases skip without it and a mutant would survive by skipping
(docs/postgres-store-playbook.md step 7). The cases that switch an internal trigger of the foreign
key off need a superuser role; for any other role they report as skipped, and a baseline with a
skipped case does not pass.

Not a meson test: it is run by hand, one C++ build at a time:
  YUZU_TEST_POSTGRES_DSN=... nice -n 19 python3 -I <this file> --build DIR --report FILE

usage: outbound_pack_store_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
                                      [--baseline-only] [--check-anchors] [--list]
--build is a configured and built meson directory whose source tree is at the commit under test
(configured with the test file below, so that compile_commands.json names it).
Exit 0 only when the baseline passes and every selected mutant is killed.

  --baseline-only   build, link and run the unmodified copy, print its case count, and stop (no
                    mutant). Run it as soon as the suite is written or changed, before a final run:
                      YUZU_TEST_POSTGRES_DSN=... nice -n 19 python3 -I \\
                        tests/unit/server/mutants/outbound_pack_store_mutants.py \\
                        --build build-linux --baseline-only --report FILE
  --check-anchors   no build and no database: resolve every patch of every mutant against the real
                    files (an anchor that is not found exactly once is an ERROR, and so is a patch
                    that changes nothing). Needs no --build.
  --list            no build: print each mutant with its suites and expected test case.
"""
import argparse
import concurrent.futures
import hashlib
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
SRC = "server/core/src"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


SIBLING = _load("outbound_request_mutants_sibling", HERE / "outbound_request_mutants.py")
Build = SIBLING.Build  # the compile and link commands of an existing build directory

SOURCES = (f"{SRC}/outbound_pack_store.cpp", f"{SRC}/outbound_pack_admin.cpp",
           f"{SRC}/outbound_pack_routes.cpp")

# suite name -> (test file, case filter)
SUITES = {
    "store": ("test_outbound_pack_store", "[outbound_pack_store]"),
    "admin": ("test_outbound_pack_admin", "[outbound_pack_admin]"),
    "routes": ("test_outbound_pack_routes", "[outbound_pack_routes]"),
}
TESTS = ("tests/unit/test_runner_main.cpp", "tests/unit/server/test_outbound_pack_store.cpp",
         "tests/unit/server/test_outbound_pack_admin.cpp",
         "tests/unit/server/test_outbound_pack_routes.cpp")

STORE_CPP = "outbound_pack_store.cpp"
ADMIN_CPP = "outbound_pack_admin.cpp"
ROUTES_CPP = "outbound_pack_routes.cpp"

# The test cases the mutants are expected to be killed by (the names of the cases).
T_MIGRATED = "pack store[pg]: a fresh database is migrated and a second open changes nothing"
T_COLUMNS = ("pack store[pg]: a new version is stored once with every column and its definitions "
             "in order")
T_CLASSES = "pack store[pg]: each guarantee class is stored by its name, and no class as empty"
T_ALREADY = "pack store[pg]: a second call is AlreadyStored and changes no row"
T_SHIPPED = "pack store[pg]: the shipped packs of this build record cleanly"
T_BYTES = ("pack store[pg]: the bytes come back exactly and two versions of one name both stay")
T_RACE = "pack store[pg]: two stores recording at once leave one row and both answer"
T_REFUSED = ("pack store[pg]: a refused pack writes nothing, and the parse comes before the "
             "database")
T_PARTWAY = "pack store[pg]: a failure part way leaves neither the pack nor its definitions"
T_NOCHANGE = "pack store[pg]: the database refuses to change or remove a row in either table"
T_ALONE = "pack store[pg]: each table refuses a change or a removal on its own"
T_PACKROW = "pack store[pg]: the database refuses a pack row that does not hold together"
T_ONEVERSION = ("pack store[pg]: the database refuses a second row for one version and a repeated "
                "digest")
T_DEFROW = "pack store[pg]: the database refuses a definition row that does not hold together"
T_IMPORTED = ("pack store[pg]: an imported row with a shipped name and version does not block the "
              "shipped pack")
T_OTHERBYTES = ("pack store[pg]: the same name and version with other bytes is a mismatch, and "
                "nothing is written")
T_KEYROW = ("pack store[pg]: the row of the version is the one compared when another row holds "
            "the server's bytes")
T_ALTERED = "pack store[pg]: stored bytes that were altered under the same digest are a mismatch"
T_DIGEST = ("pack store[pg]: a stored digest that is not the server's is a mismatch even when the "
            "bytes are equal")
T_HELD = ("pack store[pg]: the server's bytes held by an imported entry are a mismatch with no "
          "stored digest")
T_COUNTED = ("pack store[pg]: a mismatch is counted, logged by name and both digests, and the "
             "start goes on")
T_LOGBYTES = ("pack store[pg]: a log line of a mismatch holds no byte of the stored or shipped "
              "pack")
T_COUNT = "pack store[pg]: a pack that matches is not counted, and the count is of packs"
T_FAULT = "pack store[pg]: a database fault is Database, and the start call returns false"
T_BUILD = ("pack store[pg]: a database written by another build keeps its build string, and a "
           "restored one without rows records with this build's")
T_START = ("pack store[pg]: the start call records every pack, and a pack that cannot be parsed "
           "fails it")
T_TRIGGER = "pack store[pg]: a missing or switched-off trigger leaves the store closed"
T_OTHERTRIGGER = "pack store[pg]: a trigger that is not the migration's leaves the store closed"
T_GUARD = "pack store[pg]: a guard function that is not the migration's leaves the store closed"
T_KEYS = "pack store[pg]: a dropped or unvalidated key or check leaves the store closed"
T_COLUMN = ("pack store[pg]: a dropped column or a column of another kind leaves the store "
            "closed")
T_STAMPED = ("pack store[pg]: a schema stamped as migrated whose tables are gone leaves the store "
             "closed")
T_SEQUENCE = ("pack store[pg]: an id sequence behind the stored ids is a database fault, not a "
              "mismatch")
T_NOLOCK = "pack store[pg]: a start whose packs are all stored takes no lock"
T_NOID = ("pack store[pg]: a start that stores nothing new uses no id, and a new pack uses one")
T_WAIT = ("pack store[pg]: a call that waits for another server's uncommitted row ends as "
          "AlreadyStored")
T_INFO = "pack store[pg]: a pack that matches is logged with its digest, and a mismatch is not"
T_WRONG = ("pack store[pg]: a write that goes wrong part way is a database fault and leaves "
           "nothing")
T_TRIGGERLOG = ("pack store[pg]: the log names a trigger that is added, switched off or changed in "
                "mode")
T_FKGOOD = "pack store[pg]: the foreign key has the four internal triggers the probe expects"
T_FKOFF = ("pack store[pg]: an internal trigger of the foreign key that is off or not ordinary "
           "leaves the store closed")
T_IDENT = ("pack store[pg]: an identity or a default that is not the migration's leaves the store "
           "closed")
T_RD_EMPTY = ("pack store[pg]: an empty store is an empty list with a total of 0, and no id is "
              "found")
T_RD_BYTES = ("pack store[pg]: a recorded pack is listed and opened with every column and its "
              "exact bytes")
T_RD_ODD = ("pack store[pg]: bytes that are not text come back exactly, and the pack reads as "
            "unreadable")
T_RD_IMPORTED = ("pack store[pg]: an imported row shows with its fields and the time in UTC, and a "
                 "pack the parser refuses is listed and opened")
T_RD_ORDER = "pack store[pg]: the list is newest first, limited to 1000 with the total of all"
T_RD_ALTERED = ("pack store[pg]: bytes that do not match the stored digest are Damaged, logged by "
                "id and digests")
T_RD_ODDROW = ("pack store[pg]: a row the table's writer does not make is Damaged, logged by its "
               "id and column")
T_FKSCHEMA = ("pack store[pg]: an internal trigger of the foreign key that runs a function of the "
              "same name outside pg_catalog leaves the store closed")
T_RD_FAIL = "pack store[pg]: a read that fails is StoreUnavailable and never an empty answer"
A_ERRORS = "pack admin: every read error has a name and a refusal"
A_LIST = ("pack admin: the list view has the fields of its audience and says when it is cut")
A_ONE = "pack admin: one version shows its definitions, and REST also shows the path"
A_MCP = "pack admin: the MCP view leaves out what a person wrote and says so"
A_DAMAGED = "pack admin: rows that are not the pack's are Damaged for either audience"
A_NAME = ("pack admin: a name, version, pack format or registry version that is not the pack's is "
          "Damaged")
A_LOG = ("pack admin: a damaged version is logged by its id and the part that differs, never a "
         "value")
A_UNREADABLE = "pack admin: a pack the parser refuses is shown as unreadable with its rows"
T_OTHERKEY = ("pack store[pg]: a key on other columns, or a foreign key that cascades, leaves the "
              "store closed")

# the import: the store
I_CLOSED = ("pack import: a closed store refuses, and a name without the prefix is refused first")
I_NEW = ("pack import[pg]: a new pack is stored with every column, its definitions and its exact "
         "bytes")
I_TWICE = "pack import[pg]: the same bytes twice keep the first importer and add no row"
I_CLASH = ("pack import[pg]: the same version with other bytes is refused with the stored digest")
I_LIMIT = "pack import[pg]: the 200th imported version is stored and the 201st is refused"
I_WAIT = ("pack import[pg]: an import that waits for the lock reads what the holder committed")
I_TIMEOUT = ("pack import[pg]: a held import lock ends the wait in about 3 seconds as "
             "StoreUnavailable")
I_TURNS = ("pack import[pg]: imports on one store object take turns and the second holds no "
           "connection while it waits")
I_TURN_LIMIT = ("pack import[pg]: an import that gets no turn within 4 seconds stores nothing and "
                "is logged by digest")
I_WARN = ("pack import[pg]: a call that adds the 160th imported version logs the count, and one "
          "that adds the 159th or adds nothing does not")
I_AFTER_COMMIT = ("pack import[pg]: a fault after the commit is an unknown outcome, and the same file "
                  "again is already stored")
I_TIMEOUT_LOCAL = ("pack import[pg]: the import's lock timeout does not stay on the pooled "
                   "connection")
I_NAME_FIRST = ("pack import[pg]: a name without custom_ is refused before a connection is taken")
I_STATEMENT = "pack import[pg]: a failure at a statement stores neither table's rows"
I_DAMAGED = ("pack import[pg]: rows that do not agree with each other or with the pack are "
             "Damaged")
I_FORMAT = ("pack import[pg]: a stored version of another pack format is Damaged and nothing "
            "changes")
I_READ_BACK = ("pack import[pg]: a row read back with another recorder, origin or build is "
               "Damaged and stores nothing")
I_TWO_ROWS = ("pack import[pg]: a version's row with other bytes and a second row that holds "
              "the digest are Damaged")
# the import: the checks and texts
AI_ACCEPTED = ("pack admin: a sound file is accepted, with its bytes borrowed and its origin "
               "kept")
AI_SIZE = "pack admin: the size limit is exact and is the first check"
AI_SHA = ("pack admin: sha256 must be given once, as 64 hex digits, before the origin is read")
AI_ORIGIN = "pack admin: origin must be given once, as 1 to 200 printable ASCII bytes"
AI_DIGEST = ("pack admin: a digest that is not the body's is refused with both, before the "
             "parser")
AI_NAME = "pack admin: an imported pack's name must start with custom_"
AI_TEXTS = ("pack admin: the attempt and success texts carry the fields, and a caller's text is "
            "made log-safe")
AI_REFUSAL = "pack admin: every refusal text names its reason, and only what it may"
AI_ERRORS = "pack admin: every import error has a name, a status, a blame and texts"
AI_NOTE = "pack admin: source_note says where a version came from, for both audiences"
# the import: the POST handler
R_NEW = ("outbound pack import: a new pack is 201, in the order of the handler, with its two "
         "rows")
R_REFUSALS = ("outbound pack import: each refusal before the store answers its status and reason, "
              "writes one row and stores nothing")
R_TYPES = ("outbound pack import: the two accepted content types, with parameters and any case")
R_MAY_NOT = ("outbound pack import: a caller that may not import is refused in its own way, "
             "before anything is read")
R_ADMIN = ("outbound pack import: a caller who is not an administrator is refused, and when the "
           "decision cannot be made that is a 503")
R_CROSS = ("outbound pack import: a cross-site cookie write and a stale MFA proof store "
           "nothing")
R_DEMOTED = ("outbound pack import: an administrator demoted between the two checks stores "
             "nothing")
R_LOST_ATTEMPT = ("outbound pack import: a lost attempted row is a 503 and the store is not "
                  "called")
R_ANSWERS = ("outbound pack import: each answer of the store is its status, its reason and its "
             "row")
R_LOST_RESULT = "outbound pack import: a lost result row keeps the 2xx and says so"
R_RAISES = ("outbound pack import: a store that raises is an unknown outcome, and says nothing of "
            "it")
R_PLACE = ("outbound pack import: the parser's refusal names its code and its place, or its code "
           "alone")

# --- patch helpers: each returns a function text -> text that raises ValueError on a bad anchor ---
def replace_once(old, new):
    """Replace the one occurrence of `old` in the file."""
    def fn(text):
        if text.count(old) != 1:
            raise ValueError(f"anchor found {text.count(old)} times: {old[:70]!r}")
        return text.replace(old, new)
    return fn


def in_region(anchor, end, old, new):
    """Replace the one occurrence of `old` in the region that starts at the one occurrence of
    `anchor` and ends at the first `end` after it (a whole function)."""
    def fn(text):
        if text.count(anchor) != 1:
            raise ValueError(f"region anchor found {text.count(anchor)} times: {anchor[:70]!r}")
        start = text.index(anchor)
        stop = text.find(end, start)
        if stop < 0:
            raise ValueError(f"the region of {anchor[:50]!r} has no end {end!r}")
        region = text[start:stop]
        if region.count(old) != 1:
            raise ValueError(f"anchor found {region.count(old)} times in the region of "
                             f"{anchor[:50]!r}: {old[:70]!r}")
        return text[:start] + region.replace(old, new) + text[stop:]
    return fn


def drop_not_null_from_expected_columns(text):
    """Every expected column text loses its ' not null'."""
    new, n = re.subn(r'("(?:pack|definition)\.[a-z_]+ [a-z ]+?) not null((?: identity always|'
                     r' default now\(\))?)",', r'\1\2",', text)
    if n != 17:
        raise ValueError(f"expected 17 column texts, found {n}")
    return new


def foreign_key_functions_become_one_name(text):
    """The four expected foreign-key trigger texts name one function, as the mutated probe prints."""
    new, n = re.subn(r'"((?:definition|pack):)RI_FKey_[a-z_]+(:O)",', r'"\1f\2",', text)
    if n != 4:
        raise ValueError(f"expected 4 foreign key trigger texts, found {n}")
    return new


def key_texts_become_check(text):
    """Every expected key text is just CHECK, which is what the mutated probe prints for a key."""
    new, n = re.subn(r'("(?:pack|definition):[a-z_]+:)(?:PRIMARY KEY|UNIQUE|FOREIGN KEY)[^"]*",',
                     r'\1CHECK",', text)
    if n != 6:
        raise ValueError(f"expected 6 key texts, found {n}")
    return new


# Pieces of the source text, written as they stand in it (a C++ string literal, one per line).
DIGEST_CHECK = '"  CONSTRAINT pack_digest_matches_content CHECK (digest = sha256(content)),"'
SIZE_CHECK = '"  CONSTRAINT pack_content_size CHECK (octet_length(content) BETWEEN 1 AND 1048576),"'
SOURCE_CHECK = '"  CONSTRAINT pack_source_known CHECK (source IN (\'shipped\',\'imported\')),"'
RECORDER_CHECK = '"    CHECK ((source = \'shipped\') = (recorded_by = \'\')),"'
VERSION_CHECK = '"  CONSTRAINT pack_version_positive CHECK (version >= 1),"'
REGISTRY_CHECK = '"  CONSTRAINT pack_registry_version_positive CHECK (registry_version >= 1)"'
KEY_SNV = '"  CONSTRAINT pack_source_name_version_key UNIQUE (source, name, version),"'
KEY_SNV_EXPECTED = '"pack:pack_source_name_version_key:UNIQUE (source, name, version)",'
KEY_DIGEST = '"  CONSTRAINT pack_digest_key UNIQUE (digest),"'
KEY_DIGEST_EXPECTED = '"pack:pack_digest_key:UNIQUE (digest)",'
KEY_POSITION = '"  CONSTRAINT definition_pack_position_key UNIQUE (pack_id, position),"'
KEY_POSITION_EXPECTED = '"definition:definition_pack_position_key:UNIQUE (pack_id, position)",'
FKEY = '"  CONSTRAINT definition_pack_id_fkey FOREIGN KEY (pack_id) REFERENCES pack (id),"'
FKEY_EXPECTED = '"definition:definition_pack_id_fkey:FOREIGN KEY (pack_id) REFERENCES pack(id)",'
EFFECT_CHECK = '"  CONSTRAINT definition_effect_known CHECK (effect IN (\'read\',\'mutation\')),"'
CLASS_CHECK = ('"    CHECK (guarantee_class IN (\'\',\'receiver_dedup\',\'none\',\'probe_reconcile\'))"')
TRUNCATE_TRIGGER = ('"CREATE TRIGGER " +\n'
                    '               t + "_no_truncate BEFORE TRUNCATE ON " + t +\n'
                    '               " FOR EACH STATEMENT EXECUTE FUNCTION '
                    'pack_store_refuse_change();";')
TRUNCATE_EXPECTED_PACK = '    "pack:pack_no_truncate:34:O:true",\n'
TRUNCATE_EXPECTED_DEFINITION = '    "definition:definition_no_truncate:34:O:true",\n'
CHANGE_TRIGGER = '"_no_change BEFORE UPDATE OR DELETE ON "'
CHANGE_EXPECTED_PACK = '"pack:pack_no_change:27:O:true",'
CHANGE_EXPECTED_DEFINITION = '"definition:definition_no_change:27:O:true",'
GUARD_RAISE = ('"  RAISE EXCEPTION \'outbound_pack_store: % on % is refused\', TG_OP, '
               'TG_TABLE_NAME\\n"\n'
               '    "    USING ERRCODE = \'integrity_constraint_violation\';\\n"')
SAME = ('look.same = look.stored_digest == digest_hex && text_at(res, key_at, 2) == "t" &&\n'
        '                    text_at(res, key_at, 3) == "t";')
INSERT_FAULT = ('spdlog::error("OutboundPackStore: {}", failure(added, "pack insert failed"));\n'
                '                return std::unexpected(Fault::Database);')
MISSING_LOG = ('spdlog::error("OutboundPackStore: missing or altered ({}): {}", probe.what, '
               'want);\n'
               '                intact = false;')
FOUND_LOG = ('::yuzu::log_key_token(have));\n'
             '                    intact = false;')
MISMATCH_LOG_TAIL = ('record->stored_digest.empty() ? "none" : record->stored_digest,\n'
                     '                          record->shipped_digest);')
STILL_NEITHER = "if (!inserted && look->held == Held::Nothing) {"
STATE_FROM_LOOK = ('            if (look->same)\n'
                   '                record.state = inserted ? PackRecordState::Added : '
                   'PackRecordState::AlreadyStored;')
LEASE_FAULT = ('spdlog::error("OutboundPackStore: {} {}: no database connection ({})", '
               'record.name,\n'
               '                          version, pool_.last_error());\n'
               '            return std::unexpected(Fault::Database);')
CLASS_PUSH = ('classes.emplace_back(def.guarantee ? name(guarantee_class(*def.guarantee))\n'
              '                                           : std::string_view{});')
FILE_BUILD = 'content_hex, std::string{file}, std::string{build}});'
FORMAT_CHECK = '"  CONSTRAINT pack_format_positive CHECK (pack_format >= 1),"'
PROBE_BODY = "AND p.prosrc = $1 AND p.proconfig = ARRAY['search_path=pg_catalog, pg_temp'] "

# name, suites that can kill it, test case expected to kill it, [(file under server/core/src, patch)]
MUTANTS = [
    # --- the migration: the checks of the pack table ---
    # 01 a digest that is not the bytes' own is accepted
    ("01-migration-digest-check-accepts-any-digest", ("store",), T_PACKROW, [
        (STORE_CPP, replace_once(DIGEST_CHECK,
                                 '"  CONSTRAINT pack_digest_matches_content CHECK (true),"'))]),
    # 02 a pack one byte over the limit is accepted
    ("02-migration-size-limit-is-one-byte-more", ("store",), T_PACKROW, [
        (STORE_CPP, replace_once("BETWEEN 1 AND 1048576)", "BETWEEN 1 AND 1048577)"))]),
    # 03 an empty pack is accepted
    ("03-migration-size-check-accepts-an-empty-pack", ("store",), T_PACKROW, [
        (STORE_CPP, replace_once("BETWEEN 1 AND 1048576)", "BETWEEN 0 AND 1048576)"))]),
    # 04 a source of another name is accepted
    ("04-migration-source-check-accepts-another-source", ("store",), T_PACKROW, [
        (STORE_CPP, replace_once(SOURCE_CHECK,
                                 '"  CONSTRAINT pack_source_known CHECK (source IN '
                                 '(\'shipped\',\'imported\',\'bundled\')),"'))]),
    # 05 a shipped pack with a recorder, or an imported one without, is accepted
    ("05-migration-recorder-check-accepts-any-pair", ("store",), T_PACKROW, [
        (STORE_CPP, replace_once(RECORDER_CHECK, '"    CHECK (true),"'))]),
    # 06 a version of zero is accepted
    ("06-migration-version-check-accepts-zero", ("store",), T_PACKROW, [
        (STORE_CPP, replace_once(VERSION_CHECK,
                                 '"  CONSTRAINT pack_version_positive CHECK (version >= 0),"'))]),
    # 07 a registry version of zero is accepted
    ("07-migration-registry-check-accepts-zero", ("store",), T_PACKROW, [
        (STORE_CPP, replace_once(REGISTRY_CHECK,
                                 '"  CONSTRAINT pack_registry_version_positive CHECK '
                                 '(registry_version >= 0)"'))]),

    # 07b a pack format of zero is accepted
    ("07b-migration-format-check-accepts-zero", ("store",), T_PACKROW, [
        (STORE_CPP, replace_once(FORMAT_CHECK,
                                 '"  CONSTRAINT pack_format_positive CHECK (pack_format >= 0),"'))]),

    # --- the migration: the keys and the checks of the definition table (the schema check is
    # patched with each, so that the store still opens) ---
    # 08 a second row of one name and version is accepted, whatever its source
    ("08-migration-version-key-is-on-name-and-version", ("store",), T_ONEVERSION + "; " + T_IMPORTED, [
        (STORE_CPP, replace_once(KEY_SNV, '"  CONSTRAINT pack_source_name_version_key UNIQUE '
                                          '(name, version),"')),
        (STORE_CPP, replace_once(KEY_SNV_EXPECTED, '"pack:pack_source_name_version_key:UNIQUE '
                                                   '(name, version)",'))]),
    # 09 the same name, version and source twice is accepted
    ("09-migration-no-version-key", ("store",), T_ONEVERSION, [
        (STORE_CPP, replace_once(KEY_SNV, '')),
        (STORE_CPP, replace_once(KEY_SNV_EXPECTED, ''))]),
    # 10 the same bytes under two entries are accepted
    ("10-migration-no-digest-key", ("store",), T_ONEVERSION + "; " + T_HELD, [
        (STORE_CPP, replace_once(KEY_DIGEST, '')),
        (STORE_CPP, replace_once(KEY_DIGEST_EXPECTED, ''))]),
    # 11 two definitions at one position are accepted
    ("11-migration-no-position-key", ("store",), T_DEFROW, [
        (STORE_CPP, replace_once(KEY_POSITION, '')),
        (STORE_CPP, replace_once(KEY_POSITION_EXPECTED, ''))]),
    # 12 a definition of a pack that is not there is accepted
    ("12-migration-no-foreign-key", ("store",), T_DEFROW, [
        (STORE_CPP, replace_once(FKEY, '')),
        (STORE_CPP, replace_once(FKEY_EXPECTED, ''))]),
    # 13 an effect outside the two is accepted
    ("13-migration-effect-check-accepts-another-effect", ("store",), T_DEFROW, [
        (STORE_CPP, replace_once(EFFECT_CHECK,
                                 '"  CONSTRAINT definition_effect_known CHECK (effect IN '
                                 '(\'read\',\'mutation\',\'write\')),"'))]),
    # 14 a guarantee class outside the list is accepted
    ("14-migration-class-check-accepts-another-class", ("store",), T_DEFROW, [
        (STORE_CPP, replace_once(CLASS_CHECK,
                                 '"    CHECK (guarantee_class IN (\'\',\'receiver_dedup\',\'none\','
                                 '\'probe_reconcile\',\'other\'))"'))]),

    # --- the migration: the triggers and the guard function ---
    # 15 a truncate of either table is accepted
    ("15-migration-no-truncate-trigger", ("store",), T_ALONE + "; " + T_NOCHANGE, [
        (STORE_CPP, replace_once(TRUNCATE_TRIGGER, '"";')),
        (STORE_CPP, replace_once(TRUNCATE_EXPECTED_PACK, '')),
        (STORE_CPP, replace_once(TRUNCATE_EXPECTED_DEFINITION, ''))]),
    # 16 a delete of a row is accepted (the trigger covers an update only)
    ("16-migration-trigger-covers-update-only", ("store",), T_ALONE + "; " + T_NOCHANGE, [
        (STORE_CPP, replace_once(CHANGE_TRIGGER, '"_no_change BEFORE UPDATE ON "')),
        (STORE_CPP, replace_once(CHANGE_EXPECTED_PACK, '"pack:pack_no_change:19:O:true",')),
        (STORE_CPP, replace_once(CHANGE_EXPECTED_DEFINITION,
                                 '"definition:definition_no_change:19:O:true",'))]),
    # 17 an update of a row is accepted (the trigger covers a delete only)
    ("17-migration-trigger-covers-delete-only", ("store",), T_ALONE + "; " + T_NOCHANGE, [
        (STORE_CPP, replace_once(CHANGE_TRIGGER, '"_no_change BEFORE DELETE ON "')),
        (STORE_CPP, replace_once(CHANGE_EXPECTED_PACK, '"pack:pack_no_change:11:O:true",')),
        (STORE_CPP, replace_once(CHANGE_EXPECTED_DEFINITION,
                                 '"definition:definition_no_change:11:O:true",'))]),
    # 18 the guard function lets the change through
    ("18-guard-function-lets-the-change-through", ("store",), T_NOCHANGE + "; " + T_ALONE, [
        (STORE_CPP, replace_once(GUARD_RAISE, '"  RETURN COALESCE(NEW, OLD);\\n"'))]),
    # 19 the guard function drops the change without an error
    ("19-guard-function-drops-the-change-silently", ("store",), T_NOCHANGE + "; " + T_ALONE, [
        (STORE_CPP, replace_once(GUARD_RAISE, '"  RETURN NULL;\\n"'))]),

    # --- the schema check at open ---
    # 20 the check is not run
    ("20-open-skips-the-schema-check", ("store",),
     T_TRIGGER + "; " + T_KEYS + "; " + T_COLUMN + "; " + T_STAMPED, [
        (STORE_CPP, replace_once("if (!schema_intact(lease.get()))\n        return;",
                                 "if (false)\n        return;"))]),
    # 21 a missing or altered object is logged and the store still opens
    ("21-schema-check-only-logs-a-missing-object", ("store",),
     T_TRIGGER + "; " + T_KEYS + "; " + T_COLUMN, [
        (STORE_CPP, replace_once(MISSING_LOG, MISSING_LOG.replace("\n                intact = false;", "")))]),
    # 22 an extra trigger is accepted
    ("22-trigger-probe-accepts-an-extra-trigger", ("store",), T_OTHERTRIGGER, [
        (STORE_CPP, replace_once("        if (probe.exact) {\n", "        if (false) {\n"))]),
    ("22b-trigger-probe-is-not-exact", ("store",), T_OTHERTRIGGER, [
        (STORE_CPP, replace_once("kExpectedTriggers, true, true}", "kExpectedTriggers, false, true}"))]),
    # 23 a trigger that is switched off or fires only for a replica is accepted
    ("23-trigger-probe-ignores-whether-it-is-enabled", ("store",), T_TRIGGER, [
        (STORE_CPP, replace_once("|| g.tgenabled::text || ':'", "|| 'O'::text || ':'"))]),
    # 24 a trigger with another event or level is accepted
    ("24-trigger-probe-ignores-the-trigger-kind", ("store",), T_OTHERTRIGGER, [
        (STORE_CPP, replace_once("(g.tgtype & 127)::text",
                                 "CASE WHEN (g.tgtype & 32) = 32 THEN '34' ELSE '27' END"))]),
    # 25 a trigger with a WHEN clause is accepted
    ("25-trigger-probe-ignores-a-when-clause", ("store",), T_OTHERTRIGGER, [
        (STORE_CPP, replace_once("(g.tgqual IS NULL AND ", "(true AND "))]),
    # 26 a guard function of another name is accepted
    ("26-trigger-probe-ignores-the-function-name", ("store",), T_GUARD, [
        (STORE_CPP, replace_once("p.proname = 'pack_store_refuse_change' AND p.pronamespace",
                                 "true AND p.pronamespace"))]),
    # 27 a guard function in another schema is accepted
    ("27-trigger-probe-ignores-the-function-schema", ("store",), T_GUARD, [
        (STORE_CPP, replace_once("AND p.pronamespace = t.relnamespace ", ""))]),
    # 28 a guard function with another body is accepted
    ("28-trigger-probe-ignores-the-function-body", ("store",), T_GUARD, [
        (STORE_CPP, replace_once("AND p.prosrc = $1 AND", "AND $1::text IS NOT NULL AND"))]),
    # 29 a guard function with no pinned search path is accepted
    ("29-trigger-probe-ignores-the-search-path", ("store",), T_GUARD, [
        (STORE_CPP, replace_once("AND p.proconfig = ARRAY['search_path=pg_catalog, pg_temp'] ",
                                 ""))]),
    # 30 a security definer guard function is accepted
    ("30-trigger-probe-ignores-security-definer", ("store",), T_GUARD, [
        (STORE_CPP, replace_once("AND NOT p.prosecdef ", ""))]),
    # 31 a check or key that was never validated is accepted
    ("31-key-probe-ignores-whether-it-is-validated", ("store",), T_KEYS, [
        (STORE_CPP, replace_once("AND c.convalidated AND (", "AND ("))]),

    # --- record_shipped: the insert and its answer ---
    # 32 a pack the parser refuses answers as a database fault
    ("32-invalid-pack-answers-as-a-fault", ("store",), T_REFUSED, [
        (STORE_CPP, replace_once("return std::unexpected(Fault::InvalidPack);",
                                 "return std::unexpected(Fault::Database);"))]),
    # 33 the pack is recorded as imported
    ("33-pack-is-recorded-as-imported", ("store",), T_COLUMNS, [
        (STORE_CPP, replace_once("VALUES ('shipped', $1,", "VALUES ('imported', $1,"))]),
    # 34 the registry version stored is the pack's version
    ("34-registry-version-is-the-pack-version", ("store",), T_COLUMNS, [
        (STORE_CPP, replace_once("std::to_string(pack->registry_version())",
                                 "std::to_string(pack->version())"))]),
    # 34c the registry version stored is the highest one the parser accepts, not the pack's
    ("34c-registry-version-is-the-constant", ("store",), T_COLUMNS, [
        (STORE_CPP, replace_once("std::to_string(pack->registry_version())",
                                 "std::to_string(kOutboundRegistryVersion)"))]),
    # 34b the pack format stored is not the one the pack has
    ("34b-pack-format-is-stored-as-two", ("store",), T_COLUMNS, [
        (STORE_CPP, replace_once("std::to_string(kPackFormatVersion)", '"2"'))]),
    # 35 the file name and the build are stored in each other's column
    ("35-file-and-build-are-swapped", ("store",), T_COLUMNS, [
        (STORE_CPP, replace_once(FILE_BUILD,
                                 'content_hex, std::string{build}, std::string{file}});'))]),
    # 36 a conflict on the id is an error with another log line, not "the insert stored no row"
    ("36-conflict-names-only-the-version-key", ("store",), T_SEQUENCE, [
        (STORE_CPP, replace_once("ON CONFLICT DO NOTHING RETURNING id",
                                 "ON CONFLICT (source, name, version) DO NOTHING RETURNING id"))]),
    # 37 a failed insert answers as a mismatch
    ("37-insert-fault-answers-as-a-mismatch", ("store",), T_FAULT, [
        (STORE_CPP, replace_once(INSERT_FAULT, 'spdlog::error("OutboundPackStore: {}", '
                                               'failure(added, "pack insert failed"));\n'
                                               '            return record;'))]),
    # 38 no connection answers as a mismatch
    ("38-no-connection-answers-as-a-mismatch", ("store",), T_FAULT, [
        (STORE_CPP, replace_once(LEASE_FAULT, 'spdlog::error("OutboundPackStore: {} {}: no database '
                                              'connection ({})", record.name,\n'
                                              '                          version, '
                                              'pool_.last_error());\n'
                                              '            return record;'))]),
    # 39 the commit is skipped
    ("39-commit-is-skipped", ("store",), T_COLUMNS + "; " + T_FAULT, [
        (STORE_CPP, replace_once("if (!txn.commit()) {", "if (false) {"))]),

    # --- record_shipped: the definitions ---
    # 40 the definitions are not written
    ("40-definitions-are-not-written", ("store",), T_COLUMNS + "; " + T_CLASSES, [
        (STORE_CPP, replace_once("if (!insert_definitions(conn, id, *pack))",
                                 "if (false && !insert_definitions(conn, id, *pack))"))]),
    # 41 the positions start at one
    ("41-positions-start-at-one", ("store",), T_COLUMNS, [
        (STORE_CPP, replace_once("(d.n - 1)::integer", "d.n::integer"))]),
    # 42 every definition is stored as a read
    ("42-every-definition-is-a-read", ("store",), T_COLUMNS + "; " + T_CLASSES, [
        (STORE_CPP, replace_once("effects.emplace_back(name(def.effect));",
                                 'effects.emplace_back(std::string_view{"read"});'))]),
    # 43 no definition has a class
    ("43-no-definition-has-a-class", ("store",), T_COLUMNS + "; " + T_CLASSES, [
        (STORE_CPP, replace_once(CLASS_PUSH, "classes.emplace_back(std::string_view{});"))]),
    # 44 the definitions are written again for a row another call stored
    ("44-definitions-are-written-for-a-stored-pack", ("store",), T_WAIT, [
        (STORE_CPP, replace_once("            if (inserted) {\n", "            if (true) {\n"))]),

    # --- record_shipped: the look-ups and the answer ---
    # 45 the look-up selects a row of another source as the version's
    ("45-look-up-selects-a-row-of-another-source", ("store",), T_IMPORTED, [
        (STORE_CPP, replace_once("pack WHERE (source = 'shipped' AND name = $1",
                                 "pack WHERE (name = $1"))]),
    # 45b the flag that says "this is the version's row" ignores the source
    ("45b-look-up-flag-ignores-the-source", ("store",), T_HELD, [
        (STORE_CPP, replace_once('"SELECT (source = \'shipped\' AND name = $1',
                                 '"SELECT (name = $1'))]),
    # 46 only the digest is compared
    ("46-only-the-digest-is-compared", ("store",), T_ALTERED, [
        (STORE_CPP, replace_once(SAME, "look.same = look.stored_digest == digest_hex;"))]),
    # 47 only the bytes are compared
    ("47-only-the-bytes-are-compared", ("store",), T_DIGEST, [
        (STORE_CPP, replace_once(SAME, 'look.same = text_at(res, key_at, 2) == "t";'))]),
    # 48 only the stored digest being the stored bytes' own is compared
    ("48-only-the-digest-of-the-stored-bytes-is-compared", ("store",), T_OTHERBYTES, [
        (STORE_CPP, replace_once(SAME, 'look.same = text_at(res, key_at, 3) == "t";'))]),
    # 49 a mismatch answers as a database fault
    ("49-mismatch-answers-as-a-fault", ("store",), T_OTHERBYTES + "; " + T_COUNTED, [
        (STORE_CPP, replace_once(STATE_FROM_LOOK,
                                 STATE_FROM_LOOK + "\n            else\n"
                                 "                return std::unexpected(Fault::Database);"))]),
    # 50 a row another call stored is answered as added
    ("50-conflict-is-answered-as-added", ("store",), T_ALREADY + "; " + T_RACE, [
        (STORE_CPP, replace_once("record.state = inserted ? PackRecordState::Added : "
                                 "PackRecordState::AlreadyStored;",
                                 "record.state = PackRecordState::Added;"))]),
    # 51 the stored digest is not read from the row
    ("51-stored-digest-is-the-shipped-digest", ("store",), T_OTHERBYTES, [
        (STORE_CPP, replace_once("record.stored_digest = look->stored_digest;",
                                 "record.stored_digest = digest_hex;"))]),

    # --- record_shipped_packs ---
    # 52 the gauge is not set to the count
    ("52-gauge-is-not-set-to-the-count", ("store",), T_COUNTED + "; " + T_COUNT, [
        (STORE_CPP, replace_once("gauge.set(static_cast<double>(mismatched));", "gauge.set(0);"))]),
    # 53 a pack just added counts as a mismatch
    ("53-gauge-counts-added-packs", ("store",), T_COUNTED + "; " + T_COUNT, [
        (STORE_CPP, replace_once("        if (record->state != PackRecordState::Mismatch) {\n",
                                 "        if (record->state != PackRecordState::Mismatch) {\n"
                                 "            if (record->state == PackRecordState::Added)\n"
                                 "                ++mismatched;\n"))]),
    # 54 a mismatch refuses the start
    ("54-a-mismatch-fails-the-start", ("store",), T_COUNTED + "; " + T_LOGBYTES, [
        (STORE_CPP, replace_once("            ++mismatched;\n",
                                 "            ++mismatched;\n            recorded = false;\n"))]),
    # 55 a fault does not fail the start
    ("55-a-fault-does-not-fail-the-start", ("store",), T_FAULT + "; " + T_START, [
        (STORE_CPP, replace_once("            recorded = false;\n            break;",
                                 "            break;"))]),
    # 56 the log line has no stored digest
    ("56-log-line-lacks-the-stored-digest", ("store",), T_COUNTED, [
        (STORE_CPP, replace_once('record->stored_digest.empty() ? "none" : record->stored_digest,',
                                 '"none",'))]),
    # 57 the log line has no server digest
    ("57-log-line-lacks-the-server-digest", ("store",), T_COUNTED, [
        (STORE_CPP, replace_once(MISMATCH_LOG_TAIL, MISMATCH_LOG_TAIL.replace(
            "record->shipped_digest);", "std::string{});")))]),
    # 58 the log line carries the pack's bytes
    ("58-log-line-carries-the-pack-bytes", ("store",), T_LOGBYTES, [
        (STORE_CPP, replace_once(MISMATCH_LOG_TAIL, MISMATCH_LOG_TAIL.replace(
            "record->shipped_digest);", "record->shipped_digest + bytes);")))]),
    # 59 the log line of a mismatch is not an error
    ("59-log-line-is-not-an-error", ("store",), T_COUNTED, [
        (STORE_CPP, replace_once('spdlog::error("OutboundPackStore: the stored copy of pack {}',
                                 'spdlog::info("OutboundPackStore: the stored copy of pack {}'))]),
    # 60 the packs after a fault are still recorded
    ("60-a-fault-does-not-stop-the-list", ("store",), T_START, [
        (STORE_CPP, replace_once("            recorded = false;\n            break;",
                                 "            recorded = false;\n            continue;"))]),
    # 61 the metric is not a gauge
    ("61-metric-is-described-as-a-counter", ("store",), T_COUNTED, [
        (STORE_CPP, replace_once('                     "gauge");',
                                 '                     "counter");'))]),

    # --- the start call: the lines for a pack that matches ---
    # 62 a pack just added is logged as already recorded, and the other way round
    ("62-info-line-swaps-recorded-and-already-recorded", ("store",), T_INFO, [
        (STORE_CPP, replace_once('record->state == PackRecordState::Added ? "recorded" : '
                                 '"already recorded",',
                                 'record->state == PackRecordState::Added ? "already recorded" : '
                                 '"recorded",'))]),
    # 63 the line has no digest
    ("63-info-line-lacks-the-digest", ("store",), T_INFO, [
        (STORE_CPP, replace_once('"already recorded",\n                         record->shipped_digest);',
                                 '"already recorded",\n                         std::string{});'))]),
    # 64 the commit line has no text of the database
    ("64-commit-line-lacks-the-database-text", ("store",), T_FAULT, [
        (STORE_CPP, in_region("OutboundPackStore::record_shipped(std::string_view file",
                              "OutboundPackStore::list() const",
                              'pg::query_failure_detail("commit failed", PQerrorMessage(conn))',
                              'std::string{"commit failed"}'))]),

    # --- record_shipped: reads before it writes ---
    # 65 the insert comes first, as for a pack that is not stored
    ("65-insert-before-the-look-up-decides", ("store",), T_NOLOCK + "; " + T_NOID, [
        (STORE_CPP, replace_once("        if (look->held == Held::Nothing) {\n",
                                 "        if (true) {\n"))]),
    # 66 the digest is never looked up
    ("66-digest-is-not-looked-up", ("store",), T_HELD, [
        (STORE_CPP, replace_once("        look.held = Held::Digest;", "        look.held = Held::Nothing;"))]),
    # 66b the flag is ignored: every selected row counts as the version's
    ("66b-look-up-flag-is-ignored", ("store",), T_HELD, [
        (STORE_CPP, replace_once('if (shaped && text_at(res, row, 0) == "t") {',
                                 "if (shaped) {"))]),
    # 66c the version's row is not preferred: a row that holds the digest wins
    ("66c-look-up-does-not-prefer-the-version-row", ("store",), T_KEYROW, [
        (STORE_CPP, replace_once("    if (key_rows == 1) {\n", "    if (key_rows == 1 && rows == 1) {\n")),
        (STORE_CPP, replace_once("    } else if (rows == 1) {\n", "    } else if (rows >= 1) {\n"))]),
    # 66d more than one row of the version, or of the digest, is accepted
    ("66d-look-up-accepts-more-than-one-row", ("store",), T_WRONG, [
        (STORE_CPP, replace_once("if (!shaped || key_rows > 1 || rows - key_rows > 1) {",
                                 "if (!shaped) {"))]),
    # 67 the second look-up is assumed to find the row
    ("67-second-look-up-is-assumed", ("store",), T_WRONG + "; " + T_SEQUENCE, [
        (STORE_CPP, replace_once("            look = look_up(conn, record.name, version, digest_hex, content_hex);",
                                 "            look = Look{Held::Version, digest_hex, true};"))]),
    # 68 an insert that stored no row, with no row holding the version or the bytes, is not a fault
    ("68-still-neither-is-not-a-fault", ("store",), T_SEQUENCE, [
        (STORE_CPP, replace_once(STILL_NEITHER, "if (false) {"))]),
    # 69 the line of that fault names no cause
    ("69-still-neither-line-names-no-cause", ("store",), T_SEQUENCE, [
        (STORE_CPP, replace_once('"pack.id is not behind the stored ids",', '"pack.id is fine",'))]),
    # 70 a row that reads back different from the one written is not a fault
    ("70-row-differing-from-the-written-is-not-a-fault", ("store",), T_WRONG, [
        (STORE_CPP, replace_once("if (inserted && !(look->held == Held::Version && look->same)) {",
                                 "if (false) {"))]),
    # 71 an id of zero is accepted
    ("71-id-of-zero-is-accepted", ("store",), T_WRONG, [
        (STORE_CPP, replace_once("end != id_text.data() + id_text.size() || id < 1) {",
                                 "end != id_text.data() + id_text.size() || id < 0) {"))]),
    # 72 a negative id is accepted
    ("72-id-is-not-checked", ("store",), T_WRONG, [
        (STORE_CPP, replace_once("end != id_text.data() + id_text.size() || id < 1) {",
                                 "end != id_text.data() + id_text.size()) {"))]),
    # 73 fewer definition rows than the pack has are accepted
    ("73-definition-row-count-is-not-checked", ("store",), T_WRONG, [
        (STORE_CPP, replace_once("std::string_view{PQcmdTuples(res.get())} == std::to_string(ids.size()))",
                                 "true)"))]),
    # 74 the transaction is not READ COMMITTED
    ("74-isolation-level-is-not-set", ("store",), T_WAIT, [
        (STORE_CPP, replace_once('"SET TRANSACTION ISOLATION LEVEL READ COMMITTED"',
                                 '"SET TRANSACTION READ WRITE"'))]),
    # 75 no transaction is begun: the writes stand alone (a warning, not an error, from the server)
    ("75-no-transaction-is-begun", ("store",), T_PARTWAY, [
        (STORE_CPP, replace_once('command_ok(conn, "BEGIN", "begin failed")',
                                 'command_ok(conn, "SET DateStyle = DEFAULT", "begin failed")'))]),

    # --- the schema check: the columns, the keys, what is logged ---
    # 76 a column that may be null is accepted (the probe and its expected texts both drop it)
    ("76-columns-probe-ignores-not-null", ("store",), T_COLUMN, [
        (STORE_CPP, replace_once("|| CASE WHEN a.attnotnull THEN ' not null' ELSE '' END ", "")),
        (STORE_CPP, drop_not_null_from_expected_columns)]),
    # 77 a column of another type is accepted: the probe reads the version column as bigint
    ("77-columns-probe-ignores-the-type-of-version", ("store",), T_COLUMN, [
        (STORE_CPP, replace_once("a.attname || ' ' || format_type(a.atttypid, ",
                                 "a.attname || ' ' || CASE WHEN a.attname = 'version' THEN 'bigint' "
                                 "ELSE format_type(a.atttypid, ")),
        (STORE_CPP, replace_once('"a.atttypmod) || CASE WHEN a.attnotnull',
                                 '"a.atttypmod) END || CASE WHEN a.attnotnull'))]),
    # 78 a key or the foreign key on other columns, or with a cascade, is accepted
    ("78-keys-probe-reads-only-the-name", ("store",), T_OTHERKEY, [
        (STORE_CPP, replace_once("CASE WHEN c.contype = 'c' ", "CASE WHEN true ")),
        (STORE_CPP, key_texts_become_check)]),
    # 79 a dropped foreign key is accepted
    ("79-keys-probe-ignores-foreign-keys", ("store",), T_KEYS, [
        (STORE_CPP, replace_once("c.contype IN ('p','u','f','c')", "c.contype IN ('p','u','c')")),
        (STORE_CPP, replace_once(FKEY_EXPECTED, ''))]),
    # 80 the log does not name what was found
    ("80-log-does-not-name-the-found-trigger", ("store",), T_TRIGGERLOG, [
        (STORE_CPP, replace_once("::yuzu::log_key_token(have));", "std::string{});"))]),
    # 81 an added trigger is logged and the store still opens
    ("81-found-trigger-does-not-close-the-store", ("store",), T_OTHERTRIGGER + "; " + T_TRIGGERLOG, [
        (STORE_CPP, replace_once(FOUND_LOG, FOUND_LOG.replace("\n                    intact = false;", "")))]),

    # --- the schema check: a trigger's column list, identity and defaults, the foreign key's own
    # triggers ---
    # 82 a trigger that fires for an update of some columns only is accepted
    ("82-trigger-probe-ignores-a-column-list", ("store",), T_TRIGGERLOG, [
        (STORE_CPP, replace_once("g.tgqual IS NULL AND g.tgattr::text = '' AND ",
                                 "g.tgqual IS NULL AND "))]),
    # 83 pack.id may be a plain column (the probe states no identity)
    ("83-columns-probe-ignores-an-always-identity", ("store",), T_IDENT, [
        (STORE_CPP, replace_once("CASE a.attidentity WHEN 'a' THEN ' identity always' ",
                                 "CASE a.attidentity WHEN 'a' THEN '' ")),
        (STORE_CPP, replace_once('"pack.id bigint not null identity always",',
                                 '"pack.id bigint not null",'))]),
    # 84 an identity that the user may override is not stated
    ("84-columns-probe-ignores-a-by-default-identity", ("store",), T_IDENT, [
        (STORE_CPP, replace_once("WHEN 'd' THEN ' identity by default' ", "WHEN 'd' THEN '' "))]),
    # 85 only the identity of pack.id is stated: another column may be an identity
    ("85-columns-probe-states-the-identity-of-id-only", ("store",), T_IDENT, [
        (STORE_CPP, replace_once("CASE a.attidentity WHEN 'a' THEN",
                                 "CASE CASE WHEN a.attname = 'id' THEN a.attidentity END "
                                 "WHEN 'a' THEN"))]),
    # 86 recorded_at may lose its default (the probe states no default)
    ("86-columns-probe-ignores-defaults", ("store",), T_IDENT, [
        (STORE_CPP, replace_once("CASE WHEN d.adbin IS NOT NULL THEN", "CASE WHEN false THEN")),
        (STORE_CPP, replace_once('"pack.recorded_at timestamp with time zone not null default '
                                 'now()",',
                                 '"pack.recorded_at timestamp with time zone not null",'))]),
    # 87 only the default of recorded_at is stated: another column may have one
    ("87-columns-probe-states-the-default-of-recorded-at-only", ("store",), T_IDENT, [
        (STORE_CPP, replace_once("CASE WHEN d.adbin IS NOT NULL THEN",
                                 "CASE WHEN d.adbin IS NOT NULL AND a.attname = 'recorded_at' THEN"))]),
    # 88 the default's expression is not read: any default reads as now()
    ("88-columns-probe-does-not-compare-the-default-expression", ("store",), T_IDENT, [
        (STORE_CPP, replace_once("' default ' || pg_get_expr(d.adbin, ",
                                 "' default now()' || left(pg_get_expr(d.adbin, ")),
        (STORE_CPP, replace_once('"d.adrelid) ELSE \'\' END "', '"d.adrelid), 0) ELSE \'\' END "'))]),
    # 89 a foreign key trigger that is switched off, or fires only in another mode, is accepted
    ("89-foreign-key-probe-ignores-whether-a-trigger-is-enabled", ("store",), T_FKOFF, [
        (STORE_CPP, replace_once("p.proname || ':' || g.tgenabled::text",
                                 "p.proname || ':' || 'O'::text"))]),
    # 90 a foreign key trigger that runs another function is accepted
    ("90-foreign-key-probe-ignores-the-function", ("store",), T_FKOFF, [
        (STORE_CPP, replace_once("t.relname || ':' || p.proname || ':'", "t.relname || ':' || 'f' || ':'")),
        (STORE_CPP, foreign_key_functions_become_one_name)]),
    # 91 the triggers on the pack table are not read
    ("91-foreign-key-probe-reads-the-definition-table-only", ("store",), T_FKOFF, [
        (STORE_CPP, replace_once('" AND g.tgconstraint IN (SELECT',
                                 '" AND t.relname = \'definition\' AND g.tgconstraint IN (SELECT')),
        (STORE_CPP, replace_once('    "pack:RI_FKey_noaction_del:O",\n', '')),
        (STORE_CPP, replace_once('    "pack:RI_FKey_noaction_upd:O",\n', ''))]),

    # --- the reads of the store: list and get ---
    # 92 the bytes are given out whatever their digest
    ("92-get-does-not-compare-the-digest", ("store",), T_RD_ALTERED, [
        (STORE_CPP, replace_once("if (actual_hex != out.summary.digest) {", "if (false) {"))]),
    # 93 a difference of digest answers as a fault of the store
    ("93-damaged-answers-as-unavailable", ("store",), T_RD_ALTERED, [
        (STORE_CPP, replace_once("return std::unexpected(Error::Damaged);",
                                 "return std::unexpected(Error::StoreUnavailable);"))]),
    # 94 the list takes one more than the limit
    ("94-list-limit-is-one-more", ("store",), T_RD_ORDER, [
        (STORE_CPP, replace_once("std::to_string(kMaxListedPacks);",
                                 "std::to_string(kMaxListedPacks + 1);"))]),
    # 95 the list takes one less than the limit
    ("95-list-limit-is-one-less", ("store",), T_RD_ORDER, [
        (STORE_CPP, replace_once("std::to_string(kMaxListedPacks);",
                                 "std::to_string(kMaxListedPacks - 1);"))]),
    # 96 the list is oldest first (and the shape check of the order is gone)
    ("96-list-is-oldest-first", ("store",), T_RD_ORDER, [
        (STORE_CPP, replace_once('p.id DESC LIMIT "', 'p.id ASC LIMIT "')),
        (STORE_CPP, replace_once("(row == 0 || (*total == out.total && summary->id < "
                                 "out.packs.back().id));",
                                 "(row == 0 || *total == out.total);"))]),
    # 97 the total is the number of rows listed
    ("97-list-total-is-the-page", ("store",), T_RD_ORDER, [
        (STORE_CPP, replace_once("(row == 0 || (*total == out.total && summary->id < "
                                 "out.packs.back().id));",
                                 "(row == 0 || summary->id < out.packs.back().id);")),
        (STORE_CPP, replace_once("out.total = *total;", "out.total = rows;"))]),
    # 98 the definition rows come in the order of their ids
    ("98-definitions-are-not-in-position-order", ("store",), T_RD_BYTES, [
        (STORE_CPP, replace_once('ORDER BY position"', 'ORDER BY definition_id"'))]),
    # 99 an id that is not stored answers as a fault of the store
    ("99-not-found-answers-as-unavailable", ("store",), T_RD_EMPTY, [
        (STORE_CPP, replace_once("return std::unexpected(Error::NotFound);",
                                 "return std::unexpected(Error::StoreUnavailable);"))]),
    # 100 an answer of the wrong shape reads as no pack
    ("100-wrong-shape-answers-as-not-found", ("store",), T_RD_FAIL, [
        (STORE_CPP, replace_once('return unavailable(failure(pack, "read failed"));',
                                 "return std::unexpected(Error::NotFound);"))]),
    # 101 a list that failed, or has the wrong shape, is given out as far as it was read
    ("101-list-fault-answers-with-what-was-read", ("store",), T_RD_FAIL, [
        (STORE_CPP, replace_once("        if (shaped)\n            return out;\n",
                                 "        return out;\n"))]),
    # 102 the bytes are read as C text, which stops at a NUL byte
    ("102-bytes-are-cut-at-a-nul-byte", ("store",), T_RD_ODD, [
        (STORE_CPP, replace_once("std::string{reinterpret_cast<const char*>(raw.get()), length}",
                                 "std::string{reinterpret_cast<const char*>(raw.get())}"))]),
    # 103 the time is in the session's zone
    ("103-time-is-in-the-session-zone", ("store",), T_RD_IMPORTED, [
        (STORE_CPP, replace_once("p.recorded_at AT TIME ZONE 'UTC'", "p.recorded_at"))]),
    # 104 the source reference and the recorder are read in each other's column
    ("104-source-ref-and-recorder-are-swapped", ("store",), T_RD_BYTES + "; " + T_RD_IMPORTED, [
        (STORE_CPP, replace_once('{"source_ref", "p.source_ref"},',
                                 '{"source_ref", "p.recorded_by"},')),
        (STORE_CPP, replace_once('{"recorded_by", "p.recorded_by"},',
                                 '{"recorded_by", "p.source_ref"},'))]),
    # 105 a source that the table does not allow is given out
    ("105-list-accepts-another-source", ("store",), T_RD_ODDROW, [
        (STORE_CPP, replace_once('if (source != "shipped" && source != "imported")',
                                 "if (false)"))]),

    # --- the views: outbound_pack_admin.cpp ---
    # 106 the source reference and the recorder reach every audience
    ("106-summary-shows-the-recorder-to-every-audience", ("admin",), A_LIST + "; " + A_MCP, [
        (ADMIN_CPP, replace_once("    if (audience == PackAudience::Rest) {\n"
                                 '        out["source_ref"]',
                                 "    if (true) {\n"
                                 '        out["source_ref"]'))]),
    # 107 the path reaches every audience
    ("107-definition-shows-the-path-to-every-audience", ("admin",), A_MCP, [
        (ADMIN_CPP, replace_once("    if (audience == PackAudience::Rest)\n"
                                 '        out["path"] = path_of(def);',
                                 '    out["path"] = path_of(def);'))]),
    # 108 the list view does not name the fields it left out
    ("108-list-view-names-no-omitted-field", ("admin",), A_LIST, [
        (ADMIN_CPP, replace_once('json::array({"recorded_by", "source_ref"})', "json::array()"))]),
    # 109 the version view does not name the path among the fields it left out
    ("109-version-view-does-not-name-the-path", ("admin",), A_MCP, [
        (ADMIN_CPP, replace_once('json::array({"definitions.path", "recorded_by", "source_ref"})',
                                 'json::array({"recorded_by", "source_ref"})'))]),
    # 110 the rows are never compared with the pack
    ("110-rows-are-not-compared-with-the-pack", ("admin",), A_DAMAGED, [
        (ADMIN_CPP, replace_once("if (!std::ranges::equal(", "if (false && !std::ranges::equal("))]),
    # 111 the rows are compared by effect and class only
    ("111-comparison-ignores-the-id", ("admin",), A_DAMAGED, [
        (ADMIN_CPP, replace_once("return def.id == row.id && name(def.effect) == row.effect &&",
                                 "return name(def.effect) == row.effect &&"))]),
    # 112 the rows are compared by id and class only
    ("112-comparison-ignores-the-effect", ("admin",), A_DAMAGED, [
        (ADMIN_CPP, replace_once("return def.id == row.id && name(def.effect) == row.effect &&",
                                 "return def.id == row.id &&"))]),
    # 113 the rows are compared by id and effect only
    ("113-comparison-ignores-the-class", ("admin",), A_DAMAGED, [
        (ADMIN_CPP, replace_once("class_of(def) == row.guarantee_class;", "true;"))]),
    # 114 the fault code does not say which fault of the JSON it was. The `if` above the line keeps
    # an empty statement, here and in 115: without one it would take in the statement after it
    ("114-fault-code-lacks-the-json-fault", ("admin",), A_UNREADABLE, [
        (ADMIN_CPP, replace_once('code += ":" + std::string{json_fault_name(*pack.error().json)};',
                                 ";"))]),
    # 115 the fault code does not say which fault of the definition it was
    ("115-fault-code-lacks-the-definition-fault", ("admin",), A_UNREADABLE, [
        (ADMIN_CPP, replace_once('code += ":" + std::string{definition_fault_name('
                                 "*pack.error().definition)};", ";"))]),
    # 116 a list that holds every version reads as cut
    ("116-truncated-at-the-edge", ("admin",), A_LIST, [
        (ADMIN_CPP, replace_once("list.total > static_cast<std::int64_t>(list.packs.size())",
                                 "list.total >= static_cast<std::int64_t>(list.packs.size())"))]),
    # 117 the wire key of a path is not marked
    ("117-path-spells-the-wire-key-as-a-variable", ("admin",), A_ONE, [
        (ADMIN_CPP, replace_once('out += "{$wire_key}";', 'out += "{wire_key}";'))]),
    # 118 a variable of a path is shown without braces
    ("118-path-shows-a-variable-without-braces", ("admin",), A_ONE, [
        (ADMIN_CPP, replace_once('out += "{" + variable->name + "}";',
                                 "out += variable->name;"))]),
    # 119 a missing version answers 404 with another status
    ("119-not-found-refusal-is-a-400", ("admin",), A_ERRORS, [
        (ADMIN_CPP, replace_once('return {404, "no stored pack has this id", true, false};',
                                 'return {400, "no stored pack has this id", true, false};'))]),
    # 120 an unavailable store is not marked retryable
    ("120-unavailable-refusal-is-not-retryable", ("admin",), A_ERRORS, [
        (ADMIN_CPP, replace_once('return {503, "the pack store is not available", false, true};',
                                 'return {503, "the pack store is not available", false, false};'))]),
    # 121 a damaged pack is blamed on the caller
    ("121-damaged-refusal-blames-the-caller", ("admin",), A_ERRORS, [
        (ADMIN_CPP, replace_once('return {500, "the stored pack does not match its record", false, '
                                 "false};",
                                 'return {500, "the stored pack does not match its record", true, '
                                 "false};"))]),
    # 123 the name of the pack is not compared with the stored column
    ("123-comparison-ignores-the-name", ("admin",), A_NAME, [
        (ADMIN_CPP, replace_once("if (pack->name() != stored.summary.name)", "if (false)"))]),
    # 124 the version is not compared
    ("124-comparison-ignores-the-version", ("admin",), A_NAME, [
        (ADMIN_CPP, replace_once("if (pack->version() != stored.summary.version)",
                                 "if (false)"))]),
    # 125 the registry version is not compared
    ("125-comparison-ignores-the-registry-version", ("admin",), A_NAME, [
        (ADMIN_CPP, replace_once("if (pack->registry_version() != stored.summary.registry_version)",
                                 "if (false)"))]),
    # 122 an error has another name
    ("122-damaged-has-another-name", ("admin",), A_ERRORS, [
        (ADMIN_CPP, replace_once('"damaged"', '"damage"'))]),

    # --- the odd row of the reads (the list and one version) ---
    # 126 an odd row in the list is a store that may come back
    ("126-list-odd-row-answers-as-unavailable", ("store",), T_RD_ODDROW, [
        (STORE_CPP, replace_once('return odd_row("list", res, row, summary.error());',
                                 "return std::unexpected(PackReadError::StoreUnavailable);"))]),
    # 127 an odd row of one version is a store that may come back
    ("127-get-odd-row-answers-as-unavailable", ("store",), T_RD_ODDROW, [
        (STORE_CPP, replace_once('return odd_row("get", pack, 0, summary.error());',
                                 'return unavailable("odd row");'))]),
    # 128 the log does not name the row
    ("128-odd-row-log-names-no-id", ("store",), T_RD_ODDROW, [
        (STORE_CPP, replace_once('read, whole ? id : std::string_view{"not a number"}, name);',
                                 'read, std::string_view{"not a number"}, name);'))]),
    # 129 the log does not name the column
    ("129-odd-row-log-names-no-column", ("store",), T_RD_ODDROW, [
        (STORE_CPP, replace_once('read, whole ? id : std::string_view{"not a number"}, name);',
                                 'read, whole ? id : std::string_view{"not a number"}, "");'))]),
    # 130 an id of 0 is a version
    ("130-an-id-of-zero-is-a-version", ("store",), T_RD_ODDROW, [
        (STORE_CPP, replace_once("{{0, 1}, {3, 1},", "{{0, 0}, {3, 1},"))]),
    # 131 a version of 0 is a version
    ("131-a-version-of-zero-is-a-version", ("store",), T_RD_ODDROW, [
        (STORE_CPP, replace_once("{3, 1}, {4, 1},", "{3, 0}, {4, 1},"))]),
    # 132 a pack format of 0 is a format
    ("132-a-pack-format-of-zero-is-a-format", ("store",), T_RD_ODDROW, [
        (STORE_CPP, replace_once("{4, 1}, {5, 1},", "{4, 0}, {5, 1},"))]),
    # 133 a registry version of 0 is a version
    ("133-a-registry-version-of-zero-is-a-version", ("store",), T_RD_ODDROW, [
        (STORE_CPP, replace_once("{5, 1}, {7, 1},", "{5, 0}, {7, 1},"))]),
    # 134 a pack of no bytes is a pack
    ("134-a-pack-of-no-bytes-is-a-pack", ("store",), T_RD_ODDROW, [
        (STORE_CPP, replace_once("{7, 1}, {8, 0}", "{7, 0}, {8, 0}"))]),
    # 135 a digest that is not 32 bytes is a digest
    ("135-a-short-digest-is-a-digest", ("store",), T_RD_ODDROW, [
        (STORE_CPP, replace_once("if (!is_digest_hex(text_at(res, row, 6)))", "if (false)"))]),
    # 136 a time of more than 20 characters (the year 10000) is a time
    ("136-a-time-past-year-9999-is-a-time", ("store",), T_RD_ODDROW, [
        (STORE_CPP, replace_once("if (at.size() != 20 || at.back() != 'Z')",
                                 "if (at.empty() || at.back() != 'Z')"))]),
    # 137 an infinite time (no text) is a time
    ("137-an-infinite-time-is-a-time", ("store",), T_RD_ODDROW, [
        (STORE_CPP, replace_once("if (at.size() != 20 || at.back() != 'Z')",
                                 "if (!at.empty() && (at.size() != 20 || at.back() != 'Z'))"))]),
    # 138 the no-connection log of one version lacks the pool's cause
    ("138-get-log-lacks-the-pool-cause", ("store",), T_RD_FAIL, [
        (STORE_CPP, replace_once('return unavailable("no database connection (" + pool_.last_error() + ")");',
                                 'return unavailable("no database connection");'))]),
    # 139 the probe takes a function of another schema for the foreign key's own
    ("139-foreign-key-probe-ignores-the-function-schema", ("store",), T_FKSCHEMA, [
        (STORE_CPP, replace_once("AND p.pronamespace = 'pg_catalog'::regnamespace ",
                                 "AND true "))]),

    # --- the views: the pack format, the log of a damaged version ---
    # 140 the pack format is not compared with the stored column
    ("140-comparison-ignores-the-pack-format", ("admin",), A_NAME, [
        (ADMIN_CPP, replace_once("if (stored.summary.pack_format != "
                                 "static_cast<std::int64_t>(kPackFormatVersion))", "if (false)"))]),
    # 141 a damaged version is a store that may come back
    ("141-damaged-answers-as-unavailable", ("admin",), A_DAMAGED, [
        (ADMIN_CPP, replace_once("    return std::unexpected(PackReadError::Damaged);\n}",
                                 "    return std::unexpected(PackReadError::StoreUnavailable);\n}"))]),
    # 142 the log does not say which part differs
    ("142-damage-log-names-no-part", ("admin",), A_LOG, [
        (ADMIN_CPP, replace_once("from the stored record\", id,\n                  part);",
                                 "from the stored record\", id,\n                  \"\");"))]),
    # 143 the log does not name the version
    ("143-damage-log-names-no-id", ("admin",), A_LOG, [
        (ADMIN_CPP, replace_once("from the stored record\", id,\n                  part);",
                                 "from the stored record\", 0,\n                  part);"))]),
    # 144 the log names another part than the one that differs
    ("144-damage-log-names-the-wrong-part", ("admin",), A_LOG, [
        (ADMIN_CPP, replace_once('return damaged(id, "version");', 'return damaged(id, "name");'))]),
    # 145 the log holds the stored name
    ("145-damage-log-holds-a-value", ("admin",), A_LOG, [
        (ADMIN_CPP, replace_once('return damaged(id, "name");',
                                 'return damaged(id, "name " + stored.summary.name);'))]),
    # 146 the log names the first column whatever the column is
    ("146-odd-row-log-names-the-first-column", ("store",), T_RD_ODDROW, [
        (STORE_CPP, replace_once("kSummaryColumns[static_cast<std::size_t>(column)].name",
                                 "kSummaryColumns[0].name"))]),

    # --- the import: the checks before the database (outbound_pack_admin.cpp, check_pack_import) ---
    # 147 a body whose digest is not the one the caller gave is taken
    ("147-import-digest-comparison-removed", ("admin",), AI_DIGEST, [
        (ADMIN_CPP, replace_once("if (*actual != *stated)", "if (false)"))]),
    # 148 a name that does not start with custom_ is taken by the check
    ("148-import-check-name-rule-removed", ("admin",), AI_NAME, [
        (ADMIN_CPP, replace_once("if (!pack->name().starts_with(kImportedNamePrefix))",
                                 "if (false)"))]),
    # 149 a name that does not start with custom_ is taken by the store
    ("149-import-store-name-rule-removed", ("store",), I_CLOSED + "; " + I_NAME_FIRST, [
        (STORE_CPP, replace_once("if (!pack.name().starts_with(kImportedNamePrefix))",
                                 "if (false)"))]),
    # 150 a file of exactly the limit is refused
    ("150-import-size-limit-refuses-the-exact-size", ("admin",), AI_SIZE, [
        (ADMIN_CPP, replace_once("if (body.size() > kMaxImportBytes)",
                                 "if (body.size() >= kMaxImportBytes)"))]),
    # 151 an origin of exactly the longest length is refused
    ("151-import-origin-limit-refuses-the-exact-length", ("admin",), AI_ACCEPTED, [
        (ADMIN_CPP, replace_once("text.size() <= kMaxOriginBytes", "text.size() < kMaxOriginBytes"))]),
    # 152 a DEL byte is a printable character of an origin
    ("152-import-origin-range-takes-del", ("admin",), AI_ORIGIN, [
        (ADMIN_CPP, replace_once("c >= 0x20 && c <= 0x7E", "c >= 0x20 && c <= 0x7F"))]),
    # 153 a control byte below the space is a printable character of an origin
    ("153-import-origin-range-takes-0x1f", ("admin",), AI_ORIGIN, [
        (ADMIN_CPP, replace_once("c >= 0x20 && c <= 0x7E", "c >= 0x1F && c <= 0x7E"))]),
    # 154 a sha256 given twice is taken (the first value)
    ("154-import-check-sha256-given-twice-is-taken", ("admin",), AI_SHA, [
        (ADMIN_CPP, replace_once("sha256.size() == 1 ? digest_text(sha256.front())",
                                 "!sha256.empty() ? digest_text(sha256.front())"))]),
    # 155 an origin given twice is taken (the first value)
    ("155-import-check-origin-given-twice-is-taken", ("admin",), AI_ORIGIN, [
        (ADMIN_CPP, replace_once("if (origin.size() != 1 || !is_origin_text(origin.front()))",
                                 "if (origin.empty() || !is_origin_text(origin.front()))"))]),
    # 156 the handler reads one value of a repeated query parameter, so the check is never shown
    # the repeat
    ("156-import-route-query-keeps-the-first-value-only", ("routes",), R_REFUSALS, [
        (ROUTES_CPP, replace_once("out.push_back(it->second);",
                                  "{ out.push_back(it->second); break; }"))]),

    # --- the import: the refusal table, the texts and source_note (outbound_pack_admin.cpp) ---
    # 157 an origin of the caller reaches the attempted row and the success row as it was sent
    ("157-import-audit-detail-origin-is-not-filtered", ("admin", "routes"), AI_TEXTS + "; " + R_NEW, [
        (ADMIN_CPP, replace_once('" origin=" + audit_token(origin)',
                                 '" origin=" + std::string{origin}'))]),
    # 158 an unknown outcome is not marked as one to retry
    ("158-import-refusal-outcome-unknown-is-not-retryable", ("admin",), AI_ERRORS, [
        (ADMIN_CPP, replace_once('"send the same file again; it answers whether it was stored", '
                                 'false, true};',
                                 '"send the same file again; it answers whether it was stored", '
                                 'false, false};'))]),
    # 159 an imported version says it was shipped, and the other way round
    ("159-source-note-is-swapped", ("admin", "routes"), AI_NOTE + "; " + R_NEW, [
        (ADMIN_CPP, replace_once('out["source_note"] = s.source == "imported" ?',
                                 'out["source_note"] = s.source != "imported" ?'))]),

    # --- the import: the store (outbound_pack_store.cpp, import_pack, import_look_up, holds_pack) ---
    # 160 the same version with other bytes is answered as already stored
    ("160-import-clash-is-answered-as-already-stored", ("store",), I_CLASH + "; " + I_LIMIT, [
        (STORE_CPP, replace_once("            if (!look->same) {", "            if (false) {")),
        (STORE_CPP, replace_once("if (!holds_pack(*look->row, checked, digest_hex))",
                                 "if (false)"))]),
    # 161 a clash carries no stored digest
    ("161-import-clash-lacks-the-stored-digest", ("store",), I_CLASH, [
        (STORE_CPP, replace_once("clash.stored_digest = look->row->digest;",
                                 "clash.stored_digest.clear();"))]),
    # 162 an answer of "already stored" names the new importer
    ("162-import-already-stored-names-the-new-importer", ("store",), I_TWICE, [
        (STORE_CPP, replace_once("            return PackImportResult{std::move(*look->row), true};",
                                 "            look->row->recorded_by = account;\n"
                                 "            return PackImportResult{std::move(*look->row), true};"))]),
    # 163 the import takes no lock (the statement answers a row, as the lock's does)
    ("163-import-takes-no-lock", ("store",), I_WAIT + "; " + I_TIMEOUT, [
        (STORE_CPP, replace_once("conn, \"SELECT pg_advisory_xact_lock(hashtextextended("
                                 "'outbound_pack_store:import', 0))\",",
                                 "conn, \"SELECT 1\","))]),
    # 164 a stored version whose definition rows are not the pack's is taken as the pack
    ("164-import-holds-pack-ignores-the-definition-count", ("store",), I_DAMAGED, [
        (STORE_CPP, replace_once("           static_cast<std::size_t>(s.definition_count) == "
                                 "checked.pack.definitions().size();",
                                 "           true;"))]),
    # 165 a stored version of another registry version is taken as the pack
    ("165-import-holds-pack-ignores-the-registry-version", ("store",), I_DAMAGED, [
        (STORE_CPP, replace_once("s.registry_version == checked.pack.registry_version() &&",
                                 "true &&"))]),
    # 166 the 201st imported version is stored
    ("166-import-limit-is-one-more", ("store",), I_LIMIT, [
        (STORE_CPP, replace_once("if (*stored >= kMaxImportedPacks)", "if (*stored > kMaxImportedPacks)"))]),
    # 167 the shipped rows count toward the limit of imported ones
    ("167-import-limit-counts-the-shipped-rows", ("store",), I_LIMIT, [
        (STORE_CPP, replace_once('"SELECT count(*) FROM outbound_pack_store.pack WHERE source = '
                                 "'imported'\",",
                                 '"SELECT count(*) FROM outbound_pack_store.pack",'))]),
    # 168 a commit that is refused is answered as nothing stored
    ("168-import-commit-failure-is-store-unavailable", ("store",), I_STATEMENT, [
        (STORE_CPP, replace_once('"OutboundPackStore: import {}: {}", digest_hex,\n'
                                 '                      pg::query_failure_detail("commit failed", '
                                 'PQerrorMessage(conn)));\n'
                                 "        return import_fault(Error::OutcomeUnknown);",
                                 '"OutboundPackStore: import {}: {}", digest_hex,\n'
                                 '                      pg::query_failure_detail("commit failed", '
                                 'PQerrorMessage(conn)));\n'
                                 "        return import_fault(Error::StoreUnavailable);"))]),
    # 169 a commit that is refused is answered as stored
    ("169-import-commit-failure-is-success", ("store",), I_STATEMENT, [
        (STORE_CPP, replace_once("        if (txn.commit()) {\n            if (*stored + 1 >= "
                                 "kImportWarnAt)",
                                 "        (void)txn.commit();\n        if (true) {\n"
                                 "            if (*stored + 1 >= kImportWarnAt)"))]),
    # 170 no commit is made, and the answer is that the pack is stored
    ("170-import-rolled-back-insert-is-answered-as-stored", ("store",), I_NEW, [
        (STORE_CPP, replace_once("        if (txn.commit()) {\n            if (*stored + 1 >= "
                                 "kImportWarnAt)",
                                 "        if (true) {\n            if (*stored + 1 >= "
                                 "kImportWarnAt)"))]),

    # --- the import: the POST handler (outbound_pack_routes.cpp) ---
    # 171 the service-scoped token refusal is skipped
    ("171-import-route-service-scoped-token-not-refused", ("routes",), R_MAY_NOT, [
        (ROUTES_CPP, replace_once("if (detail::deny_service_scoped_token(",
                                  "if (false && detail::deny_service_scoped_token("))]),
    # 172 the engine-session refusal is skipped
    ("172-import-route-engine-session-not-refused", ("routes",), R_MAY_NOT, [
        (ROUTES_CPP, replace_once("if (detail::deny_engine_session(",
                                  "if (false && detail::deny_engine_session("))]),
    # 173 the MCP-token refusal is skipped
    ("173-import-route-mcp-token-not-refused", ("routes",), R_MAY_NOT, [
        (ROUTES_CPP, replace_once("if (detail::deny_mcp_token_session(",
                                  "if (false && detail::deny_mcp_token_session("))]),
    # 174 the Write permission is not asked
    ("174-import-route-write-permission-not-asked", ("routes",), R_MAY_NOT, [
        (ROUTES_CPP, replace_once('if (!deps_.perm_fn(req, res, kTargetType, "Write"))',
                                  "if (false)"))]),
    # 175 the first administrator decision is not asked
    ("175-import-route-first-administrator-check-removed", ("routes",), R_ADMIN + "; " + R_DEMOTED, [
        (ROUTES_CPP, replace_once("        if (admin_refused())\n            return;\n"
                                  "        if (deps_.write_gate.refuse_cross_site(",
                                  "        if (deps_.write_gate.refuse_cross_site("))]),
    # 176 the second administrator decision is not asked
    ("176-import-route-second-administrator-check-removed", ("routes",), R_DEMOTED, [
        (ROUTES_CPP, replace_once("        if (admin_refused())\n            return;\n"
                                  "        if (!detail::audit_attempted(",
                                  "        if (!detail::audit_attempted("))]),
    # 177 the same-site gate is skipped
    ("177-import-route-cross-site-gate-removed", ("routes",), R_CROSS, [
        (ROUTES_CPP, replace_once("if (deps_.write_gate.refuse_cross_site(deps_.audit_fn, req, res, "
                                  "action))", "if (false)"))]),
    # 178 the step-up is not called
    ("178-import-route-step-up-not-called", ("routes",), R_CROSS, [
        (ROUTES_CPP, replace_once("if (deps_.step_up_fn &&", "if (false && deps_.step_up_fn &&"))]),
    # 179 the media type is not checked
    ("179-import-route-media-type-not-checked", ("routes",), R_REFUSALS, [
        (ROUTES_CPP, replace_once('if (!is_pack_media_type(req.get_header_value("Content-Type"))) {',
                                  "if (false) {"))]),
    # 180 a type that only starts with an accepted one is taken
    ("180-import-route-media-type-is-a-prefix-test", ("routes",), R_TYPES, [
        (ROUTES_CPP, replace_once('return type == "application/octet-stream" || type == '
                                  '"application/json";',
                                  'return type.starts_with("application/octet-stream") || '
                                  'type.starts_with("application/json");'))]),
    # 181 a lost attempted row is ignored
    ("181-import-route-lost-attempted-row-is-ignored", ("routes",), R_LOST_ATTEMPT, [
        (ROUTES_CPP, replace_once('nothing_stored(res, "audit log unavailable", true, {});\n'
                                  "            return;",
                                  "(void)0;"))]),
    # 182 a lost result row is not said in the data
    ("182-import-route-lost-result-row-is-not-said", ("routes",), R_LOST_RESULT, [
        (ROUTES_CPP, replace_once('data["audit_persisted"] = false;', "(void)0;"))]),
    # 183 a new pack is answered 200 and a known one 201
    ("183-import-route-201-and-200-are-swapped", ("routes",), R_NEW + "; " + R_LOST_RESULT, [
        (ROUTES_CPP, replace_once("res.status = stored->already_stored ? 200 : 201;",
                                  "res.status = stored->already_stored ? 201 : 200;"))]),
    # 184 a refusal of a caller's fault is audited `failure`, and any other `denied`
    ("184-import-route-refusal-result-word-is-swapped", ("routes",), R_REFUSALS + "; " + R_ANSWERS, [
        (ROUTES_CPP, replace_once('r.caller_fault ? "denied" : "failure"',
                                  'r.caller_fault ? "failure" : "denied"'))]),

    # --- the import: the row read back and the look-up's rows ---
    # 185 a version stored with another pack format is taken as the pack
    ("185-import-holds-pack-ignores-the-pack-format", ("store",), I_FORMAT, [
        (STORE_CPP, replace_once("s.pack_format == kPackFormatVersion &&", "true &&"))]),
    # 186 the row read back after the insert may hold another recorder
    ("186-import-read-back-ignores-the-recorder", ("store",), I_READ_BACK, [
        (STORE_CPP, replace_once("row->recorded_by != account ||", "false ||"))]),
    # 187 the row read back after the insert may hold another origin
    ("187-import-read-back-ignores-the-origin", ("store",), I_READ_BACK, [
        (STORE_CPP, replace_once("row->source_ref != checked.origin ||", "false ||"))]),
    # 188 the row read back after the insert may hold another build
    ("188-import-read-back-ignores-the-build", ("store",), I_READ_BACK, [
        (STORE_CPP, replace_once("row->recorded_build != build)", "false)"))]),
    # 189 two rows in the look-up (the version's row and another that holds the digest) are read as
    # one: the first is looked at alone. The look-up ends in ORDER BY p.id, so the row stored
    # first is the first one: the section that stores the version's row first is the one that
    # fails.
    ("189-import-look-up-accepts-two-rows", ("store",), I_TWO_ROWS, [
        (STORE_CPP, replace_once("if (rows != 1 || !flag(0, 13)", "if (!flag(0, 13)"))]),

    # --- the import: its turn, its lock timeout, its warning, its log line, its texts ---
    # 190 an import does not wait for its turn: it asks the pool for a connection at once
    ("190-import-takes-no-turn", ("store",), I_TURNS, [
        (STORE_CPP, replace_once("if (!turn.try_lock_for(kWriteTimeout)) {", "if (false) {"))]),
    # 191 the wait for the turn has no useful limit
    ("191-import-turn-wait-is-not-bounded", ("store",), I_TURN_LIMIT, [
        (STORE_CPP, replace_once("turn.try_lock_for(kWriteTimeout)",
                                 "turn.try_lock_for(std::chrono::milliseconds(60000))"))]),
    # 192 the import sets no lock timeout of its own, so the pool's 10 seconds rule
    ("192-import-sets-no-lock-timeout", ("store",), I_TIMEOUT, [
        (STORE_CPP, replace_once("if (!command_ok(conn, kImportLockTimeoutSql, "
                                 '"lock timeout failed"))',
                                 'if (!command_ok(conn, "SET LOCAL lock_timeout = DEFAULT", '
                                 '"lock timeout failed"))'))]),
    # 193 the lock timeout is another length
    ("193-import-lock-timeout-is-8-seconds", ("store",), I_TIMEOUT, [
        (STORE_CPP, replace_once("SET LOCAL lock_timeout = '3s'", "SET LOCAL lock_timeout = '8s'"))]),
    # 194 the warning starts one version late
    ("194-import-warning-is-one-version-late", ("store",), I_WARN, [
        (STORE_CPP, replace_once("if (*stored + 1 >= kImportWarnAt)",
                                 "if (*stored + 1 > kImportWarnAt)"))]),
    # 195 the warning starts at the limit
    ("195-import-warning-starts-at-the-limit", ("store",), I_WARN, [
        (STORE_CPP, replace_once("kMaxImportedPacks / 5 * 4;", "kMaxImportedPacks;"))]),
    # 196 the warning is not written
    ("196-import-warning-is-not-written", ("store",), I_WARN, [
        (STORE_CPP, replace_once("if (*stored + 1 >= kImportWarnAt)",
                                 "if (*stored + 1 >= kImportWarnAt && false)"))]),
    # 197 a line of the look-up that says the rows disagree does not name the digest
    ("197-import-look-up-line-lacks-the-digest", ("store",), I_DAMAGED, [
        (STORE_CPP, replace_once('"OutboundPackStore: import {}: the rows of this version and digest '
                                 'do not "\n'
                                 '                      "agree",\n'
                                 "                      digest_hex);",
                                 '"OutboundPackStore: import {}: the rows of this version and digest '
                                 'do not "\n'
                                 '                      "agree",\n'
                                 '                      std::string{"unknown"});'))]),
    # 198 a refusal of the store that stored nothing does not say so
    ("198-import-store-unavailable-message-lacks-the-words", ("admin", "routes"),
     AI_ERRORS + "; " + R_ANSWERS, [
        (ADMIN_CPP, replace_once('"the pack store is not available; this request stored nothing"',
                                 '"the pack store is not available"'))]),
    # 199 a refusal that stored nothing gives no advice about an earlier request
    ("199-import-check-failed-has-no-advice", ("admin", "routes"), AI_ERRORS + "; " + R_ANSWERS, [
        (ADMIN_CPP, replace_once('"the file could not be checked, a fault of this server; this '
                                 'request stored nothing",\n            kSendSameFileAgain, false, '
                                 'true};',
                                 '"the file could not be checked, a fault of this server; this '
                                 'request stored nothing",\n            "retry the same request", '
                                 'false, true};'))]),
    # 200 the audit text of a refusal that stored nothing does not say so
    ("200-import-refusal-detail-lacks-nothing-stored", ("admin", "routes"),
     AI_REFUSAL + "; " + R_ANSWERS, [
        (ADMIN_CPP, replace_once('out += " outcome=nothing_stored";', "(void)0;"))]),
    # 201 the limit refusal does not say that nothing removes a version
    ("201-import-pack-limit-has-no-exit-text", ("admin", "routes"), AI_ERRORS + "; " + R_ANSWERS, [
        (ADMIN_CPP, replace_once('"nothing in this server removes an imported version or raises the '
                                 'limit"',
                                 '"raise the limit"'))]),
    # 202 the name refusal tells the caller to allow definitions by name
    ("202-import-name-reserved-remediation-says-allow", ("admin",), AI_ERRORS, [
        (ADMIN_CPP, replace_once('"rename the pack so that its name starts with custom_"',
                                 '"rename the pack, and allow its definitions by the new name"'))]),
    # 203 every 503 before the store gives its answer in other words: the helper drops the advice
    ("203-import-route-stored-nothing-helper-drops-the-advice", ("routes",),
     R_LOST_ATTEMPT + "; " + R_ADMIN, [
        (ROUTES_CPP, replace_once("retryable, ob::kSendSameFileAgain, reason);",
                                  "retryable, {}, reason);"))]),
    # 204 a caller who is not an administrator is told nothing of what the account needs
    ("204-import-route-not-administrator-has-no-remediation", ("routes",), R_ADMIN, [
        (ROUTES_CPP, replace_once('"the account needs the Administrator role granted to it '
                                  'directly, "\n'
                                  '                             "not through a group or an '
                                  'elevation; a SAML account cannot "\n'
                                  '                             "import, and an OIDC account can '
                                  'only while RBAC is on",',
                                  '"",'))]),
    # 205 a lost attempted row is answered in the helper's own words
    ("205-import-route-lost-attempted-row-keeps-its-words", ("routes",), R_LOST_ATTEMPT, [
        (ROUTES_CPP, replace_once('nothing_stored(res, "audit log unavailable", true, {});',
                                  "(void)0;"))]),
    # 206 a fault while the store or the answer raised is not an unknown outcome
    ("206-import-route-exception-is-not-refused", ("routes",), R_RAISES, [
        (ROUTES_CPP, replace_once("refuse(ob::PackImportFault{ob::PackImportError::OutcomeUnknown});",
                                  "(void)0;"))]),
    # 207 a parser refusal with no place says "at" with nothing after it
    ("207-import-route-message-says-at-without-a-place", ("routes",), R_PLACE + "; " + R_REFUSALS, [
        (ROUTES_CPP, replace_once("if (!fault.where.empty())\n            out += \" at \" + fault.where;",
                                  "out += \" at \" + fault.where;"))]),
    # 208 the unwired import answers in its old words
    ("208-import-route-unwired-answer-lacks-the-words", ("routes",),
     "outbound pack import: an unwired import seam answers 503 on the POST alone", [
        (ROUTES_CPP, replace_once('nothing_stored(res, "service unavailable", false, {});',
                                  'res.status = 503;'))]),
    # 209 a fault after the commit falls through to the answer that says nothing was stored
    ("209-import-fault-after-the-commit-says-nothing-stored", ("store",), I_AFTER_COMMIT, [
        (STORE_CPP, replace_once("            return import_fault(Error::OutcomeUnknown);\n"
                                 "        }\n        return unavailable(e.what());",
                                 "            (void)import_fault(Error::OutcomeUnknown);\n"
                                 "        }\n        return unavailable(e.what());"))]),
    # 210 the flag that says the commit was sent is never set
    ("210-import-commit-sent-is-never-set", ("store",), I_AFTER_COMMIT, [
        (STORE_CPP, replace_once("        commit_sent = true;\n", ""))]),
    # 211 the lock timeout is the session's, so it stays on the pooled connection
    ("211-import-lock-timeout-is-the-session-s", ("store",), I_TIMEOUT_LOCAL, [
        (STORE_CPP, replace_once("SET LOCAL lock_timeout = '3s'", "SET lock_timeout = '3s'"))]),
]
assert len({m[0] for m in MUTANTS}) == len(MUTANTS)


def filter_of(suites):
    return ",".join(SUITES[s][1] for s in suites)


def hashes():
    files = sorted((REPO / SRC).glob("outbound_*")) + [REPO / t for t in TESTS]
    files += sorted((REPO / "tests/unit/server").glob("outbound_*.hpp"))
    files += [Path(__file__).resolve()]
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def resolve(name, patches):
    """{file name: [patch functions]} for a mutant, checking each patch on the real file: an anchor
    that is not found exactly once is a ValueError."""
    plan = {}
    for rel, fn in patches:
        try:
            fn((REPO / SRC / rel).read_text(encoding="utf-8"))
        except ValueError as e:
            raise ValueError(f"{name}: {e}")
        plan.setdefault(rel, []).append(fn)
    return plan


def build_tree(build, args, work, name, plan, cache):
    """Compile and link the copy of the sources with the plan's patches; returns the executable.
    `cache` holds the baseline objects, reused for every unit the patch cannot reach."""
    tree = work / name
    shutil.copytree(REPO / SRC, tree / SRC)
    shutil.copytree(REPO / "tests/unit", tree / "tests/unit",
                    ignore=shutil.ignore_patterns("*.cpp"))
    for rel in TESTS:
        shutil.copy(REPO / rel, tree / rel)
    for fname, fns in plan.items():
        path = tree / SRC / fname
        text = path.read_text(encoding="utf-8")
        for fn in fns:
            text = fn(text)
        path.write_text(text, encoding="utf-8")
    header_touched = any(f.endswith(".hpp") for f in plan)
    objects, todo = [], []
    for rel in SOURCES + TESTS:
        patched = rel.startswith(SRC + "/") and rel[len(SRC) + 1:] in plan
        reuse = rel in cache and plan and not header_touched and not patched
        out = cache[rel] if reuse else tree / (Path(rel).stem + ".o")
        objects.append(out)
        if not reuse:
            todo.append((rel, out))
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for f in [pool.submit(build.compile, rel, tree, out) for rel, out in todo]:
            f.result()
    if not plan:
        cache.update(dict(zip(SOURCES + TESTS, objects)))
    exe = tree / "t"
    build.link(objects, exe)
    return exe


def run_exe(exe, case_filter, name):
    """(case count, failed count, skipped count) of one run of `exe` on `case_filter`."""
    run = subprocess.run([str(exe), case_filter], capture_output=True, text=True, timeout=3600)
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
    raise RuntimeError(f"{name}: no usable test summary (rc {run.returncode}):\n{out[-2000:]}")


def test_titles():
    """The titles of the TEST_CASEs of the suites' test files (adjacent string literals joined)."""
    titles = set()
    for rel in TESTS:
        if rel.startswith("tests/unit/server/"):
            text = (REPO / rel).read_text(encoding="utf-8")
            for m in re.finditer(r'TEST_CASE\(\s*((?:"(?:[^"\\]|\\.)*"\s*)+),', text):
                titles.add("".join(re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(1))))
    return titles


def check_anchors(selected):
    """Resolve every patch against the real files, with no build. True when every mutant's anchors
    are found exactly once, every mutant changes its files, and every test case a mutant is
    expected to be killed by exists by its exact title in a test file of the suites."""
    ok = True
    titles = test_titles()
    for name, suites, expected, patches in selected:
        try:
            for title in expected.split("; "):
                if title not in titles:
                    raise ValueError(f"{name}: no test case is titled {title!r}")
            plan = resolve(name, patches)
            for rel, fns in plan.items():
                before = (REPO / SRC / rel).read_text(encoding="utf-8")
                after = before
                for fn in fns:
                    after = fn(after)
                if after == before:
                    raise ValueError(f"{name}: the patch of {rel} changed nothing")
            print(f"{name}: anchors ok ({', '.join(sorted(plan))}); suites: {', '.join(suites)}; "
                  f"killed by: {expected}")
        except ValueError as e:
            ok = False
            print(f"{name}: ERROR: {e}")
    print("ANCHORS OK" if ok else "FAILED")
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path)
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--report")
    ap.add_argument("--baseline-only", action="store_true",
                    help="build and run the unmodified copy only, then stop")
    ap.add_argument("--check-anchors", action="store_true",
                    help="resolve every patch on the real files; no build, no database")
    ap.add_argument("--list", action="store_true",
                    help="print each mutant with its suites and test case; no build")
    args = ap.parse_args()
    selected = [m for m in MUTANTS if args.only in m[0]]
    if args.list:
        for name, suites, expected, patches in selected:
            print(f"{name}: suites {', '.join(suites)}; killed by: {expected}")
        return 0
    if args.check_anchors:
        return 0 if check_anchors(selected) else 1
    if not args.build:
        ap.error("--build is required (except with --check-anchors or --list)")
    if not selected:
        print("no mutant matches --only")
        return 2
    wanted = (list(SUITES) if args.baseline_only
              else [s for s in SUITES if any(s in m[1] for m in selected)])
    if ("store" in wanted or "routes" in wanted) and not os.environ.get("YUZU_TEST_POSTGRES_DSN"):
        print("YUZU_TEST_POSTGRES_DSN is not set: the store mutants would survive by skipping, and "
              "the baseline of the routes suite skips its cases that build real gates")
        return 2
    before = hashes()
    commit = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True,
                            text=True).stdout.strip()
    dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain"], capture_output=True,
                           text=True).stdout.strip()
    lines = [f"commit {commit}" + (" (tree NOT clean)" if dirty else " (clean tree)")]

    def note(line):
        print(line, flush=True)
        lines.append(line)

    build = Build(args.build)
    ok = True
    with tempfile.TemporaryDirectory(prefix="yuzu_test_mut_") as td:
        work, cache, base = Path(td), {}, {}
        base_exe = build_tree(build, args, work, "baseline", {}, cache)
        for suite in wanted:
            flt = SUITES[suite][1]
            base[flt] = run_exe(base_exe, flt, "baseline")
            cases, failed, skipped = base[flt]
            note(f"baseline {suite} {flt}: {cases} cases, {failed} failed, {skipped} skipped")
            if failed or skipped or not cases:
                ok = False
        if ok and args.baseline_only:
            note("BASELINE ONLY: no mutant was run")
        elif ok:
            for name, suites, expected, patches in selected:
                try:
                    plan = resolve(name, patches)
                    flt = filter_of(suites)
                    if flt not in base:
                        base[flt] = run_exe(base_exe, flt, "baseline")
                    exe = build_tree(build, args, work, name, plan, cache)
                    n, f, _ = run_exe(exe, flt, name)
                    verdict = (f"KILLED (run, {f} cases failed; expected: {expected})"
                               if n == base[flt][0] and f
                               else f"SURVIVED ({n} cases of {base[flt][0]}, {f} failed)")
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
                    verdict = f"ERROR: {e}"
                ok = ok and verdict.startswith("KILLED")
                note(f"{name}: {verdict}")
                shutil.rmtree(work / name, ignore_errors=True)
    if hashes() != before:
        note("ERROR: a real source file changed during the run")
        ok = False
    scope = ("BASELINE ONLY" if args.baseline_only
             else "PARTIAL RUN" if args.only else "ALL MUTANTS KILLED")
    note(scope if ok else "FAILED")
    if args.report:
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
