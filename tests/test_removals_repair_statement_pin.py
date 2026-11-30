#!/usr/bin/env python3
"""Pin the operator claim-repair statement of the device removals feed to its test constant.

The statement is printed ONCE in the review record (DEVREM-CLOCK-STEP, decision 15(g)) and copied
by hand into `kDocumentedRepair` in tests/unit/server/test_device_inventory_store.cpp, which the
`[clock-repair]` case runs. A C++ unit test cannot read docs/, so a drift between the two would pass
silently: this check fails when they differ, or when the statement uses the transaction-start
`now()` or a `- 300` term (decision 15(g): the repair value is the clock at the moment it runs).
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RECORD = ROOT / "docs/security-reviews/device-removals-feed-2026-11.md"
TEST = ROOT / "tests/unit/server/test_device_inventory_store.cpp"
STORE = ROOT / "server/core/src/device_inventory_store.cpp"
RUNBOOK = ROOT / "docs/user-manual/server-admin.md"

DOC_RE = re.compile(r"`(UPDATE device_inventory_store\.retention_meta SET value = [^`]*removals_complete_since'?)`")


def test_constant() -> str:
    src = TEST.read_text(encoding="utf-8")
    m = re.search(r"const std::string kDocumentedRepair =\s*((?:\"[^\"]*\"\s*)+);", src)
    if not m:
        sys.exit("kDocumentedRepair not found in test_device_inventory_store.cpp")
    return "".join(re.findall(r"\"([^\"]*)\"", m.group(1)))


def main() -> int:
    doc = RECORD.read_text(encoding="utf-8")
    stmts = DOC_RE.findall(doc)
    if not stmts:
        print("no operator repair statement found in the review record")
        return 1
    want = test_constant()
    bad = 0
    for s in stmts:
        if s != want:
            print(f"review record statement differs from the test constant:\n  doc : {s}\n  test: {want}")
            bad += 1
    # The runbook block ends the statement with the `;` psql needs; the record and the test do not.
    book = [ln.strip().rstrip(";") for ln in RUNBOOK.read_text(encoding="utf-8").splitlines()
            if ln.startswith("UPDATE device_inventory_store.retention_meta SET value = ")]
    for ln in RUNBOOK.read_text(encoding="utf-8").splitlines():
        if ln.startswith("UPDATE device_inventory_store.retention_meta SET value = ") and not ln.strip().endswith(";"):
            print("runbook statement does not end with ';' (psql would wait at the continuation prompt)")
            bad += 1
    if not book:
        print("no operator repair statement found in the server administration guide")
        return 1
    for b in book:
        if b != want:
            print(f"runbook statement differs from the test constant:\n  book: {b}\n  test: {want}")
            bad += 1
    for label, s in (("doc", stmts[0]), ("test", want)):
        if "now()" in s and "clock_timestamp" not in s:
            print(f"{label} statement uses the transaction-start now()")
            bad += 1
        if re.search(r"-\s*300", s):
            print(f"{label} statement subtracts 300 s (decision 15(g))")
            bad += 1
    # The every-pass MERGE printed in decision 15 equals the source constant (whitespace-normalised).
    m = re.search(r"constexpr const char\* kRemovalsRepairClaimSql =\s*((?:\"(?:[^\"\\\\]|\\\\.)*\"\s*)+);",
                  STORE.read_text(encoding="utf-8"))
    if not m:
        print("kRemovalsRepairClaimSql not found in device_inventory_store.cpp")
        return 1
    src_sql = "".join(re.findall(r"\"((?:[^\"\\\\]|\\\\.)*)\"", m.group(1)))
    rec = re.search(r"one `(MERGE INTO device_inventory_store\.retention_meta[^`]*)`", doc)
    if not rec:
        print("the every-pass MERGE is not printed in the review record")
        return 1
    norm = lambda t: re.sub(r"\s+", " ", t).strip()
    if norm(rec.group(1)) != norm(src_sql):
        print(f"review record MERGE differs from the source constant:\n  doc : {norm(rec.group(1))}\n  src : {norm(src_sql)}")
        bad += 1
    # Every residual id the record cites must be a defined table row (a deleted row once left three
    # dangling citations).
    defined = set(re.findall(r"^\| (DEVREM-[A-Z0-9-]+) \|", doc, re.M))
    cited = set()
    for m in re.finditer(r"DEVREM-[A-Z0-9]+(?:-[A-Z0-9]+)*", doc):
        if doc[m.end():m.end() + 1] == "*" or doc[m.end():m.end() + 2] == "-*":
            continue  # a wildcard such as DEVREM-* or DEVREM-CLOCK-*
        cited.add(m.group(0))
    for c in sorted(cited - defined):
        print(f"{c} is cited in the review record but is not a defined table row")
        bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
