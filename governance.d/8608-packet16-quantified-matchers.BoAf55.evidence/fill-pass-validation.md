# Fill-pass concurrency and retry verification

The author recorded the macOS fixture runtime as `c20425820841609f1cd3eddefbceb7c8c2dc3691`. The checked-in transient-error regression is at `8641ed334911ebfb103fef6a2ffc4b378dc1d438`. The fixture directly called the production fill-pass and membership reader and linked the branch’s result-set store, response store, matchers, Catch2 runner and store tests. Neither run captured git rev-parse or the binary digest. The runtime revision and invocation below are author records. Of the 53 cases, 46 exercised the existing store suite. The scratch harness contained copies of the new regression bodies. The complete daemon and the REST integration translation unit were outside this run.

| 5 December 2026 run | Cases passed | Assertions passed | Wall time for 100,000 members | Calls to gc_sweep returning zero |
|---|---:|---:|---:|---:|
| Initial | 53 | 1,056 | 0.924 s | 27 |
| Confirmation | 53 | 1,067 | 1.156 s | 38 |

Every call counted in the last column occurred while the fill future was outstanding. The fixture had no expired result sets. These counts measure opportunities for the caller to perform work. The fixture made no deletion or full-daemon retention-cadence measurement. The assertion total varies because every completed GC call has an assertion.

The busy-pass case observed one fetch during the blocked job and completion by the time scope exit returned. The standard library future’s destruction semantics supply the join guarantee. The controlled cancellation case started with the stop flag already set. A separate test of the copy of the transient-error regression recovered both expected members after a PostgreSQL error. The permanently unavailable relation produced `read_failed` and zero members. The harness left the daemon’s failed-row write and its metric unmeasured. The healthy two-frame Echo case with 10,000 distinct rows satisfied an exact-count matcher.

An earlier independent review witnessed the hashes of fixture.cpp, initial.log and initial.xml. The committed manifest first recorded confirmation.log, confirmation.xml and postgres-version.txt. The author recorded using a fresh Unix-socket PostgreSQL database for each run and querying the confirmation database before running the tests. The retained version string identifies PostgreSQL 16.16. Its capture contains no connection details or test-run identifier. The fixture source, console output, JUnit reports, version string, and SHA-256 manifest are in [fill-pass](fill-pass/). To verify the retained files:

```sh
cd governance.d/8608-packet16-quantified-matchers.BoAf55.evidence/fill-pass
shasum -a 256 -c sha256.txt
```

The author recorded this test invocation.

```sh
pg-store-tests '[result_set],[p16_projection],[p16_maxfill]' \
  --reporter console --reporter JUnit::out=confirmation.xml
```

`pg-store-tests` is the scratch executable built from the included fixture with the Meson server-test headers and link dependencies. `YUZU_TEST_POSTGRES_DSN` points to the private test PostgreSQL instance. The retained harness has no main function or build command, so the repository alone cannot reconstruct that historical executable. The repository’s normal supported Linux server-test target contains the integration regression. The independently linked macOS route acceptance ran separately and is described in [combined-route-acceptance.md](combined-route-acceptance.md).
