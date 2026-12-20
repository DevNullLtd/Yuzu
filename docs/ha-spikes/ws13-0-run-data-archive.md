# #7051: the archive of the F2, F3, refusal-control and H7-control run data

Record of what is kept. **No product code changed. The HA safe-to-scale gate is NOT lifted, and a second
server replica is NOT a supported deployment.** This advances #7051 (its archive-with-manifest item); it does not
close it, because **there is still no off-host copy**. What exists is a second copy on the same machine, in a
different directory, with checksums. That protects against a rig rebuild or a cleanup of the rig's state
directory. It does not protect against the loss of the machine or its disk, or against a `rm -rf` of the shared parent directory (`~/.local/share/yuzu/ws13-spike/`), which holds both copies.

## What is archived

A per-run tarball of each run directory the F2, F3 and refusal-control records cite, taken on 2026-12-16,
with a per-file SHA-256 manifest for each run. The directory is `~/.local/share/yuzu/ws13-spike/archive-2026-12-16/`
on the machine that ran the rig (mode 0700). It is outside the rig's state directory
(`~/.local/share/yuzu/ws13-spike/current/`), so `ha-gateway-failover-spike.sh down` or a fresh `up` does not
reach it.

| Run (record) | Files | Tarball SHA-256 |
|---|---|---|
| `run-F2-vip-203821` (F2, run 1) | 115 | `0d6d61bc50cad7673e5648d69776798dc84a22ae5d6840bad2f266fecd1f8314` |
| `run-F2-vip-112524` (F2, run 2) | 116 | `16e26dba9b97e4a60c5fd491839654ccd26326d2123da30add07b947edd03c4a` |
| `run-F2-vip-163410` (F2, run 3) | 117 | `087555d50d1b3f58a16704b8167fd67bbd5068674298b9888ca23e23d0ad65aa` |
| `run-F3-vip-170729` (F3) | 121 | `5dcf13ae53b31ec2b2eb804cac2b970dd800bfe75a3f84c7a8292e601baded4e` |
| `refusal-control` (this control) | 8 (seven files plus their manifest) | `refusal-control.files.sha256` lists each file; the agent logs are one tarball, `1e26d64af321681f…` |

Each run directory holds the 100 agents' logs, the three gateways' logs, the server log, `summary.json`,
`recovery.txt`, `dispatch.csv`, `routes.csv`, `gw.csv`, `agent_map.csv`, the fault timestamps and, where the
record names them, the sampler files (`haproxy-sampler.csv` in F2 run 3; `breaker-sampler.csv`, `churn.log`,
`agents-features.yml` and `run4.sh` in F3). The per-file SHA-256 of `summary.json`, `recovery.txt` and the sampler
files agree with the prefixes the F2 and F3 records already cite (for example F3's `summary.json`
`268204a534601de5`, F2 run 3's `haproxy-sampler.csv` `20e805a05b34a2e6`) [measured, compared by the author on 2026-12-16].

The H7 control (`ws13-0-h7-control.md`) adds a subdirectory, `h7-control/`, in the same archive directory
(mode 0700): one tarball and one per-file SHA-256 manifest for each of its ten run directories
(`run-F1-dns-113312` to `run-F1-dns-125712`, 113 to 116 files each), the final invocation's driver script (the earlier two
invocations' scripts were not kept; their logs are) and all three driver logs, and
two manifests, `tarballs.sha256` (the ten tarballs) and `h7-control.files.sha256` (every other file in that
subdirectory). It is the same kind of copy as the rest: **same machine, no off-host copy**, unscrubbed, and
`../tarballs.sha256` does not cover it. `h7-control/tarballs.sha256` itself has SHA-256 `a5c38be7220a3993…`, recorded here so a later change to it is visible. To check it, run `sha256sum -c tarballs.sha256` from inside `h7-control/` for the ten tarballs, and `sha256sum -c h7-control.files.sha256` there for every other file in the directory except that manifest itself. Each run's own files are listed in its `*.files.sha256`, which is checked from inside the extracted run directory.

The finding 10 repeat (`ws13-0-f10-lost-command-repeat.md`) adds a subdirectory, `f10-repeat/`, in the same archive
directory (mode 0700): one tarball and one per-file SHA-256 manifest for each of eighteen run directories (the twelve
counted runs `run-F2-dns-122942` to `-164331`, and the six valid 2026-12-17 runs `092216` to `101850` that are
archived but not tabulated), the five driver logs (the void and invalid batches' included), the four driver scripts,
`tarballs.sha256` (the eighteen tarballs) and `f10-repeat.files.sha256` (every other file there except that
manifest). The void 2026-12-16 and invalid 2026-12-18 run directories are **not** archived (no information). Same
kind of copy as the rest: **same machine, no off-host copy**, unscrubbed, and `../tarballs.sha256` does not cover
it. `f10-repeat/tarballs.sha256` has SHA-256 `bbf8387b22777662…`, recorded here so a later change is visible.

## What is not archived, and what a reader cannot do

- **The data is not in this repository, and nobody but the machine's user can read it.** A reviewer cannot
  re-derive a figure from the repository. They can only check that a prefix a record cites matches a file in the
  archive, if given access to it.
- **No off-host copy exists or is promised by this record.** Moving the tarballs to a shared location is a
  separate decision for whoever owns the retention of lab evidence, and is still open on #7051.
- The rig's `env` file and REST cookie jar, the generated `yuzu-server.cfg` and `footprint.tsv` are **not** in the
  tarballs (they are in the state directory, not in a run directory). The run directories were not scrubbed: the
  agent logs contain whatever the agents logged, including enrollment-related lines of this lab's own
  throwaway rig. Treat the tarballs as lab-sensitive and do not publish them as they are.
- `haproxy.cfg` and the compose files are not in the archive. They are the repository's, at the commit each
  record names, and were not hash-checked at run time.
- Run 1 of F2 and the early 13.0 runs were taken on a heavily loaded host and an uncorrected clock respectively
  (see their records); archiving does not change what those figures can support.

## Checking it

The manifests sit in the same directory as the tarballs, so a match shows the files are unchanged since they were
written, not who wrote them.

From the archive directory, `sha256sum -c tarballs.sha256` verifies the four run tarballs, and extracting one and
running `sha256sum -c` against its `*.files.sha256` from inside the extracted run directory verifies every file.
For the control, run `sha256sum -c refusal-control.files.sha256` from inside `refusal-control/`; `tarballs.sha256`
does not cover it.
