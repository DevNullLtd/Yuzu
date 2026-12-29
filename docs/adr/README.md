# Architecture Decision Records

Accepted decisions live here as one file per decision. This README covers **how ADRs are numbered** — a convention that was previously unwritten and drifted as a result (issue #2736).

## Numbering is author-namespaced

Each regular author owns a thousand-block. Pick the next free number **inside your own block**.

| Block | Owner |
|---|---|
| `0xxx` | Nathan Dornbrook / platform |
| `1xxx` | Dave Rae |
| `2xxx` | Fraser Jarvis (@fjarvis) |
| `3xxx` | Alex Young (@Doomgoose) |
| `4xxx` | Andy Younie (@lesault) |
| `6xxx` | Liam Somerville (@liamsomerville) |

Not on the list? Use `0xxx` (platform) or ask for a block.

This is why ADR-0022 was renumbered to **ADR-1005** — it is Dave Rae's, and 0022 sat in the platform block.

Alex Young's five ADRs that sat in the platform block carry `3xxx` numbers too. A changelog entry or governance ledger row that cites one of the numbers on the left means the ADR on the right:

| Cited as | ADR |
|---|---|
| `0013` | `3014-attack-chain-correlation.md` |
| `0014` | `3015-prediction-engine.md` |
| `0015` | `3016-echo-arp-dns-capture-sources.md` |
| `0020` | `3017-echo-netqual-windows-retrospective.md` |
| `0024` | `3018-software-licensing-entitlements.md` |

One platform ADR was renumbered within the block, after a number collision: governance ledger rows for PR #6703 that cite ADR-0077 for enrollment packages mean `0080-enrollment-packages-and-bootstrap-credential.md`. Every other citation of ADR-0077 means `0077-outbound-connection-store.md`.

### Picking your next number

```bash
ls docs/adr/ | grep -oE '^[0-9]{4}' | sort -n | tail -20   # what's taken
```

Take the next free number in your block. Filename is `<number>-<kebab-slug>.md`. **Record the author** in the frontmatter (`owner:`) or a `**Authors:**` line — without it nobody can tell which block an ADR belongs to. Older ADRs are inconsistent about which of the two forms they use; either is fine, but one of them is required.

## The convention binds prospectively

It was adopted **after** most `0xxx` ADRs were written, so the low block is mixed: roughly 20 ADRs sit in `0xxx` whose owner or Authors line names a namespaced author (10 @lesault, 7 Dave Rae, 2 Liam Somerville, 1 Fraser Jarvis; recounted 2026-12-12). The Postgres store-migration ADRs (0030, 0036–0065) are counted as platform records whatever their committer. Two of the 20 (0070, 0071) were numbered after this convention was adopted.

**Those are not errors, and are renumbered only when their author chooses to move them.** They predate the rule, and renumbering them would churn thousands of inbound references across `CLAUDE.md`, `AGENTS.md`, `CONTEXT.md`, `docs/`, and code comments — several through routed-concern rows carrying catastrophic-if-violated invariants. Otherwise leave them where they are. <!-- cutover-ok: ADRs written before the numbering rule; not a build -->

New ADRs follow the table above.

## Known number collisions

Two numbers currently host **two accepted ADRs each**. Renumbering is deferred for the reference-churn reason above, so until then a bare number is ambiguous — **cite these by filename, never by number alone**:

| Number | Files sharing it |
|---|---|
| `0016` | `0016-agent-daily-sync-framework.md` (Dave Rae) · `0016-live-only-demos.md` (Nathan) |
| `0031` | `0031-engine-principal-store.md` (platform) · `0031-presentation-core-engine-decomposition.md` (Dave Rae) |

Disambiguation for the two that appear in routed-concern rows:

- **"ADR-0016"** in `CLAUDE.md` / `AGENTS.md` routed concerns means the **agent daily-sync framework** (installed-software inventory).
- **"ADR-0031"** is used with *both* meanings — the engine-principal store in the auth/RBAC row, and the presentation/core/engine decomposition in the headless-platform row. Read the surrounding row to tell which.

Tracked in issue #2736.

## Related

- `docs/agents/domain.md` — how ADRs fit the wider domain-doc set
- `CONTEXT.md` — domain language and bounded contexts
