# `SCORECARD_READ_TOKEN` — fine-grained token for OpenSSF Scorecard

## What it is

A fine-grained GitHub personal access token that `.github/workflows/scorecard.yml` passes to `ossf/scorecard-action` as `repo_token`. Upstream says such a token is needed only to read classic Branch Protection settings, and that Repository Rules (rulesets) are readable with the workflow's default token. `main` and `dev` have no classic branch protection (the API answers "Branch not protected"); they are protected by the `Protect Main` and `Protect Dev` rulesets. So the token may no longer change the score. That has not been measured: the published result of 2026-12-14 scored Branch-Protection 8/10 while the secret was set. To find out, delete the secret, let one Scorecard run publish with the default token, and compare: if Branch-Protection holds, retire the token; if it drops, store a token again.

The secret is optional by design: the workflow falls back to `github.token` when the secret is empty, so fork runs and first-time-setup scans still succeed.

## Required permissions

Fine-grained token, as upstream documents it (`ossf/scorecard-action`, `docs/authentication/fine-grained-auth-token.md`):

| Setting | Value |
|---|---|
| Resource owner | `DevNullLtd` |
| Repository access | Only select repositories: `DevNullLtd/Yuzu` |
| `Administration` | Read-only (needed to read branch-protection settings) |
| `Metadata` | Read-only (set automatically with Administration) |

Grant nothing else. Upstream lists `Webhooks: Read-only` only for its experimental Webhook check, which we do not use. A classic token also works, but upstream strongly discourages it because its scopes are much broader; do not go back to one.

## Rotation

- **Cadence:** before the token expires, and immediately on any signal of compromise (unexpected workflow run, unauthorised access log, token leak). Give it the same expiry as the other CI tokens (`docs/ci-troubleshooting.md` §9).
- **Process:**
  1. On the token's page (Settings → Developer settings → Personal access tokens → Fine-grained tokens) choose **Regenerate token**. It keeps the permissions above. The old value stops working at once.
  2. Store the new value: `gh secret set SCORECARD_READ_TOKEN --repo DevNullLtd/Yuzu` (it prompts for the value).
  3. Run Scorecard once: `gh workflow run scorecard.yml --ref main`, and confirm the `analysis` job succeeds and the published Branch-Protection score has not dropped.
  4. Delete the old token if you replaced it rather than regenerated it (`docs/ci-troubleshooting.md` §9).
- **Reminder:** set one calendar reminder a week before the shared CI token expiry.

## Who holds it

The token is held by fjarvis (regenerated 2026-12-21). A shared org account or a GitHub App would be a better long-term home; see below.

## Why a PAT and not a GitHub App

The Scorecard action's `repo_token` input expects a bearer token that the action passes to the GitHub API as `Authorization: token <value>`. GitHub App installation tokens are valid bearer values but require a signing-key-based exchange step per run, which `ossf/scorecard-action` does not orchestrate. If Sigstore / OSSF ships a GitHub-App-backed variant of the action in the future, migrate to it — an App key does not expire, so there is less rotation overhead.

## GitHub token format (stateless `ghs_`) — compatibility confirmed

GitHub is rolling out a new stateless, JWT-format installation/`GITHUB_TOKEN` value (`ghs_` prefix, up to **520 characters**) — see the [2026-05-15 changelog](https://github.blog/changelog/2026-05-15-github-app-installation-tokens-per-request-override-header/). **Audited 2026-06-22: Yuzu's entire GitHub token estate is unaffected.**

- **No GitHub App** anywhere in the repo at the time of the audit — we minted no installation tokens, so the temporary `X-GitHub-Stateless-S2S-Token` override header was irrelevant. Since then `vcpkg-baseline-update.yml` mints one for the bump App with `actions/create-github-app-token` (`docs/dependency-updates.md`, "The bump App"); it hands the token to `git` and `gh` without parsing it, so the point below still holds.
- **Every token is consumed opaquely.** `SCORECARD_READ_TOKEN`, the Actions `GITHUB_TOKEN`, `RUNNER_INVENTORY_TOKEN`, `GHCR_PAT`, `CLA_REPO_ACCESS_TOKEN`, and `gh auth token` are all handed straight to `gh`, `docker login --password-stdin`, or `ossf/scorecard-action` as bearer strings. No workflow or script parses, length-checks, regex-validates, truncates, or persists a GitHub token — so the longer format and `ghs_` prefix pass through transparently.
- **Product code is out of scope.** Yuzu's runtime never calls `api.github.com`. The `Authorization: Bearer` length caps in `auth.cpp` (64 hex session / 256 API token) govern Yuzu-issued tokens only, never GitHub's.

**The one place this could change:** if a future migration mints a GitHub App installation token here (per "Why a PAT and not a GitHub App" above), that new code path must treat the value as an opaque string up to 520 chars — never assume a fixed length or a `ghp_`/40-char shape.

## Pitfalls

1. **An expired token fails the run; a deleted one does not.** The fallback `secrets.SCORECARD_READ_TOKEN || github.token` applies only when the secret is empty. An expired or revoked token is still a value, so the action is handed a token GitHub refuses and the `analysis` job fails. Only a deleted secret falls back to `github.token`, and then the run succeeds with whatever score the default token can reach.
2. **Scope creep.** If a future Scorecard version requires additional scopes, the error message is opaque (`403 Resource not accessible by integration`). Check the `ossf/scorecard-action` release notes before widening scopes — most claims for wider scope come from misconfigured workflows, not actual scorecard requirements.
