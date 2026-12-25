# v0.8.4 — Clearer approvals and everyday agent use (design)

**Date:** 2026-12-26
**Status:** approved in brainstorming (shape + both open steers resolved). This is the spec the implementation plan argues from.

## Intent and why

v0.8.3 made `secret` usable on Mac, Linux and Windows. v0.8.4 is polish for daily agent use: make each approval say plainly *who asked and whether that was verified*, give `secret review` a backup status, let one agent rule cover a repository's worktrees without widening the trust model, and let the user check for a newer release on demand. It also folds in three Windows installer/robustness fixes queued after the v0.8.3 release.

No change to how credentials are stored or protected. `VERSION` → `0.8.4` only when the release is prepared.

## Goals

1. Every approval prompt names the asking agent and marks it **verified** or **unverified/unknown**, consistently across platforms and honest to what the service actually checked.
2. `secret review` shows when the last backup was made and how many vault credentials changed since, with honest caveats.
3. An **opt-in** agent rule can cover all git worktrees of one repository, with the worktree↔repo link verified in both directions and bound by inode.
4. `secret version --check` reports, only when the user runs it, whether a newer release exists — no auto-update, no telemetry.
5. Ship the three queued Windows fixes.

## Non-goals / anti-goals

- No auto-update, no background update check, no telemetry (would betray the no-network-by-default stance).
- The repo-wide grant is **not** a new security barrier: it stays within today's model ("grants limit cooperating agents, not a barrier against a malicious one"). It must not weaken the exact single-directory binding for ordinary grants.
- No raw executable paths in prompts (not more trustworthy than family+verified, just noisier).
- Not changing the vault/backup file format.

## Constraints (project-wide)

- Three platforms: shared logic in `VaultCore`, platform code in `VaultMac`/`VaultLinux`/`VaultWindows`, CLI in `secret`.
- Off-Mac, the CLI deliberately avoids Foundation networking (redirects/large bodies handled unsafely there); all web work on Linux/Windows goes through the service (`Web.swift:10-13`).
- All web requests stay hardened: one address, no redirects, size-capped, ephemeral, no cookies/cache/credentials; `Web.isSafe()` refuses if proxy/TLS env vars are set.
- Prompt text shown on the Linux/Windows secure path must pass the existing sanitizers (`ControllingTerminal.safe`).
- Grant envelope is versioned (`Access.swift` GrantFormat v2); adding a grant field means a new version that still reads v2.
- TDD throughout; existing tests may not be removed or weakened.

## Feature designs (approaches + chosen)

### 1. Verified "who asked" in approvals  *(small)*

**Today:** prompts embed only the agent family via `Words.agent` (`Words.swift`); macOS verifies the agent's code signature in `Client.identify` (`VaultMac/Identity.swift`) but keeps only the family and shows no marker; Linux/Windows append a hardcoded "(agent not verified)". `agentVerified: Bool?` already exists (`Words.swift`, surfaced in `access list`).

**Chosen:** drive display off `agentVerified` consistently in the one chokepoint (`Words.agent` + the five builders in `GrantText.swift`):
- verified true (macOS, signature matched) → `codex — verified`
- verified false (Linux/Windows, or unverifiable) → `codex — unverified`
- family unknown → `an unrecognized program`

Honest to what the service computed; no executable paths. The marker is prompt/display text (not added to the signed `Approval.statement`) — it reflects a check the service already made, and binding it into the signature is unnecessary and out of scope.

**Rejected:** showing the verified bundle id / executable path — noisier, no extra trust. Adding the marker to the signed statement — scope creep, no threat it closes.

**Touches:** `Words.swift`, `GrantText.swift`; the per-platform render points (`VaultMac/Policy.swift` localizedReason, `VaultWindows/Questions.swift` preamble, `VaultLinux/AgentApproval.swift`). The Linux/Windows "nobody can check which program is asking" preamble stays but is reconciled with the new per-line marker so they don't contradict.

### 2. Backup status in `secret review`  *(small–medium)*

**Today:** no authoritative "last successful backup" exists; only audit-log `backup` lines (user-editable) and the decoy "backup requested" alerts. Vault entries carry reliable `modified` ms (`IsolatedEntry`, `Message.swift`); login-Keychain entries lack reliable dates.

**Chosen:** on a successful `secret backup`, persist a single **last-backup timestamp** (ms) in a small state record the service owns, alongside the vault state. `secret review` gains a backup section: "Last backup: <date>" + "<n> vault credentials changed since" (count of isolated entries with `modified` > last-backup), with caveats: it cannot confirm the backup *file* still exists, and login-Keychain items can't be counted. If no backup has ever been recorded: "No backup recorded."

**Rejected:** deriving the time from the audit log — the log is untrusted/editable, making the figure unreliable; a stored timestamp matches the rest of the state model and is simpler to reason about.

**Touches:** `BackupCommand.swift` (write timestamp on success), a stored field for it, `ReviewCommand.swift` (`Review` + `Review.lines()` + `Places.review()`), JSON output parity.

### 3. One rule for a repository's worktrees (opt-in)  *(large; security-sensitive)*

**Today:** a grant binds to one `Workspace` = path + device + inode, matched by exact equality (`Access.swift`, `AccessFile.matching`, `Service.grant`). No git awareness anywhere.

**Chosen:** add an opt-in flag on the grant ("whole repository"), set only via `secret access allow … --repo` (exact flag name TBD in plan). Semantics:
- At grant creation, resolve the current directory to its git **common dir** (the real repository `.git` directory) and record *that directory's* device+inode as the repo identity, in a new grant field (new GrantFormat version that still reads v2).
- At use, resolve the caller's current directory to its common dir and match a `--repo` grant when the resolved common-dir identity equals the grant's recorded repo identity.
- **Both-directions link check, inode-bound:** verify the worktree's `.git` resolves to `<common>/worktrees/<name>` **and** `<common>/worktrees/<name>/gitdir` points back to this worktree — each step stat/inode-checked, never trusted as a path string, because a `.git` file is user-writable. If either direction fails, fall back to the ordinary exact single-directory match (never silently widen).
- Ordinary (non-`--repo`) grants keep today's exact binding unchanged.

This stays inside the existing trust model (cooperating agents). It does not defend against a malicious local process — consistent with the scoped-grants spec — but it must not let a planted `.git` redirect a grant to an unrelated repo, hence the inode-bound, both-ways check.

**Rejected:** matching by repo path/toplevel string (spoofable via a planted `.git`); widening by default (violates least privilege and the opt-in requirement).

**Touches:** `Access.swift` (Workspace/AccessRule model + GrantFormat version), git resolution in `VaultUnix/Folders.swift` + `VaultWindows/UserFiles.swift`, matchers (`AccessFile.swift`, `Isolated.swift`, `ServiceAgents.swift`), `secret/Allow.swift` (opt-in parse), `MCP.swift` `caller()` re-validation, and `GrantText`/`access list`/`review` display of the broadened scope.

### 4. `secret version --check`  *(small–medium)*

**Today:** `version` is local-only (`Preflight.swift`, `Basics.swift`). The only HTTP is the bearer-authenticated credential broker (`Web.swift`), with real networking init macOS-only; Linux/Windows web goes through the service.

**Chosen (cross-platform via the service — the resolved steer):**
- A user-run-only `secret version --check` that performs one hardened, **unauthenticated**, redirect-refusing, size-capped GET to the GitHub releases API for this repo, parses the latest tag from the (untrusted, capped) JSON, and prints whether the running version is current or a newer one exists, with the release URL. Never downloads or updates.
- New token-less fetch entry point beside `Broker`/`Sender`, reusing the hardened `Exchange` (`Web.swift`). On macOS the CLI calls it directly (as it already does for the broker); on Linux/Windows it is routed through the service, consistent with all other web work there (new service request kind carrying no credential).
- Respects `Web.isSafe()`: if proxy/TLS env vars are set, it declines and says why (consistent, conservative).

**Rejected:** macOS-only (inconsistent, leaves Linux/Windows users with no in-tool check); a background/auto check (violates no-telemetry).

**Touches:** `Preflight.swift` (`--check` flag + output), `Complete.swift`/`Extras.swift`/`secret.swift` (completion/usage), `Web.swift` (token-less GET), the service request path for Linux/Windows, version comparison helper.

## Queued Windows fixes (fold into this release)

1. **Update-path file-in-use wait** — the removal wait (`WindowsPackages/msi.ps1`) is gated on `NOT UPGRADINGPRODUCTCODE`, so an update skips it; a program holding `package\secret.exe` during an update could trigger a restart that deletes the new file. Fix so the installer waits before it removes the old version on update too. Reproduce on CI (updating **from the published 0.8.3**) before fixing. Note: the 0.8.3→0.8.4 hop is coverable only by the 0.8.4 installer waiting on its own side before removing 0.8.3.
2. **`win_run` handle inheritance** (`Commands.c`) — `CreateProcessW` with `bInheritHandles=TRUE` and no handle list; give it an explicit `STARTUPINFOEX` handle list limited to std handles. Caution: `win_run` passes the *user's* handles, so don't copy `win_run_helper` verbatim — every listed handle must be inheritable, Windows may reject a duplicate (stdout/stderr sharing one via `2>&1`), and a std handle can be missing; test shared/redirected/missing handles.
3. **PATH normalization** (`Services.swift` `SearchPath.changed`) — match entries by canonicalized long path, not exact text, so an 8.3/short-name/other-form existing entry isn't duplicated on install or left stale on uninstall. Normalize only for the comparison; leave entries verbatim (e.g. `%SystemRoot%`); fall back to text compare when a folder no longer resolves.

## What's left to the builder

Exact flag spelling for #3 and #4, exact prompt wording for #1 (within the "— verified / — unverified / an unrecognized program" scheme), the stored-field location for #2's timestamp, and the version-comparison rule for #4 (semver compare of tag vs `version`). These are the implementer's to settle within the above.

## Review focus (for the final review; tests to be pinned in the plan)

- #3: a planted/forged `.git` file must **not** widen a grant to an unrelated repo (both-directions inode check); a `--repo` grant must not match a directory outside the repo; ordinary grants unchanged.
- #1: prompt never claims "verified" on Linux/Windows; unknown family reads as unrecognized.
- #4: refuses on proxy/TLS env; handles a malformed/oversized/redirecting release response without crashing or hanging; never prints anything that could be read as a credential.
- Windows fix 1: an update with the file held does not leave the service down or delete the new file (confirm the exposure first on CI from published 0.8.3).
