# Roadmap

The goal is to let local agents discover credential names and perform authorized work without putting secret values into prompts, logs or project files. Each milestone below is a target. A checked box indicates implemented code. Live checks are tracked separately.

## v0.1.0 — Verify the existing CLI

- [x] Keychain storage, metadata, namespace search, rename, copy, picker and delete
- [x] Environment injection, project profiles, import previews, shell completion and shared agent skill
- [x] CLI biometric prompts, production namespace checks, attempt history and fixed HTTPS GET broker
- [x] Verify saving, reading, command injection, biometric approval and deletion on a logged-in Mac
- [x] Verify overwrite and rename in a logged-in Mac session
- [x] Verify create-only generation and description edits against disposable login Keychain entries
- [x] Verify import and biometric cancellation
- [ ] Verify clipboard expiry, picker, and `secret broker` with a disposable token against a trusted endpoint

## v0.2.0 — Agent preflight and local setup

- [x] Diagnose Keychain metadata access, biometric availability and agent skill installation
- [x] Support machine-readable discovery, existence checks, profile validation and version output
- [x] Generate passwords directly into Keychain and edit descriptions without reading values
- [x] Add an interactive agent setup wizard
- [x] Add project initialization, guided add and live fuzzy selection
- [x] Add argument completion
- [x] Add encrypted backup and recovery with a tested restore procedure
- [x] Verify a real backup and restore, including a Touch ID rule, on a logged-in Mac

## v0.3.0 — Credential protection

- [x] Add an opt-in native store with biometric access controls and no login fallback
- [ ] Remove the experimental `--native` option before the outside review for v1.0.0. It needs an Apple-issued identity, so forks could not use it
- [x] Add an update-only rotation prompt with policy checks
- [x] Add authenticated removal for explicit login Keychain rules and recovery guidance
- [x] Verify protected rotation and cancellation on a logged-in Mac with ./verify-protection.sh
- [x] Record access outcomes and test that logs omit credentials and command arguments
- [x] Define per-agent and per-workspace grants, signed client identities and timed broker approval reuse

## v0.4.0 — Agent integrations

- [x] Detect installed agents, configure selected integrations and report actionable failures
- [x] Verify Codex MCP discovery and workspace-scoped metadata grants in a live session
- [x] Verify CLI environment injection with a disposable credential in fresh Codex, Claude Code and OMP sessions without printing its value. Codex requires the opt-in sandbox profile described in the README.
- [x] Verify fresh-session MCP metadata calls in Codex and Claude Code
- [x] Verify shared skill use in Orca-hosted Claude Code and OMP sessions
- [x] Verify a successful `secret_check` with a disposable token against a trusted endpoint
- [x] Provide stdio MCP metadata, fixed-endpoint status check and approval lock tools

## v0.5.0 — Scoped fetches and approved changes

- [x] Limit read-only grants to a fixed destination, approved response fields and an expiry
- [x] Verify `secret_fetch` with a disposable token against a trusted endpoint
- [x] Add approved change actions with listed choices
- [x] Verify `secret_act` with a disposable token against a trusted endpoint
- [x] Test denied calls, redirects, expired grants and response leaks for read-only grants

## v0.6.0 — Isolated credential service

Design: `docs/superpowers/specs/2026-12-22-isolated-service-design.md`. Works without an Apple Developer ID.

- [x] Confirm the platform assumptions with permanent automated and live checks
- [x] Hold credentials under a separate macOS account and accept only the approved `secret` program
- [x] Verify a fresh Touch ID approval in the service for every use, except short MCP approvals
- [x] Install, update and uninstall safely, restoring the previous version if an update fails
- [x] Move credentials between the login Keychain and the service without losing one
- [x] Verify revoked and expired grants, changed workspaces and invalid client identities are denied
- [x] Verify temporary approvals clear on service restart or crash and no stale session access is reused
- [x] Add emergency grant revocation for all grants or a selected agent/workspace, clearing broker-side temporary approvals
- [x] Verify revocation takes effect immediately and document that already-injected values cannot be recalled
- [x] Back up and restore isolated entries, and pass the attack checks and a security review

## v0.7.0 — Logins and authenticator codes

Design: `docs/superpowers/specs/2026-12-22-logins-and-codes-design.md`. Needs the isolated service from v0.6.0.

- [x] Enroll TOTP credentials through hidden CLI input accepting a manual setup key or `otpauth://` URI
- [x] Support standalone TOTP credentials, and logins that group a username, password and optional TOTP under one name; keep password and OTP authorization separate
- [x] Store both only in the isolated service, and include them in backups
- [x] Generate TOTP codes locally on demand without logging or caching codes or exposing the seed
- [x] Allow explicitly granted agents to request a current code without exposing the TOTP seed; require a separate OTP grant from password access
- [x] Test RFC 6238 vectors, time-step rollover, malformed enrollment data and audit-log redaction

Optional follow-up: decode a user-selected local QR image for services that provide no manual setup key. Process it locally and treat the image as a secret.

## v0.8.0 — One vault for every credential

Design: `docs/superpowers/specs/2026-12-23-vault-design.md`.

- [x] Confirm the new platform assumptions with permanent automated and live checks
- [x] Separate the shared vault, rules and backup code from the macOS parts, and test it on macOS, Linux and Windows
- [x] Keep credentials, agent access, history, last use and expiry dates in one encrypted, documented format, with room for SSH keys, certificates and website addresses
- [x] Encrypt names, descriptions, agent access and history, not only values
- [x] Let the user choose for each credential, and as a default, whether to approve every time, once per terminal session, or not at all
- [x] End sessions when the screen locks, the Mac sleeps or `secret lock` runs
- [x] Add a passphrase for Macs without Touch ID or without a security chip
- [x] Limit a credential to chosen programs, report uses of open credentials, and add decoy credentials
- [x] Move credentials from the login Keychain and from v0.7.0 without losing one, and keep a way back
- [x] End agent access when any credential is deleted or renamed
- [x] Back up modes and expiry dates, and publish build attestations with each release

## v0.8.1 — Safer execution and credential review

- [x] Add opt-in `secret run --clean-env` with a documented minimal base environment and only explicitly mapped credential variables
- [x] Test that clean execution omits unrequested inherited variables and passes requested mappings
- [x] Add a read-only review of expired grants, explicit credential expiry dates and last-used information, using what the vault records
- [x] Use provider-set or user-set expiry information; do not impose arbitrary password age expiration

## v0.8.2 — Linux

Design for v0.8.2 and v0.8.3, which are built in parallel: `docs/superpowers/specs/2026-12-24-linux-windows-design.md`.

- [x] Design and check how the service recognises the approved program, holds its keys and asks the user, and state what it cannot stop
- [x] Add the service, installer, approvals and agent checks, with attack checks and a live check
- [x] Keep credentials only in the vault. Before an uninstall, offer an encrypted backup or an export to the Secret Service, such as GNOME Keyring or KWallet
- [x] Publish a Linux release

## v0.8.3 — Windows

- [ ] Design and check how the service recognises the approved program, holds its keys and asks the user, and state what it cannot stop
- [ ] Add the service, installer, approvals and agent checks, with attack checks and a live check
- [ ] Keep credentials only in the vault. Before an uninstall, offer an encrypted backup or an export to Windows Credential Manager
- [ ] Publish a Windows release

## v0.8.4 — Clearer approvals and everyday agent use

- [ ] Show in each approval prompt which verified program asked, and say "unknown" when that cannot be verified
- [ ] Show in `secret review` when the last backup was made and how many credentials changed since. It cannot know whether the file still exists
- [ ] Let one agent rule cover all git worktrees of a repository, only if the user chooses it, checking the link from both the repository and the worktree
- [ ] Add `secret version --check` to look for a newer release, only when the user runs it

## v0.9.0 — Browser sign-in for agents

Mac and Chromium browsers first. Built in parallel with v0.8.2 to v0.8.4, without waiting for them. Whatever is ready first takes the next version number.

- [x] Check first, in each way agents control a browser, what an agent can read after a fill, and whether the extension can notice an attached debugger and refuse. Decide from this whether to fill and submit in one step. If an agent can always read a filled password, stop and decide before building more
- [x] Update the isolated-service design and protocol for a browser extension bridge while keeping the extension UI narrow and local
- [x] Add website addresses to the logins from v0.7.0
- [x] Let an agent ask for a fill through MCP by the name of a login the user allowed, for one agent and project directory. It cannot supply an address
- [x] Ask for approval of every fill, showing the agent, the login and the website. Password and code need separate approvals
- [x] Authenticate the native messaging host, supported browser and installed extension; do not trust a caller-supplied origin or extension ID by itself
- [x] Sign in with a tab that `secret` opens itself, never the agent's, and refuse if a debugger is attached. Tests with a local Keycloak showed that an agent can read a password filled in its own tab
- [ ] Get omp to leave such a tab alone. It attaches to every new tab, so sign-in is refused without this
- [x] Fill only on an exact HTTPS scheme, host and port match, and on the saved path, because Keycloak realms can share a host; require explicit addresses for other login or SSO origins
- [x] Recheck the page and its address immediately before filling, including after redirects or multi-step login navigation
- [x] Use least-privilege site access; refuse cross-origin frames, and fill and submit in one step
- [x] Return fill status to agents without returning password or OTP values, and document limits when an agent can inspect the browser through debugging tools
- [x] Fail closed on cancellation, origin changes, native-host or service restarts, and browser protocol version mismatches
- [ ] Test multiple accounts, subdomain and port mismatches, redirects, SSO origins, dynamic fields, iframes, private browsing, OTP time-step rollover and install/update/removal
- [ ] Pass an independent review of the security parts before the release

## v0.10.0 — File-backed credentials and agent tools

- [ ] Support SSH private keys and client certificates through `ssh-agent` or file descriptors without writing plaintext credential files to disk
- [ ] Verify authorization, revocation and cleanup for file-backed credential use
- [ ] Hide values in the output of `secret run` when it does not go to a terminal, and document that encoded values are not noticed
- [ ] Let broker-only entries sign in with a fixed header name, Basic or a fixed query, and refuse replies that contain the credential in encoded form too. This reopens a non-goal of v0.5.0
- [ ] Add credential helpers for git, the AWS CLI and Claude Code's `headersHelper`, each tied to a fixed host
- [ ] Import tokens from the MCP settings of agents, with a preview of names only and advice to replace them at their provider
- [ ] Store recovery codes, for which the vault format already has a reserved kind

## v0.11.0 — More browsers

- [x] Test first, with a local Keycloak, whether a session from Google Chrome works in Playwright and Puppeteer with Chromium. It does, except for apps that keep the sign-in only in memory. See the [results](docs/superpowers/specs/2026-12-25-session-handover-design.md)
- [ ] On hold until there is an app that it helps, because the user's own apps keep the sign-in in memory: hand a signed-in session to an agent's own browser, for tools that attach to every tab and browsers whose maker cannot be verified. `secret` signs in with a verified Google Chrome and a temporary profile, and the agent never gets the password or code
- [ ] Make this a permission of its own, apart from sign-in, and say in every prompt that the agent gets the session itself
- [ ] Hand over only cookies and site storage of the addresses the user allowed, and leave out those of the sign-in service, because they can open every app that uses it
- [ ] Say that revoking the permission cannot end a session that was handed over, because the site decides when it ends
- [ ] Keep the session out of agent conversations, history and logs. Write it to a file only the user can read, and delete it soon after
- [ ] Support Firefox, then package Safari through a containing macOS app
- [ ] Support browser sign-in on Linux and Windows, and state what it cannot stop there

## v1.0.0 — Distribution

- [x] Implement macOS CI and tagged release packaging for Apple Silicon and Intel
- [ ] Verify hosted release runs and Intel execution. Developer ID signing and notarization are optional
- [ ] Publish a Homebrew formula and test install, upgrade and removal without deleting credentials. An upgrade must not leave the program and the approved service with different versions
- [x] Choose a license (MIT)
- [ ] Document troubleshooting, recovery and security boundaries
- [ ] Stop adding features, then pass an outside security review that includes browser sign-in
- [ ] Decide whether to keep login Keychain storage on macOS, or only as a place to export to before an uninstall
- [ ] Consider Touch ID and a passphrase together for the most important credentials

## Current security boundary

The README lists [what the vault protects and what remains possible](README.md#what-it-protects). For credentials that stay in the login Keychain, the checks run in the CLI, so a program with independent access to the same item can bypass them. Use disposable values for live verification.

## Native access-control experiment

Compile with `swiftc Integration/native-probe.swift -o .build/native-probe` after creating .build. Running the result without arguments checks construction of an access control object and does not access saved entries. On an enrolled Mac in an appropriately signed environment, pass `--live` to test an isolated disposable entry in the Data Protection Keychain. This requires biometric approval. The test checks silent denial, reads the item with authentication and attempts cleanup.

The default backend remains on its original Keychain service. Before changing that default, verify a stable signing identity and Keychain entitlements across upgrades. Test denial from another process, biometric enrollment changes and recovery. Do not migrate live entries during the experiment.
