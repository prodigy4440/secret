# Roadmap

The goal is to let local agents discover credential names and perform authorized work without putting secret values into prompts, logs or project files. Each milestone below is a target. A checked box indicates implemented code. Live checks are tracked separately.

## v0.1.0 — Verify the existing CLI

- [x] Keychain storage, metadata, namespace search, rename, copy, picker and delete
- [x] Environment injection, project profiles, import previews, shell completion and shared agent skill
- [x] CLI biometric prompts, production namespace checks, attempt history and fixed HTTPS GET broker
- [x] Verify saving, reading, command injection, biometric approval and deletion on a logged-in Mac
- [ ] Verify overwrite and rename in a logged-in Mac session
- [ ] Verify create-only generation and description edits against disposable login Keychain entries
- [ ] Verify clipboard expiry, picker, import, biometric cancellation, and a disposable broker token against a trusted endpoint

## v0.2.0 — Agent preflight and local setup

- [x] Diagnose Keychain metadata access, biometric availability and agent skill installation
- [x] Support machine-readable discovery, existence checks, profile validation and version output
- [x] Generate passwords directly into Keychain and edit descriptions without reading values
- [x] Add an interactive agent setup wizard
- [x] Add project initialization, guided add and live fuzzy selection
- [ ] Add argument completion
- [ ] Add encrypted backup and recovery with a tested restore procedure

## v0.3.0 — Credential protection

- [ ] Enforce biometric access with native Keychain controls and test denial outside the CLI
- [x] Add an update-only rotation prompt with policy checks
- [ ] Verify rotation on protected items and implement removal of protection with recovery documentation
- [ ] Record access outcomes and test that logs omit credentials and command arguments
- [ ] Define per-agent and per-workspace permissions, verified identities and expiring grants

## v0.4.0 — Agent integrations

- [x] Detect installed agents, configure selected integrations and report actionable failures
- [ ] Test discovery and injection in fresh Claude Code, Codex, OMP and Orca sessions
- [ ] Provide MCP tools for metadata and approved actions with stable error codes and no raw credential retrieval

## v0.5.0 — Isolated broker

- [ ] Move credential access under a separate OS identity with authenticated callers
- [ ] Bind grants to approved operations, methods, destinations and response fields
- [ ] Test denied calls, redirects, expired grants, response leaks and direct Keychain access

## v1.0.0 — Distribution

- [x] Implement macOS CI and tagged release packaging for Apple Silicon and Intel
- [ ] Verify hosted release runs and Intel execution, add Developer ID signing and notarization
- [ ] Publish a Homebrew formula and test install, upgrade and removal without deleting credentials
- [ ] Document troubleshooting, recovery and security boundaries. Choose a license before distribution.

## Current security boundary

The current broker and Touch ID checks run in the CLI. A program with independent access to the same Keychain item can bypass those checks. Injected values are visible to the launched process and its descendants. Use disposable values for live verification.

## Native access-control experiment

Compile with `swiftc Integration/native-probe.swift -o .build/native-probe` after creating .build. Running the result without arguments checks construction of an access control object and does not access saved entries. On an enrolled Mac in an appropriately signed environment, pass `--live` to test an isolated disposable entry in the Data Protection Keychain. This requires biometric approval. The test checks silent denial, reads the item with authentication and attempts cleanup.

The release CLI remains on its original Keychain service. Before changing that default, verify a stable signing identity and Keychain entitlements across upgrades. Test denial from another process, biometric enrollment changes and recovery. Do not migrate live entries during the experiment.
