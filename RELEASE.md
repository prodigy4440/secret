## Secret 0.8.4 — Clearer approvals and everyday agent use

Polish for daily work with coding agents. Nothing changes in how credentials are protected or stored.

- **Each approval says who asked, and whether that was checked.** On a Mac, where `secret` checks the program's signature, the prompt marks the agent `codex (verified)`; on Linux and Windows, where nothing can prove which program is asking, it says `codex (unverified)`.
- **`secret review` shows your last backup.** It says when the last backup was made and how many vault credentials changed since, so you can tell whether a backup is due. It reads this from the audit log, so it cannot know whether the backup file still exists.
- **One rule can cover a whole repository.** `secret access allow AGENT NAME --repo` lets an agent use a credential from any working tree of the same git repository, including sibling worktrees, instead of only the one folder. It is off by default. The link between a worktree and its repository is checked in both directions and bound by the folder's identity, so a planted `.git` cannot widen a grant. The approval prompt, `secret access list` and `secret review` say when a grant covers the whole repository.
- **`secret version --check` looks for a newer release.** It makes one plain web request with no credential and prints whether a newer version exists; `--json` gives `version`, `latest` and `newer`.

**Windows**

- An update no longer fails when another program has a file of `secret` open: it installs the new files first, then removes the old, and waits briefly for a file in use.
- A program `secret` launches no longer inherits handles it was not meant to have.
- The installer recognises a PATH entry for its own folder even when it is written in a short or alternate form, so it neither adds a duplicate nor leaves one behind.

**Honest status**

- **`secret version --check` makes the web request only on a Mac.** On Linux and Windows, where `secret` does not reach the network itself, it points you to the releases page instead.
- **On Windows, `--repo` is best effort.** If it cannot confirm the repository's identity it falls back to the single folder, so it never widens a grant; it may simply not cover other worktrees.
- Windows Hello and security keys are still not an approval method; the passphrase remains. The on-hardware Windows checks from v0.8.3 — a real agent, a real security chip, `winget` on ARM — have still not been run.

**macOS and Linux**

Nothing changes in how credentials are protected or stored.

All automated checks pass on macOS, Linux and Windows, on both Intel and ARM.
