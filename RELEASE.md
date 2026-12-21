## Secret 0.4.0 for macOS 13 and later

- Give Codex, Claude Code and OMP scoped access through a local MCP server. Grants are tied to a signed client, a project directory and a credential name.
- List granted names, run a fixed-endpoint status check and clear temporary approvals over MCP. No tool returns credential values.
- Manage grants with `secret access` and check client signatures with `secret agents verify`.
- Use the opt-in Codex sandbox profile in the README to run `secret run` inside Codex.
- Known limitation: a successful `secret_check` against a live endpoint has not been verified.

Download the universal archive and its adjacent .sha256 file. Run `shasum -a 256 -c secret-0.4.0-macos-universal.tar.gz.sha256`, extract and run `./install.sh`. The archive contains Apple Silicon and Intel code with an ad hoc signature. It has no Developer ID signature or Apple notarization. Build from reviewed source if macOS blocks execution.

Run `./verify-protection.sh` inside the extracted folder to exercise the CLI policy on a disposable login Keychain entry. This check is interactive and requires enrolled Touch ID. Keep independent recovery access.
