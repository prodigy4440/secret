## Secret 0.5.1 for macOS 13 and later

- Back up every login Keychain entry to one encrypted file with `secret backup FILE`. It asks for a passphrase twice, then Touch ID, and never replaces a file.
- Restore with `secret restore FILE`. It shows names only until you add `--apply`, adds missing entries with their protection rules, and never changes existing ones.
- A lost backup passphrase cannot be recovered. The file holds every credential, so keep it off shared drives. MCP grants and `--native` entries are not included.
- macOS may ask for permission once per entry during the first backup after an update, because each release has a new ad hoc signature.
- Fix hidden prompts so Ctrl-C stops them at once instead of after Return.
- Known limitation: grants limit cooperating agents. An unsandboxed program running as you can still edit grant files or reach login Keychain items.

Download the universal archive and its adjacent .sha256 file. Run `shasum -a 256 -c secret-0.5.1-macos-universal.tar.gz.sha256`, extract and run `./install.sh`. The archive contains Apple Silicon and Intel code with an ad hoc signature. It has no Developer ID signature or Apple notarization. Build from reviewed source if macOS blocks execution.

Run `./verify-protection.sh` inside the extracted folder to exercise the CLI policy on a disposable login Keychain entry. This check is interactive and requires enrolled Touch ID. Keep independent recovery access.
