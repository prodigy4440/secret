## Secret 0.6.0 for macOS 13 and later

This release adds an optional service that keeps credentials away from other programs running as you. It has its own macOS account and checks every Touch ID approval itself. It needs Touch ID, System Integrity Protection and an administrator password, but no Apple Developer ID. Without it, your credentials stay in the login Keychain as before.

**New**

- `secret service install` sets up the service, and `secret move NAME... --to service` moves credentials into it. Each copy is checked before the original is deleted.
- Agents can use isolated credentials through MCP. For broker-only entries, the value never enters a program running as you.
- `secret access revoke` accepts `--all`, `--agent` and `--workspace`. It closes open agent prompts for isolated credentials and works even if a grant is damaged.
- `secret backup` and `secret restore` cover both places. If any part cannot be read, nothing is saved.
- `secret service update` puts the old version back if the new one does not start or cannot read your credentials.

**Before you upgrade**

- Once the service is installed, new entries go into it. Add `--login` to keep one in the login Keychain.
- Make a backup after moving credentials. The service's keys cannot be copied, so only a backup can bring those credentials back if the Mac is lost.
- Moving a credential ends agent access to it. Allow it again afterwards.
- Versions before 0.6.0 cannot open a backup that contains isolated credentials.
- `secret` is now protected against inserted libraries, so macOS removes `DYLD_*` variables before `secret run` can pass them on. The README shows how to set one.
- Restart open agent sessions after updating.

**Limits**

- A program running as you can still start `secret` and wait for you to approve, so read each prompt. It can also read a value that you release with `get`, `copy` or `run`.
- The service does not protect against someone with your administrator password.
- Credentials left in the login Keychain have the same protection as before.

See "Isolated credentials" in the README for setup, updates, moving to a new Mac and building your own version.

Download the universal archive and its adjacent .sha256 file. Run `shasum -a 256 -c secret-0.6.0-macos-universal.tar.gz.sha256`, extract and run `./install.sh`. The archive contains Apple Silicon and Intel code with an ad hoc signature. It has no Developer ID signature or Apple notarization. Build from reviewed source if macOS blocks execution.

Run `./verify-protection.sh` inside the extracted folder to exercise the CLI policy on a disposable login Keychain entry. This check is interactive and requires enrolled Touch ID. If the service is already installed, run `./secret service update` first. Keep independent recovery access.
