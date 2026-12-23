## Secret 0.7.0 for macOS 13 and later

This release adds logins and authenticator codes. A login keeps a username, password and code under one name. Both need the isolated service, which `secret service install` sets up.

**New**

- `secret login add NAME` saves a username, password and optional code together. `secret login NAME --password` and `--otp` copy one part, each after its own Touch ID approval.
- `secret otp add NAME` saves an authenticator setup key, and `secret otp NAME` shows the current code. The setup key stays encrypted in the service and is never shown again.
- `secret access allow AGENT NAME --otp` lets one agent in one project directory ask for a code with the new `secret_otp` tool. You approve every code, and the prompt says which agent will see it.
- Backups include usernames and setup keys.
- `--keychain` and `move --to keychain` are clearer names for `--login` and `--to login`. The old names still work.

**Before you use it**

- **An agent sees the code you approve**, so it also reaches the agent's provider. Approve only a sign-in you asked for.
- A backup now holds your passwords and setup keys together. Use a long passphrase that you use nowhere else.
- Keep each site's recovery codes somewhere other than this Mac.

**Updating**

Run `./install.sh` inside the extracted folder. If you use the isolated service, then run `./secret service update` there too. If you do not, nothing else changes. Run `secret service install` only if you want logins, codes or isolated credentials. Your credentials and agent access stay as they are. Restart open agent sessions afterwards.

**Stay on 0.7.0 or later once you have logins or codes.** 0.6.0 does not know about them:

- Never run `secret move NAME --to login` on a code in 0.6.0. It would put the setup key in the login Keychain.
- 0.6.0 refuses to back up while codes exist. It leaves usernames out of backups, and removes the username of a password when you change anything about it, including its name, description or protection.
- 0.6.0 cannot open a backup that contains usernames or codes.
- Before going back, run `secret access revoke --all`. Otherwise agent access to a code can return with a later code of the same name.

**Limits**

- Another program can start `secret` and wait for you to approve, so refuse a prompt you did not expect.
- A code is not tied to a site, so a false site can still ask for it.
- Passwords and codes on one Mac are convenient, but someone who can pass Touch ID there can get both. Use a separate device or a passkey for your most important accounts.

See "Logins", "Authenticator codes" and "Sign-in codes for agents" in the README.

Download the universal archive and its adjacent .sha256 file. Run `shasum -a 256 -c secret-0.7.0-macos-universal.tar.gz.sha256`, extract and run `./install.sh`. The archive contains Apple Silicon and Intel code with an ad hoc signature. It has no Developer ID signature or Apple notarization. Build from reviewed source if macOS blocks execution.

Run `./verify-protection.sh` inside the extracted folder to exercise the CLI policy on a disposable login Keychain entry. This check is interactive and requires enrolled Touch ID. If the service is already installed, run `./secret service update` first. Keep independent recovery access.
