## Secret 0.8.0 for macOS 13 and later

**One encrypted vault for every credential.** The isolated service now also encrypts names, descriptions, agent access and history. You choose how often each credential asks, and you can approve with a passphrase.

**Make a backup with your current version before you update.** v0.7.0 cannot read backups made by v0.8.0.

**New**

- **How often to approve.** `secret edit NAME --mode ask|session|open`: every time, once in a terminal, or never. `secret lock` ends all sessions. They also end when the screen locks or the Mac sleeps.
- **A passphrase** as another way to approve, or the only one on a Mac without Touch ID. `secret service enroll` changes how you approve.
- **`secret vault import`** moves your credentials from the login Keychain into the vault, with one approval for up to 64.
- **Limits to certain programs.** `secret edit NAME --program PATH`.
- **Decoys.** `secret decoy add` saves a made-up credential, and `secret` tells you when something asks for it.
- **Expiry dates and last use** in `secret info`.
- **Backups** keep all of this, and their passphrase is harder to guess.
- **Signed builds on GitHub.** `gh attestation verify FILE --repo prodigy4440/secret` shows that GitHub built the file from this repository.

**Updating**

1. Run `secret backup FILE` with your current version.
2. Run `./install.sh` inside the extracted folder. If you use the service, then run `./secret service update` there too.
3. Restart open agent sessions.
4. Run `secret vault import` to see what is still in the login Keychain.

Your isolated credentials keep asking every time, and agent access stays. If the update fails, your old version is put back.

**Going back.** `secret service downgrade` prepares the return to v0.7.0, and v0.7.0 then takes over with its own `service update`. New and changed credentials come along. All agent access ends, and modes, expiry dates, program limits and decoys are lost.

**What changes without the service**

If a file with agent access cannot be read but might allow access to a new name, creating that credential is refused. The message names the file.

**Limits**

- **Not tested on real hardware:** Macs without Touch ID, and Macs without a security chip.
- While a session is open, any program in that terminal can use the credential, including an agent. Any program can use an `open` one. Use `ask` for anything valuable.
- A passphrase is weaker than Touch ID, because a program can show a false window and learn it.
- Without a security chip, a forgotten passphrase cannot be replaced. Only a backup helps.
- Limits to certain programs prevent mistakes, not a determined program.
- Another program can start `secret` and wait for you to approve, so refuse a prompt you did not expect.

See "The vault" and "How often to approve" in the README.

Download the universal archive and its adjacent .sha256 file. Run `shasum -a 256 -c secret-0.8.0-macos-universal.tar.gz.sha256`, extract and run `./install.sh`. The archive contains Apple Silicon and Intel code with an ad hoc signature. It has no Developer ID signature or Apple notarization. Build from reviewed source if macOS blocks execution.

Run `./verify-protection.sh` inside the extracted folder to exercise the CLI policy on a disposable login Keychain entry. This check is interactive and requires enrolled Touch ID. If the service is already installed, run `./secret service update` first. Keep independent recovery access.
