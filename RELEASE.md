## Secret 0.8.1 for macOS 13 and later

**New**

- **Clean runs.** `secret run --clean-env` gives a command only the credentials you name and a few basics such as `PATH` and `HOME`, not the other tokens in your terminal. `--keep NAME` passes on one more variable. It is not a sandbox: the command can still read your files.
- **`secret review`** shows agent access that has expired or is for something that is gone, expiry dates that have passed or come within 30 days, and credentials you have not used for more than 90 days. It asks for no approval, shows no value and changes nothing.

**Fixed**

- For damaged agent access in the vault, `secret access list` now gives a command that works.

**Updating**

1. Run `secret backup FILE` with your current version.
2. Run `./install.sh` inside the extracted folder. If you use the service, this also updates it.
3. Restart open agent sessions.

Nothing about how credentials are stored changes. To go back to v0.8.0, run `./install.sh` from its release. **From v0.7.0**, also read the [notes for v0.8.0](https://github.com/prodigy4440/secret/releases/tag/v0.8.0), because that update moves your credentials into the encrypted vault.

**Limits**

- The vault records last use from the day a credential enters it, so the review cannot call one unused in the first 90 days.
- Credentials in the login Keychain have no expiry dates and no last use. `secret vault import` moves them.
- **Not tested on real hardware:** Macs without Touch ID, and Macs without a security chip.

See "Clean runs" and "Review" in the README.

Download the universal archive and its adjacent .sha256 file. Run `shasum -a 256 -c secret-0.8.1-macos-universal.tar.gz.sha256`, extract and run `./install.sh`. The archive contains Apple Silicon and Intel code with an ad hoc signature. It has no Developer ID signature or Apple notarization. Build from reviewed source if macOS blocks execution.

Run `./verify-protection.sh` inside the extracted folder to exercise the CLI policy on a disposable login Keychain entry. This check is interactive and requires enrolled Touch ID. If the service is already installed, run `./secret service update` first. Keep independent recovery access.
