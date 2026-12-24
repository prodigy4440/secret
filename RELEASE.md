## Secret 0.8.2 for macOS and Linux

**The first release for Linux**

- **The same vault.** Your credentials are in one encrypted vault, under an account of their own, and a background service checks every approval. Most commands work as on a Mac.
- **Packages** for Debian, Ubuntu and Fedora, and a portable archive, each for Intel and ARM.
- **Approve with a security key, a fingerprint reader or a passphrase.** The security chip (TPM 2.0) protects the vault if there is one. Otherwise the passphrase also locks it.
- **Agents ask, you approve in your own terminal.** `secret approve` shows what an agent wants to do with which credential, and you approve or refuse that one use. The agent never sees a stored password or token. It does see one-time codes, if you allow them.
- **On Linux, agents need an approval for every use**, even of an `open` credential. This is stricter than on a Mac.

**macOS**

- `secret completions powershell` is new.
- If a website answers a read by asking for another way to sign in, `secret` now asks it only once. A read that relied on the Mac's own sign-in, for example at a company proxy with Kerberos, no longer works.

Nothing else changes on a Mac, and nothing about how credentials are stored.

**Install on Linux**

Download the file for your system and its adjacent .sha256 file. Intel is `amd64` or `x86_64`, ARM is `arm64` or `aarch64`.

| System | File | Install |
|---|---|---|
| Debian, Ubuntu | `secret_0.8.2_amd64.deb`, `secret_0.8.2_arm64.deb` | `sudo apt install ./secret_0.8.2_amd64.deb` |
| Fedora | `secret-0.8.2-1.x86_64.rpm`, `secret-0.8.2-1.aarch64.rpm` | `sudo dnf install ./secret-0.8.2-1.x86_64.rpm` |
| Portable archive | `secret-0.8.2-linux-x86_64.tar.gz`, `secret-0.8.2-linux-aarch64.tar.gz` | Extract it and run `./install.sh` |

Check it first with `sha256sum -c FILE.sha256`. Then run `sudo secret service enroll USER` to choose how you approve. It needs systemd 250 or later. WSL and containers are refused, because credentials would not be safe there.

**Install or update on a Mac**

1. Run `secret backup FILE` with your current version.
2. Download `secret-0.8.2-macos-universal.tar.gz` and its adjacent .sha256 file. Run `shasum -a 256 -c secret-0.8.2-macos-universal.tar.gz.sha256` and extract it.
3. Run `./install.sh` inside the extracted folder. If you use the service, this also updates it.
4. Restart open agent sessions.

To go back to v0.8.1, run `./install.sh` from its release. **From v0.7.0**, also read the [notes for v0.8.0](https://github.com/prodigy4440/secret/releases/tag/v0.8.0), because that update moves your credentials into the encrypted vault.

The archive contains Apple Silicon and Intel code with an ad hoc signature. It has no Developer ID signature or Apple notarization. Build from reviewed source if macOS blocks execution.

**Check where a file comes from**

`gh attestation verify FILE --repo prodigy4440/secret` shows that GitHub built it from this repository. This works for every archive and package here. The Linux packages have no other signature.

**Limits on Linux**

- On a computer that several people use, another user can deliberately keep the service from finding out whether you are there. A temporary approval may then end early, and you are asked again. This cannot make it look as if you were there when you are not.
- secret approve: a hidden program running as you can start an approval and catch a touch or fingerprint meant for something else, or reuse a passphrase it learned; which agent asks cannot be verified; agents see one-time codes; any program of yours can refuse or cancel a pending AGENT request (not your own commands); the allowed-programs recheck race; a finger placed too early.
  - The recheck race: `secret run` checks an allowed program right before it starts it. A program of yours that replaces the file in the moment after that gets the value.
  - A finger placed too early: a finger that is already on the reader when the question appears can be missed. Put it down again. Nothing is approved by mistake.
- `session` credentials ask every time where the service cannot tell whether the screen is locked. It can tell on GNOME and KDE.

**Not tested**

- Linux wake-from-sleep is untested; kernels older than 6.5 are untested.
- Not tested on real hardware: real security keys, fingerprint readers, security chips (the chip was simulated).
- On ARM, Linux was tested only in containers.
- Macs without Touch ID, and Macs without a security chip, were not tested on real hardware.

See "Linux" in the README.
