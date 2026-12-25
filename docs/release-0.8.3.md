<!-- A draft. It becomes RELEASE.md when v0.8.3 is prepared. -->
## Secret 0.8.3 for Windows

**The first release for Windows**

- **The same vault.** Your credentials are in one encrypted vault, under an account of their own, and a background service checks every approval. Most commands work as on a Mac.
- **Installers** for Intel and ARM.
- **You approve with a passphrase, on a separate screen.** Your other programs cannot read that screen, draw on it or type into it.
- **Agents ask, you approve each use** on that screen. The agent never sees a stored password or token. It does see one-time codes, if you allow them.

**Read this first: Windows protects less than a Mac**

- **Windows does not let `secret` recognise itself.** Another program running as you can take over the real `secret` and get a value that you approved for it. Prefer broker-only entries, where no program on your side gets the value.
- **Any program running as you can use an open session.** On Windows, `session` protects against mistakes, not against attacks.
- **A program can imitate the approval screen** and learn your passphrase. It still cannot approve anything without the real screen appearing.
- **Nobody can check which agent asks.** Every question says "agent not verified".
- **Use a standard account.** If your own account is an administrator, a harmful program can sometimes become administrator without asking, and then get around `secret`.
- **Some websites inside a company do not work with broker-only entries.** Windows refuses a certificate if it cannot find out whether it was withdrawn.

**Later: Windows Hello and security keys**

They are not in this release. Windows asks for them in a window of your own account. Another program of yours can read there what is being approved, and in a test on Windows 11 such a program could change it and so forge an approval. They come when that is no longer possible.

**Install**

1. Install [Microsoft's Visual C++ Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist), version 14.44 or newer, if you do not have it: [Intel](https://aka.ms/vc14/vc_redist.x64.exe) or [ARM](https://aka.ms/vc14/vc_redist.arm64.exe). It is Microsoft's own package with its own terms, so it is not part of `secret`. Without it, the installer stops, changes nothing and says where to get it. `winget` installs it by itself, once `secret` is in its catalogue.
2. Download the installer and its adjacent .sha256 file: `secret-0.8.3-windows-x64.msi` for Intel and AMD, `secret-0.8.3-windows-arm64.msi` for ARM.
3. Compare the number that `Get-FileHash FILE` shows with the one in the .sha256 file. `gh attestation verify FILE --repo prodigy4440/secret` shows that GitHub built it from this repository.
4. Open it. **It has no signature, so Windows warns about it**: SmartScreen may stop it first, and the question for an administrator names an unknown publisher.
5. In a new terminal, opened with "Run as administrator", run `secret service enroll USER` for the user who will use it. That user has to be signed in at the computer, and chooses the passphrase on the separate screen.

**If the computer has no security chip that `secret` can use, the passphrase also locks the vault. If you forget it, only `secret backup` helps.**

**Good to know**

- **If an installation fails**, Windows shows only a general message. The reason is in the Event Viewer, under Windows Logs > Application, from the source SecretVault. Then run the installer again. Files that stay in `Program Files\secret` after a failure are cleared by the new installation.
- **Another program can have a file of secret open**, for example an antivirus program that checks it. Installing, updating and removing wait about 5 seconds for it. If it takes longer, an installation or update fails and says so in the Event Viewer. A removal can then ask for a restart to delete the last file. Restart before you install secret again, because Windows would otherwise delete that file from the new installation at the next restart.
- **A save that is cut off** because the service stops at that moment can report an error although the credential was saved. Look with `secret list` before you save it again.
- You cannot approve anything over Remote Desktop or SSH, or while the computer is locked.
- There is no export to Windows Credential Manager. Use `secret backup`.

**Not tested**

- A real coding agent. A made-up program with the name of one was used.
- Keys in a security chip (TPM)
- That nobody is asked while a computer with Windows 11 is locked
- That approvals are refused over Remote Desktop
- Opening the installer with a double click, and the warnings of Windows
- `winget` on ARM, and that it installs Microsoft's package by itself
- What happens if Microsoft's package is removed later
- Windows 10, Windows 11 for Intel, and several monitors

The rest was tested on GitHub's computers: Windows Server 2022 and 2025 for Intel, and Windows 11 for ARM.

**macOS and Linux**

Nothing changes in how credentials are protected or stored.
