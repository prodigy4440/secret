<!-- A draft. It becomes RELEASE.md when v0.8.3 is prepared, after v0.8.2. -->
## Secret 0.8.3: Windows

**Read this first: Windows protects less than a Mac**

- **The window for Windows Hello and security keys runs in your own account.** A program running as you can read what is being signed there. **Nobody has verified that such a program cannot change it to forge an approval.** On a Mac, that window is isolated.
- **Windows does not let `secret` recognise itself.** Another program running as you can take over the real `secret` and get a value that you approved for it. Prefer broker-only entries.
- **Use a standard account.** If your own account is an administrator, a harmful program can sometimes become administrator without asking, and then get around `secret`.
- **Some websites inside a company do not work with broker-only entries.** Windows refuses a certificate if it cannot find out whether it was withdrawn.

**Not tested**

- Whether a program running as you can change what is signed, and so forge an approval
- Windows Hello with a face, finger or PIN
- Keys in a security chip (TPM)
- Real security keys and fingerprint readers
- Anything special to Windows 11
- The installer for ARM
- That approvals are refused over Remote Desktop

The rest was tested on GitHub's computers with Windows Server 2022, with a stand-in for the security key.
