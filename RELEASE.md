## Secret 0.3.0 for macOS 13 and later

- Rotate a local credential in place. The provider credential must be changed separately.
- Remove explicit login Keychain protection with biometric approval. Production, broker and native entries remain protected.
- Inspect audit outcomes without logging credential values or command arguments.
- Use the opt-in native biometric store only in a separately provisioned build. The downloadable ad hoc build rejects native mode. Existing credentials stay in their original store.

Download the universal archive and its adjacent .sha256 file. Run `shasum -a 256 -c secret-0.3.0-macos-universal.tar.gz.sha256`, extract and run `./install.sh`. The archive contains Apple Silicon and Intel code with an ad hoc signature. It has no Developer ID signature or Apple notarization. Build from reviewed source if macOS blocks execution.

Run `./verify-protection.sh` inside the extracted folder to exercise the CLI policy on a disposable login Keychain entry. This check is interactive and requires enrolled Touch ID. Keep independent recovery access.
