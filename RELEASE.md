## Secret 0.2.0 for macOS 13 and later

Store credentials in your login Keychain, check project mappings, launch trusted commands and configure local agent skills. Includes guided entry, fuzzy selection and a disposable smoke test.

The universal archive contains Apple Silicon and Intel code. The executable is ad hoc signed. It has no Developer ID signature or Apple notarization. Build from the reviewed source if macOS blocks execution.

Download the archive and its adjacent .sha256 file into the same directory. Check the digest with `shasum -a 256 -c secret-0.2.0-macos-universal.tar.gz.sha256`. Extract the archive and run `./install.sh` from the extracted directory. Add ~/.local/bin to PATH and run `secret doctor` followed by `secret setup`.

Touch ID checks are enforced by the CLI. Agents with independent Keychain access can bypass them. Only inject values into trusted programs.
