## Secret 0.5.0 for macOS 13 and later

- Let an agent read chosen fields from a service with the new `secret_fetch` tool. You approve the exact fields, and nothing else in the response reaches the agent.
- Let an agent make a change you defined with the new `secret_act` tool. The agent only picks from values you listed, you approve every run with Touch ID, and each approval sends one request.
- Review the whole change in a window before allowing it. See "Change actions" in the README.
- New grants expire: after 30 days by default, or 7 days for change actions.
- Complete credential names, options, profiles, agents and grant IDs with Tab in zsh, bash and fish. Reload your shell after upgrading. The fish script has not been tested in fish.
- Fix `secret run` so Ctrl-C and normal termination stop the launched program. Earlier versions blocked them.
- Fix `secret copy` so Ctrl-C clears the clipboard at once.
- Refuse responses that contain the credential in escaped JSON text.
- Upgrading: grants made by 0.4.0 keep working. If you go back to 0.4.0, revoke newer grants first, because 0.4.0 refuses all agent access while they exist.
- Known limitation: grants limit cooperating agents. An unsandboxed program running as you can still edit grant files or reach login Keychain items.

Download the universal archive and its adjacent .sha256 file. Run `shasum -a 256 -c secret-0.5.0-macos-universal.tar.gz.sha256`, extract and run `./install.sh`. The archive contains Apple Silicon and Intel code with an ad hoc signature. It has no Developer ID signature or Apple notarization. Build from reviewed source if macOS blocks execution.

Run `./verify-protection.sh` inside the extracted folder to exercise the CLI policy on a disposable login Keychain entry. This check is interactive and requires enrolled Touch ID. Keep independent recovery access.
