# secret

A local Swift CLI for macOS 13+ that stores single-line credentials as generic passwords in the default Keychain under service local.secret.cli.v1. Names are visible metadata. Use a private terminal for entry.

```sh
./install.sh
# Ensure ~/.local/bin is on PATH
./smoke.sh
secret set app/dev/key
secret list app/
secret search key
secret run --env API_KEY=app/dev/key -- ./my-app
secret delete app/dev/key --yes
```

Set replaces an existing value. Get prints plaintext, so avoid it in agent sessions. Run passes the selected values into the command and its descendants along with your inherited environment. Only use trusted programs and review repository scripts first. This CLI provides no isolation between agents with the same account privileges.

## Profiles

Create .secret.toml in the working directory. The supported TOML subset accepts profile headers, quoted references and # comments.

```toml
[dev]
API_KEY = "app/dev/key"
```

Use `secret run dev -- ./my-app`. Review mappings before use. Store references only. The optional agent guide lives in skills/secret/SKILL.md.

## Tests

```sh
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer swift test -debug-info-format none
```

The unit tests cover mapping validation. Run ./smoke.sh from a logged-in macOS terminal with Keychain access for a disposable integration test. The script attempts cleanup on exit.
