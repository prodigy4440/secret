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

## Local workflows

```sh
secret set app/dev/key --description 'Development API key'
secret info app/dev/key
secret rename app/dev/key app/dev/token
secret copy app/dev/token
secret pick app/dev/
secret import .env app/dev
secret import .env app/dev --apply
secret history
```

Descriptions, names and broker URLs are visible metadata. Keep credentials out of them. Copy and pick wait in the foreground and clear the clipboard after 30 seconds or Return if the clipboard is unchanged. Clipboard managers, sync and forced termination can retain copies.

Import accepts single-line KEY=value entries, optional export, simple matching quotes and whole-line comments. No shell expansion, escape processing or inline comments. Preview prints names only. Apply refuses existing names and leaves the input file untouched. A failure during writes may leave a partial import.

For zsh, run `autoload -Uz compinit && compinit` if needed, then `eval "$(secret completions zsh)"`. Bash uses `eval "$(secret completions bash)"`. Fish uses `secret completions fish | source`. Completion covers command names.

## Access controls and broker

Names with an entire prod or production path component require biometric approval for value access and changes. Run `secret protect app/dev/token` to require biometrics on any existing entry. This requires working biometrics even to delete the protected item through the CLI. Keep independent recovery access. Protecting a token is a separate step after creation.

To restrict an existing bearer token to one trusted HTTPS GET, register the endpoint privately, then let an agent request it.

```sh
secret protect app/dev/token https://api.example.org/account
secret broker app/dev/token
```

Only register a service authorized to receive that token. Check the URL in the biometric prompt. The broker rejects redirects, query strings, fragments and URL credentials. It accepts JSON objects or arrays up to 1 MiB. It rejects a literal token echo. A service can still return sensitive or encoded data. The CLI blocks get, copy, run, replacement and reconfiguration for broker entries. To rotate, prepare a replacement entry with a fresh token before deleting the old one.

These are checks inside the CLI. They do not install Keychain biometric ACLs or run a separate privileged daemon. Other programs with access to the same Keychain item can bypass them. The log in ~/.local/state/secret/audit.log records attempted value access and changes, including failures and test fixtures. It omits values, results, commands and metadata lookups. The local user can edit it.

## Agents and checks

Run ./agents.sh to link the skill for Claude Code, OMP and global Codex discovery. The repository also contains a local Codex link. Restart agent sessions to refresh discovery. In Orca, use the configured agent's skill and ensure ~/.local/bin is on PATH.

- ./check.sh runs unit tests with Xcode.
- ./integration.sh compiles a separate fixture binary and checks command injection, broker denial, preview and completions without using Keychain.
- ./smoke.sh exercises the installed CLI with a disposable Keychain entry. It requires a normal logged-in terminal.
