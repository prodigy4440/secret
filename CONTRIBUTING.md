# Contributing to secret

Thank you for helping. Bug reports, documentation fixes, ideas and code are all welcome.

`secret` handles other people's passwords, so a small, well-tested change is much easier to accept than a large one. For anything bigger than a fix, please open an issue first so we can agree on the approach. Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md). [GOVERNANCE.md](GOVERNANCE.md) explains how decisions are made.

## Never share a real credential

Do not put real credentials in issues, pull requests, tests or logs. Check command output and screenshots before you post them. Names, descriptions and addresses can also be private.

If you shared one by accident, replace it at its provider at once. Editing the post is not enough.

## Report a security problem

Please [report it privately](https://github.com/prodigy4440/secret/security/advisories/new), never in a public issue. [SECURITY.md](SECURITY.md) explains what to include and what happens next.

## Report a bug

Please include:

- What you did, what you expected and what happened.
- The output of `secret version`, your macOS version, and whether your Mac is Apple Silicon or Intel.
- Whether the isolated service is installed. `secret service status` tells you.

## Set up

You need macOS 13 or later, the full Xcode app in `/Applications` and Python 3.9 or later. There are no other dependencies and no Apple Developer account is needed.

```sh
git clone https://github.com/prodigy4440/secret.git
cd secret
./check.sh          # Unit tests
./integration.sh    # Complete commands, with a pretend Keychain and Touch ID
```

Both are safe to run. They never open your Keychain or ask for Touch ID.

`./install.sh` builds your checkout and replaces `~/.local/bin/secret`. If you use the isolated service, it runs `secret service update` instead, so that you can approve your build. You can switch back the same way from a release.

## Find your way around

| Path | Contents |
|---|---|
| `Sources/VaultCore` | Rules, messages, codes and encryption. Also builds on Linux and Windows, so it may use only what they have too |
| `Sources/VaultMac` | Keychain, Touch ID, the security chip and the isolated service |
| `Sources/VaultUnix` | What macOS and Linux do the same way: the terminal, the local history and starting commands |
| `Sources/VaultLinux` | Refuses everything until Linux has its own service. It lists what the commands need from a system |
| `Sources/VaultWindows`, `Sources/WindowsCalls` | The service, its connection, files and keys on Windows, and the C functions they need |
| `Sources/SecretScreen` | The separate screen on Windows, in C |
| `WindowsPackages` | Makes the installers for Windows and their description for `winget` |
| `Sources/secret` | The commands and the MCP server. `secret.swift` has the help text. Only `Move.swift` and `Import.swift` are just for a Mac |
| `Tests/VaultCoreTests` | Unit tests that also run on Linux and Windows |
| `Tests/VaultUnixTests` | Unit tests for macOS and Linux |
| `Tests/secretTests` | Unit tests of the commands and the macOS parts |
| `Integration` | Tests of the complete program, and live checks |
| `skills/secret/SKILL.md` | The guide that agents read |
| `docs/vault-format.md` | Every byte of the vault and of backups, with test vectors |
| `docs/superpowers/specs` | Designs, including the service's threat model |

Some files to start with:

| File | Contents |
|---|---|
| `VaultCore/Access.swift`, `Action.swift` | What an agent may do |
| `VaultCore/Message.swift`, `VaultMac/Link.swift` | Messages between the command and the service |
| `VaultMac/Store.swift`, `Policy.swift` | Login Keychain and Touch ID rules |
| `VaultMac/System.swift`, `secret/NoKeychain.swift` | What the commands use of a Mac, and what they do without a login Keychain |
| `VaultCore/Service.swift`, `ServiceAgents.swift` | The service: approvals and agent access |
| `VaultCore/Vault.swift` | What the service stores, in either of the two forms below |
| `VaultCore/PlainVault.swift` | The files of v0.7.0, for updating and going back |
| `VaultCore/Convert.swift`, `Downgrade.swift` | From those files to the encrypted vault, and back |
| `VaultCore/SealedVault.swift`, `Record.swift`, `Contents.swift`, `SealedHistory.swift` | The encrypted vault |
| `VaultCore/Files.swift`, `VaultMac/DiskFiles.swift` | How the service reads and writes its files |
| `VaultMac/Install.swift`, `ServiceCommand.swift` | Install, update and remove the service |
| `secret/Isolated.swift`, `Move.swift`, `BackupCommand.swift` | Commands that work with both places |
| `VaultCore/Limits.swift`, `secret/Modes.swift` | How often a credential asks, its dates and the notices |
| `secret/ReviewCommand.swift` | `secret review` |
| `secret/MCP.swift` | Agent access through MCP |

Read the [service design](docs/superpowers/specs/2026-12-22-isolated-service-design.md) and the [vault design](docs/superpowers/specs/2026-12-23-vault-design.md) before you change the service.

## Make a change

1. Fork the repository and create a branch from `main`.
2. Write a test that fails without your change, then make it pass.
3. Run `./format.sh`, `./check.sh` and `./integration.sh`.
4. Update the README, the help text and the agent guide if behaviour changes.
5. Open a pull request.

### Rules for the code

- Use Swift 5.9 and Apple's frameworks only. New dependencies need a very good reason.
- `./format.sh` formats the code with the formatter in Xcode. GitHub checks it.
- Match the code around you. Prefer simple code, and use comments to explain why.
- Never put a credential in an error, a log, a file name or a program's arguments.
- If something is unclear or fails, refuse. Never fall back to a less protected copy.
- The service must check everything itself. A program running as the user can send it anything.
- A Touch ID prompt must say exactly what will happen, and must not be possible to mislead with hidden text.
- Changing, moving or restoring a credential must never lose it, even if the Mac stops halfway.
- Test hooks belong in `Integration/`, or inside `#if FIXTURE`, so that releases never contain them.

### Tests

Use made-up values and names in every test. If you fix a security problem, also break the fix on purpose once, to see the test catch it.

Some things need a real Mac with Touch ID. These scripts are optional, and each one explains itself before it starts:

| Script | What it does |
|---|---|
| `./smoke.sh` | Tests your installed `secret` with a throwaway entry |
| `./verify-protection.sh PROGRAM` | Touch ID rules on a throwaway login Keychain entry |
| `Integration/platform.sh --live` | The macOS behaviour that the service relies on |
| `Integration/vault-platform.sh --live` | The macOS behaviour that the vault design relies on. It locks the screen and lets the Mac sleep |
| `Integration/attack.sh --live` | Attacks your installed service, which must hold |
| `Integration/service-live.sh`, `move-live.sh`, `agents-live.sh`, `backup-live.sh` | Install the service, test it and remove it. They refuse to run if you already use it |
| `Integration/login-live.sh` | Updates the service you use to the build in `dist`, then tests it with one made-up login. Make a backup first |
| `Integration/vault-live.sh` | Updates the service you use from v0.7.0 to the build in `dist`, then tests the vault, a passphrase and going back with made-up credentials. Make a backup first |

Scripts with administrator steps ask for your password, so read them first. `backup-live.sh` makes a temporary encrypted backup that includes your own credentials. `Integration/service.sh` runs only in CI.

### Pull requests

- Keep each one to a single topic, and explain what changes for the user and why.
- Say what you tested, and what you could not.
- Write the title as a [Conventional Commit](https://www.conventionalcommits.org), described below.
- Leave `VERSION` alone. Changing it on `main` publishes a release.
- You may use coding agents. You are still responsible for the change, so read and test it yourself.

### Titles

Pull requests are squashed into one commit, and the title becomes its message. Write it as `type(area): summary`. The area is optional, and the whole title is at most 100 characters with no full stop.

| Type | Use it for |
|---|---|
| `feat` | Something new for users |
| `fix` | A bug fix |
| `docs`, `test`, `style` | Documentation, tests or formatting only |
| `refactor`, `perf` | The same behaviour with better or faster code |
| `build`, `ci`, `chore` | Packaging, GitHub checks and upkeep |
| `revert` | Undoing an earlier change |

Add `!` before the colon if users must change something, such as `feat(cli)!: rename a command`.

GitHub checks the title. To check your own commits too, run `git config core.hooksPath .githooks` once in your checkout.

### Checks on GitHub

GitHub runs the unit and integration tests on macOS, Linux and Windows, and builds the release archive. It installs, attacks and removes the real service on a disposable Mac, and installs, updates and removes the packages for Linux and Windows. All of it must pass.

## Releases

Only the maintainer publishes releases:

1. In one pull request, update `VERSION`, the version in `Sources/VaultCore/Basics.swift` and `verify-protection.sh`, the version in the README's install steps, and `RELEASE.md`. GitHub refuses to publish if the first line of `RELEASE.md` names another version.
2. Run `./package.sh`, then `./verify-protection.sh` from the extracted archive in `dist`.
3. Try the whole release without publishing it: `gh workflow run release.yml --ref BRANCH`. The files are then in the artifact `release` of that run.
4. Merge it. GitHub tests `main` again, then publishes the files for macOS, Linux and Windows, their checksums and attestations, and the tag. If something fails that is not the fault of the change, run the failed jobs of that run again. A run started by hand never publishes.

## License

`secret` uses the [MIT License](LICENSE). By contributing, you agree that your work is shared under it.
