# secret

A macOS command line tool that lets your programs and coding agents use passwords and API tokens without pasting them into files, prompts or shell history.

- **Run programs with credentials.** `secret run` passes a value to one command as an environment variable.
- **Give agents limited access.** An agent can check a token, read chosen fields or make a change you defined. The MCP tools never hand it the credential. The only sign-in secret it can receive is a one-time code, if you allow that.
- **Keep other programs out.** An optional background service encrypts credentials under its own macOS account and checks every Touch ID approval itself.
- **Sign in.** A login keeps a username, password and authenticator code under one name. Each part needs its own Touch ID approval.
- **Recover them.** One encrypted file backs up everything.

It needs macOS 13 or later. It is free, open source and works without an Apple Developer account.

**Contents:** [Install](#install) · [Quick start](#quick-start) · [Isolated credentials](#isolated-credentials) · [Logins](#logins) · [Authenticator codes](#authenticator-codes) · [Agent access through MCP](#agent-access-through-mcp) · [Agent guides](#agent-guides) · [Projects](#projects) · [Everyday commands](#everyday-commands) · [Back up and restore](#back-up-and-restore) · [Login Keychain protection](#login-keychain-protection) · [Checks for scripts](#checks-for-scripts) · [Contributing](#contributing)

## Install

Download a release, check it and install it:

```sh
version=0.7.0
file=secret-$version-macos-universal.tar.gz
curl -fLO "https://github.com/prodigy4440/secret/releases/download/v$version/$file"
curl -fLO "https://github.com/prodigy4440/secret/releases/download/v$version/$file.sha256"
shasum -a 256 -c "$file.sha256" && tar -xzf "$file"
cd "secret-$version-macos-universal" && ./install.sh
```

See [all releases](https://github.com/prodigy4440/secret/releases) for newer versions. The program runs on Apple Silicon and Intel. It has a free ad hoc signature and is not notarized by Apple. If macOS blocks it, build it from source with Xcode:

```sh
git clone https://github.com/prodigy4440/secret.git
cd secret && ./install.sh
```

Both ways install `~/.local/bin/secret`. Make sure `~/.local/bin` is on your PATH, then run `secret doctor`. `./smoke.sh` tests saving, reading and deleting with a throwaway entry.

## Quick start

```sh
secret set app/dev/key                                  # Type the value, hidden
secret list app/
secret run --env API_KEY=app/dev/key -- ./my-app
secret delete app/dev/key --yes
```

Names look like paths and are not secret. `set` replaces an existing value, while `add` and `generate` never do. Type values only in a private terminal.

`run` gives the values to the command and everything it starts, along with your other environment variables, so only run programs you trust. `get` prints the value, so avoid it in agent sessions.

Credentials are saved in your login Keychain, under the service `local.secret.cli.v1`. Other programs running as you can ask for them there. To keep those programs out, set up the isolated service.

## Isolated credentials

By default, `secret` reads your login Keychain, and asks for Touch ID first if the entry is [protected](#login-keychain-protection). Another program running as you could go to the Keychain itself, or change the files that hold agent access. The optional service closes that gap. It runs under its own macOS account, keeps credentials encrypted, and checks every Touch ID approval itself.

It needs Touch ID, System Integrity Protection and an administrator password. It does not need an Apple Developer ID.

```sh
secret service install
secret move app/dev/token github/token --to service
secret backup ~/Documents/secrets.backup
```

`install` explains what it creates, asks for your password and Touch ID, and turns `~/.local/bin/secret` into a link to a protected copy. `move` copies each entry, checks that it opens, and only then deletes the original. Agent access to moved entries ends, so allow it again.

After that, new entries go to the service. Use `--keychain` with `add`, `set`, `generate` or `import` to keep one in the login Keychain. `secret history` shows both histories, and each line ends with `(service)` or `(your account)`. Other programs can edit the second kind. The other commands work as before, with two differences: every use asks for Touch ID, except agent requests within the minutes you allowed, and the prompt names the credentials and the program that will receive them. `secret list` marks these entries `(isolated)`.

| Command | Purpose |
|---|---|
| `secret service status` | Version, number of credentials and whether the service works |
| `secret service check` | Test Touch ID without using a credential |
| `secret service update` | Approve a new version |
| `secret service enroll` | New Touch ID key, after you change your fingerprints |
| `secret service uninstall` | Remove the service |
| `secret move NAME... --to keychain` | Move entries back |

**Make a backup.** The keys live in this Mac's Secure Enclave and cannot be copied. If the Mac is lost or repaired, only `secret backup` can bring isolated credentials back.

### Update

The service accepts only the exact version you approved. Extract the new release and run this inside its folder:

```sh
./install.sh               # Also updates the agent guide
./secret service update    # Only with the service. Shows the version and code hash to approve
```

If the new version does not start or cannot read your credentials, the old one is put back. Then restart open agent sessions.

**Stay on v0.7.0 or later once you have [logins](#logins) or [codes](#authenticator-codes).** Going back works the same way with an older release, but v0.6.0 does not know about them:

- Codes stay encrypted but cannot be used there. Never run `secret move NAME --to login` on one, because v0.6.0 would put the setup key in the login Keychain.
- `secret backup` refuses while codes exist and leaves out usernames. Any change to a password there, including its name, description or protection, removes its username.
- Before you go back, run `secret access revoke --all`. v0.6.0 cannot use agent access to a code, but does not remove it with the code either.

### Move to a new Mac

1. On the old Mac, run `secret backup FILE` and copy the file.
2. On the new Mac, install `secret` and run `secret service install`.
3. Run `secret restore FILE`, then the same with `--apply`.
4. Allow agent access again. It is not part of a backup.

### Remove

Run `secret move NAME... --to keychain` for the entries to keep, then `secret service uninstall`. It refuses to delete remaining credentials until you type a sentence that says how many will be lost. Authenticator codes cannot be moved out, so set them up elsewhere first. A password with a username can be moved after you remove the username.

### What it protects

| Attack by a program running as you | Login Keychain | Service |
|---|---|---|
| Read a credential from storage | Possible after a Keychain approval | Blocked |
| Change agent access or history for its credentials | Possible | Blocked |
| Use a modified copy of `secret` | Possible | Blocked |
| Fake or reuse an approval | Possible | Blocked |
| Start the real `secret` and wait for you to approve | Possible | **Still possible.** Read the prompt |
| Read a value given to a program by `run`, `get` or `copy` | Possible | **Still possible.** Prefer broker-only entries |
| Replace your shell's `secret` command, or record typing | Possible | **Still possible** |
| Use your administrator password | Possible | **Still possible** |

- Approve only what you started yourself. The prompt says what will happen, but not which program asked. For `run`, it shows only the file name of the program that will get the value, and a different program can have the same name.
- Names, descriptions and addresses are not secret. Any program running as you can ask `secret` for them without a prompt. They are also stored unencrypted, so turn on FileVault to protect them if the Mac is stolen.
- After you add or remove a fingerprint, no new approval works until you run `secret service enroll`. An agent approval you gave with `--minutes` can still last until its time is up. That needs the administrator password, so a program without it cannot replace your key.

Check these claims on your own Mac by running `Integration/attack.sh --live` from a checkout. It tries to read or change the service's files, connect from other programs, pretend to be the service and attach a debugger, and changes nothing. Faked and reused approvals are covered by the unit tests. It asks for your administrator password, so review the script first: a program running as you could have changed your checkout.

### Build your own version

A fork gets the same protection without an Apple account. Change what you like, then run `./install.sh` from the checkout, followed by `secret service install`, or `~/.local/bin/secret service update` for an existing service. The service then accepts your build and refuses every other one, including the official release. If you distribute a fork, change the names and folders at the top of `Installer` in `Sources/VaultMac/Install.swift`, so that both can be installed.

## Logins

A login keeps a username, password and optional [authenticator code](#authenticator-codes) under one name. This needs the [isolated service](#isolated-credentials).

```sh
secret login add github                    # Asks for each part. Add --generate for a new password
secret login list                          # Names and usernames, without Touch ID
secret login github                        # What is saved
secret login github --password             # Touch ID, then copies the password
secret login github --otp                  # Touch ID, then copies the code
secret login edit github --username NAME
secret login rename github work/github
secret login delete github --yes
```

The password and the code always need separate approvals. `rename` and `delete` cover both parts with one, and end agent access to them.

The parts are normal isolated entries called `github/password` and `github/otp`, so other commands work on them too. An isolated password you already have becomes a login once it is called `NAME/password`. Use `secret rotate github/password` to change the password, and `secret otp add github/otp` to add a code later.

- **Usernames are visible without Touch ID**, like names and descriptions.
- The login Keychain has no place for a username, so `secret move` refuses until you remove it with `secret login edit NAME --username ""`.
- "Login Keychain" is the name macOS gives its own store, and has nothing to do with these logins. The options `--keychain` and `--to keychain` mean that store. Their old names, `--login` and `--to login`, still work.

## Authenticator codes

`secret` can work out the 6-digit codes that sites ask for when you sign in. This needs the [isolated service](#isolated-credentials), which keeps the setup key and releases only the current code.

```sh
secret otp add github/otp       # Asks for the setup key, hidden
secret otp github/otp           # Touch ID, then the code
secret otp github/otp --copy
```

When a site shows a QR code, choose the option to enter a key by hand, and paste that key. An `otpauth://` address works too. `secret` then prints a first code to finish the setup. If a site refuses your codes, check your Mac's clock.

The setup key is never shown again. `secret rotate NAME` replaces it, and `rename`, `edit` and `delete` work as usual. Codes cannot be used with `get`, `copy` or `run`, or moved to the login Keychain. An agent can only ask for one if you [allow it](#sign-in-codes-for-agents).

- `secret backup` includes your setup keys. That is the only way they can leave the service. Still keep each site's recovery codes somewhere other than this Mac.
- Keeping passwords and codes on one Mac is convenient, but someone who can pass Touch ID there can get both. For your most important accounts, use a separate device or a passkey.
- A code is not tied to a site, so a false site can still ask for it. Another program can also start `secret otp` and wait, so refuse a prompt you did not expect.
- A program that watches while you type a setup key, or while a backup or restore runs, can take it.

## Agent access through MCP

The stdio MCP server exposes only six tools:

| Tool | Result |
|---|---|
| `secret_list` | The names you granted to the calling signed client in the current directory |
| `secret_check` | Whether a fixed HTTPS GET succeeded |
| `secret_fetch` | The response fields you approved from the same GET |
| `secret_act` | The outcome of a [change you defined](#change-actions), using only choices you listed |
| `secret_otp` | A [sign-in code](#sign-in-codes-for-agents), if you allowed it |
| `secret_lock` | Clears the server process's temporary approvals |

None returns passwords, tokens or setup keys, or accepts a command, URL or bearer token from the caller.

Configure a grant from the intended project directory:

```sh
secret access allow codex app/dev/status --broker --minutes 5
secret access allow codex app/dev/account --fetch status,plan.name --expires 7d
secret mcp
secret access list
secret access revoke UUID
secret access revoke --all
secret access revoke --agent codex
secret access revoke --workspace FOLDER
```

The credential must already have a fixed endpoint, registered with `secret protect NAME HTTPS_URL`.

New grants expire after 30 days unless you pass `--expires` with 1h to 90d. Grants for actions and sign-in codes last 7 days, and 30 days at most. An expired grant stops working at once, stays visible in `secret access list` with `"expired":true`, and is replaced when you allow the same credential again. Revoke an active grant before changing it. Grants made by v0.4.0 keep working and do not expire.

If something looks wrong, revoke with `--all`, `--agent` or `--workspace`. This needs no Touch ID, because it only removes access. It takes effect at once: open agent prompts close, short approvals end and the next request is denied. It also works when a grant file is damaged. It cannot take back a value that a program already received, for example through `secret run`, or a change that was already sent. If a value may have leaked, replace it at the provider.

`--fetch` takes up to 20 comma-separated fields, 200 characters in total. Use dots for nested objects, such as `plan.name`. Arrays are not supported. Agents receive text up to 256 characters, numbers and booleans. Missing or longer values, other types, and text containing line breaks, control characters or invisible characters are listed by name as unavailable. The whole response is refused if it contains the credential, including in escaped JSON text. Encoded forms such as Base64 are not detected. Returned text comes from an outside service, so agents should not treat it as instructions.

### Sign-in codes for agents

An agent that signs in to a site for you may need an [authenticator code](#authenticator-codes). You can let one agent ask for it, in one project directory:

```sh
secret access allow claude github/otp --otp --expires 7d
```

The agent calls `secret_otp` with the name and gets the code and how many seconds are left. Touch ID is needed for every code, and the prompt names the agent, the code and the directory. An approval is never reused.

- **The agent sees the code.** It becomes part of the conversation and goes to the agent's provider. A code works for about a minute, and some sites accept it more than once in that time.
- The agent never receives the setup key, and access to a code gives no access to the password of the same login. Access to the password gives no code either.
- A code is not tied to a site. Before you approve, check that you asked for this sign-in and that the agent is on the right site. A web page or file the agent read could have told it to ask.
- Without `--otp`, a grant for a code only shows the agent its name.

### Change actions

An action lets an agent make one specific change. You write the whole request, and the agent only picks from the values you list. Save this as `restart.json`:

```json
{
  "name": "restart-staging",
  "method": "POST",
  "url": "https://api.example.com/restart",
  "body": {"environment": "staging", "service": "{{service}}"},
  "choices": {"service": ["web", "worker"]},
  "return": ["id", "status"]
}
```

```sh
secret access allow codex app/dev/deploy --action restart.json --expires 7d
```

The credential must be a broker entry, and the action must use the same host and port that you registered for it. A window shows the full definition before Touch ID, so granting an action needs a logged-in desktop session. Editing the file afterwards changes nothing. To change an action, revoke its grant and allow it again. A credential can have several actions beside one `--broker` or `--fetch` grant.

- Actions use POST, PUT or PATCH. The URL is fixed and cannot contain choices.
- A `{{gap}}` must be a whole value in the body. Use up to 5 lists, each with 1 to 20 whole numbers or plain texts of up to 64 characters. The longest combination, with its names, must fit in 200 characters.
- `return` follows the `--fetch` field rules. Without it, the agent only learns the outcome and status.
- Actions last 7 days by default and 30 days at most.
- Never put a credential in the body or choices. They are stored unencrypted in the grant file, and `secret_list` shows the choices to the agent.

Every run asks for Touch ID, shows the chosen values and sends one request without retrying. The prompt closes after 30 seconds, or when the agent cancels or disconnects. If a prompt is declined or closed, the agent sees `access_denied` and nothing is sent. `operation_failed` also means nothing was sent. Otherwise it sees one of four outcomes:

| Outcome | Meaning |
| --- | --- |
| `succeeded` | The service answered with a 2xx status. The reply may be `empty`, or `withheld` if it could not be shared safely. |
| `rejected` | The service refused the request with a 4xx status other than 408. |
| `not_sent` | The request never left this Mac. |
| `unknown` | The change may have happened. This includes timeouts, server errors and redirects. Check the service before trying again. |

After an unknown result, the prompt for the same action and values starts with `REPEAT: earlier result unknown`. This warning lasts until that action succeeds or the MCP server stops. For an isolated credential it is kept on disk, so it also appears in later sessions. The audit log records the action name and outcome, but not the choices, body or response.

### Limits

Field and action limits apply to MCP only. `secret broker NAME` still prints the whole JSON response after Touch ID, so check which command an agent is running before you approve a prompt. Grant files for login Keychain credentials belong to your account, so an unsandboxed program running as you can edit them. The service keeps the grants for isolated credentials, where such a program cannot. Grants limit cooperating agents and are not a barrier against malicious ones.

After updating secret, restart open agent sessions. A v0.4.0 server that is still running refuses every request once a new grant exists, rather than ignoring its limits.

A grant binds an exact credential name, project directory device and inode, verified Apple code signature, and optional fixed broker URL. A zero minute duration asks for Touch ID on every request. Reuse up to 15 minutes applies to non-production checks and fetches. Production names always require fresh approval. Reuse is held in server memory, bound to the exact rule and Keychain modification time, and cleared on denial or lock. Revoking or changing the entry invalidates it.

The client signature check uses the installed vendor identities for Codex, Claude Code and OMP. The server walks up to eight same-user parent processes to find one of those signed clients, so a client wrapper can sit between the agent and this server. The server's own working directory is still bound into each grant. Orca-hosted agents do not have a supported local MCP identity; they can use the shared CLI skill for local commands instead. Run `secret agents verify` to check the client executables on disk.

Add `secret mcp` as a stdio server in the client. For Codex use `codex mcp add secret -- secret mcp`. For Claude Code use `claude mcp add secret -- secret mcp`. Other clients can launch the same command from their project-scoped MCP settings. MCP grants do not grant access to `secret get` or shell commands. Restrict MCP setup to trusted project directories.

## Agent guides

The agent guide tells coding agents how to use `secret` safely. `./install.sh` puts a copy in `~/.local/share/secret/skills/secret`. The commands below link it into each agent.

```sh
secret agents list          # Inspect CLI and skill discovery
secret agents list --json   # Same inventory for scripts
secret setup                # Choose missing skills interactively
secret agents install codex # Explicit selection, no prompts
```

Setup checks absolute directories on PATH without launching agents. It asks separately for each detected CLI with a missing skill. Return skips the skill. For unattended setup, `secret agents install` links all detected supported agents. Pass one or more names to select targets even when their CLIs are absent from PATH.

| Target | Skill location |
|---|---|
| claude | `~/.claude/skills/secret` |
| codex | `~/.agents/skills/secret` |
| omp | `~/.omp/agent/skills/secret` |
| orca | Uses the agent running in its terminal |

The installer leaves existing files and links intact. A matching guide counts as installed. If a target conflicts or is read-only, installation continues for the remaining targets and exits with an error. Inspect any conflicts before retrying. The older `./agents.sh` script links directly to the checkout. The repository also contains a local Codex link.

Restart agent sessions to refresh discovery. A present skill means a readable guide exists. It does not confirm that an agent loaded it or can access Keychain. In Orca, make sure `~/.local/bin` is on PATH in the terminal running your agent.

### Codex sandbox

Codex's default sandbox blocks `secret run` twice. It denies writes to the audit log, and it exposes the macOS Keychain service only when network access is enabled. Create an opt-in profile at `~/.codex/secret.config.toml`, replacing `/Users/YOU` with your home directory:

```toml
default_permissions = "secret-cli"

[features]
network_proxy = true

[permissions.secret-cli]
extends = ":workspace"

[permissions.secret-cli.filesystem]
"/Users/YOU/.local/state/secret/audit.log" = "write"

[permissions.secret-cli.network]
enabled = true
```

Run any `secret` command that writes the log once outside Codex first, so that the file exists. Then start Codex with `codex -p secret`. Do not add `--sandbox`, which selects a different policy.

With no allowed domains, the Codex proxy blocks internet requests. A command that needs a service also needs its exact host under `[permissions.secret-cli.network.domains]`. Commands in that session could then send injected values to that host. Allow only the log file. Its parent folder also holds MCP access grants, so making the folder writable would let an agent create its own grants. Commands in this profile can alter the audit log and request any Keychain entry that does not require Touch ID.

## Projects

```sh
secret add app/dev/token
secret init dev --env API_KEY=app/dev/token
secret validate dev
secret run dev -- ./my-app
```

With no name, `secret add` asks for one. The description is visible metadata. The value prompt hides input and refuses non-terminal input. Add never replaces an existing item. Use `secret set NAME` for intentional replacements.

`secret init` creates a commented starter profile in the current directory. Supply a profile and repeated `--env VARIABLE=NAME` references to create active mappings. Only use Keychain names as arguments. The command refuses to overwrite an existing .secret.toml. Uncomment and edit the example before validating a starter profile.

Use `secret pick ghtk` to match names such as github/token. Type to filter and use the arrow keys to select. Return copies the selected value for up to 30 seconds. Escape or Ctrl-C cancels before any value is read.

### Profiles

Create .secret.toml in the working directory. The supported TOML subset accepts profile headers, quoted references and # comments.

```toml
[dev]
API_KEY = "app/dev/key"
```

Use `secret run dev -- ./my-app`. Review mappings before use. Store references only. The optional agent guide lives in skills/secret/SKILL.md.

macOS removes `DYLD_*` variables before `secret run` can pass them on, because `secret` is protected against inserted libraries. If your program needs one, set it after `--`: `secret run dev -- /usr/bin/env DYLD_LIBRARY_PATH=/path ./my-app`.

## Everyday commands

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

Descriptions, names and broker URLs are not secret. Keep credentials out of them. Copy and pick wait in the foreground and clear the clipboard after 30 seconds or Return if the clipboard is unchanged. Clipboard managers, sync and forced termination can retain copies.

Import accepts single-line KEY=value entries, optional export, simple matching quotes and whole-line comments. No shell expansion, escape processing or inline comments. Preview prints names only. Apply refuses existing names and leaves the input file untouched. A failure during writes may leave a partial import.

### Generate and describe

```sh
secret generate app/dev/password 32
secret edit app/dev/password --description 'Development database'
```

Generate creates a new entry using the system random generator. It accepts 16–512 characters, defaults to 32 and uses letters, digits, hyphens and underscores. It never replaces an existing item or prints the password. It does not update a remote service. Edit changes the visible description only. Keep sensitive data out of descriptions.

### Rotate a stored credential

Run `secret rotate NAME` in a private terminal. This prompts for a new value after checking the existing entry and its access policy. It updates only the value. The description, biometric rule and fixed broker endpoint stay in place. Broker entries require bearer-token syntax. This operation never creates a missing entry.

Create a replacement credential at the provider first. After updating the local copy, test the authorized operation before revoking the old credential at the provider. Rotation does not revoke remote credentials or update processes that already inherited the old value.

### History

`secret history` prints local events from ~/.local/state/secret/audit.log. New events include attempt, success, denied, failed, rejected, unknown, skipped or injected. Injected means environment setup succeeded before exec. It says nothing about the child exit code. The log includes timestamps, action names and credential names. It omits command arguments, values, descriptions and most metadata lookups. Keep names non-sensitive. A missing outcome can indicate an interrupted process or a failed write. The local user can edit the log.

### Shell completion

For zsh, run `autoload -Uz compinit && compinit` if needed, then `eval "$(secret completions zsh)"`. Bash uses `eval "$(secret completions bash)"`. Fish uses `secret completions fish | source`. Completion covers commands, options, credential names, `.secret.toml` profiles, agents and grant IDs. It reads names only, never prompts and is not logged.

## Back up and restore

```sh
secret backup ~/Documents/secrets.backup
secret restore ~/Documents/secrets.backup
secret restore ~/Documents/secrets.backup --apply
```

`backup` saves every entry to one encrypted file: values, descriptions and protection rules, including production and broker-only entries. It covers the login Keychain and [isolated credentials](#isolated-credentials), and notes where each one belongs. It asks for a passphrase of at least 12 characters twice, then for Touch ID once. It never replaces a file. If any entry cannot be read, it names the entry and saves nothing. MCP grants and `--native` entries are not included.

The file also holds the usernames of your [logins](#logins) and the setup keys of your [authenticator codes](#authenticator-codes). **Passwords and codes are then together in one file**, so anyone who has it and its passphrase could sign in as you. Use a long passphrase that you use nowhere else, and keep it apart from the file. The Touch ID prompt says how many setup keys are included.

If the service does not answer, nothing is saved, so that a partial backup is never mistaken for a complete one. Add `--keychain` to back up only the login Keychain.

macOS may ask for permission once per entry, mainly after you update secret, because each release has a new ad hoc signature.

`restore` lists the names in the file and whether each one already exists. Nothing changes until you add `--apply`, which asks for Touch ID and adds only the missing entries. It never changes an existing one, so you can run it again after an interruption. On a Mac without working Touch ID the passphrase is enough, but entries that need Touch ID cannot be used there. Restore lists them and asks you to type `yes` first.

Isolated credentials return to the service. If it is not installed, `restore` lists and skips them. Run `secret service install`, then restore again. On a Mac that cannot use the service, add `--keychain` to keep them in the login Keychain, where other programs can ask for them. Versions before v0.6.0 cannot read a backup that contains isolated credentials. Versions before v0.7.0 cannot read one that contains usernames or codes.

Codes and usernames are kept only in the service. With `--keychain`, `restore` skips the codes and puts passwords back without their usernames. The preview marks both. A limit to certain programs is lost there too, so `restore` names those credentials and asks you to type `yes` first. If you later move such a password to the service, `restore` shows the username that is still in the file.

- **A lost passphrase cannot be recovered.** Test it by running `restore` without `--apply`.
- The file holds every credential. Keep it off shared drives, and use a long passphrase you do not use elsewhere, because anyone with a copy can try guesses offline.
- Only approve a Touch ID prompt that starts with "Export all" if you started the backup yourself. A program that controls your terminal could choose its own passphrase.
- The file is AES-256-GCM encrypted. Its key comes from PBKDF2-HMAC-SHA256 with 600,000 rounds and a random salt.

## Login Keychain protection

Names with an entire prod or production path component require biometric approval for value access and changes. Run `secret protect app/dev/token` to require biometrics on any existing entry. This requires working biometrics even to delete the protected item through the CLI. Keep independent recovery access. Protecting a token is a separate step after creation.

To restrict an existing bearer token to one trusted HTTPS GET, register the endpoint privately, then let an agent request it.

```sh
secret protect app/dev/token https://api.example.org/account
secret broker app/dev/token
```

Only register a service authorized to receive that token. Check the URL in the biometric prompt. The broker rejects redirects, query strings, fragments and URL credentials. It accepts JSON objects or arrays up to 1 MiB. It rejects a literal token echo. A service can still return sensitive or encoded data. The CLI blocks get, copy, run, set and endpoint reconfiguration for broker entries.

### Remove a rule

Run `secret unprotect NAME --yes` and approve the biometric prompt to remove an explicit Touch ID rule. Users of the same account could then read the entry through the CLI without approval. The command refuses production names, broker-only entries, native entries and entries without a Touch ID rule. If biometrics are unavailable, restore access with macOS or recover the credential from the provider. Keep independent recovery access before applying any rule.

### Experimental native mode

Normal login Keychain operations retain CLI-level checks. Other programs with independent access to those items can bypass them. The experimental `--native` flag selects a separate Data Protection Keychain service for the entire command. It requires a signed build with a provisioned application identifier and working Keychain entitlements. The ad hoc release fails closed. It never switches to login Keychain on a native failure.

In a provisioned build, use `secret --native add app/dev/token` and `secret --native run --env TOKEN=app/dev/token -- ./my-app`. Repeat the flag on every command. There is no migration or synchronization between stores. New native items require the current biometric enrollment and this unlocked device. Enrollment changes may make them inaccessible. Until upgrade and recovery tests pass, use only disposable credentials. An authorized child process can still read injected values.

## Checks for scripts

Use the following checks from the directory containing .secret.toml. They inspect names and metadata without fetching credential values.

```sh
secret version
secret doctor --json
secret list app/dev/ --json
secret search token --json
secret exists app/dev/token --json
secret validate dev --json
```

Doctor checks whether the process can enumerate Keychain metadata, whether biometric authentication is available and whether global skill files are readable. It returns 1 when Keychain enumeration fails. Optional skills and biometrics are informational. A readable file does not establish that an agent loaded it.

List and search return arrays of names with --json. Exists checks an exact name and is silent in text mode. Validate checks the selected profile for missing names and entries restricted to the broker. Neither command prompts for biometrics or proves a future read will succeed.

| Exit code | Meaning for exists and validate |
|---|---|
| 0 | Entry exists or all profile references pass |
| 1 | Invalid input, configuration error or storage failure. Read stderr |
| 2 | Entry absent or profile has missing or broker-only entries |

The --json flag goes last. Errors from invalid input or storage use stderr. Arguments following the run separator pass through to the child unchanged.

## Contributing

Bug reports, ideas and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to build, test and propose a change, and [SECURITY.md](SECURITY.md) how to report a security problem privately. The [roadmap](ROADMAP.md) shows what is planned.

## License

MIT. You may use, change and share `secret` freely. See [LICENSE](LICENSE).
