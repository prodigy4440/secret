# Logins and authenticator codes (v0.7.0)

Status: approved by the user on 2026-12-22. Baseline: v0.6.0 plus `3ba3ee4`.

## Intent

Many sites ask for a 6-digit code from an authenticator app. `secret` will keep the **setup key** behind such codes and work out the current code when asked, so the user does not need to reach for a phone, and can let a chosen agent sign in without giving it the setup key.

A code is mostly used together with a username and password. A **login** keeps the three under one name, such as `github`, so the user remembers one name instead of three.

Two-step login helps because a stolen password is not enough. Keeping the setup key on the same Mac weakens that a little, so the design keeps the key where other programs cannot read it, and asks for a separate approval each time.

## Goals

- Add a setup key by typing or pasting it, hidden, as plain text or as an `otpauth://` address.
- Show or copy the current code after Touch ID.
- Save, find, use, change and remove a login by one name. Its password and code still need separate approvals.
- Let an agent ask for a code through MCP only with its own kind of grant, and with Touch ID every time.
- Outside adding, replacing, backing up and restoring, the setup key never enters a process owned by the user.
- Never write a code or setup key to a log, error, history or program argument.

## Non-goals

- QR images. The roadmap keeps them as an optional follow-up.
- Counter-based codes (HOTP), Steam codes, push approvals and passkeys.
- Showing a stored setup key again, or exporting it to another app.
- Codes in `secret run`, `.secret.toml` or `secret import`. A code expires too soon to be a setting.
- Filling in websites, and storing a login's web address. Both belong to v0.10.0, which must match addresses safely.
- Logins in the login Keychain, shared logins, and other fields such as security questions.

## Anti-goals

- One approval that releases both a password and its code.
- A quiet fallback to the login Keychain.

## Decided with the user

Setup keys and logins are stored **only in the isolated service**. Without it, `secret otp` and `secret login` explain how to install it. On a Mac that cannot run the service, neither is available. Allowing the login Keychain later stays possible. Taking it away later would break people's setups.

Logins are a complete feature of v0.7.0. The roadmap had them in v0.10.0.

## Approaches

| | A new kind of isolated entry (chosen) | A separate store in the service | The command works out the code |
|---|---|---|---|
| Setup key leaves the service for each code | No | No | Yes |
| Encryption, approval, history, rename, backup | Existing code | Written and reviewed twice | Existing code |
| Main cost | Every check of an entry's kind must be reviewed | Much more security code | Breaks the main goal |

For logins:

| | Entries that share a name (chosen) | Entries joined by stored links | One entry holding all three |
|---|---|---|---|
| Separate approvals for password and code | Yes | Yes | No, one key opens everything |
| Existing passwords | Work once renamed to `NAME/password` | Need a link | Must be copied into a new form |
| Main cost | Fixed names for the parts | Links that break on rename, delete and restore | Breaks the main rule |

## Commands

### Logins

```sh
secret login add github                    # Asks for username, password and optional setup key
secret login add github --generate         # Creates the password instead of asking
secret login list                          # Names, usernames and whether there is a code
secret login github                        # Shows the username and what is saved
secret login github --password             # Touch ID, then copies the password
secret login github --otp                  # Touch ID, then copies the code
secret login edit github --username NAME
secret login rename github work/github
secret login delete github --yes
```

- `add` asks for everything and checks it before saving anything. It refuses if the login's password or code already exists, and says how to add the missing part instead. With `--generate`, it copies the new password. With a setup key, it prints the first code.
- The username is optional and **visible without Touch ID**, like names and descriptions, because it tells accounts apart. The question says so.
- `list` and `secret login github` need no approval and never show a password or code.
- `rename` and `delete` cover the password and the code with one approval. `delete` first says that removing the code can lock the user out if the site still asks for one.
- To change the password use `secret rotate github/password`. To add a code later use `secret otp add github/otp`.

### Codes

```sh
secret otp add github/otp                  # Asks for the setup key, hidden
secret otp github/otp                      # Touch ID, then the code
secret otp github/otp --copy
```

- A code does not need a login. It can have any name.
- `add` never replaces an entry. It accepts `--description` like `add` and `set`. It saves the key, then prints the current code, because most sites ask for one to finish the setup. That needs no Touch ID: the user has just typed the key. It also reminds the user to keep the site's recovery codes somewhere else.
- `secret otp NAME` prints only the digits on standard output, and `Valid for 14 seconds` on standard error.

### Both

- Copying clears the clipboard after 30 seconds, like `secret copy`.
- Subcommand names, such as `add` and `list`, cannot be names of logins or codes.
- `delete`, `rename`, `edit` and `info` work on each part as for other isolated entries. `rotate` asks for a new password or setup key.
- `list` marks codes `(isolated, code)`. `info` shows a code's kind and a password's username. `list --json` keeps its current shape.
- On a code, `get`, `copy`, `pick`, `run`, `protect`, `unprotect`, `broker`, `set` and `move --to login` refuse, and mention `secret otp NAME` where it helps. `validate` counts a code in a profile like a broker-only entry.
- Tab completion offers the commands, login names and code names.

### Clearer names for the login Keychain

`--login` and `move --to login` mean the login Keychain, which would now be easy to confuse with a login. `--keychain` and `--to keychain` become the documented names. The old ones keep working.

## How it works

### The entry

A code is a normal isolated entry whose rule is `otp`. Today's rules are `touch` or an HTTPS address. v0.6.0 treats any other rule as broker-only and refuses to show it, except when moving it (see [Updating and going back](#updating-and-going-back)).

The encrypted value is one exact form, whatever the user typed:

```
otpauth://totp/secret?secret=BASE32&algorithm=SHA1&digits=6&period=30
```

The account and site names in the original address are dropped. They often contain an email address, and an entry's description is the place for a visible label.

The service accepts only this exact form with rule `otp`, and refuses rule `otp` in a `protect` request. An entry therefore never changes from a password to a code or back.

| Input | Accepted |
|---|---|
| Setup key | Base32, 10 to 128 bytes when decoded. Spaces, hyphens, small letters and `=` at the end are fine |
| Algorithm | SHA1 (default), SHA256, SHA512 |
| Digits | 6 (default), 7 or 8 |
| Period | 15 to 120 seconds, 30 by default |

An address with another type, a repeated or unknown setting, or an invalid value is refused. Only `issuer` and `image`, which are common, are ignored. The error says which part is wrong and never repeats the input.

### Deciding by kind

Today the rule is plain text, and several places only ask whether it is `touch`. The service's check also lets request types it does not know pass. The first step replaces both: one type for the three kinds (password, broker-only, code), and a check that lists every request. The compiler then refuses new requests and kinds until someone decides about them.

### Asking for a code

1. The command asks the service for a code. The request has the name and whether it is shown, copied or sent to another program. It has no time, so a caller cannot ask for future codes.
2. The service writes the prompt, such as `show the current code for github/otp in the terminal`. The user approves with Touch ID.
3. The service opens the entry, works out the code from its own clock at that moment, and replies with the digits and the seconds left. The setup key stays in the service.

The code is worked out after the approval, so waiting at the prompt cannot give an old code. If few seconds are left, the site usually still accepts the code: RFC 6238 recommends allowing one earlier period for delays.

Existing limits apply: one waiting prompt per connection, the pause after repeated refusals, and no short-term approval.

### Logins

A login is not stored anywhere as a separate thing. `github` is a login if there is an isolated password called `github/password`. Its code, if any, is `github/otp`. A password that is already isolated under such a name is a login without further steps, and others can be renamed.

- The username is a new visible, tamper-proof detail of the password's entry. It has the same limits as a description. Setting it needs an approval, because the entry must be sealed again.
- Only a normal password counts. A broker-only entry or a code called `github/password` is not a login.
- `move --to login` refuses a password with a username, and says how to remove it first, so that it is never lost silently.
- Login names are at most 71 bytes, so that `NAME/password` fits the limit of 80. The prompt for renaming, `rename the login A to B`, then fits the limit of 200.
- Renaming saves both new entries before removing the old ones, and refuses if either new name is taken. A crash halfway can leave both names, never neither. `secret login list` then shows both, and the user deletes the one that is incomplete or no longer wanted. Agent access ends, as with any rename or delete.
- Deleting removes the code first. A crash halfway then leaves a password, and the command can be run again.
- Adding saves the password first, then the code. If the second step fails, the command says that the password is saved and how to add the code.

### Agents

```sh
secret access allow claude github/otp --otp --expires 7d
```

- `--otp` is a new kind of grant, for codes only. It cannot be combined with `--broker`, `--fetch`, `--action` or `--minutes`. It lasts from 1 hour to 30 days, 7 days by default.
- Grants are for one entry, never a whole login. A grant for the password gives nothing here, and the other way round. A name-only grant shows the name but gives no code.
- A new tool, `secret_otp`, takes a name and returns `{"code": "123456", "seconds_left": 14}`. `secret_list` shows the scope `otp`.
- Every request needs Touch ID. The prompt names the agent, the folder and the code, and says that the agent will see it.
- The service checks the grant again after the approval. Revoking it closes an open prompt.

This is the first tool that gives an agent something it can use on its own. The code goes into the agent's conversation and to its provider. The tool's description, the agent guide and the README say so. The description also tells the agent to use the code only for the sign-in the user asked for, and not to repeat it.

### History

History records `otp` or `otp-copy`, or `mcp/AGENT/FOLDER/otp`, with the name and result. It never records digits, seconds or settings.

### Backup and restore

- `secret backup` includes codes and usernames, using format version 3 only when there are any. v0.6.0 refuses that version instead of guessing. Newer versions still read 1 and 2.
- The approval prompt also says how many authenticator setup keys are included. The file then holds passwords and setup keys together, so the README stresses the passphrase.
- `restore` puts codes only in the service. Without it, or with `--login`, it lists and skips them. `backup --login` leaves them out.
- `restore --login` puts passwords in the login Keychain, which has no place for a username. The list says so before anything is restored.
- As today, `restore` never changes an existing entry.

### Updating and going back

`secret service update` is enough. No stored entry changes.

After going back to v0.6.0, codes stay encrypted but cannot be used, and `secret backup` refuses while they exist. One command is unsafe there: v0.6.0 lets `secret move NAME --to login` move any kind of entry, so after Touch ID it would put the setup key in the login Keychain. Going back needs the administrator password. v0.6.0 also leaves usernames out of its backups, and drops the username of any password it changes. It treats agent access to codes as damaged: nothing can use it, but deleting the code there does not remove it, so a new code with the same name would have it again in v0.7.0. Run `secret access revoke --all` before going back. The release notes say all this, name the commands, and advise users to stay on v0.7.0 or later after adding codes.

## What this protects

| Situation | Result |
|---|---|
| A program running as the user reads the files or the Keychain | It finds no usable setup key |
| It asks the service without the real `secret` | Refused |
| It starts the real `secret otp` and waits | The user sees an unexpected prompt. Approving it gives away one code |
| An agent with only a password grant asks for a code through MCP | Refused |
| An agent that can run commands starts `secret otp` itself | Same as any program: the user sees a prompt, which does not name the agent |

Still possible, and listed in the README:

- A program watching while the setup key is typed, or during a backup or restore, can take it.
- A code is not tied to a site. A false site can still ask for it and use it at once.
- Someone who can pass Touch ID on this Mac can get both the password and the code. For the most important accounts, a separate device or a passkey is safer.

## Errors

Refuse, change nothing and say what to do next: service not installed, name taken, invalid setup key, not a login, and not a code. If the site refuses codes, the README suggests checking the Mac's clock.

## Tests

- RFC 6238 test values for all three algorithms. They have 8 digits, and need 20, 32 and 64 byte keys for SHA1, SHA256 and SHA512, as in the RFC's sample code. Separate checks cover 6 and 7 digits and leading zeros.
- The last and first second of a period, and a prompt approved in a later period than it was opened.
- Every accepted input form, and many damaged ones. No error, prompt, history line or argument contains the key or a code.
- Every existing request and command, tried on a code. Each must work as listed above or refuse.
- Logins: every command with and without a username and code, the longest names, taken names, a broker-only or code entry called `NAME/password`, and a stop after each file written.
- `--login`, `--to login` and their new names behave the same.
- Grants: password grant, name-only grant, other folder, other agent, expired, revoked during the prompt.
- Backup versions 1, 2 and 3, with and without the service, and v0.6.0 refusing version 3.
- The integration tests and the installed-service check in CI, with made-up keys.
- One live check by the user with a made-up key: add a login, show, copy both parts, cancel, agent, backup, rename, delete.

## Delivery

One pull request each, each leaving `main` working:

1. The safer check by kind, codes in the service, and `secret otp`. Backup refuses, with a clear message, while there are codes, so none is silently missed.
2. Logins and usernames, with the same rule for backup. The new names for the login Keychain.
3. Backup and restore.
4. Agents.
5. Documentation, the live check and the v0.7.0 release.

## Left to the builder

File layout and exact wording of messages. The wording must stay plain and within the existing prompt limits.
