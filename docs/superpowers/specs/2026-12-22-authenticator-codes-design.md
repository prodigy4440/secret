# Authenticator codes (v0.7.0)

Status: waiting for the user's approval. Baseline: v0.6.0 plus `3ba3ee4`.

## Intent

Many sites ask for a 6-digit code from an authenticator app. `secret` will keep the **setup key** behind such codes and work out the current code when asked, so the user does not need to reach for a phone, and can let a chosen agent sign in without giving it the setup key.

Two-step login helps because a stolen password is not enough. Keeping the setup key on the same Mac weakens that a little, so the design keeps the key where other programs cannot read it, and asks for a separate approval each time.

## Goals

- Add a setup key by typing or pasting it, hidden, as plain text or as an `otpauth://` address.
- Show or copy the current code after Touch ID.
- Link a code to a password. Each still needs its own approval.
- Let an agent ask for a code through MCP only with its own kind of grant, and with Touch ID every time.
- Outside adding, replacing, backing up and restoring, the setup key never enters a process owned by the user.
- Never write a code or setup key to a log, error, history or program argument.

## Non-goals

- QR images. The roadmap keeps them as an optional follow-up.
- Counter-based codes (HOTP), Steam codes, push approvals and passkeys.
- Showing a stored setup key again, or exporting it to another app.
- Codes in `secret run`, `.secret.toml` or `secret import`. A code expires too soon to be a setting.
- Filling in codes in a browser. That belongs to v0.10.0.

## Anti-goals

- One approval that releases both a password and its code.
- A quiet fallback to the login Keychain.

## Decided with the user

Setup keys are stored **only in the isolated service**. Without it, `secret otp` explains how to install it. On a Mac that cannot run the service, codes are not available. Allowing the login Keychain later stays possible. Taking it away later would break people's setups.

## Approaches

| | A new kind of isolated entry (chosen) | A separate store in the service | The command works out the code |
|---|---|---|---|
| Setup key leaves the service for each code | No | No | Yes |
| Encryption, approval, history, rename, backup | Existing code | Written and reviewed twice | Existing code |
| Main cost | Every check of an entry's kind must be reviewed | Much more security code | Breaks the main goal |

## Commands

```sh
secret otp add github/otp                          # Asks for the setup key, hidden
secret otp add github/otp --for github/password    # Also links it
secret otp github/otp                              # Touch ID, then the code
secret otp github/password                         # The same, through the link
secret otp github/otp --copy
secret otp link github/otp github/password
secret otp unlink github/otp
```

- `add` never replaces an entry. It accepts `--description` like `add` and `set`. It saves the key, then prints the current code, because most sites ask for one to finish the setup. That needs no Touch ID: the user has just typed the key. It also reminds the user to keep the site's recovery codes somewhere else.
- `secret otp NAME` prints only the digits on standard output, and `Valid for 14 seconds` on standard error.
- `--copy` clears the clipboard after 30 seconds, like `secret copy`.
- `add`, `link` and `unlink` cannot be names of codes.
- `delete`, `rename`, `edit` and `info` work as for other isolated entries. `rotate` asks for a new setup key.
- `list` marks codes `(isolated, code)`. `info` shows the kind and the link. `list --json` keeps its current shape.
- `get`, `copy`, `pick`, `run`, `protect`, `unprotect`, `broker`, `set` on an existing code, and `move --to login` refuse, and mention `secret otp NAME` where it helps. `validate` counts a code in a profile like a broker-only entry.
- Tab completion offers the commands, and only codes and linked passwords as names.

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

An address with another type, a repeated or unknown setting, or an invalid value is refused. The unknown settings `issuer` and `image` are common and are ignored. The error says which part is wrong and never repeats the input.

### Deciding by kind

Today the rule is plain text, and several places only ask whether it is `touch`. The service's check also lets request types it does not know pass. The first step replaces both: one type for the three kinds (password, broker-only, code), and a check that lists every request. The compiler then refuses new requests and kinds until someone decides about them.

### Asking for a code

1. The command asks the service for a code. The request has the name and whether it is shown, copied or sent to another program. It has no time, so a caller cannot ask for future codes.
2. The service writes the prompt, such as `show the current code for github/otp in the terminal`. The user approves with Touch ID.
3. The service opens the entry, works out the code from its own clock at that moment, and replies with the digits and the seconds left. The setup key stays in the service.

The code is worked out after the approval, so waiting at the prompt cannot give an old code. If few seconds are left, the site usually still accepts the code: RFC 6238 recommends allowing one earlier period for delays.

Existing limits apply: one waiting prompt per connection, the pause after repeated refusals, and no short-term approval.

### Links

The code's entry stores the name of its password as a visible, tamper-proof detail. Both must be isolated, and a password has at most one code.

A link is only a shortcut for finding the code. It gives no access: approving one never releases the other, and grants never follow it. An agent must use the code's own name.

- Adding with `--for` needs no approval, like adding any entry. `link` and `unlink` need one.
- Renaming the password also updates the link. One approval covers both. The prompt ends with `and update its linked code`, which fits the limit of 200 bytes even with the longest names. The command prints the code's name. A crash halfway leaves the old name, the new name or both working, and never loses either entry.
- Deleting the password, or moving it to the login Keychain, leaves the code. `info` then says that the linked password is missing.
- Links work by name. If a password with that name is added later, the link finds it again. This is safe because a link gives no access, unlike a grant, which always ends with its entry.
- `--for` and `link` need an existing isolated password. The service itself also accepts a missing one when adding, because a restore adds entries in name order. It always refuses a second code for the same password, and a link to another code.

### Agents

```sh
secret access allow claude github/otp --otp --expires 7d
```

- `--otp` is a new kind of grant, for codes only. It cannot be combined with `--broker`, `--fetch`, `--action` or `--minutes`. It lasts from 1 hour to 30 days, 7 days by default.
- A grant to use the linked password gives nothing here, and the other way round. A name-only grant shows the name but gives no code.
- A new tool, `secret_otp`, takes a name and returns `{"code": "123456", "seconds_left": 14}`. `secret_list` shows the scope `otp`.
- Every request needs Touch ID. The prompt names the agent, the folder and the code, and says that the agent will see it.
- The service checks the grant again after the approval. Revoking it closes an open prompt.

This is the first tool that gives an agent something it can use on its own. The code goes into the agent's conversation and to its provider. The tool's description, the agent guide and the README say so. The description also tells the agent to use the code only for the sign-in the user asked for, and not to repeat it.

### History

History records `otp` or `otp-copy`, or `mcp/AGENT/FOLDER/otp`, with the name and result. It never records digits, seconds or settings.

### Backup and restore

- `secret backup` includes codes and their links, using format version 3 only when there are codes. v0.6.0 refuses that version instead of guessing. Newer versions still read 1 and 2.
- The approval prompt also says how many authenticator setup keys are included. The file then holds passwords and setup keys together, so the README stresses the passphrase.
- `restore` puts codes only in the service. Without it, or with `--login`, it lists and skips them. `backup --login` leaves them out.
- A link never stops a restore. A code whose password is missing keeps its link. If that password already has another code, the restored code is saved without a link. `restore` lists both cases.
- As today, `restore` never changes an existing entry.

### Updating and going back

`secret service update` is enough. No stored entry changes. 

After going back to v0.6.0, codes stay encrypted but cannot be used, and `secret backup` refuses while they exist. One command is unsafe there: v0.6.0 lets `secret move NAME --to login` move any kind of entry, so after Touch ID it would put the setup key in the login Keychain. Going back needs the administrator password. The release notes name this command and say to stay on v0.7.0 or later after adding codes.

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

Refuse, change nothing and say what to do next: service not installed, name taken, invalid setup key, password not isolated, password already linked, and not a code. If the site refuses codes, the README suggests checking the Mac's clock.

## Tests

- RFC 6238 test values for all three algorithms. They have 8 digits, and need 20, 32 and 64 byte keys for SHA1, SHA256 and SHA512, as in the RFC's sample code. Separate checks cover 6 and 7 digits and leading zeros.
- The last and first second of a period, and a prompt approved in a later period than it was opened.
- Every accepted input form, and many damaged ones. No error, prompt, history line or argument contains the key or a code.
- Every existing request and command, tried on a code. Each must work as listed above or refuse.
- Links: rename with the longest names, delete, move, restore in name order, a missing password, two codes for one password, and a stop after each file written.
- Grants: password grant, name-only grant, other folder, other agent, expired, revoked during the prompt.
- Backup versions 1, 2 and 3, with and without the service, and v0.6.0 refusing version 3.
- The integration tests and the installed-service check in CI, with made-up keys.
- One live check by the user with a made-up key: add, show, cancel, copy, agent, backup, delete.

## Delivery

One pull request each, each leaving `main` working:

1. Codes in the service, `secret otp`, links, and every refusal listed above. Backup refuses, with a clear message, while there are codes, so none is silently missed.
2. Backup and restore.
3. Agents.
4. Documentation, the live check and the v0.7.0 release.

## Left to the builder

File layout, exact wording of messages, and how links are looked up. The wording must stay plain and within the existing prompt limits.
