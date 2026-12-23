# Clean runs and credential review (v0.8.1)

Status: paused draft. The user moved this to v0.8.1, after the new storage in v0.8.0. Clean runs still apply. The parts about the JSON file, history and ending agent access must be rewritten to use the new storage.

## Intent

`secret run` gives a command the credentials the user names, but also everything else in the terminal session. Other tokens, or access to SSH keys, can go along unnoticed. A **clean run** passes on only what was asked for and a few basics.

Over time, credentials and agent access also pile up. A **review** shows in one place what has expired, what will expire soon, and what has not been used for a long time. The user then decides what to renew or remove.

## Goals

- Let the user choose, per run, that a command gets only the named credentials and a short, documented list of basic variables.
- Let the user save the date on which a credential expires at its provider.
- Show expired access, expiry dates and last use without changing anything or releasing a value.
- Never claim more about last use than the history can support.

## Non-goals

- A sandbox. A clean run limits the environment, not files, the network or other programs.
- Making clean runs the default, or a setting for them in `.secret.toml`.
- Blocking an expired credential, deleting anything automatically, or sending notifications.
- Telling the user to replace a credential because of its age.
- Reading an expiry date from a provider or from the credential itself.
- Expiry dates or last use for agents through MCP, and for `--native` entries.
- Expiry dates in backups.

## Decided with the user

Expiry dates are kept in **one small JSON file**, apart from the credentials. The user chose this over saving a date inside each credential.

## Approaches

| | One JSON file (chosen) | Inside each credential | A database |
|---|---|---|---|
| Changing a date | No approval, credential untouched | An isolated credential must be encrypted again, with Touch ID | No approval, credential untouched |
| Rename and delete | `secret` must update the file | Follows by itself | `secret` must update it |
| Backup | Not included | Needs a new backup format | Not included |
| Going back to v0.7.0 | The file is ignored | Dates can be lost | The file is ignored |
| Main cost | Can get out of step with the credentials | Changes to the service, its storage and backups | Much more than a short list needs |

For clean runs, the alternatives were a fixed list without `--keep`, which breaks programs that need one more variable, and a list of variables to remove, which misses every token it does not know about.

## Clean runs

```sh
secret run --clean-env --env API_KEY=app/dev/key -- ./my-app
secret run --clean-env --keep SSH_AUTH_SOCK dev -- ./deploy
```

`--clean-env` comes first, followed by any number of `--keep NAME`, then a profile or `--env` as today. Everything after `--` belongs to the command, as today. Without `--clean-env`, nothing changes.

The command gets exactly:

1. These variables, if they are set in the terminal: `HOME`, `USER`, `LOGNAME`, `SHELL`, `PATH`, `TMPDIR`, `TERM`, `TZ`, `LANG`, `LC_ALL`, `LC_COLLATE`, `LC_CTYPE`, `LC_MESSAGES`, `LC_MONETARY`, `LC_NUMERIC` and `LC_TIME`.
2. Each variable named with `--keep`, with its value from the terminal.
3. The credentials, under the names the user gave them. If one has the name of a basic variable, the credential wins, because the user asked for it.

- The new environment is built from this list. It is not made by removing variables from the old one, so an unusual or repeated entry cannot slip through.
- `--keep` without `--clean-env`, a repeated name, an invalid name, and a name that is also a credential are refused. Keeping a basic variable is allowed and changes nothing.
- `--keep` with a variable that is not set is refused. The message names the variable. All of these checks happen before Touch ID.
- `SSH_AUTH_SOCK` is not a basic variable, because it lets a program use the SSH keys that are unlocked. The README shows how to keep it.
- The program is found with the `PATH` it will get, as today.
- History and the Touch ID prompt stay as they are. History never contains variable names.

## Expiry dates

```sh
secret edit app/dev/key --expires 2027-03-01
secret edit app/dev/key --expires none
secret info app/dev/key                      # Also shows the date and the last use
```

- The user copies the date from the provider. Only `YYYY-MM-DD` and real calendar dates are accepted. A date in the past is allowed.
- The saved date is the last day on which the credential works. It counts as expired from the next day, in the Mac's time zone. The review shows the saved date. Dates use the Gregorian calendar, whatever the Mac's own setting.
- It works for every kind of entry, including broker-only entries and codes, in the login Keychain and in the service. For a login, use its parts, such as `github/password`.
- Setting a date checks only that the name exists in either place, including a damaged entry. `none` checks only that the name is valid, so it also works for a leftover date and without the service.
- It needs no Touch ID and is not logged, because it changes no credential and gives no access. It must not use the approval path of `edit --description`, which refuses broker-only entries.
- An expired credential keeps working in every command.
- After `rotate`, a `set` that replaces a value, or any command that creates an entry under a name that already has a date, that date may be wrong. The command then prints the date and how to change it. It does not remove it.

### The file

`~/.local/state/secret/expiry.json`, next to the history:

```json
{"dates":{"app/dev/key":"2027-03-01"},"version":1}
```

- It holds names and dates only. It has the same ownership and permission checks as the history, and a limit of 1 MB.
- A change writes a new file and then replaces the old one, so a crash leaves one complete version. A separate lock, `expiry.lock`, is held only while the file is read, changed and replaced. The existing lock for changes cannot be used, because it is taken only if the service is installed.
- The file counts as damaged if any name or date in it is not valid. The review prints names inside commands to copy, so a planted name must not be able to add shell commands.
- A damaged file, or one with an unknown version, is never overwritten. `edit --expires` refuses and names the file. Every other command keeps working.
- Any program running as the user can change it. That can cause a wrong or missing reminder. No access decision ever reads it.

### Keeping it in step

| Command | What happens to the date |
|---|---|
| `rename`, `login rename` | Moves to the new name. A leftover date under the new name is removed |
| `delete`, also with `--from`, and `login delete` | Removed, unless a copy remains in the other place or that place cannot be checked |
| `delete damaged:ID` | Removed in the same way. The ID is a hash of the name, so the matching name can be found |
| `move` | Stays, because the name stays |
| `add`, `generate`, `set` for a new name, `import`, `restore`, `otp add`, `login add` | Stays, with the notice above. A date copied from another Mac before `restore` is therefore kept |
| `service uninstall` | Stays, so that a later `restore` finds it |
| Anything with `--native` | Nothing. Those entries can have the same names, and must never touch the file |

Login commands do this for `NAME/password` and `NAME/otp` separately. If a login rename stops halfway, the date is copied to each new name that exists, because the user is then told to delete the old login.

The date changes only after the credential has. If that second step fails, the command still succeeds and prints a warning. v0.7.0 and older, and Keychain Access, do not know the file. In all these cases the review lists the date as belonging to no credential.

## Review

```
$ secret review
Agent access
  Expired         claude  app/dev/key  ~/Projects/app  since 2026-12-01
                  secret access revoke 1544995E-EC78-4EE5-8E7C-05DDF49CB1AC
  No folder       claude  app/dev/key  ~/Projects/gone
                  secret access revoke 0F0E7C0A-5D1B-4F57-A3A0-6E2B7C1D9A44
  No credential   codex   old/token    ~/Projects/app
                  secret access revoke 92C1B7D4-0A3E-4B0F-8E55-3D7F6A2B1C08
  Never expires   codex   app/dev/key  ~/Projects/old
                  secret access revoke 7B6C2C0E-33A1-4E0B-9B0E-0C1B0A3F9E11

Expiry dates
  Expired         github/password      2026-12-20
  Soon            app/dev/key          2027-01-04, in 12 days
  No credential   old/token            2027-05-01
                  secret edit old/token --expires none

Not used for 90 days
  old/api-token   last used 2026-08-14
  old/other       no use recorded since 2026-09-01
```

- It needs no Touch ID, shows no value, and changes nothing. It is not logged, like `list`.
- Empty sections are left out. If there is nothing to show, it prints `Nothing needs attention`.
- **Agent access** covers grants in both places: expired ones, ones without an end, which only v0.4.0 could make, and ones whose project folder or credential no longer exists. Other active access is not listed. `secret access list` shows all of it. The command to remove each one is printed, never run.
- **Soon** means within 30 days.
- **No credential** is shown only if both places could be read, and never for a damaged entry with that name.
- `--json` prints the same facts, with complete dates and IDs, and a list of the parts that could not be read.
- Names and folders are printed so that they cannot control the terminal, as in the history.

### Last use

A use is a history line for that name which shows that the value, or a code made from it, was released or may have been sent:

| Action | Results that count |
|---|---|
| `get`, `copy`, `show`, `otp`, `otp-copy` | `success` |
| `run` | `injected` |
| `run/PROGRAM` | `success` |
| `broker` | `success`, `failed` |
| `mcp/AGENT/FOLDER/approved`, `/reused` | Every result except `attempt` |
| `mcp/AGENT/FOLDER/check`, `/fetch`, `/otp`, `/act/ACTION` | `success`, `rejected`, `unknown` |

Requests that failed count where they may have reached the provider: a wrong "not used" can lead someone to delete a credential that works. Moves, backups, changes, giving access, and lines from `--native` are not uses. Actions are compared part by part, because the user can name an action `check`.

Uses from both logs count, so uses before a move are kept. An entry that is in both places after an unfinished move uses the later dates.

The history has gaps. It uses names, the service keeps a limited amount, and the user's own log can be edited. The review therefore works out the **start of what is known**: the latest of these three.

- The credential's last change. This includes a new description or username, so such an edit keeps a credential off the list for 90 days.
- The oldest line in the history for the place where it is stored. Lines from v0.2.0, which have no result, are ignored.
- The last successful `delete`, `rename` or `rename-to` line for that name. Uses before it belonged to another credential and are ignored.

- With a recorded use, it says `last used DATE`.
- Without one, it says `no use recorded since DATE`, with the start of what is known. It never says `never used`.
- A credential is listed only if its last use, its last change and the start of what is known are all more than 90 days ago. A new or recently renamed credential is not listed.
- If the history for a place starts less than 90 days ago, nothing there can be listed yet. The review then says `Last use is known only since DATE`. Without any history, it says that last use is unknown there.
- Times are saved in UTC and shown as local dates.

`secret info NAME` shows the same line for one credential, whatever its age.

### When something cannot be read

Each part is read on its own, because today's readers for history and grants either hide a failure or stop at the first damaged file. Good grants are shown next to a damaged one. The review shows what it can, says plainly which part is missing, and ends with status 1. This covers a service that does not answer, damaged entries or grants, a damaged expiry file and an unreadable history. A complete review ends with status 0, whether or not it found something. An incomplete one never prints `Nothing needs attention`.

## Agent access after a delete or rename

This is a gap in v0.7.0. Deleting or renaming an isolated credential ends the agent access to it. For a credential in the login Keychain, the access stays, does nothing, and works again if a new credential gets the old name. Using it still needs the usual approvals, but the user never chose it for the new credential.

`delete` and `rename` will end access for both places. As for isolated credentials, the access is removed first, and the command says so. `--native` is not affected.

## What this protects

| Situation | Result |
|---|---|
| A tool started with `secret run --clean-env` sends its environment to its maker | Only the named credentials and the basics are in it |
| The same tool looks for other tokens in its environment | It finds none, unless the user kept one |
| Agent access is expired, endless, or for a folder or credential that is gone | The review shows it, with the command to remove it |
| A Keychain credential is deleted and its name is used again | Old agent access does not apply to the new one |
| A token is about to expire | The review shows it, if the user saved the date |

Still possible, and listed in the README:

- The command can read the user's files, such as saved cloud logins, and can start a shell that sets variables again.
- It can also read the environment of many other programs of the same user, including the terminal session it came from. This was confirmed on macOS 27 with a made-up value.
- `PATH` is passed on as it is. A clean run does not check which program it finds.
- The review depends on the user's own log and dates, which other programs can change. It is a reminder, not proof that a credential was not used.

## Updating and going back

The service gains no new request, and no stored credential, grant or backup changes. Updating still needs `secret service update`, because the service accepts only the version the user approved.

v0.7.0 ignores the expiry file and refuses the new options. Renaming or deleting there leaves the old date behind, which the review shows after updating again. Backups work in both directions. The README gives the commands to take the file to a new Mac, including the permissions it needs, because a normal copy is often refused.

## Tests

- A command started in a session with made-up tokens, `SSH_AUTH_SOCK`, repeated and malformed variables prints exactly the expected environment: with a profile, with `--env`, with `--keep`, and for isolated and login entries. Without `--clean-env`, everything arrives as today.
- Every refused combination of options, before any prompt.
- Dates: real and invalid ones, leap days, the last second of the day and the first of the next, and a changed time zone.
- The file: missing, damaged, newer version, wrong owner or permissions, a link, too large, and a crash before the replacement.
- Two commands that change dates at the same time, with and without the service.
- Agent access after deleting and renaming in both places, and a new credential under the old name.
- Each command in the table above, for both places, including a taken name, an unfinished move, a cancelled approval and a failed second step.
- Last use: one list of known actions, which both logs must use for writing and in which each action says whether it is a use. A new action then cannot be added without deciding. Also a reused name, an action named `check`, and old, damaged and empty histories, and the 90-day limit on both sides.
- The review with each part unreadable in turn. No made-up value appears in any output, and nothing on disk changes.
- Tab completion for the new options. The integration tests and the installed-service check in CI.
- One live check by the user with made-up entries: a clean run, an expiry date, a rename, the review and a delete.

## Delivery

One pull request each, each leaving `main` working:

1. `secret run --clean-env` and `--keep`.
2. Ending agent access on `delete` and `rename` in the login Keychain. Expiry dates: the file, `edit --expires`, `info`, and the commands that keep it in step.
3. Last use and `secret review`.
4. Documentation, the live check and the v0.8.0 release.

## Left to the builder

File layout and exact wording of messages, which must stay plain.
