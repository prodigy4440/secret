# Clean runs and credential review (v0.8.1)

Status: rewritten on 2026-12-24 for the vault, waiting for the user's approval. Baseline: v0.8.0 (`ff4fbfe`). It replaces a draft from before the vault, which kept expiry dates in a file of their own.

## Intent

`secret run` gives a command the credentials the user names, but also everything else in the terminal session. Other tokens, or access to SSH keys, can go along unnoticed. A **clean run** passes on only what was asked for and a few basics.

Over time, credentials and agent access also pile up. A **review** shows in one place what has expired, what expires soon, and what has not been used for a long time. The user then decides what to renew or remove.

## Goals

- For one run, a command gets only the named credentials and a short, documented list of basic variables.
- One command shows expired access, expiry dates and long unused credentials. It changes nothing and releases no value.
- It never claims more about last use than the vault has recorded.

## Non-goals

- A sandbox. A clean run limits the environment, not files, the network or other programs.
- Making clean runs the default, or a setting for them in `.secret.toml`.
- Blocking an expired credential, deleting anything automatically, or sending notifications.
- Calling a credential old because of its age. Only dates that the user saved count.
- The review for agents through MCP, and for `--native` entries.

## Decided with the user

- **Everything is in the vault.** There is no separate file for expiry dates.
- Credentials in the login Keychain get no expiry dates and no last use. The review says how many there are and points to `secret vault import`.

## What v0.8.0 already has

| Needed | In v0.8.0 |
|---|---|
| Expiry dates | `secret edit NAME --expires DATE`, kept through a rename, and in backups |
| Last use | Recorded by the service at each use, and shown by `secret info` |
| Agent access ends on delete and rename | Done, for both places |
| Reminder about the date after `rotate` | Done |

The service already sends all of this with the list of credentials, and the list of agent access. **v0.8.1 therefore needs no new request, no new stored data and no change to the vault's format.**

## Approaches for the review

| | `secret` works it out from the two lists (chosen) | The service works it out | More columns in `secret list` |
|---|---|---|---|
| Change to the protected part | None | A new request | None |
| Agent access in both places | Yes | Only the vault's | No |
| Easy to act on | Yes, each line has its command | Yes | No, the user must search |

For clean runs, a fixed list without `--keep` would break programs that need one more variable. A list of variables to remove would miss every token it does not know about.

## Clean runs

```sh
secret run --clean-env --env API_KEY=app/dev/key -- ./my-app
secret run --clean-env --keep SSH_AUTH_SOCK dev -- ./deploy
```

`--clean-env` comes first, then any number of `--keep NAME`, then a profile or `--env` as today. Everything after `--` belongs to the command. Without `--clean-env`, nothing changes.

The command gets exactly:

1. These variables, if they are set: `HOME`, `USER`, `LOGNAME`, `SHELL`, `PATH`, `TMPDIR`, `TERM`, `TZ`, `LANG`, `LC_ALL`, `LC_COLLATE`, `LC_CTYPE`, `LC_MESSAGES`, `LC_MONETARY`, `LC_NUMERIC` and `LC_TIME`.
2. Each variable named with `--keep`, with its value from the terminal.
3. The credentials, under the names the user gave them. A credential wins over a basic variable of the same name.

- The new environment is built from this list, not by removing variables from the old one. An unusual or repeated entry cannot slip through.
- `--keep` is refused without `--clean-env`, with a repeated or invalid name, with a name that is also a credential, and with a variable that is not set. All this is checked before any approval.
- `SSH_AUTH_SOCK` is not a basic variable, because it lets a program use the SSH keys that are unlocked. The README shows how to keep it.
- Modes, allowed programs, prompts and history work as in any other run.

## Review

```
$ secret review
Agent access
  Expired         claude  app/dev/key  ~/Projects/app  since 2026-12-01
                  secret access revoke 1544995E-EC78-4EE5-8E7C-05DDF49CB1AC
  No folder       claude  app/dev/key  ~/Projects/gone
                  secret access revoke 0F0E7C0A-5D1B-4F57-A3A0-6E2B7C1D9A44

Expiry dates
  Expired         github/password      2026-12-20
  Soon            app/dev/key          2027-01-04, in 11 days

Not used for 90 days
  old/api-token   last used 2026-08-14
  old/other       no use recorded since 2026-09-01

3 credentials are in the login Keychain, which records no dates or use.
To move them, run secret vault import
```

- It asks for no approval, shows no value and changes nothing. Any program running as the user can see the same facts today with `list`, `info` and `access list`.
- Empty sections are left out. If there is nothing to show, it prints `Nothing needs attention`.
- **Agent access** covers both places: expired, without an end (only v0.4.0 could make those), or for a folder or credential that no longer exists. Other access is not listed. `secret` prints the command to remove each one and never runs it.
- **Expiry dates**: the saved date is the last day the credential works. It has expired from the next day, in the Mac's time zone. "Soon" means within 30 days.
- **Decoys** appear like any other credential. Nothing here may tell a program which ones they are.
- Names and folders are printed so that they cannot control the terminal, and are quoted inside commands to copy.
- `--json` prints the same facts with complete dates and IDs, and the parts that could not be read.

### Last use

A credential is listed when its last use, its last change and the day it came into the vault are **all** more than 90 days ago. A new or changed credential is therefore not listed.

- With a recorded use, it says `last used DATE`. Without one, it says `no use recorded since DATE`, never `never used`.
- Recording starts when a credential enters the vault, so **nobody sees anything here in the first 90 days after moving to v0.8.0**. Until then, the review says `Last use is known only since DATE`, so that an empty list is not misunderstood.
- A restored backup starts again, because backups do not hold last use.

### When something cannot be read

Each part is read on its own. The review shows what it can, says plainly what is missing, and ends with status 1. This covers a service that does not answer, damaged credentials or settings, and damaged agent access. It then never prints `Nothing needs attention`, and calls no credential missing unless both places could be read. A complete review ends with status 0, whether or not it found something.

Without the service, it covers agent access for the login Keychain and says that the rest needs the vault.

## What this protects

| Situation | Result |
|---|---|
| A tool started with `--clean-env` sends its environment to its maker | Only the named credentials and the basics are in it |
| Agent access is expired, endless, or for something that is gone | The review shows it, with the command to remove it |
| A token is about to expire | The review shows it, if the user saved the date |

Still possible, and listed in the README:

- The command can read the user's files, such as saved cloud logins, and can start a shell that sets variables again.
- It can also read the environment of many other programs of the same user, including the terminal it came from. This was confirmed on macOS 27 with a made-up value.
- `PATH` is passed on as it is. A clean run does not check which program it finds.

## Updating and going back

`./install.sh` updates the service as in v0.8.0. Nothing stored changes, so `./install.sh` from the v0.8.0 release also goes back to v0.8.0 without losing anything. `secret service downgrade` still returns to v0.7.0, and its saved copy stays.

## Tests

- A command started with made-up tokens, `SSH_AUTH_SOCK`, and repeated and malformed variables prints exactly the expected environment: with a profile, `--env` and `--keep`, and for both places. Without `--clean-env`, everything arrives as today.
- Every refused combination of options, before any prompt.
- Dates on both sides of each limit: the last day and the next, 30 days, 90 days, a leap day and another time zone.
- Each kind of agent access, in both places.
- Each part unreadable in turn, and no service. No made-up value in any output, and nothing on disk changes.
- A decoy and a normal credential with the same details give the same lines.
- Tab completion and help. On GitHub's Macs: updating from v0.8.0 and going back to it.
- One live check by the user with made-up credentials: a clean run, an expiry date and the review.

## Delivery

One pull request each, tests first, each leaving `main` working:

1. `secret run --clean-env` and `--keep`.
2. `secret review`.
3. Documentation, the live check and the v0.8.1 release.

## Left to the builder

File layout and the exact wording of messages, which must stay plain.
