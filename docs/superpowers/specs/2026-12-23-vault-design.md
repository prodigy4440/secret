# One vault for every credential (v0.8.0)

Status: approved by the user on 2026-12-23. Baseline: v0.7.0 (`e5c46d2`).

## Intent

Today credentials live in two places. The login Keychain is convenient, but other programs running as the user can reach it. The isolated service from v0.6.0 is strong, but asks for Touch ID every time and needs a Mac with Touch ID.

v0.8.0 turns the service's storage into **one vault for everything**: passwords, logins, codes, agent access, history, last use and expiry dates. The user chooses how each credential is opened, so that the strong place is also comfortable enough to be the normal one. The format and rules are shared, so that Linux and Windows can follow.

## Goals

- One encrypted, documented vault that can hold every kind of data `secret` has or plans.
- The user chooses, for each credential and as a default, whether to approve every time, once per terminal session, or not at all.
- A passphrase works where there is no Touch ID, or no security chip.
- A stolen disk or a copied vault reveals no value, name, address or history, once the data from v0.7.0 is gone.
- Moving in, updating, a failed update and going back never lose a credential.
- The vault's shared part builds and passes its tests on macOS, Linux and Windows.

## Non-goals

- A usable `secret` on Linux or Windows. That is v0.8.2 and v0.8.3.
- `secret run --clean-env` and `secret review`. They are v0.8.1, and use what this vault records.
- SSH keys, certificates and website filling. The format leaves room for them.
- Sync between computers, sharing with other people, and a graphical app.
- Touch ID and a passphrase together for one credential. It can follow later.

## Anti-goals

- Claiming that the vault cannot be broken. The [limits](#what-this-protects) go in the README.
- A mode that looks safer than it is. `open` says plainly what it gives up.
- Making the strongest setup weaker for people who do not want the new options.

## Decided with the user

- One vault, locked by each computer's security chip.
- Three ways to open a credential, with a default the user picks.
- The passphrase option is part of this release.
- Agent access, history, last use and expiry dates are designed in from the start, not added beside the vault.
- Linux and Windows follow one at a time after v0.8.1.
- Only a Mac with Touch ID is available for live checks. Support for Macs with a chip but no Touch ID, and for Macs without a chip, is released **marked as not tested on real hardware**.

## Approaches

| | One vault, locked by the chip (chosen) | One vault, locked by a passphrase | Each system's own password store |
|---|---|---|---|
| Other programs of the same user | Must ask the service | Can guess, or wait until it is unlocked | Can often read it |
| Copied files | Useless without this computer | Can be guessed on another computer | Depends on the system |
| New computer | Backup and restore | Copy the file | Backup and restore |
| Work for each system | Most | Least | Medium |

The passphrase vault remains as the fallback for computers without a chip.

## What stays from v0.6.0 and v0.7.0

The separate `_secret` account, the approved code hash, the signed one-time approvals, the pause after refused prompts, broker-only entries, grants and their limits, unresolved changes, logins and codes. This design changes the storage below them and adds ways to approve above them. Where it says nothing, the earlier designs still apply.

## Opening a credential

### Modes

| Mode | What happens | Good for |
|---|---|---|
| `ask` | An approval every time | Production, codes, anything valuable |
| `session` | One approval, then no question for that credential in the same terminal session until the time is up | Everyday development |
| `open` | No approval | Scripts that run while the user is away |

```sh
secret vault default session --minutes 15
secret edit app/dev/key --mode ask
secret edit app/dev/key --mode session --minutes 60
secret edit app/ci/token --mode open
secret lock                                  # Ends every session now
```

- Setup asks for the default and suggests `session` with 15 minutes. Sessions last from 5 minutes to 8 hours.
- The default is used when a credential is added or moved in. It is then saved with the credential, so changing the default later does not change existing ones.
- Names with a `prod` or `production` part, and codes, are always `ask`. A broker-only entry can use any mode for `secret broker`.
- Loosening needs an approval that names the old and new mode: from `ask` to `session`, from either to `open`, or a longer time. So does loosening the default, and renaming a production entry to a name that is not. Tightening needs none. [Records](#records) says how both are protected.
- Modes decide about `get`, `copy`, `run`, `pick`, and `broker`. Changing, deleting, exporting and moving always need an approval.
- **Agents are separate.** MCP requests keep their own grants and minutes, whatever the mode. An open credential is not open to MCP.
- The prompt that opens a session says so in the text the user approves: `… and allow any use in this terminal for 15 minutes`. An approval for `ask` never opens one.
- A `run` with several credentials shows one prompt, naming only those that need an approval.
- `list` and `info` show the mode. Entries that were isolated in v0.7.0 stay `ask`.

### What a session covers

A session belongs to one credential, one terminal session and one user. The service, not the caller, reads the terminal session from the operating system: the session leader of the calling process (`getsid`), and the moment that leader started and its terminal (`sysctl`). It reads them again at every use, because process numbers are reused.

A session ends when the time is up, the terminal closes, the screen locks, the Mac sleeps, the user switches, the service restarts, `secret lock` runs, or the credential or its mode changes. Time is counted by the service. Nothing about sessions is written to disk.

A process without a terminal gets no session, and is asked every time. Agents often start commands this way, but not always.

**A session is a convenience, not a wall.** While it is open, these can use the credential without a prompt:

- Any program in that terminal, including an agent and jobs started earlier in the background.
- A program elsewhere that can type into that terminal. `tmux` and `screen` allow this to every program of the same user. Terminal apps allow it to programs with macOS's Automation permission.

- A program left over from a closed terminal, if the terminal's first program ignores the closing. Usually that is a shell, which ends. macOS shows the difference only to the user's own programs, not to the service.

Setup and the README say so, and advise `ask` for anything valuable.

If the service cannot tell whether the screen is locked, it treats every `session` as `ask`.

### Open credentials

Setting `open` shows what it means and asks the user to type `open`, besides the approval: any program running as the user can get this credential by starting `secret`.

- It is still encrypted on disk, kept out of the Keychain, and recorded in the history.
- Uses are counted. `secret` mentions them in the terminal in one line, such as `3 uses of open credentials. See secret notices`. Showing it clears nothing, because another program could start `secret` just to use up the notice. `secret notices --clear` needs an approval. Program names in notices come from the caller and can be false.
- On a Mac without a security chip, the vault must first be unlocked once after each restart. If there are open credentials, the key then stays in memory until the next restart or `secret lock`, even while the screen is locked. Choosing `open` there says so.

### Allowed programs

```sh
secret edit app/dev/key --program /opt/homebrew/bin/terraform
secret edit app/dev/key --program any
```

An entry with allowed programs can be used only by `run` with one of them, or by `broker` and grants. `get`, `copy` and `pick` refuse. Setting the first program tightens the entry. Adding more, or `any`, needs an approval.

`secret` checks the program's code signature just before starting it. A program without an identity from Apple or its developer is matched by its exact code hash, so it must be allowed again after an update. Unsigned programs and scripts cannot be allowed. Allowing an interpreter such as `python`, `node` or `sh` allows every script it can run, and the command says so.

**This prevents mistakes and simple misuse, not a determined program.** Another program of the same user can read the environment of the allowed one while it runs, or replace the file at the right moment. Only a broker-only entry keeps the value away from every program.

## Ways to approve

| Computer | Touch ID | Passphrase |
|---|---|---|
| Mac with Touch ID | Default | Optional, as a second way |
| Mac with a security chip, without Touch ID | Not available | Yes |
| Mac without a security chip | Not available | Yes, and it also locks the vault |

System Integrity Protection is still required everywhere. Today's installer refuses a Mac without Touch ID, so its checks change to match this table. Released builds have never contained keys outside the chip. That changes for Macs without one, and only there: the installer refuses such a key on a Mac that has a chip.

- Setup asks which to use. With both, either one is enough, so the vault is only as strong as the weaker one. Setup says that.
- Adding, changing or removing a way to approve needs the administrator password and `secret service enroll`, as for a new fingerprint today. A program that only has the user's account can therefore not add its own passphrase.
- The user's half of `enroll` unlocks the vault and sends the new way to approve. The service saves it only after the administrator's half confirms it on its own checked connection. Today the administrator's half writes the keys itself, which cannot work here, because it cannot open the index key.
- On a Mac with a chip, the administrator password can also replace a forgotten passphrase, as it can already replace a Touch ID key. Without a chip nothing can, because the passphrase locks the vault itself. Only a backup helps then, and setup says so.
- **Passphrases are weaker than Touch ID against programs on the same Mac.** A program can show a false window and learn a passphrase, but cannot copy a fingerprint. This goes in the README.

### Entering it

The passphrase is typed only into a window that the approved `secret` opens, never in the terminal, where another program could start `secret` and type for the user. The window uses macOS's protected keyboard input and shows the service's exact prompt text. It refuses typing and text set by other programs, as far as macOS reports that.

Without a graphical session, such as over SSH, a passphrase cannot be used, just like Touch ID. `open` entries should work there, but the chip has not been tested over SSH.

### Checking it

- 12 characters or more, as for backups. Setup offers to generate one.
- It goes through Argon2id with at least 64 MiB of memory and 3 passes, raised at setup until it takes about half a second. The settings are stored with the vault, and cannot be lowered below the minimum. Settings read from a backup file also have a maximum, so a false file cannot use up the memory.
- The verified client sends it to the service over the checked connection. The service checks it, uses it and clears it. This work runs outside the service's main lock, one at a time for each user, so guesses do not block anyone else. On a Mac with a chip, the stored check value is encrypted with the index key, so a copied vault does not help to guess the passphrase. It is never stored, logged or passed to another program.
- After 3 wrong tries, each further one waits longer, up to 15 minutes. The count is on disk and ends only with a right passphrase. After a restart, the full wait starts again.
- A right passphrase approves exactly one request, as a fingerprint does.

Argon2id is not part of Apple's frameworks. The design adds the authors' reference C code, copied into the repository at a fixed version with its license and checked against the published test values. macOS gets no other outside code. scrypt from Apple's Swift Crypto was the alternative, but on macOS it would add a whole second cryptography library.

## The vault

### Files

```
/private/var/db/local.secret/users/UID/vault/
  key, key.copy       the encrypted index key, with the public half and chip handle that open it
  lock, lock.copy     only without a chip: the unlocking key, encrypted with the passphrase
  settings            ways to approve, passphrase settings, default mode
  records/ID          one file for each credential, grant or unresolved change
  notes/ID            a credential's expiry date, last use, notices and a copy of its name
  history/NUMBER      history, in parts of separately encrypted lines
  damaged/OLDNAME     damaged files from v0.7.0, unchanged
```

An `ID` is random. Today the file name is a hash of the credential's name, so anyone with a copy of the disk could test guesses.

- The old file names also kept names unique and told which entry was damaged. Now the service checks names under its lock. If two records still have one name, it refuses both and says so. If a record is damaged, the note tells its name, and no other entry can take that name.
- `key` is never rewritten when settings, passphrase or fingerprints change. Losing it would lose the vault, so it holds everything needed to open it, in two copies. They are checked at the first unlock after each start.
- A new passphrase replaces `lock` and `lock.copy` one after the other. Each has a number, so the next start finishes an interrupted change.
- Damaged `settings` lose no credential on a Mac with a chip. `secret service enroll` makes them again.
- One file for each record keeps today's safe writing: write a new file, then replace the old one. A database would be one large file that a single fault can damage, and would add code to audit without protecting more.

### Keys

| Key | Protects | Opened by |
|---|---|---|
| Entry key, one for each value | The value | The chip, for that entry only, after an approval, an open session or `open` |
| Index key, one for each user | Names, descriptions, usernames, rules, modes, grants, notes and history | The chip, once after the service starts |
| Signing key | Nothing. It signs approvals | A fingerprint |

- The entry key works as in v0.6.0. It uses AES-256-GCM and a new P-256 key for each value.
- The index key is random. The service makes it and encrypts it for the user's saved public key, which needs nobody to be present. It uses its own label, so it cannot be mistaken for an entry's key. When a verified client first connects after the service has started, it performs that one step without a prompt, as it already does for an entry. The service then keeps the index key in memory only.
- **On a Mac without a chip**, the private half that opens both kinds of key is itself encrypted with the passphrase. After each restart, every command that needs the vault, even `list`, first asks for it. `secret lock` and the automatic lock also forget it there.
- On a Mac with a chip, a copied vault cannot be opened elsewhere, even with the passphrase. Without a chip, whoever copies it can try to guess the passphrase, which is why the guesses are slow.

### Records

Every file starts with one readable line, followed by AES-256-GCM data that also covers this line:

```json
{"format":"secret-vault","id":"…","minimum":1,"type":"credential","version":1}
```

`type` is `credential`, `grant`, `unresolved`, `note` or `history`. The encrypted part of a credential holds the entry as today, with its own encrypted value inside, plus the new details:

| Field | Meaning |
|---|---|
| `kind` | `password`, `broker`, `code`, `decoy`. Reserved: `ssh-key`, `certificate`, `recovery-codes` |
| `mode`, `minutes` | How it is opened |
| `programs` | Allowed programs |
| `sites` | Reserved for v0.10.0. Not set or shown now |

- `mode`, `minutes` and `programs` are stored twice: with the value, where a change needs the value to be opened and therefore an approval, and in the note. **The stricter one applies.** Tightening writes only the note. Loosening needs an approval and writes both. The other details are stored only with the value.
  - Stricter means: `ask` before `session` before `open`, the smaller number of minutes, and only the programs in both lists. A missing mode inside means `ask`. A missing list of programs means no limit.
  - Every credential has a note. If it is missing, damaged or too new, the entry is `ask`, and the prompt says that its limits are unknown. Only an approved change writes a new one. A crash while adding an entry is therefore safe too.
  - The note also has a copy of the name. If the two differ after an interrupted rename, the readable record is right.
- The encrypted entry inside a record keeps v0.7.0's shape and `version` 1 throughout v0.8.x, with the new details as extra fields. v0.7.0 can then still read it, which going back depends on.
- **No silent loss.** v0.6.0 drops usernames it does not know. From now on, a version that finds an unknown field, kind or a higher `minimum` lists the credential as `needs a newer version`, and refuses to use, change or export it. `secret backup` then stops and names it, as for a damaged entry today. It never writes a record it does not fully understand.
- Copying one record over another is noticed, because the line with the ID is part of what is authenticated.

`docs/vault-format.md` describes every byte, with made-up test vectors that all three systems must pass.

### Expiry dates and last use

They are in the credential's note, which the service encrypts with the index key. It is separate from the credential, so a new date or a use never rewrites the value.

- `secret edit NAME --expires 2027-03-01` or `none`. The date is the last day it works. It needs no approval, because it never blocks or allows anything. An expired credential keeps working.
- The service writes last use when it releases a value or code, or sends a request, including one with an unclear or failed answer. It stores the time and the kind of use, not the program's arguments.
- A note belongs to the credential's ID. Renaming keeps it, deleting removes it, and a new credential under an old name starts empty. After `rotate`, last use stays and the command reminds the user to check the expiry date.
- Last use starts when a credential enters the vault. `info` says `no use recorded since DATE`, never `never used`.
- If a note cannot be written after a use, the use still counts as done and a warning is printed. If the history cannot be written, the use is refused, as today.

### History and agent access

- History is encrypted, and written before and after each use as today. It records session use and open use as such: `run/make session`. Every line carries a number and a check over the line before it, so a missing or changed line is noticed and shown. The latest number is also kept outside the history, so a cut-off end is noticed too. The limit stays about 8 MB for each user. `secret history` looks the same.
- Every grant is in the vault and belongs to a credential's ID. Deleting or renaming a credential ends its grants. In v0.7.0, that is missing for credentials in the login Keychain: the access stays, and works again when the name is reused.
- The service's own history from v0.7.0 is imported, because other programs could not change it. The history file and grants in the user's folder are not. That file contains names in readable form, so setup offers to delete it after the move. Until then it is shown marked `(before the vault)`.
- Names of vault credentials, or hashes of them, are no longer written to any file in the user's folder. Today `move`, `restore` and `backup` write names, and unfinished moves write hashes that can be guessed. Unfinished moves are kept in the vault instead.

### Decoys

```sh
secret decoy add aws/prod/root-key
secret decoy list                            # Needs an approval
```

A decoy is a made-up credential that no real program needs. `secret` generates a value of a usual shape. When anything asks for it:

1. The service saves an alert before it answers, so stopping `secret` early does not hide it.
2. If its mode asks for an approval, the prompt tells the user: `This is a decoy. A program is looking for credentials`. Cancelling and approving are both safe, because the value is made up.
3. An `open` decoy returns its value without a prompt.

In `list` and `info`, a decoy looks like any other credential of its name and mode, so a production name is `ask`. Adding and using one appears in the history and in `info` exactly like a normal credential, because a missing line would give it away. Only the alert and `secret decoy list` say what it is. A program that opens its own terminal can see the alert after it has touched a decoy, but not before.

Alerts are shown at every `secret` command in a terminal and in the next approval prompt until the user clears them, which needs an approval. They say when, how and which program name was given. A macOS notification is added if step 1 shows that it works, but it is not promised, because the calling program could stop it. Alerts are limited to one line for each decoy with a count.

MCP never shows decoys, because agents see only what they were allowed. Decoys do not stop an attack. They tell the user about it.

## Locking and clearing

`secret lock` ends every session and MCP approval, and needs no approval. The same happens when the screen locks, the Mac sleeps or the user switches. While there is any session, MCP approval or unlocked key without a chip, the service checks for this every 2 seconds, and again before each use. Open credentials keep working, as described above.

It does not cover a screen saver before the Mac really locks, a Mac that stays awake with its lid closed, or values that were already given out.

**A program can keep a Mac awake**, as `caffeinate` and some agent apps do, usually while it is plugged in. Choosing Sleep then only turns the screen off. Sessions end there only if the screen also locks, so the documentation recommends that macOS asks for the password immediately after the screen turns off. Step 8 tests whether the service can also notice that the screen is off, and ends sessions then if it can.

Values and keys are kept in memory only as long as a request needs them, and are overwritten where Swift allows it. Crash reports with memory contents are turned off for the service and the client. Swift can leave copies that cannot be cleared, so the README does not promise a clean memory.

## Moving in

### From the service in v0.7.0

`secret service update` changes the format without an approval and without opening a value:

1. The new service makes an index key for each user of the Mac, using their saved public keys. It wraps each old entry, unchanged, into a new record in `vault.new/`, beside the old folders. A leftover `vault.new/` is deleted first. Entries have no saved mode yet, which means `ask`. Damaged files go to `damaged/`.
2. It reads everything again and compares: names, details, encrypted values, grants, unresolved changes and history.
3. The administrator's half of the update counts one for each user's key, plus each undamaged file of type `credential`, by their readable first line. This is the same number that v0.7.0 reports. Once `vault/` is the real one, it adds what v0.7.0 would still find in the older files, and one more for each such user. Without that, v0.7.0's own update could accept files that are out of date. Today it counts entries it can open, which would refuse every later update.
4. The user's half opens the index key with the chip, and the service confirms that every record opens. Only then does the administrator's half keep the new version. `install` already works in these two halves, and `update` gets the same.
5. The update is finished at one moment: when the saved old program is removed, as today. The service then renames `vault.new/` to `vault/`, also at its next start after a crash. Until that moment it refuses every change and says that the update is unfinished, so nothing new can be lost.
6. If anything fails, the old program returns, `vault.new/` is deleted, and v0.7.0 continues with its unchanged folders.

**A live vault is never converted again.** Only a user without `vault/` is converted, and a failed update removes only what it made itself. Updates within v0.8.x leave `vault/` where it is.

Other users of the Mac are not there to do step 4. Their old folders stay until their own first successful unlock, however long that takes. If that unlock fails, the service refuses changes for them and keeps the old folders.

`uninstall` must count the new records before it deletes anything. Today it looks only in the old folder.

### From the login Keychain

```sh
secret vault import                          # Preview: names and the mode each would get
secret vault import --apply
```

- It first asks whether there is a backup, and offers to make one.
- Entries with Touch ID protection and production entries become `ask`. Broker-only entries stay so. The others get the user's default.
- One approval from the service covers up to 64 entries, and the prompt gives their number. Today `move` uses Touch ID directly, which would fail on a Mac that has only a passphrase. macOS itself may also ask about each Keychain item, especially after an update. Each entry is copied, opened again and compared before the original is deleted, with the existing steps of `secret move`. It can be interrupted and run again.
- Agent access ends, as with `move` today. The command prints how to allow each one again.
- Entries that cannot move, such as names over 80 characters, are listed with the reason and stay where they are.

Setup offers this step. Nothing moves without the user's answer.

### What happens to the Keychain

The vault becomes the normal place. Without the service, `secret` keeps working with the Keychain as today, and `doctor` and setup recommend the vault. Modes, expiry dates, last use, allowed programs and decoys need the vault. `--keychain` keeps working. Whether to remove Keychain storage is decided before v1.0.0.

### Going back

`secret service downgrade` prepares the return to v0.7.0, and no value is opened for it:

1. The service writes the encrypted entry inside each current record into new folders in v0.7.0's form, with the current keys. New and changed credentials are therefore included. This was tried with v0.7.0's real storage code and a software key: it stored, counted and opened such an entry.
2. It adds the current warnings about changes that may already have happened, and no grants, so that access revoked since the update cannot return.
3. It first lists what changes: every credential asks each time, allowed programs no longer apply, and expiry dates and last use are not included. Decoys and damaged credentials, and those that need a newer version, are left out and listed.
4. The service then reports only what these folders hold, because v0.7.0's own update compares the numbers. Until the end, it refuses every change.
5. The user runs `service update` from v0.7.0.

It works only on a Mac with Touch ID set up for the vault, because v0.7.0 knows no passphrase. Others are told so. It needs the administrator password, because it ends all agent access and affects every user of the Mac. The service cannot open the vault of someone who is not there. It therefore stops and names them, until each has signed in and prepared their own part.

`secret service downgrade --cancel` returns to normal, as long as v0.7.0 has not taken over. After it has, `vault/` has been set aside. A later update converts v0.7.0's folders again, because they can hold newer values, and lists anything found only in the vault that was set aside.

The original v0.7.0 folders stay for 14 days after the update, or until `secret vault forget-old`, as a second safety net. Deleting or changing a credential deletes its old copy at once, found by the name it had at the update. The health output and `approved.json` keep v0.7.0's form, because its update reads both.

The release notes say to make a backup with v0.7.0 before updating, because v0.7.0 cannot read newer backups.

## Backup and restore

- Version 4 adds modes, allowed programs, expiry dates and decoys, and uses Argon2id. v0.8.0 always writes it, and reads versions 1 to 4. v0.7.0 refuses version 4 with `Not a supported secret backup`, which the release notes explain.
- `restore` puts everything in the vault. Without the service, it uses the Keychain and lists what it leaves out, as today. Entries from older files get `ask` if they were protected, isolated or production, and otherwise the user's default. A file can never restore a credential as `open` without showing it in the preview and asking.
- Grants, sessions, history and last use are not included, as today.
- **A backup stays the only way to a new computer.** A chip's key cannot be copied. The passphrase of a backup and of the vault should differ. The questions say so, but nothing compares them, because that would let a program test guesses.

## Shared code and other systems

The package gets three parts:

| Part | Holds | Builds on |
|---|---|---|
| `VaultCore` | Format, encryption, modes, sessions, grants, history, codes, backup, checks of names and requests | macOS, Linux, Windows |
| `VaultMac` | Service, installer, caller check, chip, Touch ID, passphrase window, screen lock, program check | macOS |
| `secret` | Commands and MCP server | macOS for now |

`VaultCore` reaches the system only through a small set of interfaces: the chip, asking the user, who is calling, the terminal session, whether the screen is locked, files, clocks and random numbers. It contains no macOS import.

On macOS it uses CryptoKit. Elsewhere it uses Apple's Swift Crypto, which has the same interface and also provides the older passphrase protection of backup versions 1 to 3. The package lists it only when building for Linux or Windows, so macOS builds never download it.

This is more than moving files. Storage, backup, service and grant code uses macOS functions for files, clocks, user IDs and process checks, and basic types share files with Touch ID and Keychain code. The test build also compiles all files as one part. Each is separated first, without changing behaviour. CI builds `VaultCore` and runs its tests on Linux and Windows for every pull request.

Known differences, to be designed in v0.8.2 and v0.8.3:

- **Recognising the real `secret`.** macOS enforces a code hash on a running program. Linux has no general equivalent, and kernel developers warn against trusting a process's program path. Protection from programs of the same user may be weaker there, and the README will say so.
- **The chip.** A TPM 2.0 can hold the keys, but not every computer has one or lets a normal service use it.
- **Asking the user.** Windows Hello may play the part of Touch ID. On Linux, a passphrase is the likely normal case.

A system is released only when it has its own attack checks and an honest list of what it does not stop.

## Safer releases

The release workflow adds GitHub's build attestations, which show the repository, commit and workflow that built each file. The README gives the command to check them before installing. An outside security review stays a condition for v1.0.0.

## What this protects

| Attack | Result |
|---|---|
| Copy the vault or the disk of a Mac with a chip | No value, name or history can be read, once v0.7.0's folders and the old history file are gone |
| Copy the vault of a Mac without a chip | Only as strong as the passphrase |
| Steal the whole Mac | Depends on FileVault and the login password |
| A program of the same user opens the vault's files, or uses a changed `secret` | Blocked, as in v0.6.0 |
| It runs `secret list`, `info` or `history` | **Possible.** It sees names, modes and times, but no values |
| It starts the real `secret` for an `ask` entry | The user sees an unexpected prompt |
| It does so for a `session` entry from another terminal | The user sees an unexpected prompt, unless the program can type into the open one |
| It does so for a `session` entry from the same terminal | **Possible** while the session is open |
| It does so for an `open` entry | **Possible.** The user sees a notice later |
| It reads the environment of a program that got a value through `run` | **Possible.** Allowed programs do not prevent this |
| It tricks the user into typing the passphrase into a false window | **Possible.** Touch ID avoids this |
| It searches for credentials and touches a decoy | The user is told, but the program is not stopped |
| An administrator, or someone with that password | **Possible** |
| A program misuses a value that was given to it | **Possible.** Prefer broker-only entries |

## Errors

- Vault locked, passphrase needed, session ended, needs a newer version, program not allowed: each says what happened and which command helps.
- One damaged record never blocks the others. A damaged note makes its credential ask every time. A damaged history part is reported, and credentials keep working. Without a readable index key, nothing is used, changed or created anew, and the message points to the backup. If only one copy of the index key is damaged, the other is used and the damaged one replaced.
- No error, prompt or log contains a value, passphrase or key. Names appear only for the user who owns them.

## Tests

- **Format:** the published vectors on all three systems, every damaged byte in a small vault, swapped and copied records, unknown fields and versions, and full disk at each write.
- **Notes:** a missing, damaged or swapped note after tightening never loosens an entry.
- **Modes:** every request against every mode, for normal, production, broker-only, code and decoy entries. Each request must be decided explicitly, so that a new one does not compile until someone does.
- **Sessions:** another terminal, no terminal, a reused process number, typing from another `tmux` pane as a documented limit, each way a session ends, time changes and sleep, and a lock between approval and use.
- **Passphrase:** published Argon2id values, wrong tries across a restart, lowered settings, unusual keyboards and characters, and each computer type. CI's Macs have System Integrity Protection off, so they test this with the test build, not a real installation. The live check covers a Mac with Touch ID, including its passphrase. Real Macs of the other two kinds are not available, which the documentation says.
- **Programs:** a changed, an unsigned and an updated program, a link, and an interpreter.
- **Decoys and notices:** nothing in `list`, `info` or `history` tells a decoy apart, and showing a notice never clears it.
- **Moving:** with the real v0.7.0 program: a crash after every step in both directions, every kind of entry, damaged ones, 2,000 entries, which is today's limit, several users, going back with new, changed and deleted credentials, usernames, codes and revoked access, cancelling it, and updating a second time after that. No credential may be lost at any point.
- **Later updates:** from v0.8.0 to a test build with a newer number, without anyone unlocking the vault first.
- **Privacy:** made-up names, values and passphrases are searched for in every file, log, error and argument after each test run. None may appear.
- **Attack checks:** the existing script, plus reading the vault's files, false terminal sessions, typing into the passphrase window from a program, and starting `secret` from another terminal.
- **Live check** by the user with made-up entries, from v0.7.0 to v0.8.0 and back.
- An independent review of the security parts before the release.

## Delivery

One pull request each, tests first, each leaving `main` working. Until step 15, only the test build creates or converts a vault. A normal build of `main` behaves like v0.7.0, so nobody's real credentials enter a format that can still change.

1. **Platform checks**, automated and live. See the list below. Stop and revise this design if one fails.
2. **Split the package** into shared and macOS parts, including the test build, without changing behaviour.
3. **Separate files, clocks and users** behind interfaces, and run the shared tests on Linux and Windows.
4. **Vault format**, its documentation and test vectors, keys, notes and history.
5. **Update in two halves**, with the new way of counting.
6. **Change from v0.7.0**, going back, and `uninstall`.
7. **Modes**, with notices, expiry dates and last use. `session` behaves as `ask` until the next step.
8. **Sessions**, `secret lock` and automatic locking.
9. **Passphrase on Macs with a chip**, with Argon2id and the window.
10. **Macs without a chip.** Setup, the README and the release notes mark this, and Macs with a chip but no Touch ID, as not tested on real hardware.
11. **Moving from the Keychain**, setup, and ending agent access on delete and rename there.
12. **Backup version 4.** Its fields for programs and decoys are fixed now. Until steps 13 and 14, a file that uses them is refused.
13. **Allowed programs.**
14. **Decoys.**
15. **Documentation**, attack checks, independent review, attestations, live check and the v0.8.0 release.

Steps 13 and 14 can move to a later release without holding up the rest.

## Assumptions to confirm in step 1

Checked on 2026-12-23 with `Integration/vault-platform.sh --live` on the user's Mac with macOS 27, and on GitHub's computers:

| Assumption | Result |
|---|---|
| A program can read another account's terminal session leader and its start time | Confirmed from a separate account. A closed terminal and a reused process number are noticed |
| Whether the screen is locked can be read | Confirmed from a separate account, for locking and unlocking |
| Sleep can be detected | Confirmed with a real sleep. On a Mac that never slept, the difference between the two system clocks can be slightly below zero, which must not stop the service. A Mac that another program keeps awake does not really sleep when the user chooses Sleep. This happened in the second live check |
| Commands started by Claude Code have no terminal | True for this session's commands |
| Swift Crypto works on Linux and Windows | Confirmed on Intel computers: both compute the same bytes as a Mac. Swift 6.4.4 could not use the newest Visual Studio on Windows, but the 2022 version works |
| Programs of the same user can read the environment of others | Confirmed. The design therefore promises no more |
| The passphrase window can refuse input made by programs | Confirmed on GitHub's Mac: key presses from another program are blocked, and text it sets is noticed. On the user's Mac, the other program had no permission to try. Real typing is accepted. One of two tries there got other text than asked for, for a reason the test does not record |
| The chip can open the index key while the screen is locked, over SSH and from a scheduled job | Confirmed from a background job, also while locked. Not tested over SSH, so the design does not promise `open` there yet |
| `secret` can show a macOS notification | The user saw one made with macOS's `osascript`. Alerts still do not depend on it |
| The real v0.7.0 can take over again after `downgrade` | Its real storage code reads a new entry, which `Integration/older.sh` checks with software keys. The full return, with the chip and the real installer, is tested in step 6. If that fails, going back needs a backup made before the update |

## Left to the builder

File layout, message field names, and exact wording, which must stay plain and within the existing prompt limits.
