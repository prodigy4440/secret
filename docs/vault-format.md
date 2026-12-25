# Vault format

How `secret` stores credentials from v0.8.0 on, for reviewers and for versions on other systems. The
reasons are in the [design](superpowers/specs/2026-12-23-vault-design.md).
[vault-vectors.json](vault-vectors.json) holds a small vault and a [backup](#backup-files) with made-up keys
and values that every version must be able to read.

## Files

```
vault/
  key, key.copy     the same file twice
  lock, lock.copy   only without a security chip: the user's private key, locked with a passphrase
  settings
  tries                 only after a passphrase was set up
  alerts                after the first request for any credential
  alerts.more           only while `alerts` cannot be read
  browsers              only if a browser was connected
  records/ID        a credential, a grant or a change with an unknown result
  notes/ID          the note of the credential with the same ID
  history/NUMBER    history, in parts numbered from 1 with no zeros in front
  history/last      where the history begins and ends
```

- An `ID` is 16 random bytes as 32 lowercase hexadecimal digits.
- Files called `.tmp-…` are what an interrupted write left. They mean nothing and can be deleted.
- A file is written under a temporary name, put safely on disk and then renamed. Only history parts
  are added to in place.
- No file other than a history part may be larger than 1,048,576 bytes.

## A file

A file is one readable line, a newline (byte 10), and a box.

The line is a JSON object without spaces, with its fields in alphabetical order. It has at most 4,095
bytes before the newline.

| Field | Meaning |
|---|---|
| `format` | `secret-vault` |
| `id` | The ID in the file name. 32 zeros for `settings`, `tries`, `alerts`, `browsers` and `history/last`. The number, with zeros in front to 32 digits, for a history part. For the key file, an ID of the vault itself |
| `minimum` | The lowest version of this format that a reader must know. Now 1 |
| `type` | `key`, `lock`, `settings`, `tries`, `alerts`, `browsers`, `credential`, `grant`, `unresolved`, `note`, `history` or `last` |
| `version` | The version of this format that wrote the file. Now 1 |

Only `key`, `lock` and `tries` have more fields. All of them are strings, and they are described below.

A **box** is AES-256-GCM: a random nonce of 12 bytes, the encrypted content, and the tag of 16 bytes.
The additional authenticated data is the readable line **including its newline**. A reader must check
that `type` and `id` are the ones it expects for that file name, and use the bytes of the line as they
are in the file.

## Keys

All public keys are P-256 in the X9.63 form without compression, 65 bytes.

To encrypt for the user's public key `U`, a new key pair `(e, E)` is made and used once:

```
shared = ECDH(e, U)                      the x coordinate, 32 bytes
key    = HKDF-SHA256(input: shared, salt: E ‖ U, info: LABEL, length: 32)
```

The user's chip computes the same with its private key and `E`. `E` is called `lock` in the files.

| Label | For |
|---|---|
| `local.secret.entry.v1` | The value of one credential |
| `local.secret.index.v1` | The index key |

**The index key** is 32 random bytes. It is the AES key of every box except those of the key file and
of values.

**The key file** has three more fields in its line, all in Base64: `handle`, what the chip needs to find
the private key, `lock`, which is `E`, and `public`, which is `U`. Its box holds the index key,
encrypted with the key derived with the index label.

If one copy is damaged, the other is used, and the damaged one is replaced after the vault has been
opened. A copy with another `id` or a higher `minimum` is never replaced.

**The lock file** exists only on a computer without a security chip. There, the user's private key is made
by the service, and `handle` in the key file is empty. The fields of its line are:

| Field | Meaning |
|---|---|
| `memory`, `passes` | The cost of Argon2id, with the same limits as in `settings` |
| `number` | From 1, one higher after each new passphrase |
| `public` | `U`, in Base64 |
| `salt` | 16 random bytes for Argon2id, in Base64 |

After the box follows the SHA-256 of everything before it, 32 bytes. It protects nothing, but tells damage
from a wrong passphrase. The box holds the private key as 32 bytes. The box's key is HKDF-SHA256 of the result
of Argon2id, without a salt, with the info `local.secret.passphrase.lock.v1`. A new passphrase encrypts the
same private key again and writes `lock` and then `lock.copy`. Of those that are not damaged and whose
`public` is also in the key file, the one with the higher `number` counts, and it replaces the other after it
was opened. So the older passphrase opens the vault only if the newest file is damaged and the other one still
has the older lock. Each has its own random `id`.

## Contents

The content of the other boxes is JSON in UTF-8. Fields that have no value are left out. Times are whole
milliseconds since 1970, and `Data` is Base64.

### `credential`

| Field | Meaning |
|---|---|
| `version` | 1 |
| `details` | Data: JSON, described below |
| `lock` | Data: `E` for this value |
| `box` | Data: the value in UTF-8 in a box, with the entry label. The authenticated data is the exact bytes of `details` |

This is the entry of v0.6.0 and v0.7.0, unchanged. `details` holds:

| Field | Meaning |
|---|---|
| `uid` | The user's number |
| `name`, `description`, `rule` | As in earlier versions |
| `username` | Only for a password |
| `sites` | New in v0.9.0. Only for a password. An object with `start`, an address, and `signIn`, 1 to 5 different ones. Described below |
| `created`, `modified` | Times |
| `revision` | A UUID that is new after every change |
| `kind` | New: `password`, `broker`, `code` or `decoy`. If it is missing, `rule` decides. Reserved: `ssh-key`, `certificate`, `recovery-codes` |
| `mode` | New: `ask`, `session` or `open`. If it is missing, `ask` |
| `minutes` | New: 5 to 480. Only with `session`, and required there |
| `programs` | New: 1 to 20 objects with `path` and `identity`. If it is missing, every program |

An address in `sites` is compared as text, so it has only one form: `https://`, a host in small letters, a port if it
is not 443, and a path that begins with `/`. It has at most 256 bytes, only ASCII, and no username, query, fragment,
`%`, `//`, `.` or `..`. Those in `signIn` end in `/` and cover every page below them. A version that does not know
`sites`, or a field in it, does not use the credential.

`kind` must agree with `rule`: a rule that is empty or `touch` is a `password`, `otp` is a `code`, and any
other is a `broker`. A `decoy` can have any rule but `otp`, because changing its rule must work as for any
other credential.

A credential with `programs` can be used only by `secret run` with one of them, by `broker` and by
agent access. A code never has them, because `run` cannot use one: adding it, and opening a backup that has
it, are refused. Each program has:

| Field | Meaning |
|---|---|
| `path` | Where it was when it was allowed, for people to read. At most 1,024 bytes |
| `identity` | What the system checks, at most 2,048 bytes. Two programs are the same if this text is the same |

On a Mac, `identity` is a code requirement in one of these forms:

- `identifier "NAME" and anchor apple`, for a program from Apple.
- `identifier "NAME" and anchor apple generic and certificate leaf[subject.OU] = "TEAM" and certificate
  leaf[field.1.2.840.113635.100.6.1.13] exists`, on one line, for a program with a Developer ID.
- `cdhash H"HASH"` for any other signed program, once for each processor type in the file, in its order
  and joined with ` or `. After an update, it has to be allowed again.

Every part of the file has to meet it. The requirement that a program brings along is never used, because
anybody can write one. Scripts, unsigned programs, and Apple's stand-ins that only start another program,
such as `/usr/bin/git`, have no identity.

The client finds the identity before it asks for the value, and compares it again just before the start.
The service compares it with both lists. This prevents mistakes and simple misuse. Another program of the
same user can still replace the file in the last moment, change what the program does through its settings,
or read what it was given.

### `note`

| Field | Meaning |
|---|---|
| `name` | A copy of the name, for when the credential is damaged |
| `mode`, `minutes`, `programs` | As above |
| `expires` | The last day the credential works, such as `2027-03-01`. The user is reminded, but nothing is refused |
| `since` | When it came into the vault |
| `used`, `use` | When and how it was last used |
| `uses` | Only if it was used without an approval since the user last cleared the notices. An object: `count`, the times `first` and `last`, and `use` and `program` of the last one. `program` is missing if there was none. It is what the caller said, so it can be false |

**The stricter of the credential and its note applies**: `ask` before `session` before `open`, the smaller
number of minutes, and only the programs whose `identity` is in both lists. If the lists share none, no
program is allowed. If the note is missing, damaged or too new, the credential asks every time. Every
prompt for using it then says that its limits and programs are unknown, also for codes, agents, backups, a
move out, and a change of its mode or programs. An approval never lasts for such a credential. If the
credential itself has `programs`, that list still counts: once the value is opened, any other use is
refused, and the value is not released. Only a change of its mode or programs that the user approves
writes a new note.
A name with a `prod` or `production` part and a `code` always ask, whatever the files say.

### `settings`

`signing` and `signingHandle` are Data: the public key that checks approvals, and what the chip needs to
use it. Both are missing without Touch ID. `signingKind` is there only if the key belongs to something else:
`security-key` for a FIDO2 security key, or `windows-hello`. `signingHandle` is then the credential's ID, at most
1,023 bytes, and the signatures are [others](#signatures-of-security-keys-and-windows-hello). v0.8.0 and v0.8.1
do not know this field, so they refuse to use such a vault. A Mac never writes it. `finger` is `true` if the
service may ask the fingerprint reader of the computer, and missing otherwise. The same holds for it. Without a chip, `passphrase` is missing too, because the lock file
checks it. `mode` and `minutes` are the default for new credentials.

`passphrase` is there if a passphrase can approve. It has `cost` (`memory` in KiB and `passes`), `salt`
and `check`. `check` is HKDF-SHA256 of the result of Argon2id (version 19, one lane, 32 bytes), without a
salt, with the info `local.secret.passphrase.check.v1`. The passphrase is UTF-8 in the form NFC. A reader
refuses less than 65,536 KiB or 3 passes, and more than 524,288 KiB or 16 passes.

### `tries`

This file has no box. `wrong` in its line is how many wrong passphrases were tried since the last right
one, because without a chip it is needed while the vault is locked. It is counted before a passphrase is
checked. If this file is damaged, the longest wait applies.

### `alerts`

Requests for decoys since the user last cleared the alerts. Apart from the notes, so that deleting a decoy does
not delete its alert.

| Field | Meaning |
|---|---|
| `alerts` | One object for each decoy: its ID as `credential`, its `name` at the last request, and `uses` as in a note |
| `backup` | `uses` for the backups that were requested and not approved, if there were decoys. Left out otherwise |
| `dropped` | How many older requests are no longer listed. Left out if there are none |
| `lost` | `true` if an earlier file was damaged. Left out otherwise |

The file is written before the answer to every request for a credential, even if nothing in it changes. Otherwise
a full disk would show which credentials are decoys. If it cannot be written, the request fails.

The content always has 36,000 bytes, with spaces after the JSON. Otherwise a disk that is almost full would show
it too, because only an alert makes the content longer. At most 100 decoys are listed. Those with the oldest last
request make room for newer ones and are counted in `dropped`.

A damaged file is replaced, with `lost`. One that cannot be read now, or that needs a newer version, is not
replaced. New alerts then go to `alerts.more`, which has the same content and size, and is added to `alerts` as
soon as both can be read. So this stops no request or backup. `alerts.more` is also never replaced or deleted
unless it could be read or is damaged. If neither can be read, every request for a credential fails.

When the user clears the alerts, a file that still cannot be read, or is damaged, is moved to
`damaged/alerts-ID`, with a new ID. It is never used again. This also helps if there is a folder in its place,
which nothing can replace.

A real value that is stored in a decoy, for example with `secret rotate`, stays a decoy. Going back to v0.7.0
leaves it out like every decoy.

### `browsers`

New in v0.9.0. The profiles of browsers that the user connected, at most 20. The file does not exist before the first
one. Earlier versions ignore it, and backups leave it out.

| Field | Meaning |
|---|---|
| `browsers` | One object for each: its `name`, `created`, and `key`, Data with the public P-256 key of the extension in that profile, 65 bytes. Names and keys are all different |

On every connection, the extension signs `local.secret.browser.v1`, a newline and 32 random bytes from the service with
ECDSA and SHA-256. Its private key never leaves the profile. If the file is damaged, no browser is connected until the
user removes all of them.

### `grant`

`credential` is the ID of its credential. `grant` is Data: the JSON of a grant as v0.7.0 writes it. Since v0.9.0 its
`kind` can also be `sign-in`, with the name of a browser in `browser`. Earlier versions refuse such a grant,
with its dates in seconds since 2001. A grant ends when its credential is
deleted or gets another name.

### `unresolved`

`attempt` names a change that was sent, but whose result is not known. `created` is when. Only the newest
1,000 are kept.

## History

A use without an approval, or a change that needs none, is one entry each, up to 1,000 lines a day. After
that, equal ones are counted, and one entry such as `times/57 run open app/dev/key success` stands for all
of them. Otherwise a program could push out the older history. These entries are written once an hour, so
if the service stops, up to an hour of them can be missing. `uses` in the notes is always up to date.

A part is a readable line of type `history`, then one line for each entry. Each of these is a box in
Base64, with the part's own readable line as the authenticated data. Empty lines mean nothing.

A last line without a newline was cut short by a crash or a full disk. It never counted, and is removed
when the next entry is added.

The content of the box is text: `NUMBER CHECK TEXT`, separated by one space each.

- `NUMBER` counts up by one over all parts, beginning with 1.
- `CHECK` is the first 16 bytes of the SHA-256 of the content of the entry before, in lowercase
  hexadecimal digits. 32 zeros for the first one.
- `TEXT` has at most 65,536 bytes, with no newline and no zero byte.

`history/last` is a box of type `last`:

| Field | Meaning |
|---|---|
| `part` | The oldest part that belongs to the history |
| `start` | The number of the first entry in it |
| `number` | The number of the newest entry |
| `check` | What the next entry must have as `CHECK` |

An entry is written and put on disk before `last`. After a crash, `last` can therefore be behind, which
is not an error. If it is ahead of the newest entry, entries are missing. If its `check` does not fit the
newest entry, that entry was changed. If it is missing or damaged,
the newest entries can be missing, and one number is left out when the history goes on, so that this is
still noticed later.

A part has less than 1,048,576 bytes, unless a single entry is larger. The newest 24 parts are kept.

This cannot show that somebody with access to the service's files replaced the whole history with an older
copy, or removed all of it.

## Around the vault

`users/UID/` belongs to one user of the Mac. Beside `vault/` it can hold:

| Name | Meaning |
|---|---|
| `vault.new` | Made from the files of v0.7.0. Those stay the real ones until the user's own chip has opened it and the update is finished. Then it is renamed to `vault` |
| `vault.old` | Replaced after v0.7.0 had taken over again. Kept only to say which credentials it alone has. Older ones get a number, as in `vault.old.2`. Deleting or changing a credential removes its copy from `vault.old`, but not from those. A copy stays if it is another credential with the same name, which `created` tells |
| `downgrade.json` | The files beside it were made for v0.7.0. `digest` and `history` tell whether it has used them. Until then, nothing in `vault` can be changed |
| `entries/.tmp-downgrade` | v0.7.0 deletes it when it starts, so its absence beside `vault` shows that it did |

`vault/damaged/` has the damaged files of v0.7.0, unchanged: `entry-ID`, `grant-ID` and `history.log`. A
record that cannot be read, when all agent access is removed or the user sets it aside, also moves there
as `entry-ID`, because it could be a credential. Its ID has 32 digits, and its note stays. When it can be
read again, it returns to `records/` with the mode `ask`, unless its name is taken. An agent's access is
deleted instead. A note that was set aside is `note-ID`.

## Rules for readers

- **A field, type or value that is not known, or a higher `minimum`, means that a newer version is
  needed.** Such a credential is listed, but never used, changed or exported. The name comes from its
  note.
- One damaged file never blocks the others. A file in `records/` that is not a credential, but has a note,
  is a damaged credential.
- If the index key in one copy of the key file opens no settings, note or record, the other copy is tried.
- If two credentials have the same name, neither is used.
- A file that cannot be read for now, such as when too many files are open, is not damaged.

## Signatures of security keys and Windows Hello

What approves a request is not stored, but the saved key decides how a signature is checked. Touch ID signs the
statement itself, which covers the challenge, the hash of the request and the user, and sends r and s with 32
bytes each. With a `signingKind`, the signature is an assertion of [WebAuthn](https://www.w3.org/TR/webauthn-3/)
with ES256. One kind of signature is never accepted for the other.

The client data is always exactly this, in UTF-8 and without spaces or a newline. `CHALLENGE` is the SHA-256 of
the statement in Base64url without padding:

```
{"type":"webauthn.get","challenge":"CHALLENGE","origin":"https://local.secret","crossOrigin":false}
```

The service makes these bytes itself, so they are never sent or parsed. The key signs `authenticatorData`
followed by the SHA-256 of the client data. `authenticatorData` must have exactly 37 bytes:

| Bytes | Must be |
|---|---|
| 32 | The SHA-256 of the relying party's ID, `local.secret` |
| 1 | The flags: `01` or `05` for `security-key`, which is a touch, with or without a PIN or finger. Only `05` for `windows-hello` |
| 4 | A counter, which is ignored. It could only hint at a copied key, and many devices always send zero |

So extensions are refused, and so are keys that can be copied to other devices (`08`, backup eligible). The
signature is in DER, with the one spelling that DER allows. s may be the smaller or the larger of its two possible
values, because devices send either.

A new key is saved only after it has signed a challenge in this way, and an administrator has confirmed it. The
maker of the device is not checked. `securityKey` in [vault-vectors.json](vault-vectors.json) has a signature with
everything it covers, and `settings` that hold its key.

## Backup files

`secret backup` writes one file, which does not depend on the vault or its keys. It is a readable line, a
newline (byte 10), and a [box](#a-file). The box also covers the line with its newline. A file has at most
67,108,864 bytes, and its line fewer than 1,024.

The line is a JSON object with exactly these fields:

| Field | Meaning |
|---|---|
| `format` | `secret-backup` |
| `version` | 1 to 4 |
| `salt` | 16 random bytes in Base64 |
| `memory`, `passes` | Only in version 4: the cost of Argon2id. `memory` is in KiB |
| `rounds` | Only in versions 1 to 3: the rounds of PBKDF2, 600,000 to 10,000,000 |

The passphrase is UTF-8 in the form NFC. The key of the box has 32 bytes:

```
version 4       HKDF-SHA256(input: Argon2id(passphrase, salt), no salt, info: local.secret.backup.v4)
versions 1-3    PBKDF2-HMAC-SHA256(passphrase, salt, rounds)
```

Argon2id has version 19, one lane and a result of 32 bytes. A reader refuses less than 65,536 KiB or
3 passes, and more than 524,288 KiB or 16 passes, **before it uses any memory**.

The content is a JSON object in UTF-8 with one field, `entries`, a list of objects. No name appears twice.

| Field | Since | Meaning |
|---|---|---|
| `name`, `value`, `description`, `rule` | 1 | As in the vault. All are always there |
| `place` | 2 | `service` or `login`, for the login Keychain. Required |
| `username` | 3 | Only for a password with the place `service` |
| `kind` | 4 | As in the vault. Required, and must agree with `rule` in the same way. `decoy` only with the place `service` |
| `mode` | 4 | `ask`, `session` or `open`. Required with the place `service`, and not allowed with `login` |
| `minutes` | 4 | 5 to 480. Only with `session`, and required there |
| `programs` | 4 | 1 to 20 [programs](#credential) with `path` and `identity`, only with the place `service`. If it is missing, every program |
| `expires` | 4 | The last day it works, such as `2027-03-01`. Only with the place `service` |
| `sites` | 4, from v0.9.0 | As in the vault. Only for a password with the place `service` |

- In version 4, optional fields without a value are left out. A file with a repeated field is refused.
- **Decoys stay decoys.** The kind is only in the encrypted content, and the service says it only after the
  approval of a backup.
- A file with a field, kind or mode that the version does not know is refused, with the name of the credential.
  Nothing of it is restored, so an older version never restores a decoy as a real credential.
- A credential whose two lists of programs share none cannot be backed up, because an empty list is not
  allowed in the file. The user has to choose again first.
- If the settings of a credential are damaged, the prompt for the backup says that limits are unknown. The
  file has the mode `ask` and the programs that were saved with the value, if there are any.
- Agent access, history and last use are not in a backup.

### Restoring

With the encrypted vault, everything goes there. These decide how each credential is opened:

1. A production name and a code always ask, whatever the file says.
2. Otherwise, the `mode` and `minutes` in the file.
3. Without a mode, it asks every time if its place was `service` or it has a `rule`. Only the rest gets the
   user's default.

The `programs` in the file always stay, also with a production name. They are saved together with the
credential, in both places, so it never exists without them, even if the restore stops halfway. Without
`programs`, every program can use it.

The preview shows the result for each one, with its programs, and which of them can run any other program. If
any would be `open`, the user must also type `open`. If the file allows more than the user's default, the
credential is first saved with the stricter of both. The service then asks for each one, with its old and
new mode. After the first refusal, the others stay as they are, and each is named with the command that
changes it. The expiry date is saved together with the credential.

A credential that exists is never changed. If its mode, programs or expiry date differ from the file, for
example after a restore that was interrupted, both are shown with the command to use the file's. That command
replaces the whole list of programs at once. If the settings here are damaged, it always has the whole list.

A program is the same one here if its `identity` or its `path` is the same, because an update can
change the identity. If only the path is the same, the preview mentions it.

A credential that does not fit in the vault is skipped with the reason. With `--keychain`, modes and expiry
dates are left out and listed, and codes are skipped. A credential with `programs` loses its limit there, so
that a Mac that cannot use the service can still get it back. The preview shows which limit is lost. Before
anything is written, the user must type `yes`, because every program can then ask for these credentials. A decoy is
skipped there, because it would look like a real credential.

A decoy comes back as a decoy, with the value in the file. The preview says which ones are decoys, after the
passphrase of the file was typed.
