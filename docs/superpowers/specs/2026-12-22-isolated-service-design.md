# Isolated credential service (v0.6.0)

Status: approved by the user on 2026-12-22. Baseline: v0.5.1 (`9713f10`). Nothing here is built yet.

## Intent

Today `secret` asks for Touch ID and then reads your login Keychain. Both steps run in your own account, so an unsandboxed program running as you can skip `secret` and go to the Keychain item or edit the grant files.

v0.6.0 moves chosen credentials to a small background service with its own macOS account. Programs running as you cannot open its files. They have to ask, and the service decides.

It must work without an Apple Developer ID, because `secret` will be open source and anyone should be able to fork, build and distribute it.

## Goals

- A program running as the user cannot read an isolated credential, its grants or its history from disk.
- Only the exact `secret` program an administrator installed can talk to the service.
- Every use needs a fresh Touch ID approval that the service itself verifies, except the short MCP approvals that exist today.
- For MCP tools and `secret broker`, the credential never enters a process owned by the user.
- A fork gets the same protection with no Apple account, shared key or permission from this project.
- Moving credentials in, out or through a failed upgrade never loses one.

## Non-goals

- Stopping an administrator, or a program that has the administrator password.
- Hiding a value after the user releases it with `get`, `copy` or `run`.
- Macs without Touch ID. They keep using the login Keychain as today.
- Remote or shared use, a graphical app, and other operating systems.

## Anti-goals

- Requiring the service. Without it, `secret` works exactly as in v0.5.1.
- Protection that only looks stronger. The limits below go in the README.

## Constraints

- macOS 13+, Swift 5.9, Apple frameworks only. No kernel or system extension.
- No password fallback for approvals, as today.
- Installing, updating and removing the service needs an administrator password, and so does replacing the Touch ID key. Using it does not. The user must be an administrator, because `sudo` works only for them.

## Can this work without a Developer ID?

Yes. The service needs to know that the program calling it is the real `secret`. A Developer ID is one way to prove that. Another is the program's **code hash**, a fingerprint that macOS calculates and enforces for all signed code, including free "ad hoc" signatures.

At install time, an administrator approves one copy of `secret`. The installer records its hash, and the service accepts only that hash. Change one byte and the hash no longer matches.

| | Code hash (chosen) | Self-signed certificate | Developer ID |
|---|---|---|---|
| Cost | Free | Free | Paid yearly membership |
| Forks | Work unchanged | Each fork manages its own private key | Each fork needs its own membership |
| Secret to protect | None | Signing key in CI | Signing key in CI |
| After an update | Approve the new version with the admin password | Automatic | Automatic |
| Browser download opens without a macOS warning | No | No | Yes, if also notarized |

A self-signed certificate adds a key to protect and does not remove the macOS download warning. Apple forum reports also suggest it does not stop repeated Keychain questions after updates.

What a Developer ID would still add is convenience, not isolation:

- **Download warnings.** macOS checks files marked as downloaded, which browsers do. Building from source or installing a Homebrew formula avoids the mark.
- **Repeated Keychain questions.** Isolated credentials are not in the login Keychain, so the questions stop for them. They remain for entries you leave there.

Any fork may still sign with its own Developer ID. Nothing in the design depends on it.

**Knowing a download is genuine.** A checksum beside a download only detects damage. Once the repository is public, releases will also carry GitHub's free build attestations, which show which repository and commit produced a file. These are not available for a private repository on a free plan.

## Approaches

| Approach | Gain | Problem |
|---|---|---|
| A. Separate account, code hash and Touch ID key | Real separation, free for forks | Admin password to install and update |
| B. Apple's protected Keychain with entitlements | No service to install | Needs an Apple-issued identity, so forks cannot use it |
| C. Service running as root | Slightly simpler install | A bug in it would expose the whole Mac |
| D. Encrypt entries for the Secure Enclave, no service | No admin password | Any program could reuse the key and show its own misleading prompt |

**Recommended: A.** C differs only in the account, and an account with no other powers is the safer choice.

## How it works

```
 your account                               _secret account
┌──────────────────────────┐   checked    ┌───────────────────────────┐
│ agent → secret (MCP)     │  connection  │ secret service            │
│ terminal → secret (CLI)  │ ───────────► │  entries, grants, history │ ──► HTTPS
│ Touch ID prompt          │ ◄─────────── │  rules and approvals      │
└──────────────────────────┘ text to sign └───────────────────────────┘
```

### Files

| Path | Owner | Purpose |
|---|---|---|
| `/Library/Application Support/Secret/bin/secret` | root, read-only to others | The approved program, used as both CLI and service |
| `/Library/Application Support/Secret/approved.json` | root, read-only to others | Its code hash for each processor type |
| `/Library/LaunchDaemons/local.secret.service.plist` | root | Starts the service on demand as `_secret` |
| `/var/db/local.secret/` | `_secret`, mode 0700 | Entries, grants, history and key records, separated by user ID |

`~/.local/bin/secret` becomes a link to the approved program, so existing agent settings keep working. `/usr/local` is not used, because Homebrew can make it writable by the user on Intel Macs.

`_secret` has no password, login shell or home folder.

While macOS waits for the administrator password, another program could replace the file about to run. So `sudo` starts only macOS's own tools. They receive the program through a pipe, check it against the code hash shown to the user, and only then run it.

### Checking the caller

1. The service registers a system-level name that a normal program cannot take over. The client connects with the privileged option.
2. The service sets a code requirement of the form `cdhash H"…"`, listing the approved hashes. macOS rejects messages from any other program. The client applies the same check to the service.
3. The service takes the user ID from the connection, never from the message. Each user has separate entries.
4. The program is signed with the hardened runtime, so other programs cannot insert a library into it or attach a debugger. This works with a free signature because `secret` loads only system libraries. It relies on macOS System Integrity Protection, so install refuses if that is off.

Agent and workspace checks stay in the client, which can see the user's processes. The service can rely on them because it has verified the client's code. A name supplied by an agent is still never trusted.

### Messages

One method takes and returns `Data`. The content is versioned JSON, decoded into fixed types. Unknown versions, fields or operations are refused, as is anything over 1 MiB. Backup and restore use one message per entry.

Each connection may have one approval waiting, and each user four. After three refused or expired approvals in a minute, the service ends that user's waiting approvals and pauses new ones for 60 seconds, to limit prompt spam.

Requests are limited so that no caller can block the service or create an entry that cannot be managed: names have up to 80 characters, one request has up to 64 names, and history keeps about 8 MB per user. Long lists arrive in pages.

### Approval

A background service cannot show a Touch ID prompt, and a client simply reporting "approved" would prove nothing. So the approval is a signature:

1. Setup creates a signing key in the Mac's Secure Enclave. Using it requires a currently enrolled fingerprint. The service keeps the public key and the encrypted key handle.
2. For each request, the service writes the prompt text and creates a random one-time number. It sends them with the key handle to the verified client.
3. The client shows that text with Touch ID and signs the text, the full request, the user ID, the number and its expiry.
4. The service checks the signature, then discards the number. Approvals expire after 60 seconds, or 30 for change actions. Each works once, for that request on that connection.

The key handle exists on disk only in the service's folder, so another program cannot use the key with a prompt of its own.

This depends on the caller check. The verified client receives both key handles, so a program that somehow passed that check could show different text from the text it signs. The code hash and the hardened runtime are what prevent that.

The program name in a `run` prompt is quoted and limited to plain letters, digits and `. _ + -`, so it cannot add its own message to the prompt.

### Encryption at rest

The login Keychain is encrypted with your password. Moving credentials to plain files would be a step backwards on a Mac without FileVault. So each value is also encrypted with AES-256-GCM, using a key that only this Mac's Secure Enclave can recover.

- This second Secure Enclave key does not need a fingerprint, so changing fingerprints never locks you out of your credentials.
- To open an entry, the service asks the verified client to perform one Secure Enclave step for that entry only. It does this only after approval.
- Names, descriptions, addresses and rules are not encrypted, as with Keychain attributes today. Changes to them are detected because they are authenticated together with the value.

A copied disk or a Time Machine backup is therefore not enough to read a value. `secret service status` recommends FileVault when it is off.

## Rules for isolated entries

| Rule | `get`, `copy`, `run` | `broker`, MCP |
|---|---|---|
| Approve | Touch ID every time | Not available |
| Broker-only | Never | Touch ID, or an active MCP approval |

- There is no "no approval" rule. Any program could start `secret`, so such an entry would not be protected. Everyday development values can stay in the login Keychain.
- One `run` with several entries shows one prompt naming all of them.
- Adding an entry needs no approval, because it cannot replace one. Deleting, renaming, rotating or changing a rule does.
- The service makes the HTTPS request itself for `broker`, `secret_check`, `secret_fetch` and `secret_act`. Response limits and secret-echo checks run there too.
- The service does not see certificates or proxy settings that exist only in your account. An internal service that depends on them keeps using a login Keychain entry.

### Grants and MCP approvals

- Grants for isolated entries live in the service. Creating one needs Touch ID, and the review window still shows the full change action. Editing files in your account no longer affects them.
- The current limits stay: 0–15 minutes, never for production or change actions, and grants expire.
- MCP approvals live only in the service's memory and belong to one connection. They end when the agent session closes, the service restarts or crashes, `secret_lock` runs, or the credential or grant changes.
- Before sending a change action, the service records it as unresolved on disk. If the service or client crashes, the result is `unknown`, and the next identical request warns the user even after a restart.
- History for isolated entries is written by the service. `secret history` shows both sources in time order.

## Commands

```sh
secret service install      # explains each change, then asks for the admin password
secret service status       # version, health, FileVault, number of entries
secret service update       # approve the program you are running as the new version
secret service enroll       # new Touch ID key after fingerprints change
secret service uninstall
secret move NAME... --to service
secret move NAME... --to login
```

Existing commands keep their form. `secret list` marks isolated entries. Once the service is installed, new entries are isolated by default, and `--login` stores one in the login Keychain. A name can exist in only one place.

### Moving an entry

1. Ask for Touch ID and read the entry from the login Keychain.
2. The service encrypts it, writes it to disk, opens it again and compares.
3. Only then is the login Keychain entry deleted.

If this is interrupted, the entry can exist in both places. `secret` refuses to use it and says to run the move again, which finishes if the values match and stops if they differ. Moving back works the same way in reverse.

Moved credentials were readable by your account before, and old Mac backups may still hold them. The command recommends replacing important ones at their provider.

### Update

A new version is not approved until an administrator runs `secret service update`. Until then the service refuses it with that instruction, and login Keychain entries keep working. The update shows the old and new versions and hashes, keeps the previous program, and restores it if the new service fails its health check or can read fewer credentials than before. Data format changes are written beside the old data and switched only after they verify.

### Uninstall

Uninstall refuses while isolated entries remain. The user moves them back, or types a full confirmation to delete them. It then removes the program, account, launch file and data, and restores a normal `~/.local/bin/secret`.

### Backup and a new Mac

- `secret backup` includes isolated entries and records where each one belongs. That uses file version 2. If there are no isolated entries, it still writes version 1, which v0.5.1 can read.
- Restoring version 1 files keeps working. Isolated entries are restored only when the service is installed, and are otherwise listed and skipped.
- The Secure Enclave key cannot leave this Mac. Migration Assistant, Time Machine and a logic board replacement will not carry isolated entries over. **An encrypted backup is the only way to move or recover them.** `secret move --to service` says so and asks for a typed `yes`.

## What this protects

| Attack by a program running as you | Today | With the service |
|---|---|---|
| Read the credential from storage | Possible after a Keychain approval | Blocked |
| Edit grants or history | Possible | Blocked |
| Use a modified copy of `secret` | Possible | Blocked |
| Fake or reuse an approval | Possible by editing the program | Blocked |
| Start the real `secret` and wait for you to approve | Possible | Still possible. The prompt says exactly what will happen |
| Read a value released to a program by `run` | Possible | Still possible. Prefer broker-only entries |
| Replace your shell's `secret` command or record typing | Possible | Still possible |
| Use the administrator password | Possible | Still possible |

## Errors

- Service not installed, stopped or wrong version: isolated entries are refused with the command that fixes it. `secret` never falls back to another copy.
- Touch ID unavailable, for example over SSH or with the lid closed: refused.
- Fingerprints changed: refused, with instructions to run `secret service enroll`.
- A damaged entry is refused, and other entries keep working. It is listed by name if the name is still readable, otherwise by an ID. It can be deleted with approval.
- Errors never include values, addresses or service responses.

## Tests

**Automatic, in CI.** The service logic runs in a test process with a software key that exists only in the fixture build. CI also performs a real install, update, failed update and uninstall on its disposable Mac.

- Changed text, request, user, number or expiry; reused approval; approval from another connection.
- Unknown message version, extra field, oversized message, too many approvals.
- Interrupted move at every step, in both directions, with matching and different values.
- Revoked and expired grants, a changed workspace, an unverified agent.
- Service restart and crash clear approvals and keep unresolved changes.
- Damaged entry, swapped entry files, wrong file permissions.
- Backup versions 1 and 2, with and without the service.

**Attack checks, kept as a script for every release.** Each must fail:

- Read or change the service's files as the user.
- Connect from an unapproved program, an altered copy and an older version.
- Insert a library into `secret`, or attach a debugger to it or the service.
- Register the service's name from the user's account.
- Connect as a second macOS user and ask for the first user's entry.

**Live checks that need the user.** Install, move a disposable entry in and out, one MCP check, one denied prompt, an update and an uninstall. Changing enrolled fingerprints is optional.

## Delivery

Each step is its own pull request with tests first. The service stays hidden from help text until step 6. `VERSION` changes only when the user asks for a release.

1. **Platform checks.** Turn the assumptions below into permanent automated and live checks. Stop and revise this design if one fails.
2. **Service core.** Storage, messages, caller check and approvals.
3. **Install, update and uninstall.**
4. **CLI commands and `move`.**
5. **MCP, grants and history.**
6. **Backup version 2, documentation, attack script and independent security review.**

### Assumptions confirmed in step 1

Checked on 2026-12-22 with `Integration/platform.sh --live` on an Apple Silicon Mac, and in CI. All used a free ad hoc signature.

| Assumption | Result |
|---|---|
| macOS can restrict a connection by code hash | Confirmed. Altered copies and another program with the same name are refused. An Intel build is accepted in CI |
| A free signature can use a fingerprint-protected Secure Enclave key | Confirmed. No signature without a fingerprint or after cancelling |
| One Touch ID approval can cover the signature and the decryption step | Confirmed. The second key needs no prompt |
| The hardened runtime protects a program with a free signature | Confirmed. Inserted libraries are ignored and a debugger running as root is refused. Needs System Integrity Protection, which is off on GitHub's Macs, so this part runs only in the live check |
| A background service cannot show Touch ID itself | Not tested. Apple forum answers say only normal apps can, and the design does not depend on it |

## Effect on the roadmap

- v0.6.0: replace the current four items with the six steps above. They cover the same ground.
- v0.3.0 and `--native`: the open entitlement check needs an Apple-issued identity, so forks could not use the result. Propose closing it and removing the experimental `--native` option in v1.0.0.
- v1.0.0: make Developer ID optional, add build attestations once the repository is public, and choose a license. Without a license, others have no clear right to modify or distribute the code, so this must happen before it is called open source.
- v0.7.0: authenticator seeds can use this service from the start.

## Left to the builder

File layout inside the source folder, exact message field names, internal type names and wording that this document does not fix.
