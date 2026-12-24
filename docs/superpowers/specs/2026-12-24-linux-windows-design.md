# Linux and Windows

Status: approved by the user on 2026-12-24. Facts come from documentation and source code. Nothing has been tried on a Linux or Windows computer yet. Each uncertain point has a test that comes first in its step, and a decided alternative.

## Goal

`secret` works on Linux (v0.8.2) and Windows (v0.8.3) with the same commands, the same encrypted vault and the same rule as on a Mac: a coding agent can use a credential without seeing it. Each system gets the strongest protection it really offers, and the README says what it does not stop.

The user decided:

- Both systems are designed together and built in parallel.
- The first release of each has the full set of features. There are no throwaway prototypes.
- Credentials are kept only in the vault. There is no second place, unlike the login Keychain on a Mac.
- Before an uninstall, `secret` offers an encrypted backup or an export to the system's own store.

### Not included

- Syncing between computers. An encrypted backup moves credentials from one to another.
- A graphical program, a browser extension, SSH keys and certificates.
- Changes to how a Mac protects credentials.

## Approaches

| Approach | For | Against |
|---|---|---|
| Use the system's store: Secret Service, Credential Manager | Little code | Once unlocked, other programs of the same user can usually read it. This is what `secret` exists to prevent |
| Encrypt a file in the user's folder | Works everywhere, no administrator needed | A program of the same user can copy it, change `secret`, or read its memory |
| **A service with its own account (chosen)** | The vault is out of reach of the user's programs, as on a Mac. Shares the most code | Needs an administrator once, and a good way to recognise the real `secret` |

## Every feature on every system

| Feature | Linux and Windows |
|---|---|
| Add, show, copy, search, edit, rename and delete credentials | Same |
| Logins, password generator, sign-in codes | Same |
| `run`, `--clean-env`, project profiles | Same. The basic variables of a clean run differ: Windows programs need, for example, `SystemRoot` |
| Modes `ask`, `session` and `open`, expiry dates, notices, `review`, history | Same. What a session means is described for each system |
| Allowed programs, decoys | Same, with each system's own way to recognise a program |
| Broker-only entries, chosen response fields, change actions | Same |
| MCP server with its six tools, `access`, `agents install` for Codex and Claude Code | Same, but the agent cannot be verified |
| Backup, restore, import | Same. Backups move between all three systems |
| `lock`, `service install`, `check`, `enroll`, `update`, `downgrade`, `uninstall` | Same |
| Completion | bash, zsh, fish, and PowerShell as a new one |
| Export to the system's own store before an uninstall | New |
| `move`, `vault import`, `backup --keychain`, moving from v0.7.0 | Mac only. There is nothing to move from |

## Shared preparation

`VaultCore`, about half of the code, already builds and passes its tests on all three systems. Almost every file with commands still uses macOS code. This is separated once, for both:

| Part | Holds |
|---|---|
| `VaultCore` | As today |
| `VaultMac`, `VaultLinux`, `VaultWindows` | Service, connection, installer, caller check, keys, asking the user, files, terminal, screen lock |
| `secret` | Commands and MCP server, without any system's own code |

- The commands reach the system through one set of interfaces. Behaviour on a Mac does not change, and all existing Mac tests must pass unchanged.
- Messages, vault format and backup format stay the same. A backup made on one system can be restored on another.
- What cannot carry over is listed in the restore preview: allowed programs, because each system identifies programs differently, and agent access, which backups never contain.
- `secret move` and everything about the login Keychain exist only on a Mac.
- Requests to websites use the same rules on each system: fixed address, no redirects, limited size. Each rule is tested again there, because Swift's network code differs between systems.

## Linux

### Recognising the real `secret`

The installed program belongs to `root` and has the *setgid* permission for a group that has no members, `secret-client`. The kernel gives this group to the program when it starts. The service reads it from the connection, where the kernel records it, and refuses every other caller. 1Password's command-line tool relies on the same kind of check.

- Another program of the same user cannot replace the file, load its own code into it, or read its memory. The kernel protects programs that gained a permission this way.
- The program gives up the group right after connecting, and always before it starts another program.
- It is one static file, so no library can be swapped. It clears its environment of everything it does not need before doing anything else.
- The installer and the service refuse a system whose settings remove this protection, such as `fs.suid_dumpable=1`.
- A helper that only opens the connection and passes it on is not possible, because any program could start that helper.

**Inside an agent's sandbox it will probably not work.** The sandboxes of Codex and Claude Code use a kernel setting that also switches off setgid, or block local connections. `secret` detects this and says to run the command outside the sandbox. There is no weaker way in.

### Asking the user

| Way | Protection | Use |
|---|---|---|
| **Security key** (FIDO2, such as a YubiKey) | The key signs the exact request after a touch, and the service checks the signature. Nothing can be learned and used again | Recommended |
| **Passphrase** in the terminal | Another program of the same user can show a false prompt or read along in some terminals. **With the passphrase it can start the real `secret` and approve everything** | Works everywhere, also over SSH |
| **Fingerprint reader** (fprintd) | The service asks the reader itself, so no program can answer for the user. Somebody with the login password can add a finger, and setup says so | Where the computer has one, at the computer itself |

- The user can set up more than one way. Any of them is enough, so the vault is only as strong as the weakest, and setup says that.
- **Setting up, changing or removing a way to approve** happens completely in the part that runs as administrator (`sudo secret service enroll USER`): it runs the tools itself as `root`, makes the credential and its first signature, asks for a new passphrase, shows what will change and for which user, and confirms on the same connection. The user's normal `secret` supplies no key, code, passphrase or choice, because another program of the user could control it and would then make the service build the attacker's key while both halves showed the same fingerprint. The service enforces this: off a Mac it accepts a proposal or a confirmation only on a connection of `root` that names the user, and refuses a proposal from an ordinary user.
- The administrator learns which user from the account name that setup shows and asks about, never from anything a program of the user can set unnoticed (`SUDO_UID` is only a hint).
- A change needs no approval by an earlier way, only the administrator, the first signature of a new key or the first finger, and an open vault. Without a security chip, setup asks for the user's passphrase if the vault is locked. An administrator can do everything anyway, so the aim is only that no program of the **user** can.
- Whoever controls the user's terminal can choose another change there, even a removal, type a passphrase of their own, and type `yes`. They cannot put another key in the place of the one that was touched. Setup accepts whichever key is plugged in, so it asks for only the user's own, and it does not go on while there are two, even if one does not answer.
- This was checked in two parts: with exchanged answers of the tools the old setup accepted a wrong key and the new one takes nothing from the user's programs, and a program of the user could attach to the waiting tool only while that ran as the user. No single test attacks the whole way.
- Programs of the user can still **delay** a setup, but not change it: they can lock a vault without a chip again, use up its tries with wrong passphrases, or keep it busy with checking one. Another user who keeps asking for the fingerprint reader can hold it for a reading, or for the 10 seconds in which others go first. Refused requests of the user do not stop a setup.
- A security key plays the part of Touch ID. `fido2-assert` from the distribution's packages talks to it. That tool needs no trust, because the service checks the signature, the touch and the request itself.
- A key has no screen. The user sees the request only in the terminal, so a false text there can still trick them into a touch.
- A touch or a finger only proves that the user was present, not that they saw the request being approved. A program of the same user can start the real `secret` in a hidden terminal and wait for a touch or finger meant for something else. It can also read a PIN that is typed into `fido2-assert`, and then only the touch is left to stop it. Setup says all of this.
- The question for a finger appears a moment before the reader is on. A finger that is put down in that moment can be missed, and has to be put down again. Nothing is approved by mistake. Closing this needs a new message from the service, so v0.8.2 only says it in the release notes.
- On a Mac, the passphrase is typed only into a protected window. Linux has no window that is safe on every desktop, so this rule cannot be kept. Setup and the README say so.
- Wrong tries, waiting times and Argon2id settings are the same as on a Mac.
- The system's own password prompt (polkit) is not used. Another program can replace what it shows, and it accepts the login password.

### Keys

- **With a security chip (TPM 2.0) and systemd 250 or newer:** the system encrypts the index key with the chip and gives it only to the service at start. The service itself needs no access to the chip. The key is not tied to a certain system version, because updates would then lock the user out.
- **Without a chip:** the passphrase locks the vault, exactly as on a Mac without one. A security key can approve requests there, but does not open the vault.
- There, the vault locks again when the screen locks. Where that is not known, it stays open for at most 15 minutes after the passphrase, and less if the computer sleeps or `secret lock` runs. Every use still needs its approval.
- **While there is an `open` entry, only `secret lock` or a new start of the service locks it**, as on a Mac. Neither the screen, sleep nor the 15 minutes do. Any program of the user that starts the real `secret` can then read the values of `open` entries, and see the names and other listed details of every entry, agent access and the history, without an approval. Values of other entries still need theirs.
- A chip can be cleared, and a virtual machine can lose its own when it is moved. Setup asks for an encrypted backup.
- The chip does not help if somebody steals the whole computer and its disk is not encrypted.

### Service

- A systemd service with its own account, started when something connects. Its folder can be read only by that account. It has no network access and as few rights as possible. A small helper with its own account, which cannot read the vault, sends the requests for broker-only entries.
- **Sessions** use the first process of the terminal and its start time, as on a Mac.
- **Sleep** is noticed from the difference between two system clocks.
- **Screen lock** is known on GNOME and KDE. Any program of the user can report the screen as unlocked, so "locked" ends sessions, but "unlocked" is only a hint. Another user can fill the system's bus with messages, so that the service gets no answer in time. Somebody who was away then still counts as away. For everybody else the state is not known. Where the state is not known, including over SSH, `session` entries ask every time.
- Systems without systemd are refused in v0.8.2.

### Agent access and allowed programs

A Mac checks that Codex or Claude Code is signed by its maker. **Linux has no such signature**, and these programs are usually in the user's own folder, where any program can change them.

- An agent rule therefore names the folder and the credential, but cannot prove which agent is asking. The command and every prompt say "agent not verified".
- Every use by an agent needs an approval, also of an `open` credential. The MCP server has only the terminal of the agent, which could answer there, read along or show another text. So it never asks there.
- **In v0.8.2, decided by the user: `secret approve`.** The user runs it in a terminal of their own.
  - The agent's request waits in the service. `secret approve` shows its text, written by the service: which credential, which agent (not verified), what it does, and in which folder. If none waits yet, it waits for one.
  - It approves or refuses one request, with any way the user has set up. There is no "approve all". The approval is signed for exactly that request, so another one cannot take its place meanwhile. The service only remembers it, and acts when the agent's own connection goes on. If that is gone, nothing happens.
  - The result goes only to the connection that asked, never to `secret approve`. The agent gets what it gets on a Mac: chosen fields, the outcome of a change, or a sign-in code, which it sees. It never gets a password.
  - One approval is for one use. `--minutes` is refused on Linux.
  - A request ends when its time is over, the agent stops, access is revoked, or the vault locks.
  - The time is 3 minutes, less than the agents wait themselves: by default, the current Codex waits 5 minutes, and Claude Code at least 30 for a local server. A cancelled call ends the request at once. So does stopping `secret approve` while it waits for a key, finger or passphrase. An agent that gives up without saying so leaves it until its time is over. If a change was approved but nobody read its outcome, the next prompt for it says so, as on a Mac.
  - Requests of agents have their own limit and their own pause after refusals. Otherwise an agent could hold up the user's own commands.
  - While a vault without a chip is locked, the agent is told so, and the user opens it with `secret approve`.
  - Not on a Mac: its service refuses these messages.
- **What stays possible:** another program of the user can start `secret approve` in a hidden terminal and catch a touch or finger meant for something else, or use a passphrase that it has learned. The release notes say this.
- Everything else stays: fixed addresses, chosen fields, expiry, approval, and no tool that returns a password.
- An allowed program is recorded by its full path and the hash of its content. An update to it needs a new approval, unless it belongs to `root` in a folder only `root` can change.
- A script is refused as an allowed program, because the program that runs it could run anything. `secret run` checks the file again right before the start. A program of the user could still replace or change it in the moment after that, and then get the value. Starting the file that was checked, instead of its path, would not help, because its content can be changed too. The release notes say this.

### Installing

- `.deb` and `.rpm` packages, and an archive with an install script, for Intel and ARM.
- First systems: Ubuntu 24.04 and newer, Debian 13, and current Fedora. Others follow when they have been tested.
- WSL2 is refused. A Windows program of the same person can probably become its administrator without a password.
- The previous version is kept, and going back works as on a Mac. An older version refuses a vault it does not know.
- **An update takes the special permission from the old file before it replaces it**, and the kept version does not have it. A program that has the old file open could otherwise still start it and be recognised. `Integration/linux.sh` shows this, and runs the same steps as the installer will.
- Uninstalling first offers an encrypted backup or an export to the Secret Service (GNOME Keyring, KWallet), and says that other programs can usually read it there.

### What Linux does not stop

| Attack | Result |
|---|---|
| Another program reads the vault's files or uses a changed `secret` | Blocked |
| It starts the real `secret` for an `ask` entry | The user sees an unexpected prompt |
| It learns the passphrase | **Possible, and then it can approve everything.** A security key prevents this |
| It reads the PIN typed for a security key | **Possible.** Then it needs only the plugged-in key and a touch |
| It shows false text while the user touches the key | **Possible** |
| It starts the real `secret` in a hidden terminal and catches a touch or finger meant for something else | **Possible.** The request approved may not be the one the user saw |
| It pretends to be Codex or Claude Code | **Possible.** It gets only what the rule allows |
| It uses `open` entries, or a `session` entry in the same terminal | **Possible**, as on a Mac |
| It reads a value from a program started by `run` | **Possible**, as on a Mac |
| `root`, or somebody with that password | **Possible** |

## Windows

### The main difference: Windows cannot recognise the real `secret`

On Windows, whoever starts a program gets full control over it. Another program of the same user can start the real, signed `secret` and change it while it runs. Checking its file, signature or process number therefore proves nothing. The ways around this are only for antivirus makers, or need a paid signing account.

So on Windows the service **trusts no caller**. It only knows which user is asking:

- The vault stays out of reach, in the service's own account.
- **The approval is the wall.** The service itself shows the request, checks the approval and binds it to exactly that request.
- **Broker-only entries are the strongest kind.** The service sends the request to the website itself and never gives the password to a program, as on the other systems.
- A value released for `run` or `get` goes to a program that another program of the same user may be able to read. Setup, the README and `secret add` recommend broker-only on Windows.
- `secret` still limits who can open its own process. That stops simple attempts, and is not counted as protection.

### Asking the user

**The window for Windows Hello and security keys is weaker than on a Mac.** Windows draws it in the user's own account (`CredentialUIBroker.exe`).

- A program running as the user can read what is being signed there. This was seen on Windows Server 2022: it finds the hash, though not the challenge.
- **Not verified:** whether such a program can change what is signed, and so forge an approval. Nobody may claim that it cannot.
- On a Mac, that window is isolated.
- The screen that shows the request first is separate, and held against the same programs on GitHub's computers. The service takes answers only from its own helper.

The user decided on 2026-12-24 to offer it like this, with these limits in setup, the README and the release notes. Setup shows them before it makes a key.

1. A small helper, started by the service, shows the request on a separate screen that the user's programs cannot draw on, read or type into, similar to the administrator prompt.
2. The user confirms with **Windows Hello** (face, fingerprint or PIN) or a security key. It signs the exact request, and the service checks the signature.
3. Without Hello or a key, the user types the passphrase, only on that separate screen.

- Hello through the system's WebAuthn functions and Linux security keys give the same kind of signature. The check is written once in `VaultCore`. This needs Windows 11 22H2 or newer.
- **Hello works only on the normal screen** (tried on Windows Server 2022 and 2025 and Windows 11). Decided by the user on 2026-12-24: the separate screen shows the request first, the user clicks there, and only then Windows asks for Hello or the security key on the normal screen. What the key signs is new for each request, works once and only briefly, and leaves the service only after the click, for nobody but the small helper and Windows. If Hello fails on a real or virtual computer, it is left out, and security key and passphrase stay. `WindowsHello.isOffered` in the code is the one place for that.
- **Setting up or changing a way to approve** needs a program with an administrator's rights. It talks to the service over a connection that only administrators can open, and names only the user and the change. The service does the rest on the separate screen: the new key is made, signs once, and the person confirms what will change. So the normal `secret` takes no part, and no key or passphrase passes through any other program.
- **Hello only from the user's own account**, decided by the user on 2026-12-24. If another administrator's account does the setup, the service offers a security key or a passphrase. It compares the two accounts as Windows reports them.
- **Users who are administrators themselves are warned, not refused**, decided by the user on 2026-12-24. Setup, the documentation and `doctor` say that a harmful program in such an account can sometimes become administrator without asking and then get around `secret`, and that a standard account is safer.
- **A second small service** starts the helper, because only the system's own account can. It has two rights for that, accepts nothing but the user's number from the vault's service, and never sees a text or an answer. The helper itself has no rights left.
- A program can still imitate the whole screen and learn a passphrase. It cannot use it without the real screen appearing, but it can try to trick the user there again.
- Nothing can be approved over Remote Desktop or SSH, nor while the computer is locked, but `open` entries work. A trial could not show that the separate screen holds in a Remote Desktop session.
- A screen reader of the user cannot read the separate screen, because it is one of the user's programs.

### Keys

- **With a security chip (TPM):** the index key is encrypted with a key in the chip that belongs to the service's account.
- **Without one:** the passphrase locks the vault, as on the other systems.
- Clearing the chip, which some updates of its own software need, makes the vault unreadable. Setup asks for an encrypted backup and says why.

### Service

- A Windows service with its own account, only the rights it needs, and a folder only it and administrators can open. The part that shows the request needs more rights, so it is separate and very small.
- **A third service sends the requests for broker-only entries.** It has its own account, which cannot open the vault, and only the vault's service can talk to it. For each request it starts a helper with almost no rights, which sees only that request. Windows does not make a safe connection for a service that may write only its own files, so this one lacks that limit, and its helper runs at the lowest level instead. `Integration/windows.ps1` lets such a helper attack the other helpers, the service and the vault.
- Programs reach it through a local connection that refuses other computers. `secret` checks that it is talking to the real service before it sends anything.
- Locking the screen, signing out and sleep lock the vault or end approvals. The small service that starts the screen also says whether the user sits at the computer.
- **Sessions** belong to the shell that started `secret`: its process, start time and sign-in. They end when it closes. Another program of the user can pretend to belong to it, so on Windows an open session protects against mistakes, not attacks. Choosing `session` says so. Production entries still ask every time.
- `secret run` starts the program and waits for it, because Windows cannot put one program in the place of another. It never takes a program from the current folder by itself. It refuses `"`, `%` and line breaks for batch files such as `npm.cmd`, because Windows has no safe way to hand them over.
- A copied password is left out of the clipboard's history and is not sent to other devices, as far as programs respect Windows' marks for that. Any program of the user can read it until it is cleared.
- Saving uses its own way of replacing files, with a check after a crash. Windows treats upper and lower case as the same and reserves some names, which is tested.

### Agent access and allowed programs

- An agent rule names the folder and the credential. As on Linux, prompts say "agent not verified", even if the program is signed.
- Allowed programs prevent mistakes, not attacks. They are recorded by path and by signature or the hash of their content.

### Installing

- MSI installers for Intel and ARM, also offered through `winget`.
- The previous version is kept, and going back works as on a Mac.
- Without a paid certificate, Windows warns about an unknown publisher. The free signing service for open-source projects is applied for. The README explains the warning and how to check the download.
- Uninstalling first offers an encrypted backup or an export to Windows Credential Manager, and says that other programs of the user can read it there.

### What Windows does not stop

| Attack | Result |
|---|---|
| Another program reads the vault's files | Blocked |
| It asks for an `ask` entry | The user sees an unexpected request on the separate screen |
| It takes over the real `secret` after an approval | **Possible.** It gets that one value, but not the vault |
| It wants the password of a broker-only entry | Blocked. It can still ask for the approved website request |
| It uses `open` entries | **Possible**, as on a Mac |
| It uses a `session` entry while the session is open | **Possible** from any program of the user |
| It imitates the approval screen | **Possible.** It can learn a passphrase, but nothing from Hello |
| It reads what is signed in Windows' own window | **Possible** |
| It changes what is signed there, to forge an approval | **Not verified** |
| It pretends to be Codex or Claude Code | **Possible.** It gets only what the rule allows |
| An administrator | **Possible** |

## The three systems compared

| | Mac | Linux | Windows |
|---|---|---|---|
| Vault out of reach of the user's programs | Yes | Yes | Yes |
| Recognises the real `secret` | Yes | Yes, outside agent sandboxes | No |
| Best approval | Touch ID | Security key or fingerprint | Windows Hello or security key |
| Where the passphrase is typed | Protected window | Terminal | Separate screen |
| Window for the finger, face or key | Isolated | Terminal | In the user's own account. Forging an approval there is not ruled out |
| Knows which agent asks | Yes | No | No |
| `session` entries | Only that terminal | Only that terminal. Asks every time where the screen lock is unknown | Any program of the user can join |
| Strongest kind of entry | Broker-only | Broker-only | Broker-only, sent by the service |

## Tests

- The shared tests run on all three systems, and the Mac tests stay unchanged.
- Each system has its own attack checks, run on GitHub's computers with made-up entries: read the vault, change or copy `secret`, load code into it, read its memory, imitate the caller, replay an approval, and use a session from another terminal.
- Installing, updating, going back and uninstalling run on a fresh system for every pull request.
- A crash after every step of a save or an update loses no credential.
- Made-up names, values and passphrases are searched for in every file, log and error.
- **Live check** by the user in virtual machines on their Mac: Ubuntu, which is free, and Windows for ARM, which needs a licence. Hello can be tried there only with a PIN, if at all. Real chips, security keys and fingerprint readers that nobody has tried are listed as untested.
- An independent review of the security parts before each release.

## Delivery

One pull request per step, tests first, each leaving `main` working. Linux and Windows are released separately, so one does not hold up the other. Until its release, a system's program is built and tested but not offered for download.

**1. Shared preparation**, without a change on a Mac: the interfaces, commands without system code, network rules, checking security-key signatures, and PowerShell completion.

**2. Both systems in parallel:**

| Step | Linux | Windows |
|---|---|---|
| a | Service, connection and recognising `secret` | Service, connection and recognising the user |
| b | Files and keys, with and without a chip | Files and keys, with and without a chip |
| c | Security key, passphrase, fingerprint | Separate screen, Hello, security key, passphrase |
| d | Modes, sessions, screen lock and sleep | Modes, sessions, screen lock and sleep |
| e | `run`, broker, MCP, agents, allowed programs | The same, with website requests sent by the service |
| f | Packages, update, going back, export, uninstall | MSI, update, going back, export, uninstall |
| g | Attack checks, documentation, independent review | Attack checks, documentation, independent review |

**3. Release** of each after its live check and the user's yes.

### Uncertain points

Each is the first test of its step, written against the real code.

| Step | Must be shown | If not |
|---|---|---|
| Linux a | No program can gain the group by loading code, with a debugger or through `/proc`, also after it was given up | **Stop and ask the user.** The design rests on this |
| Linux a | What happens inside Codex, Claude Code, Docker and Flatpak | Clear message, nothing weaker |
| Linux b | The encrypted key survives a system update | The passphrase locks the vault |
| Linux c | A changed or repeated request and a missing touch are refused | **Stop and ask the user** |
| Linux c | The service may use the fingerprint reader for the user | No fingerprint. Key and passphrase stay |
| Linux d | Screen lock on GNOME and KDE | `session` asks every time there |
| Windows b | Only the service's account can use the key in the chip | The passphrase locks the vault |
| Windows c | Other programs cannot see, close or type into the separate screen, also with several monitors and a locked computer | **Holds** on GitHub's computers, against another user and against programs of the same user. Several monitors are untested |
| Windows c | Another program cannot press Hello's buttons or reuse its answer | It can press buttons on the normal screen, but not answer for the person. **Decided:** the separate screen comes first, see "Asking the user" |
| Windows c | A program that controls the normal `secret` cannot get its own key confirmed during setup | **Stop and ask the user** |
| Windows c | What a security key signs stays in the protected part | **Does not hold.** A program of the user can read the hash in Windows' own window. **Decided:** offered with a clear warning |
| Windows c | A program of the user cannot change what is signed there, and so forge an approval | **Not verified.** Said in setup, the README and the release notes |
| Windows c | Approving over Remote Desktop | **Refused.** The refusal is not tested |
| Windows c | A program of a user who is an administrator can become one without asking | **Decided:** a warning, no refusal |
| Windows c | Another administrator's account does the setup | **Decided:** no Hello, only security key or passphrase |
| Windows b | Replacing a file while an antivirus program has it open | Try again, then report it. The old file stays |
| Windows f | Swift programs can be packaged for ARM | Intel first. Windows on ARM can run Intel programs, which is then tested |

**Not tested.** Windows 11 for ARM does not start in a virtual machine on the Mac used here, and GitHub's computers have no chip, no Hello and no security key. So v0.8.3 marks these as untested, and this is the list for whoever has such a computer:

- Whether a program of the user can change what is signed in Windows' own window, and so forge an approval.
- Windows Hello with a face, a finger or the PIN.
- Keys in a real security chip (TPM).
- Real security keys and fingerprint readers.
- What is special to Windows 11, and a standard user with UAC.
- That approvals are refused over Remote Desktop, because GitHub's computers offer no such session.
- The installer for ARM.

In detail:

- Hello for the helper, which runs in the system's account: whether it answers at all, and where its PIN window appears. If it fails, Hello is left out.
- Whether Hello offers ES256 without a chip, and what Windows says if it offers only RS256.
- Whether Windows marks keys that can be copied to other devices.
- A real chip: keys, a cleared chip, and whether new keys can be made afterwards.
- A real security key, with and without a PIN.
- Several monitors, high contrast, large text and a keyboard for another language.
- Remote Desktop: that it is refused, also when somebody signs in like that during a question.

The installer has to register the service's messages for Windows' log, and to add the programs to those that Windows leaves out of its error reports.

If a chip cannot be used and the passphrase is not possible either, setup refuses the computer.

All attack checks run as a normal user without administrator rights, because GitHub's Windows computers run everything as an administrator. GitHub's computers have no security keys or fingerprint readers, so these use a software stand-in in tests.
