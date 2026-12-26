# secret

A command line tool for macOS and Linux that lets your programs and coding agents use passwords and API tokens without pasting them into files, prompts or shell history.

- **Run programs with credentials.** `secret run` passes a value to one command as an environment variable.
- **Give agents limited access.** An agent can check a token, read chosen fields or make a change you defined. The MCP tools never hand it the credential. The only sign-in secret it can receive is a one-time code, if you allow that.
- **Keep other programs out.** A background service keeps every credential in one encrypted vault, under its own system account, and checks every approval itself.
- **Choose how often to approve.** Each credential asks every time, once in a terminal, or never. You approve with Touch ID, or on Linux with a security key or fingerprint reader, or with a passphrase.
- **Sign in.** A login keeps a username, password and authenticator code under one name. Each part needs its own approval.
- **Recover them.** One encrypted file backs up everything.

It needs macOS 13 or later, or [Linux](#linux) with systemd. [Windows](#windows) comes with v0.8.3. It is free, open source and works without an Apple Developer account.

**Contents:** [Install](#install) · [Linux](#linux) · [Windows](#windows) · [Quick start](#quick-start) · [The vault](#the-vault) · [How often to approve](#how-often-to-approve) · [Logins](#logins) · [Authenticator codes](#authenticator-codes) · [Agent access through MCP](#agent-access-through-mcp) · [Agent guides](#agent-guides) · [Projects](#projects) · [Everyday commands](#everyday-commands) · [Back up and restore](#back-up-and-restore) · [Login Keychain protection](#login-keychain-protection) · [Checks for scripts](#checks-for-scripts) · [Contributing](#contributing)

## Install

This is for a Mac. For Linux and Windows, see below: [Linux](#linux), [Windows](#windows).

Download a release, check it and install it:

```sh
version=0.8.4
file=secret-$version-macos-universal.tar.gz
curl -fLO "https://github.com/prodigy4440/secret/releases/download/v$version/$file"
curl -fLO "https://github.com/prodigy4440/secret/releases/download/v$version/$file.sha256"
shasum -a 256 -c "$file.sha256" && tar -xzf "$file"
cd "secret-$version-macos-universal" && ./install.sh
```

The checksum shows that the download is complete. To see that GitHub built the file from this repository, use the [GitHub CLI](https://cli.github.com) before you extract it. This works for v0.8.0 and later:

```sh
gh attestation verify "$file" --repo prodigy4440/secret
```

See [all releases](https://github.com/prodigy4440/secret/releases) for newer versions. The program runs on Apple Silicon and Intel. It has a free ad hoc signature and is not notarized by Apple. If macOS blocks it, build it from source with Xcode:

```sh
git clone https://github.com/prodigy4440/secret.git
cd secret && ./install.sh
```

Both ways install `~/.local/bin/secret`. Make sure `~/.local/bin` is on your PATH, then run `secret doctor`. `./smoke.sh` tests saving, reading and deleting with a throwaway entry.

## Linux

Linux is new in v0.8.2. Most commands work as on a Mac, and this section says what differs. The rest of this README describes a Mac.

It needs systemd 250 or later and is tested on Ubuntu 24.04, Debian 13 and Fedora 42, for Intel and ARM. WSL, containers and systems without systemd are refused, because credentials would not be safe there.

### Install on Linux

Choose one file:

```sh
version=0.8.4
file=secret_${version}_$(dpkg --print-architecture).deb    # Debian and Ubuntu
file=secret-$version-1.$(uname -m).rpm                      # Fedora
file=secret-$version-linux-$(uname -m).tar.gz               # The portable archive
```

Download and check it:

```sh
curl -fLO "https://github.com/prodigy4440/secret/releases/download/v$version/$file"
curl -fLO "https://github.com/prodigy4440/secret/releases/download/v$version/$file.sha256"
sha256sum -c "$file.sha256"
gh attestation verify "$file" --repo prodigy4440/secret    # Optional: GitHub built it from this repository
```

Install it, then set up your user:

```sh
sudo apt install "./$file"                                  # Debian and Ubuntu
sudo dnf install "./$file"                                  # Fedora
tar -xzf "$file" && cd "${file%.tar.gz}" && ./install.sh    # The portable archive
sudo secret service enroll "$USER"
```

The packages also bring what the security chip, security keys and fingerprint readers need. With the archive, install that yourself: `fido2-tools`, `fprintd`, and the TPM libraries of your system (`tpm2-tss` on Fedora). Its script asks for the user itself, so you can leave out the last command.

The packages have no signature of their own, only the attestation.

### The service on Linux

There is no login Keychain on Linux, so every credential is in [the vault](#the-vault), and nothing works without the service. It runs under its own account, without network access.

`sudo secret service enroll USER` sets up a user, and later adds or removes ways to approve:

| Way | Good to know |
|---|---|
| Security key (FIDO2) | The safest one. It needs a touch each time |
| Fingerprint reader | Only at the computer itself, not over SSH |
| Passphrase | Works everywhere. You type it in the terminal, where another program of yours could learn it |

If the computer has a security chip (TPM 2.0), the chip protects the vault. Without one, the passphrase also locks it. **If the chip is cleared or you forget that passphrase, only `secret backup` helps.**

**Security keys, fingerprint readers and security chips were tested only with simulated ones**, not with real hardware.

| Command | Purpose |
|---|---|
| `secret service status` | Version, number of credentials and whether the service works |
| `secret service check` | Test an approval without using a credential |
| `sudo secret service downgrade` | Go back to the previous version |
| `secret service export` | Copy everything to the keyring of the desktop, where other programs can usually read it |
| `secret service uninstall` | Offer a backup or an export, then remove `secret` or say how |

To update, install the newer package, or run `./install.sh` from the newer archive.

### Agents on Linux

Set up [agent access](#agent-access-through-mcp) as on a Mac. **But on Linux, every use by an agent needs its own approval, even for an `open` credential.** `--minutes` is refused. You approve in a terminal of your own, never in the agent's:

```sh
secret approve
```

1. The agent asks to use a credential. Its request waits for up to 3 minutes.
2. `secret approve` shows which credential, which agent, what it wants to do and in which folder. You approve or refuse this one use.
3. The service does it, and the agent gets only the result, such as the fields you chose.

The agent never sees a stored password or token. **It does see a one-time code**, if you allowed that and approve it. You can also start `secret approve` first, and it waits for a request.

Linux cannot show which program is asking, so every prompt says "agent not verified". Approve only what you expect at that moment.

### Whether you are there

A `session` credential works without a new approval only while the service knows that you are at the computer and the screen is unlocked. It can tell this on GNOME and KDE. Everywhere else, such as over SSH, `session` asks every time.

Sessions end when the screen locks, the computer sleeps or you run `secret lock`. A vault that is locked with a passphrase then locks again too, unless it has an `open` credential. Where nobody can tell whether the screen is locked, it locks after at most 15 minutes.

Waking from sleep and kernels older than 6.5 are untested. On a computer that several people use, another user can keep the service from finding out whether you are there. You are then asked again. It never makes it look as if you were there when you are not.

### What Linux does not stop

Other programs cannot read the vault, change `secret` or fake an approval. These things stay possible for **a program running as you**:

- It can start the real `secret` in a hidden terminal and catch a touch or finger meant for something else.
- It can show a false question in a terminal and learn your passphrase, and then approve everything. A security key prevents this. It can learn the PIN of the key too, but then still needs the key and a touch.
- It can use `open` credentials, and `session` credentials in the same terminal.
- It can read a value that `run`, `get` or `copy` gives to a program. Prefer broker-only entries.
- It can pretend to be Codex or Claude Code, and ask for what that agent may use.

`root` can do everything.

## Windows

Windows is new in v0.8.3. Most commands work as on a Mac, and this section says what differs. **It protects less than a Mac**, so read [what Windows does not stop](#what-windows-does-not-stop) first.

### Install on Windows

1. You need [Microsoft's Visual C++ Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist), version 14.44 or newer, for [Intel](https://aka.ms/vc14/vc_redist.x64.exe) or [ARM](https://aka.ms/vc14/vc_redist.arm64.exe). Another program may have installed it already. Without it, the installer stops, changes nothing and says where to get it.
2. Download the installer from the [releases](https://github.com/prodigy4440/secret/releases) and check it, in PowerShell:

   ```powershell
   $file = "secret-0.8.4-windows-x64.msi"      # Or secret-0.8.4-windows-arm64.msi for ARM
   (Get-FileHash $file).Hash -eq (Get-Content "$file.sha256").Split(" ")[0]    # Has to say True
   gh attestation verify $file --repo prodigy4440/secret                       # Optional: GitHub built it from this repository
   ```

3. Open it. It has no signature, so Windows warns about it: SmartScreen may stop it first, and the question for an administrator names an unknown publisher.
4. Open a new terminal with "Run as administrator" and set up the user who will use it. That user has to be signed in at the computer:

   ```powershell
   secret service enroll USER
   ```

If the installation fails, Windows shows only a general message. The reason is in the Event Viewer, under Windows Logs > Application, from the source SecretVault.

To update, open the newer installer. To remove `secret`, run `secret service uninstall` first, which offers a backup, and then remove it in Windows' settings. Your credentials stay on the computer, encrypted, until you delete them with `secret service uninstall --delete-credentials`.

### Approving on Windows

You approve with **a passphrase on a separate screen**. It appears by itself, says what is asked for, and belongs to the system: your other programs cannot read it, draw on it or type into it. You cannot approve anything over Remote Desktop or SSH, or while the computer is locked.

If the computer has a security chip (TPM) that `secret` can use, the chip protects the vault. Without one, the passphrase also locks it. **If the chip is cleared or you forget that passphrase, only `secret backup` helps.** There is no export to Windows Credential Manager.

Set up [agent access](#agent-access-through-mcp) as on a Mac. **Every use by an agent needs its own approval**, even for an `open` credential, and `--minutes` is refused. The question appears on the separate screen and waits for up to 3 minutes. The agent never sees a stored password or token. **It does see a one-time code**, if you allowed that and approve it.

**Windows Hello and security keys come later.** Windows asks for them in a window of your own account, where another program of yours can change what is being approved.

### What Windows does not stop

Other programs cannot read the vault's files or approve anything. These things stay possible for **a program running as you**:

- It can take over the real `secret` after you approved something, and get that one value. Prefer broker-only entries, where no program on your side gets the value.
- It can use `open` credentials, and `session` credentials while a session is open anywhere.
- It can imitate the approval screen and learn your passphrase. It still cannot approve anything without the real screen appearing.
- It can pretend to be Codex or Claude Code, and ask for what that agent may use. Every question says "agent not verified".
- If your account is an administrator, it can sometimes become administrator without asking, and then get around `secret`. **Use a standard account.**

An administrator can do everything. Some websites inside a company do not work with broker-only entries, because Windows refuses a certificate if it cannot find out whether it was withdrawn.

**Not tested:** a real coding agent, security chips, Remote Desktop, a locked computer with Windows 11, opening the installer with a double click, Windows 10, Windows 11 for Intel, and several monitors. The rest is tested on GitHub's computers, with Windows Server 2022 and 2025 for Intel and Windows 11 for ARM.

## Quick start

```sh
secret set app/dev/key                                  # Type the value, hidden
secret list app/
secret run --env API_KEY=app/dev/key -- ./my-app
secret delete app/dev/key --yes
```

Names look like paths and are not secret. `set` replaces an existing value, while `add` and `generate` never do. Type values only in a private terminal.

`run` gives the values to the command and everything it starts, along with your other environment variables, so only run programs you trust. `get` prints the value, so avoid it in agent sessions.

**Set up [the vault](#the-vault) next.** Without it, credentials are saved in your login Keychain, under the service `local.secret.cli.v1`, where other programs running as you can ask for them.

## The vault

A background service keeps your credentials in one encrypted vault. It runs under its own macOS account, so other programs cannot open the vault's files, and it checks every approval itself. Names, descriptions, addresses and history are encrypted too.

```sh
secret service install
secret backup ~/Documents/secrets.backup
```

`install` explains what it creates and asks for your administrator password. You choose how to approve, and how often. It then offers to move the credentials from your login Keychain into the vault. `~/.local/bin/secret` becomes a link to a protected copy.

It needs System Integrity Protection, but no Apple Developer ID. How you can approve depends on the Mac:

| Mac | Touch ID | Passphrase |
|---|---|---|
| With Touch ID | Yes | If you want one |
| With a security chip, without Touch ID | No | Yes |
| Without a security chip | No | Yes, and it also locks the vault |

**Only Macs with Touch ID were tested on real hardware.** The other two kinds were tested with a simulated Mac.

After that, new credentials go into the vault. Use `--keychain` with `add`, `set`, `generate` or `import` to keep one in the login Keychain. `secret list` marks the ones in the vault `(isolated)`.

| Command | Purpose |
|---|---|
| `secret vault import` | Show what would move from the login Keychain. Add `--apply` to move it |
| `secret service status` | Version, number of credentials and whether the service works |
| `secret service check` | Test an approval without using a credential |
| `secret service update` | Approve a new version. `./install.sh` does this for you |
| `secret service downgrade` | Go back to v0.7.0 with your credentials |
| `secret service enroll` | Change how you approve, also after you change your fingerprints |
| `secret service uninstall` | Remove the service |
| `secret move NAME... --to keychain` | Move credentials back |

`import` copies each credential, checks that it opens, and only then deletes the original. You can interrupt it and run it again. What cannot move stays where it is, with the reason. Agent access to moved credentials ends, so allow it again. Programs could read these credentials until now, so replace important ones at their provider.

**Make a backup.** The key of the vault stays in this Mac's security chip and cannot be copied. If the Mac is lost or repaired, only `secret backup` can bring your credentials back.

### Touch ID or a passphrase

Touch ID is the safer choice. **A program on your Mac can show a false window and learn a passphrase, but it cannot copy a fingerprint.** If you set up both, either one is enough, so the vault is only as safe as the weaker one.

- Type the passphrase only into the window that `secret` opens. `secret` never asks for it in the terminal.
- After 3 wrong tries, each further one has to wait, up to 15 minutes.
- Use a different passphrase for backups.
- To change how you approve, run `secret service enroll`. It needs your administrator password, so a program cannot add its own way.
- On a Mac with a security chip, `enroll` also replaces a forgotten passphrase. **Without a chip, nothing can.** Only a backup helps then.
- Neither works over SSH, because nobody could see the prompt.

**On a Mac without a security chip**, the first command after each start asks for the passphrase to open the vault. Whoever copies such a vault can try to guess the passphrase, so choose a long one.

### Update

**From v0.7.0, make a backup first**, with `secret backup FILE` and before you run anything below. v0.7.0 cannot read newer ones.

Extract the new release and run this inside its folder:

```sh
./install.sh
```

If you use the service, this also updates it and converts what it has stored. The service accepts only the exact version you approved, so it shows the version and code hash and asks for your password. Then it offers to move what is still in the login Keychain into the vault. This needs an administrator of the Mac. For scripts, `./secret service update --no-import` leaves out that question.

If the new version does not start or cannot read your credentials, the old one is put back. Then restart open agent sessions.

**From v0.7.0**, the update puts your isolated credentials into the encrypted vault. They keep asking every time until you [choose otherwise](#how-often-to-approve), and agent access stays. The older files, with readable names, stay for at least 14 days in case you go back. `secret vault forget-old` deletes them now. It needs your approval, and names credentials that only they still have.

### Go back to v0.8.0

Run `./install.sh` from the v0.8.0 release. Nothing is lost, because both versions store everything in the same way. The exception is a login with [addresses](#logins): v0.8 cannot use its password. Remove them first with `secret login edit NAME --start ""`.

### Go back to v0.7.0

```sh
secret service downgrade      # Shows what changes, then goes back
```

The update keeps a copy of v0.7.0 that only an administrator can change, and this installs it again. If v0.7.0 does not work, this version returns. Without a copy, or if other users of this Mac also have credentials, the command only prepares yours and says what is left to do. v0.7.0 then runs for everyone on this Mac.

New and changed credentials come along. **All agent access ends**, every credential asks each time, and limits to certain programs no longer apply. Expiry dates and decoys are left out. It needs Touch ID, because v0.7.0 knows no passphrase. If it was only prepared, `secret service downgrade --cancel` ends that. v0.7.0 refuses to start on the vault without this preparation.

After you return to v0.8.0 or later, the vault from before is kept too, still encrypted. It stays if it could have the only copy of a credential, for example one that you deleted with v0.7.0. If you went back more than once, a credential that you delete can also remain in the oldest of these. The same goes for an older credential with the same name as a new one. Run `secret vault forget-old` to remove every copy.

Versions before v0.7.0 do not know logins and codes. Do not go back that far while you have any.

### Move to a new Mac

1. On the old Mac, run `secret backup FILE` and copy the file.
2. On the new Mac, install `secret` and run `secret service install`.
3. Run `secret restore FILE`, then the same with `--apply`. Each credential keeps how often it asks.
4. Allow agent access again. It is not part of a backup.

### Remove

Run `secret move NAME... --to keychain` for the entries to keep, then `secret service uninstall`. It refuses to delete remaining credentials until you type a sentence that says how many will be lost. Authenticator codes cannot be moved out, so set them up elsewhere first. A password with a username can be moved after you remove the username.

### What it protects

| Attack by a program running as you | Login Keychain | Vault |
|---|---|---|
| Read a credential from storage | Possible after a Keychain approval | Blocked |
| Change agent access or history | Possible | Blocked |
| Use a modified copy of `secret` | Possible | Blocked |
| Fake or reuse an approval | Possible | Blocked |
| See names, descriptions and history by running `secret` | Possible | **Still possible.** It sees no values |
| Use a credential that is `open` | Possible | **Still possible.** You see a notice later |
| Use a `session` credential in a terminal where you approved it | Possible | **Still possible** until the session ends |
| Start the real `secret` and wait for you to approve | Possible | **Still possible.** Read the prompt |
| Read a value given to a program by `run`, `get` or `copy` | Possible | **Still possible.** Prefer broker-only entries |
| Show a false window to learn your passphrase | Possible | **Still possible.** Touch ID avoids this |
| Replace your shell's `secret` command, or record typing | Possible | **Still possible** |
| Use your administrator password | Possible | **Still possible** |

- Approve only what you started yourself. The prompt says what will happen, but not which program asked. For `run`, it shows only the file name of the program that will get the value, and a different program can have the same name.
- **A stolen Mac or a copied disk** shows no value, name or history, if the Mac has a security chip and the older files of v0.7.0 are gone. The login Keychain and your account's own history are not part of the vault, so also turn on FileVault.
- After you add or remove a fingerprint, no new Touch ID approval works until you run `secret service enroll`. An agent approval you gave with `--minutes` can still last until its time is up.
- `secret` overwrites values in memory where it can, but does not promise that no copy remains.

Check these claims on your own Mac by running `Integration/attack.sh --live` from a checkout. It tries to read or change the service's files, connect from other programs, pretend to be the service and attach a debugger, and changes nothing. Faked and reused approvals are covered by the unit tests. It asks for your administrator password, so review the script first: a program running as you could have changed your checkout.

### Build your own version

A fork gets the same protection without an Apple account. Change what you like, then run `./install.sh` from the checkout. It updates an existing service. Without one, run `secret service install` afterwards. The service then accepts your build and refuses every other one, including the official release. If you distribute a fork, change the names and folders at the top of `Installer` in `Sources/VaultMac/Install.swift`, and the folder in `install.sh` and `install-binary.sh`, so that both can be installed.

## How often to approve

Each credential in the vault has a mode:

| Mode | What happens | Good for |
|---|---|---|
| `ask` | You approve every use | Production, codes and anything valuable |
| `session` | You approve once, then that terminal can use it until the time is up | Everyday development |
| `open` | It never asks | Scripts that run while you are away |

```sh
secret vault default session --minutes 15        # For credentials you add from now on
secret edit app/dev/key --mode session --minutes 60
secret edit app/prod/key --mode ask
secret edit app/ci/token --mode open
secret info app/dev/key                          # Its mode, expiry date and last use
secret lock                                      # End every session and agent approval now
```

Setup asks for the default and suggests a session of 15 minutes. Changing it later does not change existing credentials. A looser mode needs your approval, a stricter one does not. Production names and authenticator codes always ask. So do changing, deleting, moving and backing up.

**A session belongs to one credential in one terminal.** It ends when the time is up, the terminal closes, the screen locks, the Mac sleeps, you switch users, or you run `secret lock`. A command without a terminal, as agents often start them, asks every time.

**A session is a convenience, not a wall.** While it is open, any program in that terminal can use the credential, including an agent. So can a program elsewhere that can type into the terminal, for example through `tmux`, `screen` or macOS's Automation permission. Use `ask` for anything valuable.

- Set macOS to ask for your password immediately after the screen turns off (System Settings, Lock Screen). Some programs keep a Mac awake, and then only the locked screen ends your sessions.
- **Any program running as you can use an `open` credential.** `secret` tells you how often that happened, and `secret notices` shows the details. Program names there come from the caller and can be false.
- On a Mac without a security chip, an `open` credential keeps the vault's key in memory until the next restart or `secret lock`, even while the screen is locked.
- Agents that use [MCP](#agent-access-through-mcp) have their own rules, whatever the mode. For a credential in the login Keychain, `secret lock`, a locked screen or sleep does not end an agent's approval. It ends after its minutes, or when you revoke the access.

### Expiry dates

```sh
secret edit app/dev/key --expires 2027-03-01     # Or none
```

This is a note for yourself. `secret info` shows the date and whether it has passed. The credential keeps working, because only its provider can end it.

### Review

```
$ secret review
Agent access
  Expired         claude  app/dev/key  ~/Projects/app   since 2026-12-01
                  secret access revoke 1544995E-EC78-4EE5-8E7C-05DDF49CB1AC
  No folder       claude  app/dev/key  ~/Projects/gone
                  secret access revoke 0F0E7C0A-5D1B-4F57-A3A0-6E2B7C1D9A44

Expiry dates
  Expired         github/password  2026-12-20
  Soon            app/dev/key      2027-01-04, in 11 days

Not used for 90 days
  old/api-token  last used 2026-08-14
  old/other      no use recorded since 2026-09-01
```

`secret review` shows what may need your attention. It asks for no approval, shows no value and changes nothing. You decide what to do, and can copy the command that removes each access.

- **Agent access** that has expired, has no end, or is for a folder or credential that is gone. A folder also counts as gone if another one took its place, or if its disk is not connected.
- **Expiry dates** that have passed or come within 30 days. The date is the last day a credential works.
- **Credentials that were not used, changed or added for more than 90 days.** Recording starts when a credential enters the vault or is restored from a backup, so nothing appears here in the first 90 days.

Credentials in the login Keychain have no dates and no last use. If something cannot be read, the review names it and ends with status 1. Otherwise the status is 0, whether or not it found something. `--json` gives complete dates and IDs.

### Limit a credential to certain programs

```sh
secret edit app/dev/key --program /opt/homebrew/bin/terraform     # Repeat --program for more
secret edit app/dev/key --program /usr/bin/ssh --only             # Only this one from now on
secret edit app/dev/key --program any                             # Remove the limit
```

Only `secret run` with one of these programs can then use it. `get`, `copy` and `pick` refuse. `secret` checks the program's code signature just before it starts. A program without an identity from Apple or its developer must be allowed again after each update. Scripts and unsigned programs cannot be allowed. If you allow `python`, `node`, `sh` or a similar program, every script it runs can use the credential.

**This prevents mistakes, not a determined program**, which can read the environment of the allowed one while it runs. Only a [broker-only entry](#login-keychain-protection) keeps the value away from every program.

### Decoys

```sh
secret decoy add aws/root-key                    # A made-up value that opens nothing
secret decoy list                                # Asks for your approval
secret decoy clear                               # Clear the alerts, with your approval
```

A decoy looks like any other credential in `list`, `info` and `history`. When something asks for it, `secret` tells you in your terminal and in later prompts, because a program may be looking for credentials. It does not stop that program.

- Your shell can keep `secret decoy add NAME` in its history, where programs can read it. Leave out the name, and `secret` asks for it instead.
- If you put a real value into a decoy, it stays a decoy, and is not taken along when you go back to v0.7.0.

## Logins

A login keeps a username, password and optional [authenticator code](#authenticator-codes) under one name. This needs [the vault](#the-vault).

```sh
secret login add github                    # Asks for each part. Add --generate for a new password
secret login list                          # Names and usernames, without an approval
secret login github                        # What is saved
secret login github --password             # Approve, then it copies the password
secret login github --otp                  # Approve, then it copies the code
secret login edit github --username NAME
secret login edit github --start https://app.example.com/ --sign-in https://sso.example.com/realms/staff/
secret login rename github work/github
secret login delete github --yes
```

The password and the code always need separate approvals. `rename` and `delete` cover both parts with one, and end agent access to them.

The parts are normal isolated entries called `github/password` and `github/otp`, so other commands work on them too. A password in the vault becomes a login once it is called `NAME/password`. Use `secret rotate github/password` to change the password, and `secret otp add github/otp` to add a code later.

- **Usernames are visible without an approval**, like names and descriptions. So are addresses.
- **Addresses prepare for browser sign-in, which does not exist yet.** For now you can only [check them](#connect-a-browser). `--start` is the page that a sign-in begins from. `--sign-in` is the only place where the password may then be filled in, with every page below it. You can give up to 5. Without it, that is the start page. Setting them needs an approval, and `--start ""` removes them.
- Several sites can share one sign-in, such as Keycloak, and different groups of users can share its host. So include the whole path, such as `/realms/staff/`.
- v0.8 cannot use a password that has addresses, or restore a backup with one. Remove them before you [go back](#go-back-to-v080). v0.7.0 drops them when it changes the password.
- The login Keychain has no place for a username, so `secret move` refuses until you remove it with `secret login edit NAME --username ""`. The same goes for addresses.
- "Login Keychain" is the name macOS gives its own store, and has nothing to do with these logins. The options `--keychain` and `--to keychain` mean that store. Their old names, `--login` and `--to login`, still work.

### Connect a browser

This prepares for signing in for agents. **It fills in nothing yet.** It needs a Mac, the service and Google Chrome.

```sh
secret browser install                          # Lets Chrome start secret, and says how to add the extension
secret browser pair --name work                 # Then click the extension in the profile you want to connect
secret browser check github --browser work      # Opens the start page and says what is there
secret browser list
secret browser remove work
```

- **Each Chrome profile is connected on its own**, after you click the extension there and approve. Its extension keeps a key that it cannot read out, and proves it on every connection.
- **The page opens in a tab of its own**, which closes again. `secret` compares its address with those of the login, and tells you only the site, never the whole address.
- **It refuses if another program is attached to that tab**, such as the one that an agent controls the browser with. omp attaches to every new tab for now, so the check fails while it is active in the same profile.
- The first time, click the extension to let it see the sites of that login. It can see no others.
- Chrome warns that the extension can access the debugger. It only looks whether something is attached to its own tabs.
- `secret` checks that Chrome, signed by Google, has started it. That does not stop a malicious program that controls your Chrome.
- Backups leave out connected browsers. Connect them again on a new Mac.

## Authenticator codes

`secret` can work out the 6-digit codes that sites ask for when you sign in. This needs [the vault](#the-vault), which keeps the setup key and releases only the current code.

```sh
secret otp add github/otp       # Asks for the setup key, hidden
secret otp github/otp           # Approve, then it shows the code
secret otp github/otp --copy
```

When a site shows a QR code, choose the option to enter a key by hand, and paste that key. An `otpauth://` address works too. `secret` then prints a first code to finish the setup. If a site refuses your codes, check your Mac's clock.

The setup key is never shown again. `secret rotate NAME` replaces it, and `rename`, `edit` and `delete` work as usual. Codes cannot be used with `get`, `copy` or `run`, or moved to the login Keychain. An agent can only ask for one if you [allow it](#sign-in-codes-for-agents).

- `secret backup` includes your setup keys. That is the only way they can leave the service. Still keep each site's recovery codes somewhere other than this Mac.
- Keeping passwords and codes on one Mac is convenient, but someone who can approve there can get both. For your most important accounts, use a separate device or a passkey.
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

The agent calls `secret_otp` with the name and gets the code and how many seconds are left. Every code needs your approval, and the prompt names the agent, the code and the directory. An approval is never reused.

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

Every run asks for your approval, shows the chosen values and sends one request without retrying. The prompt closes after 30 seconds, or when the agent cancels or disconnects. If a prompt is declined or closed, the agent sees `access_denied` and nothing is sent. `operation_failed` also means nothing was sent. Otherwise it sees one of four outcomes:

| Outcome | Meaning |
| --- | --- |
| `succeeded` | The service answered with a 2xx status. The reply may be `empty`, or `withheld` if it could not be shared safely. |
| `rejected` | The service refused the request with a 4xx status other than 408. |
| `not_sent` | The request never left this Mac. |
| `unknown` | The change may have happened. This includes timeouts, server errors and redirects. Check the service before trying again. |

After an unknown result, the prompt for the same action and values starts with `REPEAT: earlier result unknown`. This warning lasts until that action succeeds or the MCP server stops. For an isolated credential it is kept on disk, so it also appears in later sessions. The audit log records the action name and outcome, but not the choices, body or response.

### Limits

Field and action limits apply to MCP only. `secret broker NAME` still prints the whole JSON response after your approval, so check which command an agent is running before you approve a prompt. Grant files for login Keychain credentials belong to your account, so an unsandboxed program running as you can edit them. The service keeps the grants for isolated credentials, where such a program cannot. Grants limit cooperating agents and are not a barrier against malicious ones.

After updating secret, restart open agent sessions. A v0.4.0 server that is still running refuses every request once a new grant exists, rather than ignoring its limits.

A grant binds an exact credential name, project directory device and inode, verified Apple code signature, and optional fixed broker URL. A zero minute duration asks on every request. Reuse up to 15 minutes applies to non-production checks and fetches. Production names always require fresh approval. For a credential in the vault, the service holds the approval and ends it on denial, `secret lock`, a locked screen or sleep. For one in the login Keychain, the agent's own `secret` process holds it, bound to the exact rule and Keychain modification time. It ends on denial, when the agent calls `secret_lock`, or after its minutes. Revoking or changing the entry invalidates it.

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

### Clean runs

A command also gets everything else in your terminal, such as other tokens. With `--clean-env` it does not:

```sh
secret run --clean-env --env API_KEY=app/dev/key -- ./my-app
secret run --clean-env --keep SSH_AUTH_SOCK dev -- ./deploy
```

It then gets only the credentials you name, each variable you add with `--keep`, and these if they are set: `HOME`, `USER`, `LOGNAME`, `SHELL`, `PATH`, `TMPDIR`, `TERM`, `TZ`, `LANG`, `LC_ALL`, `LC_COLLATE`, `LC_CTYPE`, `LC_MESSAGES`, `LC_MONETARY`, `LC_NUMERIC` and `LC_TIME`. `SSH_AUTH_SOCK` is not one of them, because it lets a program use your unlocked SSH keys. Keep it only for commands that need it.

**This is not a sandbox.** The command can still read your files, such as saved cloud logins, and the environment of many other programs you run, including your terminal. `PATH` is passed on as it is, so `secret` does not check which program it finds.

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

`secret history` shows the history of the vault and that of your account. Each line ends with `(service)` or `(your account)`. Other programs can edit the second kind.

Your account's history has local events from ~/.local/state/secret/audit.log. New events include attempt, success, denied, failed, rejected, unknown, skipped or injected. Injected means environment setup succeeded before exec. It says nothing about the child exit code. The log includes timestamps, action names and credential names. It omits command arguments, values, descriptions and most metadata lookups. Keep names non-sensitive. A missing outcome can indicate an interrupted process or a failed write. The local user can edit the log.

### Shell completion

For zsh, run `autoload -Uz compinit && compinit` if needed, then `eval "$(secret completions zsh)"`. Bash uses `eval "$(secret completions bash)"`. Fish uses `secret completions fish | source`. PowerShell uses `secret completions powershell | Out-String | Invoke-Expression`. Completion covers commands, options, credential names, `.secret.toml` profiles, agents and grant IDs. It reads names only, never prompts and is not logged.

## Back up and restore

```sh
secret backup ~/Documents/secrets.backup
secret restore ~/Documents/secrets.backup
secret restore ~/Documents/secrets.backup --apply
```

`backup` saves every credential to one encrypted file: values, descriptions, protection rules, modes, expiry dates, program limits and decoys. It covers [the vault](#the-vault) and the login Keychain, and notes where each one belongs. It asks for a passphrase of at least 12 characters twice, then for one approval. It never replaces a file. If any credential cannot be read, it names the credential and saves nothing. Agent access, history and `--native` entries are not included.

The file also holds the usernames of your [logins](#logins) and the setup keys of your [authenticator codes](#authenticator-codes). **Passwords and codes are then together in one file**, so anyone who has it and its passphrase could sign in as you. Use a long passphrase that you use nowhere else, also not for the vault, and keep it apart from the file. The prompt says how many setup keys are included.

If the service does not answer, nothing is saved, so that a partial backup is never mistaken for a complete one. Add `--keychain` to back up only the login Keychain. macOS may then ask for permission once per entry, mainly after you update `secret`. This needs Touch ID, so with only a passphrase leave out `--keychain`.

`restore` lists the names in the file and whether each one already exists. Nothing changes until you add `--apply`, which asks for your approval and adds only the missing ones. It never changes an existing one, so you can run it again after an interruption. If an existing one differs from the file, it shows both and the command to change it.

- Everything goes into the vault. A credential that would be `open` is named first, and you have to confirm that. Without the service, `restore` lists what it leaves out. Run `secret service install`, then restore again.
- On a Mac that cannot use the service, add `--keychain` to keep credentials in the login Keychain, where other programs can ask for them. Usernames, modes, dates and limits to certain programs are lost there, and codes and decoys are left out. The preview says so, and `restore` asks before it drops a limit.
- On a Mac without a way to approve, the passphrase of the file is enough, but credentials that need an approval cannot be used there. `restore` lists them and asks you to type `yes` first.
- **v0.7.0 and older cannot read files made by v0.8.0.** v0.8.0 reads all older ones.
- **A lost passphrase cannot be recovered.** Test it by running `restore` without `--apply`.
- The file holds every credential. Keep it off shared drives, because anyone with a copy can try to guess the passphrase.
- Only approve a prompt that starts with "Export all" if you started the backup yourself. A program that controls your terminal could choose its own passphrase.
- The file is AES-256-GCM encrypted. Its key comes from Argon2id with a random salt and at least 64 MiB of memory. [The format](docs/vault-format.md) is documented.

## Login Keychain protection

This section is about credentials in the login Keychain, and about broker-only entries, which work in both places.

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
