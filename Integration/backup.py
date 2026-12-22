"""Backs up and restores a pretend store through real terminals. Never uses the Keychain."""
import json
import os
import pathlib
import pty
import select
import signal
import stat
import subprocess
import termios
import time

PASS = "correct horse battery"
ENTRIES = {
    "app/dev/key": {"value": "value-one", "description": "note-text", "rule": ""},
    "app/prod/key": {"value": "value-two", "description": "", "rule": ""},
    "bank": {"value": "value three", "description": "", "rule": "touch"},
    "github/token": {"value": "value-four", "description": "", "rule": "https://hidden.invalid/me"},
}
SECRETS = ("value-one", "value-two", "value three", "value-four", PASS, "note-text", "hidden.invalid")
store = pathlib.Path("store.json")
folder = pathlib.Path("backups")
folder.mkdir()
target = folder / "all.backup"
FIRST, AGAIN = ("Backup passphrase: ", PASS + "\n"), ("Repeat passphrase: ", PASS + "\n")


def put(entries):
    store.write_text(json.dumps(entries))


def have():
    return json.loads(store.read_text())


def drive(args, steps=(), program="./secret", **env):
    """Answers prompts in order. Returns the exit status, output and seconds after the last answer."""
    pid, fd = pty.fork()
    if pid == 0:
        # A background shell job ignores Ctrl-C, so restore the normal behaviour first.
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        os.environ.update(FIXTURE_STORE=str(store.resolve()), **env)
        os.execv(program, [program, *args])
    output, steps, answered = "", list(steps), time.time()
    end = time.time() + 12
    status = None
    while status is None:
        assert time.time() < end, f"{args} is stuck after: {output}"
        if select.select([fd], [], [], 0.05)[0]:
            try:
                output += os.read(fd, 65536).decode()
            except OSError:
                pass
        if steps and steps[0][0] in output:
            prompt, answer = steps.pop(0)
            if "passphrase" in prompt:
                assert not termios.tcgetattr(fd)[3] & termios.ECHO, "passphrase would be visible"
            os.write(fd, answer.encode())
            answered = time.time()
        done, code = os.waitpid(pid, os.WNOHANG)
        if done:
            status = os.waitstatus_to_exitcode(code)
    while select.select([fd], [], [], 0.05)[0]:
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            break
        if not chunk:
            break
        output += chunk.decode()
    os.close(fd)
    assert not steps, f"never asked {steps[0][0]!r}: {output}"
    for hidden in SECRETS:
        assert hidden not in output, f"{args} printed {hidden!r}"
    return status, output, time.time() - answered


def refused(args, steps, message, **env):
    before = sorted(folder.iterdir())
    stored = have()
    status, output, _ = drive(args, steps, **env)
    assert status == 1 and message in output, (status, output)
    assert sorted(folder.iterdir()) == before, "left a file behind"
    assert have() == stored, "changed the store"


put(ENTRIES)
backup = ["backup", str(target)]
refused(backup, [("Backup passphrase: ", "too short\n")], "12")
refused(backup, [FIRST, ("Repeat passphrase: ", "something else\n")], "do not match")
refused(backup, [FIRST, AGAIN], "Refused", FIXTURE_DENY="1")
refused(backup, [FIRST, AGAIN], "bank", FIXTURE_FAIL_READ="bank")
refused(["backup", "missing-folder/x"], [], "folder")
refused(["--native", *backup], [], "")
piped = subprocess.run(["./secret", *backup], input=PASS, capture_output=True, text=True,
                       env={**os.environ, "FIXTURE_STORE": str(store.resolve())})
assert piped.returncode == 1 and "terminal" in piped.stderr and not target.exists()
target.write_text("keep me")
refused(backup, [], "exists")
target.unlink()
target.symlink_to("elsewhere")
refused(backup, [], "exists")
target.unlink()
refused(["backup", "--help"], [], "Use ./")
for change in ({"FIXTURE_ROTATES": "app/dev/key"}, {"FIXTURE_ADDS": "app/later"}):
    status, output, _ = drive(backup, [FIRST, AGAIN], **change)
    assert status == 1 and "changed during the backup" in output, output
    assert not list(folder.iterdir())
    put(ENTRIES)
put({"bad name": ENTRIES["bank"]})
refused(backup, [], "Keychain Access")
put({**ENTRIES, "zz": {"value": "", "description": "", "rule": ""}})
refused(backup, [FIRST, AGAIN], "zz")
put({})
refused(backup, [], "No credentials")
put(ENTRIES)

# Ctrl-C at a hidden prompt stops at once.
status, _, waited = drive(backup, [("Backup passphrase: ", "typed\x03")])
assert status == -signal.SIGINT and waited < 2 and not list(folder.iterdir()), (status, waited)
# This shell outlives the command, so it can see how the command left the terminal.
script = f"trap : INT; ./secret backup {target}; echo code $?; stty -a"
status, output, _ = drive(["-c", script], [("Backup passphrase: ", "typed\x03")], program="/bin/sh")
assert "code 130" in output and " echo " in output.split("code 130")[1], output

status, output, _ = drive(backup, [FIRST, AGAIN])
assert status == 0 and "Backed up 4 credentials" in output, output
assert f"Prompt: Export all 4 credentials, including production, to {target.resolve()}" in output
assert output.index("may ask") < output.index("Backed up")
assert [p.name for p in folder.iterdir()] == ["all.backup"]
assert stat.S_IMODE(target.stat().st_mode) == 0o600
raw = target.read_bytes()
for hidden in (*SECRETS, *ENTRIES):
    assert hidden.encode() not in raw

restore = ["restore", str(target)]
put({"bank": {"value": "newer", "description": "", "rule": ""}})
status, output, _ = drive(restore, [FIRST])
assert status == 0 and "Preview only" in output and list(have()) == ["bank"]
for line in ("new     app/dev/key", "new     app/prod/key (Touch ID)", "exists  bank\r\n",
             "new     github/token (broker only)"):
    assert line in output, output
apply = [*restore, "--apply"]
refused(restore, [("Backup passphrase: ", "wrong passphrase\n")], "Wrong passphrase or damaged")
refused(apply, [FIRST], "Refused", FIXTURE_DENY="1")
(folder / "bad").write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
refused(["restore", str(folder / "bad"), "--apply"], [FIRST], "Wrong passphrase or damaged")
refused(["restore", "backups", "--apply"], [], "Cannot read")
refused(["restore", str(folder / "nothing")], [], "Cannot read")

# Without Touch ID, the user is told which entries this Mac could not use.
refused(apply, [FIRST, ("Type yes", "y\n")], "Cancelled", FIXTURE_NO_TOUCH="1")
_, output, _ = drive(apply, [FIRST, ("Type yes", "no\n")], FIXTURE_NO_TOUCH="1")
warning = output[output.index("Touch ID is unavailable"):]
assert "app/prod/key (Touch ID)" in warning and "github/token (broker only)" in warning, output
assert "app/dev/key" not in warning and "bank" not in warning, output
refused(apply, [FIRST], "app/dev/key", FIXTURE_DENY_CREATE="app/dev/key")

# Stopping halfway keeps what was restored. Running it again finishes and changes nothing else.
status, output, _ = drive(apply, [FIRST], FIXTURE_FAIL_CREATE="github/token")
assert status == 1 and "Restored 2 of 3" in output and "github/token" in output, output
assert f"Prompt: Restore 3 credentials from {target.resolve()}" in output
assert set(have()) == {"bank", "app/dev/key", "app/prod/key"}
status, output, _ = drive(apply, [FIRST], FIXTURE_APPEARS="github/token")
assert status == 0 and "Skipped github/token" in output and "Restored 0 of 1" in output, output
assert have()["github/token"]["value"] == "appeared"
put({k: v for k, v in have().items() if k != "github/token"})
status, output, _ = drive(apply, [FIRST])
assert status == 0 and "Restored 1 of 1" in output, output
assert have() == {**ENTRIES, "bank": {"value": "newer", "description": "", "rule": ""}}
status, output, _ = drive(apply, [FIRST])
assert status == 0 and "Nothing to restore" in output
put({})
status, output, _ = drive(apply, [FIRST, ("Type yes", "yes\n")], FIXTURE_NO_TOUCH="1")
assert status == 0 and have() == ENTRIES, output

history = subprocess.run(["./secret", "history"], capture_output=True, text=True).stdout
for name in ENTRIES:
    assert f" backup {name} success\n" in history and f" restore {name} success\n" in history
assert " backup bank denied\n" in history and " restore github/token failed\n" in history
assert " restore github/token skipped\n" in history
assert " restore app/prod/key denied\n" in history and " restore bank skipped\n" in history
assert " restore app/dev/key failed\n" not in history
for hidden in (*SECRETS, "all.backup"):
    assert hidden not in history
print("Backup and restore checks passed")
