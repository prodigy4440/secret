"""Commands on a pretend Mac without a security chip, where a passphrase locks the vault. Every command
starts the service again, so each one has to open the vault first."""
import json
import os
import pathlib
import shutil
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.dont_write_bytecode = True
import terminals  # noqa: E402

work = pathlib.Path("nochip").resolve()
work.mkdir()
program = shutil.which("secret")
os.chdir(work)
store, vault = work / "store.json", work / "service"
store.write_text("{}")
RIGHT = "a made-up passphrase"


def run(*args, typed=RIGHT, steps=(), ok=True, **more):
    settings = {"FIXTURE_STORE": str(store), "FIXTURE_SERVICE": str(vault), "FIXTURE_NO_CHIP": "1", **more}
    if typed:
        settings["FIXTURE_PASSPHRASE"] = typed
    status, output = terminals.drive(program, args, steps, settings, 30)
    assert (status == 0) == ok, f"{args}: status {status}\n{output}"
    return output


def value(name, **settings):
    return run("run", "--env", f"V={name}", "--", "/bin/sh", "-c", 'echo "<$V>"', **settings)


assert "Saved" in run("generate", "app/one")
assert json.loads(store.read_text()) == {}, "it went to the login store"
listed = run("list")
assert "app/one" in listed and "Passphrase window: open your vault" in listed, listed
shown = value("app/one")
assert "Service prompt: " in shown and len(shown.split("<", 1)[1].split(">")[0]) == 32, shown

for typed in ("a wrong passphrase", None):
    refused = run("exists", "app/one", typed=typed, ok=False)
    # Each wrong passphrase may be corrected in the same window, but cancelling ends the command.
    assert refused.count("Passphrase window: ") == (2 if typed else 1), refused
    refused = run("list", typed=typed)
    assert "app/one" not in refused and "Isolated credentials are not shown" in refused, refused
    assert refused.count("Passphrase window: ") == (2 if typed else 1), refused
assert "app/one" in run("list"), "the right one still works"

# Choosing open says what it means here.
opened = run("edit", "app/one", "--mode", "open", steps=[("Type open", "open\n")])
assert "stays in memory" in opened, opened
free = value("app/one")
assert "Service prompt: " not in free and "Passphrase window: " in free, free

# An interrupted move can be finished in either direction.
YES = [("Type yes", "yes\n")]
run("generate", "app/two")
before = value("app/two").split("<", 1)[1].split(">")[0]
def move(target, **more):
    return run("move", "app/two", "--to", target, steps=YES if target == "service" else (), **more)


for start, first in (("service", "keychain"), ("keychain", "service")):
    for last in ("service", "keychain"):
        for step in ("saved", "verified"):
            if ("app/two" in json.loads(store.read_text())) != (start == "keychain"):
                move(start)
            move(first, ok=False, FIXTURE_STOP_MOVE=step)
            out = move(last)
            assert ("app/two" in json.loads(store.read_text())) == (last == "keychain"), out
            assert before in value("app/two"), (start, last, step)

# Allowed programs, also in a backup.
HIDDEN = [("Backup passphrase: ", "correct horse battery\n")]
run("edit", "app/one", "--mode", "ask")
run("edit", "app/one", "--program", "/usr/bin/env")
assert "can be used only by" in run("get", "app/one", ok=False)
assert "Service prompt: let app/one also be used by" in run("edit", "app/one", "--program", "/bin/sh")
kept = value("app/one").split("<", 1)[1].split(">")[0]
run("backup", "all.backup", steps=HIDDEN + [("Repeat passphrase: ", "correct horse battery\n")])
run("delete", "app/one", "--yes")
out = run("restore", "all.backup", "--apply", steps=HIDDEN)
assert 'app/one (isolated, ask, only with "/usr/bin/env", "/bin/sh")' in out and "Restored 1 of 1" in out, out
assert "can be used only by" in run("get", "app/one", ok=False)
assert kept in value("app/one")

for file in vault.rglob("*"):
    if file.is_file():
        assert RIGHT.encode() not in file.read_bytes(), file
assert (next(vault.glob("users/*/vault")) / "lock.copy").exists()
print("Macs without a security chip passed")
