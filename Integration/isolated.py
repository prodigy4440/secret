"""Every command with isolated credentials, using a service inside the test program and a pretend
login Keychain. Never uses the real Keychain or an installed service."""
import base64
import hashlib
import hmac
import json
import os
import pathlib
import pty
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
import struct
import traceback

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.dont_write_bytecode = True
import terminals  # noqa: E402

work = pathlib.Path("isolated").resolve()
work.mkdir()
program = shutil.which("secret")
os.chdir(work)
store = work / "store.json"
vault = work / "service"
URL = "https://service.example/me"
# The test build can also keep the files of v0.7.0, and everything that belongs to them.
SEALED = not os.environ.get("FIXTURE_PLAIN")
MOVING = "Service prompt: move " if SEALED else "\nPrompt: Move to the isolated service: "


def put(**entries):
    store.write_text(json.dumps({
        name.replace("__", "/"): {"value": value, "description": text, "rule": rule}
        for name, (value, text, rule) in entries.items()}))


def login():
    return {name: (entry["value"], entry["description"], entry["rule"])
            for name, entry in json.loads(store.read_text()).items()}


def run(*args, steps=(), service=str(vault), ok=True, limit=15, **env):
    settings = {"FIXTURE_STORE": str(store), **env}
    # Never the service that is installed on this Mac.
    settings["FIXTURE_SERVICE"] = service or "none"
    status, output = terminals.drive(program, args, steps, settings, limit)
    assert (status == 0) == ok, f"{args}: status {status}\n{output}"
    return output


def isolated():
    """Everything that the service has, also after an unfinished move."""
    return sorted(line.split()[0] for line in run("list").splitlines()
                  if re.search(r"\((isolated(, \w+)?|in both places)\)$", line))


def value(name):
    # The environment shows exactly what a program would receive.
    out = run("run", "--env", f"V={name}", "--", "/bin/sh", "-c", 'echo "<$V>"')
    return out.split("<", 1)[1].split(">")[0]


def damage(name):
    """Destroys one isolated entry's file. Returns how commands name what is left of it."""
    if os.environ.get("FIXTURE_PLAIN"):
        bad = next(vault.glob("users/*/entries")) / (hashlib.sha256(name.encode()).hexdigest() + ".json")
        bad.write_text("junk")
        return bad
    run("list")  # The service has replaced the older files since.
    # Nothing outside the encrypted files tells which one it is.
    for file in vault.glob("users/*/vault/records/*"):
        good = file.read_bytes()
        file.write_text("junk")
        if f"credential {name}. Remove it with secret delete damaged:{file.stem} " in run("list"):
            return file
        file.write_bytes(good)
    raise AssertionError(f"{name} has no file")


def reset():
    shutil.rmtree(vault, ignore_errors=True)
    put()


YES = [("Type yes", "yes\n")]
HIDDEN = "Enter secret: "

# Without the service, nothing changes.
put(app__key=("one", "", ""))
assert run("list", service=None).split() == ["app/key"]
run("generate", "app/new", service=None)
assert set(login()) == {"app/key", "app/new"}
assert "not installed" in run("move", "app/key", "--to", "service", service=None, ok=False)
run("set", "app/two", "--login", steps=[(HIDDEN, "two\n")], service=None)
assert login()["app/two"][0] == "two"

# New entries are isolated unless --login is given.
reset()
assert "isolated" in run("generate", "app/a")
run("set", "app/b", "--description", "note b", steps=[(HIDDEN, "value-b\n")])
run("add", "app/c", steps=[("description", "note c\n"), (HIDDEN, "value-c\n")])
(work / ".env").write_text("ONE=value-1\nTWO=value-2\n")
run("import", ".env", "env")
assert isolated() == ["app/a", "app/b", "app/c"]
run("import", ".env", "env", "--apply")
assert isolated() == ["app/a", "app/b", "app/c", "env/ONE", "env/TWO"]
assert login() == {}
run("generate", "app/l1", "--login")
run("set", "app/l2", "--login", steps=[(HIDDEN, "value-l2\n")])
run("import", ".env", "plain", "--apply", "--login")
assert set(login()) == {"app/l1", "app/l2", "plain/ONE", "plain/TWO"}
# A name lives in one place only.
for args in (["generate", "app/a"], ["generate", "app/a", "--login"], ["add", "app/a"], ["generate", "app/l1"],
             ["import", ".env", "env", "--apply", "--login"], ["import", ".env", "plain", "--apply"],
             ["rename", "app/l1", "app/a"], ["rename", "app/a", "app/l1"],
             ["set", "app/a", "--login"]):
    before = (login(), isolated())
    assert "exist" in run(*args, ok=False).lower(), args
    assert (login(), isolated()) == before, args

# Reading. One prompt covers all isolated entries, and says what will happen.
out = run("get", "app/b")
assert "Service prompt: show app/b in the terminal" in out and "value-b" in out
out = run("run", "--env", "A=app/b", "--env", "B=app/c", "--env", "C=app/l2", "--", "/bin/sh", "-c",
          'echo "$A $B $C"')
assert "value-b value-c value-l2" in out
assert out.count("Service prompt: ") == 1 and 'give app/b, app/c to the program "sh"' in out
odd = work / "odd name\u00e9"
odd.symlink_to("/usr/bin/true")
assert 'to the program "odd+20name+E9"' in run("run", "--env", "A=app/b", "--", str(odd))
for args in (["get", "app/b"], ["run", "--env", "A=app/b", "--env", "B=app/l2", "--", "/bin/echo", "ran"]):
    out = run(*args, ok=False, FIXTURE_SERVICE_DENY="1")
    assert "value-" not in out and "\nran" not in out
    # The service stops after the prompt.
    out = run(*args, ok=False, FIXTURE_SERVICE_DIES="1")
    assert "did not answer" in out and "value-" not in out and "\nran" not in out

# Names, details and Tab completion cover both places.
assert "app/b" in run("search", "APP/B")
names = terminals.plain(program, ["list", "app/"], {"FIXTURE_STORE": str(store), "FIXTURE_SERVICE": str(vault)})
assert names.split() == ["app/a", "app/b", "app/c", "app/l1", "app/l2"], names
assert json.loads(run("list", "app/", "--json")) == names.split()
run("exists", "app/b")
run("exists", "app/l1")
run("exists", "app/none", ok=False)
assert "app/b" in run("__complete", "get", "app/")
out = run("info", "app/b")
assert "note b" in out and "isolated" in out and "Service prompt" not in out
(work / ".secret.toml").write_text('[dev]\nA = "app/b"\nB = "app/l2"\n')
assert "All references available" in run("validate", "dev")

# Changing.
run("edit", "app/b", "--description", "new note")
assert "new note" in run("info", "app/b")
run("rotate", "app/b", steps=[("Enter", "value-b2\n")])
assert value("app/b") == "value-b2"
run("set", "app/b", steps=[(HIDDEN, "value-b3\n")])
assert value("app/b") == "value-b3"
run("rename", "app/b", "app/b2")
assert value("app/b2") == "value-b3"
run("delete", "app/c", "--yes", ok=False, FIXTURE_SERVICE_DENY="1")
assert "app/c" in isolated()
run("delete", "app/c", "--yes")
assert "app/c" not in isolated()
assert "always need approval" in run("unprotect", "app/a", "--yes", ok=False)
run("protect", "app/b2", URL)
assert URL in run("info", "app/b2")
for args in (["get", "app/b2"], ["copy", "app/b2"], ["run", "--env", "A=app/b2", "--", "/bin/echo", "ran"],
             ["protect", "app/b2"]):
    out = run(*args, ok=False)
    assert "Broker-only" in out and "Service prompt" not in out
(work / ".secret.toml").write_text('[dev]\nA = "app/b2"\n')
assert "Broker only: app/b2" in run("validate", "dev", ok=False)

# Login entries keep working when the service does not. Isolated ones say what is wrong.
broken = {"service": "broken"}
assert "value-l2" in run("get", "app/l2", **broken)
out = run("list", **broken)
assert "app/l2" in out and "Simulated service problem" in out
for args in (["get", "app/a"], ["exists", "app/a"], ["generate", "app/z"], ["rename", "app/l1", "app/z"],
             ["run", "--env", "A=app/a", "--env", "B=app/l2", "--", "/bin/echo", "ran"]):
    out = run(*args, ok=False, **broken)
    assert "Simulated service problem" in out and "\nran" not in out, out
run("generate", "app/z", "--login", **broken)

# Damaged entries are shown and can be removed.
bad = damage("app/a")
out = run("list")
assert f"damaged:{bad.stem}" in out and "app/l1" in out
assert "damaged" in run("get", "app/a", ok=False)
run("delete", f"damaged:{bad.stem}", "--yes")
assert not bad.exists()

# Moving in: rules and descriptions survive, and old agent access ends.
reset()
grants = work / "audit" / "access"
start = {"app/plain": ("value-one", "a note", ""), "app/touch": ("v2", "", "touch"), "github/token": ("tok_1", "", URL)}
put(app__plain=start["app/plain"], app__touch=start["app/touch"], github__token=start["github/token"],
    stays=("s", "", ""))
run("access", "allow", "codex", "app/plain")
run("access", "allow", "codex", "stays")
assert len(list(grants.glob("*.json"))) == 2
moved = ["app/plain", "app/touch", "github/token"]
assert "Cancelled" in run("move", *moved, "--to", "service", steps=[("Type yes", "no\n")], ok=False)
run("move", *moved, "--to", "service", steps=YES, ok=False, FIXTURE_DENY="1", FIXTURE_SERVICE_DENY="1")
assert isolated() == [] and len(login()) == 4 and len(list(grants.glob("*.json"))) == 2
out = run("move", *moved, "--to", "service", steps=YES)
assert out.count("rompt: ") == 1 and MOVING in out, out
assert "secret backup FILE" in out and "Removed agent access" in out
assert "value-one" not in out and "tok_1" not in out
assert isolated() == moved and set(login()) == {"stays"}
assert json.loads(next(iter(grants.glob("*.json"))).read_text())["grant"]["name"] == "stays"
assert "a note" in run("info", "app/plain") and URL in run("info", "github/token")
assert value("app/plain") == "value-one"
assert "already isolated" in run("move", "app/plain", "--to", "service")

# Moving out: one approval for all, including broker-only entries.
run("move", *moved, "--to", "login", ok=False, FIXTURE_SERVICE_DENY="1")
assert isolated() == moved
out = run("move", *moved, "--to", "login")
assert out.count("Service prompt: ") == 1 and "tok_1" not in out
assert isolated() == []
assert login() == {"stays": ("s", "", ""), "app/plain": ("value-one", "a note", "touch"),
                   "app/touch": start["app/touch"], "github/token": start["github/token"]}

# An interrupted move never loses the entry, is not used halfway, and finishes when repeated.
for step in ("saved", "verified"):
    for target, other in (("service", "login"), ("login", "service")):
        for rule in ("touch", URL):
            reset()
            put(x=("tok_x", "about x", rule))
            if target == "login":
                run("move", "x", "--to", "service", steps=YES)
            run("move", "x", "--to", target, steps=YES if target == "service" else (), ok=False,
                FIXTURE_STOP_MOVE=step)
            assert login()["x"][0] == "tok_x" and "both places" in run("list")
            for args in (["get", "x"], ["run", "--env", "A=x", "--", "/bin/echo", "ran"], ["rename", "x", "y"],
                         ["delete", "x", "--yes"], ["set", "x"]):
                out = run(*args, ok=False)
                assert "secret move x --to" in out and "tok_x" not in out and "\nran" not in out
            # Either direction can finish it.
            for finish in (target, other):
                saved = (store.read_text(), work / "copy")
                shutil.copytree(vault, saved[1])
                run("move", "x", "--to", finish, steps=YES if finish == "service" else ())
                assert ("x" in login()) == (finish == "login")
                assert (isolated() == ["x"]) == (finish == "service")
                store.write_text(saved[0])
                shutil.rmtree(vault)
                saved[1].rename(vault)

# Different contents are never overwritten or deleted.
for field in range(3):
    for target in ("service", "login"):
        reset()
        put(x=("tok_x", "about x", URL))
        run("move", "x", "--to", "service", steps=YES, ok=False, FIXTURE_STOP_MOVE="saved")
        changed = ["tok_x", "about x", URL]
        changed[field] = ["tok_y", "other", "https://other.example/me"][field]
        put(x=tuple(changed))
        out = run("move", "x", "--to", target, steps=YES if target == "service" else (), ok=False)
        assert "differ" in out and "tok_" not in out
        assert login()["x"] == tuple(changed) and "both places" in run("list")
run("delete", "x", "--yes", "--from", "service")
assert login()["x"][2] == "https://other.example/me" and isolated() == []
put(x=("tok_x", "", ""))
run("move", "x", "--to", "service", steps=YES, ok=False, FIXTURE_STOP_MOVE="saved")
run("delete", "x", "--yes", "--from", "login")
assert isolated() == ["x"] and login() == {}

# A login entry that changes during the move is kept.
reset()
put(x=("before", "", ""))
out = run("move", "x", "--to", "service", steps=YES, ok=False, FIXTURE_CHANGE_MOVE="x")
assert "changed" in out and login()["x"][0] == "after"

# The original stays if the new copy cannot be opened again.
reset()
put(x=("kept", "", ""))
run("move", "x", "--to", "service", steps=YES, ok=False, FIXTURE_WRONG_KEY="1")
assert login()["x"][0] == "kept" and "both places" in run("list")

# Lists longer than one answer from the service are complete.
reset()
many = [f"many/{number:03}" for number in range(180)]
store.write_text(json.dumps({name: {"value": "v", "description": "/" * 1024, "rule": ""} for name in many}))
for start_at in range(0, len(many), 60):
    # Each one is safely on disk before the next, which takes long on a busy Mac.
    run("move", *many[start_at:start_at + 60], "--to", "service", steps=YES, limit=60)
assert isolated() == many and login() == {}

# Problems are found before anything moves.
reset()
long = "n" * 81
store.write_text(json.dumps({name: {"value": "v", "description": "", "rule": ""} for name in ("ok", long)}))
assert "secret rename" in run("move", "ok", long, "--to", "service", ok=False)
assert "Unknown" in run("move", "ok", "missing", "--to", "service", ok=False)
assert isolated() == [] and len(login()) == 2

PASS = "correct horse battery"
first = [("Backup passphrase: ", PASS + "\n")]
twice = first + [("Repeat", PASS + "\n")]


def start(*args, text="yes\n", service=str(vault), **env):
    return subprocess.Popen(
        [program, *args], env={**os.environ, "FIXTURE_STORE": str(store), "FIXTURE_SERVICE": service, **env},
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True), text


def wait_until_paused(process):
    end = time.time() + 10
    while not (work / "paused").exists():
        assert process.poll() is None and time.time() < end, process.communicate()[0]
        time.sleep(0.02)


def one_change_at_a_time():
    """Two moves that each delete 'the other copy' would lose the credential."""
    others = (["move", "x", "--to", "login"], ["move", "x", "--to", "service"],
              ["delete", "x", "--yes", "--from", "service"], ["delete", "x", "--yes", "--from", "login"],
              ["delete", "x", "--yes"], ["rename", "x", "y"], ["set", "x", "--login"], ["generate", "x"],
              ["rotate", "x"], ["edit", "x", "--description", "n"], ["protect", "x"],
              ["access", "allow", "codex", "x"], ["import", ".env", "x", "--apply"])
    for target in ("service", "login"):
        reset()
        put(x=("v", "", "touch"), other=("fine", "", ""))
        if target == "login":
            run("move", "x", "--to", "service", steps=YES)
        process, text = start("move", "x", "--to", target, FIXTURE_PAUSE_MOVE="verified")
        process.stdin.write(text)
        process.stdin.flush()
        wait_until_paused(process)
        try:
            running = [start(*args) for args in others]
            for (other, answer), args in zip(running, others):
                out = other.communicate(answer, timeout=20)[0]
                assert other.returncode and "Another secret command" in out, (args, out)
            assert "fine" in run("get", "other")
        finally:
            (work / "paused").unlink()
        out = process.communicate(timeout=10)[0]
        assert process.returncode == 0, out
        assert (isolated() == ["x"]) == (target == "service") and ("x" in login()) == (target == "login")


def exact_bytes():
    composed, split = "p\u00e9ss", "pe\u0301ss"
    for field in range(2):
        for target in ("service", "login"):
            reset()
            put(x=(composed, composed, ""))
            run("move", "x", "--to", "service", steps=YES, ok=False, FIXTURE_STOP_MOVE="saved")
            changed = [composed, composed, ""]
            changed[field] = split
            put(x=tuple(changed))
            # The rule became "touch" in the service, so make both the same.
            data = json.loads(store.read_text())
            data["x"]["rule"] = "touch"
            store.write_text(json.dumps(data))
            out = run("move", "x", "--to", target, steps=YES if target == "service" else (), ok=False)
            assert "differ" in out and "--from keychain" in out
            assert login()["x"][field] == split


def rule_changed_before_approval():
    reset()
    put(x=("tok_x", "", ""))
    run("move", "x", "--to", "service", steps=YES)
    out = run("move", "x", "--to", "login", ok=False, FIXTURE_PROTECT_MOVE="x")
    assert "changed" in out and login() == {} and isolated() == ["x"]


def slow_service():
    reset()
    put(x=("value-x", "", ""))
    commands = (["help"], ["history"], ["__complete", "get", ""], ["get", "x"], ["list"])
    began = time.time()
    running = [start(*args, service="hang") for args in commands]
    for (process, _), args in zip(running, commands):
        out = process.communicate("", timeout=20)[0]
        assert process.returncode == 0, (args, out)
        limit = {"help": 2, "__complete": 6}.get(args[0], 9)
        assert time.time() - began < limit, (args, time.time() - began)
        assert args[0] not in ("get", "list", "__complete") or "x" in out


def unfinished_moves():
    reset()
    put(x=("value-x", "about login", ""), y=("value-y", "", ""))
    run("move", "x", "--to", "service", steps=YES, ok=False, FIXTURE_STOP_MOVE="saved")
    # Without the service, the login copy could be the wrong one. The encrypted vault does not say in
    # any readable file which one it is, so there only changes are refused.
    using = (["get", "x"], ["run", "--env", "A=x", "--", "/bin/echo", "ran"])
    changing = (["set", "x"], ["delete", "x", "--yes"], ["edit", "x", "--description", "z"])
    if SEALED:
        assert "value-x" in run("get", "x", service="broken")
        assert "unfinished move" in run("set", "y", ok=False, service="broken")
    for args in changing if SEALED else using + changing:
        out = run(*args, ok=False, service="broken")
        assert "unfinished move" in out and "value-x" not in out and "\nran" not in out, out
    (work / ".secret.toml").write_text('[dev]\nA = "x"\n')
    assert "both places" in run("validate", "dev", ok=False)
    put(x=("value-y", "about other", ""))
    out = run("info", "x")
    assert "about login" in out and "about other" in out and out.count("Updated") == 2
    assert "secret info x" in run("get", "x", ok=False)
    # Finished, so nothing remembers it.
    run("delete", "x", "--yes", "--from", "service")
    assert "value-y" in run("get", "x")
    assert "value-y" in run("get", "x", service="broken")
    run("edit", "x", "--description", "z", service="broken")


def version(path):
    return json.loads((work / path).read_bytes().split(b"\n")[0])["version"]


PLAIN = not SEALED
ASK = "" if PLAIN else ", ask"


def saved_as(older):
    """The version of a backup. Releases still use the ones of v0.7.0."""
    return older if PLAIN else 4


def both_filled():
    reset()
    (work / "all.backup").unlink(missing_ok=True)
    put(app__log=("value-log", "", ""))
    run("set", "app/iso", "--description", "iso note", steps=[(HIDDEN, "value-iso\n")])
    run("set", "app/tok", steps=[(HIDDEN, "value-tok\n")])
    run("protect", "app/tok", URL)


def backups_cover_both_places():
    both_filled()
    out = run("backup", "all.backup", steps=twice)
    assert f"Service prompt: Export all 3 credentials (2 isolated) to {work}/all.backup" in out, out
    assert ("of the vault should differ" in out) != PLAIN, out
    assert out.count("rompt: ") == 1 and "Backed up 3 credentials (2 isolated)" in out, out
    assert "value-" not in out and version("all.backup") == saved_as(2)
    raw = (work / "all.backup").read_bytes()
    assert not any(text in raw for text in (b"value-", b"app/iso", b"iso note"))
    assert "exists  app/iso" in run("restore", "all.backup", steps=first)
    assert " backup app/iso success" in run("history")
    # Another Mac: the old Secure Enclave keys are gone.
    reset()
    out = run("restore", "all.backup", steps=first)
    for line in (f"new     app/iso (isolated{ASK})", f"new     app/tok (isolated, broker only{ASK})",
                 "new     app/log\n" if PLAIN else "new     app/log (isolated, ask)\n"):
        assert line in out, out
    assert isolated() == [] and login() == {}
    out = run("restore", "all.backup", "--apply", steps=first)
    assert "Restored 3 of 3" in out and "value-" not in out, out
    # With the encrypted vault, everything goes there.
    if PLAIN:
        assert isolated() == ["app/iso", "app/tok"] and login() == {"app/log": ("value-log", "", "")}
    else:
        assert isolated() == ["app/iso", "app/log", "app/tok"] and login() == {}
        assert value("app/log") == "value-log"
    assert value("app/iso") == "value-iso"
    assert "iso note" in run("info", "app/iso") and URL in run("info", "app/tok")
    assert "Nothing to restore" in run("restore", "all.backup", "--apply", steps=first)
    history = run("history")
    # Names in the encrypted vault are written only there.
    done = "restore" if PLAIN else "add"
    log = work / "audit" / "audit.log"
    assert PLAIN or " restore app/" not in log.read_text()
    for line in (f" {done} app/iso success", f" {done} app/log success"):
        assert line in history, line
    # The broker-only value survived too.
    run("move", "app/tok", "--to", "login")
    assert login()["app/tok"] == ("value-tok", "", URL)


def restoring_without_the_service():
    both_filled()
    run("backup", "all.backup", steps=twice)
    put()
    out = run("restore", "all.backup", "--apply", steps=first, service=None)
    assert f"skipped app/iso (isolated{ASK})" in out and "secret service install" in out, out
    assert "Restored 1 of 1" in out and set(login()) == {"app/log"}
    out = run("restore", "all.backup", "--apply", steps=first, service=None)
    assert "Nothing to restore" in out and "secret service install" in out, out
    out = run("restore", "all.backup", "--apply", "--login", steps=first, service=None)
    assert "Restore 2 credentials to the login Keychain from " in out, out
    assert login()["app/iso"] == ("value-iso", "iso note", "touch") and login()["app/tok"][2] == URL
    # The user's choice also counts when there is a service.
    reset()
    run("restore", "all.backup", "--login", "--apply", steps=first)
    assert isolated() == [] and set(login()) == {"app/iso", "app/log", "app/tok"}


def partial_backups_are_refused():
    both_filled()
    def refused(message, steps=(), **env):
        out = run("backup", "all.backup", steps=steps, ok=False, **env)
        assert message in out and not (work / "all.backup").exists(), out
    refused("--keychain", service="broken")
    refused("Authentication failed", twice, FIXTURE_SERVICE_DENY="1")
    refused("did not answer", twice, FIXTURE_SERVICE_DIES="1")
    refused("changed during", twice, FIXTURE_ROTATES="app/log")
    refused("damaged", twice, FIXTURE_WRONG_KEY="1")

    def add(_):
        run("generate", "app/later")
        return ""
    refused("changed during", twice + [("Service prompt: Export", add)], FIXTURE_PROMPT_SECONDS="2")
    run("delete", "app/later", "--yes")
    # Only when the user asks for it.
    out = run("backup", "all.backup", "--login", steps=twice)
    assert "2 isolated credentials are not included" in out and "Prompt: Export all 1 credentials to" in out, out
    assert version("all.backup") == saved_as(1)
    (work / "all.backup").unlink()
    out = run("backup", "all.backup", "--login", steps=twice, service="broken")
    assert "Isolated credentials are not included" in out, out
    (work / "all.backup").unlink()
    run("backup", "all.backup", "--other", ok=False)
    bad = damage("app/iso")
    refused("damaged:")
    # Two copies after an unfinished move.
    both_filled()
    put(x=("v", "", ""))
    run("move", "x", "--to", "service", steps=YES, ok=False, FIXTURE_STOP_MOVE="saved")
    refused("both places")


def restoring_beside_problems():
    both_filled()
    run("backup", "all.backup", steps=twice)
    reset()
    out = run("restore", "all.backup", "--apply", steps=first, ok=not PLAIN, FIXTURE_FAIL_CREATE="app/log")
    if not PLAIN:
        assert "Restored 3 of 3" in out, out
        run("delete", "app/log", "--yes")
        run("delete", "app/tok", "--yes")
    else:
        assert "Restored 1 of 3" in out and isolated() == ["app/iso"], out
    assert "Restored 2 of 2" in run("restore", "all.backup", "--apply", steps=first)
    bad = damage("app/iso")
    out = run("restore", "all.backup", "--apply", steps=first)
    assert f"secret delete damaged:{bad.stem} --yes" in out and "Nothing to restore" in out, out
    reset()
    # Saved, but this Mac cannot open it.
    out = run("restore", "all.backup", "--apply", steps=first, ok=False, FIXTURE_WRONG_KEY="1")
    assert "secret delete app/iso --yes" in out, out


def honest_output():
    both_filled()
    settings = {"FIXTURE_STORE": str(store), "FIXTURE_SERVICE": str(vault)}
    done = subprocess.run([program, "get", "app/iso"], env={**os.environ, **settings}, capture_output=True,
                          text=True, stdin=subprocess.DEVNULL)
    assert "give app/iso to another program or file" in done.stderr and done.stdout == "value-iso\n", done
    with open(work / "audit" / "audit.log", "a") as log:
        log.write("2026-01-01T00:00:00Z show app/fake\x1b[2J success\n")
    for service in (str(vault), None):
        out = run("history", service=service)
        assert "app/fake?[2J success" in out and "\x1b" not in out, out


def backup_without_service():
    reset()
    put(x=("v", "", ""))
    (work / "down.backup").unlink(missing_ok=True)
    out = run("backup", "down.backup", steps=twice)
    # The service has no entries, but can still take the approval.
    assert ("Service prompt: Export" if SEALED else "\nPrompt: Export") + " all 1 credentials to" in out, out
    assert version("down.backup") == saved_as(1)
    assert "exists  x" in run("restore", "down.backup", steps=first, service="broken")
    out = run("restore", "down.backup", "--apply", steps=first, ok=False, service="broken")
    assert "Simulated service problem" in out


def damaged_copy_with_login_copy():
    reset()
    put(x=("v", "", ""))
    run("move", "x", "--to", "service", steps=YES, ok=False, FIXTURE_STOP_MOVE="saved")
    file = damage("x")
    for args in (["get", "x"], ["move", "x", "--to", "service"], ["move", "x", "--to", "login"]):
        assert f"secret delete damaged:{file.stem} --yes" in run(*args, ok=False)
    run("delete", f"damaged:{file.stem}", "--yes")
    run("get", "x")


def partial_moves():
    # Values are checked before the first change.
    reset()
    put(a=("v", "", ""), b=("v" * 9000, "", ""))
    assert "b" in run("move", "a", "b", "--to", "service", steps=YES, ok=False)
    assert isolated() == [] and set(login()) == {"a", "b"}
    put(a=("v", "", ""), b=("w", "", ""))
    run("move", "a", "b", "--to", "service", steps=YES)
    out = run("move", "a", "b", "--to", "login", ok=False, FIXTURE_FAIL_CREATE="b")
    assert "Moved 1 of 2" in out and isolated() == ["b"] and set(login()) == {"a"}
    history = [line.split(" ", 1)[1].split(" (")[0] for line in run("history").splitlines()]
    # Entries from the same second can appear in either order.
    assert {"move a success", "moved a success"} <= set(history), history[-9:]
    assert SEALED or "move b failed" in history
    assert "moved b success" not in history
    # Something else takes the name, or the service stops.
    out = run("move", "b", "--to", "login", ok=False, FIXTURE_APPEARS="b")
    assert "appeared" in out and login()["b"][0] == "appeared" and "both places" in run("list")
    reset()
    put(a=("v", "", ""))
    run("move", "a", "--to", "service", steps=YES)
    run("move", "a", "--to", "login", ok=False, FIXTURE_SERVICE_DIES="1")
    assert isolated() == ["a"] and login() == {}


def old_access_stays_removed():
    reset()
    put(x=("v", "", ""))
    run("access", "allow", "codex", "x")
    run("move", "x", "--to", "service", steps=YES, ok=False, FIXTURE_STOP_MOVE="saved")
    run("delete", "x", "--yes", "--from", "login")
    run("move", "x", "--to", "login")
    assert '"x"' not in run("access", "list")


def refused_before_moving():
    reset()
    put(x=("v", "", ""), y=("v", "d" * 1025, ""), z=("v", "a\u202eb", ""))
    assert "two keychains" in run("move", "x", "--to", "service", ok=False, FIXTURE_TWICE="x")
    for name in ("y", "z"):
        assert "description" in run("move", name, "--to", "service", ok=False)
    out = run("move", "x", "--to", "service", steps=YES, ok=False, FIXTURE_DESCRIBE_MOVE="x")
    assert "changed" in out and login()["x"][1] == "after"
    many = {f"some/long/name/for/a/credential/{number}": ("v", "", "") for number in range(20)}
    put(**many)
    out = run("move", *many, "--to", "service", steps=YES)
    prompt = next(line for line in out.splitlines() if "rompt: " in line)
    assert "20 credentials" in prompt and len(prompt) < 200 and out.count(next(iter(many))) >= 2


def copying():
    reset()
    run("set", "app/b", steps=[(HIDDEN, "value-b\n")])
    for args in (["copy", "app/b"], ["pick", "app/b"]):
        steps = [("Copied for", "\n")] if args[0] == "copy" else [("> app/b", "\n"), ("Copied for", "\n")]
        out = run(*args, steps=steps)
        assert "Service prompt: copy app/b" in out and "Copied for" in out and "value-b" not in out
    put(l=("value-l", "", ""))
    for args in (["run", "--env", "A=app/b", "--env", "B=l", "--", "/bin/echo", "ran"],):
        assert "\nran" not in run(*args, ok=False, FIXTURE_FAIL_READ="l")


SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
KEY = "Enter setup key: "


def code_at(seconds, seed=SEED, period=30):
    digest = hmac.new(base64.b32decode(seed), struct.pack(">Q", int(seconds) // period), hashlib.sha1).digest()
    start = digest[-1] & 15
    return str((struct.unpack(">I", digest[start:start + 4])[0] & 0x7FFFFFFF) % 10**6).zfill(6)


def adding_and_showing_codes():
    reset()
    before = time.time()
    out = run("otp", "add", "site/otp", "--description", "my site",
              steps=[(KEY, SEED[:16].lower() + " " + SEED[16:] + "\n")])
    valid = {code_at(before), code_at(time.time())}
    assert any(code in out for code in valid) and "recovery codes" in out and SEED[:8] not in out.upper(), out
    assert "Service prompt" not in out and login() == {}
    # Only the digits go to standard output.
    before = time.time()
    shown = subprocess.run([program, "otp", "site/otp"], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                           env={**os.environ, "FIXTURE_STORE": str(store), "FIXTURE_SERVICE": str(vault)})
    assert shown.stdout.strip() in {code_at(before), code_at(time.time())} and len(shown.stdout) == 7, shown
    assert "Valid for " in shown.stderr and "to another program or file" in shown.stderr, shown
    assert "Service prompt: show the current code for site/otp in the terminal" in run("otp", "site/otp")
    out = run("otp", "site/otp", "--copy", steps=[("Copied for", "\n")])
    assert "Service prompt: copy the current code for site/otp" in out and code_at(time.time()) not in out
    for problem in ("FIXTURE_SERVICE_DENY", "FIXTURE_SERVICE_DIES"):
        before = time.time()
        out = run("otp", "site/otp", ok=False, **{problem: "1"})
        assert code_at(before) not in out and code_at(time.time()) not in out
    out = run("list")
    assert "site/otp (isolated, code)" in out
    out = run("info", "site/otp")
    assert "authenticator code" in out and "my site" in out and "Service prompt" not in out
    assert "site/otp" in run("__complete", "otp", "") and "add" in run("__complete", "otp", "")
    # A new setup key replaces the old one.
    other = "JBSWY3DPEHPK3PXP"
    run("rotate", "site/otp", steps=[(KEY, f"otpauth://totp/Site:me?secret={other}&issuer=Site\n")])
    before = time.time()
    out = run("otp", "site/otp")
    assert any(code_at(t, other) in out for t in (before, time.time()))
    run("rename", "site/otp", "site/new")
    run("edit", "site/new", "--description", "x")
    run("delete", "site/new", "--yes")
    assert "site" not in run("list")
    log = run("history")
    assert " otp site/otp success" in log and " otp-copy site/otp success" in log
    assert SEED not in log and other not in log


def codes_are_not_passwords():
    reset()
    run("otp", "add", "site/otp", steps=[(KEY, SEED + "\n")])
    run("set", "site/password", steps=[(HIDDEN, "value-p\n")])
    (work / ".secret.toml").write_text('[dev]\nA = "site/password"\nB = "site/otp"\n')
    for args in (["get", "site/otp"], ["copy", "site/otp"], ["protect", "site/otp"], ["protect", "site/otp", URL],
                 ["unprotect", "site/otp", "--yes"], ["broker", "site/otp"], ["set", "site/otp"],
                 ["access", "allow", "codex", "site/otp", "--broker"], ["move", "site/otp", "--to", "login"],
                 ["move", "site/password", "site/otp", "--to", "login"],
                 ["run", "--env", "A=site/password", "--env", "B=site/otp", "--", "/bin/echo", "ran"],
                 ["run", "dev", "--", "/bin/echo", "ran"]):
        out = run(*args, ok=False)
        assert "Service prompt" not in out and "\nran" not in out and SEED not in out and "value-p" not in out, out
        assert "code" in out, out
        if args[0] in ("get", "copy", "run", "set"):
            assert "secret otp site/otp" in out, out
    out = run("pick", "site/otp", steps=[("> site/otp", "\n")], ok=False)
    assert "secret otp site/otp" in out
    out = run("validate", "dev", ok=False)
    assert "Authenticator code: site/otp" in out and "Broker only" not in out
    assert json.loads(run("validate", "dev", "--json", ok=False)) == {"missing": [], "brokerOnly": ["site/otp"]}
    out = run("otp", "site/password", ok=False)
    assert "not an authenticator code" in out and "value-p" not in out
    assert login() == {}
    run("get", "site/password")
    for args in (["otp"], ["otp", "add"], ["otp", "site/otp", "--show"], ["otp", "add", "add"], ["otp", "none"]):
        run(*args, ok=False)


def refused_setup_keys():
    reset()
    put(taken=("v", "", ""))
    for text in ("hunter2 hunter2", "GEZDGNBV", "otpauth://hotp/a?secret=" + SEED + "&counter=1"):
        out = run("otp", "add", "a", steps=[(KEY, text + "\n")], ok=False)
        assert text not in out and "hunter" not in out and SEED not in out, out
    # A key pasted with a line break would otherwise lose its second half.
    for text in (SEED[:16] + "\n" + SEED[16:] + "\n", SEED[:16] + "\n" + SEED[16:], SEED[:16] + "\n\n A"):
        out = run("otp", "add", "a", steps=[(KEY, text)], ok=False)
        assert "more than one line" in out and "Saved" not in out and SEED[16:] not in out, out
    out = run("otp", "add", "a", "--description", "d" * 1025, ok=False)
    assert "description" in out and KEY not in out
    run("otp", "add", "a", steps=[(KEY, SEED + "\n\n")])
    assert "more than one line" in run("rotate", "a", steps=[(KEY, SEED[:16] + "\nABCD\n")], ok=False)
    before = time.time()
    out = run("otp", "a")
    assert any(code_at(moment) in out for moment in (before, time.time())), out
    assert "is a command" in run("rename", "a", "add", ok=False)
    # Ctrl-C and Escape leave without saving.
    for key in ("\x03", "\x1b"):
        assert "Cancelled" in run("otp", "add", "c", steps=[(KEY, SEED[:4] + key)], ok=False)
    for name in ("a", "taken"):
        out = run("otp", "add", name, ok=False)
        assert "already exists" in out and KEY not in out
    assert "too long" in run("otp", "add", "n" * 81, ok=False)
    # Never saved in the login Keychain instead.
    out = run("otp", "add", "b", service=None, ok=False)
    assert "secret service install" in out and KEY not in out
    assert "secret service install" in run("otp", "a", service=None, ok=False)
    out = run("otp", "add", "b", service="broken", ok=False)
    assert "Simulated service problem" in out and "--keychain" not in out and KEY not in out
    assert set(login()) == {"taken"}


USER = "Username (optional, visible without an approval): "
PASSWORD = "Password: "
OPTIONAL = "Setup key for codes (optional, Return to skip): "


def add_login(name="site", user="me@example.com", password="pass-w", key=SEED, **more):
    return run("login", "add", name, steps=[(USER, user + "\n"), (PASSWORD, password + "\n"),
                                            (OPTIONAL, key + "\n")], **more)


def logins():
    reset()
    before = time.time()
    out = add_login()
    assert any(code_at(moment) in out for moment in (before, time.time())) and "recovery codes" in out, out
    assert "pass-w" not in out and SEED[:8] not in out and "Service prompt" not in out and login() == {}
    out = add_login("plain", user="", key="")
    assert "Current code" not in out and "Saved the login plain" in out
    run("generate", "loose")
    out = run("login", "list")
    assert [line.strip() for line in out.splitlines()] == ["plain", "site  me@example.com  (code)"], out
    out = run("login", "site")
    assert "me@example.com" in out and "site/otp" in out and "Service prompt" not in out and "pass-w" not in out
    assert "secret otp add plain/otp" in run("login", "plain")
    assert "Username me@example.com" in run("info", "site/password")
    assert value("site/password") == "pass-w"
    assert json.loads(run("list", "site", "--json")) == ["site/otp", "site/password"]
    # Each part has its own approval, and only goes to the clipboard.
    for option, what in (("--password", "copy site/password to the clipboard"),
                         ("--otp", "copy the current code for site/otp to the clipboard")):
        out = run("login", "site", option, steps=[("Copied for", "\n")])
        assert out.count("Service prompt") == 1 and what in out, out
        assert "pass-w" not in out and code_at(time.time()) not in out
        out = run("login", "site", option, ok=False, FIXTURE_SERVICE_DENY="1")
        assert "Copied" not in out
    for args in (["--password", "--otp"], ["--show"], ["--otp", "x"]):
        assert "Service prompt" not in run("login", "site", *args, ok=False)
    assert "secret otp add plain/otp" in run("login", "plain", "--otp", ok=False)
    run("login", "edit", "plain", "--username", "you")
    assert "plain  you" in run("login", "list")
    run("login", "edit", "plain", "--username", "")
    assert "you" not in run("login", "list")
    out = run("login", "rename", "site", "work/site")
    assert out.count("Service prompt") == 1 and "rename the login site to work/site" in out
    assert "work/site  me@example.com  (code)" in run("login", "list")
    out = run("login", "delete", "work/site", "--yes")
    assert out.count("Service prompt") == 1 and "locked out" in out
    assert "locked out" not in run("login", "delete", "plain", "--yes")
    assert run("list").split()[0] == "loose" and "No logins" in run("login", "list")
    log = run("history")
    assert "me@example.com" not in log and "pass-w" not in log


def adding_logins_carefully():
    reset()
    put(kept__password=("v", "", ""), other__otp=("v", "", ""))
    out = run("login", "add", "new", "--generate",
              steps=[(USER, "me\n"), (OPTIONAL, "\n"), ("Copied for", "\n")])
    assert PASSWORD not in out and len(value("new/password")) == 32 and value("new/password") not in out
    run("otp", "add", "code/otp", steps=[(KEY, SEED + "\n")])
    # Refused before any question.
    for name, hint in (("new", "secret otp add new/otp"), ("code", "secret set code/password"),
                       ("kept", "secret move kept/password --to service"), ("other", "already exists"),
                       ("list", "is a command"), ("n" * 72, "71"), ("a b", "slash-separated")):
        out = run("login", "add", name, ok=False)
        assert hint in out and USER not in out, out
    # A paste would show the password, and use only its first line.
    out = run("login", "add", "bad", steps=[(USER, "me\nvisible\n" + SEED + "\n")], ok=False)
    assert "more than one line" in out and "visible on the screen" in out and PASSWORD not in out, out
    # Everything is checked before anything is saved.
    out = add_login("bad", key="not a key", ok=False)
    assert "not a key" not in out and "bad" not in run("list")
    for key in ("\x03", "\x1b"):
        run("login", "add", "bad", steps=[(USER, "me\n"), (PASSWORD, "x" + key)], ok=False)
        run("login", "add", "bad", steps=[(USER, "me\n"), (PASSWORD, "xy\n"), (OPTIONAL, "A" + key)], ok=False)
    run("login", "add", "bad", steps=[(USER, "me\n"), (PASSWORD, "\n")], ok=False)
    out = run("login", "add", "bad", steps=[(USER, "me\n"), (PASSWORD, "one\ntwo\n")], ok=False)
    assert "more than one line" in out and "two" not in out
    assert "bad" not in run("list")


def logins_that_are_not():
    reset()
    put(here__password=("v", "", ""))
    run("set", "token/password", steps=[(HIDDEN, "tok_1\n")])
    run("protect", "token/password", URL)
    run("otp", "add", "code/password", steps=[(KEY, SEED + "\n")])
    for name in ("token", "code", "missing", "here"):
        for args in ([name], [name, "--password"], [name, "--otp"], ["edit", name, "--username", "x"],
                     ["rename", name, "new"], ["delete", name, "--yes"]):
            out = run("login", *args, ok=False)
            assert "is not a login" in out and "Service prompt" not in out, out
    assert "--to service" in run("login", "here", ok=False)
    assert "No logins" in run("login", "list")
    add_login()
    for args in (["rename", "site", "here"], ["rename", "site", "code"], ["rename", "site", "add"],
                 ["rename", "site", "n" * 72], ["delete", "site"], ["edit", "site"], ["rename", "site"], []):
        assert "Service prompt" not in run("login", *args, ok=False)
    # A password called NAME/otp is not the login's code.
    add_login("odd", key="")
    run("generate", "odd/otp")
    for args in (["odd"], ["odd", "--otp"]):
        out = run("login", *args, ok=args == ["odd"])
        assert "secret otp add" not in out and "odd/otp is not an authenticator code" in out, out
    # Without the service, or while it does not answer, nothing is saved elsewhere.
    before = login()
    for args in (["add", "x"], ["list"], ["site"], ["site", "--password"], ["delete", "site", "--yes"]):
        assert "secret service install" in run("login", *args, service=None, ok=False)
        out = run("login", *args, service="broken", ok=False)
        assert "Simulated service problem" in out and "--keychain" not in out and USER not in out
    assert login() == before


def usernames_are_not_lost():
    reset()
    put(l=("v", "", ""))
    add_login(key="")
    out = run("move", "site/password", "--to", "keychain", ok=False)
    assert "username" in out and "secret login edit site --username" in out and "Service prompt" not in out
    assert "username" in run("protect", "site/password", URL, ok=False)
    run("rename", "site/password", "loose")
    assert "ends in /password" in run("move", "loose", "--to", "keychain", ok=False)
    run("rename", "loose", "site/password")
    # Only one of two copies has the username, so only one way to finish is right.
    entries = json.loads(store.read_text())
    put(l=("v", "", ""), site__password=("pass-w", "", "touch"))
    for args in (["move", "site/password", "--to", "keychain"], ["login", "site"], ["get", "site/password"]):
        out = run(*args, ok=False)
        assert "--to service" in out and "--to keychain" not in out and "login edit" not in out, out
    run("move", "site/password", "--to", "service", steps=YES)
    assert "Username me@example.com" in run("info", "site/password")
    assert set(login()) == set(entries)
    run("rotate", "site/password", steps=[(HIDDEN, "second\n")])
    assert "Username me@example.com" in run("info", "site/password")
    run("login", "edit", "site", "--username", "")
    run("move", "site/password", "--to", "keychain")
    assert login()["site/password"][0] == "second"


def addresses_of_logins():
    reset()
    add_login()
    start, staff = "https://app.example.com/", "https://sso.example.com/realms/staff/"
    options = ["--start", start[:-1], "--sign-in", staff[:-1]]
    if PLAIN:
        run("login", "edit", "site", *options, ok=False)
        return
    for args in (["--sign-in", staff], ["--start"], ["--start", start, "--sign-in"], ["--start", "", "--sign-in", staff],
                 ["--start", start, "--start", start], ["--start", start, "--other", staff],
                 ["--start", "http://app.example.com/"], ["--start", start, "--sign-in", staff + "?a=b"]):
        assert "Service prompt" not in run("login", "edit", "site", *args, ok=False), args
    assert "Starts at" not in run("login", "site")
    out = run("login", "edit", "site", *options)
    assert f"let site/password be filled in only at {staff}, starting from {start}" in out, out
    for args in (["login", "site"], ["info", "site/password"]):
        out = run(*args)
        assert f"Starts at {start}\n" in out and f"Filled in only at {staff}\n" in out, out
    out = run("move", "site/password", "--to", "keychain", ok=False)
    assert "Service prompt" not in out and "site/password" in isolated(), out
    # A backup keeps them, and says when the ones here differ.
    file = work / "addresses.backup"
    run("backup", str(file), steps=twice)
    assert b"sso.example" not in file.read_bytes()
    run("login", "edit", "site", "--start", start)
    out = run("restore", str(file), steps=first)
    command = f"secret login edit site --start '{start}' --sign-in '{staff}'"
    assert command in out, out
    run(*shlex.split(command)[1:])
    assert "To use that" not in run("restore", str(file), steps=first)
    reset()
    assert "with addresses" in run("restore", str(file), "--apply", steps=first)
    assert f"Filled in only at {staff}\n" in run("login", "site")
    out = run("login", "edit", "site", "--start", "")
    assert "remove the addresses of site/password" in out and "Starts at" not in run("login", "site"), out
    reset()
    out = run("restore", str(file), "--keychain", steps=first)
    assert "without its username, without its addresses" in out, out
    file.unlink()


def browsers():
    reset()
    add_login()
    if PLAIN:
        run("browser", "list", ok=False)
        return
    assert "No browser is connected" in run("browser", "list")
    for args in ([], ["pair"], ["pair", "work"], ["check", "site"], ["remove"], ["list", "x"]):
        run("browser", *args, ok=False)
    assert "Use a name" in run("browser", "pair", "--name", "a b", ok=False)
    assert "no browser called home" in run("browser", "remove", "home", ok=False)
    assert "Removed every browser" in run("browser", "remove", "--all")
    assert "no addresses" in run("browser", "check", "site", "--browser", "work", ok=False)
    run("login", "edit", "site", "--start", "https://app.example.com/")
    out = run("browser", "check", "site", "--browser", "work", ok=False)
    assert "no browser called work" in out and "Service prompt" not in out, out
    assert "not installed" in run("browser", "list", service=None, ok=False)
    # Only the extension with the right ID may start the helper, and it ends with its browser.
    run("chrome-extension://" + "a" * 32 + "/", ok=False)
    helper = subprocess.run(
        [program, "chrome-extension://fpcgbpjmeejhhickcpdbenjmnndaafpb/"], input=b"", capture_output=True,
        env={**os.environ, "FIXTURE_STORE": str(store), "FIXTURE_SERVICE": str(vault)}, timeout=15)
    assert helper.returncode == 0 and helper.stdout == b"", helper


def both_names_for_the_keychain():
    words = [("passphrase: ", "correct horse battery\n")] * 2
    for option, place in (("--login", "login"), ("--keychain", "keychain")):
        reset()
        (work / "names.env").write_text("K=v\n")
        run("generate", "a", option)
        run("set", "b", option, steps=[(HIDDEN, "v\n")])
        run("import", "names.env", "c", "--apply", option)
        run("add", "d", option, steps=[("description", "\n"), (HIDDEN, "v\n")])
        assert set(login()) == {"a", "b", "c/K", "d"} and isolated() == []
        run("move", "a", "--to", "service", steps=YES)
        file = work / "names.backup"
        assert "1 isolated credential is not included" in run("backup", str(file), option, steps=words)
        run("move", "a", "--to", place)
        assert "a" in login()
        run("delete", "a", "--yes", "--from", place)
        run("delete", "b", "--yes")
        run("restore", str(file), "--apply", option, steps=words[:1])
        assert set(login()) == {"b", "c/K", "d"}
        file.unlink()
    run("set", "text", "--description", "--keychain", steps=[(HIDDEN, "v\n")])
    assert "Description --keychain" in run("info", "text") and "isolated service" in run("info", "text")
    for args in (["generate", "x", "--login", "--keychain"], ["restore", "f", "--login", "--keychain"]):
        run(*args, ok=False)


def backing_up_logins():
    reset()
    file = work / "logins.backup"
    put(l=("value-l", "", ""))
    add_login()
    add_login("work/site", user='zoé "z"', password="pass-2", key="")
    run("otp", "add", "alone", "--description", "no login", steps=[(KEY, SEED + "\n")])
    out = run("backup", str(file), steps=twice)
    assert "Export all 5 credentials (4 isolated, including 2 authenticator setup keys) to" in out, out
    assert "It includes 2 authenticator setup keys" in out and SEED[:8] not in out and "pass-" not in out
    assert version(file.name) == saved_as(3)
    raw = file.read_bytes()
    assert not any(text in raw for text in (b"pass-w", b"GEZDGNBV", b"me@example"))
    # A change while the user is looking at the prompt.
    def rename_user(_):
        run("login", "edit", "site", "--username", "other")
        run("login", "edit", "site", "--username", "me@example.com")
        return ""
    out = run("backup", str(work / "during.backup"), ok=False, FIXTURE_PROMPT_SECONDS="2",
              steps=twice + [("Service prompt: Export", rename_user)])
    assert "changed while the approval was open" in out and not (work / "during.backup").exists(), out
    assert "4 isolated credentials are not included" in run("backup", str(work / "k.backup"), "--keychain", steps=twice)
    assert version("k.backup") == saved_as(1)
    # Another Mac. Half of one login is there already, as after an interruption.
    reset()
    run("otp", "add", "site/otp", steps=[(KEY, "JBSWY3DPEHPK3PXP\n")])
    out = run("restore", str(file), steps=first)
    for line in (f"new     alone (isolated, code{ASK})\n", "exists  site/otp\n",
                 "new     l\n" if PLAIN else "new     l (isolated, ask)\n",
                 f"new     site/password (isolated, with a username{ASK})\n"):
        assert line in out, out
    assert "GEZDGNBV" not in out and "pass-" not in out and "me@example.com" not in out
    out = run("restore", str(file), "--apply", steps=first)
    assert "Restored 4 of 4" in out, out
    out = run("login", "list")
    assert "site  me@example.com  (code)" in out and 'work/site  zoé "z"' in out, out
    assert value("site/password") == "pass-w" and value("work/site/password") == "pass-2"
    before = time.time()
    out = run("otp", "alone")
    assert any(code_at(moment) in out for moment in (before, time.time())), out
    assert "no login" in run("info", "alone")
    out = run("otp", "site/otp")
    assert not any(code_at(moment) in out for moment in (before, time.time()))
    out = run("restore", str(file), "--apply", steps=first)
    assert "Nothing to restore" in out and "username" not in out, out
    # The login Keychain cannot hold codes or usernames, with or without the service.
    for service in (str(vault), None):
        reset()
        for apply in ([], ["--apply"]):
            out = run("restore", str(file), "--keychain", *apply, steps=first, service=service)
            assert f"skipped site/otp (isolated, code{ASK})" in out and f"skipped alone (isolated, code{ASK})" in out, out
            assert "new     site/password (Touch ID, without its username)" in out, out
            assert "2 authenticator codes need the service" in out and "add --keychain" not in out, out
            assert ("secret service install" in out) == (service is None) and "without --keychain" in out, out
        assert set(login()) == {"l", "site/password", "work/site/password"}
        assert "GEZDGNBV" not in store.read_text() and "me@example.com" not in store.read_text()
    reset()
    out = run("restore", str(file), "--apply", steps=first, service=None)
    assert f"skipped site/password (isolated, with a username{ASK})" in out and set(login()) == {"l"}, out
    assert "secret service install" in out and "Codes and usernames" in out, out
    # Passwords restored without their usernames can get them back.
    run("restore", str(file), "--apply", "--keychain", steps=first)
    out = run("restore", str(file), "--apply", steps=first)
    assert 'exists  site/password (username in the file: "me@example.com")' in out, out
    assert "secret move NAME/password --to service" in out and "secret login edit NAME --username" in out, out
    run("move", "site/password", "--to", "service", steps=YES)
    assert "me@example.com" in run("restore", str(file), steps=first)
    run("login", "edit", "site", "--username", "mine")
    assert "me@example.com" not in run("restore", str(file), steps=first)
    # With only codes, the login Keychain is no help.
    reset()
    run("otp", "add", "a", steps=[(KEY, SEED + "\n")])
    only = work / "only.backup"
    out = run("backup", str(only), steps=twice)
    assert "It includes 1 authenticator setup key." in out and "passwords" not in out, out
    out = run("restore", str(only), steps=first, service=None)
    assert "secret service install" in out and "--keychain" not in out, out
    # v0.6.0 could move a code to the login Keychain.
    put(stray=(f"otpauth://totp/secret?secret={SEED}&algorithm=SHA1&digits=6&period=30", "", "otp"))
    out = run("backup", str(work / "stray.backup"), steps=twice, ok=False)
    assert "Problem with stray" in out and "secret delete" in out and SEED not in out, out
    run("delete", "stray", "--yes")
    assert login() == {}


def backups_keep_modes():
    if PLAIN:
        return
    reset()
    file = work / "modes.backup"
    put(l=("value-l", "", ""), app__prod__l=("value-p", "", ""), t=("value-t", "", "touch"))
    for name in ("a", "b", "c", "d"):
        run("set", name, steps=[(HIDDEN, f"value-{name}\n")])
    run("edit", "b", "--mode", "session", "--minutes", "60")
    run("edit", "b", "--expires", "2020-03-01")
    for name in ("c", "d"):
        run("edit", name, "--mode", "open", steps=[("Type open", "open\n")])
    run("backup", str(file), steps=twice)
    assert not any(word in file.read_bytes() for word in (b"value-", b"session", b"2020-03"))

    def modes():
        found = {}
        for name in isolated_names():
            found[name] = [line for line in run("info", name).splitlines() if line.startswith("Mode ")][0][5:]
        return found
    typed = [("Type open", "open\n")]
    hour, opened = "session, 60 minutes", "open, without any approval"
    # The preview shows each mode, and nothing is saved.
    reset()
    out = run("restore", str(file), steps=first)
    for line in ("a (isolated, ask)", f"b (isolated, {hour}, expires 2020-03-01)", f"c (isolated, {opened})",
                 "l (isolated, ask)", "app/prod/l (isolated, ask)", "t (isolated, ask)"):
        assert f"new     {line}\n" in out, out
    assert "Type open" not in out and modes() == {}
    # Any other word stops it before the first change.
    out = run("restore", str(file), "--apply", steps=first + [("Type open", "yes\n")], ok=False)
    assert "able to get c, d, without asking" in out and modes() == {}, out
    out = run("restore", str(file), "--apply", steps=first + typed)
    assert "Prompt: Restore 7 credentials, 2 of them open without any approval, from " in out, out
    for name, new in (("b", hour), ("c", opened), ("d", opened)):
        assert f"Service prompt: change {name} from ask to {new}" in out, out
    strict = {"a": "ask", "app/prod/l": "ask", "l": "ask", "t": "ask"}
    assert modes() == {**strict, "b": hour, "c": opened, "d": opened}, modes()
    assert "2020-03-01" in run("info", "b") and value("b") == "value-b" and login() == {}
    # Without the service's approvals, they stay stricter, and only the first one asks.
    reset()
    out = run("restore", str(file), "--apply", steps=first + typed, FIXTURE_SERVICE_DENY="1")
    assert "Restored 7 of 7" in out and (
        f"Not applied: b was {hour}. It is now ask. "
        "To change it, run secret edit b --mode session --minutes 60\n") in out, out
    for name in ("c", "d"):
        assert f"{name} was {opened}. It is now ask. To change it, run secret edit {name} --mode open" in out, out
    assert out.count("Service prompt: ") == 1 and modes() == {**strict, "b": "ask", "c": "ask", "d": "ask"}, out
    assert "2020-03-01" in run("info", "b")
    # What had no protection gets the user's default. The rest does not.
    reset()
    run("vault", "default", "session", "--minutes", "60")
    out = run("restore", str(file), "--apply", steps=first + typed)
    assert f"new     l (isolated, {hour})\n" in out and "change b " not in out, out
    assert modes() == {**strict, "l": hour, "b": hour, "c": opened, "d": opened}, modes()
    # Also when the default is open.
    reset()
    run("vault", "default", "open", steps=typed)
    out = run("restore", str(file), "--apply", steps=first + typed)
    assert "able to get c, d, l, without asking" in out and "Service prompt" not in out, out
    assert modes() == {**strict, "l": opened, "b": hour, "c": opened, "d": opened}, modes()
    # The login Keychain cannot keep any of this, and the user is told.
    reset()
    out = run("restore", str(file), "--apply", "--keychain", steps=first)
    assert f"Left out: b ({hour}, expires 2020-03-01), c ({opened}), d ({opened})" in out, out
    assert set(login()) == {"a", "app/prod/l", "b", "c", "d", "l", "t"} and login()["c"][2] == "touch"
    # Some do not fit in the vault.
    reset()
    file.unlink()
    long = "n" * 81
    put(**{long: ("v", "", ""), "text": ("v", "two\nlines", ""), "fits": ("v", "", "")})
    run("backup", str(file), steps=twice)
    put()
    out = run("restore", str(file), "--apply", steps=first)
    assert f"skipped {long}. Its name is longer" in out and "skipped text. Its description" in out, out
    assert "Restored 1 of 1" in out and login() == {}, out
    left = '2 credentials left out. See the reason after "skipped" above'
    assert out.rstrip().endswith(left), out
    for apply in ([], ["--apply"]):
        assert run("restore", str(file), *apply, steps=first).rstrip().endswith(left)
    # Damaged settings are not lost without a word.
    file.unlink()
    for note in vault.glob("users/*/vault/notes/*"):
        note.write_text("junk")
    assert "The settings of fits are damaged" in run("backup", str(file), steps=twice)
    # A file from a release has no modes.
    old = work / "release.backup"
    reset()
    put(l=("value-l", "", ""))
    run("set", "a", steps=[(HIDDEN, "value-a\n")])
    shutil.rmtree(vault)
    run("set", "a", steps=[(HIDDEN, "value-a\n")], FIXTURE_PLAIN="1")
    run("backup", str(old), steps=twice, FIXTURE_PLAIN="1")
    assert version(old.name) == 2
    # Releases refuse the new version.
    assert "Not a supported secret backup" in run("restore", str(file), steps=first, ok=False, FIXTURE_PLAIN="1")
    reset()
    run("vault", "default", "session")
    run("restore", str(old), "--apply", steps=first)
    assert modes() == {"a": "ask", "l": "session, 15 minutes"}, modes()


def backups_keep_programs():
    if PLAIN:
        return
    reset()
    file = work / "programs.backup"
    for name in ("a", "b", "c"):
        run("set", name, steps=[(HIDDEN, f"value-{name}\n")])
    for name, path in (("a", "/bin/sh"), ("a", "/usr/bin/env"), ("b", "/bin/ls")):
        run("edit", name, "--program", path)
    run("edit", "b", "--mode", "session")
    assert "Backed up 3" in run("backup", str(file), steps=twice)
    assert b"/bin/" not in file.read_bytes()
    restore = ["restore", str(file)]
    limited = {"a": '(isolated, ask, only with "/bin/sh", "/usr/bin/env")',
               "b": '(isolated, session, 15 minutes, only with "/bin/ls")', "c": "(isolated, ask)"}

    def start(name, program="/bin/sh", **more):
        return run("run", "--env", f"V={name}", "--", program, "-c", 'echo "<$V>"', **more)
    reset()
    out = run(*restore, steps=first)
    for name, text in limited.items():
        assert f"new     {name} {text}\n" in out, out
    # Also if an interpreter has another name.
    for path in ("/bin/sh", "/usr/bin/env"):
        assert out.count(f'"{path}" can run any other program or script') == 1, out
    assert '"/bin/ls" can run' not in out, out
    # It stops right after saving the first one, which already has its limit.
    run(*restore, "--apply", steps=first, ok=False, FIXTURE_STOP_MOVE="saved")
    assert isolated_names() == ["a"] and 'Programs "/bin/sh", "/usr/bin/env"\n' in run("info", "a")
    assert "can be used only by" in run("get", "a", ok=False)
    assert "<value-a>" in start("a")
    out = run(*restore, "--apply", steps=first)
    assert "exists  a\n" in out and "Restored 2 of 2" in out and "In the file" not in out, out
    # The approval of the mode keeps the programs.
    assert "change b from ask to session, 15 minutes" in out, out
    info = run("info", "b")
    assert "Mode session, 15 minutes\n" in info and 'Programs "/bin/ls"\n' in info, info
    assert "value-b" not in start("b", ok=False)
    assert "Programs" not in run("info", "c") and "value-c" in run("get", "c")

    # What exists is never changed, only named.
    run("edit", "c", "--program", "/bin/ls")
    run("edit", "a", "--program", "any")
    out = run(*restore, "--apply", steps=first)
    assert "Nothing to restore" in out and "Service prompt" not in out, out
    # The command stays one command, also with a quotation mark that has an accent.
    folder = work / "it'\u0301s; touch HACK #"
    folder.mkdir()
    shutil.copy("/bin/ls", folder / "tool")
    run("set", "d", steps=[(HIDDEN, "value-d\n")])
    run("edit", "d", "--program", str(folder / "tool"))
    run("backup", str(work / "quote.backup"), steps=twice)
    run("edit", "d", "--program", "any")
    shown = run("restore", str(work / "quote.backup"), steps=first)
    command = next(line for line in shown.splitlines() if "secret edit d " in line).split("run secret ", 1)[1]
    assert shlex.split(command) == ["edit", "d", "--program", str(folder / "tool"), "--only"], command
    run("delete", "d", "--yes")

    everything = "run secret edit a --program '/bin/sh' --program '/usr/bin/env' --only\n"
    assert everything in out, out
    assert 'Now: ask, only with "/bin/ls", no expiry date. ' in out, out
    assert "run secret edit c --program any\n" in out and out.count("In the file") == 2, out
    assert "can be used only by" in run("get", "c", ok=False)

    # With damaged settings, the list saved with the value stays.
    reset()
    run(*restore, "--apply", steps=first)
    for note in vault.glob("users/*/vault/notes/*"):
        note.write_text("junk")
    damaged = work / "damaged.backup"
    out = run("backup", str(damaged), steps=twice)
    assert "Service prompt: LIMITS AND PROGRAMS UNKNOWN: Export all 3" in out, out
    assert "The settings of a are damaged" in out and "certain programs may be lost" in out, out
    out = run("restore", str(damaged), steps=first)
    assert "exists  a\n" in out, out
    # Nobody knows the list now, so the command has all of it.
    assert everything in out and "Now: unknown, because its settings are damaged. " in out, out
    reset()
    out = run("restore", str(damaged), "--apply", steps=first)
    assert f"new     a {limited['a']}\n" in out and 'b (isolated, ask, only with "/bin/ls")' in out, out
    assert 'Programs "/bin/sh", "/usr/bin/env"\n' in run("info", "a")

    # A list with others is replaced in one step, which the printed command does.
    reset()
    run(*restore, "--apply", steps=first)
    run("edit", "a", "--program", "/bin/cat", "--program", "/usr/bin/env", "--only")
    run("edit", "b", "--program", "/bin/cat")
    out = run(*restore, steps=first)
    assert everything in out and "run secret edit b --program '/bin/ls' --only\n" in out, out
    out = run("edit", "a", "--program", "/bin/sh", "--program", "/usr/bin/env", "--only")
    assert ("Service prompt: let a be used only by 2 programs (1 new) and their updates, all of which can run "
            "any other program or script, and no longer by 1 other. New: ") in out, out
    # Fewer need no approval.
    run("edit", "b", "--program", "/bin/ls", "--only", FIXTURE_SERVICE_DENY="1")
    assert "In the file" not in run(*restore, steps=first)

    # Another version of the same program is only mentioned.
    reset()
    tool = work / "versioned"
    def build(text):
        new = work / "versioned.new"
        source = work / "versioned.c"
        source.write_text('int main(void) { return ' + text + '; }')
        subprocess.run(["xcrun", "clang", str(source), "-o", str(new)], check=True)
        subprocess.run(["codesign", "--force", "--sign", "-", str(new)], check=True, capture_output=True)
        new.replace(tool)
    build("0")
    shutil.copy("/bin/sh", work / "harmless")
    run("set", "v", steps=[(HIDDEN, "value-v\n")])
    run("edit", "v", "--program", str(tool), "--program", str(work / "harmless"))
    versions = work / "versions.backup"
    run("backup", str(versions), steps=twice)
    build("1")
    run("edit", "v", "--program", str(tool))
    out = run("restore", str(versions), steps=first)
    assert "In the file" not in out and f'"{tool.resolve()}" is another version here than in the file\n' in out, out
    reset()
    out = run("restore", str(versions), steps=first)
    assert f'"{(work / "harmless").resolve()}" can run any other program or script' in out, out

    # The login Keychain cannot keep the limit, so the user has to accept that.
    reset()
    keychain = [*restore, "--keychain"]
    lost = "Every program can then ask for these there: a, b\n"
    out = run(*keychain, steps=first)
    assert ("new     a (Touch ID, without its limit to sh, env)\n" in out and "new     c (Touch ID)\n" in out
            and "new     b (Touch ID, without its limit to ls)\n" in out and lost in out), out
    assert "Type yes" not in out and login() == {}, out
    for answer in ("no\n", "\n"):
        out = run(*keychain, "--apply", steps=first + [("Type yes", answer)], ok=False)
        assert lost in out and "Cancelled" in out and "rompt: " not in out and login() == {}, out
    # Without a service that works, this is the only way to get them back.
    for service in (str(vault), None):
        put()
        out = run(*keychain, "--apply", steps=first + YES, service=service)
        assert "Restored 3 of 3" in out and set(login()) == {"a", "b", "c"} and isolated_names() == [], out
        assert login()["a"] == ("value-a", "", "touch"), login()
    # Nobody is asked about what exists, or without a limit.
    put(a=("mine", "", ""), b=("mine", "", ""))
    out = run(*keychain, "--apply", steps=first)
    assert "Restored 1 of 1" in out and "Every program" not in out and login()["a"][0] == "mine", out
    # With only a passphrase.
    reset()
    only = {"FIXTURE_NO_TOUCH": "1", "FIXTURE_PASSPHRASE": "a made-up passphrase"}
    assert "Restored 3 of 3" in run(*restore, "--apply", steps=first, **only)
    assert "<value-a>" in start("a", **only) and 'Programs "/bin/ls"\n' in run("info", "b", **only)


def interrupted_restores():
    if PLAIN:
        return
    reset()
    file = work / "steps.backup"
    for name in ("b", "c", "d"):
        run("set", name, steps=[(HIDDEN, f"value-{name}\n")])
    typed = [("Type open", "open\n")]
    run("edit", "b", "--mode", "session", "--minutes", "60")
    run("edit", "b", "--expires", "2020-03-01")
    run("edit", "c", "--mode", "open", steps=typed)

    # Using a credential changes nothing that is saved.
    def use(_):
        assert "value-c" in run("get", "c")
        return ""
    out = run("backup", str(file), steps=twice + [("Service prompt: Export", use)], FIXTURE_PROMPT_SECONDS="2")
    assert "Backed up 3" in out, out
    restore = ["restore", str(file)]
    assert "In the file" not in run(*restore, steps=first)
    reset()
    # It stops right after saving the first one.
    run(*restore, "--apply", steps=first + typed, ok=False, FIXTURE_STOP_MOVE="saved")
    assert isolated_names() == ["b"] and "Expires 2020-03-01" in run("info", "b")
    mode = "secret edit b --mode session --minutes 60"
    out = run(*restore, "--apply", steps=first + typed)
    assert "exists  b\n" in out and "Restored 2 of 2" in out, out
    assert ("In the file: session, 60 minutes, expires 2020-03-01. Now: ask, expires 2020-03-01. "
            f"To use the file's, run {mode}\n") in out, out
    assert out.count("In the file") == 1, out
    run("edit", "b", "--expires", "none")
    run("edit", "d", "--expires", "2030-01-01")
    out = run(*restore, steps=first)
    assert f"run {mode}, then secret edit b --expires 2020-03-01\n" in out, out
    assert "Now: ask, expires 2030-01-01. To use the file's, run secret edit d --expires none\n" in out, out
    # Also when the file goes to the login Keychain.
    assert mode in run(*restore, "--keychain", steps=first)
    # Damaged settings are not mistaken for the ones in the file.
    for note in vault.glob("users/*/vault/notes/*"):
        note.write_text("junk")
    assert "run secret edit d --mode ask\n" in run(*restore, steps=first)

    # Without Touch ID, only what asks cannot be used.
    reset()
    run("vault", "default", "open", steps=typed)
    out = run(*restore, "--apply", steps=first + typed + [("Type yes", "yes\n")], FIXTURE_NO_TOUCH="1")
    warning = out[out.index("Touch ID is unavailable"):out.index("Type yes")]
    assert "b (isolated, session" in warning and "d (isolated, ask)" in warning and "c (" not in warning, out
    # What would be open needs an approval first, which is not possible either.
    reset()
    out = run(*restore, "--apply", steps=first + typed + [("Type yes", "no\n")], ok=False, FIXTURE_NO_TOUCH="1")
    assert "  c (isolated, ask)" in out[out.index("Touch ID is unavailable"):], out
    # A Mac with only a passphrase approves in the service.
    reset()
    only = {"FIXTURE_NO_TOUCH": "1", "FIXTURE_PASSPHRASE": "a made-up passphrase"}
    out = run(*restore, "--apply", steps=first + typed, **only)
    assert "Touch ID is unavailable" not in out and "Restored 3 of 3" in out, out
    for text in ("change b from ask to session, 60 minutes", "change c from ask to open, without any approval"):
        assert f"Service prompt: {text}" in out, out
    assert "Mode session, 60 minutes" in run("info", "b", **only) and "Mode open" in run("info", "c", **only)
    # There is really no other way there.
    assert "value-d" in run("get", "d", **only)
    run("get", "d", ok=False, FIXTURE_NO_TOUCH="1")


def isolated_names():
    return sorted(line.split()[0] for line in run("list").splitlines() if "(isolated" in line)


def modes_and_notices():
    if PLAIN:
        reset()
        run("generate", "app/a")
        for args in (["edit", "app/a", "--mode", "open"], ["edit", "app/a", "--expires", "2030-01-01"],
                     ["vault", "default", "session"]):
            assert "encrypted vault" in run(*args, steps=[("Type open", "open\n")][:"open" in args], ok=False)
        assert "Mode" not in run("info", "app/a") and "No notices" in run("notices")
        return
    reset()
    run("generate", "app/a")
    info = run("info", "app/a")
    assert "Mode ask\n" in info and "No use recorded since 20" in info, info
    # Typing anything else changes nothing.
    run("edit", "app/a", "--mode", "open", steps=[("Type open", "yes\n")], ok=False)
    assert "Mode ask\n" in run("info", "app/a")
    run("edit", "app/a", "--mode", "session", "--minutes", "60")
    # In a real terminal, one approval also covers later uses there, and says so.
    assert "allow any use in this terminal for 60 minutes" in run("get", "app/a")
    assert "allow any use" not in run("rotate", "app/a", steps=[("Enter", "made-up\n")])
    assert "has ended" in run("lock", FIXTURE_SERVICE_DENY="1")
    assert "session, 60 minutes" in run("info", "app/a") and "app/a (isolated, session)" in run("list")
    for bad in (["session", "--minutes", "4"], ["open", "--minutes", "5"], ["never"], ["session", "--minutes"]):
        run("edit", "app/a", "--mode", *bad, ok=False)
    run("edit", "app/a", "--mode", "open", steps=[("Type open", "open\n")])
    assert "open credentials" not in run("list")
    # Nobody has to approve now, and the user is told afterwards.
    denied = {"FIXTURE_SERVICE_DENY": "1"}
    assert "2 uses of open credentials. See secret notices" in (
        run("get", "app/a", **denied) and run("run", "--env", "V=app/a", "--", "/bin/sh", "-c", ":", **denied))
    out = run("notices")
    assert "app/a: 2 uses" in out and 'called "sh"' in out, out
    assert "2 uses of open" in run("list")
    assert "by run" in run("info", "app/a")
    assert "open app/a success" in run("history")
    run("notices", "--clear", ok=False, **denied)
    run("notices", "--clear")
    assert "No notices" in run("notices") and "open credentials" not in run("list")
    run("edit", "app/a", "--mode", "ask", **denied)
    run("get", "app/a", ok=False, **denied)
    # Dates block nothing.
    run("edit", "app/a", "--expires", "2020-02-29", **denied)
    assert "2020-02-29 (this date has passed)" in run("info", "app/a")
    run("get", "app/a")
    assert "still 2020-02-29" in run("rotate", "app/a", steps=[("Enter", "made-up\n")])
    run("edit", "app/a", "--expires", "2021-02-29", ok=False)
    run("edit", "app/a", "--expires", "none")
    assert "Expires" not in run("info", "app/a")
    # The default is for new ones only.
    assert run("vault", "default").strip() == "ask"
    run("vault", "default", "session")
    run("generate", "app/b")
    run("generate", "app/prod/b")
    assert "session, 15 minutes" in run("info", "app/b") and "Mode ask\n" in run("info", "app/a")
    assert "Mode ask\n" in run("info", "app/prod/b")
    assert "always asks" in run("edit", "app/prod/b", "--mode", "session", ok=False)
    put(k=("made-up", "", ""))
    assert "login Keychain" in run("edit", "k", "--mode", "ask", ok=False)
    # Protected ones keep asking, the others get the default, and the user sees which.
    put(k=("made-up", "", ""), t=("made-up", "", "touch"), prod__k=("made-up", "", ""))
    out = run("move", "k", "t", "prod/k", "--to", "service", steps=YES)
    assert "k  session, 15 minutes\n" in out and "t  ask\n" in out and "prod/k  ask\n" in out, out
    assert "session, 15 minutes" in run("info", "k")
    assert "Mode ask\n" in run("info", "t") and "Mode ask\n" in run("info", "prod/k")


BACKED_UP = [("Do you have", "yes\n")]


def keeping():
    """The question after an import that leaves the login Keychain empty."""
    return [("Type delete", "\n")] if (work / "audit" / "audit.log").exists() else []


STEPS = ("approved", "marked", "saved", "verified", "ended", "deleted")


def importing():
    reset()
    shutil.rmtree(work / "audit", ignore_errors=True)
    long = "n" * 81
    code = f"otpauth://totp/secret?secret={SEED}&algorithm=SHA1&digits=6&period=30"
    put(app__key=("value-1", "a note", ""), app__prod__key=("value-2", "", ""), app__touch=("value-3", "", "touch"),
        github__token=("tok_1", "", URL), code=(code, "", "otp"), big=("v" * 9000, "", ""),
        text=("v", "d" * 1025, ""), hidden=("v", "a\u202eb", ""), rule=("tok_2", "", "http://plain.example"),
        **{long: ("v", "", ""), "bad name\x1b": ("v", "", "")})
    if not SEALED:
        before = store.read_text()
        for args in ([], ["--apply"]):
            assert "encrypted vault" in run("vault", "import", *args, ok=False)
        assert store.read_text() == before and isolated() == []
        return
    assert "not installed" in run("vault", "import", service=None, ok=False)
    assert "Simulated service problem" in run("vault", "import", "--apply", service="broken", ok=False)
    run("vault", "default", "session")
    run("access", "allow", "codex", "app/key", "--expires", "36h")
    run("access", "allow", "codex", "github/token", "--broker", "--minutes", "5")
    run("access", "allow", "claude", "github/token", "--fetch", "a,b.c")
    before = (store.read_text(), sorted(work.glob("audit/**/*")), run("history"))
    out = run("vault", "import")
    for line in ("app/key  session, 15 minutes\n", "app/prod/key  ask\n", "app/touch  ask\n",
                 "github/token  ask, broker-only\n"):
        assert line in out, (line, out)
    stays = out.split("These stay in the login Keychain:")[1]
    for name, reason in ((long, "too long"), ("code", "Authenticator codes"), ("text", "description"),
                         ("hidden", "description"), ('"bad name\\u{1B}"', "Keychain Access"), ("rule", "HTTPS")):
        assert f"{name}: " in stays and reason in stays, (name, out)
    assert "Preview only" in out and "rompt: " not in out and "value-" not in out and "\x1b" not in out
    assert (store.read_text(), sorted(work.glob("audit/**/*")), run("history")) == before
    for args in (["--other"], ["--apply", "x"]):
        run("vault", "import", *args, ok=False)
    # Without an approval, or an answer about the backup, nothing changes. Nothing is read either.
    run("vault", "import", "--apply", steps=BACKED_UP, ok=False, FIXTURE_SERVICE_DENY="1", FIXTURE_DENY="1")
    for steps in ([("Do you have", "\n")], [("Do you have", "no\n"), ("path", "\n")]):
        out = run("vault", "import", "--apply", steps=steps, ok=False, FIXTURE_DENY="1")
        assert "Cancelled" in out and "rompt: " not in out, out
    file = work / "import.backup"
    refused = run("vault", "import", "--apply", steps=[("Do you have", "no\n"), ("path", f"{file}\n")], ok=False)
    assert "bad name" in refused and isolated() == [], refused
    entries = json.loads(store.read_text())
    for name in ("bad name\x1b", "code", "big", "rule"):
        del entries[name]
    store.write_text(json.dumps({**entries, "big": {"value": "v" * 9000, "description": "", "rule": ""}}))
    out = run("vault", "import", "--apply", steps=BACKED_UP)
    assert out.count("rompt: ") == 1, out
    assert ("Service prompt: move 5 credentials from the login Keychain into the vault, "
            "where 2 of them will ask once in each terminal for up to 15 minutes: app/key, app/prod/key, app/touch, big, github/token") in out, out
    assert "big: Expected 1" in out and "Moved 4 credentials into the vault" in out, out
    assert "value-" not in out and "tok_" not in out
    for hint in ("secret access allow codex app/key --expires 36h", str(work),
                 "secret access allow codex github/token --broker --minutes 5 --expires 30d",
                 "secret access allow claude github/token --fetch a,b.c --expires 30d"):
        assert hint in out, (hint, out)
    assert json.loads(run("access", "list")) == []
    assert set(login()) == {long, "text", "hidden", "big"}
    assert "Mode session, 15 minutes" in run("info", "app/key") and "a note" in run("info", "app/key")
    for name in ("app/prod/key", "app/touch", "github/token"):
        assert "Mode ask\n" in run("info", name)
    assert [value(name) for name in ("app/key", "app/prod/key", "app/touch")] == ["value-1", "value-2", "value-3"]
    run("move", "github/token", "--to", "keychain")
    assert login()["github/token"] == ("tok_1", "", URL)
    assert "move-in app/key success" in run("history")
    # What cannot move is no reason to fail, or to ask anything.
    run("move", "github/token", "--to", "service", steps=YES)
    out = run("vault", "import", "--apply", steps=[("Do you have", "yes\n")])
    assert "Moved 0 credentials" in out, out
    put()
    assert "Nothing to import" in run("vault", "import") and "Nothing to import" in run("vault", "import", "--apply")


def imports_keep_programs():
    if not SEALED:
        return
    for apply in (["move", "x", "--to", "service"], ["vault", "import", "--apply"]):
        reset()
        run("set", "x", steps=[(HIDDEN, "value-x\n")])
        run("edit", "x", "--program", "/bin/sh")
        # As an interrupted move leaves it, when the copy was limited since.
        put(x=("value-x", "", ""), y=("value-y", "", ""))
        out = run(*apply, steps=YES if apply[0] == "move" else BACKED_UP + keeping())
        assert 'x  ask, only with "/bin/sh"\n' in out and "Moved x" in out, out
        assert "x" not in login() and 'Programs "/bin/sh"\n' in run("info", "x")
        assert "can be used only by" in run("get", "x", ok=False) and value("x") == "value-x"
    assert "Programs" not in run("info", "y") and "value-y" in run("get", "y")


def import_offers_a_backup():
    if not SEALED:
        return
    file = work / "import.backup"
    for only in ({}, {"FIXTURE_NO_TOUCH": "1", "FIXTURE_PASSPHRASE": "a made-up passphrase"}):
        reset()
        file.unlink(missing_ok=True)
        put(a=("value-a", "", "touch"), b=("tok_b", "", URL))
        out = run("vault", "import", "--apply", limit=40, **only,
                  steps=[("Do you have", "no\n"), ("path", f"{file}\n")] + twice + keeping())
        assert f"Service prompt: Export all 2 credentials to {file}" in out, out
        assert "Service prompt: move 2 credentials" in out and "\nPrompt: " not in out, out
        assert login() == {} and file.exists()
        # The backup is good.
        reset()
        assert "new     a" in run("restore", str(file), steps=first)


def only_a_passphrase():
    if not SEALED:
        return
    only = {"FIXTURE_NO_TOUCH": "1", "FIXTURE_PASSPHRASE": "a made-up passphrase"}
    reset()
    put(a=("value-a", "", "touch"), b=("tok_b", "", URL))
    run("move", "a", "--to", "service", steps=YES, ok=False, **{**only, "FIXTURE_PASSPHRASE": "too short"})
    reset()
    put(a=("value-a", "", "touch"), b=("tok_b", "", URL))
    out = run("move", "a", "--to", "service", steps=YES, **only)
    run("vault", "import", "--apply", steps=BACKED_UP + keeping(), **only)
    assert login() == {} and "\nPrompt: " not in out
    run("move", "a", "b", "--to", "keychain", **{**only, "FIXTURE_PASSPHRASE": "a wrong passphrase"}, ok=False)
    assert login() == {}
    run("move", "a", "b", "--to", "keychain", **only)
    assert login() == {"a": ("value-a", "", "touch"), "b": ("tok_b", "", URL)}


def interrupted_imports():
    """Stops after every step of every credential. Each one must always be somewhere, and end up in the
    vault once."""
    if not SEALED:
        return
    start = {"app/a": ("value-a", "note a", ""), "app/prod/b": ("tok_b", "", URL), "c": ("value-c", "", "touch")}
    for step in STEPS:
        for time_ in (1, 2, 3) if step not in ("approved", "marked") else (1,):
            where = (step, time_)
            reset()
            shutil.rmtree(work / "audit", ignore_errors=True)
            put(**{name.replace("/", "__"): entry for name, entry in start.items()})
            run("vault", "default", "session")
            run("access", "allow", "codex", "c")
            run("vault", "import", "--apply", steps=BACKED_UP, ok=False, FIXTURE_STOP_MOVE=f"{step} {time_}")
            kept, listed_ = login(), run("list")
            for name, entry in start.items():
                assert name in listed_, (where, name)
                assert kept.get(name, entry) == entry, (where, name)
            done = [name for name in start if name not in kept]
            assert len(done) == (time_ if step == "deleted" else time_ - 1), (where, done)
            # What left the login Keychain can be opened.
            for name in done:
                if start[name][2] != URL:
                    assert value(name) == start[name][0], (where, name)
            # No readable file says what was moved. The user allowed "c" before, so that name is there.
            for file in (work / "audit").glob("**/*"):
                text = str(file) + (file.read_text() if file.is_file() else "")
                for name in ("app/a", "app/prod/b"):
                    assert name not in text and hashlib.sha256(name.encode()).hexdigest() not in text, (where, file)
            if len(done) < 3:
                out = run("vault", "import", "--apply", steps=BACKED_UP + keeping())
                assert out.count("rompt: ") == 1, (where, out)
            else:
                assert "Nothing to import" in run("vault", "import", "--apply")
            assert not (work / "audit" / "moving" / "unfinished").exists(), where
            assert login() == {} and json.loads(run("access", "list")) == [], where
            assert json.loads(run("list", "--json")) == sorted(start), where
            assert "Mode session" in run("info", "app/a") and "Mode ask\n" in run("info", "app/prod/b"), where
            run("vault", "default", "ask")
            run("move", *start, "--to", "keychain")
            assert {name: entry[:2] for name, entry in login().items()} == {
                name: entry[:2] for name, entry in start.items()}, where
            # Nothing says any more that a move is unfinished.
            run("edit", "c", "--description", "x", service="broken")


def interrupted_moves():
    """`move` after every step, in both directions."""
    for target in ("service", "keychain"):
        for step in ("starting", *STEPS):
            if step == "starting" and target == "service" or step in ("approved", "ended") and (
                    target == "keychain" or not SEALED) or step == "deleted" and target == "service" and not SEALED:
                continue
            reset()
            put(a=("value-a", "", "touch"), b=("value-b", "", "touch"))
            if target == "keychain":
                run("move", "a", "b", "--to", "service", steps=YES)
            asked = YES if target == "service" else []
            run("move", "a", "b", "--to", target, steps=asked, ok=False, FIXTURE_STOP_MOVE=step)
            vaulted = [name for name in json.loads(run("list", "--json")) if name not in login()]
            assert sorted([*login(), *vaulted]) == ["a", "b"], (target, step)
            run("move", "a", "b", "--to", target, steps=asked)
            assert sorted(login()) == ([] if target == "service" else ["a", "b"]), (target, step)
            assert isolated() == (["a", "b"] if target == "service" else []), (target, step)
            for name in ("a", "b"):
                assert "value-" + name in run("get", name), (target, step)


def import_in_groups():
    if not SEALED:
        return
    reset()
    many = {f"many/{number:03}": (f"value-{number}", "", "") for number in range(70)}
    put(**many)
    out = run("vault", "import", "--apply", steps=BACKED_UP, ok=False, limit=60, FIXTURE_STOP_MOVE="approved 2")
    assert out.count("rompt: ") == 2 and "vault\n" in out and "move 64 credentials" in out, out
    assert set(login()) == set(list(many)[64:]) and isolated() == list(many)[:64]
    out = run("vault", "import", "--apply", steps=BACKED_UP, limit=60, ok=False, FIXTURE_WRONG_KEY="1")
    assert "Moved 0 of 6, then stopped at many/064" in out and "run the command again" in out, out
    run("delete", "many/064", "--yes", "--from", "service")
    run("vault", "import", "--apply", steps=BACKED_UP + keeping(), limit=60)
    assert login() == {} and json.loads(run("list", "--json")) == list(many) == isolated()
    assert value("many/000") == "value-0" and value("many/069") == "value-69"


def later_groups():
    """What one group could not do is said for all of them."""
    if not SEALED:
        return
    many = {f"many/{number:03}": (f"value-{number}", "", "") for number in range(70)}
    reset()
    put(**many)
    out = run("vault", "import", "--apply", steps=BACKED_UP, ok=False, limit=60, FIXTURE_SERVICE_DENY="move 6 credentials")
    assert "Moved 64 of 70, then stopped: Authentication failed" in out and "Nothing was moved" not in out, out
    assert set(login()) == set(list(many)[64:]) and isolated() == list(many)[:64]
    reset()
    put(**many)
    out = run("vault", "import", "--apply", steps=BACKED_UP, ok=False, limit=60,
              FIXTURE_FAIL_READ="many/003", FIXTURE_SERVICE_DENY="move 6 credentials")
    assert "Moved 63 of 70, then stopped" in out and "many/003: Simulated refusal" in out, out
    reset()
    put(**many)
    out = run("vault", "import", "--apply", steps=BACKED_UP, limit=60, FIXTURE_FAIL_READ="many/065")
    assert "Moved 69 credentials" in out and "many/065: Simulated refusal" in out, out
    assert "Nothing was moved" not in out and list(login()) == ["many/065"] and len(isolated()) == 69


def stays_before_a_failure():
    """What stays is also shown if a later one in the same group stops the move."""
    if not SEALED:
        return
    reset()
    put(a=("v", "", ""), b=("v", "", ""))
    process, _ = start("vault", "import", "--apply", FIXTURE_CHANGE_MOVE="a", FIXTURE_PAUSE_MOVE="saved")
    process.stdin.write("yes\n")
    process.stdin.flush()
    wait_until_paused(process)
    (work / "paused").unlink()
    wait_until_paused(process)
    for file in vault.glob("users/*/vault/records/*"):
        file.write_text("junk")
    (work / "paused").unlink()
    out = process.communicate(timeout=20)[0]
    assert process.returncode and "then stopped at b" in out, out
    assert out.count("  a: The two copies of a differ") == 1 and set(login()) == {"a", "b"}, out


def approved_modes():
    if not SEALED:
        return
    reset()
    run("vault", "default", "open", steps=[("Type open", "open\n")])
    put(a=("value-a", "", ""), b=("value-b", "", ""), c=("value-c", "", "touch"))
    out = run("move", "a", "--to", "service", steps=YES)
    assert "Service prompt: move a from the login Keychain into the vault, where it will open without asking\n" in out.replace("\r", ""), out
    put(b=("value-b", "", ""), c=("value-c", "", "touch"))
    out = run("vault", "import", "--apply", steps=BACKED_UP + keeping())
    assert "into the vault, where 1 of them will open without asking: b, c" in out, out
    assert "Mode open" in run("info", "b") and "Mode ask\n" in run("info", "c")
    # A copy that opens more freely than its original may now.
    for command in ("move", "import"):
        for step in (None, "verified"):
            reset()
            run("vault", "default", "session")
            put(x=("value-x", "", ""))
            run("move", "x", "--to", "service", steps=YES, ok=False, FIXTURE_STOP_MOVE="saved")
            assert "Mode session" in run("info", "x")
            put(x=("value-x", "", "touch"))
            args = ["move", "x", "--to", "service"] if command == "move" else ["vault", "import", "--apply"]
            steps = YES if command == "move" else BACKED_UP + ([] if step else keeping())
            out = run(*args, steps=steps, ok=not step, **({"FIXTURE_STOP_MOVE": step} if step else {}))
            assert "x  ask\n" in out and "will ask once" not in out and "Mode ask\n" in run("info", "x"), out
            assert bool(login()) == bool(step)


def imports_keep_what_differs():
    if not SEALED:
        return
    for field, other in enumerate(("value-y", "other", "touch")):
        reset()
        put(x=("value-x", "", URL if field == 2 else ""), y=("tok_y", "", ""))
        if field == 2:
            put(x=("tok_x", "", URL), y=("tok_y", "", ""))
        run("move", "x", "--to", "service", steps=YES, ok=False, FIXTURE_STOP_MOVE="saved")
        entries = json.loads(store.read_text())
        entries["x"][("value", "description", "rule")[field]] = other
        store.write_text(json.dumps(entries))
        out = run("vault", "import", "--apply", steps=BACKED_UP)
        assert "x: The two copies of x differ" in out and "value-" not in out and "Moved 1 credential " in out, out
        assert list(login()) == ["x"] and "both places" in run("list") and isolated() == ["x", "y"], out
    reset()
    put(x=("before", "", ""))
    out = run("vault", "import", "--apply", steps=BACKED_UP, FIXTURE_CHANGE_MOVE="x")
    assert "x: The two copies of x differ" in out and "Moved 0 credentials" in out and login()["x"][0] == "after", out
    # One that changes its rule after the preview is not moved as if it had none.
    reset()
    put(x=("value-x", "", ""), y=("value-y", "", ""))

    def protect(_):
        put(x=("value-x", "", "touch"), y=("value-y", "", ""))
        return "yes\n"
    out = run("vault", "import", "--apply", steps=[("Do you have", protect)])
    assert "x: It has changed" in out and list(login()) == ["x"] and isolated() == ["y"], out
    # Nobody approved.
    out = run("vault", "import", "--apply", steps=BACKED_UP, ok=False, FIXTURE_SERVICE_DENY="1")
    assert "Moved" not in out and list(login()) == ["x"], out
    # The same name in two keychains, and one whose copy is damaged.
    reset()
    put(x=("v", "", ""), y=("v", "", ""))
    assert "x: " in run("vault", "import", FIXTURE_TWICE="x").split("These stay")[1]
    # macOS did not let it be read.
    out = run("vault", "import", "--apply", steps=BACKED_UP, FIXTURE_FAIL_READ="y")
    assert list(login()) == ["y"] and isolated() == ["x"] and "y: Simulated refusal" in out, out
    reset()
    put(x=("v", "", ""), y=("v", "", ""))
    run("move", "x", "--to", "service", steps=YES, ok=False, FIXTURE_STOP_MOVE="saved")
    file = damage("x")
    assert f"damaged:{file.stem}" in run("vault", "import").split("These stay")[1]
    # A grant that cannot be read is found before anything moves.
    grants.mkdir(parents=True, exist_ok=True)
    (grants / "bad.json").write_text("junk")
    out = run("vault", "import", "--apply", steps=BACKED_UP, ok=False)
    assert "bad.json" in out and "rompt: " not in out and "Moved" not in out, out
    assert "y" in login() and isolated() == [], out
    (grants / "bad.json").unlink()


def setting_up():
    """What `service install` asks at the end."""
    if not SEALED:
        return
    reset()
    default = lambda answer: ("Type a number", answer + "\n")
    out = run("service", "finish-setup", steps=[default("")])
    assert "Service prompt: change the default for new credentials from ask to session, 15 minutes" in out, out
    assert "any program in that terminal" in out.lower() and "login Keychain" not in out, out
    assert run("vault", "default").strip() == "session, 15 minutes"
    reset()
    put(a=("value-a", "", ""), b=("value-b", "", "touch"))
    out = run("service", "finish-setup", steps=[default("2"), ("Type yes", "\n")])
    assert "a  ask\n" in out and "secret vault import" in out and "rompt: " not in out, out
    assert set(login()) == {"a", "b"} and isolated() == []
    # A refusal or a problem later does not undo the installation.
    out = run("service", "finish-setup", steps=[default("1")], FIXTURE_SERVICE_DENY="1")
    assert "Authentication failed" in out and "secret vault default" in out and "secret vault import" in out, out
    assert set(login()) == {"a", "b"}
    run("history")
    log = work / "audit" / "audit.log"
    run("access", "allow", "codex", "a")
    assert " a success" in log.read_text()
    out = run("service", "finish-setup", steps=[default("1"), ("Type yes", "yes\n")] + BACKED_UP + [("Type delete", "\n")])
    assert "a  session, 15 minutes\n" in out and "b  ask\n" in out and login() == {}, out
    assert log.exists()
    put(c=("value-c", "", ""))
    run("vault", "import", "--apply", steps=BACKED_UP + [("Type delete", "delete\n")])
    assert not log.exists() and "move-in c success" in run("history")
    # Nobody is there to answer.
    put(c2=("value-c", "", ""))
    run("service", "finish-setup", steps=[default("\x04")])
    assert set(login()) == {"c2"}
    for answer, ways in (("", "touch"), ("1", "touch"), ("2", "passphrase"), ("3", "touch passphrase")):
        out = run("service", "choose-ways", steps=[default(answer)])
        assert out.strip().splitlines()[-1].strip() == ways and "weaker" in out, out
    run("service", "choose-ways", steps=[default("4")], ok=False)
    out = run("service", "choose-ways", FIXTURE_NO_TOUCH="1")
    assert out.strip().splitlines()[-1].strip() == "passphrase" and "Type a number" not in out, out


def after_an_update():
    """What `service update` offers at the end."""
    if not SEALED:
        return
    reset()
    assert "Type yes" not in run("service", "finish-update"), "nothing to move"
    put(a=("value-a", "", ""), b=("value-b", "", "touch"))
    out = run("service", "finish-update", steps=[("Type yes to move them", "\n")])
    assert "a  ask\n" in out and "secret vault import" in out and "rompt: " not in out, out
    assert set(login()) == {"a", "b"} and isolated() == []
    # The update has succeeded, so a refusal here is not a failure of it.
    out = run("service", "finish-update", steps=[("Type yes to move them", "yes\n")] + BACKED_UP, FIXTURE_SERVICE_DENY="1")
    assert "Authentication failed" in out and "secret vault import" in out and set(login()) == {"a", "b"}, out
    # A script cannot answer, and must not wait.
    settings = {**os.environ, "FIXTURE_STORE": str(store), "FIXTURE_SERVICE": str(vault)}
    done = subprocess.run([program, "service", "finish-update"], input="yes\nyes\n", env=settings,
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0 and "Type yes" not in done.stdout and "secret vault import" in done.stdout, done
    assert set(login()) == {"a", "b"}
    (work / "audit" / "audit.log").unlink(missing_ok=True)  # Otherwise, it asks about that too.
    out = run("service", "finish-update", steps=[("Type yes to move them", "yes\n")] + BACKED_UP)
    assert login() == {} and set(isolated()) == {"a", "b"}, out


# Starts secret with exactly these variables, also ones that no shell would pass on.
RAW = """
import ctypes, sys
count = int(sys.argv[1])
def words(items): return (ctypes.c_char_p * (len(items) + 1))(*items, None)
variables = [bytes.fromhex(word) for word in sys.argv[2:2 + count]]
command = [word.encode() for word in sys.argv[2 + count:]]
ctypes.CDLL(None).execve(command[0], words(command), words(variables))
sys.exit(99)
"""


def clean_runs():
    """A command started with --clean-env gets what was asked for, and nothing else."""
    reset()
    run("set", "app/isolated", steps=[(HIDDEN, "value-one\n")])
    run("set", "app/login", "--keychain", steps=[(HIDDEN, "value-two\n")])
    basics = [b"HOME=/Users/made-up", b"PATH=/usr/bin:/bin", b"LANG=en_US.UTF-8", b"TERM=dumb", b"TMPDIR=/tmp/\xff"]
    others = [b"FIXTURE_STORE=" + str(store).encode(), b"FIXTURE_SERVICE=" + (str(vault) if SEALED else "none").encode(),
              b"API_TOKEN=made-up", b"SSH_AUTH_SOCK=/tmp/agent", b"HOME=/tmp/second", b"API_TOKEN=second",
              b"no-equals-sign", b"=empty-name", b"LC_OTHER=x", b"home=lower", b"BASH_FUNC_x%%=() { :; }"]
    name = "app/isolated" if SEALED else "app/login"

    def start(*args, command=("/usr/bin/env",)):
        variables = [word.hex() for word in basics + others]
        done = subprocess.run([sys.executable, "-c", RAW, str(len(variables)), *variables, program, "run", *args, "--", *command],
                              capture_output=True, cwd=work, timeout=30)
        return done.returncode, sorted(done.stdout.splitlines()), done.stderr.decode()

    for entry, secret in ((name, b"value-one" if SEALED else b"value-two"), ("app/login", b"value-two")):
        status, got, error = start("--clean-env", "--env", f"KEY={entry}")
        assert (status, got) == (0, sorted(basics + [b"KEY=" + secret])), (got, error)
    status, got, error = start("--clean-env", "--keep", "SSH_AUTH_SOCK", "--env", f"LANG={name}", command=("env",))
    assert status == 0 and b"SSH_AUTH_SOCK=/tmp/agent" in got and len(got) == len(basics) + 1, (got, error)
    assert b"LANG=en_US.UTF-8" not in got, "the credential wins"
    profile = work / ".secret.toml"
    before = profile.read_text() if profile.exists() else None
    profile.write_text(f'[dev]\nKEY = "{name}"\n')
    status, got, error = start("--clean-env", "dev")
    assert status == 0 and len(got) == len(basics) + 1, (got, error)
    # Without it, everything goes along as before.
    status, got, error = start("dev")
    assert status == 0 and b"API_TOKEN=made-up" in got and b"SSH_AUTH_SOCK=/tmp/agent" in got, (got, error)
    # Mistakes are found before anything is approved or started.
    history = run("history")
    for args in (["--keep", "HOME", "dev"], ["--clean-env", "--keep", "MISSING", "dev"], ["dev", "--clean-env"],
                 ["--clean-env", "--keep", "HOME", "--keep", "HOME", "dev"], ["--clean-env"],
                 ["--clean-env", "--keep", "API_TOKEN", "--env", f"API_TOKEN={name}"], ["--env", f"K={name}", "--clean-env"]):
        status, got, error = start(*args)
        assert status == 1 and got == [] and "rompt: " not in error, (args, got, error)
        assert "made-up" not in error, error
    assert "MISSING is not set" in start("--clean-env", "--keep", "MISSING", "dev")[2]
    assert run("history") == history
    profile.unlink() if before is None else profile.write_text(before)


def ending_access():
    """Deleting or renaming a login entry ends its agent access, in every kind of build."""
    names = lambda: sorted(rule["name"] for rule in json.loads(run("access", "list", service=None)))
    for service in ("broken", None, str(vault)):
        reset()
        shutil.rmtree(work / "audit", ignore_errors=True)
        put(x=("v", "", ""), y=("v", "", ""), other=("v", "", ""), locked=("v", "", "touch"))
        for name in ("x", "y", "other", "locked"):
            run("access", "allow", "codex", name, service=None)
        run("access", "allow", "claude", "x", service=None)
        out = run("delete", "x", "--yes", service=service)
        assert out.count("Removed agent access") == 2 and names() == ["locked", "other", "y"], out
        # It does not come back with the name.
        run("generate", "x", "--keychain", service=service)
        assert names() == ["locked", "other", "y"]
        run("delete", "locked", "--yes", service=service, ok=False, FIXTURE_DENY="1")
        run("delete", "missing", "--yes", service=service, ok=False)
        assert names() == ["locked", "other", "y"] and "locked" in login()
        if service == "broken":
            continue
        run("rename", "y", "z", service=service)
        assert names() == ["locked", "other"] and "z" in login()
        # An older version left access to a name that is free now.
        entries = store.read_text()
        run("access", "allow", "codex", "z", service=None)
        old = json.loads(entries)
        del old["z"]
        store.write_text(json.dumps(old))
        run("rename", "x", "z", service=service)
        assert names() == ["locked", "other"]
        # Nothing ends if the new name is taken.
        run("rename", "locked", "other", service=service, ok=False)
        run("generate", "other", "--keychain", service=service, ok=False)
        assert names() == ["locked", "other"]
    # An approval that is still open for the old entry does not count for a new one.
    process, _ = start("access", "allow", "codex", "z", service="none", FIXTURE_PROMPT_SECONDS="4")
    time.sleep(1)
    run("delete", "z", "--yes", service=None)
    out = process.communicate("", timeout=20)[0]
    assert process.returncode and "revoked" in out and names() == ["locked", "other"], out
    put(z=("v", "", ""))
    process, _ = start("access", "allow", "codex", "z", service="none", FIXTURE_PROMPT_SECONDS="4")
    time.sleep(1)
    run("delete", "z", "--yes", "--from", "keychain")
    out = process.communicate("", timeout=20)[0]
    assert process.returncode and "revoked" in out and names() == ["locked", "other"], out


def old_access_and_new_entries():
    """Access that outlived its entry, as v0.7.0 and Keychain Access leave it, never works for a new one."""
    names = lambda: sorted(rule["name"] for rule in json.loads(run("access", "list", service=None)))
    file, env = work / "old.backup", work / "old.env"
    env.write_text("KEY=value\n")
    for service in ("broken", None, str(vault)):
        reset()
        shutil.rmtree(work / "audit", ignore_errors=True)
        file.unlink(missing_ok=True)
        put(old__KEY=("v", "", ""))
        run("backup", str(file), "--keychain", steps=twice, service=service)
        ways = [(["generate", "old/KEY", "--keychain"], []),
                (["set", "old/KEY", "--keychain"], [(HIDDEN, "v\n")]),
                (["add", "old/KEY", "--keychain"], [("description", "\n"), (HIDDEN, "v\n")]),
                (["import", str(env), "old", "--apply", "--keychain"], []),
                (["restore", str(file), "--apply", "--keychain"], first),
                (["move", "old/KEY", "--to", "keychain"], [])]
        for args, steps in ways:
            if service == "broken" and args[0] in ("restore", "move") or service is None and args[0] == "move":
                continue
            reset()
            put(old__KEY=("v", "", ""), other=("v", "", ""))
            for name in ("old/KEY", "other"):
                run("access", "allow", "codex", name, service=None)
            put(other=("v", "", ""))
            if args[0] == "move":
                run("generate", "old/KEY")
            assert names() == ["old/KEY", "other"], args
            out = run(*args, steps=steps, service=service)
            assert "old/KEY" in login() and names() == ["other"], (service, args, out)
            run("access", "revoke", "--all", service=None)


def unreadable_access():
    """One bad file does not hold up everything, unless it could allow access to the new name."""
    names = lambda: sorted(rule["name"] for rule in json.loads(run("access", "list", service=None)))
    for service in (None, str(vault)):
        reset()
        shutil.rmtree(work / "audit", ignore_errors=True)
        put(x=("v", "", ""), y=("v", "", ""), z=("v", "", ""))
        for name in "xyz":
            run("access", "allow", "codex", name, service=None)
        bad = grants / "bad.json"
        bad.write_text("junk")
        out = run("delete", "x", "--yes", service=service)
        assert "Removed agent access" in out and str(bad) in out and "x" not in login(), out
        assert str(bad) in run("rename", "y", "y2", service=service) and "y2" in login()
        bad.unlink()
        assert names() == ["z"]
        newer = lambda grant: json.dumps({"version": 3, "grant": grant})
        for content in (newer({"name": "new"}), newer({"names": ["a"]}), None):
            bad.write_text(content or "junk")
            bad.chmod(0o600 if content else 0)
            for args in (["rename", "z", "new"], ["generate", "new", "--keychain"]):
                out = run(*args, service=service, ok=False)
                assert str(bad) in out and "new" not in login() and "Removed" not in out, (content, out)
            bad.unlink()
            assert names() == ["z"]
        # Nothing of a file is imported, so that it can be imported again.
        (work / "two.env").write_text("A=1\nB=2\n")
        bad.write_text(newer({"name": "env/B"}))
        into = ("import", str(work / "two.env"), "env", "--apply", "--keychain")
        assert str(bad) in run(*into, service=service, ok=False) and "env/A" not in login()
        bad.unlink()
        run(*into, service=service)
        assert {"env/A", "env/B"} <= set(login())
        bad.write_text(newer({"name": "another"}))
        run("rename", "z", "new", service=service)
        bad.unlink()
        assert names() == [] and "new" in login()


def closed_terminal():
    """Closing the window at a question ends the command, without a crash or a change."""
    reset()
    put(x=("v", "", ""))
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.update(FIXTURE_STORE=str(store), FIXTURE_SERVICE=str(vault))
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        os.execv(program, [program, "move", "x", "--to", "service"])
    out = b""
    while b"Type yes" not in out:
        out += os.read(fd, 4096)
    os.close(fd)
    status = os.waitpid(pid, 0)[1]
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 1 and list(login()) == ["x"], status


def help_names_the_vault():
    for args in (["doctor"], ["service", "other"]):
        out = run(*args, ok=args[0] != "service")
        assert ("vault" in out or "passphrase" in out) == SEALED, out
    help = run("help")
    for command in ("service downgrade", "vault import", "vault default", "vault forget-old", "lock", "notices", "review", "decoy add"):
        assert f"\nsecret {command} " in help, command


def allowed_programs():
    if PLAIN:
        reset()
        run("generate", "app/a")
        for name in ("/bin/ls", "any"):
            assert "encrypted vault" in run("edit", "app/a", "--program", name, ok=False)
        assert "Programs" not in run("info", "app/a")
        return
    reset()
    put(k=("made-up", "", ""))
    run("set", "app/a", steps=[(HIDDEN, "made-up-a\n")])
    denied = {"FIXTURE_SERVICE_DENY": "1"}
    tools = work / "tools"
    tools.mkdir()
    tool = tools / "tool"

    def build(text):
        # In a new file, as a real update does. macOS remembers the signature of the old one.
        new = tools / "new"
        source = tools / "tool.c"
        source.write_text('#include <stdio.h>\n#include <stdlib.h>\n'
                          'int main(int c, char **v) { printf("%s %s <%s>\\n", v[0], "' + text + '", getenv("V")); }')
        subprocess.run(["xcrun", "clang", str(source), "-o", str(new)], check=True)
        subprocess.run(["codesign", "--force", "--sign", "-", str(new)], check=True, capture_output=True)
        new.replace(tool)

    def start_with(*command, **more):
        return run("run", "--env", "V=app/a", "--", *command, **more)

    # The first one is a limit, so nobody is asked.
    build("one")
    out = run("edit", "app/a", "--program", str(tool), **denied)
    assert f'app/a: only secret run with "{tool}"' in out and "again after every update" in out, out
    assert "any other program" not in out
    assert f'Programs "{tool}"\n' in run("info", "app/a")
    out = start_with(str(tool))
    assert f"{tool} one <made-up-a>" in out and 'to the program "tool"' in out, out
    # Found as usual, and with the name that was typed.
    out = start_with("tool", PATH=f"{tools}:{os.environ['PATH']}")
    assert "tool one <made-up-a>" in out, out

    # Nothing else gets it, and nobody is asked.
    for args in (["get", "app/a"], ["copy", "app/a"], ["pick", "app/a"], ["move", "app/a", "--to", "keychain"]):
        out = run(*args, ok=False, steps=[("Return copies", "\r")] if args[0] == "pick" else ())
        assert "can be used only by secret run" in out and "Service prompt" not in out, out
        assert "made-up-a" not in out
    script = tools / "script"
    script.write_text("#!/bin/sh\necho ran\n")
    script.chmod(0o755)
    for command, text in ((["/bin/sh", "-c", "echo ran"], "not allowed"), ([str(script)], "is a script"),
                          (["/usr/bin/git", "--version"], "only starts another program"), (["no-such"], "Cannot find")):
        out = start_with(*command, ok=False)
        assert text in out and str(tool) in out and "Service prompt" not in out, out
        assert "\nran" not in out and "made-up-a" not in out
    assert "run/sh app/a denied" in run("history")

    # What has no identity cannot be allowed.
    run("edit", "app/a", "--program", str(script), ok=False)
    run("edit", "app/a", "--program", "no-such", ok=False)
    assert "login Keychain" in run("edit", "k", "--program", str(tool), ok=False)

    # Adding one needs an approval, and says what an interpreter means.
    run("edit", "app/a", "--program", "/bin/sh", ok=False, **denied)
    start_with("/bin/sh", "-c", ":", ok=False)
    out = run("edit", "app/a", "--program", "/bin/sh")
    assert "Service prompt: let app/a also be used by one more program and its updates, which can run any other" in out, out
    assert f'besides 1 other: "/bin/sh". The other: "{tool.resolve()}"' in out, out
    assert "can run any other program or script" in out.split("only secret run with")[1], out
    assert "<made-up-a>" in start_with("/bin/sh", "-c", 'echo "<$V>"')

    # Several in one step. A problem with one of them changes nothing, and nobody is asked.
    before = run("info", "app/a")
    for args in (["/bin/ls", "no-such"], ["any", "/bin/ls"], ["/bin/ls", "any"]):
        for only in ([], ["--only"]):
            out = run("edit", "app/a", *(word for path in args for word in ("--program", path)), *only, ok=False)
            assert "Service prompt" not in out, out
    for args in (["--only"], ["--program", "any", "--only"], ["--program"], ["--only", "--program", "/bin/ls"],
                 ["--program", "/bin/ls", "--only", "--only"], ["--program", "/bin/ls", "/bin/cat"]):
        assert "Service prompt" not in run("edit", "app/a", *args, ok=False)
    assert run("info", "app/a") == before
    out = run("edit", "app/a", "--program", "/bin/ls", "--program", "/bin/cat")
    assert "also be used by 2 more programs and their updates, besides 2 others: " in out, out
    out = run("edit", "app/a", "--program", str(tool), "--program", "/bin/sh", "--only", **denied)
    assert "Service prompt" not in out, out
    assert run("info", "app/a").split("Programs")[1].count('"/') == 2

    # A link is only a way to the program, wherever it leads now.
    link = tools / "link"
    link.symlink_to(tool)
    assert "link one <made-up-a>" in start_with(str(link))
    link.unlink()
    link.symlink_to("/bin/ls")
    start_with(str(link), ok=False)

    # The same file with other content is another program.
    build("two")
    out = start_with(str(tool), ok=False)
    assert "If it was updated, allow it again" in out and "made-up-a" not in out, out
    assert "changed program" in run("edit", "app/a", "--program", str(tool))
    assert "two <made-up-a>" in start_with(str(tool))

    # Replaced while the approval is open.
    process, _ = start("run", "--env", "V=app/a", "--", str(tool), FIXTURE_PROMPT_SECONDS="3")
    seen = ""
    while "Service prompt" not in seen:
        seen = process.stdout.readline()
        assert seen or process.poll() is None
    build("three")
    out = process.communicate(timeout=20)[0]
    assert process.returncode != 0 and "changed after it was checked" in out and "<" not in out, out

    # Without the limit, everything works as before.
    run("edit", "app/a", "--program", "any", ok=False, **denied)
    out = run("edit", "app/a", "--program", "any")
    assert "let every program use app/a, not only sh, tool" in out and "app/a: every program" in out, out
    assert "Programs" not in run("info", "app/a")
    assert "made-up-a" in run("get", "app/a") and "\nran" in start_with(str(script))

    # With damaged settings, nobody knows any more what was allowed.
    run("edit", "app/a", "--program", "/bin/sh")
    def damage():
        notes = list(vault.glob("users/*/vault/notes/*"))
        assert notes
        for note in notes:
            note.write_text("junk")
    damage()
    unknown = "Service prompt: LIMITS AND PROGRAMS UNKNOWN: "
    assert "programs are unknown" in run("info", "app/a")
    for _ in range(2):
        out = start_with(str(tool))
        assert unknown + "give app/a" in out and "<made-up-a>" in out, out
        assert unknown + "show app/a" in run("get", "app/a")
    out = start_with("/bin/sh", "-c", "echo ran", ok=False, **denied)
    assert unknown in out and "\nran" not in out, out
    assert unknown + "let app/a be used only by" in run("edit", "app/a", "--program", "/bin/sh")

    # That list is now also saved with the value, and counts after the approval.
    damage()
    out = start_with(str(tool), ok=False)
    assert unknown in out and "not allowed" in out and "made-up-a" not in out, out
    out = run("get", "app/a", ok=False)
    assert unknown in out and "can be used only by" in out and "made-up-a" not in out, out
    out = start_with("/bin/sh", "-c", "echo ran")
    assert unknown in out and "\nran" in out, out


def decoys_and_alerts():
    if PLAIN:
        reset()
        run("generate", "app/a")
        # Exactly what any unknown command says.
        assert run("decoy", "list", ok=False) == run("no-such-command", ok=False)
        assert "ALERT" not in run("get", "app/a") + run("notices")
        return
    denied = {"FIXTURE_SERVICE_DENY": "1"}
    reset()
    run("generate", "app/one")
    assert "as a decoy" in run("decoy", "add", "app/two", **denied)
    run("generate", "aws/prod/real-key")
    run("decoy", "add", "aws/prod/root-key", **denied)
    assert "production name" in run("decoy", "add", "aws/prod/other", "--mode", "open", ok=False)
    for bad in (["add", "--mode"], ["add", "a", "--mode"], ["add", "a", "open"], ["add", "../a"], ["remove", "a"], []):
        run("decoy", *bad, ok=False)

    # Which ones they are needs an approval. Everything else looks the same.
    assert "app/two" not in run("decoy", "list", ok=False, **denied)
    out = run("decoy", "list")
    assert "Service prompt: show which credentials are decoys" in out
    assert out.splitlines()[-2:] == ["app/two", "aws/prod/root-key"], out

    def same(*args, **more):
        """Compares what a program sees, which does not have a terminal."""
        seen = []
        for name in ("app/one", "app/two"):
            settings = {**os.environ, "FIXTURE_STORE": str(store), "FIXTURE_SERVICE": str(vault), **more}
            done = subprocess.run([program, *(name if arg is None else arg for arg in args)], env=settings,
                                  capture_output=True, text=True, stdin=subprocess.DEVNULL)
            text = done.stdout + "".join(
                line for line in done.stderr.splitlines(True) if not line.startswith("Service prompt: "))
            lines = [line for line in text.replace(name, "NAME").splitlines()
                     if not line.startswith(("Updated", "Last used"))]
            seen.append((done.returncode, lines))
        assert seen[0] == seen[1], (args, seen)
        return seen[0]

    for args in (["info", None], ["exists", None, "--json"], ["list", None], ["list", None, "--json"], ["search", None],
                 ["otp", None], ["broker", None], ["validate", "none"]):
        same(*args)
    same("get", None, **denied)
    same("info", None)
    history = [line.split(" ", 1)[1] for line in run("history").splitlines()
               if " app/" in line and line.endswith("(service)")]
    assert history
    assert [line.replace("one", "two") for line in history if "app/one" in line] == [
        line for line in history if "app/two" in line], history
    assert "decoy" not in "".join(history)
    assert "already exists" in run("decoy", "add", "app/one", ok=False)
    # `broker`, `otp` and `get` asked for its value. `info` and lists cannot tell.
    out = run("version")
    assert "ALERT: 3 requests for the decoy app/two, last 20" in out and "secret decoy clear" in out, out
    run("decoy", "clear")
    assert "ALERT" not in run("list")

    # The prompt tells the user, and cancelling hides nothing, also not for the next prompts.
    sentence = "Service prompt: This is a decoy. A program is looking for credentials"
    out = run("get", "aws/prod/root-key", ok=False, **denied)
    assert sentence in out and "ALERT: 1 request for the decoy aws/prod/root-key" in out, out
    run("run", "--env", "V=app/two", "--", "/bin/sh", "-c", ":")
    for args in (["list"], ["--help"], ["doctor"], ["version"], ["history"], ["get", "no/such"], ["notices"],
                 ["info", "app/one"], ["no-such-command"]):
        out = run(*args, ok=args[0] not in ("get", "no-such-command"))
        assert out.count("ALERT: ") == 2 and 'by run for a program that was called "sh"' in out, (args, out)
    assert "ALERT: a program asked for 2 decoys" in run("get", "app/one")
    # A script sees none of this.
    settings = {**os.environ, "FIXTURE_STORE": str(store), "FIXTURE_SERVICE": str(vault)}
    script = subprocess.run([program, "list"], env=settings, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    assert "ALERT" not in script.stdout + script.stderr
    run("decoy", "clear", ok=False, **denied)
    assert "ALERT: " in run("list")
    run("decoy", "clear")
    assert "No alerts" in run("decoy", "clear", ok=False)

    # Only the newest are shown, and the list shows all.
    for number in range(7):
        run("decoy", "add", f"many/n{number}")
        run("get", f"many/n{number}", ok=False, **denied)
    out = run("list")
    assert out.count("ALERT: ") == 5 and "many/n6, last" in out and "many/n1, last" not in out, out
    assert "and 2 more. See secret decoy list" in out, out
    out = run("decoy", "list")
    assert out.count("secret: ALERT: ") == 7 and "more. See" not in out, out
    run("decoy", "clear")
    for number in range(7):
        run("delete", f"many/n{number}", "--yes")
    run("decoy", "clear")

    # Without a name in the command, it asks, so that the shell history does not have it.
    assert "no shell history" in run("decoy", ok=False)
    out = run("decoy", "add", steps=[("root-key): ", "asked/one\n")])
    assert "Saved asked/one as a decoy" in out
    out = run("decoy", "add", "--mode", "session", steps=[("root-key): ", "asked/two\n")])
    assert "asked/two: session" in out, out
    out = run("decoy", "list")
    assert "asked/one" in out and "asked/two" in out
    for name in ("asked/one", "asked/two"):
        run("delete", name, "--yes")
    run("decoy", "clear")

    # Alerts of another version stay, stop nothing, and the user is told.
    [saved] = vault.rglob("alerts")
    kept = saved.read_bytes()
    saved.chmod(0)
    out = run("get", "app/one")
    assert out.count("ALERT: the alerts about decoys cannot be read now") == 2, out
    saved.chmod(0o600)
    saved.write_bytes(kept)
    assert "ALERT" not in run("list")
    # One that stays unreadable can be cleared, with nothing else to clear.
    saved.chmod(0)
    out = run("decoy", "clear")
    assert "clear the alerts about decoys, also those that cannot be read now" in out, out
    assert "ALERT" not in run("list") + run("get", "app/one")
    [aside] = vault.rglob("damaged/alerts-*")
    aside.unlink()

    # An open one asks nobody. Its value is saved nowhere in readable form.
    run("decoy", "add", "github/token", "--mode", "open")
    assert "(isolated, open)" in run("list", "github/")
    out = run("run", "--env", "V=github/token", "--", "/bin/sh", "-c", 'echo "<$V>"', **denied)
    made = out.split("<", 1)[1].split(">")[0]
    assert len(made) == 40 and "Service prompt" not in out and "ALERT: 1 request" in out
    for file in work.rglob("*"):
        if file.is_file() and not file.is_symlink():
            assert made.encode() not in file.read_bytes(), file
    # Deleting it does not delete the alert.
    run("delete", "github/token", "--yes")
    assert "2 requests for the decoy github/token" in run("list")
    # Agents see nothing that they were not allowed to use.
    asked = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "secret_list", "arguments": {}}}
    start = {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}}
    ready = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    lines = "".join(json.dumps(one) + "\n" for one in (start, ready, asked))
    out = subprocess.run([program, "mcp"], input=lines, env=settings, capture_output=True, text=True, timeout=20)
    assert '"id":1' in out.stdout.replace(" ", "") and "app/" not in out.stdout and "decoy" not in out.stdout, out
    assert "ALERT" not in out.stderr


def backups_keep_decoys():
    if PLAIN:
        return
    denied = {"FIXTURE_SERVICE_DENY": "1"}
    reset()
    file = work / "decoys.backup"
    file.unlink(missing_ok=True)
    run("set", "app/real", steps=[(HIDDEN, "value-real\n")])
    run("decoy", "add", "app/trap", "--mode", "open")
    run("decoy", "add", "app/broker")
    run("protect", "app/broker", URL)
    run("edit", "app/trap", "--program", "/bin/sh")
    run("decoy", "clear", ok=False, **denied)
    run("decoy", "clear")

    def trap():
        out = run("run", "--env", "V=app/trap", "--", "/bin/sh", "-c", 'echo "<$V>"')
        return out.split("<", 1)[1].split(">")[0]
    value = trap()
    run("decoy", "clear")

    def shown(out):
        """Without the prompt, which only the user sees."""
        return "".join(line for line in out.splitlines(True) if not line.startswith("Service prompt: "))
    out = run("backup", str(file), steps=twice, ok=False, **denied)
    assert "2 of them are decoys" in out and "decoys" not in shown(out).split("ALERT")[0], out
    assert "ALERT: a backup was requested, last" in out and not file.exists(), out
    run("decoy", "clear")
    out = run("backup", str(file), steps=twice)
    assert "Backed up 3" in out and "It includes 2 decoys" in out and "ALERT" not in out, out
    assert b"decoy" not in file.read_bytes() and version(file.name) == 4

    restore = ["restore", str(file)]
    assert "decoy" not in run(*restore, steps=[("Backup passphrase: ", "another passphrase\n")], ok=False)
    out = run(*restore, steps=first)
    assert out.count("(a decoy in the file)") == 2 and "exists  app/real\n" in out, out
    reset()
    out = run(*restore, steps=first)
    assert "new     app/trap (isolated, decoy, open" in out and "new     app/real (isolated, ask)" in out, out
    assert "new     app/broker (isolated, decoy, broker only, ask)" in out, out
    out = run(*restore, "--apply", steps=first + [("Type open", "open\n")])
    # Nobody asked for one. The user has just chosen its mode.
    assert "Restored 3 of 3" in out and "ALERT" not in out, out
    out = run("decoy", "list")
    assert out.split("decoys\n")[1].split() == ["app/broker", "app/trap"], out
    assert trap() == value and 'Programs "/bin/sh"\n' in run("info", "app/trap")
    assert "can be used only by" in run("get", "app/trap", ok=False)

    # They would look real there.
    reset()
    out = run(*restore, "--apply", "--keychain", steps=first)
    for name in ("app/trap", "app/broker"):
        assert f"skipped {name}. It is a decoy" in out, out
    assert set(login()) == {"app/real"} and "2 credentials left out" in out, out
    # Only what is restored loses a limit, so nobody has to accept that for a decoy.
    assert "Every program" not in out and "without its limit" not in out and "Type yes" not in out, out
    out = run(*restore, "--apply", steps=first, service=None)
    assert "Decoys are left out there" in out and set(login()) == {"app/real"}, out
    # Together with a real one that has a limit.
    reset()
    run(*restore, "--apply", steps=first + [("Type open", "open\n")])
    run("edit", "app/real", "--program", "/bin/ls")
    limited = work / "limited.backup"
    assert "It includes 2 decoys" in run("backup", str(limited), steps=twice)
    reset()
    out = run("restore", str(limited), "--apply", "--keychain", steps=first + YES)
    assert "Every program can then ask for these there: app/real\n" in out and out.count("without its limit") == 1, out
    assert "skipped app/trap. It is a decoy" in out and set(login()) == {"app/real"}, out


def existing_names_get_no_advice_from_decoys():
    if PLAIN:
        return
    compared = "Values of existing entries were not compared with the file.\n"
    reset()
    file = work / "advice.backup"
    file.unlink(missing_ok=True)
    run("decoy", "add", "app/trap", "--mode", "open")
    run("edit", "app/trap", "--program", "/bin/ls")
    run("edit", "app/trap", "--expires", "2030-01-01")
    run("decoy", "add", "site/password")
    run("login", "edit", "site", "--username", "made-up@example.com")
    run("set", "app/real", steps=[(HIDDEN, "value\n")])
    run("edit", "app/real", "--mode", "session")
    run("backup", str(file), steps=twice)
    # Real ones under the same names. Those settings and that username are not for them.
    for place in ("service", "login"):
        reset()
        for name in ("app/trap", "site/password", "app/real"):
            run("set", name, *(["--login"] if place == "login" else []), steps=[(HIDDEN, "mine\n")])
        for args in ([], ["--apply"], ["--keychain"]):
            out = run("restore", str(file), *args, steps=first)
            lines = out.replace("\r", "").splitlines()
            at = lines.index("exists  app/trap (a decoy in the file)")
            assert "exists  site/password (a decoy in the file)" in lines, out
            assert "made-up@example.com" not in out and "username" not in out, out
            assert "secret edit app/trap" not in out and not lines[at + 1].startswith(" "), out
            assert out.count(compared) == 1, out
            # What the file has for a real one still helps.
            assert ("secret edit app/real --mode session" in out) == (place == "service"), out
    # The same words if what exists is a decoy, and none if nothing exists.
    reset()
    run("decoy", "add", "app/real")
    out = run("restore", str(file), steps=first)
    assert "exists  app/real\n" in out and out.count(compared) == 1, out
    assert "decoy" not in "".join(line for line in out.splitlines() if "app/real" in line), out
    reset()
    assert compared not in run("restore", str(file), steps=first)


def reviewing():
    """What needs attention, and nothing that tells which credentials are decoys."""
    denied = {"FIXTURE_SERVICE_DENY": "1", "FIXTURE_DENY": "1"}
    reset()
    shutil.rmtree(work / "audit", ignore_errors=True)
    folder = work / "review folder"
    folder.mkdir()

    def files():
        return {str(file): (file.stat().st_mtime_ns, file.is_file() and file.read_bytes())
                for file in [store, *vault.rglob("*"), *(work / "audit").rglob("*")]}

    def review(*, status=0, days=0, **env):
        """Text and JSON, as a script gets them. Asks nothing and changes nothing."""
        before = files()
        settings = {**os.environ, "FIXTURE_STORE": str(store), "FIXTURE_SERVICE": str(vault), "FIXTURE_DAYS": str(days),
                    "TZ": "GMT", **denied, **env}
        done = [subprocess.run([program, "review", *more], env=settings, capture_output=True, text=True, timeout=20,
                               stdin=subprocess.DEVNULL) for more in ([], ["--json"])]
        text = done[0].stdout
        assert [one.returncode for one in done] == [status] * 2 and files() == before, (done, files() == before)
        for one in done:
            assert "rompt" not in one.stderr and "made-up" not in one.stdout + one.stderr, one
        found = json.loads(done[1].stdout)
        assert bool(found["unreadable"]) == bool(status) == ("Not complete" in text), text
        if status:
            assert "Nothing needs attention" not in text, text
        return text, found

    def allow(name, *more, agent="claude", **env):
        return re.search("Allowed (\\S+)", run("access", "allow", agent, name, *more, **env))[1]

    # Without the service, only access is covered.
    put(l1=("made-up-1", "", ""), gone=("made-up-2", "", ""))
    out, found = review(FIXTURE_SERVICE="none")
    assert out == ("Nothing needs attention\n\n2 credentials are in the login Keychain, which records no dates or use.\n"
                   "Expiry dates and last use need the vault. To set it up, run secret service install\n"), out
    assert found == {"access": [], "dates": [], "loginCredentials": 2, "unreadable": [], "unused": [],
                     "vault": "missing"}, found
    here = allow("l1", service=None)
    lost = allow("gone", service=None)
    os.chdir(folder)
    try:
        elsewhere = allow("l1", "--expires", "1h", service=None, FIXTURE_STORE=str(store))
    finally:
        os.chdir(work)
    # The test build keeps the files of an account in the current folder.
    for file in (folder / "audit" / "access").glob("*.json"):
        file.rename(grants / file.name)
    shutil.rmtree(folder)
    put(l1=("made-up-1", "", ""))
    old = "0F0E7C0A-5D1B-4F57-A3A0-6E2B7C1D9A44"
    info = work.stat()
    (grants / f"{old}.json").write_text(json.dumps({
        "id": old, "agent": "omp", "name": "l1", "minutes": 0,
        "workspace": {"path": str(work), "device": info.st_dev, "inode": info.st_ino}}))
    run("list")  # Sets up the pretend vault.
    for service in ("none", str(vault)):
        out, found = review(FIXTURE_SERVICE=service)
        assert {item["id"]: item["reasons"] for item in found["access"]} == {
            lost: ["noCredential"], elsewhere: ["noFolder"], old: ["noEnd"]}, found
        assert here not in out and not any("isolated" in item for item in found["access"]), out
        for item in (lost, elsewhere, old):
            assert out.count(f"\n{' ' * 18}secret access revoke {item}\n") == 1, out
        out, found = review(FIXTURE_SERVICE=service, days=31)
        reasons = {item["id"]: item["reasons"] for item in found["access"]}
        assert reasons[here] == ["expired"] and reasons[elsewhere] == ["expired", "noFolder"], reasons
        assert "Expired, no credential" in out and re.search("since 20..-..-..\n", out), out
    # The printed command works as it is.
    assert f"Revoked {old}" in run("access", "revoke", old, service=None)

    # Another folder has taken its place, and what is unknown is not missing.
    twin = work / "twin"
    twin.mkdir()
    file = grants / f"{here}.json"
    grant = json.loads(file.read_text())
    grant["grant"]["workspace"]["path"] = str(twin)
    file.write_text(json.dumps(grant))
    assert "something else is there now" in review()[0]
    twin.rmdir()

    # Planted text reaches neither the terminal nor a command.
    odd = "/tmp/\x1b]0;x\x07\u202e\n$(touch planted) `x`; 'a' \"b\""
    grant["grant"]["workspace"]["path"] = odd
    file.write_text(json.dumps(grant))
    out, found = review()
    assert odd in [item["folder"] for item in found["access"]]
    assert all(" " <= letter <= "~" or letter == "\n" for letter in out), repr(out)
    for line in out.splitlines():
        if line.strip().startswith("secret access"):
            assert re.fullmatch(" +secret access revoke [0-9A-F-]{36}", line), line

    # A file that cannot be read is named, with what still works.
    bad = grants / "bad $(x)\x1b.json"
    bad.write_text("junk")
    named = grants / f"{old}.json"
    named.write_text("junk")
    out, found = review(status=1)
    assert lost in out and "/bad $(x)\\u{1B}.json\"" in out, out
    assert f"secret access revoke {old}" in out and len(found["unreadable"]) == 2, out
    bad.unlink()
    named.unlink()
    grants.chmod(0)
    try:
        out, found = review(status=1)
        assert "Agent access for the login Keychain" in out and found["access"] == [], out
    finally:
        grants.chmod(0o700)
    (work / "audit").chmod(0)
    try:
        settings = {**os.environ, "FIXTURE_STORE": str(store), "FIXTURE_SERVICE": "none"}
        done = subprocess.run([program, "review"], env=settings, capture_output=True, text=True, timeout=20)
        assert done.returncode == 1 and "Agent access for the login" in done.stdout, done
    finally:
        (work / "audit").chmod(0o700)

    # The vault does not answer, or the login Keychain cannot be read. Then nothing is called missing.
    out, found = review(status=1, FIXTURE_SERVICE="broken")
    assert "Simulated service problem" in out and found["vault"] == "unreadable" and lost not in out, out
    assert "noCredential" not in str(found) and elsewhere in out and "1 credential is" in out, out
    shut = work / "shut.json"
    out, found = review(status=1, FIXTURE_STORE=str(shut))
    assert "The login Keychain. " in out and "loginCredentials" not in found and "noCredential" not in str(found), out
    assert elsewhere in out
    for bad_args in (["x"], ["--json", "x"]):
        run("review", *bad_args, ok=False)
    run("--native", "review", ok=False)
    run("access", "revoke", "--all")

    # In the vault.
    run("generate", "app/key")
    run("generate", "app/other")
    mine = allow("app/key")
    other = allow("app/other", agent="codex")
    out, found = review(days=31)
    if PLAIN:
        assert found["vault"] == "older" and "secret service update" in out, out
    assert {(item["id"], item["isolated"], item["reasons"][0]) for item in found["access"]} == {
        (mine, True, "expired"), (other, True, "expired")}, found
    assert review()[1]["access"] == []
    if PLAIN:
        return

    # A decoy with the same details has the same lines.
    run("access", "revoke", "--all")
    reset()
    run("generate", "app/one")
    run("decoy", "add", "app/two")
    today = time.time()
    date = lambda days: time.strftime("%Y-%m-%d", time.gmtime(today + days * 86400))
    for name in ("app/one", "app/two"):
        run("edit", name, "--expires", date(30))
        allow(name)

    def same(text, found):
        lines = {name: [line.replace(name, "NAME") for line in text.splitlines() if name in line]
                 for name in ("app/one", "app/two")}
        assert lines["app/one"] == lines["app/two"] and "decoy" not in text + str(found), text
        for part in ("access", "dates", "unused"):
            # One was made a moment after the other, so only the days are the same.
            one, two = ([{key: re.sub("T.*Z$", "", text) if isinstance(text, str) else text
                          for key, text in item.items() if key not in ("name", "id")}
                         for item in found[part] if item["name"] == name] for name in ("app/one", "app/two"))
            assert one == two, (one, two)
        return lines["app/one"]
    out, found = review()
    [line] = same(out, found)
    assert line == f"  Soon            NAME  {date(30)}, in 30 days" and "Last use is known only since" in out, out
    out, found = review(days=-1)
    assert found["dates"] == [] and out.startswith("Nothing needs attention"), out
    assert "Soon" in review(days=30)[0] and "today" in review(days=30)[0]
    lines = same(*review(days=31))
    assert len(lines) == 2 and "Expired" in lines[0] and "since" in lines[0] and "Expired" in lines[1], lines
    assert "Not used" not in review(days=90)[0]
    out, found = review(days=91)
    assert f"no use recorded since {date(0)}" in out and "known only" not in out and len(same(out, found)) == 3, out
    for name in ("app/one", "app/two"):
        run("get", name)
    out, found = review(days=91)
    assert f"last used {date(0)}" in same(out, found)[2], out
    # The zone of this Mac decides which day it is. In these two, it is never the same one.
    run("edit", "app/one", "--expires", time.strftime("%Y-%m-%d", time.gmtime(time.time() + (30 * 24 + 14) * 3600)))
    assert "in 30 days" in review(TZ="Pacific/Kiritimati")[0]
    assert "app/one" not in review(TZ="Pacific/Pago_Pago")[0]
    run("edit", "app/one", "--expires", "none")
    run("edit", "app/two", "--expires", "none")
    # In a terminal too. Alerts about decoys come after it, as after every other command.
    out = run("review")
    assert "Nothing needs attention" in out and "Service prompt" not in out, out
    assert "review" not in run("history")

    # Damaged credentials and settings, and access that cannot be read.
    for name in ("app/one", "app/two"):
        run("edit", name, "--expires", date(3))
    run("generate", "app/bad")
    held = allow("app/bad")
    planted = grants / f"{old}.json"
    grants.mkdir(parents=True, exist_ok=True)
    planted.write_text(json.dumps({
        "id": old, "agent": "omp", "name": "app/bad", "minutes": 0,
        "workspace": {"path": str(work), "device": info.st_dev, "inode": info.st_ino}}))
    bad = damage("app/bad")
    out, found = review(status=1)
    assert f"secret delete damaged:{bad.stem} --yes" in out and "app/one" in out and held not in out, out
    assert [item["reasons"] for item in found["access"]] == [["noEnd"]], found
    # Without its note, nobody knows its name, so nothing is called missing.
    note = bad.parent.parent / "notes" / bad.name
    kept = note.read_bytes()
    note.write_text("junk")
    out, found = review(status=1)
    assert "unreadable name" in out and "noCredential" not in str(found), out
    note.write_bytes(kept)
    run("delete", f"damaged:{bad.stem}", "--yes")
    assert ["noEnd", "noCredential"] in [item["reasons"] for item in review()[1]["access"]]
    planted.unlink()
    broken = bad.parent / ("0" * 32)
    broken.write_text("{")
    broken.chmod(0o600)
    assert "access revoke --all" in review(status=1)[0]
    # Its ID is not one that revoke takes in the encrypted vault, so the advice must work as it is.
    advice = re.search(r"Remove them with secret (access revoke [-\w]+)", run("access", "list"))[1]
    run(*advice.split())
    assert "damaged" not in run("access", "list")
    run("access", "revoke", "--all")
    notes = list(vault.glob("users/*/vault/notes/*"))
    for file in notes:
        file.write_text("junk")
    out, found = review(status=1)
    assert "secret edit app/one --program PATH, or --mode ask" in out and "secret edit app/two --program" in out, out
    assert len(same(out, found)) == 1


failed = 0
for check in (reviewing, one_change_at_a_time, exact_bytes, rule_changed_before_approval, slow_service, unfinished_moves,
              importing, imports_keep_programs, import_offers_a_backup, only_a_passphrase, interrupted_imports, import_in_groups, interrupted_moves,
              later_groups, stays_before_a_failure, approved_modes, imports_keep_what_differs, setting_up, after_an_update, clean_runs, ending_access,
              old_access_and_new_entries, unreadable_access, closed_terminal, help_names_the_vault,
              honest_output, backup_without_service, backups_cover_both_places, restoring_without_the_service,
              partial_backups_are_refused, restoring_beside_problems, damaged_copy_with_login_copy, partial_moves, old_access_stays_removed,
              refused_before_moving, copying, adding_and_showing_codes, codes_are_not_passwords, refused_setup_keys,
              logins, adding_logins_carefully, logins_that_are_not,
              usernames_are_not_lost, addresses_of_logins, browsers, both_names_for_the_keychain,
              backing_up_logins, backups_keep_modes, backups_keep_programs, interrupted_restores,
              modes_and_notices, allowed_programs, decoys_and_alerts, backups_keep_decoys,
              existing_names_get_no_advice_from_decoys):
    try:
        check()
    except (AssertionError, subprocess.TimeoutExpired) as error:
        failed += 1
        line = traceback.extract_tb(error.__traceback__)[1].lineno if error.__traceback__.tb_next else 0
        print(f"FAILED {check.__name__} near line {line}: {str(error)[:700]}")
    (work / "paused").unlink(missing_ok=True)
assert not failed, f"{failed} checks failed"
print("Isolated credential checks passed")
