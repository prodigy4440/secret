"""Every command with isolated credentials, using a service inside the test program and a pretend
login Keychain. Never uses the real Keychain or an installed service."""
import base64
import hashlib
import hmac
import json
import os
import pathlib
import shutil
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
    out = run("list")
    return sorted(line.split()[0] for line in out.splitlines() if line.endswith("(isolated)"))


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
start = {"app/plain": ("v1", "a note", ""), "app/touch": ("v2", "", "touch"), "github/token": ("tok_1", "", URL)}
put(app__plain=start["app/plain"], app__touch=start["app/touch"], github__token=start["github/token"],
    stays=("s", "", ""))
run("access", "allow", "codex", "app/plain")
run("access", "allow", "codex", "stays")
assert len(list(grants.glob("*.json"))) == 2
moved = ["app/plain", "app/touch", "github/token"]
assert "Cancelled" in run("move", *moved, "--to", "service", steps=[("Type yes", "no\n")], ok=False)
run("move", *moved, "--to", "service", steps=YES, ok=False, FIXTURE_DENY="1")
assert isolated() == [] and len(login()) == 4 and len(list(grants.glob("*.json"))) == 2
out = run("move", *moved, "--to", "service", steps=YES)
assert out.count("Prompt: ") == 1 and "run secret backup FILE" in out and "Removed agent access" in out
assert "v1" not in out and "tok_1" not in out
assert isolated() == moved and set(login()) == {"stays"}
assert json.loads(next(iter(grants.glob("*.json"))).read_text())["grant"]["name"] == "stays"
assert "a note" in run("info", "app/plain") and URL in run("info", "github/token")
assert value("app/plain") == "v1"
assert "already isolated" in run("move", "app/plain", "--to", "service")

# Moving out: one approval for all, including broker-only entries.
run("move", *moved, "--to", "login", ok=False, FIXTURE_SERVICE_DENY="1")
assert isolated() == moved
out = run("move", *moved, "--to", "login")
assert out.count("Service prompt: ") == 1 and "tok_1" not in out
assert isolated() == []
assert login() == {"stays": ("s", "", ""), "app/plain": ("v1", "a note", "touch"),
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


def both_places():
    reset()
    put(x=("value-x", "about login", ""))
    run("move", "x", "--to", "service", steps=YES, ok=False, FIXTURE_STOP_MOVE="saved")
    # Without the service, the login copy could be the wrong one.
    for args in (["get", "x"], ["set", "x"], ["run", "--env", "A=x", "--", "/bin/echo", "ran"]):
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


def version(path):
    return json.loads((work / path).read_bytes().split(b"\n")[0])["version"]


PLAIN = bool(os.environ.get("FIXTURE_PLAIN"))
ASK = "" if PLAIN else ", ask"


def saved_as(older):
    """The version of a backup. Releases still use the ones of v0.7.0."""
    return older if PLAIN else 4


def both_places():
    reset()
    (work / "all.backup").unlink(missing_ok=True)
    put(app__log=("value-log", "", ""))
    run("set", "app/iso", "--description", "iso note", steps=[(HIDDEN, "value-iso\n")])
    run("set", "app/tok", steps=[(HIDDEN, "value-tok\n")])
    run("protect", "app/tok", URL)


def backups_cover_both_places():
    both_places()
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
    both_places()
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
    both_places()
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
    both_places()
    put(x=("v", "", ""))
    run("move", "x", "--to", "service", steps=YES, ok=False, FIXTURE_STOP_MOVE="saved")
    refused("both places")


def restoring_beside_problems():
    both_places()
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
    both_places()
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
    assert "Prompt: Export all 1 credentials to" in out and version("down.backup") == saved_as(1)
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
    assert {"move a success", "move b failed", "moved a success"} <= set(history), history[-9:]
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
    prompt = next(line for line in out.splitlines() if line.startswith("Prompt: "))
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


USER = "Username (optional, visible without Touch ID): "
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
    old = work / "old.backup"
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
    if os.environ.get("FIXTURE_PLAIN"):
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
    # Nobody was asked about anything looser when it moved.
    run("move", "k", "--to", "service", steps=[("Type yes", "yes\n")])
    assert "Mode ask\n" in run("info", "k")


failed = 0
for check in (one_change_at_a_time, exact_bytes, rule_changed_before_approval, slow_service, both_places,
              honest_output, backup_without_service, backups_cover_both_places, restoring_without_the_service,
              partial_backups_are_refused, restoring_beside_problems, damaged_copy_with_login_copy, partial_moves, old_access_stays_removed,
              refused_before_moving, copying, adding_and_showing_codes, codes_are_not_passwords, refused_setup_keys,
              logins, adding_logins_carefully, logins_that_are_not,
              usernames_are_not_lost, both_names_for_the_keychain,
              backing_up_logins, backups_keep_modes, interrupted_restores,
              modes_and_notices):
    try:
        check()
    except (AssertionError, subprocess.TimeoutExpired) as error:
        failed += 1
        line = traceback.extract_tb(error.__traceback__)[1].lineno if error.__traceback__.tb_next else 0
        print(f"FAILED {check.__name__} near line {line}: {str(error)[:700]}")
    (work / "paused").unlink(missing_ok=True)
assert not failed, f"{failed} checks failed"
print("Isolated credential checks passed")
