"""Every command with isolated credentials, using a service inside the test program and a pretend
login Keychain. Never uses the real Keychain or an installed service."""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time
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


def run(*args, steps=(), service=str(vault), ok=True, **env):
    settings = {"FIXTURE_STORE": str(store), **env}
    if service:
        settings["FIXTURE_SERVICE"] = service
    status, output = terminals.drive(program, args, steps, settings)
    assert (status == 0) == ok, f"{args}: status {status}\n{output}"
    return output


def isolated():
    out = run("list")
    return sorted(line.split()[0] for line in out.splitlines() if line.endswith("(isolated)"))


def value(name):
    # The environment shows exactly what a program would receive.
    out = run("run", "--env", f"V={name}", "--", "/bin/sh", "-c", 'echo "<$V>"')
    return out.split("<", 1)[1].split(">")[0]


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
for args in (["broker", "app/b2"], ["access", "allow", "codex", "app/b2", "--broker"]):
    assert "not available yet" in run(*args, ok=False)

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
entries = next(vault.glob("users/*/entries"))
bad = entries / (hashlib.sha256(b"app/a").hexdigest() + ".json")
bad.write_text("junk")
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
assert out.count("Prompt: ") == 1 and "does not include" in out and "Removed agent access" in out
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
    run("move", *many[start_at:start_at + 60], "--to", "service", steps=YES)
assert isolated() == many and login() == {}

# Problems are found before anything moves.
reset()
long = "n" * 81
store.write_text(json.dumps({name: {"value": "v", "description": "", "rule": ""} for name in ("ok", long)}))
assert "secret rename" in run("move", "ok", long, "--to", "service", ok=False)
assert "Unknown" in run("move", "ok", "missing", "--to", "service", ok=False)
assert isolated() == [] and len(login()) == 2

# Backups do not include isolated entries yet, and restore respects them.
reset()
run("generate", "app/iso")
put(app__log=("v", "", ""))
PASS = "correct horse battery"
first = [("Backup passphrase: ", PASS + "\n")]
assert "1 isolated credential" in run("backup", "one.backup", steps=first + [("Repeat", PASS + "\n")])
put()
run("move", "app/iso", "--to", "login")
run("backup", "two.backup", steps=first + [("Repeat", PASS + "\n")])
run("move", "app/iso", "--to", "service", steps=YES)
assert "exists  app/iso" in run("restore", "two.backup", "--apply", steps=first)
assert login() == {} and isolated() == ["app/iso"]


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
            assert "differ" in out and "--from login" in out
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
        limit = {"help": 2, "history": 2, "__complete": 4}.get(args[0], 9)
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


def backup_without_service():
    reset()
    put(x=("v", "", ""))
    out = run("backup", "down.backup", steps=first + [("Repeat", PASS + "\n")], service="broken")
    assert "not included" in out and "Backed up 1" in out
    assert "exists  x" in run("restore", "down.backup", steps=first, service="broken")
    out = run("restore", "down.backup", "--apply", steps=first, ok=False, service="broken")
    assert "Simulated service problem" in out


def damaged_copy_with_login_copy():
    reset()
    put(x=("v", "", ""))
    run("move", "x", "--to", "service", steps=YES, ok=False, FIXTURE_STOP_MOVE="saved")
    file = next(vault.glob("users/*/entries/*.json"))
    file.write_text("junk")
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
    history = [line.split(" ", 1)[1] for line in run("history").splitlines()]
    assert history[-3:] == ["move a success", "move b attempt", "move b failed"], history[-4:]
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


failed = 0
for check in (one_change_at_a_time, exact_bytes, rule_changed_before_approval, slow_service, both_places,
              backup_without_service, damaged_copy_with_login_copy, partial_moves, old_access_stays_removed,
              refused_before_moving, copying):
    try:
        check()
    except (AssertionError, subprocess.TimeoutExpired) as error:
        failed += 1
        line = traceback.extract_tb(error.__traceback__)[1].lineno if error.__traceback__.tb_next else 0
        print(f"FAILED {check.__name__} near line {line}: {str(error)[:700]}")
    (work / "paused").unlink(missing_ok=True)
assert not failed, f"{failed} checks failed"
print("Isolated credential checks passed")
