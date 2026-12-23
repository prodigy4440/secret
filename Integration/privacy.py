"""Looks for made-up names, values and passphrases in every place that should not have them: the
vault's files, the logs, errors, program arguments and backups. Like isolated.py, it never uses the
real Keychain or an installed service."""
import base64
import os
import pathlib
import secrets
import shutil
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.dont_write_bytecode = True
import terminals  # noqa: E402

work = pathlib.Path("privacy").resolve()
work.mkdir()
program = shutil.which("secret")
os.chdir(work)
store, vault, copy, logs = work / "store.json", work / "service", work / "copy.backup", work / "audit"
store.write_text("{}")

# Different each time, because the arguments of every program on this Mac are searched too.
VALUE, CHANGED, PASSWORD, FILE = (f"made-up-value-{secrets.token_hex(6)}" for _ in range(4))
KEY = base64.b32encode(secrets.token_bytes(20)).decode()
PASSPHRASE, WRONG = (f"a made-up passphrase {secrets.token_hex(6)}" for _ in range(2))
HIDDEN = [VALUE, CHANGED, PASSWORD, FILE, KEY, PASSPHRASE, WRONG]
# Anyone may ask `secret` for these, but they are not readable on disk.
NAMES = ["findme/first", "findme/renamed", "findme/site", "findme/ENV", "findme-description", "findme-username"]
said = []


def run(*args, steps=(), ok=True, **more):
    settings = {"FIXTURE_STORE": str(store), "FIXTURE_SERVICE": str(vault), **more}
    status, output = terminals.drive(program, args, steps, settings, 30)
    assert (status == 0) == ok, f"{args}: status {status}\n{output}"
    said.append((args, output))
    return output


def forms(text):
    """The text itself, and the forms that a file or log could have it in."""
    data = text.encode()
    yield from (data, text.encode("utf-16-le"), data.hex().encode(), text.replace("/", "\\/").encode())
    for skip in range(3):
        # Base64 depends on what comes before, so leave out the letters that it shares.
        yield base64.b64encode(b"\0" * skip + data)[4 if skip else 0:-4]


def found(data, texts):
    return [text for text in texts if any(form in data for form in forms(text))]


def search(place, texts):
    files = [file for file in place.rglob("*") if file.is_file()] if place.is_dir() else [place]
    assert files, f"nothing in {place}"
    for file in files:
        assert not found(str(file).encode() + b"\n" + file.read_bytes(), texts), (file, found(file.read_bytes(), texts))


TYPE = "Enter secret: "
run("set", "findme/first", "--description", "findme-description", steps=[(TYPE, VALUE + "\n")])
run("login", "add", "findme/site", steps=[("approval): ", "findme-username\n"), ("Password: ", PASSWORD + "\n"),
                                          ("skip): ", KEY + "\n")])
(work / ".env").write_text(f"ENV={FILE}\n")
run("import", ".env", "findme", "--apply")
(work / ".env").unlink()
run("edit", "findme/first", "--mode", "session", "--minutes", "5")
run("rename", "findme/first", "findme/renamed")

# While a program runs, everyone on this Mac can read its arguments and those of `secret`.
arguments = run("run", "--env", "V=findme/renamed", "--", "/bin/sh", "-c", 'test -n "$V" && ps -axww -o args=')
assert "secret run --env" in arguments or "ps -axww" in arguments, arguments
run("rotate", "findme/renamed", steps=[("secret: ", CHANGED + "\n")])
assert CHANGED in run("get", "findme/renamed"), "control: this one shows it"
said.pop()

# Refused and failed uses.
run("get", "findme/renamed", ok=False, FIXTURE_SERVICE_DENY="1")
run("get", "findme/none", ok=False)
run("edit", "findme/renamed", "--mode", "open", steps=[("Type open", "open\n")])
run("run", "--env", "V=findme/renamed", "--", "/usr/bin/true")
run("access", "allow", "codex", "findme/renamed")
run("notices"), run("history"), run("info", "findme/renamed"), run("list"), run("doctor")

run("backup", str(copy), steps=[("Backup passphrase: ", PASSPHRASE + "\n"), ("Repeat passphrase: ", PASSPHRASE + "\n")])
run("restore", str(copy), steps=[("assphrase: ", WRONG + "\n")], ok=False)
run("restore", str(copy), steps=[("assphrase: ", PASSPHRASE + "\n")])

for args, output in said:
    lines = [line for line in output.splitlines() if found(line.encode(), HIDDEN)]
    assert not lines, (args, lines)
search(vault, HIDDEN + NAMES)
search(copy, HIDDEN + NAMES)
search(store, HIDDEN + NAMES)
search(logs, HIDDEN + ["findme-description", "findme-username"])

# Controls: names are readable in the files of v0.7.0, and the search notices each form.
older = work / "older"
run("generate", "findme/first", FIXTURE_PLAIN="1", FIXTURE_SERVICE=str(older))
try:
    search(older, NAMES)
    raise SystemExit("The search does not notice a readable name")
except AssertionError:
    pass
plain = work / "plain"
for form in forms(VALUE):
    plain.write_bytes(b"xx" + form + b"yy")
    try:
        search(plain, HIDDEN)
    except AssertionError:
        continue
    raise SystemExit(f"The search does not notice {form!r}")
plain.unlink()
print("No made-up name, value or passphrase was found where it should not be")
