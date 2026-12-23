"""Checks logins and authenticator codes with the service that PROGRAM uses, using a made-up setup key:
otp.py PROGRAM. Needs a test build, which approves by itself."""
import base64
import hashlib
import hmac
import os
import pathlib
import shutil
import struct
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.dont_write_bytecode = True
import terminals  # noqa: E402

SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def code_at(seconds):
    digest = hmac.new(base64.b32decode(SEED), struct.pack(">Q", int(seconds) // 30), hashlib.sha1).digest()
    start = digest[-1] & 15
    return str((struct.unpack(">I", digest[start:start + 4])[0] & 0x7FFFFFFF) % 10**6).zfill(6)


def run(*args, steps=(), ok=True):
    status, output = terminals.drive(os.path.abspath(sys.argv[1]), args, steps, {})
    assert (status == 0) == ok, f"{args}: status {status}\n{output}"
    assert SEED not in output, args
    return output


run("otp", "add", "check/otp", steps=[("Enter setup key: ", SEED + "\n")])
before = time.time()
out = run("otp", "check/otp")
assert any(code_at(moment) in out for moment in (before, time.time())), out
assert "is an authenticator code" in run("get", "check/otp", ok=False)
assert "cannot leave the service" in run("move", "check/otp", "--to", "login", ok=False)
run("delete", "check/otp", "--yes")

run("login", "add", "check", steps=[("approval): ", "made-up\n"), ("Password: ", "made-up-value\n"),
                                    ("skip): ", SEED + "\n")])
assert "check  made-up  (code)" in run("login", "list")
for option in ("--password", "--otp"):
    assert "made-up-value" not in run("login", "check", option, steps=[("Copied for", "\n")])
assert "username" in run("move", "check/password", "--to", "keychain", ok=False)
folder = tempfile.mkdtemp()
phrase = ("assphrase: ", "made up passphrase\n")
out = run("backup", folder + "/file", steps=[phrase, phrase])
assert "including 1 authenticator setup key" in out, out
run("login", "delete", "check", "--yes")
assert "check  made-up" not in run("login", "list")
run("restore", folder + "/file", "--apply", steps=[phrase])
shutil.rmtree(folder)
assert "check  made-up  (code)" in run("login", "list")
before = time.time()
out = run("otp", "check/otp")
assert any(code_at(moment) in out for moment in (before, time.time())), out
run("login", "rename", "check", "checked")
assert "made-up-value" in run("get", "checked/password")
run("login", "delete", "checked", "--yes")
assert "check" not in run("list")
print("Login and authenticator code checks passed")
