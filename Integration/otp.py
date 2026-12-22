"""Checks authenticator codes with the service that PROGRAM uses, using a made-up setup key:
otp.py PROGRAM. Needs a test build, which approves by itself."""
import base64
import hashlib
import hmac
import os
import pathlib
import struct
import sys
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
print("Authenticator code checks passed")
