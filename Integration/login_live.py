"""Runs login-live.sh with a test build, playing the person and Claude Code:
login_live.py NEW_PROGRAM keep|back [SCRIPT]"""
import os
import pathlib
import sys
import tempfile
import time

here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(here))
sys.dont_write_bytecode = True
import terminals  # noqa: E402

CANCEL = pathlib.Path("/private/tmp/secret-fixture-software-keys-cancel")
KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
new, choice = sys.argv[1:3]
script = sys.argv[3] if len(sys.argv) > 3 else str(here / "login-live.sh")
CLAUDE = r'''#!/usr/bin/env python3
"""Pretends to be Claude Code: starts the server and calls the tool it was asked to call."""
import json, re, subprocess, sys
server = json.load(open(sys.argv[sys.argv.index("--mcp-config") + 1]))["mcpServers"]["live"]
name = re.search(r"with name (\S+?)\. ", sys.argv[sys.argv.index("-p") + 1])[1]
process = subprocess.Popen([server["command"], *server["args"]], stdin=-1, stdout=-1, text=True)
def send(**message):
    process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
    process.stdin.flush()
send(id=1, method="initialize", params={"protocolVersion": "2025-11-25"})
process.stdout.readline()
send(method="notifications/initialized")
send(id=2, method="tools/call", params={"name": "secret_otp", "arguments": {"name": name}})
print(json.loads(process.stdout.readline())["result"]["content"][0]["text"])
'''
PASTE = """#!/usr/bin/env python3
import subprocess
code = 'ObjC.import("AppKit"); ObjC.unwrap($.NSPasteboard.pasteboardWithName("secret-fixture").stringForType("public.utf8-plain-text")) || ""'
print(subprocess.run(["osascript", "-l", "JavaScript", "-e", code], capture_output=True, text=True).stdout.strip(), end="")
"""


def cancel(_):
    CANCEL.touch()
    return ""


def approve(_):
    CANCEL.unlink()
    return ""


def shown_password(text):
    return text.split("Password:   ")[1].split()[0] + "\n"


def look(_):
    """Leaves the script time to see the clipboard, as a person would."""
    time.sleep(4)
    return "\n"


with tempfile.TemporaryDirectory() as folder:
    for name, text in (("claude", CLAUDE), ("pbpaste", PASTE)):
        path = pathlib.Path(folder) / name
        path.write_text(text)
        path.chmod(0o755)
    wait = "Press Return to clear early."
    steps = [("Type yes to continue: ", "yes\n"), ("Type yes to continue: ", "yes\n"),
             ("Touch ID): ", "made-up\n"),
             ("Password: ", shown_password),
             ("skip): ", KEY + "\n"), ("Is it the same? Type yes or no: ", "yes\n"),
             (wait, look),
             (wait, look),
             ("6 of 9.", cancel), ("7 of 9.", approve),
             ("Did the prompt say that? Type yes or no: ", "yes\n"), ("Type keep or back: ", choice + "\n")]
    if choice == "back":
        steps.append(("Type yes to continue: ", "yes\n"))
    try:
        status, output = terminals.drive(script, [new], steps, {
            "PATH": folder + ":" + os.environ["PATH"], "FIXTURE_AGENT": "claude"}, limit=150)
    finally:
        CANCEL.unlink(missing_ok=True)
print(output)
shown = output.split("== 3 of 9.")[1].split("== 4 of 9.")[0]
expected = shown.split("It should be: ")[1].split("\n")[0].split(" or ")
assert any(code in shown.split("It should be: ")[0] for code in expected), shown
assert status == 0 and output.rstrip().endswith("PASSED") and "FAILED" not in output
