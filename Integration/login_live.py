"""Runs login-live.sh with a test build, playing the person and Claude Code:
login_live.py NEW_PROGRAM keep|back|broken|interrupt|leave"""
import filecmp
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
new, mode = sys.argv[1:]
CLAUDE = r'''#!/usr/bin/env python3
"""Pretends to be Claude Code: looks the tool up, calls it and never repeats the answer."""
import json, re, subprocess, sys
def option(name): return sys.argv[sys.argv.index(name) + 1]
assert option("--output-format") == "stream-json"
server = json.load(open(option("--mcp-config")))["mcpServers"]["live"]
tool = re.search(r"Call the (\w+) tool", option("-p"))[1]
name = re.search(r"with name (\S+?)\. ", option("-p"))
process = subprocess.Popen([server["command"], *server["args"]], stdin=-1, stdout=-1, text=True)
def send(**message):
    process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
    process.stdin.flush()
send(id=1, method="initialize", params={"protocolVersion": "2025-11-25"})
process.stdout.readline()
send(method="notifications/initialized")
send(id=2, method="tools/call", params={"name": tool, "arguments": {"name": name[1]} if name else {}})
result = json.loads(process.stdout.readline())["result"]
def used(id, name, content):
    for role, part in (("assistant", {"type": "tool_use", "id": id, "name": name, "input": {}}),
                       ("user", {"type": "tool_result", "tool_use_id": id, "content": content})):
        print(json.dumps({"type": role, "message": {"role": role, "content": [part]}}))
used("1", "ToolSearch", [{"type": "tool_reference", "tool_name": "mcp__live__" + tool}])
used("2", "Skill", "Launching skill: secret")
used("3", "mcp__live__" + tool, result["content"])
print(json.dumps({"type": "result", "result": "Done."}))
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
    return text.split("Password:   ")[-1].split()[0] + "\n"


def look(_):
    time.sleep(4)
    return "\n"


def interrupt(_):
    """Ctrl-C, once the part with administrator rights has replaced the program."""
    installed = "/Library/Application Support/Secret/bin/secret"
    for _ in range(300):
        if filecmp.cmp(installed, new, shallow=False):
            return "\x03"
        time.sleep(0.2)
    raise AssertionError("the update never started")


START = ("have a backup you made after your last change? Type yes to continue: ", "yes\n")
APPROVE = ("will be able to use your isolated credentials", "")
YES = ("Type yes to continue: ", "yes\n")
COPIED = ("Press Return to clear early.", look)
if mode == "broken":
    steps = [START, APPROVE, YES]
elif mode == "interrupt":
    steps = [START, APPROVE, YES, ("macOS needs your administrator password.", interrupt)]
elif mode == "leave":
    steps = [START, APPROVE, YES, ("approval): ", "made-up\n"), ("Password: ", shown_password),
             ("skip): ", KEY + "\n"), ("Is it the same? Type yes or no: ", "\x03")]
else:
    # The run before "back" stopped after it updated the service, so nothing is left to approve.
    steps = [START, *([APPROVE, YES] if mode == "keep" else []),
             ("approval): ", "made-up\n"), ("Password: ", shown_password), ("skip): ", KEY + "\n"),
             ("Is it the same? Type yes or no: ", "yes\n"), COPIED, COPIED,
             ("6 of 9.", cancel), ("7 of 9.", approve),
             ("Did the prompt say that? Type yes or no: ", "yes\n"),
             ("Type keep or back: ", mode + "\n"), *([APPROVE, YES] if mode == "back" else [])]
with tempfile.TemporaryDirectory() as folder:
    for name, text in (("claude", CLAUDE), ("pbpaste", PASTE)):
        path = pathlib.Path(folder) / name
        path.write_text(text)
        path.chmod(0o755)
    try:
        status, output = terminals.drive(str(here / "login-live.sh"), [new], steps, {
            "PATH": folder + ":" + os.environ["PATH"], "FIXTURE_AGENT": "claude"}, limit=150)
    finally:
        CANCEL.unlink(missing_ok=True)
print(output)
print("status", status)
assert "Stopped unexpectedly" not in output
if mode == "broken":
    assert status != 0 and "FAILED  update" in output and "is still running" in output
elif mode == "interrupt":
    assert status != 0 and "the version you had returns by itself" in output and "live-check/old' service update" in output
elif mode == "leave":
    assert status != 0 and output.count("  secret delete live-check-") == 2, "says what is left"
    assert "live-check/old' service update" in output and "Do not go back if" in output
else:
    assert status == 0 and output.rstrip().endswith("PASSED") and "FAILED" not in output
    assert ("An earlier run did not finish" in output) == (mode == "back")
    shown, expected = output.split("== 3 of 9.")[1].split("== 4 of 9.")[0].split("It should be: ")
    assert any(code in shown for code in expected.split("\n")[0].split(" or ")), shown
    # The one that is cancelled never gets as far as showing its text. "back" also removes the two
    # entries of the run before it.
    assert ("earlier entries removed" in output) == (mode == "back")
    expected = 8 - 1 + (2 if mode == "back" else 0)
    assert output.count("Service prompt: ") == expected, "the script promises eight prompts"
