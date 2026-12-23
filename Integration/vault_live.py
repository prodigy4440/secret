"""Runs vault-live.sh with a test build, playing the person at the Mac:
vault_live.py NEW_PROGRAM MODE

keep, back   everything passes, then the new version stays or v0.7.0 returns
skip         the same without step 8
broken       the new version does not answer
refuse       one prompt is refused and tried again, another one is refused for good
update, passphrase, prepared, older
             Control-C during the update, with the made-up passphrase set, with everything ready to go
             back, and while v0.7.0 runs again
v0.7.0 has to be installed. After a run that was stopped, the new version may be, too."""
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

PLAN = "/private/tmp/secret-fixture-software-keys"
CANCEL, AWAY, PASSPHRASE = (pathlib.Path(f"{PLAN}-{name}") for name in ("cancel", "away", "passphrase"))
INSTALLED = "/Library/Application Support/Secret/bin/secret"
new, mode = sys.argv[1:]
starts_with_new = filecmp.cmp(INSTALLED, new, shallow=False)


def refusing(answer):
    """The next prompt is refused."""
    def act(_):
        CANCEL.touch()
        return answer
    return act


def approving(_):
    CANCEL.unlink()
    return "yes\n"


def leave(_):
    """Locks the screen for a while. The service looks every two seconds."""
    AWAY.touch()
    time.sleep(5)
    AWAY.unlink()
    return "\n"


def with_passphrase(_):
    """From now on, everything is approved in the window."""
    PASSPHRASE.write_text("made-up passphrase")
    return "yes\n"


def typed(_):
    """The test build has no window that stays open, so it has approved by now."""
    time.sleep(3)
    return "\n"


def interrupt(_):
    """Control-C, once the part with administrator rights has replaced the program."""
    for _ in range(300):
        if filecmp.cmp(INSTALLED, new, shallow=False):
            return "\x03"
        time.sleep(0.2)
    raise AssertionError("the update never started")


YES = "yes\n"
STOP = "\x03"
START = ("after your last change? Type yes or no: ", YES)
CHANGE = ("Type yes to continue: ", YES)
AGAIN = "ry again? Type yes or no: "
CLEAR = ("with that text? Type yes or no: ", YES)
MIDDLE = [CLEAR, ("no other one follow it? Type yes or no: ", YES), ("press Return here. ", leave),
          ("Type open to continue: ", "open\n"), ("after the change? Type yes or no: ", with_passphrase)]
USED = "in a window that named live-check-"
PASSED = [(USED, ""), ("Type yes or no: ", YES), ("when the passphrase is typed. ", typed)]
FORWARD = "Go back and forward again? Type yes or no: "
CHOICE = "Type keep or back: "
beginning = [START, *([] if starts_with_new else [CHANGE])]
steps = {
    "keep": [*MIDDLE, *PASSED, (FORWARD, YES), CHANGE, CHANGE, CHANGE, (CHOICE, "keep\n")],
    "back": [*MIDDLE, *PASSED, (FORWARD, YES), CHANGE, CHANGE, CHANGE, (CHOICE, "back\n"), CHANGE, CHANGE],
    "skip": [*MIDDLE, *PASSED, (FORWARD, "no\n"), (CHOICE, "keep\n")],
    "broken": [],
    "refuse": [(AGAIN, approving), (CLEAR[0], refusing(YES)), (AGAIN, "no\n")],
    "update": [("macOS needs your administrator password.", interrupt)],
    "passphrase": [*MIDDLE, (USED, STOP)],
    "prepared": [*MIDDLE, *PASSED, (FORWARD, YES), CHANGE, (CHANGE[0], STOP)],
    "older": [*MIDDLE, *PASSED, (FORWARD, YES), CHANGE, CHANGE, (CHANGE[0], STOP)],
}[mode]
if mode == "refuse":
    # Updating needs no approval, so this is for the first use after it.
    beginning[-1] = (beginning[-1][0], refusing(YES))
report = pathlib.Path.home() / ".local/state/secret/live-check/report.txt"
earlier = report.exists() and "service enroll --remove-passphrase" in report.read_text()
if earlier:
    beginning.insert(1, ("Remove the passphrase? Type yes or no: ", YES))

with tempfile.TemporaryDirectory() as folder:
    # Everything that another program could leave in the settings. None of it may ever run.
    tricked = pathlib.Path(folder) / "tricked"
    trick = f"#!/bin/bash\necho \"$0\" >> '{tricked}'\n"
    for name in ("cmp", "shasum", "grep", "osascript", "ps", "startup"):
        path = pathlib.Path(folder) / name
        path.write_text(trick)
        path.chmod(0o755)
    function = "() { echo function >> '" + str(tricked) + "'; }"
    try:
        status, output = terminals.drive(str(here / "vault-live.sh"), [new], beginning + steps, {
            "PATH": folder + ":" + os.environ["PATH"], "HOME": folder, "BASH_ENV": folder + "/startup",
            "ENV": folder + "/startup", "SHELLOPTS": "xtrace", "BASH_FUNC_health%%": function,
            "BASH_FUNC_cmp%%": function, "DEVELOPER_DIR": folder, "TMPDIR": folder}, limit=240)
    finally:
        for path in (CANCEL, AWAY, PASSPHRASE):
            path.unlink(missing_ok=True)
    assert not tricked.exists(), tricked.read_text()
print(output)
print("status", status)
assert "Stopped unexpectedly" not in output
ended = output.split("== What is there now")[-1]
RUNS = "The service works, and runs "
if mode in ("keep", "back", "skip"):
    assert status == 0 and output.rstrip().endswith("PASSED") and "FAILED" not in output
    assert "No made-up credentials are left." in ended and not report.exists()
    assert (RUNS + ("v0.7.0" if mode == "back" else "the new version")) in ended
    # The program that types is not shown. Neither is the passphrase that it could not use.
    removed = output.split("== 2 of 9.")[0].count("Service prompt: delete ")
    expected = 12 - starts_with_new + 1 + {"skip": 0, "keep": 5, "back": 6}[mode] + removed + earlier
    assert output.count("Service prompt: ") == expected, "the script promises how many prompts there are"
    assert output.count("macOS needs your administrator password.") == (
        2 + (not starts_with_new) + earlier + {"skip": 0, "keep": 3, "back": 5}[mode])
else:
    assert status != 0 and "PASSED" not in ended and ended.count("' delete live-check-") >= 1
    assert "Your credentials are ready" not in ended
    old_runs = mode in ("broken", "update", "older")
    assert (RUNS + ("v0.7.0" if old_runs else "the new version")) in ended
    assert ("live-check/new' service update" if old_runs else "live-check/old' service update") in ended
    assert ("service enroll --remove-passphrase" in ended) == (mode == "passphrase")
    assert ("Everything is as before." in ended) == (mode == "prepared")
    if mode == "broken":
        assert "FAILED  update" in output
    if mode == "refuse":
        assert "FAILED  changed to session" in output and "it has the same value" in output
