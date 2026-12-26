"""Presses Tab in real interactive shells and checks the finished command line."""
import os
import pathlib
import pty
import select
import shutil
import subprocess
import time

before = subprocess.run(["./secret", "history"], capture_output=True).stdout
answer = subprocess.run(["./secret", "__complete", "get", ""], capture_output=True, text=True)
assert (answer.returncode, answer.stdout, answer.stderr) == (0, "fixture/broker\nfixture/dev\n", "")
pathlib.Path("tabfolder").mkdir()
pathlib.Path("tabfolder/only-file.json").touch()

# A project file that is not a regular file must not make Tab wait.
profile = pathlib.Path(".secret.toml")
saved = profile.read_text()
suggest = ["./secret", "__complete", "run", ""]
assert "dev" in subprocess.run(suggest, capture_output=True, text=True, timeout=5).stdout.split()
profile.unlink()
os.mkfifo(profile)
assert subprocess.run(suggest, capture_output=True, text=True, timeout=5).stdout == "--clean-env\n--env\n"
profile.unlink()
profile.symlink_to("/dev/tty")
pid, fd = pty.fork()
if pid == 0:
    os.execv(suggest[0], suggest)
end = time.time() + 3
while (done := os.waitpid(pid, os.WNOHANG)) == (0, 0) and time.time() < end:
    time.sleep(0.05)
os.close(fd)
if done == (0, 0):
    os.kill(pid, 9)
    os.waitpid(pid, 0)
assert done != (0, 0), "Tab waited for the terminal"
profile.unlink()
profile.write_text(saved)

SHELLS = {
    "bash": (["/bin/bash", "--noprofile", "--norc", "-i"], ""),
    "zsh": (["/bin/zsh", "-f", "-i"], "bindkey -e; autoload -Uz compinit; compinit -u -D; "),
}
CASES = [
    ("secret brok\t", ["secret", "broker"]),
    ("secret get fixture/d\t", ["secret", "get", "fixture/dev"]),
    ("secret run --env KEY=fixture/d\t", ["secret", "run", "--env", "KEY=fixture/dev"]),
    ("secret run --cl\t--ke\tMADEUP_K\t--env KEY=fixture/d\t",
     ["secret", "run", "--clean-env", "--keep", "MADEUP_KEEP", "--env", "KEY=fixture/dev"]),
    ("secret access allow cod\tfixture/b\t--fe\t", ["secret", "access", "allow", "codex", "fixture/broker", "--fetch"]),
    ("secret access allow codex fixture/broker --action tabfolder/on\t",
     ["secret", "access", "allow", "codex", "fixture/broker", "--action", "tabfolder/only-file.json"]),
    ("secret restore tabfolder/on\t--ap\t", ["secret", "restore", "tabfolder/only-file.json", "--apply"]),
    ("secret run --env A=fixture/dev -- cat tabfolder/on\t",
     ["secret", "run", "--env", "A=fixture/dev", "--", "cat", "tabfolder/only-file.json"]),
]


def read(fd, marker, seconds=10):
    out = b""
    end = time.time() + seconds
    while marker not in out:
        assert time.time() < end, out.decode(errors="replace")
        if select.select([fd], [], [], 0.1)[0]:
            out += os.read(fd, 65536)
    return out


for shell, (command, setup) in SHELLS.items():
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.update(MADEUP_KEEP="x", TERM="dumb", PS1="", HISTFILE="/dev/null", BASH_SILENCE_DEPRECATION_WARNING="1")
        os.execv(command[0], command)
    show = "show() { printf '[%s]' \"$@\" > shown; echo do''ne; }; "
    os.write(fd, (setup + show + f'eval "$(secret completions {shell})"; echo rea\'\'dy\n').encode())
    read(fd, b"ready")
    for typed, expected in CASES:
        pathlib.Path("shown").unlink(missing_ok=True)
        for part in typed.split("\t")[:-1]:
            os.write(fd, part.encode() + b"\t")
            time.sleep(0.4)
        os.write(fd, b"\x01show \n")
        read(fd, b"done")
        shown = pathlib.Path("shown").read_text()
        assert shown == "".join(f"[{word}]" for word in expected), f"{shell}: {typed!r} gave {shown}"
    os.write(fd, b"exit\n")
    os.close(fd)
    os.waitpid(pid, 0)
if shutil.which("pwsh"):
    test = pathlib.Path(__file__).with_name("completion.ps1")
    result = subprocess.run(["pwsh", "-NoProfile", "-File", test], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
else:
    assert not os.environ.get("CI"), "PowerShell is missing"
    print("PowerShell is not installed, so its completion was not tried")
assert subprocess.run(["./secret", "history"], capture_output=True).stdout == before
print("Completion checks passed")
