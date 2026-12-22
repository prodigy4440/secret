"""Presses Tab in real interactive shells and checks the finished command line."""
import os
import pathlib
import pty
import select
import subprocess
import time

before = subprocess.run(["./secret", "history"], capture_output=True).stdout
answer = subprocess.run(["./secret", "__complete", "get", ""], capture_output=True, text=True)
assert (answer.returncode, answer.stdout, answer.stderr) == (0, "fixture/broker\nfixture/dev\n", "")
pathlib.Path("tabfolder").mkdir()
pathlib.Path("tabfolder/only-file.json").touch()

SHELLS = {
    "bash": (["/bin/bash", "--noprofile", "--norc", "-i"], ""),
    "zsh": (["/bin/zsh", "-f", "-i"], "bindkey -e; autoload -Uz compinit; compinit -u -D; "),
}
CASES = [
    ("secret bro\t", ["secret", "broker"]),
    ("secret get fixture/d\t", ["secret", "get", "fixture/dev"]),
    ("secret run --env KEY=fixture/d\t", ["secret", "run", "--env", "KEY=fixture/dev"]),
    ("secret access allow cod\tfixture/b\t--fe\t", ["secret", "access", "allow", "codex", "fixture/broker", "--fetch"]),
    ("secret access allow codex fixture/broker --action tabfolder/on\t",
     ["secret", "access", "allow", "codex", "fixture/broker", "--action", "tabfolder/only-file.json"]),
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
        os.environ.update(TERM="dumb", PS1="", HISTFILE="/dev/null", BASH_SILENCE_DEPRECATION_WARNING="1")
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
assert subprocess.run(["./secret", "history"], capture_output=True).stdout == before
print("Completion checks passed")
