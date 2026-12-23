"""Checks sessions with the installed test build, in real terminals. Only for service.sh.
Usage: sessions.py PROGRAM FIXTURE_STORE PLAN"""
import os
import pathlib
import pty
import select
import subprocess
import sys
import time

program, store, plan = sys.argv[1:]
cancel, away = pathlib.Path(plan + "-cancel"), pathlib.Path(plan + "-away")
os.environ["FIXTURE_STORE"] = store
NAME = "moving/session"
USE = f"'{program}' run --env V={NAME} -- /bin/sh -c 'test ${{#V}} = 32'"


class Terminal:
    """A shell that stays open, so that several commands share its terminal."""

    def __init__(self):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.execv("/bin/sh", ["/bin/sh"])
        self.count = 0
        self.run("stty -echo; PS1=")

    def run(self, command):
        """Returns the exit status and output."""
        self.count += 1
        # The text typed here must not look like the text that ends the output.
        os.write(self.fd, f"{command}\necho \"end\"{self.count}:$?:\n".encode())
        mark, data, end = f"end{self.count}:", "", time.time() + 40
        while True:
            at = data.find(mark)
            if at >= 0 and ":" in data[at + len(mark):]:
                return int(data[at + len(mark):].split(":")[0]), data[:at]
            assert time.time() < end, f"No end: {data}"
            if select.select([self.fd], [], [], 0.1)[0]:
                data += os.read(self.fd, 65536).decode(errors="replace")

    def close(self):
        os.close(self.fd)
        os.waitpid(self.pid, 0)


def secret(*args, ok=True):
    result = subprocess.run([program, *args], capture_output=True, text=True, stdin=subprocess.DEVNULL)
    assert (result.returncode == 0) == ok, (args, result.stdout, result.stderr)
    return result.stdout


def refused(run):
    """Whether this needs an approval, which the user then refuses."""
    cancel.touch()
    try:
        status, out = run(USE)
    finally:
        cancel.unlink()
    assert status == 0 or "Authentication failed" in out, out
    return status != 0


def approve(terminal):
    status, out = terminal.run(USE)
    assert status == 0, out
    assert not refused(terminal.run), "the approval opened no session"


def alone(command):
    """In no terminal, like most commands of an agent."""
    result = subprocess.run(["/bin/sh", "-c", command], stdin=subprocess.DEVNULL, start_new_session=True,
                            capture_output=True, text=True)
    return result.returncode, result.stdout + result.stderr


def restart():
    """Ends every session. It also forgets refusals, because three in a minute pause all prompts."""
    subprocess.run(["sudo", "launchctl", "kickstart", "-k", "system/local.secret.service"], check=True)
    time.sleep(1)


cancel.unlink(missing_ok=True)
away.unlink(missing_ok=True)
secret("generate", NAME)
secret("edit", NAME, "--mode", "session", "--minutes", "5")
first, second = Terminal(), Terminal()
try:
    restart()
    assert refused(first.run), "nothing was approved yet"
    approve(first)
    assert refused(second.run), "another terminal"
    assert f"run/sh session {NAME} success" in secret("history")

    restart()
    assert refused(first.run), "the service restarted"
    approve(first)
    assert refused(alone), "no terminal"
    print("one terminal, and a restart")

    # Programs elsewhere that pretend to be in the approved terminal, while its session is open.
    status, tty = first.run("tty")
    tty = tty.strip()
    assert status == 0 and tty.startswith("/dev/tty"), tty
    # Each part ends with a restart, because three refusals within a minute pause every prompt.
    for name, attack in (
        ("its device as input", lambda command: alone(f"({command}) <{tty}")),
        ("its environment", lambda command: alone(f"export TTY={tty} SSH_TTY={tty} TERM=xterm; {command}")),
        ("another terminal with its device", lambda command: second.run(f"({command}) <{tty}")),
        ("a process that left it", lambda command: first.run(
            "/usr/bin/python3 -c 'import os, subprocess, sys; "
            "sys.exit(subprocess.run(sys.argv[1], shell=True, start_new_session=True).returncode)' "
            f'"{command.replace("$", chr(92) + "$")}"')),
    ):
        restart()
        approve(first)
        cancel.touch()
        try:
            status, out = attack(USE)
        finally:
            cancel.unlink()
        assert status != 0 and "Authentication failed" in out, f"{name}: {out}"
        assert attack(USE)[0] == 0, f"control: {name} works with an approval"
        assert not refused(first.run), f"control after {name}: the session is still open"
    print("false terminal sessions")

    restart()
    approve(first)
    secret("lock")
    assert refused(first.run), "secret lock"
    approve(first)
    # The service notices by itself, also if nobody asks it anything meanwhile.
    away.touch()
    time.sleep(5)
    away.unlink()
    assert refused(first.run), "the user was away"
    print("lock and away")

    restart()
    approve(first)
    secret("edit", NAME, "--mode", "ask")
    secret("edit", NAME, "--mode", "session", "--minutes", "5")
    assert refused(first.run), "the mode changed"
    approve(first)
    first.close()
    first = Terminal()
    assert refused(first.run), "a new terminal"
    print("changes and a new terminal")
finally:
    cancel.unlink(missing_ok=True)
    away.unlink(missing_ok=True)
    first.close()
    second.close()
restart()
secret("delete", NAME, "--yes")
