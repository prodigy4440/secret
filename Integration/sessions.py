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


def covered(terminal):
    """Whether a use works while every approval is refused."""
    cancel.touch()
    try:
        status, out = terminal.run(USE)
    finally:
        cancel.unlink()
    assert status == 0 or "denied" in out.lower() or "failed" in out.lower(), out
    return status == 0


def approve(terminal):
    status, out = terminal.run(USE)
    assert status == 0, out


cancel.unlink(missing_ok=True)
away.unlink(missing_ok=True)
secret("generate", NAME)
secret("edit", NAME, "--mode", "session", "--minutes", "5")
first, second = Terminal(), Terminal()
try:
    assert not covered(first), "nothing was approved yet"
    approve(first)
    assert covered(first) and covered(first), "the same terminal"
    assert not covered(second), "another terminal"
    # Without a terminal, every use asks.
    subprocess.run(["/bin/sh", "-c", USE], check=True, stdin=subprocess.DEVNULL, start_new_session=True)
    cancel.touch()
    alone = subprocess.run(["/bin/sh", "-c", USE], stdin=subprocess.DEVNULL, start_new_session=True,
                           capture_output=True)
    cancel.unlink()
    assert alone.returncode != 0, "no terminal"
    assert f"run/sh session {NAME} success" in secret("history")
    print("one terminal")

    secret("lock")
    assert not covered(first), "secret lock"
    # The service notices by itself, also if nobody asks it anything meanwhile.
    approve(first)
    away.touch()
    time.sleep(5)
    away.unlink()
    assert not covered(first), "the user was away"
    print("lock and away")

    approve(first)
    secret("edit", NAME, "--mode", "ask")
    secret("edit", NAME, "--mode", "session", "--minutes", "5")
    assert not covered(first), "the mode changed"
    approve(first)
    first.close()
    first = Terminal()
    assert not covered(first), "a new terminal"
    approve(first)
    subprocess.run(["sudo", "launchctl", "kickstart", "-k", "system/local.secret.service"], check=True)
    time.sleep(1)
    assert not covered(first), "the service restarted"
    print("changes, a closed terminal and a restart")
finally:
    cancel.unlink(missing_ok=True)
    away.unlink(missing_ok=True)
    first.close()
    second.close()
secret("delete", NAME, "--yes")
