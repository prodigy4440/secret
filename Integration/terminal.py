"""Run only with the disposable fixture executable built by integration.sh."""
import os
import pty
import select
import subprocess
import termios
import time


def exercise(args, steps, expected):
    print("Terminal check", args[0], flush=True)
    fd, slave = pty.openpty()
    os.set_blocking(fd, False)
    process = subprocess.Popen(
        ["./secret", *args], stdin=slave, stdout=slave, stderr=slave, start_new_session=True)
    deadline = time.monotonic() + 8
    output = b""
    cursor = 0
    try:
        for prompt, answer in steps:
            while prompt not in output[cursor:]:
                wait = deadline - time.monotonic()
                assert wait > 0 and select.select([fd], [], [], wait)[0], prompt
                chunk = os.read(fd, 4096)
                assert chunk, prompt
                output += chunk
            cursor = output.index(prompt, cursor) + len(prompt)
            if answer is not None:
                if prompt == b"Enter secret:":
                    assert not (termios.tcgetattr(slave)[3] & termios.ECHO)
                os.write(fd, answer)
        assert process.wait(timeout=8) == expected
        assert b"x" * 32 not in output
        flags = termios.tcgetattr(slave)[3]
        for flag in [termios.ECHO, termios.ICANON, termios.ISIG]:
            assert flags & flag
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=3)
        os.close(slave)
        os.close(fd)


exercise(["add"], [(b"Name (", b"fixture/new\n"), (b"optional", b"\n"),
                   (b"Enter secret:", b"x" * 32 + b"\n"), (b"Saved fixture/new", None)], 0)
exercise(["add", "fixture/dev"], [(b"Entry exists", None)], 1)
exercise(["pick"], [(b"Filter:", b"\x1b[B"), (b"> fixture/dev", b"fxbr"),
                    (b"Filter: fxbr", b"\x03"), (b"Cancelled", None)], 1)
exercise(["add", "fixture/new"], [(b"optional", b"\n"), (b"Enter secret:", b"\n"),
                                  (b"secret: Use an interactive terminal", None)], 1)
exercise(["rotate", "fixture/dev"], [(b"Enter secret:", b"replacement\n"),
                                     (b"Updated fixture/dev", None)], 0)
exercise(["rotate", "fixture/missing"], [(b"Unknown fixture", None)], 1)
exercise(["rotate", "fixture/locked"], [(b"Fixture confirmation requested", None),
                                         (b"Enter secret:", b"replacement\n"),
                                         (b"Updated fixture/locked", None)], 0)
