"""Run only with the disposable fixture executable built by integration.sh."""
import os
import pty
import select
import signal
import termios
import time


def exercise(args, steps, expected):
    print("Terminal check", args[0], flush=True)
    pid, fd = pty.fork()
    if pid == 0:
        os.execv("./secret", ["secret", *args])
    deadline = time.monotonic() + 8
    output = b""
    try:
        for prompt, answer in steps:
            while prompt not in output:
                wait = deadline - time.monotonic()
                assert wait > 0 and select.select([fd], [], [], wait)[0], prompt
                chunk = os.read(fd, 4096)
                assert chunk, prompt
                output += chunk
            if answer is not None:
                if prompt == b"Enter secret:":
                    assert not (termios.tcgetattr(fd)[3] & termios.ECHO)
                os.write(fd, answer)
        while True:
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                pid = None
                assert os.waitstatus_to_exitcode(status) == expected
                break
            assert time.monotonic() < deadline
            time.sleep(0.01)
        assert b"x" * 32 not in output
        flags = termios.tcgetattr(fd)[3]
        for flag in [termios.ECHO, termios.ICANON, termios.ISIG]:
            assert flags & flag
    finally:
        if pid:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        os.close(fd)


exercise(["add"], [(b"Name (", b"fixture/new\n"), (b"optional", b"\n"),
                   (b"Enter secret:", b"x" * 32 + b"\n"), (b"Saved fixture/new", None)], 0)
exercise(["add", "fixture/dev"], [(b"Entry exists", None)], 1)
exercise(["pick"], [(b"Filter:", b"\x1b[B"), (b"> fixture/dev", b"fxbr"),
                    (b"Filter: fxbr", b"\x03"), (b"Cancelled", None)], 1)
exercise(["add", "fixture/new"], [(b"optional", b"\n"), (b"Enter secret:", b"\n"),
                                  (b"secret: ", None)], 1)
