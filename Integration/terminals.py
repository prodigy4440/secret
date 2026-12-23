"""Runs a program in a terminal and answers its questions."""
import os
import pty
import select
import signal
import subprocess
import time


def drive(program, args, steps, settings, limit=15):
    """Answers prompts in order. Returns the exit status and all output. An answer can be a function
    of the output so far, which may do something first."""
    pid, fd = pty.fork()
    if pid == 0:
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        os.environ.update(settings)
        os.execv(program, [program, *args])
    data, steps, seen, end = b"", list(steps), 0, time.time() + limit
    while True:
        assert time.time() < end, f"{args} is stuck after: {data.decode(errors='replace')}"
        if select.select([fd], [], [], 0.05)[0]:
            try:
                part = os.read(fd, 65536)
            except OSError:
                part = b""
            if not part:
                break
            data += part
        while steps and (at := data.find(steps[0][0].encode(), seen)) >= 0:
            seen = at + len(steps[0][0])
            answer = steps.pop(0)[1]
            os.write(fd, (answer(data.decode(errors="replace")) if callable(answer) else answer).encode())
    os.close(fd)
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    output = data.decode(errors="replace").replace("\r\n", "\n")
    assert not steps or code != 0, f"{args} never asked {steps[0][0]!r}: {output}"
    return code, output


def plain(program, args, settings):
    """Output when it is not going to a terminal, as in a script."""
    return subprocess.run([program, *args], env={**os.environ, **settings}, check=True,
                          capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout
