"""Types a passphrase into the Linux build, and checks that it is read, hidden and can be cancelled."""
import os
import pathlib
import pty
import select
import sys
import tempfile
import time

folder = tempfile.TemporaryDirectory()
backup = pathlib.Path(folder.name, "backup")
backup.write_text("not a backup")


def answer(typed):
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(sys.argv[1], ["secret", "restore", str(backup)])
    out = b""
    sent = False
    end = time.time() + 20
    while time.time() < end:
        if not select.select([fd], [], [], 0.1)[0]:
            continue
        try:
            out += os.read(fd, 4096)
        except OSError:  # Linux says this when the program has ended.
            break
        if b"passphrase: " in out and not sent:
            sent = True
            os.write(fd, typed)
    else:
        os.kill(pid, 9)
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), out.decode()


status, out = answer(b"made-up words here\r")
assert status == 1 and "made-up" not in out and "Cancelled" not in out and "backup" in out.split("passphrase: ")[1], (status, out)
status, out = answer(b"\x03")
assert status == 1 and "Cancelled" in out, (status, out)
print("Hidden input passed")
