"""Runs a program in a terminal of its own and types the answers of somebody in front of it. Only for tests."""
import os, pty, sys, time

ANSWERS = [
    ("New passphrase: ", "a made-up passphrase\r"),
    ("Repeat it: ", "a made-up passphrase\r"),
    ("Type yes to continue: ", "yes\r"),
    ("Enter PIN for /dev/hidraw", None),
]


def main():
    child, terminal = pty.fork()
    if child == 0:
        os.execv(sys.argv[1], sys.argv[1:])
    text = ""
    while True:
        try:
            data = os.read(terminal, 4096)
        except OSError:
            break
        if not data:
            break
        os.write(1, data)
        text += data.decode(errors="replace")
        for question, answer in ANSWERS:
            before, found, after = text.rpartition(question)
            if found and (answer is not None or ": " in after):
                text = ""
                time.sleep(0.1)
                if answer is None:
                    answer = open("/run/keys/pin").read() + "\r"
                os.write(terminal, answer.encode())
    sys.exit(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) and 1)


main()
