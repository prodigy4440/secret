"""Every command of `secret` with the real service, on a Linux computer made for tests.

Integration/linux-commands.sh runs it as root, with the folder that has the programs. The security keys and the
finger are pretend ones, for the real fido2-tools and fprintd. All names and values are made up.
"""
import json
import os
import pathlib
import pty
import re
import select
import shlex
import shutil
import signal
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
PRETEND = HERE.parent / "linux-approval"
LINUX = HERE.parent.parent / "Linux"
PROGRAMS = pathlib.Path(sys.argv[1])
SECRET = "/usr/libexec/secret/secret"
KEYS = pathlib.Path("/run/keys")
KEY = KEYS / "3.key"
# Not in /run, because a computer may not start programs from there.
DEVICES = "/usr/local/lib/secret-check-devices.so"
USER, OTHER = "secret-check-user", "secret-check-other"
HOME = pathlib.Path("/home") / USER
PASS = "a made-up passphrase"
ENROLL = f"sudo secret service enroll {USER}"
# The administrator types the name of the user who was shown.
NAME = (f'Type "{USER}" to continue: ', USER + "\n")
YES = ("Type yes to continue: ", "yes\n")
VALUES = ["made-up-value-1", "made-up-value-2", "made-up-token", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"]
UNITS = ["secret.socket", "secret-web.socket", "secret.service"]
# What other tests did before does not count.
BEGAN = int(time.time())
failed = []
started = []


def ok(name):
    print("ok     ", name, flush=True)


def bad(name, text=""):
    failed.append(name)
    print("FAILED ", name + ":", text, flush=True)


def check(name, good, text=""):
    ok(name) if good else bad(name, text)


def root(*command, fails=False, text=None):
    done = subprocess.run(command, input=text, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if done.returncode and not fails:
        raise SystemExit(f"{command}: {done.stdout}")
    return done.stdout


def until(name, work, seconds=20):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if work():
            return True
        time.sleep(0.2)
    if name:
        bad(name, "it did not happen in time")
    return False


def as_user(user, *command):
    return ["setpriv", "--reuid", user, "--regid", user, "--init-groups", "--reset-env", *command]


class Terminal:
    """A shell in a terminal of its own, with somebody who answers questions."""

    def __init__(self, user=USER, variables=()):
        self.process, self.file = pty.fork()
        if self.process == 0:
            os.chdir("/")
            # With a login session, because the vault of a user without one is always locked.
            shell = ["exec", "env", "PS1=[done $?]", "PATH=/usr/local/bin:/usr/bin:/bin", "HISTFILE=", *variables,
                     "bash", "--noprofile", "--norc", "--noediting", "-i"]
            os.execvp("su", ["su", "--login", user, "--session-command", shlex.join(shell)])
        self.text = ""
        self.wait_for("[done 0]")
        self.run("cd ~")

    def read(self, seconds):
        if not select.select([self.file], [], [], seconds)[0]:
            return False
        try:
            data = os.read(self.file, 65536)
        except OSError:
            data = b""
        self.text += data.decode(errors="replace").replace("\r\n", "\n")
        return bool(data)

    def wait_for(self, *texts, seconds=60):
        """Returns the text before the first one that appears, and which one it was."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            found = [(self.text.index(text), text) for text in texts if text in self.text]
            if found:
                at, text = min(found)
                before, self.text = self.text[:at], self.text[at + len(text):]
                return before, text
            self.read(0.2)
        raise SystemExit(f"Nothing of {texts} appeared after:\n{self.text}")

    def run(self, command, *answers, status=None, seconds=60):
        """Each answer is a question and what to type. An answer can also be a function."""
        os.write(self.file, (command + "\n").encode())
        self.wait_for("\n")
        shown = ""
        answers = list(answers)
        while True:
            before, text = self.wait_for(*[q for q, _ in answers[:1]], "[done ", seconds=seconds)
            shown += before
            if text == "[done ":
                code = int(self.wait_for("]")[0])
                break
            shown += text
            _, answer = answers.pop(0)
            # The mode of the terminal changes right before or after a question.
            time.sleep(0.15)
            typed = answer() if callable(answer) else answer
            if typed:
                os.write(self.file, typed.encode())
        if answers:
            shown += f"\n(never asked: {answers[0][0]})"
        if status is not None and (code == 0) != (status == 0):
            shown += f"\n(ended with {code})"
        self.status = code
        return shown

    def close(self):
        os.close(self.file)
        os.kill(self.process, signal.SIGKILL)
        os.waitpid(self.process, 0)


def expect(name, wanted, shown, not_wanted=()):
    """The command must have shown this, asked every question, and shown no value that nobody asked for."""
    wanted = [wanted] if isinstance(wanted, str) else wanted
    leaked = [v for v in VALUES if v in shown and not any(v in w for w in wanted)]
    good = all(w in shown for w in wanted) and "(never asked" not in shown and "(ended with" not in shown
    check(name, good and not leaked and not any(w in shown for w in not_wanted), shown)
    return shown


TOUCH, PASSPHRASE = "Touch your security key.", "Passphrase: "
TYPE = (PASSPHRASE, PASS + "\r")


# --- The computer


def plug(words):
    """The first word says which key it is. Another key is another device."""
    if KEY.exists() and words.split()[:1] != KEY.read_text().split()[:1]:
        KEY.unlink()
        until("unplugging a key", lambda: not os.path.exists("/dev/hidraw3"))
    if words:
        KEY.write_text(words)
        until("plugging in a key", lambda: os.path.exists("/dev/hidraw3"))


def finger(name):
    def put(waiting=True):
        # The reader is on a moment after the question.
        if waiting:
            until("a waiting reader", lambda: root("pgrep", "-f", "fprintd-verify", fails=True))
            time.sleep(1)
        (KEYS / "next").write_text(name)
        (KEYS / "next").rename(KEYS / "scan")
        return ""
    return put


def service(action):
    root("systemctl", action, *UNITS, fails=action != "start")


def prepare():
    for user in (USER, OTHER):
        root("useradd", "--create-home", "--user-group", "--shell", "/bin/bash", user)
    for user in (USER, OTHER):
        (pathlib.Path("/home") / user).chmod(0o700)
    pathlib.Path("/etc/sudoers.d/secret-check").write_text(f"{USER} ALL=(root) NOPASSWD: ALL\n")
    install()
    # From a package.
    skill = pathlib.Path("/usr/share/secret/skills/secret")
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("A made-up skill\n")
    KEYS.mkdir(exist_ok=True)
    KEYS.chmod(0o755)
    root("clang", "-shared", "-fPIC", "-o", DEVICES, str(PRETEND / "devices.c"), "-ldl")
    for script in ("keys.py", "scan.py"):
        started.append(subprocess.Popen(["/usr/bin/python3", str(PRETEND / script)], stdout=subprocess.DEVNULL))
    folder = pathlib.Path("/etc/systemd/system/fprintd.service.d")
    folder.mkdir(exist_ok=True)
    (folder / "secret-check.conf").write_text(
        "[Service]\nExecStart=\nExecStart=/usr/libexec/fprintd -t\n"
        "Environment=FP_VIRTUAL_DEVICE=/run/keys/finger\nReadWritePaths=/run/keys\n")
    root("systemctl", "daemon-reload")
    root("systemctl", "restart", "polkit", "fprintd")
    enrolling = subprocess.Popen(["fprintd-enroll", "-f", "right-index-finger", USER], stdout=subprocess.DEVNULL)
    while enrolling.poll() is None:
        if not (KEYS / "scan").exists():
            finger("own-finger")(waiting=False)
        time.sleep(0.3)
    (KEYS / "scan").unlink(missing_ok=True)
    if enrolling.returncode:
        raise SystemExit("fprintd did not learn the finger")
    # Only after fprintd has started, which stays because of `-t`. It uses more of libudev than the pretend part
    # has, so with that it crashes when it starts, depending on the compiler and on whether a key is plugged in.
    pathlib.Path("/etc/ld.so.preload").write_text(DEVICES + "\n")


def install():
    # The installer refuses a container, whose credentials belong to whoever controls it. This one is only for tests.
    for mark in ("/run/systemd/container", "/.dockerenv"):
        pathlib.Path(mark).unlink(missing_ok=True)
    shown = root(str(PROGRAMS / "secret"), "service", "install")
    check("the installer", "is installed." in shown, shown)
    # The most here is about a computer without a chip.
    if os.path.exists(CREDENTIAL):
        os.unlink(CREDENTIAL)
        service("restart")


def clean():
    # The pretend key removes its own device.
    plug("")
    until("", lambda: not os.path.exists("/dev/hidraw3"), 5)
    for process in started:
        process.kill()
    service("stop")
    root("systemctl", "disable", *UNITS[:2], fails=True)
    root("systemctl", "stop", "secret-check-desktop", fails=True)
    for user in (USER, OTHER, "secret-service"):
        root("pkill", "-KILL", "-u", user, fails=True)
        until("", lambda user=user: not root("pgrep", "-u", user, fails=True), 5)
        root("userdel", user, fails=True)
    root("groupdel", "secret-client", fails=True)
    for path in ("/etc/ld.so.preload", DEVICES, "/etc/sudoers.d/secret-check", "/usr/local/bin/secret",
                 "/usr/share/polkit-1/rules.d/secret-fingerprint.rules", CREDENTIAL, KNOWN, AUTHORITY,
                 *(f"/etc/systemd/system/{unit.name}" for unit in LINUX.glob("secret*.s*"))):
        pathlib.Path(path).unlink(missing_ok=True)
    for path in ("/usr/libexec/secret", "/usr/share/secret", "/var/lib/secret", KEYS, HOME, f"/home/{OTHER}",
                 f"/var/lib/fprint/{USER}", "/etc/systemd/system/fprintd.service.d"):
        shutil.rmtree(path, ignore_errors=True)
    root("systemctl", "daemon-reload", fails=True)
    root("systemctl", "stop", "fprintd", fails=True)
    root("update-ca-certificates", fails=True)


def desktop():
    """An active session at the screen, as logind knows it."""
    number = ""
    if os.path.exists("/dev/tty0"):
        number = pathlib.Path("/sys/class/tty/tty0/active").read_text().strip()[3:]
    root("systemd-run", "--quiet", "--collect", "--unit=secret-check-desktop", f"--uid={USER}", "-p",
         "PAMName=login", "-E", "XDG_SESSION_TYPE=wayland", "-E", "XDG_SESSION_DESKTOP=gnome", "-E",
         "XDG_SEAT=seat0", "-E", f"XDG_VTNR={number}", "-E", "XDG_SESSION_CLASS=user", "sleep", "3600")

    def there():
        return "yes" in root("sh", "-c", f"loginctl show-session $(loginctl list-sessions --no-legend | "
                             f"awk '$3 == \"{USER}\" {{print $1}}' | head -1) -p Active", fails=True)
    if not until("a desktop session", there):
        raise SystemExit(root("journalctl", "-n", "20", "--no-pager", "-u", "systemd-logind"))


def lock_screen(locked):
    numbers = root("loginctl", "list-sessions", "--no-legend").splitlines()
    number = next(line.split()[0] for line in numbers if USER in line)
    path = root("busctl", "call", "org.freedesktop.login1", "/org/freedesktop/login1",
                "org.freedesktop.login1.Manager", "GetSession", "s", number).split('"')[1]
    root("busctl", "call", "org.freedesktop.login1", path, "org.freedesktop.login1.Session", "SetLockedHint",
         "b", "true" if locked else "false")


CREDENTIAL = "/etc/credstore.encrypted/secret.index-key"
KNOWN = "/etc/credstore.encrypted/secret.vaults"
AUTHORITY = "/usr/local/share/ca-certificates/secret-check.crt"


# --- The checks


def set_up_ways():
    print("Setting up")
    a = Terminal()
    expect("without a vault, it says what to do", f"service enroll {USER}",
           a.run("secret service status", status=0))
    expect("nothing can be saved yet", "sudo secret service enroll",
           a.run("secret set app/one </dev/null", status=1))
    expect("the user cannot set it up alone", "Only an administrator",
           a.run(f"secret service enroll {USER}", status=1))
    expect("the administrator is asked for whom", [f"sudo was used by {USER}", "To set up a user"],
           a.run("sudo secret service enroll", ("Name of the user", "\n"), status=0))
    expect("root itself has no vault", "no such user", a.run("sudo secret service enroll root", status=1))
    expect("the first passphrase makes the vault",
           ["The passphrase also locks your vault", f"For {USER} (user ", "Done. To add another way"],
           a.run(ENROLL, NAME, ("New passphrase: ", PASS + "\r"), ("Repeat it: ", PASS + "\r"), YES, status=0))
    # Once to open the vault, and once to approve.
    expect("check", ["Your vault is locked", "Approving works"], a.run("secret service check", TYPE, TYPE, status=0))

    plug("right touch")
    menu = ("Type a number: ", "1\n")
    expect("the administrator can refuse", "Nothing was changed",
           a.run(ENROLL, NAME, menu, ("Type yes to continue: ", "no\n"), status=1))
    expect("and then nothing is set up", "Approving with: passphrase", a.run("secret doctor", status=0))
    expect("a security key", ["(recommended)", "Plug in only your own security key", "Done."],
           a.run(ENROLL, NAME, menu, YES, status=0))
    expect("both are known", "Approving with: security key, passphrase", a.run("secret doctor", status=0))
    expect("check with the key", "Approving works", a.run("secret service check", status=0))

    expect("no fingerprint reader for somebody who is not at the computer", "use a passphrase",
           a.run(ENROLL, NAME, ("Type a number: ", "9\n"), status=1), ["fingerprint reader"])
    desktop()
    expect("a fingerprint reader", ["Whoever knows your login", "Done."],
           a.run(ENROLL, NAME, ("Type a number: ", "2\n"), ("Touch the fingerprint reader.", finger("own-finger")),
                 YES, status=0))
    expect("all three", "security key, fingerprint reader, passphrase", a.run("secret doctor", status=0))
    a.close()


def approve():
    print("Approving")
    a = Terminal()
    expect("set", "Saved app/one", a.run("secret set app/one", ("Enter secret: ", VALUES[0] + "\r"), status=0))
    expect("get with a security key", ["show app/one", VALUES[0]], a.run("secret get app/one", status=0))
    plug("right")
    expect("nobody touches the key, and the user stops", "Cancelled",
           a.run("secret get app/one", (TOUCH, "\x03"), status=1))
    expect("another way during that", VALUES[0], a.run("secret get app/one", (TOUCH, "p"), TYPE, status=0))
    plug("wrong touch")
    expect("a foreign key", ["not the security key that you set up", VALUES[0]],
           a.run("secret get app/one", ("Plug in the right one.", "p"), TYPE, status=0))
    plug("")
    expect("the finger", VALUES[0],
           a.run("secret get app/one", ("Press Return for the fingerprint reader.", "\r"),
                 ("Touch the fingerprint reader.", finger("own-finger")), status=0))
    expect("another finger", "not recognised",
           a.run("secret get app/one", ("Press Return for the fingerprint reader.", "\r"),
                 ("Touch the fingerprint reader.", finger("other-finger")), status=1))
    expect("a wrong passphrase", ["not the right passphrase", VALUES[0]],
           a.run("secret get app/one", ("Press Return for the fingerprint reader.", "p"),
                 (PASSPHRASE, "something else\r"), TYPE, status=0))
    expect("without a terminal, nothing is approved", "only ask for it in a terminal",
           a.run("setsid -w secret get app/one </dev/null", status=1))
    plug("right touch")
    time.sleep(61)
    a.close()


def every_command():
    print("Commands")
    a = Terminal()
    expect("list", "app/one", a.run("secret list", status=0))
    expect("list as JSON", '["app/one"]', a.run("secret list --json", status=0))
    expect("search", "app/one", a.run("secret search ONE", status=0))
    expect("exists", "[done", a.run("secret exists app/one && echo '[done'", status=0) + "[done")
    expect("generate", "Saved app/made", a.run("secret generate app/made 20", status=0))
    expect("add", "Saved", a.run("secret add app/added", ("(optional): ", "\n"), ("Enter secret: ", VALUES[1] + "\r"), status=0))
    expect("info", ["Name app/one", "Mode ask"], a.run("secret info app/one", status=0))
    expect("edit a description", "edit", a.run("secret edit app/one --description 'made up' && echo edit", status=0))
    expect("it was changed", "Description made up", a.run("secret info app/one", status=0))
    expect("edit an expiry date", "expires on 2099-01-01",
           a.run("secret edit app/one --expires 2099-01-01", status=0))
    expect("rotate", "Updated app/one", a.run("secret rotate app/one", ("Enter secret: ", VALUES[1] + "\r"), status=0))
    expect("the new value", VALUES[1], a.run("secret get app/one", status=0))
    expect("rename", "renamed", a.run("secret rename app/one app/two && echo renamed", status=0))
    expect("delete", "deleted", a.run("secret delete app/two --yes && echo deleted", status=0))
    expect("it is gone", "Unknown entry", a.run("secret get app/two", status=1))

    expect("a code", "Current code: ",
           a.run("secret otp add site/otp", ("Enter setup key: ", VALUES[3] + "\r"), status=0))
    check("the current code", re.search(r"\n?\d{6}\n", a.run("secret otp site/otp", status=0)))
    expect("a login", "Saved", a.run(
        "secret login add shop", ("sername", "alice\n"), ("assword", VALUES[1] + "\r"), ("etup key", "\r"),
        status=0))
    expect("list logins", ["shop", "alice"], a.run("secret login list", status=0))

    (HOME / "rows.env").write_text(f"TOKEN={VALUES[0]}\nOTHER={VALUES[1]}\n")
    expect("import only shows", "Preview only", a.run("secret import rows.env new", status=0))
    expect("import", "new/", a.run("secret import rows.env new --apply", status=0))
    (HOME / "rows.env").unlink()

    expect("a profile", "made", a.run("secret init dev --env TOKEN=new/TOKEN && echo made", status=0))
    expect("validate", "All references available", a.run("secret validate dev", status=0))
    expect("run", VALUES[0], a.run("""secret run dev -- sh -c 'echo "$TOKEN"'""", status=0))
    shown = expect("a clean run", ["TOKEN=" + VALUES[0], "KEPT=1", "PATH="], a.run(
        "OTHER=1 KEPT=1 secret run --clean-env --keep KEPT dev -- env", status=0), ["OTHER="])
    names = {line.split("=")[0] for line in shown.splitlines() if re.match(r"^\w+=", line)}
    check("nothing else is passed on", names <= {"TOKEN", "KEPT", "PATH", "HOME", "USER", "LOGNAME", "SHELL",
                                                 "TERM", "LANG", "TMPDIR", "PWD", "TZ"}, names)
    expect("the group is gone from what it starts", "gone",
           a.run("secret run dev -- sh -c 'id -G; id -Gr' | grep -qw \"$(getent group secret-client | cut -d: -f3)\""
                 " || echo gone", status=0))

    expect("decoys", "Saved", a.run("secret decoy add old/backup-key", status=0))
    expect("a decoy tells", "old/backup-key",
           a.run("secret get old/backup-key; secret decoy list", status=0), ["Unknown command"])
    expect("clear alerts", "", a.run("secret decoy clear", status=0))
    expect("notices", "No notices", a.run("secret notices", status=0))
    expect("review", "", a.run("secret review", status=0))
    expect("history", ["app/one", "success", "denied"], a.run("secret history", status=0))
    expect("version", "secret ", a.run("secret version", status=0))
    expect("default mode", "ask", a.run("secret vault default", status=0))
    for shell in ("bash", "zsh", "fish", "powershell"):
        expect(f"completions for {shell}", "secret", a.run(f"secret completions {shell} | head -5", status=0))
    expect("a completed name", "app/made", a.run("secret __complete get app/m", status=0))
    expect("completed ways of the service", "enroll", a.run("secret __complete service en", status=0))
    for command in ("move x --to keychain", "vault import", "--native list", "backup x --keychain"):
        expect(f"{command}: only on a Mac", "Only a Mac has a login Keychain", a.run(f"secret {command}", status=1))
    expect("without a desktop, copying says why", "only on a desktop", a.run("secret copy app/made", status=1))
    a.close()


def programs():
    print("Programs that may receive a credential")
    a = Terminal()
    expect("a program of the system", "only secret run with", a.run(
        "secret edit app/made --program printenv", status=0), ["Nobody known"])
    expect("it gets the value", "got", a.run(
        "secret run --env A=app/made -- printenv A >/dev/null && echo got", status=0))
    expect("another one does not", "is not allowed", a.run("secret run --env A=app/made -- env", status=1))
    expect("nor does the terminal", "can be used only by secret run", a.run("secret get app/made", status=1))
    expect("a script cannot be checked", "is a script", a.run(
        "printf '#!/bin/sh\\nenv\\n' >tool; chmod +x tool; secret edit app/made --program ./tool", status=1))
    a.run("rm tool; cp /usr/bin/printenv tool", status=0)
    expect("a program of the user", ["exactly as it is now", "allow it again after every"], a.run(
        "secret edit app/made --program ./tool", status=0))
    expect("it gets the value too", "got", a.run(
        "secret run --env A=app/made -- ./tool A >/dev/null && echo got", status=0))
    expect("it does not after a change", "If it was updated, allow it again", a.run(
        "printf x >>tool; secret run --env A=app/made -- ./tool A", status=1))
    a.run("rm tool; cp /usr/bin/printenv tool", status=0)
    plug("right")

    def replace():
        # As the user, while the approval waits.
        shutil.copy("/usr/bin/env", HOME / "new")
        (HOME / "new").rename(HOME / "tool")
        plug("right touch")
        return ""
    expect("nor if it was replaced during the approval", "changed after it was checked", a.run(
        "secret run --env A=app/made -- ./tool A", (TOUCH, replace), status=1))
    expect("every program again", "every program", a.run("secret edit app/made --program any", status=0))
    a.close()


def website():
    root("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
         "-addext", "subjectAltName=DNS:localhost", "-keyout", str(KEYS / "site.pem"), "-out", AUTHORITY)
    root("update-ca-certificates")
    log = KEYS / "site.log"
    with log.open("w") as file:
        started.append(subprocess.Popen(
            ["/usr/bin/python3", str(HERE / "website.py"), AUTHORITY, str(KEYS / "site.pem")], stdout=file))
    until("a website", lambda: "port" in log.read_text())
    return "https://localhost:" + log.read_text().split()[1]


def visits():
    """What the website was asked for so far."""
    return (KEYS / "site.log").read_text().splitlines()[1:]


class Agent:
    """An MCP client that calls itself codex, with the server as its child."""

    def __init__(self, folder):
        self.number = 0
        program = HOME / "codex"
        shutil.copy(HERE / "agent.py", program)
        program.chmod(0o755)
        self.process = subprocess.Popen(
            as_user(USER, "/usr/bin/python3", str(program)), cwd=folder, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        self.send("initialize", {"protocolVersion": "2025-11-25"})
        self.send("notifications/initialized", answer=False)

    def send(self, method, params=None, answer=True):
        self.number += 1
        message = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if answer:
            message["id"] = self.number
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()
        return self.read() if answer is True else None

    def read(self):
        reply = json.loads(self.process.stdout.readline())
        assert reply["id"] == self.number, reply
        return reply

    def start(self, tool, **arguments):
        """Does not wait for the answer. Returns nothing to type, for a question in a terminal."""
        self.send("tools/call", {"name": tool, "arguments": arguments}, answer="later")
        return ""

    def answer(self):
        result = self.read()["result"]
        return result["content"][0]["text"], result["isError"]

    def call(self, tool, **arguments):
        self.start(tool, **arguments)
        return self.answer()

    def cancel(self):
        self.send("notifications/cancelled", {"requestId": self.number}, answer=False)
        return ""

    def stop(self):
        os.killpg(self.process.pid, signal.SIGKILL)
        self.process.wait()
        return ""

    def close(self):
        self.process.stdin.close()
        self.process.wait(20)


def agents():
    print("Websites and agents")
    a = Terminal()
    site = website()
    expect("a token", "Saved", a.run("secret set site/token", ("Enter secret: ", VALUES[2] + "\r"), status=0))
    expect("protect", "protected", a.run(f"secret protect site/token {site}/ && echo protected", status=0))
    expect("broker", '"method":"GET"', a.run("secret broker site/token", status=0).replace(" ", ""))
    expect("it is never shown", "Broker-only entry", a.run("secret get site/token", status=1))
    a.run("mkdir -p project && cd project", status=0)
    allowed = expect("an agent can be shown a name", ["codex (agent not verified)", "Allowed "], a.run(
        "secret access allow codex site/token", status=0))
    expect("no approval for later uses too", "every use by an agent needs its own approval", a.run(
        "secret access allow codex site/token --fetch method --minutes 5", status=1))
    a.run("secret access revoke --all", status=0)
    allowed = expect("a use", "Allowed ", a.run("secret access allow codex site/token --fetch method", status=0))
    action = {"name": "restart", "method": "POST", "url": f"{site}/restart", "return": ["method"]}
    (HOME / "project" / "action.json").write_text(json.dumps(action))
    expect("a change", ["Read all of it", "Allowed "], a.run(
        "secret access allow codex site/token --action action.json", ("Type yes to continue: ", "yes\n"), status=0))
    expect("a code", ["which it will see", "Allowed "], a.run("secret access allow codex site/otp --otp", status=0))
    expect("access list", ['"agentVerified":false', '"fetch"'], a.run("secret access list", status=0))
    expect("agents list", "codex: ", a.run("secret agents list", status=0))
    expect("agents install", "codex: skill ready", a.run("secret agents install codex", status=0))

    codex = Agent(HOME / "project")
    expect("agents verify", "codex: found, but not verified", a.run("PATH=~:$PATH secret agents verify", status=1))
    text, failure = codex.call("secret_list")
    check("the agent sees names", not failure and {e["name"] for e in json.loads(text)} == {"site/token", "site/otp"},
          text)
    approving(a, codex)
    elsewhere = Agent(HOME)
    text, failure = elsewhere.call("secret_list")
    check("in another folder, it sees nothing", not failure and json.loads(text) == [], text)
    elsewhere.close()
    expect("an open credential needs nobody", '"GET"', a.run("secret broker site/token", status=0),
           ["asks for your approval"])
    expect("its use is noticed", "without approval", a.run("secret notices", status=0))
    grant = re.search(r"Allowed ([0-9A-F-]{36})", allowed)[1]
    expect("revoke", "Revoked", a.run(f"secret access revoke {grant}", status=0))
    a.run("secret access allow codex site/token", status=0)
    expect("revoke all", "Revoked 3 grants", a.run("secret access revoke --all", status=0))
    a.run("cd ~; secret edit site/token --mode ask", status=0)
    a.close()


DECIDE, GONE = "Type yes to approve it, or no to refuse it: ", "does not wait for this any more"


def approving(a, codex):
    """An agent asks, and the user decides in a terminal of their own."""
    print("Requests of an agent")
    b = Terminal()

    def used(name, text, wanted, count):
        """The agent got this, and nothing that it must not see. The website was asked this often since."""
        nonlocal before
        found = visits()[before:]
        before += len(found)
        check(name, wanted in text[0] and not any(v in text[0] for v in VALUES) and len(found) == count,
              f"{text} {found}")
    before = len(visits())
    yes, refused = (DECIDE, "yes\n"), "The user refused this"
    fetch = {"tool": "secret_fetch", "name": "site/token"}
    begins = ("Waiting for the request of an agent.", lambda: codex.start(**fetch))

    shown = expect("secret approve waits for an agent", ["codex (agent not verified)", "Read method from", "/project",
                                                         "Nobody can check which program", "Approved."],
                   b.run("secret approve", begins, yes, status=0))
    used("the agent gets the field", codex.answer(), '"fields":{"method":"GET"}', 1)
    check("the user's terminal shows no answer", '"GET"' not in shown, shown)
    codex.start(**fetch)
    expect("the user refuses", "Refused.", b.run("secret approve", (DECIDE, "no\n"), status=0))
    used("the agent is told", codex.answer(), refused, 0)

    codex.start("secret_act", name="site/token", action="restart")
    expect("a change", ["Run restart: POST localhost", "Approved."], b.run("secret approve", yes, status=0))
    used("the agent gets the outcome", codex.answer(), '"outcome":"succeeded"', 1)
    codex.start("secret_otp", name="site/otp")
    shown = expect("a code", ["which it will see", "Approved."], b.run("secret approve", yes, status=0))
    text = codex.answer()
    used("the agent gets it", text, '"code":"', 0)
    check("the user's terminal does not", json.loads(text[0])["code"] not in shown, shown)

    a.run("secret edit site/token --mode open", ("Type open to continue: ", "open\n"), status=0)
    codex.start(**fetch)
    expect("an open credential needs an approval too", "Approved.", b.run("secret approve", yes, status=0))
    used("the agent gets the field again", codex.answer(), '"GET"', 1)
    plug("")
    codex.start(**fetch)
    expect("a finger", "Approved.", b.run(
        "secret approve", yes, ("Press Return for the fingerprint reader.", "\r"),
        ("Touch the fingerprint reader.", finger("own-finger")), status=0))
    used("it is used", codex.answer(), '"GET"', 1)
    codex.start(**fetch)
    expect("a passphrase", ["not the right passphrase", "Approved."], b.run(
        "secret approve", yes, ("Press Return for the fingerprint reader.", "p"), (PASSPHRASE, "something else\r"), TYPE,
        status=0))
    used("it is used too", codex.answer(), '"GET"', 1)

    plug("right")
    codex.start(**fetch)
    expect("the agent gives up while the key waits", GONE, b.run(
        "secret approve", yes, (TOUCH, codex.cancel), status=1))
    other = Agent(HOME / "project")
    other.start(**fetch)
    expect("the agent stops while the user reads", GONE, b.run(
        "secret approve", (DECIDE, lambda: other.stop() + "yes\n"), status=1))
    # That was the third one that ended without an approval, so other agents have to wait too. The user does not.
    text, failure = codex.call(**fetch)
    check("then agents have to pause", failure and text == "access_denied", text)
    until("", lambda: False, 61)
    codex.start(**fetch)
    expect("the user stops during the touch", "Cancelled", b.run("secret approve", yes, (TOUCH, "\x03"), status=1))
    used("which refuses it", codex.answer(), refused, 0)

    plug("right touch")
    other = Agent(HOME / "project")
    codex.start(**fetch)
    time.sleep(1)
    other.start("secret_act", name="site/token", action="restart")
    time.sleep(1)
    expect("one of two", ["  2  Run restart", "Approved."], b.run(
        "secret approve", ("Type the number of one: ", "2\n"), yes, status=0))
    used("only this one", other.answer(), '"succeeded"', 1)
    other.close()
    # The first one still waits, and nobody answers it.
    begun = time.monotonic()
    expect("the user's own commands go on", VALUES[0], a.run("secret get new/TOKEN", status=0))
    used("after 3 minutes, it is over", codex.answer(), refused, 0)
    check("not earlier", 170 < time.monotonic() - begun < 185, time.monotonic() - begun)

    root("systemctl", "restart", "secret.service")
    for tool in (fetch, {"tool": "secret_list"}):
        text, failure = codex.call(**tool)
        check(f"a locked vault: {tool['tool']}", failure and "Ask the user to run secret approve" in text, text)
    expect("secret approve opens it", "Approved.", b.run("secret approve", TYPE, begins, yes, status=0))
    used("and the agent goes on", codex.answer(), '"GET"', 1)
    b.close()


def sessions():
    print("Sessions, locks and restarts")
    a, b = Terminal(), Terminal()
    a.run("secret edit new/TOKEN --mode session --minutes 5", status=0)
    expect("the first use asks", ["asks for your approval", VALUES[0]], a.run("secret get new/TOKEN", status=0))
    asks = ["asks for your approval"]
    expect("the second does not", VALUES[0], a.run("secret get new/TOKEN", status=0), asks)
    expect("another terminal does", asks + [VALUES[0]], b.run("secret get new/TOKEN", status=0))
    expect("lock", "has ended", a.run("secret lock", status=0))
    expect("it needs the passphrase and an approval then", ["vault is locked", VALUES[0]] + asks,
           a.run("secret get new/TOKEN", TYPE, status=0))
    lock_screen(True)
    until("", lambda: False, 6)
    shown = a.run("secret get new/TOKEN", (PASSPHRASE, "\x03"), status=1)
    expect("a locked screen locks the vault", "vault is locked", shown)
    lock_screen(False)
    expect("and it opens again", [VALUES[0]] + asks, a.run("secret get new/TOKEN", TYPE, status=0))
    root("systemctl", "restart", "secret.service")
    expect("a new start of the service locks it", ["vault is locked", VALUES[0]] + asks,
           a.run("secret get new/TOKEN", TYPE, status=0))
    lines = root("journalctl", "-u", "secret.service", f"--since=@{BEGAN}", "--no-pager", "-o", "cat")
    check("the service runs with its restrictions", "error" not in lines.lower(), lines)
    c = Terminal(OTHER)
    expect("another user sees nothing", "enroll", c.run("secret get new/TOKEN; secret service status", status=0))
    for terminal in (a, b, c):
        terminal.close()


def backup():
    print("Backup and restore")
    a = Terminal()
    words = ("Backup passphrase: ", "another made-up passphrase\r")
    expect("backup", ["asks for your approval", "Keep the passphrase safe"], a.run(
        "secret backup all.backup", words, ("Repeat passphrase: ", words[1]), status=0))
    check("no value is readable in it", not any(v.encode() in (HOME / "all.backup").read_bytes() for v in VALUES))
    for name in ("new/TOKEN", "new/OTHER"):
        a.run(f"secret delete {name} --yes", status=0)
    expect("restore only shows", "Preview", a.run("secret restore all.backup", words, status=0))
    expect("restore", "Restored 2 of 2", a.run("secret restore all.backup --apply", words, status=0),
           ["unavailable"])
    expect("the value is back", VALUES[0], a.run("secret get new/TOKEN", status=0))
    a.close()


def leaving():
    print("Uninstalling")
    a = Terminal()
    words = ("ackup passphrase: ", "another made-up passphrase\r")
    again = ("Repeat passphrase: ", words[1])
    shown = expect("copying to the keyring of the desktop", ["asks for your approval", "Copied ", VALUES[0]], a.run(
        "dbus-run-session -- bash -c 'printf made-up | gnome-keyring-daemon --unlock --components=secrets "
        ">/dev/null 2>&1; secret service export && secret-tool lookup application secret name new/TOKEN; echo'",
        status=0))
    check("without the decoys", "Decoys were left out" in shown, shown)
    expect("it offers a backup first", ["asks for your approval", "Keep the passphrase safe", "secret was removed"],
           a.run("secret service uninstall", ("Type a number: ", "1\n"), ("Name of the new file: ", "last.backup\n"),
                 words, again, ('Type "yes" to continue: ', "yes\n"), status=0))
    left = [path for path in (SECRET, "/usr/local/bin/secret", "/etc/systemd/system/secret.socket", "/run/secret.socket")
            if os.path.lexists(path)]
    check("the program is gone, but not the credentials", not left and os.path.exists("/var/lib/secret/users"), left)
    install()
    expect("a new installation finds them", VALUES[0], a.run("secret get new/TOKEN", TYPE, status=0))
    expect("deleting everything", ["for ever", "all credentials were removed"], a.run(
        "secret service uninstall --delete-credentials", ('Type "', lambda: a.wait_for('" to')[0] + "\n"),
        status=0))
    check("nothing is left", not any(os.path.lexists(p) for p in (SECRET, "/var/lib/secret", KNOWN, CREDENTIAL)))
    install()
    a.run(ENROLL, NAME, ("New passphrase: ", PASS + "\r"), ("Repeat it: ", PASS + "\r"), YES, status=0)
    # The backup has a mode that asks less often than a new credential, which needs an approval of its own.
    expect("the backup brings them back", ["from ask to session", "Restored "], a.run(
        "secret restore last.backup --apply", TYPE, words, TYPE, status=0))
    expect("with their values", VALUES[0], a.run("secret get new/TOKEN", TYPE, status=0))
    a.close()


def without_leaks():
    print("Nothing is written down")
    places = ["/var/lib/secret", str(HOME), "/var/log"]
    found = root("grep", "-rlaE", "|".join(VALUES[:3] + [PASS]), *places, fails=True)
    check("no value or passphrase in any file", not found.strip(), found)
    log = root("journalctl", "--no-pager", "-o", "cat", fails=True)
    check("nor in the journal", not any(v in log for v in VALUES + [PASS]))


def with_a_chip():
    """The key of the computer is locked by systemd without a chip here, which the service cannot tell."""
    print("With a key from systemd")
    service("stop")
    shutil.rmtree("/var/lib/secret")
    pathlib.Path(KNOWN).unlink(missing_ok=True)
    pathlib.Path(CREDENTIAL).parent.mkdir(exist_ok=True)
    root(str(PROGRAMS / "linux-check"), "key", "host")
    service("start")
    plug("right touch")
    a = Terminal()
    expect("a security key alone", "Done.", a.run(
        ENROLL, NAME, ("Type a number: ", "1\n"), YES, status=0))
    expect("save", "Saved", a.run("secret set app/chip", ("Enter secret: ", VALUES[0] + "\r"), status=0))
    expect("use", VALUES[0], a.run("secret get app/chip", status=0), [PASSPHRASE])
    root("systemctl", "restart", "secret.service")
    expect("nobody has to open it after a restart", VALUES[0], a.run("secret get app/chip", status=0), [PASSPHRASE])
    site = website()
    a.run("secret set site/chip", ("Enter secret: ", VALUES[2] + "\r"), status=0)
    a.run(f"secret protect site/chip {site}/ && cd project", status=0)
    a.run("secret access allow codex site/chip --fetch method", status=0)
    root("systemctl", "restart", "secret.service")
    codex = Agent(HOME / "project")
    codex.start("secret_fetch", name="site/chip")
    expect("an agent asks after a restart", "Approved.", a.run(
        "secret approve", (DECIDE, "yes\n"), status=0), [PASSPHRASE])
    text, failure = codex.answer()
    check("and gets the field", not failure and '"GET"' in text, text)
    codex.close()
    expect("the last way cannot be removed", "use a security key", a.run(
        ENROLL, NAME, ("Type a number: ", "9\n"), status=1), ["stop using"])
    a.close()


try:
    prepare()
    set_up_ways()
    approve()
    every_command()
    programs()
    agents()
    sessions()
    backup()
    leaving()
    without_leaks()
    with_a_chip()
finally:
    if not os.environ.get("KEEP"):
        clean()
if failed:
    raise SystemExit(f"{len(failed)} failed: {', '.join(failed)}")
print("Everything works.")
