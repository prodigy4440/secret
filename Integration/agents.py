"""Agent access to isolated credentials, with a pretend website, Touch ID and login Keychain.
Normally the service runs inside each test program. In CI, `agents.py installed` uses a really
installed service instead."""
import base64
import datetime
import hashlib
import hmac
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import time
import traceback

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.dont_write_bytecode = True
import terminals  # noqa: E402

INSTALLED = sys.argv[1:] == ["installed"]
MARKER = "secret-fixture-software-keys"
work = pathlib.Path("agents").resolve()
work.mkdir()
program = shutil.which("secret")
os.chdir(work)
store, vault = work / "store.json", work / "service"
web = pathlib.Path(f"/private/tmp/{MARKER}-web") if INSTALLED else work / "web"
grants = work / "audit" / "access"
URL = "https://service.invalid/me"
TOKEN = "tok_isolated_1"
# The approval prompt marks whether the agent's identity was verified; only a Mac can verify it.
AGENT = "codex (verified)" if sys.platform == "darwin" else "codex (unverified)"
HIDDEN = ("tok_", ".invalid", "private-field", "body-only")
ACTION = {"name": "restart", "method": "POST", "url": "https://service.invalid/restart",
          "body": {"service": "{{service}}", "note": "body-only"},
          "choices": {"service": ["web", "api", 1]}, "return": ["status", "missing"]}
environment = {**os.environ, "FIXTURE_STORE": str(store)}
if not INSTALLED:
    environment["FIXTURE_SERVICE"] = str(vault)


def run(*args, ok=True, text="", cwd=work, **env):
    done = subprocess.run([program, *args], input=text, env={**environment, **env}, cwd=cwd,
                          capture_output=True, text=True, timeout=60)
    assert (done.returncode == 0) == ok, f"{args}: {done.returncode} {done.stdout} {done.stderr}"
    return done.stdout + done.stderr


def isolated_names():
    """Isolated entries. service.sh leaves a damaged one, which `list` mentions on stderr."""
    done = subprocess.run([program, "list", "--json"], env=environment, cwd=work, capture_output=True,
                          text=True, timeout=60, check=True)
    return json.loads(done.stdout)


# Entries that were there before are not ours to delete.
store.write_text("{}")
KEEP = set(isolated_names()) if INSTALLED else set()


def login(**entries):
    store.write_text(json.dumps({name.replace("__", "/"): {"value": value, "description": "", "rule": rule}
                                 for name, (value, rule) in entries.items()}))


def site(**files):
    for name in ("outcome", "seconds"):
        (web / name).unlink(missing_ok=True)
        if name in files:
            (web / name).write_text(str(files[name]))
            (web / name).chmod(0o644)


def requests():
    return (web / "sent").read_text().splitlines()


def reset(*names, plain=()):
    """Starts with these broker-only entries in the service, and nothing else."""
    if INSTALLED:
        for name in isolated_names():
            if name not in KEEP:
                run("delete", name, "--yes")
        run("access", "revoke", "--all")
    else:
        shutil.rmtree(vault, ignore_errors=True)
    shutil.rmtree(work / "audit", ignore_errors=True)
    site()
    (web / "sent").write_text("")
    (web / "sent").chmod(0o666)
    login(**{name.replace("/", "__"): (TOKEN, URL) for name in names},
          **{name.replace("/", "__"): (TOKEN, "") for name in plain})
    if names or plain:
        run("move", *names, *plain, "--to", "service", text="yes\n")
    login()


def allow(name, *options, agent="codex", ok=True, cwd=work):
    out = run("access", "allow", agent, name, *options, ok=ok, cwd=cwd)
    return re.search("Allowed ([0-9A-F-]{36})", out)[1] if ok else out


def allow_action(name="app/token", definition=ACTION, **options):
    (work / "action.json").write_text(json.dumps(definition))
    return allow(name, "--action", str(work / "action.json"), **options)


def listed():
    return json.loads(run("access", "list"))


class Agent:
    """One agent session. Every reply is checked for things an agent must never see."""
    count = 0

    def __init__(self, cwd=work, **env):
        Agent.count += 1
        self.path = work / f"agent-{Agent.count}"
        self.log = open(self.path, "w")
        self.process = subprocess.Popen([program, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=self.log, text=True, cwd=cwd, env={**environment, **env})
        self.next_id = 0
        self.ask("initialize", {"protocolVersion": "2025-11-25"})
        self.write({"method": "notifications/initialized"})

    def write(self, message):
        self.process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        self.process.stdin.flush()

    def start(self, method, params=None):
        self.next_id += 1
        self.write({"id": self.next_id, "method": method, "params": params or {}})
        return self.next_id

    def read(self):
        line = self.process.stdout.readline()
        assert line and not any(hidden in line for hidden in HIDDEN), line
        return json.loads(line)

    def ask(self, method, params=None):
        request = self.start(method, params)
        reply = self.read()
        assert reply["id"] == request, reply
        return reply["result"]

    def start_call(self, tool, **args):
        return self.start("tools/call", {"name": tool, "arguments": args})

    def result(self):
        result = self.read()["result"]
        return result["isError"], result["content"][0]["text"]

    def call(self, tool, **args):
        self.start_call(tool, **args)
        return self.result()

    def act(self, service="web", name="app/token"):
        failed, text = self.call("secret_act", name=name, action="restart", choices={"service": service})
        return failed, json.loads(text) if text.startswith("{") else text

    def names(self):
        failed, text = self.call("secret_list")
        assert not failed, text
        return sorted(entry["name"] for entry in json.loads(text))

    def errors(self):
        return self.path.read_text()

    def prompts(self):
        return [line.split("Service prompt: ")[1] for line in self.errors().splitlines()
                if line.startswith("Service prompt: ")]

    def close(self):
        self.process.stdin.close()
        assert self.process.wait(timeout=10) == 0


def wait_for(check, seconds=8):
    end = time.time() + seconds
    while not check():
        assert time.time() < end, "timed out"
        time.sleep(0.02)


def checking_and_fetching():
    reset("app/token", plain=["app/plain"])
    first = allow("app/token", "--fetch", "status,plan.name,missing", "--minutes", "5")
    allow("app/plain")
    assert not grants.exists() or not list(grants.iterdir())
    assert "Revoke the existing rule first" in allow("app/token", "--broker", ok=False)
    allow("app/plain", "--broker", agent="claude", ok=False)
    summary = {rule["id"]: rule for rule in listed()}[first]
    assert summary["isolated"] and summary["kind"] == "fetch" and summary["url"] == URL
    agent = Agent()
    assert agent.names() == ["app/plain", "app/token"]
    expected = {"status": 200, "fields": {"status": "ok", "plan.name": "pro"}, "unavailable": ["missing"]}
    for _ in range(2):
        failed, text = agent.call("secret_fetch", name="app/token")
        assert not failed and json.loads(text) == expected, text
    assert agent.call("secret_check", name="app/token") == (False, "HTTP 2xx")
    assert len(agent.prompts()) == 1, "one approval covers five minutes"
    assert agent.prompts()[0].startswith(
        f"Read status, plan.name, missing from {URL} using app/token for {AGENT}")
    for tool, name in (("secret_check", "app/plain"), ("secret_fetch", "app/none"), ("secret_act", "app/token")):
        args = {"action": "restart"} if tool == "secret_act" else {}
        assert agent.call(tool, name=name, **args) == (True, "access_denied"), (tool, name)
    # A failed request ends the approval, and so do secret_lock and another session.
    site(outcome="rejected")
    agent.call("secret_lock")
    assert agent.call("secret_check", name="app/token") == (True, "operation_failed")
    site()
    assert not agent.call("secret_check", name="app/token")[0]
    assert len(agent.prompts()) == 3
    other = Agent()
    assert not other.call("secret_check", name="app/token")[0]
    assert len(other.prompts()) == 1
    other.close()
    assert not agent.call("secret_check", name="app/token")[0]
    assert len(agent.prompts()) == 3
    assert requests()[-1] == f"GET {URL} {TOKEN}"
    agent.close()
    # Only the approved agent and folder have access.
    (work / "elsewhere").mkdir(exist_ok=True)
    stranger = Agent(cwd=work / "elsewhere")
    assert stranger.names() == []
    assert stranger.call("secret_check", name="app/token") == (True, "access_denied")
    stranger.close()
    history = run("history")
    for line in ("/fetch app/token success", "/reused app/token success", "/check app/token failed"):
        assert line in history, line
    times = [line.split()[0] for line in history.splitlines()]
    # With the encrypted vault, only the service records a move.
    move = "move" if os.environ.get("FIXTURE_PLAIN") else "move-in"
    assert times == sorted(times) and f" {move} app/token success" in history
    assert not any(hidden in history for hidden in (*HIDDEN, "plan.name"))
    assert "/fetch app/token success" in run("history", "--agent", "codex")


def broker_command():
    reset("app/token", plain=["app/plain"])
    out = run("broker", "app/token")
    assert f"Service prompt: GET {URL} using app/token and print the reply" in out and "private-field" in out
    assert "tok_" not in out
    run("broker", "app/plain", ok=False)
    site(outcome="rejected")
    assert "failed" in run("broker", "app/token", ok=False)


def damaged_warnings():
    """What service.sh left cannot be read, so it could be a warning about any change. Revoking all
    access, as the checks before this did, must not hide it. Only the user can settle it."""
    reset("app/token")
    allow_action()
    left = re.findall("damaged:([0-9a-f]{32}) ", run("list"))
    assert len(left) == 1, left
    for start in ("REPEAT: ", "Run restart"):
        agent = Agent()
        agent.act()
        assert agent.prompts()[0].startswith(start), agent.prompts()
        agent.close()
        if left:
            run("delete", "damaged:" + left.pop(), "--yes")


def changes():
    reset("app/token")
    assert "host registered" in allow_action(definition={**ACTION, "url": "https://other.invalid/"}, ok=False)
    (work / "action.json").write_text(json.dumps(ACTION))
    out = run("access", "allow", "codex", "app/token", "--action", str(work / "action.json"))
    assert "review requested" in out and "body-only" in out
    assert out.index("review requested") < out.index("Service prompt: ")
    allow("app/token", "--broker")
    agent = Agent()
    entry = next(e for e in json.loads(agent.call("secret_list")[1]) if e["scope"] == "action")
    assert entry["choices"] == {"service": ["web", "api", 1]}
    for service in ("db", "1", 2, None):
        assert agent.act(service) == (True, "access_denied"), service
    assert agent.prompts() == [] and requests() == []
    done = {"outcome": "succeeded", "status": 200, "fields": {"status": "ok"}, "unavailable": ["missing"]}
    for service in ("web", "web", 1):
        assert agent.act(service) == (False, done)
    assert len(agent.prompts()) == 3
    assert agent.prompts()[0].startswith("Run restart with service=web: POST service.invalid/restart")
    assert requests()[0] == f'POST https://service.invalid/restart {TOKEN} {{"note":"body-only","service":"web"}}'
    assert requests()[2].endswith('"service":1}')
    for outcome, answer in (("rejected", {"outcome": "rejected", "status": 409}),
                            ("not_sent", {"outcome": "not_sent"}), ("unknown", {"outcome": "unknown"})):
        site(outcome=outcome)
        assert agent.act() == (True, answer)
        assert not agent.prompts()[-1].startswith("REPEAT"), outcome
    agent.close()
    # Remembered on disk, so a new session warns as well.
    site()
    agent = Agent()
    agent.act("api")
    assert not agent.prompts()[-1].startswith("REPEAT")
    agent.act()
    assert agent.prompts()[-1].startswith("REPEAT: earlier result unknown. Run restart")
    agent.act()
    assert agent.prompts()[-1].startswith("Run restart")
    agent.close()


def service_stops_after_approval():
    """Nobody can tell whether the change was made, so it must not look refused."""
    reset("app/token")
    allow_action()
    allow("app/token", "--broker")
    agent = Agent(FIXTURE_SERVICE_DIES="1")
    assert agent.act() == (True, {"outcome": "unknown"})
    assert agent.call("secret_check", name="app/token") == (True, "operation_failed")
    agent.close()


def giving_up():
    reset("app/token")
    allow_action()
    allow("app/token", "--broker", "--minutes", "5")
    # While the prompt is open.
    agent = Agent(FIXTURE_PROMPT_SECONDS="5")
    began = time.time()
    request = agent.start_call("secret_act", name="app/token", action="restart", choices={"service": "web"})
    wait_for(agent.prompts)
    agent.write({"method": "notifications/cancelled", "params": {"requestId": request}})
    agent.ask("ping")
    assert time.time() - began < 4 and "Prompt closed" in agent.errors()
    agent.start_call("secret_check", name="app/token")
    wait_for(lambda: len(agent.prompts()) == 2)
    agent.close()
    assert agent.errors().count("Prompt closed") == 2 and requests() == []
    # After sending: the change happened, so the next identical prompt says so.
    site(seconds=0.8)
    agent = Agent()
    request = agent.start_call("secret_act", name="app/token", action="restart", choices={"service": "web"})
    wait_for(lambda: len(requests()) == 1)
    agent.write({"method": "notifications/cancelled", "params": {"requestId": request}})
    agent.ask("ping")
    site()
    agent.act()
    assert agent.prompts()[-1].startswith("REPEAT")
    # The agent dies while its change is under way.
    if INSTALLED:
        site(seconds=1)
        agent.start_call("secret_act", name="app/token", action="restart", choices={"service": "api"})
        wait_for(lambda: len(requests()) == 3)
        agent.process.kill()
        agent.process.wait()
        time.sleep(1.5)
        site()
        agent = Agent()
        agent.act("api")
        assert agent.prompts()[-1].startswith("REPEAT")
    agent.close()
    # Three closed prompts in a minute pause all approvals, as three refusals do.
    if INSTALLED:
        kill_service()


def agent_dies_during_a_change():
    """The result never reached the agent, so the next identical prompt must say so."""
    reset("app/token")
    allow_action()
    for number, service in enumerate(("web", "api"), 1):
        site(seconds=0.8)
        agent = Agent()
        agent.start_call("secret_act", name="app/token", action="restart", choices={"service": service})
        wait_for(lambda: len(requests()) == number)
        if service == "api":
            agent.process.stdout.close()
        agent.process.stdin.close()
        agent.process.wait(timeout=10)
    site()
    agent = Agent()
    for service in ("web", "api"):
        agent.act(service)
        assert agent.prompts()[-1].startswith("REPEAT"), service
    agent.close()


def folder_moves_during_a_prompt():
    reset("app/token")
    folder, moved = work / "before", work / "after"
    folder.mkdir()
    allow("app/token", "--broker", cwd=folder)
    agent = Agent(cwd=folder, FIXTURE_PROMPT_SECONDS="0.7")
    agent.start_call("secret_check", name="app/token")
    wait_for(agent.prompts)
    folder.rename(moved)
    assert agent.result() == (True, "access_denied")
    agent.close()
    assert requests() == []
    shutil.rmtree(moved)


def revoking_while_access_is_being_given():
    reset("app/token")
    login(local=(TOKEN, ""))
    # The short prompt ends before anything notices the revocation and closes it.
    for name, seconds in (("local", "3"), ("local", "0.4"), ("app/token", "3")):
        log = work / "allowing"
        with open(log, "w") as out:
            giving = subprocess.Popen([program, "access", "allow", "codex", name], cwd=work, stderr=out,
                                      stdout=out, env={**environment, "FIXTURE_PROMPT_SECONDS": seconds})
        wait_for(lambda: "rompt: Allow" in log.read_text())
        run("access", "revoke", "--all")
        # The in-process service cannot see another program's prompt. An installed one can.
        if name == "local" or INSTALLED:
            assert giving.wait(timeout=10) == 1, log.read_text()
            assert listed() == [], name
        giving.wait(timeout=10)


def slow_review():
    """Reading the change carefully must not use up the time in which a new grant has to start."""
    reset("app/token")
    (work / "action.json").write_text(json.dumps(ACTION))
    began = time.time()
    run("access", "allow", "codex", "app/token", "--action", str(work / "action.json"), "--expires", "1h",
        FIXTURE_REVIEW_SECONDS="2.5")
    end = datetime.datetime.fromisoformat(listed()[0]["expires"].replace("Z", "+00:00")).timestamp()
    assert end >= began + 3600 + 1.5, end - began


def cleaning_up_grants():
    reset("app/token")
    real = work / "real"
    (real / "gone").mkdir(parents=True)
    (work / "link").symlink_to(real)
    allow("app/token", "--broker", cwd=real / "gone")
    shutil.rmtree(real / "gone")
    assert "Revoked 1 grant" in run("access", "revoke", "--workspace", str(work / "link" / "gone"))
    if not INSTALLED:
        user = vault / "users" / str(os.getuid())
        if os.environ.get("FIXTURE_PLAIN"):
            damaged = user / "grants" / "00000000-0000-0000-0000-000000000000.json"
        else:
            damaged = user / "vault" / "records" / ("0" * 32)
        damaged.write_text("{")
        damaged.chmod(0o600)
        out = run("access", "revoke", "--agent", "codex")
        assert "Revoked 0 grants" in out and "1 damaged isolated grant" in out, out
        assert "Revoked 1 grant" in run("access", "revoke", "--all")


def stuck_service():
    """Agents using login entries wait for a stuck service once, not on every call."""
    reset()
    login(local=(TOKEN, ""))
    allow("local")
    agent = Agent(FIXTURE_SERVICE="hang")
    agent.names()
    began = time.time()
    for _ in range(3):
        assert agent.names() == ["local"]
    assert time.time() - began < 2
    agent.close()


def kill_service():
    """macOS may wait up to ten seconds before it starts the service again."""
    subprocess.run(["sudo", "launchctl", "kill", "KILL", "system/local.secret.service"], check=True)
    time.sleep(0.3)
    wait_for(lambda: subprocess.run([program, "service", "health"], env=environment, cwd=work,
                                    capture_output=True, timeout=60).returncode == 0, 30)


def access_ends_during_a_prompt():
    reset("app/token")
    for change in ("one", "--all", "--agent", "--workspace"):
        grant = allow("app/token", "--broker", "--minutes", "5")
        agent = Agent(FIXTURE_PROMPT_SECONDS="6")
        began = time.time()
        agent.start_call("secret_check", name="app/token")
        wait_for(agent.prompts)
        run("access", "revoke", *{"one": [grant], "--all": ["--all"], "--agent": ["--agent", "codex"],
                                  "--workspace": ["--workspace", "."]}[change])
        assert agent.result() == (True, "access_denied"), change
        assert time.time() - began < 5 and "Prompt closed" in agent.errors(), change
        assert agent.call("secret_check", name="app/token") == (True, "access_denied")
        assert agent.names() == []
        agent.close()
    assert requests() == []


def emergency_revocation():
    reset("app/token")
    other = work / "other"
    other.mkdir(exist_ok=True)
    login(local=(TOKEN, ""))
    for cwd in (work, other):
        allow("app/token", "--broker", "--minutes", "5", cwd=cwd)
    allow("local")
    allow("app/token", "--broker", agent="claude")
    mine, theirs = Agent(), Agent(cwd=other)
    # The pretend login Keychain keeps its grants beside the working folder.
    assert mine.names() == ["app/token", "local"] and theirs.names() == ["app/token"], (mine.errors(), theirs.errors())
    for agent in (mine, theirs):
        assert not agent.call("secret_check", name="app/token")[0]
    out = run("access", "revoke", "--workspace", str(work))
    assert "Revoked 3 grants" in out and "Prompt" not in out, out
    assert mine.call("secret_check", name="app/token") == (True, "access_denied")
    assert mine.names() == []
    assert not theirs.call("secret_check", name="app/token")[0]
    assert len(theirs.prompts()) == 1, "other folders keep their short approval"
    # One damaged file cannot stop it.
    grants.mkdir(parents=True, exist_ok=True)
    allow("local")
    damaged = grants / "damaged.json"
    damaged.write_text("{")
    allow("app/token", "--broker", agent="claude")
    out = run("access", "revoke", "--agent", "codex")
    assert "Revoked 2 grants" in out and "damaged.json" in out, out
    assert theirs.call("secret_check", name="app/token") == (True, "access_denied")
    out = run("access", "revoke", "--all")
    assert "Revoked 2 grants" in out and not list(grants.iterdir()), out
    assert listed() == []
    for args in (["--agent"], ["--agent", "nobody"], ["--all", "x"], ["nonsense"], []):
        run("access", "revoke", *args, ok=False)
    mine.close()
    theirs.close()


def local_files_have_no_effect():
    reset("app/token")
    grant = allow("app/token", "--broker")
    grants.mkdir(parents=True, exist_ok=True)
    # A copy in this account, changed to allow more, is never read for an isolated entry.
    now = time.time() - 978307200
    (grants / f"{grant}.json").write_text(json.dumps({"version": 2, "grant": {
        "id": grant, "agent": "codex", "name": "app/token", "url": URL, "minutes": 15, "kind": "fetch",
        "fields": ["email"], "created": int(now), "expires": int(now) + 86400,
        "workspace": {"path": str(work), "device": os.stat(work).st_dev, "inode": os.stat(work).st_ino}}}))
    agent = Agent()
    assert agent.call("secret_fetch", name="app/token") == (True, "access_denied")
    (grants / "damaged.json").write_text("{")
    assert agent.names() == ["app/token"]
    assert not agent.call("secret_check", name="app/token")[0]
    # Revoking the ID removes the real grant, not only the copy.
    run("access", "revoke", grant)
    assert agent.call("secret_check", name="app/token") == (True, "access_denied")
    agent.close()


def grants_end_with_the_entry():
    reset("app/token", "app/other")
    for args in (["rename", "app/token", "app/new"], ["delete", "app/other", "--yes"],
                 ["move", "app/new", "--to", "login"]):
        grant = allow(args[1], "--broker")
        assert f"Removed agent access {grant}" in run(*args), args
    assert listed() == []
    # The service holds none of them now, so an entry left in the login Keychain works as before.
    allow("app/new")
    agent = Agent()
    assert agent.names() == ["app/new"]
    agent.close()


def without_the_service():
    reset("app/token")
    login(local=(TOKEN, ""))
    allow("app/token", "--broker")
    allow("local")
    agent = Agent(FIXTURE_SERVICE="broken")
    assert agent.names() == ["local"]
    assert agent.call("secret_check", name="app/token")[0]
    agent.close()
    out = run("access", "list", FIXTURE_SERVICE="broken")
    assert '"local"' in out and "not shown" in out
    assert "not shown" in run("history", FIXTURE_SERVICE="broken")
    # The login grants go, and the user learns that the others may not have.
    out = run("access", "revoke", "--all", ok=False, FIXTURE_SERVICE="broken")
    assert "Revoked 1 grant" in out and "may still be active" in out
    assert [rule["name"] for rule in listed()] == ["app/token"]


def service_killed():
    """The service stops while a change is under way, then macOS starts it again."""
    reset("app/token")
    allow_action()
    allow("app/token", "--broker", "--minutes", "5")
    agent = Agent()
    assert not agent.call("secret_check", name="app/token")[0]
    kill_service()
    assert not agent.call("secret_check", name="app/token")[0]
    assert len(agent.prompts()) == 2, "a restart ends short approvals"
    site(seconds=10)
    agent.start_call("secret_act", name="app/token", action="restart", choices={"service": "web"})
    wait_for(lambda: any(line.startswith("POST") for line in requests()))
    kill_service()
    failed, text = agent.result()
    assert failed and json.loads(text) == {"outcome": "unknown"}, text
    site()
    assert agent.act()[1]["outcome"] == "succeeded"
    assert agent.prompts()[-1].startswith("REPEAT")
    assert sum(line.startswith("POST") for line in requests()) == 2
    agent.close()


def many_connections():
    """More sessions than the service has connections. Nobody is kept out."""
    reset("app/token")
    allow("app/token", "--broker")
    agents = [Agent() for _ in range(70)]
    for agent in agents:
        assert agent.names() == ["app/token"]
    assert "Revoked 1 " in run("access", "revoke", "--all")
    # Its connection was given to a newer session, so it connects again.
    assert agents[0].names() == []
    for agent in agents:
        agent.close()


SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def code_at(seconds):
    digest = hmac.new(base64.b32decode(SEED), struct.pack(">Q", int(seconds) // 30), hashlib.sha1).digest()
    start = digest[-1] & 15
    return str((struct.unpack(">I", digest[start:start + 4])[0] & 0x7FFFFFFF) % 10**6).zfill(6)


def codes():
    reset("app/token", plain=["app/plain"])
    settings = {"FIXTURE_STORE": str(store)} if INSTALLED else {
        "FIXTURE_STORE": str(store), "FIXTURE_SERVICE": str(vault)}
    for name in ("site/otp", "other/otp"):
        status, out = terminals.drive(program, ["otp", "add", name], [("setup key: ", SEED + "\n")], settings)
        assert status == 0, out
    for name in ("app/plain", "app/token", "app/missing"):
        assert SEED not in allow(name, "--otp", ok=False)
    assert "--otp" in allow("site/otp", "--broker", ok=False)
    grant = allow("site/otp", "--otp", "--expires", "7d")
    allow("other/otp")
    allow("app/token", "--broker")
    summary = {rule["id"]: rule for rule in listed()}[grant]
    assert summary["kind"] == "otp" and summary["isolated"] and "url" not in summary, summary
    agent = Agent()
    failed, text = agent.call("secret_list")
    scopes = {entry["name"]: entry["scope"] for entry in json.loads(text)}
    assert scopes == {"app/token": "check", "other/otp": "metadata", "site/otp": "otp"}, scopes
    for count in (1, 2):
        before = time.time()
        failed, text = agent.call("secret_otp", name="site/otp")
        reply = json.loads(text)
        assert not failed and set(reply) == {"code", "seconds_left"} and 1 <= reply["seconds_left"] <= 30, text
        assert reply["code"] in (code_at(before), code_at(time.time())), text
        assert len(agent.prompts()) == count, "every code needs its own approval"
    prompt = agent.prompts()[0]
    assert prompt.startswith(f"Give {AGENT} the current code for site/otp, which it will see, in "), prompt
    for tool, name in (("secret_otp", "app/token"), ("secret_otp", "app/plain"), ("secret_otp", "other/otp"),
                       ("secret_otp", "none"), ("secret_check", "site/otp"), ("secret_fetch", "site/otp")):
        assert agent.call(tool, name=name) == (True, "access_denied"), (tool, name)
    assert agent.call("secret_otp", name="site/otp", time=0) == (True, "invalid_arguments")
    assert len(agent.prompts()) == 2 and SEED not in agent.errors()
    # Another folder.
    (work / "elsewhere").mkdir(exist_ok=True)
    stranger = Agent(cwd=work / "elsewhere")
    assert stranger.call("secret_otp", name="site/otp") == (True, "access_denied")
    stranger.close()
    history = run("history", "--agent", "codex")
    assert "/otp site/otp success" in history
    assert SEED not in history and reply["code"] not in history
    run("access", "revoke", grant)
    assert agent.call("secret_otp", name="site/otp") == (True, "access_denied")
    agent.close()
    # Cancelling or revoking while the prompt is open gives nothing.
    allow("site/otp", "--otp")
    agent = Agent(FIXTURE_PROMPT_SECONDS="3")
    request = agent.start_call("secret_otp", name="site/otp")
    wait_for(agent.prompts)
    agent.write({"method": "notifications/cancelled", "params": {"requestId": request}})
    if INSTALLED:
        # An installed service sees every program's prompts.
        agent.start_call("secret_otp", name="site/otp")
        wait_for(lambda: len(agent.prompts()) == 2)
        run("access", "revoke", "--all")
        assert agent.result() == (True, "access_denied")
    else:
        assert agent.names() == ["app/token", "other/otp", "site/otp"]
    agent.close()
    # The closed prompt counts towards the pause that three refusals start.
    if INSTALLED:
        kill_service()
    # Never from the login Keychain, whatever other grants or forged grant files are there.
    reset()
    login(stray=(f"otpauth://totp/secret?secret={SEED}&algorithm=SHA1&digits=6&period=30", "otp"),
          web=(TOKEN, URL))
    for name in ("stray", "missing"):
        assert f"secret otp add {name}" in allow(name, "--otp", ok=False)
    real = allow("web", "--broker")
    forged = json.loads((grants / f"{real}.json").read_text())
    forged["grant"].update(id="00000000-0000-4000-8000-000000000001", name="stray", kind="otp")
    del forged["grant"]["url"]
    (grants / f"{forged['grant']['id']}.json").write_text(json.dumps(forged))
    agent = Agent()
    assert agent.names() == ["web"], "the forged grant is valid, but not offered"
    for name in ("stray", "web"):
        assert agent.call("secret_otp", name=name) == (True, "access_denied"), name
    assert requests() == []
    agent.close()


def real_website():
    """The service's own account can reach the internet. GitHub refuses the made-up token."""
    reset()
    login(app__web=(TOKEN, "https://api.github.com/user"))
    run("move", "app/web", "--to", "service", text="yes\n")
    login()
    allow_action("app/web", {"name": "restart", "method": "POST", "url": "https://api.github.com/user/repos",
                             "body": {"service": "{{service}}"}, "choices": {"service": ["web"]}})
    agent = Agent()
    assert agent.act(name="app/web") == (True, {"outcome": "rejected", "status": 401})
    agent.close()


checks = [checking_and_fetching, codes, broker_command, *([damaged_warnings] if INSTALLED else []), changes, giving_up, access_ends_during_a_prompt,
          agent_dies_during_a_change, folder_moves_during_a_prompt, revoking_while_access_is_being_given,
          slow_review, cleaning_up_grants, emergency_revocation, local_files_have_no_effect, grants_end_with_the_entry]
checks += [service_killed, many_connections, real_website] if INSTALLED else [without_the_service, stuck_service, service_stops_after_approval]
web.mkdir(exist_ok=True)
web.chmod(0o777)
failed = 0
for check in checks:
    began = time.time()
    try:
        check()
        print(f"ok      {check.__name__} ({time.time() - began:.1f}s)")
    except (AssertionError, subprocess.SubprocessError, OSError, KeyError, ValueError) as error:
        failed += 1
        line = [f.lineno for f in traceback.extract_tb(error.__traceback__) if f.filename == __file__]
        print(f"FAILED  {check.__name__} at lines {line}: {type(error).__name__} {str(error)[:900]}")
reset()
if INSTALLED:
    shutil.rmtree(web)
if failed:
    sys.exit(1)
print("Isolated agent checks passed")
