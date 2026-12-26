"""End-to-end checks for approved change actions, using the fixture's pretend service."""
import json
import os
import pathlib
import subprocess
import sys
import time

# The approval prompt marks whether the agent's identity was verified; only a Mac can verify it.
AGENT = "codex (verified)" if sys.platform == "darwin" else "codex (unverified)"
HIDDEN = ("fixture-value", ".invalid", "private-field", "body-only")
ACTION = {
    "name": "restart", "method": "POST", "url": "https://example.invalid/restart",
    "body": {"service": "{{service}}", "note": "body-only"},
    "choices": {"service": ["web", "api"]}, "return": ["status", "plan.name", "missing"],
}
sent = pathlib.Path("fixture-sent")
outcome = pathlib.Path("fixture-outcome")
grants = pathlib.Path("audit/access")


def run(*args):
    return subprocess.run(["./secret", *args], capture_output=True, text=True)


def allow(definition, *extra, name="fixture/broker"):
    pathlib.Path("action.json").write_text(json.dumps(definition))
    return run("access", "allow", "codex", name, "--action", "action.json", *extra)


def requests():
    return sent.read_text().splitlines() if sent.exists() else []


class Server:
    def __init__(self, **env):
        self.log = open("server-errors", "w+")
        self.process = subprocess.Popen(
            ["./secret", "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log,
            text=True, env={**os.environ, **env})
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
        for hidden in HIDDEN:
            assert hidden not in line, line
        return json.loads(line)

    def ask(self, method, params=None):
        request = self.start(method, params)
        reply = self.read()
        assert reply["id"] == request, reply
        return reply["result"]

    def call(self, tool, **args):
        result = self.ask("tools/call", {"name": tool, "arguments": args})
        return result["isError"], result["content"][0]["text"]

    def act(self, **choices):
        failed, text = self.call("secret_act", name="fixture/broker", action="restart",
                                 choices=choices)
        return failed, json.loads(text) if text.startswith("{") else text

    def start_act(self, **choices):
        return self.start("tools/call", {"name": "secret_act", "arguments": {
            "name": "fixture/broker", "action": "restart", "choices": choices}})

    def cancel(self, request):
        self.write({"method": "notifications/cancelled", "params": {"requestId": request}})

    def prompts(self):
        self.log.flush()
        lines = pathlib.Path("server-errors").read_text().splitlines()
        return [line.removeprefix("Prompt: ") for line in lines if line.startswith("Prompt: ")]

    def close(self):
        self.process.stdin.close()
        assert self.process.wait(timeout=10) == 0


def wait_for(check):
    end = time.time() + 5
    while not check():
        assert time.time() < end, "timed out"
        time.sleep(0.02)


for rule in json.loads(run("access", "list").stdout):
    run("access", "revoke", rule["id"])

# Granting: the user reviews everything, and nothing is saved without that.
pathlib.Path("fixture-review-refused").touch()
refused = allow(ACTION)
assert refused.returncode == 1 and json.loads(run("access", "list").stdout) == []
pathlib.Path("fixture-review-refused").unlink()
granted = allow(ACTION)
assert granted.returncode == 0, granted.stderr
assert granted.stdout.startswith("Allowed "), "stopped after the review window closed"
for part in ("Sends: POST https://example.invalid/restart", "Agent: codex", "body-only", '"api"'):
    assert part in granted.stderr, part
assert granted.stderr.index("review requested") < granted.stderr.index("confirmation requested")
assert "Revoke the existing rule first" in allow(ACTION).stderr
assert "host registered" in allow({**ACTION, "name": "b", "url": "https://other.invalid/"}).stderr
assert allow({**ACTION, "name": "c"}, name="fixture/dev").returncode == 1, "needs a broker entry"
assert "Unknown action setting" in allow({**ACTION, "name": "d", "retrun": []}).stderr
# Editing the file after approval changes nothing.
pathlib.Path("action.json").write_text(json.dumps({**ACTION, "body": {"service": "changed"}}))
# A normal grant can sit beside the action without either being mistaken for the other.
assert run("access", "allow", "codex", "fixture/broker", "--broker").returncode == 0

server = Server()
tool = next(t for t in server.ask("tools/list")["tools"] if t["name"] == "secret_act")
assert tool["annotations"] == {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False}
listed = json.loads(server.call("secret_list")[1])
entry = next(e for e in listed if e["scope"] == "action")
assert entry["action"] == "restart" and entry["choices"] == {"service": ["web", "api"]}
assert [e["scope"] for e in listed if e["name"] == "fixture/broker" and e != entry] == ["check"]
assert not server.call("secret_check", name="fixture/broker")[0]
assert server.call("secret_fetch", name="fixture/broker") == (True, "access_denied")
asked = len(server.prompts())

# Anything not listed is refused before a prompt appears.
for choices in ({}, {"service": "db"}, {"service": "web", "x": 1}, {"service": 1}):
    assert server.act(**choices) == (True, "access_denied"), choices
base = {"name": "fixture/broker", "action": "restart", "choices": {"service": "web"}}
for bad in ({**base, "action": "other"}, {**base, "name": "fixture/dev"}):
    assert server.call("secret_act", **bad) == (True, "access_denied")
for bad in ({**base, "body": {}}, {**base, "choices": []}, {"name": "fixture/broker"}):
    assert server.call("secret_act", **bad) == (True, "invalid_arguments")
assert len(server.prompts()) == asked and requests() == []

# Each approval sends exactly one request, and approvals are never reused.
prompt = ("Run restart with service=web: POST example.invalid/restart using fixture/broker"
          f" for {AGENT} in ")
for count in (1, 2):
    assert server.act(service="web") == (False, {
        "outcome": "succeeded", "status": 200, "fields": {"status": "ok", "plan.name": "pro"},
        "unavailable": ["missing"]})
    assert len(requests()) == count and len(server.prompts()) == asked + count
    assert server.prompts()[-1].startswith(prompt), server.prompts()[-1]
assert requests()[0] == ('POST https://example.invalid/restart '
                         '{"note":"body-only","service":"web"}')

# Outcomes. After an unknown result the same request is marked, but others are not.
outcome.write_text("rejected")
assert server.act(service="web") == (True, {"outcome": "rejected", "status": 409})
outcome.write_text("not_sent")
assert server.act(service="web") == (True, {"outcome": "not_sent"})
outcome.write_text("empty")
assert server.act(service="web") == (False, {"outcome": "succeeded", "status": 204, "response": "empty"})
outcome.write_text("withheld")
assert server.act(service="web") == (False, {"outcome": "succeeded", "status": 200, "response": "withheld"})
assert not any(p.startswith("REPEAT") for p in server.prompts())
outcome.write_text("unknown")
assert server.act(service="web") == (True, {"outcome": "unknown"})
# These say nothing about whether the earlier change happened, so the warning stays.
for result in ("not_sent", "rejected"):
    outcome.write_text(result)
    server.act(service="web")
    assert server.prompts()[-1].startswith("REPEAT"), result
outcome.unlink()
server.act(service="api")
assert server.prompts()[-1].startswith("Run restart with service=api")
server.act(service="web")
assert server.prompts()[-1].startswith("REPEAT: earlier result unknown. Run restart with service=web")
server.act(service="web")
assert server.prompts()[-1].startswith("Run restart"), "a clear result ends the warning"

# If the attempt cannot be logged, nothing is sent.
before = len(requests())
os.chmod("audit/audit.log", 0o644)
assert server.act(service="web")[0]
os.chmod("audit/audit.log", 0o600)
assert len(requests()) == before
server.close()

# Giving up while the prompt is open closes it and sends nothing.
server = Server(FIXTURE_PROMPT_SECONDS="4")
started = time.time()
request = server.start_act(service="web")
wait_for(server.prompts)
server.cancel(request + 100)
time.sleep(0.2)
assert "Prompt closed" not in pathlib.Path("server-errors").read_text(), "wrong request cancelled"
server.cancel(request)
server.ask("ping")  # A cancelled request gets no reply, so the next one is for the ping.
assert time.time() - started < 3 and len(requests()) == before
# A change cancelled while it waits in line never opens a prompt.
request = server.start_act(service="web")
wait_for(lambda: len(server.prompts()) == 2)
server.cancel(server.start_act(service="api"))
server.cancel(server.start("tools/call", {"name": "secret_check", "arguments": {"name": "fixture/broker"}}))
time.sleep(0.2)
server.cancel(request)
server.ask("ping")
assert len(server.prompts()) == 2, "prompted for a cancelled change"
server.write({"id": True, "method": "ping"})
assert server.read()["error"]["message"] == "Invalid ID"
request = server.start_act(service="web")
wait_for(lambda: len(server.prompts()) == 3)
server.close()
assert pathlib.Path("server-errors").read_text().count("Prompt closed") == 3
assert len(requests()) == before, "sent after the client left"

# Giving up after approving, but before sending, still sends nothing and leaves no warning.
server = Server(FIXTURE_READ_SECONDS="0.6")
request = server.start_act(service="web")
wait_for(lambda: "Reading credential" in pathlib.Path("server-errors").read_text())
server.cancel(request)
server.ask("ping")
assert len(requests()) == before, "sent after the client cancelled"
server.act(service="web")
assert server.prompts()[-1].startswith("Run restart")
server.close()
before = len(requests())

# Giving up after sending: the change happened, so the next identical prompt says so.
server = Server(FIXTURE_SEND_SECONDS="0.6")
request = server.start_act(service="web")
wait_for(lambda: len(requests()) == before + 1)
server.cancel(request)
server.ask("ping")
server.act(service="web")
assert server.prompts()[-1].startswith("REPEAT: ")
server.close()
before = len(requests())

# Whatever changes while the prompt is open stops the request.
grant = next(r for r in json.loads(run("access", "list").stdout) if r["kind"] == "action")
path = grants / f"{grant['id']}.json"
original = path.read_text()


def expire():
    data = json.loads(original)
    now = time.time() - 978307200
    data["grant"].update(created=now - 7200, expires=now - 1)
    path.write_text(json.dumps(data))


for label, change, undo in (
    ("host", pathlib.Path("fixture-url-changed").touch, pathlib.Path("fixture-url-changed").unlink),
    ("rotated", pathlib.Path("fixture-rotated").touch, pathlib.Path("fixture-rotated").unlink),
    ("revoked", path.unlink, lambda: path.write_text(original)),
    ("expired", expire, lambda: path.write_text(original)),
):
    server = Server(FIXTURE_PROMPT_SECONDS="1.5")
    server.start_act(service="web")
    wait_for(server.prompts)
    change()
    reply = server.read()["result"]
    undo()
    assert reply["content"][0]["text"] == "access_denied", label
    # Without the grant there is nothing left to approve, so its prompt closes at once.
    closed = "Prompt closed" in pathlib.Path("server-errors").read_text()
    assert closed == (label in ("revoked", "expired")), label
    server.close()
assert len(requests()) == before

history = run("history").stdout
for result in ("success", "rejected", "unknown", "denied", "failed"):
    assert f"/act/restart fixture/broker {result}\n" in history, result
for hidden in (*HIDDEN, "service", "plan.name"):
    assert hidden not in history
print("Change action checks passed")
