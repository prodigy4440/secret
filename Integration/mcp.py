"""Use the integration binary's in-memory client identity and offline broker."""
import json
import os
import pathlib
import subprocess
import sys
import threading
import time
import uuid


def cli(*args):
    return subprocess.check_output(["./secret", *args], text=True)


cli("access", "allow", "claude", "fixture/dev")
cli("access", "allow", "codex", "fixture/dev")
cli("access", "allow", "codex", "fixture/broker", "--broker", "--minutes", "5")
rules = json.loads(cli("access", "list"))
grant = next(item for item in rules if item["agent"] == "codex" and item["name"] == "fixture/broker")
assert any(item["agent"] == "codex" and item["name"] == "fixture/dev" for item in rules)
with subprocess.Popen(["./secret", "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                      stderr=subprocess.PIPE, text=True,
                      env={**os.environ, "FIXTURE_MISSING_DEV": "1"}) as server:
    def send(method, params=None, notify=False):
        msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if not notify:
            msg["id"] = 1
        server.stdin.write(json.dumps(msg) + "\n")
        server.stdin.flush()
        if not notify:
            line = server.stdout.readline()
            assert "fixture-value" not in line and "example.invalid" not in line
            reply = json.loads(line)
            assert reply["id"] == 1
            return reply

    def call(tool, **args):
        return send("tools/call", {"name": tool, "arguments": args})["result"]

    assert "error" in send("tools/list")
    assert send("initialize", {"protocolVersion": "2025-11-25"})["result"]["protocolVersion"] == "2025-11-25"
    send("notifications/initialized", notify=True)
    names = {t["name"] for t in send("tools/list")["result"]["tools"]}
    assert names == {"secret_list", "secret_lock", "secret_check", "secret_fetch", "secret_act", "secret_otp"} | (
        {"secret_sign_in"} if sys.platform == "darwin" else set())
    assert call("get")["isError"]
    assert call("secret_list", agent="claude")["isError"]
    listed = json.loads(call("secret_list")["content"][0]["text"])
    assert [set(entry) for entry in listed] == [{"name", "scope", "expires"}]
    assert (listed[0]["name"], listed[0]["scope"]) == ("fixture/broker", "check")
    assert call("secret_fetch", name="fixture/broker")["isError"], "check grants cannot fetch"
    assert call("secret_check", name="fixture/dev")["isError"]
    assert call("secret_check", name="fixture/broker", url="override")["isError"]
    for _ in range(2):
        assert not call("secret_check", name="fixture/broker")["isError"]
    # A grant that works for a check gives no code.
    assert call("secret_otp", name="fixture/broker") == {
        "content": [{"type": "text", "text": "access_denied"}], "isError": True}
    assert not call("secret_lock")["isError"]
    assert not call("secret_check", name="fixture/broker")["isError"]
    cli("access", "revoke", grant["id"])
    assert call("secret_check", name="fixture/broker")["isError"]
    server.stdin.close()
    assert server.wait(timeout=5) == 0
    assert server.stderr.read().count("Fixture confirmation requested") == 2

history = cli("history")
assert "/reused fixture/broker success" in history
assert "example.invalid" not in history
print("Scoped MCP checks passed")
filtered = cli("history", "--agent", "codex")
assert "/reused fixture/broker success" in filtered
assert "claude" not in filtered and "rotate" not in filtered


class Server:
    """A fresh MCP session. Every reply is checked for values the agent must never see."""

    def __init__(self, **env):
        self.process = subprocess.Popen(
            ["./secret", "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, env={**os.environ, **env})
        self.send("initialize", {"protocolVersion": "2025-11-25"})
        self.write({"method": "notifications/initialized"})

    def write(self, message):
        self.process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        self.process.stdin.flush()

    def send(self, method, params=None):
        self.write({"id": 1, "method": method, "params": params or {}})
        line = self.process.stdout.readline()
        for hidden in ("fixture-value", ".invalid", "private-field"):
            assert hidden not in line, line
        return json.loads(line)["result"]

    def call(self, tool, **args):
        result = self.send("tools/call", {"name": tool, "arguments": args})
        return result["isError"], result["content"][0]["text"]

    def names(self):
        """Compare decoded names. The raw JSON escapes every slash."""
        failed, text = self.call("secret_list")
        assert not failed, text
        return {entry["name"] for entry in json.loads(text)}

    def close(self):
        """End the session and return how many approval prompts it showed."""
        _, errors = self.process.communicate(timeout=10)
        assert self.process.returncode == 0
        return errors.count("Fixture confirmation requested")


grants = pathlib.Path("audit/access")


def edit_grant(grant_id, **changes):
    path = grants / f"{grant_id}.json"
    data = json.loads(path.read_text())
    data["grant"].update(changes)
    path.write_text(json.dumps(data))


def allow(*args):
    return cli("access", "allow", "codex", "fixture/broker", *args).split()[-1]


REFERENCE = 978307200  # Swift stores dates as seconds since 2001.
fetch = ("--fetch", "status,plan.name,missing")
grant_id = allow(*fetch, "--minutes", "5", "--expires", "7d")

server = Server()
tools = {t["name"]: t for t in server.send("tools/list")["tools"]}
assert tools["secret_fetch"]["annotations"] == {"readOnlyHint": True}
assert list(tools["secret_fetch"]["inputSchema"]["properties"]) == ["name"]
entry = next(e for e in json.loads(server.call("secret_list")[1]) if e["name"] == "fixture/broker")
assert entry["scope"] == "fetch" and entry["fields"] == ["status", "plan.name", "missing"]
expected = {"status": 200, "fields": {"status": "ok", "plan.name": "pro"}, "unavailable": ["missing"]}
for _ in range(2):
    failed, text = server.call("secret_fetch", name="fixture/broker")
    assert not failed and json.loads(text) == expected, text
assert server.call("secret_check", name="fixture/broker") == (False, "HTTP 2xx")
assert server.call("secret_fetch", name="fixture/broker", fields="email") == (True, "invalid_arguments")
assert server.call("secret_fetch") == (True, "invalid_arguments")
assert server.call("secret_fetch", name="fixture/dev") == (True, "access_denied")
server.call("secret_lock")
assert not server.call("secret_fetch", name="fixture/broker")[0]
pathlib.Path("fixture-url-changed").touch()
assert server.call("secret_fetch", name="fixture/broker") == (True, "access_denied")
pathlib.Path("fixture-url-changed").unlink()
assert server.close() == 2, "one approval, then one after secret_lock"

# A credential that is changed while the prompt is open is refused after approval.
for marker in ("fixture-url-changed", "fixture-rotated"):
    server = Server(FIXTURE_PROMPT_SECONDS="1")
    change = threading.Timer(0.4, pathlib.Path(marker).touch)
    change.start()
    assert server.call("secret_fetch", name="fixture/broker") == (True, "access_denied"), marker
    change.join()
    pathlib.Path(marker).unlink()
    assert server.close() == 1, "the prompt must have been approved"

# Expired grants disappear, are reported to the user, and can be replaced.
now = time.time() - REFERENCE
edit_grant(grant_id, created=now - 7200, expires=now - 3600)
server = Server()
assert server.names() == {"fixture/dev"}
assert server.call("secret_fetch", name="fixture/broker") == (True, "access_denied")
assert server.close() == 0
assert next(r for r in json.loads(cli("access", "list")) if r["id"] == grant_id)["expired"]
replacement = allow(*fetch)
assert not (grants / f"{grant_id}.json").exists()
refused = subprocess.run(["./secret", "access", "allow", "codex", "fixture/broker", *fetch],
                         capture_output=True, text=True)
assert refused.returncode == 1 and "Revoke the existing rule first" in refused.stderr

# A grant that expires while the prompt is open is refused after approval.
now = time.time() - REFERENCE
edit_grant(replacement, created=now - 7200, expires=now + 2)
server = Server(FIXTURE_PROMPT_SECONDS="2.5")
assert server.names() == {"fixture/dev", "fixture/broker"}
assert server.call("secret_fetch", name="fixture/broker") == (True, "access_denied")
assert server.close() == 1

# One damaged grant blocks everything and the CLI names the file.
damaged = grants / f"{uuid.uuid4()}.json".upper().replace(".JSON", ".json")
damaged.write_text("{")
server = Server()
assert server.call("secret_list") == (True, "access_denied")
server.close()
listing = subprocess.run(["./secret", "access", "list"], capture_output=True, text=True)
assert listing.returncode == 1 and damaged.name in listing.stderr
damaged.unlink()

history = cli("history")
assert "/fetch fixture/broker success" in history and "/fetch fixture/broker denied" in history
for hidden in ("private-field", "plan.name", ".invalid"):
    assert hidden not in history
print("Scoped fetch checks passed")
