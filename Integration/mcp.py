"""Use the integration binary's in-memory client identity and offline broker."""
import json
import os
import subprocess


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
    assert names == {"secret_list", "secret_lock", "secret_check"}
    assert call("get")["isError"]
    assert call("secret_list", agent="claude")["isError"]
    assert json.loads(call("secret_list")["content"][0]["text"]) == [{"name": "fixture/broker", "scope": "check"}]
    assert call("secret_check", name="fixture/dev")["isError"]
    assert call("secret_check", name="fixture/broker", url="override")["isError"]
    for _ in range(2):
        assert not call("secret_check", name="fixture/broker")["isError"]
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
