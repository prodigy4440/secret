"""An MCP client whose server has to survive an update of the service. For install.sh."""
import json
import os
import pathlib
import subprocess
import sys
import time

program, work = sys.argv[1], pathlib.Path(sys.argv[2]).parent
server = subprocess.Popen([program, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)


def write(*messages):
    server.stdin.write("".join(json.dumps({"jsonrpc": "2.0", **message}) + "\n" for message in messages))
    server.stdin.flush()


def read():
    return json.loads(server.stdout.readline())


def listed(number):
    return {"id": number, "method": "tools/call", "params": {"name": "secret_list", "arguments": {}}}


def connections():
    """How many programs are connected to the service. Only this server should be."""
    lines = pathlib.Path("/proc/net/unix").read_text().splitlines()
    return sum(line.endswith(" /run/secret.socket") and line.split()[5] == "03" for line in lines)


def words():
    return pathlib.Path(f"/proc/{server.pid}/cmdline").read_text().split("\0")


write({"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}})
assert read()["id"] == 1
write({"method": "notifications/initialized"}, listed(2))
first = read()
print("before:", json.dumps(first["result"]))
assert words()[1:3] == ["mcp", ""], words()
assert connections() == 1, connections()
pathlib.Path("/tmp/secret-check-ready").touch()
while not (work / "go").exists():
    time.sleep(0.1)
assert connections() == 0, "the old service is still there"
# Several at once, one of them given up, and the last in two parts.
write(listed(3), {"id": 4, "method": "ping"}, listed(5), listed(6),
      {"method": "notifications/cancelled", "params": {"requestId": 6}}, {"id": 7, "method": "tools/list"})
last = json.dumps({"jsonrpc": "2.0", **listed(8)}) + "\n"
server.stdin.write(last[:20])
server.stdin.flush()
time.sleep(1)
server.stdin.write(last[20:])
server.stdin.flush()
replies = [read() for _ in range(5)]
numbers = [reply["id"] for reply in replies]
# The one that was given up may have been answered before that was noticed, but nothing may come twice.
if 6 in numbers:
    replies.append(read())
    numbers = [reply["id"] for reply in replies if reply["id"] != 6]
assert numbers == [3, 4, 5, 7, 8], numbers
print("after:", json.dumps(replies[0]["result"]))
assert replies[0]["result"] == first["result"]
assert "--continue" in words(), words()
assert connections() == 1, "not connected again"
status = pathlib.Path(f"/proc/{server.pid}/status").read_text()
groups = next(line for line in status.splitlines() if line.startswith("Gid:")).split()[1:]
assert groups == [str(os.getgid())] * 4, groups
print("same process, same answers, connected again, without the group")
server.stdin.close()
assert server.wait(20) == 0
