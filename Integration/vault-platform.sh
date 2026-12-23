#!/bin/bash
# Checks the macOS behaviour the vault design (v0.8.0) relies on, with throwaway keys only.
# Usage: vault-platform.sh [--live]. A temporary service under the account "nobody" stands in for the
# real one, which is never used. Without administrator rights, it runs in your own account instead.
# --live is guided: it needs your administrator password, locks the screen and lets the Mac sleep.
set -euo pipefail
cd "$(dirname "$0")/.."
PATH=/usr/bin:/bin:/usr/sbin:/sbin
live=
if [[ ${1:-} = --live ]]; then live=1; fi
if [[ $live && ! -t 0 ]]; then echo "Run this in a terminal."; exit 1; fi
work=$(mktemp -d)
label="local.secret.vault-check.$$"
own="gui/$(id -u)"
launchctl print "$own" >/dev/null 2>&1 || own="user/$(id -u)"
administrator=
root_folder=
cleanup() {
  launchctl bootout "$own/$label.watch" 2>/dev/null || true
  if [[ $administrator ]]; then
    sudo launchctl bootout "system/$label" 2>/dev/null || true
    # Only a folder that root made below, by its exact name.
    if [[ $root_folder = /private/var/tmp/secret-vault-check.* ]]; then sudo rm -rf "$root_folder"; fi
    if [[ $live ]]; then sudo -k; fi
  else launchctl bootout "$own/$label" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
failed=0
ok() { echo "ok      $1"; }
bad() { echo "FAILED  $1"; failed=1; }
skip() { echo "skipped $1"; }
expect() { # description, expected, actual
  if [[ $3 = "$2" ]]; then ok "$1"; else bad "$1: $3"; fi
}

echo "Building the test program"
swiftc Integration/vault-platform.swift -o "$work/probe"
codesign --force --sign - --timestamp=none --options runtime "$work/probe" 2>/dev/null
probe="$work/probe"

plist() { # label, account or nothing, arguments
  local name=$1 account=$2 word
  shift 2
  echo '<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>'
  echo "<key>Label</key><string>$name</string><key>ProgramArguments</key><array>"
  for word in "$@"; do echo "<string>$word</string>"; done
  echo "</array>"
  if [[ $account ]]; then echo "<key>UserName</key><string>$account</string>"; fi
  if [[ $2 = serve ]]; then echo "<key>MachServices</key><dict><key>$name</key><true/></dict>"
  else echo "<key>RunAtLoad</key><true/>"; fi
  echo "</dict></plist>"
}
if [[ $live ]]; then
  echo "macOS needs your administrator password for a temporary test service."
  sudo -v
fi
if sudo -n true 2>/dev/null; then
  administrator=1
  # Root uses only its own copies, so another program cannot replace them on the way.
  root_folder=$(sudo mktemp -d /private/var/tmp/secret-vault-check.XXXXXX)
  sudo chmod 755 "$root_folder"
  sudo cp "$probe" "$root_folder/probe"
  sudo chmod 755 "$root_folder/probe"
  plist "$label" nobody "$root_folder/probe" serve "$label" | sudo tee "$root_folder/service.plist" >/dev/null
  sudo chmod 644 "$root_folder/service.plist"
  sudo launchctl bootstrap system "$root_folder/service.plist"
  account=$(id -u nobody)
else
  plist "$label" "" "$probe" serve "$label" > "$work/service.plist"
  launchctl bootstrap "$own" "$work/service.plist"
  account=$(id -u)
  skip "service in another account: no administrator rights"
fi

echo "Checking what the service sees"
state=$("$probe" state "$label")
expect "the service runs in the expected account" "account=$account" "${state%% *}"
if [[ $state = *screen=unlocked* || $state = *screen=locked* ]]; then ok "the service can tell whether the screen is locked"
else bad "the service can tell whether the screen is locked: $state"; fi
# The service must see the same user as macOS does here. Without anyone at the Mac, it says so.
console=$(stat -f %u /dev/console)
if [[ $console = 0 || $console = 88 ]]; then skip "who is logged in: nobody is at this Mac"
elif [[ $state = *users=$console* ]]; then ok "the service can tell who is logged in"
else bad "the service can tell who is logged in: $state"; fi
if python3 -I - "$probe" "$label" <<'P'
import os, pty, signal, subprocess, sys, time

signal.alarm(60)

probe, label = sys.argv[1:]


class Terminal:
    def __init__(self):
        self.pid, self.fd = pty.fork()
        if not self.pid:
            os.execv("/bin/sh", ["sh"])
        # Otherwise the next terminal would keep this one open.
        os.set_inheritable(self.fd, False)

    def run(self, command):
        os.write(self.fd, f"{command}; echo do''ne\n".encode())
        out = ""
        while "\ndone" not in out.replace("\r", ""):
            out += os.read(self.fd, 4096).decode(errors="replace")
        return [line for line in out.replace("\r", "").split("\n") if line.endswith((" terminal", " none"))]

    def close(self):
        os.close(self.fd)
        os.waitpid(self.pid, 0)


def is_open(who):
    leader, started, _ = who.split()
    return subprocess.run([probe, "open", label, leader, started], capture_output=True, text=True).stdout.strip()


failed = 0


def check(name, right):
    global failed
    print("ok     " if right else "FAILED ", name)
    failed |= not right


ask = f"{probe} caller {label}"
one, two = Terminal(), Terminal()
first = one.run(ask) + one.run(ask) + one.run(f"/bin/sh -c '{ask}'")
second = two.run(ask)
check("the same terminal is recognised again", len(first) == 3 and len(set(first)) == 1 and first[0].endswith(" terminal"))
check("another terminal is told apart", len(second) == 1 and second[0].endswith(" terminal") and second[0] != first[0])
job = one.run(f"{ask} & wait")
check("known limit: a background job shares its terminal", job[-1:] == first[:1])
alone = subprocess.run([probe, "caller", label], stdin=-3, capture_output=True, text=True, start_new_session=True).stdout
check("a program without a terminal is recognised", alone.strip().endswith(" none"))
check("an open terminal counts as open", is_open(first[0]) == "yes")
leader, _, kind = first[0].split()
check("a reused process number is noticed", is_open(f"{leader} 1.1 {kind}") == "no")
one.close()
time.sleep(0.3)
check("a closed terminal is noticed", is_open(first[0]) == "no" and is_open(second[0]) == "yes")
two.close()
sys.exit(failed)
P
then :; else failed=1; fi

echo "Checking the security chip"
status=0
"$probe" create-key "$work/key" > "$work/result" 2>&1 || status=$?
chip=
if [[ $status = 4 ]]; then skip "chip: $(cat "$work/result")"
elif [[ $status != 0 ]]; then bad "create a key"; cat "$work/result"
else
  chip=1
  expect "the chip opens a key without a prompt" works "$("$probe" use-key "$work/key")"
  if command -v ssh >/dev/null && remote=$(ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=2 localhost "'$probe' use-key '$work/key'" 2>/dev/null); then
    expect "the chip works over SSH" works "$remote"
  else skip "chip over SSH: remote login is off or not set up"; fi
fi
if [[ $chip ]]; then
  plist "$label.watch" "" "$probe" watch "$label" "$work/key" "$work/log" > "$work/watch.plist"
  launchctl bootstrap "$own" "$work/watch.plist"
  for _ in {1..20}; do [[ -s $work/log ]] && break; sleep 0.5; done
  if grep -q "key=works" "$work/log" 2>/dev/null; then ok "the chip works from a background job"
  else bad "the chip works from a background job"; fi
fi

intrusion() { # runs the window and the intruder, and leaves the results in files
  "$probe" window 4 leave > "$work/window" &
  local pid=$!
  for _ in {1..40}; do grep -q ready "$work/window" && break; sleep 0.25; done
  sleep 1
  "$probe" intrude "$pid" > "$work/intruder" 2>&1 || true
  wait "$pid" || true
  cat "$work/intruder"
  tail -1 "$work/window"
}
if [[ $live || ${CI:-} ]]; then
  echo "Checking a window against input from other programs"
  if [[ $live ]]; then
    echo "A test window opens. Click in it, type abc and press Return."
    for _ in 1 2 3; do
      "$probe" window 60 type > "$work/window"
      if ! grep -q "end=typed.*right=no" "$work/window"; then break; fi
      echo "The window got other text than abc. Check Caps Lock and try again."
    done
    if grep -q "end=typed.*right=yes" "$work/window"; then ok "typing on the keyboard is accepted"
    else bad "typing on the keyboard is accepted: $(tail -1 "$work/window")"; fi
    echo "Another window opens and closes by itself. Do not type or click."
    sleep 2
  fi
  intrusion
  if grep -q "end=changed" "$work/window"; then ok "text set by another program is noticed"
  elif grep -q "direct=set" "$work/intruder"; then bad "text set by another program is noticed"
  else ok "another program could not set the text"; fi
  if grep -q "allowed=no" "$work/intruder"; then
    skip "blocking when a program has Accessibility permission: this terminal does not have it"
  elif grep -q "blocked=2" "$work/window"; then ok "key presses made by another program are blocked"
  else bad "key presses made by another program are blocked"; fi
fi

if [[ $live ]]; then
  confirm() { # asks again after anything else, such as a Return meant for a window
    local answer=
    until [[ $answer = yes || $answer = no ]]; do read -r -p "$1 Type yes or no: " answer || exit 1; done
    [[ $answer = yes ]]
  }
  echo
  echo "Checking notifications"
  osascript -e 'display notification "This is a test." with title "secret"' || true
  if confirm "Did a notification appear in the corner, or in Notification Center?"; then ok "notification"
  else skip "notification: not shown. The design does not depend on it"; fi

  echo
  echo "Checking the lock screen"
  echo "Press Control-Command-Q to lock the screen. Wait ten seconds, then unlock it."
  for _ in {1..240}; do grep -q "screen=locked" "$work/log" && break; sleep 0.5; done
  if grep -q "screen=locked" "$work/log"; then
    ok "the service notices the locked screen"
    for _ in {1..240}; do [[ $("$probe" state "$label") = *screen=unlocked* ]] && break; sleep 0.5; done
    expect "the service notices that it is unlocked" unlocked "$("$probe" state "$label" | sed 's/.*screen=\([a-z]*\).*/\1/')"
    echo "While locked, the chip: $(grep "screen=locked" "$work/log" | sed 's/.*key=//' | sort | uniq -c | xargs)"
    if grep -q "screen=locked.*key=fails" "$work/log"; then bad "the chip works while the screen is locked"
    else ok "the chip works while the screen is locked"; fi
  else bad "the service notices the locked screen"; fi

  echo
  echo "Checking sleep"
  slept() { "$probe" state "$label" | sed 's/.*slept=//'; }
  before=$(slept)
  # Then choosing Sleep only turns the screen off, so there would be nothing to notice.
  if grep -qE "^ +PreventSystemSleep +1" <<< "$(pmset -g assertions)"; then
    skip "sleep: a program keeps this Mac awake. Try on battery, or quit it. See: pmset -g assertions"
  elif confirm "The Mac will sleep now. Wait ten seconds, then wake it. Save your work first. Ready?"; then
    pmset sleepnow >/dev/null
    for _ in {1..60}; do [[ $(slept) -gt $((before + 2)) ]] && break; sleep 1; done
    if [[ $(slept) -gt $((before + 2)) ]]; then ok "the service notices that the Mac slept"
    else bad "the service notices that the Mac slept"; fi
  else skip "sleep"; fi
fi
echo
if [[ $failed = 0 ]]; then echo "PASSED"; else echo "FAILED"; exit 1; fi
