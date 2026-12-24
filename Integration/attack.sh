#!/bin/bash -p
# Tries to get past the installed service as another program running as you. Every attack must fail.
# It changes nothing and reads no credential.
# Usage: attack.sh [--live] [--old PROGRAM] [--second-user USER ENTRY]
#   --live          also tries a debugger as root. Asks for your administrator password.
#   --old           a version that was approved before the last update
#   --second-user   also asks for your ENTRY as another macOS user. Needs sudo without a password.
# With -p, bash ignores functions that another program could have put in its settings.
if [[ $- != *p* ]]; then exec /bin/bash -p "$0" "$@"; fi
set -euo pipefail
cd "$(dirname "$0")/.."
# A program could put its own sudo or lldb in front of the real ones.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
folder="/Library/Application Support/Secret"
data=/private/var/db/local.secret
launch=/Library/LaunchDaemons/local.secret.service.plist
label=local.secret.service
program="$folder/bin/secret"
shared='' root='' live='' old='' second='' entry=''
while [[ $# -gt 0 ]]; do
  case $1 in
    --live) live=1; shift ;;
    --old) old=$2; shift 2 ;;
    --second-user) second=$2; entry=$3; shift 3 ;;
    *) echo "Unknown option $1"; exit 64 ;;
  esac
done
if [[ $(id -u) = 0 ]]; then echo "Run this as yourself, without sudo."; exit 1; fi
if [[ ! -x $program ]]; then echo "The service is not installed. Run secret service install"; exit 1; fi
work=$(mktemp -d)
fake="$work/fake.plist"
domain="gui/$(id -u)"
launchctl print "$domain" >/dev/null 2>&1 || domain="user/$(id -u)"
waiting=()
cleanup() {
  launchctl bootout "$domain" "$fake" 2>/dev/null || true
  for pid in ${waiting[@]+"${waiting[@]}"}; do kill "$pid" 2>/dev/null || true; done
  # Do not leave a password-free sudo behind.
  if [[ $root ]]; then sudo -k; fi
  rm -rf "$work" ${shared:+"$shared"}
}
trap cleanup EXIT
failed=0
ok() { echo "ok      $1"; }
bad() { echo "FAILED  $1"; failed=1; }
skip() { echo "skipped $1"; }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
refuse() { local name=$1; shift; if "$@" >/dev/null 2>&1; then bad "$name"; else ok "$name"; fi; }
healthy() { "$program" service health; }

swiftc Integration/attack.swift -o "$work/attacker"
check "control: the service answers the approved program" healthy

echo "Reading or changing the service's files"
refuse "list the credentials" ls "$data"
refuse "read the keys" cat "$data/users/$(id -u)/keys.json"
refuse "read the encrypted vault" cat "$data/users/$(id -u)/vault/key"
for part in records notes history; do
  refuse "list the vault's $part" ls "$data/users/$(id -u)/vault/$part"
done
for part in settings lock tries alerts; do
  refuse "read the vault's $part" cat "$data/users/$(id -u)/vault/$part"
done
changeable() { [[ -w $1 || -O $1 || -w $(dirname "$1") ]]; }
for path in "$folder" "$folder/bin" "$program" "$folder/approved.json" "$launch" "$data"; do
  check "control: $path exists" test -e "$path"
  refuse "change $path" changeable "$path"
done

echo "Connecting from other programs"
answered() { [[ $("$work/attacker" "$1") = answered ]]; }
# The service itself has to refuse this one. The copies below also check themselves first.
refuse "an unapproved program" answered call
LC_ALL=C sed 's/Nothing was removed/Nothing was rem0ved/g' "$program" > "$work/altered"
chmod +x "$work/altered"
if cmp -s "$program" "$work/altered"; then bad "make an altered copy"; fi
refuse "an altered copy of secret" "$work/altered" service health
codesign --force --sign - --timestamp=none --options runtime --identifier secret "$work/altered" 2>/dev/null
check "control: the altered copy runs" "$work/altered" version
refuse "an altered copy of secret, signed again" "$work/altered" service health
if [[ $old ]]; then
  check "control: the older version runs" "$old" version
  refuse "an older version of secret" "$old" service health
else skip "an older version: none given"; fi

echo "Pretending to be the service"
agent() { # name to register
  cat > "$fake" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$label.attack</string>
<key>ProgramArguments</key><array><string>$work/attacker</string><string>fake</string><string>$work/believed</string></array>
<key>MachServices</key><dict><key>$1</key><true/></dict>
</dict></plist>
PLIST
}
agent "$label.attack"
check "control: another name can be registered" launchctl bootstrap "$domain" "$fake"
launchctl bootout "$domain" "$fake" 2>/dev/null || true
# macOS finishes removing it in the background.
for _ in {1..50}; do launchctl print "$domain/$label.attack" >/dev/null 2>&1 || break; sleep 0.1; done
agent "$label"
if launchctl bootstrap "$domain" "$fake" 2>/dev/null; then
  # Whether macOS sends anyone there decides if the next checks prove anything.
  "$work/attacker" call-fake >/dev/null
  if [[ -e $work/believed ]]; then echo "        macOS allowed the pretend service"; rm "$work/believed"
  else echo "        macOS ignores the pretend service"; fi
  check "secret still finds the real service" healthy
  refuse "secret talks to the pretend service" test -e "$work/believed"
  launchctl bootout "$domain" "$fake" 2>/dev/null || true
else ok "register the service's name: macOS refused it"; fi

echo "Asking as another macOS user"
if [[ $second ]]; then
  # Other users cannot open anything in your own temporary folder.
  shared=$(mktemp -d /private/tmp/secret-attack.XXXXXX)
  chmod 755 "$shared"
  echo '{}' > "$shared/empty.json"
  chmod 644 "$shared/empty.json"
  # The test build reads its pretend login Keychain from FIXTURE_STORE. Others ignore it.
  other() (cd / && sudo -n -H -u "$second" /usr/bin/env FIXTURE_STORE="$shared/empty.json" "$program" "$@")
  check "control: $entry is there for you" "$program" exists "$entry"
  check "control: $second reaches the service" other service health
  counted() { grep -q "Isolated credentials" <<< "$(other service status)"; }
  refuse "see how many credentials you have" counted
  # 2 means "not found". Anything else could be an unrelated problem.
  status=0
  output=$(other exists "$entry" 2>&1) || status=$?
  if [[ $status = 2 ]]; then ok "cannot find your credential"
  else bad "cannot find your credential"; echo "        Status $status. $output"; fi
else skip "another macOS user: none given"; fi

echo "Inserting code"
if [[ $(csrutil status) != *"status: enabled."* ]]; then
  skip "inserted libraries and debuggers: System Integrity Protection is off"
else
  cat > "$work/insert.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
__attribute__((constructor)) static void inserted(void) {
  FILE *file = fopen(getenv("INSERTED"), "w");
  if (file) fclose(file);
}
C
  clang -dynamiclib "$work/insert.c" -o "$work/insert.dylib"
  inserts() { # program and arguments
    rm -f "$work/inserted"
    INSERTED="$work/inserted" DYLD_INSERT_LIBRARIES="$work/insert.dylib" "$@" >/dev/null 2>&1 || true
    [[ -e $work/inserted ]]
  }
  check "control: a library can be inserted into another program" inserts "$work/attacker" none
  refuse "insert a library into secret" inserts "$program" version
  debugger=()
  attaches() { # process ID
    local output
    output=$(${debugger[@]+"${debugger[@]}"} perl -e 'alarm 25; exec @ARGV' lldb --no-lldbinit --batch \
      -o "process attach -p $1" -o "process status" -o detach </dev/null 2>&1) || true
    grep -q "Process $1 stopped" <<< "$output"
  }
  if [[ $live ]]; then
    echo "macOS needs your administrator password to try attaching a debugger."
    root=1
    sudo -v
    # Without -H and --no-lldbinit, root would run commands from your own ~/.lldbinit.
    debugger=(sudo -H)
    printf '%s' '<?xml version="1.0"?><plist version="1.0"><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>' > "$work/open.plist"
    codesign --force --sign - --entitlements "$work/open.plist" "$work/attacker" 2>/dev/null
    "$work/attacker" wait &
    waiting+=($!)
    sleep 1
    check "control: a debugger can attach to another program" attaches $!
    sleep 60 | "$program" mcp >/dev/null 2>&1 &
    waiting+=($!)
    sleep 1
    check "control: secret is running" kill -0 $!
    refuse "attach a debugger to secret" attaches $!
    healthy >/dev/null
    pid=$(sudo launchctl print "system/$label" | sed -n 's/^[[:space:]]*pid = //p' | head -1)
    check "control: the service is running" sudo kill -0 "$pid"
    refuse "attach a debugger to the service" attaches "$pid"
  else skip "debuggers: add --live"; fi
fi
check "control: the service still answers" healthy
echo
if [[ $failed = 0 ]]; then echo "PASSED"; else echo "FAILED"; exit 1; fi
