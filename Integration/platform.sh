#!/bin/bash
# Checks the macOS behaviour the isolated service design relies on.
# Usage: platform.sh [--live] [SECRET_BINARY]. Uses no Keychain entries.
# --live also needs Touch ID, and the administrator password to try attaching a debugger as root.
set -euo pipefail
cd "$(dirname "$0")/.."
PATH=/usr/bin:/bin:/usr/sbin:/sbin
live=
if [[ ${1:-} = --live ]]; then live=1; shift; fi
secret=${1:-}
work=$(mktemp -d)
label="local.secret.platform-check.$$"
domain="gui/$(id -u)"
launchctl print "$domain" >/dev/null 2>&1 || domain="user/$(id -u)"
waiting=()
cleanup() {
  launchctl bootout "$domain/$label" 2>/dev/null || true
  for pid in ${waiting[@]+"${waiting[@]}"}; do kill "$pid" 2>/dev/null || true; done
  if [[ $live ]]; then sudo -k; fi
  rm -rf "$work"
}
trap cleanup EXIT
failed=0
ok() { echo "ok      $1"; }
bad() { echo "FAILED  $1"; failed=1; }
skip() { echo "skipped $1"; }

echo "Building test programs"
build() { # source, output
  for arch in arm64 x86_64; do
    swiftc -target "$arch-apple-macos13" "$1" -o "$2.$arch" &
  done
  wait
  lipo -create "$2.arm64" "$2.x86_64" -output "$2"
}
sign() { codesign --force --sign - --timestamp=none --options runtime --identifier probe "$@" 2>/dev/null; }
hash_of() { codesign -dvvv --arch "$2" "$1" 2>&1 | sed -n 's/^CDHash=//p'; }
build Integration/platform.swift "$work/probe"
sign "$work/probe"
sed 's/platform-check-original-program/another-program-with-same-name/' Integration/platform.swift > "$work/other.swift"
build "$work/other.swift" "$work/other"
sign "$work/other"
change='s/platform-check-original-program/platform-check-0riginal-program/g'
LC_ALL=C sed "$change" "$work/probe" > "$work/altered"
chmod +x "$work/altered"
cp "$work/altered" "$work/resigned"
sign "$work/resigned"
if cmp -s "$work/probe" "$work/altered"; then bad "make an altered copy"; fi

echo "Checking connections limited to a code hash"
approved="cdhash H\"$(hash_of "$work/probe" arm64)\" or cdhash H\"$(hash_of "$work/probe" x86_64)\""
cat > "$work/agent.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$label</string>
<key>ProgramArguments</key><array><string>$work/probe</string><string>serve</string><string>$label</string><string>$(sed 's/"/\&quot;/g' <<< "$approved")</string></array>
<key>MachServices</key><dict><key>$label</key><true/></dict>
</dict></plist>
PLIST
launchctl bootstrap "$domain" "$work/agent.plist"
answer() { "$@" call "$label" "$approved" 2>/dev/null | tail -1; }
refused() { # description, program
  local result
  result=$(answer "$2" || true)
  if [[ $result = refused* ]]; then ok "$1"; else bad "$1: $result"; fi
}
[[ "$(answer "$work/probe" || true)" = "accepted uid $(id -u)" ]] && ok "approved program accepted" || bad "approved program accepted"
# macOS may stop this copy before it can connect, so any result except acceptance is correct.
result=$(answer "$work/altered" 2>/dev/null || true)
[[ $result != accepted* ]] && ok "altered copy refused" || bad "altered copy refused"
refused "altered and signed again refused" "$work/resigned"
refused "different program with the same name refused" "$work/other"
wrong="cdhash H\"$(hash_of "$work/other" arm64)\" or cdhash H\"$(hash_of "$work/other" x86_64)\""
result=$("$work/probe" call "$label" "$wrong" 2>/dev/null | tail -1 || true)
[[ $result = refused* ]] && ok "client refuses an unapproved service" || bad "client refuses an unapproved service: $result"
if [[ $(uname -m) = arm64 ]]; then
  if arch -x86_64 /usr/bin/true 2>/dev/null; then
    [[ "$(answer arch -x86_64 "$work/probe" || true)" = accepted* ]] && ok "Intel build accepted" || bad "Intel build accepted"
  else skip "Intel build: Rosetta is not installed"; fi
fi

echo "Checking the hardened runtime"
# The runtime depends on System Integrity Protection. GitHub's Macs may have it turned off.
protection=$(csrutil status)
echo "$protection"
protected=
if [[ $protection = *"status: enabled."* ]]; then protected=1; fi
cat > "$work/insert.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
__attribute__((constructor)) static void inserted(void) {
  FILE *file = fopen(getenv("INSERTED"), "w");
  if (file) fclose(file);
}
C
clang -dynamiclib -arch arm64 -arch x86_64 -mmacosx-version-min=13 "$work/insert.c" -o "$work/insert.dylib"
inserts() { # program and arguments
  rm -f "$work/inserted"
  INSERTED="$work/inserted" DYLD_INSERT_LIBRARIES="$work/insert.dylib" "$@" >/dev/null 2>&1 || true
  [[ -e "$work/inserted" ]]
}
cp "$work/probe" "$work/open"
printf '%s' '<?xml version="1.0"?><plist version="1.0"><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>' > "$work/open.plist"
codesign --force --sign - --entitlements "$work/open.plist" "$work/open" 2>/dev/null
inserts "$work/open" none && ok "control: insertion works without the runtime" || bad "control: insertion works without the runtime"
debugger=()
attaches() { # process ID
  ${debugger[@]+"${debugger[@]}"} perl -e 'alarm 25; exec @ARGV' lldb --no-lldbinit --batch -o "process attach -p $1" -o "process status" -o detach </dev/null 2>&1 |
    grep -q "Process $1 stopped"
}
debugging=
if [[ $live ]]; then
  echo "macOS needs your administrator password to try attaching a debugger."
  sudo -v
  # Root must not run commands from your own ~/.lldbinit.
  debugger=(sudo -H)
  debugging=1
elif DevToolsSecurity -status 2>/dev/null | grep -q enabled; then debugging=1; fi
check_program() { # description, program, argument that keeps it running
  local flags
  flags=$(codesign -dvv "$2" 2>&1 | grep -o 'flags=[^ ]*' || true)
  [[ $flags = *runtime* ]] && ok "$1 uses the runtime" || bad "$1 uses the runtime"
  if codesign -d --entitlements - "$2" 2>/dev/null | grep -q get-task-allow; then
    bad "$1 has no debugging permission"
  else ok "$1 has no debugging permission"; fi
  if [[ ! $protected ]]; then skip "$1 with inserted libraries or a debugger: System Integrity Protection is off"; return; fi
  if inserts "$2" version; then bad "$1 ignores inserted libraries"; else ok "$1 ignores inserted libraries"; fi
  if [[ $debugging ]]; then
    sleep 60 | "$2" "$3" >/dev/null 2>&1 &
    waiting+=($!)
    sleep 1
    if ! kill -0 $! 2>/dev/null; then bad "$1 kept running for the debugger check"
    elif attaches $!; then bad "$1 refuses a debugger"
    else ok "$1 refuses a debugger"; fi
  fi
}
if [[ $debugging ]]; then
  "$work/open" wait &
  waiting+=($!)
  sleep 1
  attaches $! && ok "control: a debugger can attach without the runtime" || bad "control: a debugger can attach without the runtime"
else skip "debugger checks: developer tools access is off"; fi
check_program "test program" "$work/probe" wait
if [[ $secret ]]; then check_program "secret" "$secret" mcp; fi

echo "Checking Secure Enclave keys with a free signature"
status=0
"$work/probe" create-keys "$work/keys" > "$work/result" 2>&1 || status=$?
if [[ $status = 4 ]]; then skip "key checks: $(cat "$work/result")"
elif [[ $status != 0 ]]; then bad "create a fingerprint-protected key"; cat "$work/result"
else
  ok "create a fingerprint-protected key"
  status=0
  "$work/probe" use-keys "$work/keys" > "$work/result" 2>&1 || status=$?
  if [[ $status = 5 ]]; then ok "no signature without a fingerprint, and unlocking needs no prompt"
  else bad "no signature without a fingerprint, and unlocking needs no prompt"; cat "$work/result"; fi
  if [[ $live ]]; then
    echo; echo "1 of 2. Approve Touch ID. You should see one prompt only."
    "$work/probe" use-keys "$work/keys" "approve test 1 of 2 for secret" && ok "one approval covers signing and unlocking" || bad "one approval covers signing and unlocking"
    echo; echo "2 of 2. This time press Cancel."
    status=0
    "$work/probe" use-keys "$work/keys" "test 2 of 2 for secret. Press Cancel" || status=$?
    [[ $status = 5 ]] && ok "cancelling gives no signature" || bad "cancelling gives no signature"
  fi
fi
echo
if [[ $failed = 0 ]]; then echo "PASSED"; else echo "FAILED"; exit 1; fi
