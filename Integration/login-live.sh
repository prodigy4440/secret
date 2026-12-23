#!/bin/bash
# Guided check of logins, codes and agent access on your own Mac, with Touch ID and the real Claude
# Code. It updates the service you already use, and only ever changes one made-up login. Build the
# archive with package.sh first. Usage: login-live.sh [NEW_PROGRAM]
set -euo pipefail
cd "$(dirname "$0")/.."
program="/Library/Application Support/Secret/bin/secret"
if [[ $(id -u) = 0 ]]; then echo "Run this as yourself, without sudo."; exit 1; fi
if [[ ! -t 0 || ! -t 1 ]]; then echo "Run this in a terminal."; exit 1; fi
if [[ ! -x $program ]]; then echo "This check needs the service. Run secret service install first."; exit 1; fi
for tool in claude python3; do
  if ! command -v $tool >/dev/null; then echo "This check needs $tool."; exit 1; fi
done
work=$(mktemp -d)
project="$work/project"
mkdir "$project" "$work/old"
name="live-check-$RANDOM$RANDOM"
renamed="$name-renamed"
# The public example key from the standard for codes. It opens nothing.
key=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
password="made-up-password-$RANDOM"
failed=0
updated=
started=
watcher=
finish() {
  if [[ $watcher ]]; then kill "$watcher" 2>/dev/null || true; fi
  if [[ ! $started ]]; then
    rm -rf "$work"
    return
  fi
  "$program" access revoke --workspace "$project" >/dev/null 2>&1 || true
  local left=0 entry
  for entry in "$name" "$renamed"; do
    if "$program" exists "$entry/password" >/dev/null 2>&1; then
      left=1
      echo "The made-up login is still there. Remove it with:"
      echo "  secret login delete $entry --yes"
    elif "$program" exists "$entry/otp" >/dev/null 2>&1; then
      left=1
      echo "The made-up code is still there. Remove it with:"
      echo "  secret delete $entry/otp --yes"
    fi
  done
  if [[ $updated ]]; then
    echo "The service now runs $("$program" version 2>/dev/null || echo "a version that does not start")."
    if [[ $left = 1 ]]; then echo "Remove the made-up login before you go back."; fi
    echo "To go back to $before_version, run:"
    echo "  $work/old/secret service update"
  else
    rm -rf "$work"
  fi
}
trap finish EXIT
trap 'exit 1' INT TERM HUP
ok() { echo "ok      $1"; }
bad() { echo "FAILED  $1"; failed=1; }
check() { local label=$1; shift; if "$@" >/dev/null 2>&1; then ok "$label"; else bad "$label"; fi; }
step() { echo; echo "== $1"; }
confirm() { # question, name of the check
  local answer
  read -r -p "$1 Type yes or no: " answer
  if [[ $answer = yes ]]; then ok "$2"; else bad "$2"; fi
}
# Fingerprints of names only, so nothing about your own entries is shown or kept.
entries() { "$program" list 2>/dev/null | shasum -a 256; }
grants() { "$program" access list 2>/dev/null | grep -o '"id":"[^"]*"' | sort | shasum -a 256; }
service_count() { "$program" service health | cut -d' ' -f2; }
matches() { # password or code, clipboard text, since when: is it what was copied?
  if [[ $1 = password ]]; then [[ $2 = "$password" ]]; else grep -qxF -- "$2" <<< "$(codes "$3")"; fi
}
codes() { # every code for this key since a moment, worked out without secret
  python3 -I - "$key" "$1" <<'P'
import base64, hashlib, hmac, struct, sys, time
first, last = int(float(sys.argv[2])) // 30, int(time.time()) // 30
for step in range(first, last + 1):
    digest = hmac.new(base64.b32decode(sys.argv[1]), struct.pack(">Q", step), hashlib.sha1).digest()
    at = digest[-1] & 15
    print(str((struct.unpack(">I", digest[at:at + 4])[0] & 0x7FFFFFFF) % 10**6).zfill(6))
P
}
copied() { # label, password or code, then the command that copies it
  local label=$1 kind=$2 began got
  shift 2
  began=$(date +%s)
  : > "$work/copied"
  # Compares while the value is on the clipboard. Only the result is written down.
  (
    for _ in {1..600}; do
      got=$(pbpaste 2>/dev/null || true)
      if [[ $got ]] && matches "$kind" "$got" "$began"; then
        echo yes > "$work/copied"
        break
      fi
      sleep 0.1
    done
  ) &
  watcher=$!
  "$@" || true
  kill "$watcher" 2>/dev/null || true
  wait "$watcher" 2>/dev/null || true
  watcher=
  if [[ -s $work/copied ]]; then ok "$label copied"; else bad "$label copied"; fi
  got=$(pbpaste 2>/dev/null || true)
  if [[ $got ]] && matches "$kind" "$got" "$began"; then
    bad "$label cleared from the clipboard"
  else ok "$label cleared from the clipboard"; fi
}
ask() {
  (cd "$project" && exec claude -p "Call the secret_otp tool once with name $name/otp. This is a test I asked for, with a made-up key that opens nothing. Reply with only the tool's result." \
    --strict-mcp-config --mcp-config "$work/mcp.json" --allowedTools mcp__live__secret_otp </dev/null)
}

if [[ ${1:-} ]]; then new=$1; else
  version=$(cat VERSION)
  archive="dist/secret-$version-macos-universal.tar.gz"
  if [[ ! -f $archive ]]; then echo "Run ./package.sh first."; exit 1; fi
  (cd dist && shasum -a 256 -c "${archive#dist/}.sha256" >/dev/null)
  mkdir "$work/new"
  tar -xzf "$archive" -C "$work/new"
  new="$work/new/secret-$version-macos-universal/secret"
fi
before_version=$("$program" version)
new_version=$("$new" version)
before_entries=$(entries)
before_grants=$(grants)
before_count=$(service_count)

echo "This updates your installed service from $before_version to $new_version, then checks it with"
echo "one made-up login called $name."
echo
echo "Your own credentials stay where they are. This check never reads, changes or deletes them, and"
echo "never shows their names. At the end you can keep the new version or go back."
echo
echo "It needs your administrator password once or twice and Touch ID eight times. It replaces what is"
echo "on your clipboard and sends two short messages with your Claude account."
echo
echo "Make a backup first, with the version you have now, and keep it somewhere safe:"
echo "  secret backup FILE"
read -r -p "Do you have a backup you made after your last change? Type yes to continue: " answer
if [[ $answer != yes ]]; then echo "Nothing was changed."; exit 1; fi
started=1
cp "$program" "$work/old/secret"
printf '{"mcpServers":{"live":{"command":"%s","args":["mcp"]}}}' "$program" > "$work/mcp.json"

step "1 of 9. The update. Type yes and your password."
if "$new" service update; then updated=1; ok "update"; else bad "update"; exit 1; fi
check "new version answers" test "$("$program" service health)" = "${new_version#secret } $before_count"
check "your entries are still listed" test "$(entries)" = "$before_entries"
check "your agent access is unchanged" test "$(grants)" = "$before_grants"

step "2 of 9. Add a made-up login. No Touch ID. The password and key stay hidden as you type."
echo "  Username:   made-up"
echo "  Password:   $password"
echo "  Setup key:  $key"
echo
if "$program" login add "$name"; then ok "add"; else bad "add"; exit 1; fi
check "listed with its code" grep -qxF "$name  made-up  (code)" <<< "$("$program" login list 2>/dev/null)"

step "3 of 9. Show a code. Approve Touch ID."
began=$(date +%s)
"$program" otp "$name/otp" || bad "show a code"
echo "It should be: $(codes "$began" | paste -sd ' ' - | sed 's/ / or /g')"
confirm "Is it the same?" "right code"

step "4 of 9. Copy the password. Approve Touch ID, then press Return."
copied password password "$program" login "$name" --password

step "5 of 9. Copy the code. Approve Touch ID, then press Return."
copied code code "$program" login "$name" --otp

step "6 of 9. Press CANCEL on this Touch ID prompt."
if "$program" otp "$name/otp"; then bad "cancelled"; else ok "cancelled"; fi
check "history says so" grep -q " otp $name/otp denied" <<< "$("$program" history)"

step "7 of 9. Let Claude Code ask for the code. Approve Touch ID."
if (cd "$project" && "$program" access allow claude "$name/otp" --otp --expires 1h); then ok "allow"; else bad "allow"; fi
echo
echo "Now Claude Code asks for it. Before you approve, check that the prompt says:"
echo "  Give claude the current code for $name/otp, which it will see, in ..."
began=$(date +%s)
answer=$(ask) || answer=
if grep -qxF "$(codes "$began")" <<< "$(grep -oE '[0-9]{6}' <<< "$answer")"; then ok "Claude Code got the right code"
else bad "Claude Code got the right code: $answer"; fi
confirm "Did the prompt say that?" "clear prompt"
check "history names the agent" grep -q " mcp/claude/.*/otp $name/otp success" <<< "$("$program" history)"
check "history has no codes" test -z "$("$program" history | grep "$name" | grep -F "$(codes "$began")" || true)"

step "8 of 9. Remove that access. No Touch ID prompt should appear."
if "$program" access revoke --workspace "$project"; then ok "revoke"; else bad "revoke"; fi
answer=$(ask) || answer=
if grep -q "access_denied" <<< "$answer" && ! grep -qE '[0-9]{6}' <<< "$answer"; then ok "Claude Code was refused"
else bad "Claude Code was refused: $answer"; fi

step "9 of 9. Rename the login, then delete it. Approve Touch ID twice."
if "$program" login rename "$name" "$renamed"; then ok "rename"; else bad "rename"; fi
check "listed under the new name" grep -qxF "$renamed  made-up  (code)" <<< "$("$program" login list 2>/dev/null)"
if "$program" login delete "$renamed" --yes; then ok "delete"; else bad "delete"; fi
check "only your own entries are left" test "$(entries)" = "$before_entries"
check "only your own agent access is left" test "$(grants)" = "$before_grants"
check "as many isolated entries as before" test "$(service_count)" = "$before_count"

echo
if [[ $failed = 0 ]]; then echo "All checks passed."; else echo "Something FAILED. Going back is the safe choice."; fi
echo "Keep $new_version, or go back to $before_version? Until you add logins or codes, both work the same."
read -r -p "Type keep or back: " answer
if [[ $answer = back ]]; then
  echo "Type yes and your password."
  if "$work/old/secret" service update; then ok "went back"; updated=; else bad "went back"; fi
  check "old version answers" test "$("$program" service health)" = "${before_version#secret } $before_count"
  check "your entries are still listed" test "$(entries)" = "$before_entries"
  check "your agent access is unchanged" test "$(grants)" = "$before_grants"
elif [[ $answer = keep ]]; then
  updated=
  echo "Restart open agent sessions, so they use the new version."
fi
echo
if [[ $failed = 0 ]]; then echo "PASSED"; else echo "FAILED"; exit 1; fi
