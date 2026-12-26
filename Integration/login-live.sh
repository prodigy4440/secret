#!/bin/bash
# Guided check of logins, codes and agent access on your own Mac, with Touch ID and the real Claude
# Code. It updates the service you already use, and only ever changes one made-up login. Build the
# archive with package.sh first. Usage: login-live.sh [NEW_PROGRAM]
set -euo pipefail
cd "$(dirname "$0")/.."
program="/Library/Application Support/Secret/bin/secret"
# Not a temporary folder: macOS may empty those, and this holds the program needed to go back.
saved="$HOME/.local/state/secret/live-check"
if [[ $(id -u) = 0 ]]; then echo "Run this as yourself, without sudo."; exit 1; fi
if [[ ! -t 0 || ! -t 1 ]]; then echo "Run this in a terminal."; exit 1; fi
if [[ ! -x $program ]]; then echo "This check needs the service. Run secret service install first."; exit 1; fi
for tool in claude python3; do
  if ! command -v $tool >/dev/null; then echo "This check needs $tool."; exit 1; fi
done
work=$(mktemp -d)
project="$work/project"
mkdir "$project"
# Letters only, so that a name can never look like a code.
name="live-check-$(python3 -I -c 'import random; print("".join(random.choices("abcdefghjkmnpqrstuvwxyz", k=10)))')"
renamed="$name-renamed"
# The public example key from the standard for codes. It opens nothing.
key=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
password="made-up-password-$RANDOM"
failed=0
state=nothing # then updating, unchanged, updated, returning and decided
allowed=
watcher=
old_version=

left() { # prints made-up entries that remain, or that could not be checked, also from earlier runs
  local names each entry status
  names=$(cat "$saved/names" 2>/dev/null) || true
  for each in $names; do
    for entry in "$each/otp" "$each/password" "$each-renamed/otp" "$each-renamed/password"; do
      status=0
      "$program" exists "$entry" >/dev/null 2>&1 || status=$?
      # 2 means that it does not exist. Anything else could not be checked.
      if [[ $status != 2 ]]; then echo "$entry"; fi
    done
  done
}
remove_left() { # tries to delete them, and prints those that remain
  local entry
  for entry in $(left); do "$program" delete "$entry" --yes >&2 || true; done
  left
}
running() { "$program" service health 2>/dev/null | cut -d' ' -f1; }
before_going_back() {
  echo "Do not go back if you have added logins or codes of your own since the update. $old_version"
  echo "cannot use codes or back up beside them, and it loses usernames. The README explains this."
}
finish() {
  trap - ERR
  set +e
  local entries entry
  if [[ $watcher ]]; then kill "$watcher" 2>/dev/null; fi
  if [[ $allowed ]] && ! "$program" access revoke --workspace "$project" >/dev/null 2>&1; then
    echo "Access for the made-up code could not be removed. Run:"
    echo "  secret access revoke --workspace '$project'"
  fi
  entries=$(left)
  if [[ $entries ]]; then
    echo "These made-up entries are still there, or could not be checked. Remove them with:"
    for entry in $entries; do echo "  secret delete $entry --yes"; done
  fi
  if [[ $state = updating ]]; then
    echo "The update was interrupted. Unless it had finished, the version you had returns by itself."
    echo "Wait a minute, then run:"
    echo "  secret service status"
    echo "To update again: '$saved/new' service update"
  elif [[ $state = returning ]]; then
    # Older versions finish by themselves once the password was accepted.
    echo "Going back was interrupted, but may still be finishing. Wait a minute, then run:"
    echo "  secret service status"
  fi
  if [[ $state = decided || $state = unchanged ]] && [[ ! $entries ]]; then rm -rf "$saved"
  elif [[ -x $saved/old && $old_version ]] && [[ $state = updating || $state = returning || $(running) != "$old_version" ]]; then
    echo "To go back to $old_version, first remove any made-up entries above, then run:"
    echo "  '$saved/old' service update"
    before_going_back
  fi
  rm -rf "$work"
}
trap finish EXIT
trap 'echo "Stopped unexpectedly at line $LINENO."' ERR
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
entries() {
  local all
  all=$("$program" list 2>/dev/null) || return 1
  shasum -a 256 <<< "$all"
}
grants() {
  local all
  all=$("$program" access list 2>/dev/null) || return 1
  # There may be none, which grep calls a failure.
  { grep -o '"id":"[^"]*"' <<< "$all" || true; } | sort | shasum -a 256
}
health() { "$program" service health 2>/dev/null; }
unchanged() { # when
  check "your entries are still listed$1" test "$(entries)" = "$before_entries"
  check "your agent access is unchanged$1" test "$(grants)" = "$before_grants"
}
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
copied() { # password or code, then the command that copies it
  local kind=$1 began got
  shift
  began=$(date +%s)
  : > "$work/copied"
  # Compares while the value is on the clipboard. Only the result is written down.
  (
    trap - EXIT ERR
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
  if [[ ! -s $work/copied ]]; then
    bad "$kind copied"
    return
  fi
  ok "$kind copied"
  got=$(pbpaste 2>/dev/null || true)
  if [[ $got ]] && matches "$kind" "$got" "$began"; then bad "$kind cleared from the clipboard"
  else ok "$kind cleared from the clipboard"; fi
}
ask() { # tool, request: prints what the tool answered, not what Claude says about it
  (
    trap - EXIT ERR
    cd "$project"
    # Loads the tool from the start, instead of when Claude looks for it.
    ENABLE_TOOL_SEARCH=false claude -p "$2 This is a test I asked for, with a made-up key that opens nothing." \
      --strict-mcp-config --mcp-config "$work/mcp.json" --allowedTools "mcp__live__$1" \
      --output-format stream-json --verbose </dev/null
  ) > "$work/claude" || true
  python3 -I - "$work/claude" "mcp__live__$1" <<'P'
import json, sys
said = ""
# Claude Code often uses other tools first, for example to look this one up.
calls = set()
for line in open(sys.argv[1], errors="replace"):
    try:
        message = json.loads(line)
    except ValueError:
        said = line.strip() or said
        continue
    if message.get("type") == "result":
        said = str(message.get("result", ""))
    content = message["message"].get("content") if isinstance(message.get("message"), dict) else None
    for part in content if isinstance(content, list) else []:
        if part.get("type") == "tool_use" and part.get("name") == sys.argv[2]:
            calls.add(part.get("id"))
        if part.get("type") == "tool_result" and part.get("tool_use_id") in calls:
            answer = part.get("content")
            if isinstance(answer, list):
                answer = "".join(piece.get("text", "") for piece in answer)
            print(answer)
            sys.exit()
print("The tool was not used. Claude Code said:", said[:300])
P
}
denials() { "$program" history 2>/dev/null | grep -c " otp $name/otp denied" || true; }

if [[ ${1:-} ]]; then new=$1; else
  version=$(cat VERSION)
  archive="dist/secret-$version-macos-universal.tar.gz"
  if [[ ! -f $archive ]]; then echo "Run ./package.sh first."; exit 1; fi
  (cd dist && shasum -a 256 -c "${archive#dist/}.sha256" >/dev/null)
  mkdir "$work/new"
  tar -xzf "$archive" -C "$work/new"
  new="$work/new/secret-$version-macos-universal/secret"
fi
new_version=$("$new" version)
new_version=${new_version#secret }
old=$program
if [[ -x $saved/old ]]; then
  old="$saved/old"
  echo "An earlier run did not finish. Going back means going back to the version it saved."
fi
if ! old_version=$("$old" version 2>/dev/null); then
  old_version=
  echo "$old does not start. Nothing was changed."
  echo "If it is in $saved, an earlier run saved it incompletely. Delete that folder and start again."
  exit 1
fi
old_version=${old_version#secret }
if ! before_health=$(health) || ! before_entries=$(entries) || ! before_grants=$(grants); then
  echo "The service, your entries or your agent access could not be read. Nothing was changed."
  echo "Look at: secret service status, secret list and secret access list"
  exit 1
fi
count=${before_health#* }
if [[ $old_version = "$new_version" ]]; then
  echo "The service already runs $new_version. At the end you can only keep it."
fi

echo "This updates your installed service from ${before_health% *} to $new_version, then checks it with"
echo "one made-up login called $name."
echo
echo "Your own credentials stay where they are. This check never reads, changes or deletes them, and"
echo "never shows their names. At the end you can keep the new version or go back."
echo
echo "- It needs your administrator password once or twice and Touch ID eight times."
echo "- It replaces what is on your clipboard."
echo "- It sends three short messages with your Claude account."
echo "- Until it ends, do not change entries or agent access anywhere else."
echo
echo "Make a backup first, with the version you have now, and keep it somewhere safe:"
echo "  secret backup FILE"
read -r -p "Do you have a backup you made after your last change? Type yes to continue: " answer
if [[ $answer != yes ]]; then echo "Nothing was changed."; exit 1; fi
printf '{"mcpServers":{"live":{"command":"%s","args":["mcp"]}}}' "$program" > "$work/mcp.json"
echo
echo "Checking that Claude Code works, before anything is changed."
answer=$(ask secret_list "Call the secret_list tool once.")
if [[ $answer != "[]" ]]; then
  echo "Claude Code could not use secret. Nothing was changed."
  echo "$answer"
  exit 1
fi
ok "Claude Code is ready"
mkdir -p "$saved"
chmod 700 "$saved"
if [[ $(left) ]]; then
  echo "An earlier run left made-up entries. Approve Touch ID for each one to remove it."
  if [[ $(remove_left) ]]; then exit 1; fi
  ok "earlier entries removed"
  # Deleting an entry also ends any agent access to it.
  before_entries=$(entries)
  before_grants=$(grants)
  before_health=$(health)
  count=${before_health#* }
fi
keep_copy() { # program, name: complete or not there at all
  cp "$1" "$saved/$2.tmp"
  cmp "$1" "$saved/$2.tmp"
  mv "$saved/$2.tmp" "$saved/$2"
}
keep_copy "$new" new
if [[ $old_version != "$new_version" ]]; then
  if [[ $old = "$program" ]]; then keep_copy "$program" old; fi
  echo "The program to go back to is saved as $saved/old"
fi

step "1 of 9. The update. Type yes and your password."
state=updating
if "$new" service update --no-import; then
  state=updated
  ok "update"
else
  bad "update"
  if [[ $(health) = "$before_health" ]]; then
    # Otherwise, the program saved by an earlier run is still needed.
    if [[ $(running) = "$old_version" ]]; then state=unchanged; else state=updated; fi
    echo "The version you had is still running."
  fi
  exit 1
fi
check "new version answers" test "$(health)" = "$new_version $count"
unchanged ""

step "2 of 9. Add a made-up login. No Touch ID. The password and key stay hidden as you type."
# Written first, so that a later run can find what this one leaves behind.
echo "$name" >> "$saved/names"
for try in 1 2 3; do
  echo "  Username:   made-up"
  echo "  Password:   $password"
  echo "  Setup key:  $key"
  echo
  if "$program" login add "$name"; then break; fi
  if [[ $try = 3 || $(left) ]]; then
    bad "add"
    exit 1
  fi
  echo "Nothing was saved. Try again."
done
check "listed with its code" grep -qxF "$name  made-up  (code)" <<< "$("$program" login list 2>/dev/null)"

step "3 of 9. Show a code. Approve Touch ID."
began=$(date +%s)
"$program" otp "$name/otp" || bad "show a code"
echo "It should be: $(codes "$began" | paste -sd ' ' - | sed 's/ / or /g')"
confirm "Is it the same?" "right code"

step "4 of 9. Copy the password. Approve Touch ID, wait three seconds, then press Return."
copied password "$program" login "$name" --password

step "5 of 9. Copy the code. Approve Touch ID, wait three seconds, then press Return."
copied code "$program" login "$name" --otp

step "6 of 9. Press CANCEL on this Touch ID prompt."
before=$(denials)
if "$program" otp "$name/otp"; then bad "cancelled"; else ok "cancelled"; fi
check "history says so" test "$(denials)" = $((before + 1))

step "7 of 9. Let Claude Code ask for the code. Approve Touch ID twice."
if [[ $failed = 1 ]]; then
  echo "Three refused prompts pause approvals for a minute, so this waits first."
  sleep 60
fi
allowed=1
if (cd "$project" && "$program" access allow claude "$name/otp" --otp --expires 1h); then ok "allow"; else bad "allow"; fi
echo
echo "Now Claude Code asks for it. Before you approve, check that the prompt says:"
echo "  Give claude (unverified) the current code for $name/otp, which it will see, in ..."
began=$(date +%s)
answer=$(ask secret_otp "Call the secret_otp tool once with name $name/otp. Do not repeat the code.")
if grep -qF "$(codes "$began" | sed 's/.*/"code":"&"/')" <<< "$answer"; then ok "Claude Code got the right code"
else bad "Claude Code got the right code: $answer"; fi
confirm "Did the prompt say that?" "clear prompt"
history=$("$program" history 2>/dev/null) || history=
check "history names the agent" grep -q " mcp/claude/.*/otp $name/otp success" <<< "$history"
if grep -F "$name" <<< "$history" | grep -F "$(codes "$began")" >/dev/null; then bad "history has no codes"; else ok "history has no codes"; fi

step "8 of 9. Remove that access. No Touch ID prompt should appear."
if "$program" access revoke --workspace "$project"; then
  allowed=
  ok "revoke"
else bad "revoke"; fi
answer=$(ask secret_otp "Call the secret_otp tool once with name $name/otp. It is expected to be refused.")
if [[ $answer = access_denied ]]; then ok "Claude Code was refused"; else bad "Claude Code was refused: $answer"; fi

step "9 of 9. Rename the login, then delete it. Approve Touch ID twice."
if "$program" login rename "$name" "$renamed"; then ok "rename"; else bad "rename"; fi
check "listed under the new name" grep -qxF "$renamed  made-up  (code)" <<< "$("$program" login list 2>/dev/null)"
if "$program" login delete "$renamed" --yes; then ok "delete"; else bad "delete"; fi
remaining=$(left)
if [[ $remaining ]]; then
  echo "Some made-up entries are left. Approve Touch ID for each one to remove it."
  remaining=$(remove_left)
fi
check "nothing made up is left" test -z "$remaining"
unchanged ""
check "as many isolated entries as before" test "$(health)" = "$new_version $count"

echo
if [[ $failed = 0 ]]; then echo "All checks passed."
else
  echo "Something FAILED. If you changed entries or agent access meanwhile, that explains a changed list."
  echo "Otherwise, going back is the safe choice."
fi
if [[ $remaining ]]; then
  # The old version does not know about codes, and could not back up your credentials beside one.
  echo "You cannot go back until the made-up entries are removed."
  exit 1
elif [[ $old_version = "$new_version" ]]; then answer=keep
else
  before_going_back
  answer=
  while [[ $answer != keep && $answer != back ]]; do
    read -r -p "Keep $new_version, or go back to $old_version? Type keep or back: " answer
  done
fi
if [[ $answer = back ]]; then
  state=returning
  echo "Type yes and your password."
  if "$saved/old" service update; then
    state=decided
    ok "went back"
  else
    if [[ $(health) = "$new_version $count" ]]; then state=updated; fi
    bad "went back"
  fi
  check "the old version answers" test "$(health)" = "$old_version $count"
  unchanged " after going back"
else
  state=decided
  echo "Restart open agent sessions, so they use the new version. The agent guide is still the old one."
  echo "Once $new_version is published, run ./install.sh and ./secret service update from the release."
fi
echo
if [[ $failed = 0 ]]; then echo "PASSED"; else echo "FAILED"; exit 1; fi
