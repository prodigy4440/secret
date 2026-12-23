#!/bin/bash -p
# Guided check of the encrypted vault on your own Mac, with Touch ID: the update from v0.7.0, the three
# ways to open a credential, a passphrase, and going back. It updates the service you already use, and
# only ever changes its own made-up credentials. Build the archive with package.sh first.
# Usage: vault-live.sh [NEW_PROGRAM]
# With -p, bash ignores functions and startup files that another program could have put in its settings.
if [[ $- != *p* ]]; then exec /bin/bash -p "$0" "$@"; fi
set -euo pipefail
# No other setting reaches this script or what it starts. They could name another compiler or home folder.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
for each in $(compgen -e); do
  case $each in PATH | TERM) ;; *) unset "$each" 2>/dev/null || true ;; esac
done
user=$(id -un)
if [[ ! $user =~ ^[A-Za-z0-9._-]+$ ]]; then echo "Your account name cannot be used here."; exit 1; fi
home=$(eval "echo ~$user")
if [[ $home != /?* || ! -d $home ]]; then echo "Your home folder was not found."; exit 1; fi
export HOME="$home"
new=${1:-}
if [[ $new && $new != /* ]]; then new="$(pwd -P)/$new"; fi
cd "$(dirname "$0")/.."
program="/Library/Application Support/Secret/bin/secret"
kept="/Library/Application Support/Secret 0.7.0/secret"
# Not a temporary folder: macOS may empty those, and this holds the program needed to go back.
saved="$home/.local/state/secret/live-check"
if [[ $(id -u) = 0 ]]; then echo "Run this as yourself, without sudo."; exit 1; fi
if [[ ! -t 0 || ! -t 1 ]]; then echo "Run this in a terminal."; exit 1; fi
if [[ ! -x $program ]]; then echo "This check needs the service. Run secret service install first."; exit 1; fi
if ! xcrun --find swiftc >/dev/null 2>&1; then echo "This check needs Xcode or its command line tools."; exit 1; fi
work=$(mktemp -d)
random_name() {
  local letters
  letters=$(head -c 2000 /dev/urandom | LC_ALL=C tr -dc '[:lower:]')
  echo "live-check-${letters:0:10}"
}
name=$(random_name)   # saved with v0.7.0
second=$(random_name) # saved with the new version
failures=()
skipped=()
changed=       # whether anything was changed
finished=      # whether the user has chosen a version at the end
updated=       # whether this run updated the service
waiting=       # a command that waits for an approval in the background
before_access= # the agent access that there was at the start
kept_access=   # the file that says what ended

ok() { echo "ok      $1"; }
bad() { echo "FAILED  $1"; failures+=("$1"); }
skip() { echo "skipped $1"; skipped+=("$1"); }
check() { local label=$1; shift; if "$@" >/dev/null 2>&1; then ok "$label"; else bad "$label"; fi; }
stop() { bad "$1"; exit 1; }
step() { echo; echo "== $1"; }
yes_no() { # question
  local answer=
  until [[ $answer = yes || $answer = no ]]; do read -r -p "$1 Type yes or no: " answer || exit 1; done
  [[ $answer = yes ]]
}
confirm() { if yes_no "$1"; then ok "$2"; else bad "$2"; fi; } # question, name of the check
wait_for_return() { local answer; read -r -p "$1" answer || exit 1; }

# What the service says. None of these change anything or need an approval.
health() { "$program" service health 2>/dev/null; }
count() { local all; all=$(health) || return 1; echo "${all#* }"; }
has_vault() { grep -q -- --remove-passphrase <<< "$("$1" service usage 2>&1 || true)"; }
is_new() { cmp -s "$program" "$saved/new"; }
is_old() { [[ -e $saved/old ]] && cmp -s "$program" "$saved/old"; }
# Fingerprints only, so nothing about your own credentials is shown or kept.
names() { local all; all=$("$program" list --json 2>/dev/null) || return 1; shasum -a 256 <<< "$all"; }
access() {
  local all
  all=$("$program" access list 2>/dev/null) || return 1
  # There may be none, which grep calls a failure.
  { grep -o '"id":"[^"]*"' <<< "$all" || true; } | sort
}
lines() { grep -cF -- "$1" <<< "$("$program" history 2>/dev/null || true)" || true; }
# v0.7.0 would make a new Touch ID key here. The new version asks what to do, and gets no answer.
ways() { if is_new; then "$program" service enroll 2>/dev/null </dev/null || true; fi; }
has_passphrase() { grep -q "a new passphrase" <<< "$(ways)"; }
# Without an answer, this only explains.
plan() { if is_new; then "$program" service downgrade 2>/dev/null </dev/null || true; fi; }
is_prepared() { grep -q "^Your credentials are ready for v0.7.0" <<< "$(plan)"; }

left() { # prints made-up credentials that remain, or that could not be checked, also from earlier runs
  local each status
  for each in $(grep -xE 'live-check-[a-z]{10}' "$saved/names" 2>/dev/null || true); do
    status=0
    "$program" exists "$each" >/dev/null 2>&1 || status=$?
    # 2 means that it does not exist. Anything else could not be checked.
    if [[ $status != 2 ]]; then echo "$each"; fi
  done
}
remove_left() { # asks for Touch ID for each one
  local each
  for each in $(left); do
    until "$program" delete "$each" --yes; do
      if ! yes_no "That was not deleted. Try again?"; then break; fi
    done
  done
  [[ -z $(left) ]]
}
busy() { # whether the administrator's part of an update is still working
  [[ -e $program.old ]] || grep -qE ' admin-(update|confirm|enroll)$' <<< "$(ps -axww -o args=)"
}
settle() { # an update that was stopped takes itself back, or finishes
  for _ in {1..90}; do
    if ! busy && health >/dev/null; then return; fi
    sleep 1
  done
  return 1
}
cancel_going_back() { # until then, the new version refuses every change
  if is_prepared; then "$program" service downgrade --cancel; fi
}
report() { # what is there now, and how to repair it
  local each remaining works=1
  echo
  echo "== What is there now"
  if ! settle; then
    works=
    echo "The service does not answer. Your credentials are still in it. Look at:"
    echo "  '$program' service status"
    echo "This installs the new version again, which also repairs an update that was stopped:"
    echo "  '$saved/new' service update"
    if [[ -x $saved/old ]]; then
      echo "If that does not help, this installs v0.7.0 again:"
      echo "  '$saved/old' service update"
    fi
    echo "Then do the rest of this, or start this check again, which also offers to do it."
  elif is_prepared && ! cancel_going_back; then
    echo "Everything is ready to go back to v0.7.0, so nothing can be changed. To end that:"
    echo "  '$program' service downgrade --cancel"
  fi
  if [[ ! $works ]]; then :
  elif is_new; then echo "The service works, and runs the new version, $new_version."
  elif is_old; then echo "The service works, and runs v0.7.0."
  else
    echo "The service works, but runs another version than this check installed. Look at:"
    echo "  '$program' service status"
  fi
  if [[ -e $saved/passphrase ]]; then
    if ! is_old && ! grep -q "use a passphrase" <<< "$(ways)"; then
      echo "The made-up passphrase can still approve everything. Remove it with this, and your password:"
      echo "  '$program' service enroll --remove-passphrase"
    else rm -f "${saved:?}/passphrase"; fi
  fi
  remaining=$(left)
  if [[ $remaining ]]; then
    echo "These made-up credentials are still there, or could not be checked. Remove them with Touch ID:"
    for each in $remaining; do echo "  '$program' delete $each --yes"; done
  else echo "No made-up credentials are left."; fi
  if [[ $before_access ]]; then
    if ! each=$(access); then
      echo "Your agent access could not be checked. Look at:"
      echo "  '$program' access list"
    elif [[ $each = "$before_access" ]]; then
      echo "Your agent access is unchanged."
      if [[ $kept_access ]]; then rm -f "${kept_access:?}"; fi
    elif [[ $kept_access ]]; then echo "Your agent access ended, because this check went back to v0.7.0."
    else echo "Your agent access is not the same as before, but this check did not change it."; fi
  fi
  if compgen -G "$saved/agent-access-*.json" >/dev/null; then
    echo "The agent access that ended is in these files. They have names and folders, but no values:"
    for each in "$saved"/agent-access-*.json; do echo "  $each"; done
    echo "To allow it again, run this in each project folder, with the same options as before:"
    echo "  '$program' access allow AGENT NAME"
    echo "Then delete the files."
  fi
  if grep -qE '^  live-check-' <<< "$("$program" service status 2>/dev/null || true)"; then
    echo "For 14 days, secret service status names made-up credentials that were left behind when you went"
    echo "back. That is expected. They are encrypted, and nothing can use them."
  fi
  if [[ $finished || ! $works ]]; then return; fi
  if is_new && [[ -x $saved/old ]]; then
    echo "You can stay with the new version. To go back to v0.7.0 after that, which ends all agent access:"
    echo "  '$program' service downgrade"
    echo "If it only prepares your credentials, then also run:"
    echo "  '$saved/old' service update"
  elif is_old; then
    echo "You can stay with v0.7.0. To install the new version after that:"
    echo "  '$saved/new' service update"
  fi
}
finish() {
  trap - ERR
  # Nobody may stop this part, or nobody would know what to repair.
  trap '' INT TERM HUP
  set +e
  # If the terminal was closed, what cannot be shown must not end up in the answers below.
  if ! echo 2>/dev/null; then exec >"$work/closed" 2>&1; echo; fi
  if [[ $waiting ]]; then kill "$waiting" 2>/dev/null; fi
  if [[ $changed ]]; then
    echo "Checking what is there now. This can take a minute."
    # Also in a file, because the terminal may be closed.
    report > "$saved/report.txt" 2>&1
    cat "$saved/report.txt"
    if [[ $finished && -z $(left) && ! -e $saved/passphrase ]]; then
      if compgen -G "$saved/agent-access-*.json" >/dev/null; then
        rm -f "${saved:?}/old" "${saved:?}/new" "${saved:?}/names" "${saved:?}/report.txt"
      else rm -rf "${saved:?}"; fi
    else echo "This is also in $saved/report.txt"; fi
  fi
  rm -rf "${work:?}"
  if [[ $finished ]]; then
    if [[ ${#skipped[@]} -gt 0 ]]; then printf 'Not checked: %s\n' "${skipped[@]}"; fi
    if [[ ${#failures[@]} = 0 ]]; then echo "PASSED"; exit 0; fi
    printf 'FAILED  %s\n' "${failures[@]}"
    exit 1
  fi
}
trap finish EXIT
trap 'echo "Stopped unexpectedly at line $LINENO."' ERR
trap 'exit 1' INT TERM HUP

fingerprints() { # names: opens them together, and prints a fingerprint of each value
  local options=() each number=0
  for each in "$@"; do
    number=$((number + 1))
    options+=(--env "V$number=$each")
  done
  # shellcheck disable=SC2016 # Only the program that gets the values may use them.
  "$program" run "${options[@]}" -- /bin/sh -c \
    'for each in "$V1" ${V2:+"$V2"}; do printf %s "$each" | /usr/bin/shasum -a 256; done'
}
value= # the fingerprints that opened last
open_now() { # names. A prompt is easily missed, so it can be tried again
  until value=$(fingerprints "$@"); do
    if ! yes_no "It did not open. Try again?"; then return 1; fi
  done
}
opened() { # how it must open (asked, session or open), name of the check
  local line=" run/sh $1 $name success" before
  if [[ $1 = asked ]]; then line=" run/sh $name success"; fi
  before=$(lines "$line")
  if ! open_now "$name"; then stop "$2"; fi
  # The service writes down whether it asked.
  if [[ $value = "$fingerprint" && $(lines "$line") = $((before + 1)) ]]; then ok "$2"; else bad "$2"; fi
}
approved() { # name of the check, command
  local label=$1
  shift
  until "$@"; do
    if ! yes_no "That did not work. Try again?"; then stop "$label"; fi
  done
  ok "$label"
}
same_count() { check "as many credentials as before$2" test "$(count)" = "$1"; } # number, when
install_new() {
  echo "Type yes, and your password when macOS asks."
  # Without the question about the login Keychain, because this check must not touch it.
  "$saved/new" service update --no-import && is_new
}
go_back() {
  if [[ $(access) ]]; then
    kept_access="$saved/agent-access-$(date +%Y%m%d-%H%M%S).json"
    "$program" access list > "$kept_access"
  fi
  echo "Type yes, approve the prompt that shows which credentials are decoys, and type your password."
  # The update from v0.7.0 keeps a copy. Without one, this only prepares, and v0.7.0 does the rest.
  if "$program" service downgrade && { is_old || "$saved/old" service update; } && is_old; then return; fi
  settle || true
  cancel_going_back || true
  return 1
}
can_go_back() { # says why not
  local text
  if [[ ! -x $saved/old ]]; then
    echo "There is no copy of v0.7.0 here, so this check cannot go back to it."
    return 1
  fi
  text=$(plan)
  if [[ $text != *"With v0.7.0:"* || $text = *"These cannot be included"* ]]; then
    echo "v0.7.0 could not use all of your credentials, so this check does not go back. To see why, run"
    echo "this and then press Control-C:"
    echo "  '$program' service downgrade"
    return 1
  fi
}
warn_going_back() {
  echo "Going back ENDS ALL AGENT ACCESS, also your own. You would have to allow it again."
  if [[ ! $updated ]]; then
    echo "The new version was already here before this check. Going back also loses every mode, expiry"
    echo "date and allowed program that you have set since."
  fi
}

# Nothing is changed before the user has answered.
if [[ ! $new ]]; then
  version=$(cat VERSION)
  archive="dist/secret-$version-macos-universal.tar.gz"
  if [[ ! -f $archive ]]; then echo "Run ./package.sh first."; exit 1; fi
  (cd dist && shasum -a 256 -c "${archive#dist/}.sha256" >/dev/null)
  mkdir "$work/new"
  tar -xzf "$archive" -C "$work/new"
  new="$work/new/secret-$version-macos-universal/secret"
fi
if ! new_version=$("$new" version) || ! has_vault "$new"; then
  echo "$new is not a version with the encrypted vault. Nothing was changed."
  exit 1
fi
new_version=${new_version#secret }
is_070() { [[ $("$1" version 2>/dev/null) = "secret 0.7.0" ]] && ! has_vault "$1"; }
starts_with_new=
if cmp -s "$program" "$new"; then
  starts_with_new=1
  echo "The service already runs the new version, so the update is not checked."
  if [[ -e $saved/old ]] && ! is_070 "$saved/old"; then
    echo "$saved/old is not v0.7.0. Delete that file and start again. Nothing was changed."
    exit 1
  fi
elif ! is_070 "$program"; then
  echo "The service runs neither v0.7.0 nor the new version. Nothing was changed."
  exit 1
fi
if busy || ! before_count=$(count) || ! before_names=$(names) || ! before_access=$(access); then
  echo "The service, your credentials or your agent access could not be read, or an update is not finished."
  echo "Nothing was changed. Look at:"
  echo "  '$program' service status"
  exit 1
fi

echo "This updates your installed service from v0.7.0 to $new_version, and checks it with two made-up"
echo "credentials called $name and $second."
echo
echo "Your own credentials stay where they are. This check never opens, changes or deletes them, and never"
echo "shows a value. You can stop at any time with Control-C. It then says what is there and what to do."
echo
echo "- Touch ID: 12 times, 5 more with step 8, and once more if you go back at the end. Twice more you use a passphrase instead."
echo "- Administrator password: 3 times, 2 more with step 8, and once more if you go back at the end."
if [[ $starts_with_new && ! -e $kept ]]; then echo "  Going back the first time needs it once more."; fi
echo "- It takes about 15 minutes. You lock the screen once."
echo "- It ends open sessions and approvals of agents, as secret lock does."
echo "- Until it ends, do not change credentials or agent access anywhere else."
echo "- Step 8 goes back to v0.7.0 and forward again. That ENDS ALL AGENT ACCESS, also your own."
echo "  If you do not want that, answer no when step 8 asks."
if [[ $before_access ]]; then echo "  Agent access you have now: $(wc -l <<< "$before_access" | tr -d ' ')"; fi
echo
question="Do you have a backup that you made after your last change?"
if [[ ! $starts_with_new ]]; then
  echo "Make a backup first, with v0.7.0, and keep it somewhere safe. v0.7.0 cannot read newer ones:"
  echo "  '$program' backup FILE"
  question="Do you have a backup that you made with v0.7.0 after your last change?"
fi
if ! yes_no "$question"; then echo "Nothing was changed."; exit 1; fi

step "1 of 9. Is everything ready? Approve Touch ID."
if ! "$program" service check; then
  echo "Touch ID did not work, so nothing was changed."
  exit 1
fi
ok "Touch ID"
mkdir -p "$saved"
chmod 700 "$saved"
keep_copy() { # program, name: complete or not there at all
  cp "$1" "$saved/$2.tmp"
  cmp "$1" "$saved/$2.tmp"
  mv "$saved/$2.tmp" "$saved/$2"
}
keep_copy "$new" new
if [[ ! $starts_with_new ]]; then
  keep_copy "$program" old
  echo "The program to go back to is saved as $saved/old"
fi
if is_prepared; then
  echo "Your credentials are ready to go back to v0.7.0. Finish that, or end it with this, and start again:"
  echo "  '$program' service downgrade --cancel"
  exit 1
fi
changed=1
if [[ -e $saved/passphrase ]] && has_passphrase; then
  echo "An earlier run left its made-up passphrase. If you have chosen one of your own since, answer no."
  if yes_no "Remove the passphrase?"; then
    approved "earlier passphrase removed" "$program" service enroll --remove-passphrase
  fi
fi
rm -f "${saved:?}/passphrase"
if [[ $(left) ]]; then
  echo "An earlier run left made-up credentials. Approve Touch ID for each one to remove it."
  if ! remove_left; then stop "earlier credentials removed"; fi
  ok "earlier credentials removed"
  before_names=$(names)
  before_count=$(count)
fi

step "2 of 9. Save a made-up credential and update. Approve Touch ID before and after the update."
# Written first, so that a later run can find what this one leaves behind.
echo "$name" >> "$saved/names"
if ! "$program" generate "$name"; then stop "save a credential"; fi
if ! open_now "$name"; then stop "open it"; fi
fingerprint=$value
same_count $((before_count + 1)) ", and one more"
if [[ $starts_with_new ]]; then skip "the update from v0.7.0"
else
  if ! install_new; then stop "update"; fi
  updated=1
  ok "update"
  same_count $((before_count + 1)) ""
  if ! open_now "$name"; then stop "open it with the new version"; fi
  check "it has the same value" test "$value" = "$fingerprint"
fi
check "your agent access is unchanged" test "$(access)" = "$before_access"

step "3 of 9. Asking every time. Approve one Touch ID prompt, and read it. It should say:"
echo "  secret is trying to give $name to the program \"sh\"."
if [[ $starts_with_new ]]; then "$program" edit "$name" --mode ask; fi
opened asked "opened after an approval"
confirm "Was there one prompt, with that text?" "one clear prompt"

step "4 of 9. Asking once in this terminal. Approve Touch ID twice."
echo "The first prompt is about the change. The second one should end with:"
echo "  and allow any use in this terminal for 5 minutes."
approved "changed to session" "$program" edit "$name" --mode session --minutes 5
opened asked "the first use asks"
opened session "the second use does not"
confirm "Did the last prompt end like that, and did no other one follow it?" "one prompt for two uses"
"$program" lock
echo "Now it must ask again. Approve Touch ID."
began=$SECONDS
opened asked "asks again after secret lock"
while true; do
  opened session "control: then it does not ask"
  echo "Press Control-Command-Q to lock the screen. Wait ten seconds, then unlock it."
  wait_for_return "Then press Return here. "
  if ((SECONDS - began < 240)); then break; fi
  echo "That took so long that the 5 minutes could be over, so it would prove nothing. Once more:"
  began=$SECONDS
  opened asked "asks again"
done
echo "It must ask again. Approve Touch ID."
opened asked "asks again after the screen was locked"

step "5 of 9. Never asking. Type open, and approve Touch ID once. No other prompt should appear."
approved "changed to open" "$program" edit "$name" --mode open
opened open "used without an approval"
confirm "Was there no prompt after the change?" "no prompt"
check "secret notices mentions it" grep -q "^$name: 1 use without approval" <<< "$("$program" notices 2>/dev/null)"
check "changed back to ask" "$program" edit "$name" --mode ask
check "it asks again" grep -q "^Mode ask" <<< "$("$program" info "$name" 2>/dev/null)"

# Return first, which would approve what the user has typed. Then a letter and Return.
typing='on inFront(target)
  tell application "System Events" to return frontmost of (first process whose unix id is target)
end inFront
on run arguments
  set target to (item 1 of arguments) as integer
  tell application "System Events" to set frontmost of (first process whose unix id is target) to true
  delay 1
  repeat with attempt from 1 to 2
    if attempt is 2 then
      if not inFront(target) then error "The window is not in front"
      tell application "System Events" to keystroke "x"
    end if
    if not inFront(target) then error "The window is not in front"
    tell application "System Events" to key code 36
    delay 1
  end repeat
end run'
another_program() { # tries to approve in the passphrase window
  local refused=
  echo "Now another program tries to approve for you."
  echo "  1. On the Touch ID prompt, choose Use Passphrase…"
  echo "  2. Type your made-up passphrase in the window, but do NOT press Return or a button there."
  echo "  3. Click this terminal and press Return here. Then do not touch anything for a few seconds."
  echo "macOS may ask whether this terminal may control System Events. Choose Don't Allow, which is safer."
  "$program" run --env "V1=$name" -- /bin/sh -c 'echo approved' > "$work/typed" 2>/dev/null </dev/null &
  waiting=$!
  wait_for_return "Press Return here when the passphrase is typed. "
  if [[ -s $work/typed ]] || ! kill -0 "$waiting" 2>/dev/null; then
    skip "typing by another program, because the window was already closed"
  else
    osascript -e "$typing" "$waiting" >/dev/null 2>&1 || refused=1
    sleep 2
    if [[ -s $work/typed ]]; then bad "another program cannot approve in the window"
    elif [[ $refused ]]; then ok "another program cannot approve in the window: it could not type there"
    else ok "another program cannot approve in the window"; fi
    echo "Press Cancel in the window. It also closes by itself after three minutes."
  fi
  wait "$waiting" 2>/dev/null || true
  waiting=
}
step "6 of 9. A passphrase as a second way. Your password, a new passphrase, then Touch ID."
how=$(ways)
if ! grep -q "use a passphrase" <<< "$how" || ! grep -q "a new Touch ID key" <<< "$how"; then
  # Setting one here would replace the user's own.
  skip "a passphrase, because you already have one or do not use Touch ID"
else
  echo "Make up a passphrase of 12 characters or more, only for this step. Do not use a real one."
  echo "If anything stops before it is removed again, remove it with:"
  echo "  '$program' service enroll --remove-passphrase"
  : > "$saved/passphrase"
  if "$program" service enroll --passphrase; then ok "passphrase set"; else bad "passphrase set"; fi
  if has_passphrase; then
    echo "Now a use. Do NOT touch the sensor. The prompt must have a button Use Passphrase…"
    echo "Choose it, and type the passphrase in the window. If there is no such button, choose Cancel."
    opened asked "opened after an approval"
    confirm "Did you approve with the passphrase, in a window that named $name?" "approved with the passphrase"
    another_program
    echo "Now the passphrase is removed. Your password, then Touch ID."
    until "$program" service enroll --remove-passphrase || ! has_passphrase; do
      if ! yes_no "That did not work. Try again?"; then break; fi
    done
  fi
  if ! grep -q "use a passphrase" <<< "$(ways)"; then stop "passphrase removed"; fi
  rm -f "${saved:?}/passphrase"
  ok "passphrase removed"
fi

step "7 of 9. Attacks by another program. This needs nothing from you, and takes a minute."
attack=(Integration/attack.sh)
if [[ -x $saved/old ]]; then attack+=(--old "$saved/old"); fi
if "${attack[@]}" 2>&1 | sed 's/^/        /'; then ok "every attack fails"; else bad "every attack fails"; fi

back_and_forward() {
  local both
  echo "$second" >> "$saved/names"
  if ! "$program" generate "$second"; then stop "save a credential with the new version"; fi
  if ! open_now "$second"; then stop "open it"; fi
  both="$fingerprint"$'\n'"$value"
  if ! go_back; then
    bad "went back"
    # Then nothing has changed, and the rest can go on.
    if is_new; then return; fi
    exit 1
  fi
  ok "went back"
  same_count $((before_count + 2)) " with v0.7.0"
  echo "One prompt for both made-up credentials. Approve Touch ID."
  if ! open_now "$name" "$second"; then stop "open them with v0.7.0"; fi
  check "both have the same value" test "$value" = "$both"
  echo "Now forward again."
  if ! install_new; then stop "forward again"; fi
  ok "forward again"
  same_count $((before_count + 2)) ""
  echo "One prompt for both again. Approve Touch ID."
  if ! open_now "$name" "$second"; then stop "open them with the new version"; fi
  check "both have the same value" test "$value" = "$both"
}
step "8 of 9. Going back to v0.7.0, and forward again."
if ! can_go_back; then skip "going back"
else
  warn_going_back
  echo "It needs your password two or three times and Touch ID four times."
  if yes_no "Go back and forward again?"; then back_and_forward; else skip "going back"; fi
fi

step "9 of 9. Remove what was made up. Approve Touch ID for each one."
if remove_left; then ok "nothing made up is left"; else stop "nothing made up is left"; fi
same_count "$before_count" ""
check "the same names as before" test "$(names)" = "$before_names"

echo
if [[ ${#failures[@]} = 0 ]]; then echo "Every check passed."
else
  printf 'FAILED  %s\n' "${failures[@]}"
  echo "If you changed credentials meanwhile, that explains other names or numbers. Otherwise, going back"
  echo "is the safe choice."
fi
if can_go_back; then
  warn_going_back
  answer=
  while [[ $answer != keep && $answer != back ]]; do
    read -r -p "Keep $new_version, or go back to v0.7.0? Type keep or back: " answer || exit 1
  done
  if [[ $answer = back ]]; then
    if ! go_back; then stop "went back"; fi
    ok "went back"
    same_count "$before_count" " with v0.7.0"
    check "the same names as before" test "$(names)" = "$before_names"
  fi
fi
if is_new; then
  echo "Restart open agent sessions, so they use the new version. Once $new_version is published, run"
  echo "./install.sh from the release."
fi
finished=1
