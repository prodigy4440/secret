#!/bin/bash
# Guided check of secret move on your own Mac, with the real Keychain and Touch ID. It uses two
# new random credentials, never yours, and removes the service at the end. Usage: move-live.sh
set -euo pipefail
cd "$(dirname "$0")/.."
folder="/Library/Application Support/Secret"
data=/private/var/db/local.secret
launch=/Library/LaunchDaemons/local.secret.service.plist
link="$HOME/.local/bin/secret"
if [[ $(id -u) = 0 ]]; then echo "Run this as yourself, without sudo."; exit 1; fi
if [[ ! -t 0 ]]; then echo "Run this in a terminal."; exit 1; fi
for path in "$folder" "$data" "$launch"; do
  # Never touch a service that is really in use.
  if [[ -e $path ]]; then echo "$path already exists. This check needs a Mac without the service."; exit 1; fi
done
if dscl . -read /Users/_secret >/dev/null 2>&1; then echo "An account named _secret already exists."; exit 1; fi
work=$(mktemp -d)
saved=
if [[ -e $link || -L $link ]]; then cp -P "$link" "$work/original"; saved=1; fi
failed=0
names=()
finish() {
  for name in ${names[@]+"${names[@]}"}; do
    if "$work/program" exists "$name" >/dev/null 2>&1; then
      echo "Left over from this check. Remove it with: secret delete $name --yes"
    fi
  done
  if [[ -e $folder || -e $data || -e $launch ]]; then
    echo
    echo "The service is still installed. Remove it with:"
    echo "  $link service uninstall"
    echo "Your original command is saved at $work/original"
    return
  fi
  if [[ $saved ]]; then rm -f "$link"; cp -P "$work/original" "$link"; else rm -f "$link"; fi
  rm -rf "$work"
}
trap finish EXIT
ok() { echo "ok      $1"; }
bad() { echo "FAILED  $1"; failed=1; }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
refuse() { local name=$1; shift; if "$@" >/dev/null 2>&1; then bad "$name"; else ok "$name"; fi; }
absent() { [[ ! -e $folder && ! -e $data && ! -e $launch ]] && ! dscl . -read /Users/_secret; }
step() { echo; echo "== $1"; }

one="live-check-$RANDOM$RANDOM/one"
two="live-check-$RANDOM$RANDOM/two"
echo "This installs the service, moves two new random credentials and removes everything again."
echo "It needs your administrator password twice and Touch ID eight times."
echo "Your own credentials are not read or changed."
echo
echo "Building"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
mkdir "$work/src"
cp -R Package.swift Sources Tests "$work/src/"
(cd "$work/src" && swift build -c release -debug-info-format none >/dev/null)
cp "$work/src/.build/release/secret" "$work/program"
codesign --force --sign - --timestamp=none --options runtime "$work/program" 2>/dev/null
# Shows whether the value stayed the same, without showing it.
sum() { "$link" run --env V="$1" -- /bin/sh -c 'printf %s "$V" | /usr/bin/shasum -a 256'; }
login_only() { "$link" info "$1" | grep -q "^Stored in the isolated service" && return 1; "$link" exists "$1"; }
isolated() { "$link" info "$1" | grep -q "^Stored in the isolated service"; }

step "1 of 6. Install. Type yes and your password, then approve Touch ID."
if "$work/program" service install; then ok "install"; else bad "install"; exit 1; fi

step "2 of 6. Two new login credentials. Approve Touch ID once."
names=("$one" "$two")
check "first credential" "$link" generate "$one" --login
check "second credential" "$link" generate "$two" --login
check "a note" "$link" edit "$one" --description "live check note"
if "$link" protect "$two" https://service.example/me; then ok "broker-only rule"; else bad "broker-only rule"; fi
before=$(sum "$one")

step "3 of 6. Move both to the service. Type yes, then approve Touch ID once."
if "$link" move "$one" "$two" --to service; then ok "move to the service"; else bad "move to the service"; fi
check "first is isolated" isolated "$one"
check "second is isolated" isolated "$two"
"$link" info "$one" | grep -q "live check note" && ok "note kept" || bad "note kept"
"$link" info "$two" | grep -q "https://service.example/me" && ok "rule kept" || bad "rule kept"

step "4 of 6. Use the first one. When Touch ID appears, press CANCEL. Then approve the next one."
if sum "$one" >/dev/null; then bad "cancelling releases nothing"; else ok "cancelling releases nothing"; fi
after=$(sum "$one") || after=
if [[ $before && $before = "$after" ]]; then ok "same value"; else bad "same value"; fi

step "5 of 6. Move both back. Approve Touch ID once. Then approve deleting each one."
if "$link" move "$one" "$two" --to login; then ok "move to login"; else bad "move to login"; fi
check "first is a login credential" login_only "$one"
check "second is a login credential" login_only "$two"
"$link" info "$two" | grep -q "https://service.example/me" && ok "rule kept" || bad "rule kept"
for name in "$one" "$two"; do
  if "$link" delete "$name" --yes; then ok "deleted"; else bad "deleted"; fi
done

step "6 of 6. Uninstall. Type uninstall and your password."
if "$link" service uninstall; then ok "uninstall"; else bad "uninstall"; fi
check "nothing was left behind" absent
echo
if [[ $failed = 0 ]]; then echo "PASSED"; else echo "FAILED"; exit 1; fi
