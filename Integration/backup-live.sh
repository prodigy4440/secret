#!/bin/bash
# Guided check of backup, update, recovery and attacks on your own Mac, with Touch ID. It adds two
# random fake credentials and removes the service at the end. Usage: backup-live.sh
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
file=
finish() {
  # It also holds your own credentials, so never leave it behind.
  if [[ $file ]]; then rm -f "$file"; fi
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
absent() { [[ ! -e $folder && ! -e $data && ! -e $launch ]] && ! dscl . -read /Users/_secret; }
step() { echo; echo "== $1"; }

one="live-check-$RANDOM$RANDOM/one"
two="live-check-$RANDOM$RANDOM/two"
echo "This installs the service, updates it, attacks it, and recovers two fake credentials from a"
echo "backup after everything else about them is gone. Then it removes everything again."
echo
echo "A backup always covers every credential, so this one also holds your own, encrypted with a"
echo "passphrase you choose now. It stays in a private temporary folder and is deleted at the end."
echo "Your own credentials are not changed. macOS may ask you to allow access to each of them."
echo
echo "It needs your administrator password six times and Touch ID seven times."
read -r -p "Type yes to continue: " answer
[[ $answer = yes ]] || exit 1
echo
echo "Building two versions"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
build() { # output, source folder
  (cd "$2" && swift build -c release -debug-info-format none >/dev/null)
  cp "$2/.build/release/secret" "$1"
  codesign --force --sign - --timestamp=none --options runtime "$1" 2>/dev/null
}
for name in first second; do mkdir "$work/$name.src"; cp -R Package.swift Sources Tests "$work/$name.src/"; done
basics="$work/second.src/Sources/VaultCore/Basics.swift"
sed -i '' 's/^package let version = .*/package let version = "99.0.0"/' "$basics"
grep -q '"99.0.0"' "$basics" || { echo "Could not make a second version"; exit 1; }
build "$work/first" "$work/first.src"
build "$work/second" "$work/second.src"
sum() { "$link" run --env V="$1" -- /bin/sh -c 'printf %s "$V" | /usr/bin/shasum -a 256'; }

step "1 of 7. Install. Type yes and your password, then approve Touch ID."
if "$work/first" service install; then ok "install"; else bad "install"; exit 1; fi

step "2 of 7. Two fake credentials. Approve Touch ID twice."
check "first credential" "$link" generate "$one"
check "second credential" "$link" generate "$two"
if "$link" protect "$two" https://service.example/me; then ok "broker-only rule"; else bad "broker-only rule"; fi
before=$(sum "$one") || before=

step "3 of 7. An update. Type yes and your password."
if "$work/second" service update --no-import; then ok "update"; else bad "update"; fi
check "new version answers" test "$("$link" service health)" = "99.0.0 2"

step "4 of 7. Back up. Choose a passphrase of 12 or more characters and type it twice."
echo "The Touch ID prompt must start with \"Export all\" and say \"(2 isolated)\". Approve it once."
echo "If macOS asks to use a credential, type your login password and press Allow."
file="$work/live.backup"
if "$link" backup "$file"; then ok "backup"; else bad "backup"; fi
check "only you can read it" test "$(stat -f %Lp "$file" 2>/dev/null)" = 600

step "5 of 7. Attacks. Type your password."
if Integration/attack.sh --live --old "$work/first"; then ok "every attack failed"; else bad "every attack failed"; fi

step "6 of 7. Recovery. Type: delete 2 isolated credentials   Then your password."
if [[ ! -s $file ]]; then echo "There is no backup, so nothing is deleted."; exit 1; fi
if "$link" service uninstall; then ok "uninstall"; else bad "uninstall"; exit 1; fi
check "service and its keys are gone" absent
echo
echo "Install again, as on a new Mac. Type yes and your password, then approve Touch ID."
if "$work/second" service install; then ok "install again"; else bad "install again"; exit 1; fi
echo
echo "Now the backup passphrase. This only lists what would be restored."
"$link" restore "$file" > "$work/preview" || bad "read the backup"
new=$(grep "^new " "$work/preview" | sort || true)
if [[ $new = "$(printf 'new     %s (isolated)\nnew     %s (isolated, broker only)' "$one" "$two" | sort)" ]]; then
  ok "only the two fake credentials are missing"
  echo "The passphrase again, then approve Touch ID. After that, approve one more use."
  if "$link" restore "$file" --apply >/dev/null; then ok "restore"; else bad "restore"; fi
  after=$(sum "$one") || after=
  if [[ $before && $before = "$after" ]]; then ok "same value"; else bad "same value"; fi
  check "same rule" grep -q "https://service.example/me" <<< "$("$link" info "$two")"
else bad "only the two fake credentials are missing. Nothing was restored"; fi

step "7 of 7. Uninstall. Type the sentence it shows, then your password."
if "$link" service uninstall; then ok "uninstall"; else bad "uninstall"; fi
check "nothing was left behind" absent
rm -f "$file"
check "the backup was deleted" test ! -e "$file"
echo
if [[ $failed = 0 ]]; then echo "PASSED"; else echo "FAILED"; exit 1; fi
