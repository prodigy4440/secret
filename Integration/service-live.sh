#!/bin/bash
# Guided check of the real service on your own Mac, with Touch ID. It uses no credentials, and
# removes the service at the end. Usage: service-live.sh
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
finish() {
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

echo "This installs the service, tests it and removes it again. It needs your administrator"
echo "password five times and Touch ID four times. Your credentials are not used."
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
LC_ALL=C sed 's/Nothing was removed/Nothing was rem0ved/g' "$work/first" > "$work/altered"
chmod +x "$work/altered"
codesign --force --sign - --timestamp=none --options runtime "$work/altered" 2>/dev/null
if cmp -s "$work/first" "$work/altered"; then echo "Could not make an altered copy"; exit 1; fi

step "1 of 6. Type yes and your password. When Touch ID appears, press CANCEL."
if "$work/first" service install; then bad "cancelling stops the install"; else ok "cancelling stops the install"; fi
check "nothing was left behind" absent

step "2 of 6. The same again, but approve Touch ID this time."
if "$work/first" service install; then ok "install"; else bad "install"; exit 1; fi
"$link" service status
check "command linked to the approved copy" test "$(readlink "$link")" = "$folder/bin/secret"
refuse "you cannot read the service's files" ls "$data"
refuse "you cannot change the approved copy" cp "$work/second" "$folder/bin/secret"
refuse "another build is refused" "$work/second" service health
refuse "an altered copy is refused" "$work/altered" service health

step "3 of 6. A new Touch ID key. Type your password, then approve Touch ID."
if "$link" service enroll; then ok "new Touch ID key"; else bad "new Touch ID key"; fi

step "4 of 6. An update. Type yes and your password. Touch ID is not needed."
if "$work/second" service update --no-import; then ok "update"; else bad "update"; fi
check "new version answers" test "$("$link" service health)" = "99.0.0 0"
refuse "old version is refused" "$work/first" service health

step "5 of 6. Approve Touch ID once more, to check that the key survived the update."
if "$link" service check; then ok "Touch ID after an update"; else bad "Touch ID after an update"; fi

step "6 of 6. Uninstall. Type uninstall and your password."
if "$link" service uninstall; then ok "uninstall"; else bad "uninstall"; fi
check "nothing was left behind" absent
echo
if [[ $failed = 0 ]]; then echo "PASSED"; else echo "FAILED"; exit 1; fi
