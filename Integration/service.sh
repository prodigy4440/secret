#!/bin/bash
# Installs, updates and removes the real service with a test build. Changes the whole Mac, so it
# only runs on CI's disposable ones. Usage: service.sh RELEASE_BINARY
set -euo pipefail
# A self-hosted runner could be somebody's own Mac.
if [[ ${CI:-} != true || ${RUNNER_ENVIRONMENT:-} != github-hosted ]]; then
  echo "This changes system folders and accounts. It only runs on GitHub's disposable Macs."
  exit 1
fi
cd "$(dirname "$0")/.."
release=$1
work=$(mktemp -d)
folder="/Library/Application Support/Secret"
data=/private/var/db/local.secret
launch=/Library/LaunchDaemons/local.secret.service.plist
kept="$folder 0.7.0/secret"
link="$HOME/.local/bin/secret"
plan=/private/tmp/secret-fixture-software-keys
failed=0
ok() { echo "ok      $1"; }
bad() { echo "FAILED  $1"; [[ -f $work/output ]] && sed 's/^/        /' "$work/output"; failed=1; }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
refuse() { local name=$1; shift; if "$@" >/dev/null 2>&1; then bad "$name"; else ok "$name"; fi; }
service() { # program, typed answer, command
  local program=$1 answer=$2
  shift 2
  printf '%s\n' "$answer" | "$program" service "$@" > "$work/output" 2>&1
}
quiet() { ! grep -qE "DS Error|Could not find service|Bad request" "$work/output"; }
says() { grep -qF "$1" "$work/output"; }
absent() {
  ! sudo test -e "$folder" && ! test -e "$(dirname "$kept")" && ! sudo test -e "$data" && ! test -e "$launch" &&
    ! dscl . -read /Users/_secret && ! dscl . -read /Groups/_secret &&
    ! sudo launchctl print system/local.secret.service
}
leftovers() { # update files that should be gone
  local path
  for path in "$folder/bin/secret" "$folder/approved.json" "$launch"; do
    for end in new old; do if sudo test -e "$path.$end"; then return 0; fi; done
  done
  return 1
}
answers() { [[ "$("$link" service health)" = "$1 "* ]]; }
content() { sudo find "$data/users" -type f -not -name history.log -exec shasum {} + | sort; }

echo "Building test versions"
# Together, because two fetches at the same time block each other.
git fetch -q --depth 1 origin refs/tags/v0.6.0:refs/tags/v0.6.0 refs/tags/v0.7.0:refs/tags/v0.7.0 \
  refs/tags/v0.8.0:refs/tags/v0.8.0
variant() { # name, file to change, sed expression
  mkdir -p "$work/$1.src"
  cp -R Sources Integration "$work/$1.src/"
  sed -i '' "$3" "$work/$1.src/Sources/$2"
  if diff -rq Sources "$work/$1.src/Sources" >/dev/null; then echo "No change for $1"; return 1; fi
  Integration/build.sh "$work/$1" "$work/$1.src"
}
jobs=()
Integration/build.sh "$work/secret" & jobs+=($!)
variant newer VaultCore/Basics.swift 's/^package let version = .*/package let version = "99.0.0"/' & jobs+=($!)
for job in "${jobs[@]}"; do wait "$job"; done
jobs=()
# Tells each user that nothing is stored, but not the administrator.
variant empty VaultCore/Service.swift 's/entries: try vault.count(uid: peer.uid))/entries: 0)/' & jobs+=($!)
# Starts, but never answers.
variant broken VaultMac/ServiceCommand.swift 's/^    host.start()$//' & jobs+=($!)
# Looks for its data in another place.
variant blind VaultCore/PlainVault.swift 's/"keys.json"/"keys2.json"/g' & jobs+=($!)
# Released versions, for the updates that people will really do.
released() { # name, tag, sed expression for its commands
  mkdir "$work/$1.src"
  # Not through a pipe, because tar can stop reading before git has written the end.
  git archive -o "$work/$1.tar" "$2"
  tar -xf "$work/$1.tar" -C "$work/$1.src"
  if [[ ${3:-} ]]; then
    local commands="$work/$1.src/Sources/secret/ServiceCommand.swift"
    cp "$commands" "$work/$1.commands"
    sed -i '' "$3" "$commands"
    if cmp -s "$commands" "$work/$1.commands"; then echo "No change for $1"; return 1; fi
  fi
  "$work/$1.src/Integration/build.sh" "$work/$1" "$work/$1.src"
}
released released v0.6.0 & jobs+=($!)
released previous v0.7.0 & jobs+=($!)
released earlier v0.8.0 & jobs+=($!)
# Works, but finds one credential too few.
released forgetful v0.7.0 's/^      print(version, entries)$/      print(version, entries - 1)/' & jobs+=($!)
# Claims to be approved, so only the service itself can refuse it.
# Lets in every program, treats every user as this one and trusts any program with its name.
weak() {
  variant weak VaultMac/Link.swift "s/uid: new.effectiveUserIdentifier,/uid: new.effectiveUserIdentifier == 0 ? 0 : $(id -u),/
    s/if let requirement { listener.*//
    s/if let requirement { connection.*//
    s/options: .privileged/options: []/" &&
    variant_check
}
variant_check() { # every change above was made
  local file="$work/weak.src/Sources/VaultMac/Link.swift"
  grep -q "== 0 ? 0" "$file" && grep -q "options: \[\]" "$file" && ! grep -q "if let requirement" "$file"
}
weak & jobs+=($!)
variant liar VaultMac/Install.swift 's/^    return SecCodeCheckValidity(code.*/    return true/' & jobs+=($!)
for job in "${jobs[@]}"; do wait "$job"; done
secret="$work/secret"
# Until the update from v0.7.0 below, the test versions keep its files.
touch "$plan-plain"

echo "Checking the release build"
refuse "release has no software keys" grep -qa secret-fixture-software-keys "$release"
check "control: the test build has them" grep -qa secret-fixture-software-keys "$secret"
if service "$release" yes install; then bad "release refuses this Mac"
elif says "System Integrity Protection is off" || says "Touch ID is not available"; then ok "release refuses this Mac"
else bad "release refuses this Mac"; fi
check "nothing was changed" absent

echo "Checking refused installs"
if service "$secret" no install; then bad "needs confirmation"; else ok "needs confirmation"; fi
check "nothing was changed" absent
for path in "/Library/Application Support" /Library/LaunchDaemons; do
  mode=$(stat -f %Lp "$path")
  sudo chmod o+w "$path"
  if ! service "$secret" yes install && says "Other programs could change"; then ok "unsafe $path"; else bad "unsafe $path"; fi
  sudo chmod "$mode" "$path"
  check "nothing was changed" absent
done
sudo dscl . -create /Users/_secret
if ! service "$secret" yes install && says "already has an account"; then ok "existing account without an ID"; else bad "existing account without an ID"; fi
sudo dscl . -create /Users/_secret UniqueID 380
if ! service "$secret" yes install && says "already has an account"; then ok "existing account"; else bad "existing account"; fi
check "existing account kept" dscl . -read /Users/_secret UniqueID
sudo dscl . -delete /Users/_secret
check "nothing else was changed" absent

echo "Checking that every stage is undone"
for stage in folder program record account data keys launchFile started healthy; do
  printf 'fail %s' $stage > "$plan-stage"
  if ! service "$secret" yes install && says "Stopped at $stage" && absent >/dev/null 2>&1; then ok "failed at $stage"
  else bad "failed at $stage"; fi
done
rm -f "$plan-stage"
touch "$plan-cancel"
if ! service "$secret" yes install && says "not installed" && absent >/dev/null 2>&1; then ok "cancelled Touch ID"; else bad "cancelled Touch ID"; fi
rm "$plan-cancel"
refuse "command not linked after a failed install" test -L "$link"
printf 'wait started' > "$plan-stage"
(printf 'yes\n'; sleep 30) | "$secret" service install > "$work/output" 2>&1 &
half=$!
for _ in $(seq 100); do [[ -e $launch ]] && break; sleep 0.2; done
check "control: install was under way" test -e "$launch"
kill -9 "$half"
rm "$plan-stage"
for _ in $(seq 60); do absent >/dev/null 2>&1 && break; sleep 0.5; done
check "undone when the user's half dies" absent
for stage in program account keys started; do
  printf 'kill %s' $stage > "$plan-stage"
  service "$secret" yes install || true
  rm "$plan-stage"
  refuse "control: a crash at $stage leaves files" absent
  if ! service "$secret" yes install; then ok "no install over a crashed one"; else bad "no install over a crashed one"; fi
  service "$secret" uninstall uninstall || true
  check "uninstall cleans up after it" absent
done
rm -f "$link"

echo "Checking an install"
if service "$secret" yes install; then ok "install"; else bad "install"; fi
check "install shows no confusing messages" quiet
facts() { sudo stat -f '%Su %Sg %Lp' "$1"; }
expect() { local got; got=$(facts "$1"); if [[ $got = "$2" ]]; then ok "$1"; else bad "$1: $got"; fi; }
expect "$folder" "root wheel 755"
expect "$folder/bin" "root wheel 755"
expect "$folder/bin/secret" "root wheel 755"
expect "$folder/approved.json" "root wheel 644"
expect "$launch" "root wheel 644"
expect "$data" "_secret _secret 700"
expect "$data/users/$(id -u)/entries" "_secret _secret 700"
expect "$data/users/$(id -u)/keys.json" "_secret _secret 600"
check "no other files" test "$(sudo find "$folder" "$data" | wc -l | tr -d ' ')" = 10
check "command linked" test "$(readlink "$link")" = "$folder/bin/secret"
check "health" "$link" service health
if service "$link" '' status && says "Service is working" && says "Isolated credentials 0"; then ok "status"; else bad "status"; fi
pid=$(sudo launchctl print system/local.secret.service | sed -n 's/^[[:space:]]*pid = //p' | head -1)
check "runs as its own account" test "$(ps -o user= -p "$pid" | tr -d ' ')" = _secret
refuse "user cannot list the data" ls "$data"
refuse "user cannot change the program" cp "$secret" "$folder/bin/secret"
refuse "user cannot stop the service" kill "$pid"
if service "$secret" yes install; then bad "second install refused"; else ok "second install refused"; fi
refuse "admin steps need sudo" "$secret" service admin-install
refuse "service only starts from macOS" "$secret" service run

if service "$link" '' check; then ok "approval through the service"; else bad "approval through the service"; fi

echo "Checking other programs"
if ! service "$work/newer" '' status && says "Run secret service update"; then ok "other version told to update"; else bad "other version told to update"; fi
if ! service "$work/liar" '' health && says "did not answer"; then ok "service refuses another program"; else bad "service refuses another program"; fi

echo "Checking updates"
sudo -u _secret sh -c "umask 077; echo saved > '$data/users/$(id -u)/entries/test.json'"
before=$(content)
program=$(shasum < "$folder/bin/secret")
current=$("$secret" version | cut -d' ' -f2)
if ! service "$work/broken" yes update && says "is running again"; then ok "broken update refused"; else bad "broken update refused"; fi
check "old program restored" test "$(shasum < "$folder/bin/secret")" = "$program"
check "old version answers" answers "$current"
if ! service "$work/blind" yes update && says "cannot read all isolated credentials"; then ok "update that cannot read the data refused"; else bad "update that cannot read the data refused"; fi
check "old version answers" answers "$current"
if ! service "$work/empty" yes update && says "Some of your isolated credentials are missing" && says "is running again"; then ok "update that hides credentials from their owner refused"; else bad "update that hides credentials from their owner refused"; fi
check "old version answers" answers "$current"
for stage in folder program started healthy; do
  printf 'fail %s' $stage > "$plan-stage"
  if ! service "$work/newer" yes update && says "Stopped at $stage" && says "is running again"; then ok "update that failed at $stage undone"
  else bad "update that failed at $stage undone"; fi
  rm "$plan-stage"
  check "old program restored" test "$(shasum < "$folder/bin/secret")" = "$program"
  check "old version answers" answers "$current"
done
printf 'wait healthy' > "$plan-stage"
(printf 'yes\n'; sleep 30) | "$work/newer" service update > "$work/output" 2>&1 &
half=$!
# The new version was just put in place, and was not checked yet.
for _ in $(seq 100); do sudo cmp -s "$folder/bin/secret" "$work/newer" && break; sleep 0.2; done
check "control: update was under way" sudo cmp "$folder/bin/secret" "$work/newer"
kill -9 "$half"
rm "$plan-stage"
for _ in $(seq 120); do ! leftovers && answers "$current" 2>/dev/null && break; sleep 0.5; done
check "old version returns when the user's half dies" answers "$current"
check "old program restored" test "$(shasum < "$folder/bin/secret")" = "$program"
refuse "no files left behind" leftovers
# Time to stop the user's half before it is asked.
printf 'wait healthy' > "$plan-stage"
(printf 'yes\n'; sleep 60) | "$work/newer" service update > "$work/output" 2>&1 &
half=$!
for _ in $(seq 100); do sudo cmp -s "$folder/bin/secret" "$work/newer" && break; sleep 0.2; done
# It can no longer answer, so the administrator's half ends up waiting for it.
kill -STOP "$half"
rm "$plan-stage"
sleep 7
for _ in $(seq 60); do answers 99.0.0 2>/dev/null && break; sleep 0.5; done
sleep 3
check "control: the new version waits to be kept" answers 99.0.0
check "control: the old version is still there" leftovers
if service "$link" '' status && says "An update is not finished"; then ok "status tells about it"; else bad "status tells about it"; fi
kill -9 "$half"
for _ in $(seq 120); do ! leftovers && answers "$current" 2>/dev/null && break; sleep 0.5; done
check "old version returns when the user's half dies at the end" answers "$current"
refuse "no files left behind" leftovers
printf 'kill healthy' > "$plan-stage"
service "$work/empty" yes update || true
rm "$plan-stage"
check "control: a version that hides credentials was left by a crash" sudo cmp "$folder/bin/secret" "$work/empty"
if ! service "$work/empty" yes update && says "Some of your isolated credentials are missing"; then ok "it is compared with the old version, not with itself"; else bad "it is compared with the old version, not with itself"; fi
check "old program restored" test "$(shasum < "$folder/bin/secret")" = "$program"
check "old version answers" answers "$current"
sudo mv "$data/users/$(id -u)/entries" "$data/users/$(id -u)/entries.away"
if service "$work/newer" yes update && says "could not be compared"; then ok "update when the old version cannot answer this user"; else bad "update when the old version cannot answer this user"; fi
sudo mv "$data/users/$(id -u)/entries.away" "$data/users/$(id -u)/entries"
if service "$secret" yes update; then ok "back to this version"; else bad "back to this version"; fi
check "data unchanged" test "$(content)" = "$before"
for stage in folder program healthy; do
  printf 'kill %s' $stage > "$plan-stage"
  service "$work/newer" yes update || true
  rm "$plan-stage"
  # Before that, the crash also stops the service.
  if [[ $stage = healthy ]]; then check "control: a crash at $stage leaves the new version" answers 99.0.0
  else refuse "control: a crash at $stage stops the service" "$link" service health; fi
  if service "$secret" yes update; then ok "repaired after a crash at $stage"; else bad "repaired after a crash at $stage"; fi
  check "old version answers" answers "$current"
  check "data unchanged" test "$(content)" = "$before"
done
refuse "no files left behind" leftovers
check "data unchanged" test "$(content)" = "$before"
refuse "no files left behind" leftovers
if service "$work/newer" no update; then bad "update needs confirmation"; else ok "update needs confirmation"; fi
if service "$work/newer" yes update; then ok "update"; else bad "update"; fi
check "new version answers" answers 99.0.0
check "data unchanged" test "$(content)" = "$before"
refuse "old version no longer accepted" "$secret" service health
if ! service "$work/liar" '' health && says "did not answer"; then ok "service refuses another program"; else bad "service refuses another program"; fi
refuse "no files left behind" leftovers

echo "Checking a new Touch ID key"
key() { sudo plutil -extract "$1" raw -o - "$data/users/$(id -u)/keys.json"; }
signing=$(key signing); unlocking=$(key unlocking)
if service "$link" '' enroll; then ok "enroll"; else bad "enroll"; fi
refuse "signing key replaced" test "$(key signing)" = "$signing"
check "unlocking key kept" test "$(key unlocking)" = "$unlocking"

echo "Checking credentials in the installed service"
mkdir -p "$work/commands"
isolated() (cd "$work/commands" && FIXTURE_STORE="$work/commands/store.json" "$link" "$@")
echo '{}' > "$work/commands/store.json"
check "new credential" isolated generate moving/one
check "not in the login store" test "$(cat "$work/commands/store.json")" = "{}"
check "listed" isolated exists moving/one
check "given to a program" isolated run --env V=moving/one -- /bin/sh -c 'test ${#V} = 32'
check "move to login" isolated move moving/one --to login
check "in the login store" grep -q "one" "$work/commands/store.json"
move_in() { echo yes | isolated move moving/one --to service; }
check "move to service" move_in
check "gone from the login store" test "$(cat "$work/commands/store.json")" = "{}"
check "still opens" isolated run --env V=moving/one -- /bin/sh -c 'test ${#V} = 32'
check "delete" isolated delete moving/one --yes
refuse "deleted" isolated exists moving/one
code_checks() (cd "$work/commands" && FIXTURE_STORE="$work/commands/store.json" python3 "$OLDPWD/Integration/otp.py" "$link")
# A backup refuses while any entry is damaged, so set the fake one aside.
entry="$data/users/$(id -u)/entries/test.json"
sudo mv "$entry" "$data/users/$(id -u)/test.saved"
if code_checks; then ok "logins and codes"; else bad "logins and codes"; fi

echo "Checking the guided live check, from v0.6.0 and back"
saved="$HOME/.local/state/secret/live-check"
live() { FIXTURE_STORE="$work/commands/store.json" python3 Integration/login_live.py "$1" "$2" > "$work/output" 2>&1; }
if service "$work/released" yes update; then ok "v0.6.0 runs"; else bad "v0.6.0 runs"; fi
check "an entry saved by v0.6.0" isolated generate moving/kept
value() { isolated run --env V=moving/kept -- /bin/sh -c 'printf %s "$V" | shasum -a 256'; }
kept_value=$(value)
if live "$work/broken" broken; then ok "live check with a broken version"; else bad "live check with a broken version"; fi
check "v0.6.0 still answers" answers 0.6.0
refuse "nothing saved is left" test -e "$saved"
printf 'wait program' > "$plan-stage"
if live "$secret" interrupt; then ok "live check stopped during the update"; else bad "live check stopped during the update"; fi
rm "$plan-stage"
check "the program to go back to was kept" cmp "$saved/old" "$work/released"
for _ in $(seq 120); do ! leftovers && answers 0.6.0 2>/dev/null && break; sleep 0.5; done
check "the old version returned by itself" answers 0.6.0
refuse "no files left behind" leftovers
if live "$secret" leave; then ok "live check stopped after adding the login"; else bad "live check stopped after adding the login"; fi
# The next run removes what that one left, and still offers to go back to v0.6.0.
for choice in back keep; do
  if live "$secret" $choice; then
    ok "live check, then $choice"
  else bad "live check, then $choice"; fi
  if [[ $choice = back ]]; then expected=0.6.0; else expected=$current; fi
  check "then version $expected answers" answers "$expected"
  check "the entry is unchanged" test "$(value)" = "$kept_value"
  refuse "nothing saved is left" test -e "$saved"
  # The second time with agent access that must survive.
  if [[ $choice = back ]]; then check "agent access" isolated access allow codex moving/kept; fi
done
check "agent access kept" grep -q moving/kept <<< "$(isolated access list)"

echo "Checking the update from v0.7.0"
# Both can have the same version number, so compare the installed program itself.
if service "$work/previous" yes update; then ok "v0.7.0 runs"; else bad "v0.7.0 runs"; fi
check "it is v0.7.0" sudo cmp "$folder/bin/secret" "$work/previous"
check "an entry saved by v0.7.0" isolated generate moving/previous
sudo mv "$data/users/$(id -u)/test.saved" "$entry"
rm "$plan-plain"
mine="$data/users/$(id -u)"
old_files() { sudo find "$mine/entries" "$mine/grants" "$mine/keys.json" -type f -exec shasum {} + | sort; }
old=$(old_files)
for stage in started healthy; do
  printf 'fail %s' $stage > "$plan-stage"
  if ! service "$secret" yes update && says "is running again"; then ok "conversion undone at $stage"; else bad "conversion undone at $stage"; fi
  rm "$plan-stage"
  check "v0.7.0 returned" sudo cmp "$folder/bin/secret" "$work/previous"
  refuse "no new vault is left" sudo test -e "$mine/vault.new"
  refuse "nor a real one" sudo test -e "$mine/vault"
  check "its files are unchanged" test "$(old_files)" = "$old"
done
printf 'kill healthy' > "$plan-stage"
service "$secret" yes update || true
rm "$plan-stage"
refuse "no copy of v0.7.0 before the update is finished" test -e "$kept"
check "after a crash, the new version answers" isolated exists moving/previous
if ! isolated generate moving/lost > "$work/output" 2>&1 && says "is not finished"; then ok "but nothing changes"; else bad "but nothing changes"; fi
check "and the old files are unchanged" test "$(old_files)" = "$old"
if service "$secret" yes update; then ok "update from v0.7.0"; else bad "update from v0.7.0"; fi
check "it is this version" sudo cmp "$folder/bin/secret" "$secret"
check "v0.7.0 is kept to go back" cmp "$kept" "$work/previous"
check "only root can change it" test "$(stat -f '%Su %Lp' "$kept" "$(dirname "$kept")" | sort -u)" = "root 755"
check "the vault is encrypted" isolated exists moving/previous
check "it replaced the older files" sudo test -d "$mine/vault"
refuse "names are not readable" sudo grep -rq moving/ "$mine/vault"
check "the older entry is unchanged" test "$(value)" = "$kept_value"
check "the entry from v0.7.0 opens" isolated run --env V=moving/previous -- /bin/sh -c 'test ${#V} = 32'
check "agent access is unchanged" grep -q moving/kept <<< "$(isolated access list)"

echo "Checking the way back to v0.7.0"
# By hand first, as after an update that could not keep a copy.
sudo rm -rf "$(dirname "$kept")"
check "a new credential" isolated generate moving/new
new=$(isolated run --env V=moving/new -- /bin/sh -c 'printf %s "$V" | shasum -a 256')
check "its value can be read" test "${#new}" -gt 60
check "and deleted" isolated delete moving/previous --yes
if ! service "$work/previous" yes update && says "is running again"; then ok "v0.7.0 refused without preparation"; else bad "v0.7.0 refused without preparation"; fi
check "the new credential is still there" isolated exists moving/new
check "a decoy" isolated decoy add moving/decoy
if ! service "$link" no downgrade && ! says "  moving/decoy"; then ok "decoys are not named unasked"; else bad "decoys are not named unasked"; fi
if service "$link" yes downgrade && says "  moving/decoy"; then ok "decoys are named"; else bad "decoys are named"; fi
check "going back can be cancelled" "$link" service downgrade --cancel
check "delete the decoy" isolated delete moving/decoy --yes
if ! service "$link" no downgrade; then ok "downgrade needs confirmation"; else bad "downgrade needs confirmation"; fi
if service "$link" yes downgrade && says "Your credentials are ready for v0.7.0"; then ok "downgrade prepared"; else bad "downgrade prepared"; fi
refuse "nothing changes now" isolated generate moving/lost
if printf '' | "$link" service downgrade --cancel > "$work/output" 2>&1; then ok "cancelled"; else bad "cancelled"; fi
check "changes work again" isolated generate moving/later
if service "$link" yes downgrade; then ok "prepared again"; else bad "prepared again"; fi
if service "$work/previous" yes update; then ok "back to v0.7.0"; else bad "back to v0.7.0"; fi
check "it is v0.7.0" sudo cmp "$folder/bin/secret" "$work/previous"
check "the older entry is unchanged" test "$(value)" = "$kept_value"
check "the new one came along" test "$(isolated run --env V=moving/new -- /bin/sh -c 'printf %s "$V" | shasum -a 256')" = "$new"
if isolated access list > "$work/output" 2>&1; then ok "v0.7.0 can list access"; else bad "v0.7.0 can list access"; fi
refuse "agent access ended" grep -q moving/kept "$work/output"
check "v0.7.0 deletes one" isolated delete moving/later --yes
check "and adds one" isolated generate moving/seven
# As from a release. The link to the approved program must stay one.
mkdir -p "$work/new release/skills/secret" "$work/new release/extension"
cp "$secret" "$work/new release/secret"
cp install-binary.sh "$work/new release/install.sh"
cp skills/secret/SKILL.md "$work/new release/skills/secret/"
cp extension/manifest.json extension/background.js "$work/new release/extension/"
if printf 'yes\n' | "$work/new release/install.sh" > "$work/output" 2>&1 && says "moving/later"; then
  ok "install.sh updates the service, naming what v0.7.0 no longer had"
else bad "install.sh updates the service, naming what v0.7.0 no longer had"; fi
check "it is this version again" sudo cmp "$folder/bin/secret" "$secret"
check "the command is still a link" test "$(readlink "$link")" = "$folder/bin/secret"
if printf '' | "$work/new release/install.sh" > "$work/output" 2>&1 && says "already approved"; then ok "install.sh again changes nothing"; else bad "install.sh again changes nothing"; fi
check "the one that v0.7.0 added" isolated exists moving/seven
refuse "the one that it deleted" isolated exists moving/later
check "the older entry is unchanged" test "$(value)" = "$kept_value"
if service "$link" '' enroll --touch-id; then ok "a new Touch ID key for the vault"; else bad "a new Touch ID key for the vault"; fi
check "it opens the older entry" test "$(value)" = "$kept_value"

echo "Checking the way back to v0.7.0 with one command"
check "v0.7.0 was kept again" cmp "$kept" "$work/previous"
sudo chmod 777 "$(dirname "$kept")"
if ! service "$link" no downgrade && says "This prepares"; then ok "a copy that others can change is not used"; else bad "a copy that others can change is not used"; fi
sudo chmod 755 "$(dirname "$kept")"
if ! service "$link" no downgrade && says "This goes back to v0.7.0"; then ok "going back needs confirmation"; else bad "going back needs confirmation"; fi
check "nothing was prepared" isolated generate moving/last
# v0.7.0 stops before it has replaced anything, and then after it has run.
printf 'fail folder' > "$plan-stage"
if ! service "$link" yes downgrade && says "add --cancel"; then ok "a failure before the change is reported"; else bad "a failure before the change is reported"; fi
rm "$plan-stage"
if ! service "$link" no downgrade && says "ready for it already" && says "all agent access ends"; then ok "the details are shown again"; else bad "the details are shown again"; fi
check "it can be cancelled" "$link" service downgrade --cancel
# v0.7.0 runs, and then misses a credential.
sudo mv "$kept" "$work/kept.good"
sudo cp "$work/forgetful" "$kept"
if ! service "$link" yes downgrade && says "This version is running again"; then ok "a failure after v0.7.0 has run is reported"; else bad "a failure after v0.7.0 has run is reported"; fi
sudo mv "$work/kept.good" "$kept"
check "this version still runs" sudo cmp "$folder/bin/secret" "$secret"
refuse "no files left behind" leftovers
check "changes work again" isolated delete moving/last --yes
check "v0.7.0 is still kept" cmp "$kept" "$work/previous"
if service "$link" yes downgrade && says "v0.7.0 is running"; then ok "back with one command"; else bad "back with one command"; fi
check "it is v0.7.0" sudo cmp "$folder/bin/secret" "$work/previous"
check "the older entry is unchanged" test "$(value)" = "$kept_value"
refuse "nothing is left that v0.7.0 does not know" test -e "$(dirname "$kept")"

echo "Checking the guided live check of the vault, from v0.7.0"
# The first run is stopped while its passphrase is set. The second one removes what is left of it.
for run in passphrase keep; do
  if python3 Integration/vault_live.py "$secret" $run > "$work/output" 2>&1; then ok "live check: $run"; else bad "live check: $run"; fi
done
check "the new version stays" sudo cmp "$folder/bin/secret" "$secret"
check "the older entry is unchanged" test "$(value)" = "$kept_value"

echo "Checking the update from v0.8.0, and back"
lists() { isolated list && isolated info moving/earlier && isolated access list; }
if service "$work/earlier" yes update; then ok "back to v0.8.0"; else bad "back to v0.8.0"; fi
check "it is v0.8.0" sudo cmp "$folder/bin/secret" "$work/earlier"
check "the older entry is unchanged" test "$(value)" = "$kept_value"
check "an entry saved by v0.8.0" isolated generate moving/earlier
check "with a date that has passed" isolated edit moving/earlier --expires 2020-02-29
check "and agent access" isolated access allow codex moving/earlier
before=$(lists)
if service "$secret" yes update; then ok "update from v0.8.0"; else bad "update from v0.8.0"; fi
check "it is this version" sudo cmp "$folder/bin/secret" "$secret"
check "nothing it lists has changed" test "$(lists)" = "$before"
if isolated review > "$work/output" 2>&1 && says "moving/earlier" && says "2020-02-29"; then ok "the review shows the date"; else bad "the review shows the date"; fi
clean=$(TOKEN=made-up isolated run --clean-env --env V=moving/earlier -- /usr/bin/env)
if grep -q '^V=.\{32\}$' <<< "$clean" && ! grep -qE '^(TOKEN|FIXTURE_STORE)=' <<< "$clean"; then ok "a clean run"; else bad "a clean run"; fi
if service "$work/earlier" yes update; then ok "back again"; else bad "back again"; fi
check "v0.8.0 opens it" isolated run --env V=moving/earlier -- /bin/sh -c 'test ${#V} = 32'
check "its date is still there" grep -q "2020-02-29" <<< "$(isolated info moving/earlier)"
if service "$secret" yes update; then ok "and forward"; else bad "and forward"; fi
check "delete" isolated delete moving/earlier --yes
check "v0.7.0 is still kept" cmp "$kept" "$work/previous"

echo "Checking a passphrase"
pass() { printf '%s' "$1" > "$plan-passphrase"; }
restart() { sudo launchctl kickstart -k system/local.secret.service; sleep 1; }
one="made-up passphrase one"; two="made-up passphrase two"
pass "too short"
if ! service "$link" '' enroll --passphrase && says "12 characters"; then ok "a short one is refused"; else bad "a short one is refused"; fi
if ! service "$link" '' enroll --remove-touch-id && says "There is no passphrase"; then ok "the only way stays"; else bad "the only way stays"; fi
pass "$one"
if service "$link" '' enroll --passphrase; then ok "a passphrase as a second way"; else bad "a passphrase as a second way"; fi
check "it approves" test "$(value)" = "$kept_value"
rm "$plan-passphrase"
check "Touch ID still approves" test "$(value)" = "$kept_value"
pass "$one"
if service "$link" '' enroll --remove-touch-id; then ok "only the passphrase"; else bad "only the passphrase"; fi
check "it still approves" test "$(value)" = "$kept_value"
rm "$plan-passphrase"
refuse "nothing else does" value
if ! service "$link" yes downgrade && says "needs Touch ID"; then ok "no way back to v0.7.0 without Touch ID"; else bad "no way back to v0.7.0 without Touch ID"; fi
pass "$two"
# Three refusals within a minute would pause every prompt.
restart
wrong() { isolated run --env V=moving/kept -- /bin/sh -c true > "$work/output" 2>&1; }
refuse "a wrong one" wrong
refuse "another" wrong
refuse "a third" wrong
check "then the user has to wait" says "Too many wrong passphrases. Try again in 1 minute"
restart
pass "$one"
refuse "a restart does not end the wait" wrong
check "it says so" says "Too many wrong passphrases. Try again in 1 minute"
sleep 62
check "after the wait, the right one works" test "$(value)" = "$kept_value"
pass "$two"
if service "$link" '' enroll --passphrase; then ok "another passphrase"; else bad "another passphrase"; fi
check "it approves" test "$(value)" = "$kept_value"
pass "$one"
refuse "the old one does not" wrong
rm "$plan-passphrase"
if service "$link" '' enroll --touch-id; then ok "Touch ID again"; else bad "Touch ID again"; fi
if service "$link" '' enroll --remove-passphrase; then ok "without the passphrase"; else bad "without the passphrase"; fi
check "Touch ID approves" test "$(value)" = "$kept_value"
found() { sudo grep -rlF -e "$1" "$data" > "$work/output"; }
check "control: the search finds what is there" found '"type":"settings"'
refuse "no passphrase in any file" found "$one"
refuse "nor the other one" found "$two"
refuse "or in the history" grep -qF "made-up passphrase" <(isolated history)
echo "Checking modes and notices"
# The refusals above and below would pause every prompt together.
restart
check "a new credential" isolated generate moving/open
if (echo open | isolated edit moving/open --mode open) > "$work/output" 2>&1; then ok "opened to every program"; else bad "opened to every program"; fi
touch "$plan-cancel"
check "used without an approval" isolated run --env V=moving/open -- /bin/sh -c 'test ${#V} = 32'
refuse "others still ask" isolated run --env V=moving/kept -- /bin/sh -c true
refuse "clearing notices asks" isolated notices --clear
rm "$plan-cancel"
if isolated notices > "$work/output" 2>&1 && says "moving/open: 1 use without approval"; then ok "the user is told"; else bad "the user is told"; fi
check "notices can be cleared" isolated notices --clear
if isolated history > "$work/output" 2>&1 && says "run/sh open moving/open success"; then ok "the history says so"; else bad "the history says so"; fi
if isolated info moving/open > "$work/output" 2>&1 && says "Mode open"; then ok "info shows the mode"; else bad "info shows the mode"; fi
check "delete" isolated delete moving/open --yes

echo "Checking sessions"
if python3 Integration/sessions.py "$link" "$work/commands/store.json" "$plan" > "$work/output" 2>&1; then ok "sessions"; else bad "sessions"; fi

check "the old files can be deleted" "$link" vault forget-old
refuse "they are gone" sudo test -e "$mine/entries"
check "the older entry is unchanged" test "$(value)" = "$kept_value"
for name in kept new seven; do check "delete" isolated delete moving/$name --yes; done
if service "$work/newer" yes update; then ok "normal service installed again"; else bad "normal service installed again"; fi
# Nobody can tell what this one was. The agent checks delete it.
junk="$mine/vault/records/00000000000000000000000000000000"
sudo -u _secret sh -c "umask 077; echo junk > '$junk'"

echo "Checking agents with the installed service"
mkdir -p "$work/agents-run"
if (cd "$work/agents-run" && PATH="$(dirname "$link"):$PATH" python3 "$OLDPWD/Integration/agents.py" installed); then
  ok "agent checks"
else bad "agent checks"; fi

echo "Checking the attack script"
other=attackcheck
sudo dscl . -create /Users/$other
sudo dscl . -create /Users/$other UniqueID 610
sudo dscl . -create /Users/$other PrimaryGroupID 20
sudo dscl . -create /Users/$other NFSHomeDirectory /private/tmp/$other
sudo mkdir -p /private/tmp/$other
sudo chown 610 /private/tmp/$other
check "new credential" isolated generate attack/one
attack() { FIXTURE_STORE="$work/commands/store.json" Integration/attack.sh --old "$secret" --second-user $other attack/one; }
if attack > "$work/output" 2>&1; then cat "$work/output"; ok "every attack fails"; else bad "every attack fails"; fi
if service "$work/weak" yes update; then ok "control: weakened service installed"; else bad "control: weakened service installed"; fi
noticed() { # what was weakened, then the attacks that must succeed
  if attack > "$work/output" 2>&1; then bad "$1 noticed"; else ok "$1 noticed"; fi
  shift
  sed 's/^/        /' "$work/output"
  for line in "$@"; do check "notices: $line" grep -qxF "FAILED  $line" "$work/output"; done
}
noticed "weakened service" "an unapproved program" "see how many credentials you have" "cannot find your credential"
if grep -q "allowed the pretend service" "$work/output"; then
  check "notices: pretend service" grep -qxF "FAILED  secret talks to the pretend service" "$work/output"
fi
# Separate, because the service refuses to use files that others can read.
sudo chmod 755 "$data" "$data/users" "$data/users/$(id -u)"
sudo chmod 755 "$mine/vault"
sudo chmod 644 "$mine/vault/key"
sudo chmod 777 "$folder"
noticed "open files" "list the credentials" "read the encrypted vault" "change $folder/approved.json"
refuse "service refuses open files" isolated exists attack/one
sudo chmod 755 "$folder"
sudo chmod 700 "$data" "$data/users" "$data/users/$(id -u)"
sudo chmod 700 "$mine/vault"
sudo chmod 600 "$mine/vault/key"
if service "$work/newer" yes update; then ok "normal service installed again"; else bad "normal service installed again"; fi
if attack > "$work/output" 2>&1; then ok "every attack fails again"; else bad "every attack fails again"; fi
# attack/one stays, so that uninstalling has something to lose.
sudo dscl . -delete /Users/$other
sudo rm -rf /private/tmp/$other

echo "Checking uninstall"
if ! service "$link" uninstall uninstall && says "1 isolated credential will be permanently lost"; then ok "refused while credentials remain"; else bad "refused while credentials remain"; fi
check "service still works" "$link" service health
if service "$link" "delete 1 isolated credential" uninstall; then ok "uninstall"; else bad "uninstall"; fi
check "uninstall shows no confusing messages" quiet
check "nothing left" absent
refuse "command is a normal file again" test -L "$link"
check "command still works" "$link" version

echo "Checking setup without Touch ID"
rm -f "$link"
touch "$plan-no-touch-id"
if ! service "$secret" yes install && says "Nothing was typed" && absent >/dev/null 2>&1; then ok "undone without a passphrase"; else bad "undone without a passphrase"; fi
pass "$one"
if service "$secret" yes install; then ok "install"; else bad "install"; fi
check "new credential" isolated generate setup/one
check "the passphrase approves" isolated run --env V=setup/one -- /bin/sh -c 'test ${#V} = 32'
pass "$two"
refuse "another one does not" isolated run --env V=setup/one -- /bin/sh -c true
pass "$one"
check "delete" isolated delete setup/one --yes
if service "$link" uninstall uninstall; then ok "uninstall"; else bad "uninstall"; fi
check "nothing left" absent
rm -f "$plan-no-touch-id" "$plan-passphrase" "$link"

echo "Checking a Mac without a security chip"
touch "$plan-no-chip"
if ! service "$secret" yes install && says "Nothing was typed" && absent >/dev/null 2>&1; then ok "undone without a passphrase"; else bad "undone without a passphrase"; fi
pass "$one"
if service "$secret" yes install && says "only a backup helps"; then ok "install"; else bad "install"; fi
check "new credential" isolated generate setup/one
check "the passphrase approves" isolated run --env V=setup/one -- /bin/sh -c 'test ${#V} = 32'
restart
pass "$two"
refuse "another one does not open the vault" isolated exists setup/one
pass "$one"
check "the right one opens it" isolated exists setup/one
check "lock" isolated lock
rm -f "$plan-passphrase"
refuse "locked again" isolated exists setup/one
pass "$one"
check "open it again" isolated exists setup/one
pass "$two"
if service "$link" '' enroll --passphrase; then ok "another passphrase"; else bad "another passphrase"; fi
restart
check "the new one opens it" isolated run --env V=setup/one -- /bin/sh -c 'test ${#V} = 32'
restart
pass "$one"
refuse "the old one does not" isolated exists setup/one
pass "$two"
check "delete" isolated delete setup/one --yes
if service "$link" uninstall uninstall; then ok "uninstall"; else bad "uninstall"; fi
check "nothing left" absent
rm -f "$plan-no-chip" "$plan-passphrase" "$link"

echo "Checking setup with the encrypted vault"
mkdir "$work/setup"
echo '{"moving/in":{"value":"made-up","description":"","rule":""}}' > "$work/setup/store.json"
setup() ( # typed answers
  cd "$work/setup"
  printf '%b' "$1" | FIXTURE_STORE="$work/setup/store.json" "$secret" service install > "$work/output" 2>&1
)
after_setup() (cd "$work/setup" && FIXTURE_STORE="$work/setup/store.json" "$link" "$@")
if ! setup 'yes\n9\n' && says "How do you want to approve?"; then ok "needs a way to approve"; else bad "needs a way to approve"; fi
check "nothing was changed" absent
pass "too short"
if ! setup 'yes\n2\n' && says "not installed"; then ok "a short passphrase is refused"; else bad "a short passphrase is refused"; fi
check "nothing is left" absent
pass "$one"
# Only a passphrase, sessions as the default, then the import with a backup that exists.
if setup 'yes\n2\n1\nyes\nyes\n\n' && says "Moved 1 credential into the vault"; then ok "setup with a passphrase"; else bad "setup with a passphrase"; fi
check "gone from the login store" test "$(cat "$work/setup/store.json")" = "{}"
check "it opens" after_setup run --env V=moving/in -- /bin/sh -c 'test "$V" = made-up'
if after_setup info moving/in > "$work/output" 2>&1 && says "Mode session, 15 minutes"; then ok "it has the default"; else bad "it has the default"; fi
rm "$plan-passphrase"
check "no session is left" after_setup lock
refuse "Touch ID was not set up" after_setup run --env V=moving/in -- /bin/sh -c true
refuse "no passphrase in any file" sudo grep -rqF "$one" "$data"
if service "$link" "delete 1 isolated credential" uninstall; then ok "uninstall"; else bad "uninstall"; fi
check "nothing left" absent
rm -f "$link"
rm -rf "$work"
echo
if [[ $failed = 0 ]]; then echo "PASSED"; else echo "FAILED"; exit 1; fi
