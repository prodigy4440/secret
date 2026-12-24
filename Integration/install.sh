#!/bin/bash
# Installs, updates, interrupts, goes back and removes `secret` on a computer that is thrown away afterwards.
# A vault with made-up entries has to survive all of it.
# Usage: install.sh --disposable OLD NEW. Needs root and python3.
# Each folder has what LinuxPackages/package.sh made, of two versions built with -DFIXTURE. OLD also has linux-check.
# shellcheck disable=SC2001,SC2015,SC2016,SC2034
set -euo pipefail
umask 022
[[ ${1:-} = --disposable && $# = 3 && $(uname) = Linux && $(id -u) = 0 ]] || {
  echo "Usage: Integration/install.sh --disposable OLD NEW, only on a Linux computer made for tests" >&2
  exit 64
}
old=$(realpath "$2") new=$(realpath "$3") here=$(realpath "$(dirname "$0")")
folder=/usr/libexec/secret secret=/usr/libexec/secret/secret data=/var/lib/secret
key=/etc/credstore.encrypted/secret.index-key rule=/usr/share/polkit-1/rules.d/secret-fingerprint.rules
known=/etc/credstore.encrypted/secret.vaults
stop=/run/secret-check-stop
[[ ! -e $folder && ! -e $data ]] || { echo "secret is installed here" >&2; exit 1; }
user="secret-check-user"
useradd --create-home "$user"
echo "$user ALL=(ALL) NOPASSWD: ALL" >/etc/sudoers.d/secret-check
work=$(mktemp -d)
chmod 755 "$work"
for side in old new; do
  mkdir "$work/$side"
  tar -xzf "${!side}"/secret-*-linux-"$(uname -m)".tar.gz -C "$work/$side" --strip-components=1
done
cp "$old/linux-check" "$work/linux-check"
v_old=$("$work/old/secret" --version) v_old=${v_old#secret }
v_new=$("$work/new/secret" --version) v_new=${v_new#secret }
[[ $v_old != "$v_new" ]]

failed=0
ok() { echo "ok      $1"; }
bad() { echo "FAILED  $1"; failed=1; }
# Lines may be broken anywhere, and dnf puts a sign before each.
expect() { if [[ $(sed 's/^>>> //' <<<"$3" | tr -s '[:space:]' ' ') = *"$2"* ]]; then ok "$1"; else bad "$1: $3"; fi; }
as() { setpriv --reuid "$user" --regid "$user" --init-groups --reset-env "$@"; }
try() { status=0; output=$("$@" 2>&1) || status=$?; }
service() { "$secret" service "$@"; }
begin() { # stage, command. Lets it run until there
  echo "wait $1" >$stop; shift
  "$@" >"$work/output" 2>&1 &
  running=$!
  while [[ ! -e /run/secret-check-waiting ]] && kill -0 "$running" 2>/dev/null; do sleep 0.1; done
}
go_on() { rm $stop; status=0; wait "$running" || status=$?; output=$(cat "$work/output"); }
answer() { # what somebody types, command. Slowly, as at a terminal
  local text=$1; shift
  (while read -r line; do sleep 1; echo "$line"; done <<<"$text"; sleep 1) | "$@"
}
# Anywhere on the disk, also in places that an earlier layout used.
permitted() { find / -xdev -type f -perm /6000 -group secret-client -printf '%m %u:%g %p\n' 2>/dev/null || true; }
# Somebody may have started a version, and so still has its file open when it is deleted. Only the installed
# program may have the permission then.
held=()
hold() {
  local file fd
  while read -r file; do exec {fd}<"$file"; held+=("$fd"); done < <(find "$folder" -type f -perm /6000 2>/dev/null || true)
}
held_open() {
  local fd mode file
  for fd in ${held[@]+"${held[@]}"}; do
    read -r mode file < <(stat -Lc '%a %i' "/proc/$$/fd/$fd")
    [[ ${#mode} = 3 || $file = $(stat -c %i "$secret" 2>/dev/null) ]] || echo "a deleted program still has $mode"
  done | sort -u
}
vault() { find "$data/users/$(id -u "$user")" -type f -exec sha256sum {} + | sort; }

# Everything that has to be true whenever nothing is in progress.
sound() { # what happened, version
  local wrong="" text names
  text=$(as "$secret" service status 2>&1) || true
  [[ $text = *"version $2."* ]] || wrong+=" status: $text;"
  [[ $(permitted) = "2755 root:secret-client $secret" ]] || wrong+=" permitted: $(permitted);"
  names=$(as "$secret" list 2>&1 | grep -c "made-up/entry-[0-4]") || true
  [[ $names = "$entries" ]] || wrong+=" $names entries;"
  [[ $(vault) = "$saved" ]] || wrong+=" the vault changed: $(diff <(echo "$saved") <(vault) | cut -c1-12,68- || true);"
  for name in changing next old; do [[ ! -e $folder/$name ]] || wrong+=" $name is left;"; done
  wrong+=$(held_open)
  for unit in "$here"/../Linux/*; do
    place=/etc/systemd/system/$(basename "$unit")
    [[ $unit != *.rules ]] || place=$rule
    [[ $(stat -c '%a %U:%G' "$place" 2>&1) = "644 root:root" ]] && cmp -s "$unit" "$place" || wrong+=" $place;"
  done
  [[ -z $(getent group secret-client | cut -d: -f4) ]] || wrong+=" the group has members;"
  if [[ $wrong ]]; then bad "$1:$wrong"; else ok "$1"; fi
}
gone() { # what happened
  local left
  left=$(find "$folder" "$rule" /etc/systemd/system/secret* /usr/local/bin/secret /run/secret*.socket 2>/dev/null || true)
  # Its group may be gone. Then find does not know the name, and the file has only a number.
  left+=$(find / -xdev -type f -perm /6000 -printf '%g %p\n' 2>/dev/null | grep -E '^([0-9]+|secret-client) ' || true)
  left+=$(held_open)
  if [[ $left ]]; then bad "$1: $left"; else ok "$1"; fi
}

echo "Install"
try as "$work/old/secret" service install
expect "only an administrator can install" "Only an administrator" "$output"
gone "and nothing was changed"
refused() { # what is wrong, the reason, version if one is installed
  try "$work/old/secret" service install
  [[ $status != 0 ]] || bad "$1: installed"
  expect "$1" "$2" "$output"
}
chgrp "$user" /usr/libexec; chmod 775 /usr/libexec
refused "not where a group could replace it" "could change /usr/libexec"
chgrp root /usr/libexec; chmod 757 /usr/libexec
refused "or everybody" "could change /usr/libexec"
chmod 755 /usr/libexec; chown "$user" /usr/libexec
refused "or the owner of a folder above" "could change /usr/libexec"
chown root /usr/libexec
groupadd --system --force secret-client
usermod -aG secret-client "$user"
refused "not while somebody is in its group" "must have no members"
gpasswd -d "$user" secret-client >/dev/null
usermod -g secret-client "$user"
refused "or has it as the main group" "must have no members"
usermod -g "$user" "$user"
exec 9>/run/secret-install.lock
flock 9
refused "not during another change" "Another change to secret is in progress"
exec 9>&-
number=$(id -u secret-service)
for stage in staged prepared kept marked stopped stripped permitted replaced started healthy; do
  echo "$stage" >$stop
  try "$work/old/secret" service install
  [[ $status != 0 ]] && ok "a first installation that fails at $stage says so" || bad "$stage: $output"
  if [[ $stage != staged && $stage != prepared && $stage != kept ]]; then
    gone "and leaves nothing"
  fi
  echo "kill $stage" >$stop
  try "$work/old/secret" service install
  [[ $status = 137 ]] || bad "not interrupted at $stage: $status $output"
  hold
done
rm $stop
entries=0
# In a terminal it goes on with a question.
try python3 - "$work/old/secret" <<'END'
import os, pty, sys, time
child, terminal = pty.fork()
if child == 0:
    os.execv(sys.argv[1], [sys.argv[1], "service", "install"])
text = b""
while b"Name of the user" not in text:
    text += os.read(terminal, 4096)
os.write(terminal, b"\x03")
end = time.monotonic() + 5
while not (ended := os.waitpid(child, os.WNOHANG))[0] and time.monotonic() < end:
    time.sleep(0.1)
print(text.decode())
print("ended by signal", os.WTERMSIG(ended[1]) if ended[0] else "nothing")
END
expect "an installation after all these interruptions" "Version $v_old is installed." "$output"
expect "and Ctrl-C ends its question" "ended by signal 2" "$output"
expect "says that there is no security chip" "a passphrase will lock" "$output"
# With `/`, as systemd would choose, `userdel -r` would delete the whole system.
home=$(getent passwd secret-service | cut -d: -f6)
[[ $home = /nonexistent && ! -e $home ]] && ok "the account has no home" || bad "the home of the account is $home"
[[ $(readlink /usr/local/bin/secret) = "$secret" ]] && ok "the command is on the path" || bad "the command"
expect "a new user is told what to do" "service enroll $user" "$(as "$secret" service status 2>&1)"
[[ $(stat -c '%a %U' "$data") = "700 secret-service" ]] && ok "nobody else can open the data" || bad "the data"
hold
answer yes "$secret" service uninstall >/dev/null
gone "is removed again"
[[ ! -e $data && ! -e $known ]] && ok "with its empty folder" || bad "the empty folder is left"
[[ $(id -u secret-service 2>&1) = "$number" ]] && ok "but not the account, whose number is on every file" || bad "the account is gone"

echo "A key that nobody can open"
echo "not a key" >$key
chmod 600 $key
try "$work/old/secret" service install
expect "an installation names the key that is left" "A key from an earlier installation is still there" "$output"
expect "and how to remove it" "sudo rm $key" "$output"
[[ -e $key ]] && ok "but does not delete it" || bad "the key is gone"
rm -f $key
"$work/old/secret" service install >/dev/null

echo "A vault with a passphrase"
missing="does not have all credentials that were kept there"
away() { systemctl stop secret.socket secret.service 2>/dev/null || true; mv "$data" "$data.away"; }
back() { systemctl stop secret.socket secret.service 2>/dev/null || true; rm -rf "$data"; mv "$data.away" "$data"; }
# The tool that talks to the service needs the permission of the real program for this.
tool=/usr/local/bin/secret-check-tool
install -o root -g secret-client -m 2755 "$work/linux-check" $tool
try $tool ask confirm "$(id -u "$user")" wrong
expect "not without a proposal" "was not prepared" "$output"
[[ ! -s $known ]] && ok "a refused one is not remembered" || bad "remembered: $(cat $known)"
try $tool ask setup "$(id -u "$user")"
expect "a new one" "confirmed done" "$output"
rm $tool
[[ $(cat $known) = "$(id -u "$user")" ]] && ok "is remembered at once" || bad "it is not remembered: $(cat $known)"
"$work/linux-check" key host >/dev/null
cp $key "$work/key"
away
for step in "no folder" "an empty one"; do
  for change in "service uninstall" "service uninstall --delete-credentials"; do
    # shellcheck disable=SC2086
    try answer yes "$secret" $change
    expect "$change with $step names what is missing" "$data $missing" "$output"
    cmp -s $key "$work/key" && ok "and keeps the key" || bad "the key is gone"
    # Only if that went wrong.
    [[ -e $secret ]] || "$work/old/secret" service install >/dev/null
  done
  # The service makes a new folder.
  systemctl start secret.socket
  service health >/dev/null
done
back
answer yes "$secret" service uninstall --delete-credentials >/dev/null
gone "is deleted when it is back"
[[ ! -e $data && ! -e $key && ! -e $known ]] && ok "with everything" || bad "something is left"
"$work/old/secret" service install >/dev/null

echo "Vault"
# Without a security chip, the key is locked with this computer alone. Only tests do that.
systemctl stop secret.socket secret.service
try "$work/linux-check" key host
expect "a key" chip "$output"
expect "a key without a vault is mentioned again" "only a backup helps" "$("$work/old/secret" service update 2>&1)"
systemctl stop secret.socket secret.service
try systemd-run --quiet --wait --pipe -p User=secret-service -p StateDirectory=secret \
  -p StateDirectoryMode=0700 -p UMask=0077 -p LoadCredentialEncrypted=secret.index-key \
  "$work/linux-check" enroll "$(id -u "$user")" 5
expect "a vault with five entries" "made 5" "$output"
entries=5
systemctl start secret.socket
echo "Set up another user"
useradd --create-home "secret-check-other"
expect "only an administrator can" "Only an administrator" "$(as "$secret" service enroll "$user" 2>&1 || true)"
expect "not for root" "no such user" "$(service enroll root 2>&1 || true)"
try answer $'secret-check-other\nno' env SUDO_UID="$(id -u "$user")" "$secret" service enroll
expect "shows who is meant" "the user secret-check-other, who has the number $(id -u secret-check-other)" "$output"
expect "and asks" "Nothing was changed" "$output"
[[ ! -e $data/users/$(id -u secret-check-other) ]] && ok "nobody is set up without an answer" || bad "a vault was made"
# The ways to approve come from another part. This makes the vault before them.
try answer secret-check-other "$secret" service enroll secret-check-other
expect "their vault works" "You have 0 credentials" \
  "$(setpriv --reuid secret-check-other --regid secret-check-other --init-groups --reset-env "$secret" service status 2>&1)"
[[ $(find "$data" ! -user secret-service | wc -l) = 0 ]] && ok "and belongs to the service" || bad "others own files"
saved=$(vault)
sound "it works" "$v_old"
expect "an administrator can ask how it is" "$v_old " "$(service health 2>&1)"

echo "Update"
expect "to the same version" "Version $v_old is installed." "$("$work/old/secret" service update 2>&1)"
sound "changes nothing" "$v_old"
# Whoever can write into the folder of the download must not make root copy another file.
echo "only for root" >"$work/closed"
chmod 600 "$work/closed"
mkdir -p "$work/old/units"
ln -s "$work/closed" "$work/old/units/secret-more.service"
"$work/old/secret" service update >/dev/null
[[ ! -e /etc/systemd/system/secret-more.service ]] && ok "root reads only the program" || bad "root followed a link"
rm "$work/old/units/secret-more.service"
"$work/old/secret" service update >/dev/null
[[ ! -e $folder/previous ]] && ok "and is no earlier version" || bad "it became an earlier version"
expect "only an administrator can update" "Only an administrator" "$(as "$work/new/secret" service update 2>&1 || true)"
expect "the installed program is no update" "newer release" "$(service update 2>&1 || true)"

echo "A long-running MCP server"
as python3 "$here/mcp-restart.py" "$secret" "$work/ready" >"$work/mcp" 2>&1 &
server=$!
for _ in $(seq 100); do [[ -e /tmp/secret-check-ready ]] && break; sleep 0.1; done
"$work/new/secret" service update >/dev/null
touch "$work/go"
wait "$server" && ok "survives an update of the service" || bad "MCP: $(cat "$work/mcp")"
sed 's/^/        /' "$work/mcp"
sound "updated" "$v_new"
try as setpriv --no-new-privs python3 - "$secret" <<'END'
import json, pathlib, subprocess, sys
server = subprocess.Popen([sys.argv[1], "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def ask(message):
    server.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
    server.stdin.flush()
ask({"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}})
server.stdout.readline()
ask({"method": "notifications/initialized"})
ask({"id": 2, "method": "tools/call", "params": {"name": "secret_list", "arguments": {}}})
print(server.stdout.readline())
print(pathlib.Path(f"/proc/{server.pid}/cmdline").read_text().split("\0"))
server.stdin.close()
END
expect "in a sandbox it does not start again for nothing" "'mcp', '']" "$output"
expect "it says how to go back" "go back to version $v_old" "$(as "$secret" service status 2>&1)"

echo "Go back"
expect "only after a question" "Nothing was changed" "$(answer no "$secret" service downgrade 2>&1 || true)"
sound "and nothing happens without an answer" "$v_new"
expect "goes back" "Version $v_old is running" "$(answer yes "$secret" service downgrade 2>&1)"
sound "with everything" "$v_old"
answer yes "$secret" service downgrade >/dev/null
sound "and forward again" "$v_new"
echo 2 >"$data/format"
try answer yes "$secret" service downgrade
expect "refuses credentials from a newer version" "Nothing was changed" "$output"
systemctl restart secret.socket secret.service 2>/dev/null || true
try as "$secret" list
[[ $status != 0 && $output != *made-up/entry* ]] && ok "the service refuses them too" || bad "$output"
echo 1 >"$data/format"
systemctl reset-failed secret.service secret.socket secret-web.socket
systemctl restart secret.socket
sound "and works when they are its own" "$v_new"
answer yes "$secret" service downgrade >/dev/null
sound "back to the older one" "$v_old"

echo "Interrupted updates"
for stage in staged prepared kept marked stopped stripped permitted replaced started healthy finished; do
  before=$v_old
  [[ $stage != finished ]] || before=$v_new
  echo "$stage" >$stop
  try "$work/new/secret" service update
  rm $stop
  [[ $status != 0 ]] || bad "$stage did not fail"
  # Before anything in use has changed, only the preparations are left. The next change removes them.
  case $stage in staged | prepared | kept | finished) "$work/old/secret" service update >/dev/null; before=$v_old ;; esac
  sound "fails at $stage" "$before"

  echo "kill $stage" >$stop
  try "$work/new/secret" service update
  rm $stop
  [[ $status = 137 ]] || bad "not interrupted at $stage: $status $output"
  hold
  ! as test -r "$folder/next/secret" || bad "everybody can open the next version at $stage"
  count=$(find "$folder" -perm /6000 -type f -printf '%i\n' | sort -u | wc -l)
  ((count <= 1)) || bad "$count programs with the permission at $stage"
  # Without the mark, nothing would go back before the next update.
  [[ -e $folder/changing || ! $(find "$folder/next" -perm /6000 2>/dev/null) ]] || bad "a new program that nothing removes at $stage"
  if [[ -e $folder/changing ]]; then
    try service update
    expect "ends at $stage, and the installed program repairs it" "Version $v_old is running again" "$output"
    sound "as before" "$v_old"
    echo "kill $stage" >$stop
    try "$work/new/secret" service update
    rm $stop
  fi
  "$work/new/secret" service update >/dev/null
  sound "ends at $stage, and the next update succeeds" "$v_new"
  "$work/old/secret" service update >/dev/null
done

echo "A new version that does not start"
echo "service $v_new" >$stop
try "$work/new/secret" service update
expect "goes back by itself" "Version $v_old is running again" "$output"
rm $stop
sound "to the old one" "$v_old"

echo "What happens meanwhile"
records=$data/users/$(id -u "$user")/vault/records notes=$data/users/$(id -u "$user")/vault/notes
entry=$(find "$notes" -type f -printf '%f\n' | sort | head -1)
lift() { mkdir "$work/entry"; mv "$records/$entry" "$work/entry/record"; mv "$notes/$entry" "$work/entry/note"; }
put_back() {
  systemctl stop secret.socket secret.service
  mv "$work/entry/record" "$records/$entry"; mv "$work/entry/note" "$notes/$entry"; rmdir "$work/entry"
  systemctl start secret.socket
}
begin stopped "$work/new/secret" service update
kill -TERM "$running"; kill -HUP "$running"
go_on
expect "a signal does not stop an update in the middle" "Version $v_new is installed" "$output"
sound "so it ends as usual" "$v_new"
"$work/old/secret" service update >/dev/null
begin kept "$work/new/secret" service update
lift
go_on
expect "somebody may delete a credential during an update" "Version $v_new is installed" "$output"
put_back
sound "with everything else" "$v_new"
"$work/old/secret" service update >/dev/null
cp -a "$records/$entry" "$work/record"
begin kept "$work/new/secret" service update
echo "not a record" >"$records/$entry"
go_on
expect "a version that cannot read a credential goes back" "Version $v_old is running again" "$output"
expect "and says why" "cannot read all credentials" "$output"
try "$work/new/secret" service update
expect "one that was damaged before does not stop an update" "Version $v_new is installed" "$output"
"$work/old/secret" service update >/dev/null
systemctl stop secret.socket secret.service
cp -a "$work/record" "$records/$entry"
systemctl start secret.socket
sound "after the repair" "$v_old"
other=$data/users/$(id -u secret-check-other)
begin kept "$work/new/secret" service update
# Nobody else remembers a vault that was made after the last update.
mv "$other" "$work/other"; rm $known
go_on
expect "a version that loses a vault goes back" "Version $v_old is running again" "$output"
systemctl stop secret.socket secret.service
rm -rf "$other"; mv "$work/other" "$other"
"$work/old/secret" service update >/dev/null
sound "with every vault" "$v_old"

echo "A disk that is not there"
number=$(id -u secret-service)
touch "$work/key"
[[ ! -e $key ]] || cp "$key" "$work/key"
kept() { # when
  cmp -s "$key" "$work/key" && [[ $(id -u secret-service 2>&1) = "$number" ]] && ok "the key and the account stay $1" || bad "the key or the account is gone $1"
}
away
for change in "service uninstall" "service uninstall --delete-credentials" "service update"; do
  program=$secret
  [[ $change != *update ]] || program=$work/old/secret
  # shellcheck disable=SC2086
  try answer yes "$program" $change
  expect "$change notices it" "$missing" "$output"
done
kept "then"
[[ -e $secret ]] || "$work/old/secret" service install >/dev/null
# The service only sees an empty folder, and makes a new one.
systemctl start secret.socket
service health >/dev/null
try answer yes "$secret" service uninstall --delete-credentials
expect "also after the service has begun with an empty folder" "$missing" "$output"
kept "then too"
back
[[ -e $secret ]] || "$work/old/secret" service install >/dev/null
systemctl start secret.socket
sound "and it opens when it is back" "$v_old"

echo "Uninstall"
expect "asks first" "Nothing was changed" "$(answer no "$secret" service uninstall 2>&1 || true)"
sound "and does nothing without an answer" "$v_old"
try answer $'3\nyes' as "$secret" service uninstall
expect "offers a backup or an export to the user" "Make an encrypted backup" "$output"
expect "and says that the credentials stay" "5 credentials, encrypted" "$output"
gone "removes the program"
[[ $(vault) = "$saved" && -e $key ]] && ok "but not the credentials" || bad "the vault changed"
away
try "$work/old/secret" service install
expect "an installation notices a disk that is not there" "$missing" "$output"
kept "after it"
back
"$work/old/install.sh" >/dev/null
sound "a new installation finds them" "$v_old"
try answer yes "$secret" service uninstall --delete-credentials
expect "deletes nothing without the whole sentence" "Nothing was changed" "$output"
expect "and says what would be lost" "This deletes 5 credentials from this computer for ever" "$output"
expect "of whom" "$user: 5" "$output"
sentence() { sleep 2; lift; echo "delete 5 credentials"; }
output=$(sentence | "$secret" service uninstall --delete-credentials 2>&1) || true
expect "or if their number changed during the question" "Nothing was removed" "$output"
put_back
# Something that makes the rest fail.
"$work/new/secret" service update >/dev/null
hold
mount -t tmpfs none $folder/previous
try answer yes "$secret" service uninstall
[[ $status != 0 && $(stat -c %a "$secret") = 755 ]] && ok "the permission goes before anything that can fail" || bad "the permission is still there: $output"
umount $folder/previous
answer yes "$secret" service uninstall >/dev/null
gone "and the rest goes later"
"$work/old/secret" service install >/dev/null
sound "so all is still there" "$v_old"

package() { # which side
  local files
  if command -v apt-get >/dev/null; then
    files=("${!1}"/secret_*_"$(dpkg --print-architecture)".deb)
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --allow-downgrades "${files[0]}"
  else
    files=("${!1}"/secret-*."$(uname -m)".rpm)
    # Without a repository, because none is needed.
    if rpm -q secret >/dev/null; then rpm -U --oldpackage "${files[0]}"; else dnf -y install --setopt=install_weak_deps=False "${files[0]}"; fi
  fi </dev/null
}
remove() { if command -v apt-get >/dev/null; then apt-get "$1" -y secret; else dnf -y remove secret; fi </dev/null; }

echo "Package"
try package old
[[ $status = 0 ]] || bad "$output"
sound "takes over from the archive" "$v_old"
[[ ! -e /usr/local/bin/secret && $(readlink -f /usr/bin/secret) = "$secret" ]] && ok "with its own command" || bad "its command"
expect "is not updated with the archive" "package manager" "$("$work/new/secret" service update 2>&1 || true)"
expect "or removed with secret" "Remove that" "$(service uninstall 2>&1 || true)"
try package new
[[ $status = 0 ]] || bad "$output"
sound "is updated" "$v_new"
expect "goes back" "next update replaces this one" "$(answer yes "$secret" service downgrade 2>&1)"
sound "to the version before" "$v_old"
try package old
sound "and is installed again" "$v_old"
echo "service $v_new" >$stop
try package new
expect "a new version that does not start" "Version $v_old is running again" "$output"
sound "leaves the old one in use" "$v_old"
rm $stop
if command -v apt-get >/dev/null; then
  [[ $status != 0 ]] && ok "and apt says that it failed" || bad "apt says nothing"
  dpkg --configure -a >/dev/null
else
  service package-install >/dev/null 2>&1 || "$folder/package/secret" service package-install >/dev/null
fi
sound "until it is set up again" "$v_new"
try remove remove
expect "is removed, and says what stays" "5 credentials, encrypted" "$output"
gone "completely"
[[ $(vault) = "$saved" && -e $key ]] && ok "but not the credentials" || bad "the vault changed"
package new >/dev/null 2>&1
sound "a new package finds them" "$v_new"
hold
away
try remove remove
expect "is removed without the disk, and says so" "$missing" "$output"
gone "completely"
kept "after it"
try package new
expect "and a new package notices it" "$missing" "$output"
back
if command -v apt-get >/dev/null; then dpkg --configure -a >/dev/null; else "$folder/package/secret" service package-install >/dev/null; fi
sound "and works when it is back" "$v_new"
if command -v apt-get >/dev/null; then
  try remove purge
  expect "a purge says how to delete them" "sudo rm -r /var/lib/secret" "$output"
  [[ $(vault) = "$saved" && -e $key ]] && ok "and deletes nothing by itself" || bad "the vault changed"
  package new >/dev/null 2>&1
  sound "so they are found again" "$v_new"
fi

echo "Delete everything"
try answer "delete 5 credentials" "$secret" service uninstall --delete-credentials
expect "after the whole sentence" "secret and all credentials were removed" "$output"
[[ ! -e $data && ! -e $key && ! -e $known ]] && ok "nothing is left of the credentials" || bad "something is left"
remove remove >/dev/null 2>&1
gone "or of the package"
! getent passwd secret-service && ! getent group secret-client && ok "or of the account" || bad "the account is left"

exit $failed
