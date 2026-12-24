#!/bin/bash
# Checks what the design for Linux relies on: that no other program of the user can become the real
# `secret`. Makes accounts and files, so it only runs on a computer that is thrown away afterwards.
# Also starts the service as systemd would, and tries its keys.
# Usage: linux.sh --disposable. Needs root or sudo without a password, and clang.
# It tests the programs in the folder PROGRAMS. Without that, it builds them, and needs Swift with its
# static SDK for Linux. Integration/linux/Dockerfile has both.
# If SKIPS is set, only the checks named there may be left out, such as "chip user-namespace".
set -euo pipefail
# Some computers start with a mask that lets everybody write.
umask 022
cd "$(dirname "$0")/.."
[[ ${1:-} = --disposable && $(uname) = Linux ]] || {
  echo "Usage: Integration/linux.sh --disposable, only on a Linux computer made for tests" >&2
  exit 64
}
root() {
  if [[ $(id -u) = 0 ]]; then "$@"; else sudo --preserve-env=SYSTEMD_TPM2_DEVICE,TPM2TOOLS_TCTI "$@"; fi
}
work=$(mktemp -d)
installed=/usr/libexec/secret
user="secret-check-user"
other="secret-check-other"
service="secret-service"
group="secret-client"
units=/etc/systemd/system
key=/etc/credstore.encrypted/secret.index-key known=/etc/credstore.encrypted/secret.vaults
[[ ! -e $installed && ! -e $units/secret.service ]] || { echo "secret is installed here" >&2; exit 1; }
started=()
# shellcheck disable=SC2329
cleanup() {
  # Whatever fails here, the rest still has to happen, and the computer's own settings come first.
  set +e
  [[ ! ${covered:-} ]] || root umount "$covered"
  # Twice, because Linux refuses 2 for fs.suid_dumpable before the old pattern for core dumps is back.
  for file in ${changed[@]+"${changed[@]}" "${changed[@]}"}; do
    root sh -c 'cat "$1" >"$2"' - "$work/$(basename "$file")" "$file" 2>/dev/null
  done
  for pid in ${started[@]+"${started[@]}"}; do root kill -KILL "$pid" 2>/dev/null || true; done
  root systemctl stop secret.socket secret.service secret-web.socket 'secret-web@*' 2>/dev/null || true
  [[ ! ${authority:-} ]] || { root rm -f "$authority"; root "$trust" >/dev/null 2>&1 || true; }
  root rm -rf "$units/secret.service" "$units/secret-web.socket" "$units/secret-web@.service" "$units/secret.socket" \
    "$units/secret-fingerprint.rules" "$key" "$known" /var/lib/secret
  root systemctl daemon-reload 2>/dev/null || true
  [[ ! ${chip:-} ]] || root pkill -x swtpm || true
  root pkill -KILL -u "$user,$other,$service" 2>/dev/null || true
  # Forced, because a process that was just ended can still count for a moment.
  root userdel --force "$user" 2>/dev/null || true
  root userdel --force "$other" 2>/dev/null || true
  root userdel --force "$service" 2>/dev/null || true
  root groupdel "$group" 2>/dev/null || true
  root rm -rf "$installed" "$work"
}
trap cleanup EXIT
# Otherwise it goes on after Ctrl-C if the program that runs just then takes it for itself.
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
failed=0
ok() { echo "ok      $1"; }
bad() { echo "FAILED  $1"; failed=1; }
skip() { # name, what it is
  echo "skipped $1: $2"
  if [[ ${SKIPS+set} && " $SKIPS " != *" $1 "* ]]; then bad "$1 may not be skipped here"; fi
}
# A container shares these settings with the computer around it, so they are left alone there.
changed=()
setting() { # file, value. Fails if it cannot be changed
  if systemd-detect-virt --quiet --container || [[ ! -e $1 ]]; then return 1; fi
  if [[ ! -e $work/$(basename "$1") ]]; then
    cat "$1" >"$work/$(basename "$1")"
    changed+=("$1")
  fi
  echo "$2" | root tee "$1" >/dev/null
}
# The output has to contain this, and must not contain the made-up value unless that is what is expected.
expect() { # what it shows, expected text, output
  if [[ $3 = *"$2"* && ( $2 = made-up-value || $3 != *made-up-value* ) ]]; then ok "$1"; else bad "$1: $3"; fi
}
same() { # what it shows, expected text, output
  if [[ $3 = "$2" ]]; then ok "$1"; else bad "$1: $3"; fi
}
as() { # account, command
  # sudo switches core dumps off, which would hide a problem.
  root sh -c 'ulimit -c unlimited 2>/dev/null; name=$0; exec setpriv --reuid "$name" --regid "$name" \
    --init-groups --reset-env "$@"' "$@"
}

# With more than 1, not even a parent may debug a program, and the attacks would fail for that reason alone.
# PTRACE_SCOPE=1 tries what most systems have.
setting /proc/sys/kernel/yama/ptrace_scope "${PTRACE_SCOPE:-0}" || true
# Ubuntu allows no user namespaces to ordinary programs, and collects core dumps itself.
# USER_NAMESPACES=1 leaves that limit on.
setting /proc/sys/kernel/apparmor_restrict_unprivileged_userns "${USER_NAMESPACES:-0}" || true
setting /proc/sys/kernel/core_pattern core || true

echo "Settings"
for name in kernel/yama/ptrace_scope kernel/apparmor_restrict_unprivileged_userns kernel/core_pattern \
  fs/suid_dumpable kernel/osrelease; do
  echo "        $name: $(cat /proc/sys/$name 2>/dev/null || echo "not there")"
done

programs=${PROGRAMS:-}
if [[ ! $programs ]]; then
  echo "Building"
  build=(--scratch-path "${SCRATCH:-.build}" -c release --swift-sdk "$(uname -m)-swift-linux-musl")
  for product in secret linux-check; do swift build "${build[@]}" --product "$product"; done
  programs=$(swift build "${build[@]}" --show-bin-path)
fi
clang -Wall -Werror -o "$work/attack" Integration/linux/attack.c
clang -shared -fPIC -o "$work/evil.so" Integration/linux/evil.c
chmod 755 "$work"

root groupadd --system "$group"
root useradd --system --shell /usr/sbin/nologin "$service"
root useradd --user-group --shell /bin/bash "$user"
root useradd --user-group --shell /bin/bash "$other"
number=$(id -u "$service") group_number=$(getent group "$group" | cut -d: -f3)
root mkdir -p "$installed" "$work/run" "$work/user"
# `linux-check` uses the same parts as `secret`, but stops where the script wants to attack.
root cp "$programs/secret" "$programs/linux-check" "$installed/"
# Other accounts may not be able to look into this folder.
cp "$programs/linux-check" "$work/plain"
root chown "root:$group" "$installed/secret" "$installed/linux-check"
root chmod 2755 "$installed/secret" "$installed/linux-check"
root chown "$service" "$work/run"
root chown "$user" "$work/user"
real=$installed/linux-check copy=$work/user/copy secret=$installed/secret socket=$work/run/socket
as "$user" cp "$real" "$copy"

parts=$(readelf -l "$secret")
if [[ $parts = *LOAD* && $parts != *INTERP* ]]; then ok "one static file"; else bad "one static file"; fi

as "$service" "$work/plain" listen "$socket" "$group_number" >"$work/listen" 2>&1 &
started+=($!)
until grep -q listening "$work/listen"; do sleep 0.1; done

echo "Recognising the real program"
hello=(hello "$socket" "$number") raw=(raw "$socket" "$number")
run() { as "$user" timeout 60 "$@" 2>&1 || true; }
expect "the real program is recognised" made-up-value "$(run "$real" "${hello[@]}")"
expect "a copy is not" "not recognised" "$(run "$copy" "${raw[@]}")"
expect "a copy says why" "without the permission" "$(run "$copy" "${hello[@]}")"
expect "a listener with another account is refused" "in the place of" \
  "$(run "$real" hello "$socket" 4000000)"
if as "$user" sh -c "chgrp $group $copy || echo x >> $real || mv $copy $real || rm $real" 2>/dev/null; then
  bad "the user cannot give the group to a copy or change the real file"
else
  ok "the user cannot give the group to a copy or change the real file"
fi
[[ -x /usr/bin/sg ]] || { echo "This needs sg" >&2; exit 1; }
if result=$(as "$user" sg "$group" id </dev/null 2>&1); then
  bad "the group cannot be entered without being a member: $result"
else
  ok "the group cannot be entered without being a member"
fi

root usermod -aG "$group" "$user"
expect "nothing is recognised if the user is a member of the group" "not recognised" \
  "$(run "$real" "${hello[@]}")"
own=$work/user/own
as "$user" sh -c "cp $copy $own && chgrp $group $own && chmod g+s $own"
expect "nor is the member's own program with the group" "not recognised" "$(run "$own" "${raw[@]}")"
root gpasswd -d "$user" "$group" >/dev/null
root rm "$own"

echo "Attacks at the start"
expect "a debugger from the start: controls the program, but it is not recognised" "without the permission" \
  "$(run "$work/attack" traced "$real" "${hello[@]}")"
expect "the same, if the program checks nothing itself" "not recognised" \
  "$(run "$work/attack" traced "$real" "${raw[@]}")"
race=$(run "$work/attack" race 2000 "$real" "${raw[@]}")
if [[ $race = *"got "* || $race != *"race: 2000 rounds"* ]]; then
  bad "attaching during the start: $race"
else
  ok "attaching during the start ($race)"
fi
expect "no_new_privs" "without the permission" "$(run "$work/attack" no-new-privileges "$real" "${hello[@]}")"
expect "no_new_privs, if the program checks nothing itself" "not recognised" \
  "$(run "$work/attack" no-new-privileges "$real" "${raw[@]}")"
# Inside, every other account has the number 65534.
result=$(run "$work/attack" user-namespace "$real" raw "$socket" 65534)
if [[ $result = "unshare: "* || $result = *"_map: "* || $result = *"setgroups: "* ]]; then
  skip user-namespace "switched off here"
else
  expect "a user namespace" "not recognised" "$result"
fi
expect "opened files and connections of another program" made-up-value \
  "$(run "$work/attack" given "$socket" "$real" "${hello[@]}")"
expect "a copy with them is still not recognised" "not recognised" \
  "$(run "$work/attack" given "$socket" "$copy" "${raw[@]}")"
expect "sharing the table of open files does not show the connection" made-up-value \
  "$(run "$work/attack" shared-files "$real" "${hello[@]}")"
expect "sharing the current folder" "not recognised" "$(run "$work/attack" shared-folder "$real" "${raw[@]}")"

echo "Loading code"
loaders=(
  LD_PRELOAD="$work/evil.so" LD_AUDIT="$work/evil.so" LD_LIBRARY_PATH="$work"
  GCONV_PATH="$work" LOCPATH="$work" ICU_DATA="$work" SWIFT_ROOT="$work"
  GLIBC_TUNABLES=glibc.malloc.check=3 LD_DEBUG=all
)
for loader in LD_PRELOAD LD_AUDIT; do
  # Shows that the attack is a real one.
  control=$(run env "$loader=$work/evil.so" /bin/true)
  [[ $control = *"evil code runs"* ]] || bad "$loader does nothing here, so this proves nothing"
done
result=$(run env "${loaders[@]}" "$real" "${hello[@]}")
if [[ $result = *evil* ]]; then bad "loader variables: $result"; else
  expect "loader variables" made-up-value "$result"
fi

# Lets the program stop at three moments: with the group, connected, and after giving the group up.
mkfifo "$work/go"
chmod 666 "$work/go"
steps() { # program, steps or bare-steps, the stage at which it crashes or none
  : >"$work/steps"
  chmod 666 "$work/steps"
  # The attacker is its parent, as it can be in real life.
  as "$user" env SWIFT_BACKTRACE="${handler:-enable=yes,interactive=no,swift-backtrace=$work/user/evil}" \
    bash -c '
    cd "$1"
    ulimit -c unlimited
    exec 3<>"$2"
    coproc attacker { "$7" parent "$6" "$3" "$9" "$4" "$5" 2>&1; }
    # Copies, because bash closes its own in a subshell.
    exec 4<&"${attacker[0]}" 5>&"${attacker[1]}" {attacker[1]}>&-
    read -r pid <&4
    runs() { grep -q "^State:.[^ZX]" "/proc/$pid/status" 2>/dev/null; }
    attack() { # prints what worked
      echo >&5
      while read -r line <&4; do
        [ "$line" != end ] || return 0
        echo "$line"
      done
      # Without this, no attack at all would look like one that failed.
      echo "the attacker stopped"
    }
    for stage in started connected dropped; do
      until grep -q "^$stage" "$6" || ! runs; do sleep 0.02; done
      grep -q "^$stage" "$6" || { echo "$stage: ended: $(cat "$6")"; exit; }
      echo "$stage: $(attack | sort -u | tr "\n" ";")"
      echo "$stage groups: $(cat /proc/$pid/task/*/status | grep -E "^(Gid|Groups):" | tr -s "\t " " " | sort | uniq -c)"
      # The crash handler can wait forever, so the program is ended afterwards.
      [ $stage = "$8" ] && { kill -SEGV $pid; sleep 1; kill -KILL $pid; break; }
      echo >&3
    done
    # Ends the attacker, which waits for the program first.
    exec 5>&-
    wait
    ls core* 2>/dev/null | sed "s/^/core dump: /"
    [ ! -e evil-ran ] || echo "crash handler ran"
    rm -f core* evil-ran
  ' - "$work/user" "$work/go" "$1" "$socket" "$number" "$work/steps" "$work/attack" "$3" "$2" 2>/dev/null
}
printf '#!/bin/sh\necho ran > %s/user/evil-ran\n' "$work" >"$work/evil"
root cp "$work/evil" "$work/user/evil"
root chmod 755 "$work/user/evil"

echo "Attacks on the running program"
control=$(steps "$copy" bare-steps none)
all="mem environ maps fd root/etc cwd/ process_vm_readv pidfd_getfd"
for name in $all "ptrace seize" "ptrace attach"; do
  [[ $control = *"$name"* ]] || bad "$name does not work on an ordinary program, so it proves nothing: $control"
done
control=$(steps "$copy" bare-steps connected)
[[ $control = *"crash handler ran"* ]] || bad "The crash handler does nothing here: $control"
control=$(handler=enable=no steps "$copy" bare-steps connected)
[[ $control = *"core dump"* ]] || skip core-dumps "this computer does not put them into the current folder"
for mode in bare-steps steps; do
  if [[ $mode = steps ]]; then by="the program's own protection too"; else by="Linux alone"; fi
  result=$(steps "$real" $mode none)
  for stage in started connected dropped; do
    line=$(grep "^$stage: " <<<"$result" || true)
    if [[ $line = "$stage: " ]]; then ok "$stage: debugger, memory, /proc, open files ($by)"; else
      bad "$stage: debugger, memory, /proc, open files ($by): $line"
    fi
  done
  for stage in started connected dropped; do
    result=$(steps "$real" $mode $stage)
    if [[ $result = *"core dump"* || $result = *"crash handler"* ]]; then
      bad "$stage: a crash leaves something to read ($by): $result"
    else
      ok "$stage: a crash writes no core dump and starts no crash handler ($by)"
    fi
  done
done
own=$(id -g "$user")
closed() { # what it shows. The program must be closed to others at every moment
  result=$(steps "$real" steps none)
  for stage in started connected dropped; do
    line=$(grep "^$stage: " <<<"$result" || true)
    if [[ $line = "$stage: " ]]; then ok "$1, $stage"; else bad "$1, $stage: $line"; fi
  done
}
# Every line of every thread, with how often it is there.
groups=$(sed -n '/^dropped groups/,$p' <<<"$result" | sed 's/^dropped groups: //; s/^ *//; s/ *$//')
if [[ $groups =~ ^([0-9]+)\ Gid:\ $own\ $own\ $own\ $own$'\n'([0-9]+)\ Groups:\ $own$ &&
  ${BASH_REMATCH[1]} -ge 2 && ${BASH_REMATCH[1]} = "${BASH_REMATCH[2]}" ]]; then
  ok "every thread has lost the group"
else
  bad "every thread has lost the group: $groups"
fi
for value in 1 2; do
  if setting /proc/sys/fs/suid_dumpable $value; then
    closed "even with fs.suid_dumpable=$value"
    setting /proc/sys/fs/suid_dumpable 0
  else
    skip suid-dumpable "the setting belongs to the computer around this container"
  fi
done
# Without the kernel's help, which an ordinary copy does not get, only the program's own call closes it.
# The rest does not matter, because the copy is refused.
result=$(steps "$copy" steps started | grep "^started: " || true)
if [[ $result = "started: " ]]; then ok "it closes itself first of all"; else bad "it closes itself first of all: $result"; fi
if command -v strace >/dev/null; then
  calls=$(cd / && root strace -f -qq -u "$user" -o "$work/calls" -e trace=prctl,connect,setresgid \
    "$real" "${hello[@]}" 2>&1; root grep -oE 'PR_SET_DUMPABLE, SUID_DUMP_DISABLE|connect\(|setresgid\(' "$work/calls" |
    uniq | tr '\n' ' ')
  expect "it closes itself again after giving up the group" \
    "PR_SET_DUMPABLE, SUID_DUMP_DISABLE connect( setresgid( PR_SET_DUMPABLE, SUID_DUMP_DISABLE" "$(tail -1 <<<"$calls")"
else
  skip strace "it is not installed"
fi
mkfifo "$work/hold"
chmod 666 "$work/hold"
result=$(as "$user" bash -c '
  exec 3<>"$1"
  "$2" fork <&3 >"$3" 2>&1 &
  # Quietly, because the file may not be there yet.
  until grep -qs "^forked" "$3"; do sleep 0.02; done
  pid=$(sed -n "s/^forked //p" "$3")
  grep -q "^Gid:.*$5" /proc/$pid/status && echo "has the group"
  "$4" running $pid
  echo >&3; wait' - "$work/hold" "$real" "$work/user/forked" "$work/attack" "$group_number" 2>&1)
if [[ $result = "has the group" ]]; then ok "a fork that keeps the group"; else
  bad "a fork that keeps the group: $result"
fi
for place in "$socket" "$work/run/nothing"; do
  if [[ $place = "$socket" ]]; then when="after connecting"; else when="after a failed connection"; fi
  expect "a program that it starts gets nothing $when" "group gone connections 0 variables HOME" \
    "$(run env EXTRA=1 "$real" child "$place" "$number" "$copy" files)"
done
expect "and is not recognised" "not recognised" \
  "$(run "$real" child "$socket" "$number" "$copy" raw)"
status=0
as "$user" "$work/attack" closed "$real" number "$socket" "$number" || status=$?
if [[ $status = 10 ]]; then ok "a start without input and output"; else
  bad "a start without input and output: the connection took their place ($status)"
fi

# What an update has to do. A descriptor of the old file would otherwise still start the real program.
expect "a descriptor of the program starts it" made-up-value \
  "$(run bash -c 'exec 9<"$0"; exec /proc/self/fd/9 "$@"' "$real" "${hello[@]}")"
mkfifo "$work/update"
chmod 666 "$work/update"
as "$user" bash -c 'exec 9<"$0"; echo open; read -r _ <"$1"; shift; exec /proc/self/fd/9 "$@"' \
  "$real" "$work/update" "${raw[@]}" >"$work/old" 2>&1 &
old=$!
until grep -q open "$work/old"; do sleep 0.1; done
root cp "$work/plain" "$real.new"
root chown "root:$group" "$real.new"
root chmod 2755 "$real.new"
root chmod g-s "$real"
root mv "$real.new" "$real"
echo >"$work/update"
wait $old || true
expect "but not after an update, which takes the group from the old file first" "not recognised" \
  "$(cat "$work/old")"

[[ -d /run/systemd/system ]] || {
  skip service "systemd does not run here"
  exit $failed
}

echo "The service"
root cp Linux/* $units
root systemctl daemon-reload
start() { # stops the service and forgets earlier failures, as after a new start of the computer
  root systemctl stop secret.socket secret.service 2>/dev/null || true
  root systemctl reset-failed secret.socket secret.service 2>/dev/null || true
  root systemctl start secret.socket
}
ask() { run "$real" ask "$1"; }
lines() { root journalctl -u secret.service --no-pager -o cat -n 20; }
if [[ $(systemd-analyze verify $units/secret.service 2>&1) ]]; then
  bad "the unit: $(systemd-analyze verify $units/secret.service 2>&1)"
else
  ok "the unit"
fi
# What systemd makes of each line in the units, so that none can disappear without being noticed.
sorted() { tr ' ' '\n' <<<"$1" | sort; }
wrong=""
while read -r unit line; do
  found=$(systemctl show -P "${line%%=*}" "$unit")
  # systemd gives lists in any order.
  [[ $(sorted "$found") = "$(sorted "${line#*=}")" ]] || wrong+="$unit: ${line%%=*} is \"$found\". "
done < <(grep -v '^#' Integration/linux/units.txt)
# The other way round: a new line has to be in that list too. `systemctl show` calls three settings something
# else. The ones without a name in the list say nothing about protection, or are checked below.
while IFS=: read -r file line; do
  unit=$(basename "$file")
  unit=${unit/@./@check.}
  setting=${line%%=*}
  case $setting in
    Description | Requires | Wants | After | WantedBy | CollectMode) continue ;;
    ExecStart) if [[ $line = ExecStart=/* ]]; then continue; fi ;;
    SystemCallFilter)
      if [[ $line = *=@system-service || $line = "$setting=~@privileged @resources" ]]; then continue; fi
      ;;
    ListenStream) setting=Listen ;;
    RuntimeMaxSec) setting=RuntimeMaxUSec ;;
    TimeoutStopSec) setting=TimeoutStopUSec ;;
  esac
  grep -qF "$unit $setting=" Integration/linux/units.txt || wrong+="$unit: \"$line\" is not in units.txt. "
done < <(grep -H '^[A-Za-z]*=' Linux/*)
for unit in secret.service secret-web@check.service; do
  calls=" $(systemctl show -P SystemCallFilter $unit) "
  [[ $calls = *" read "* && $calls != *" "@(chown|mount|ptrace|setpriority)" "* ]] || wrong+="$unit: calls. "
done
if [[ ! $wrong ]]; then ok "every restriction of the units"; else bad "every restriction of the units: $wrong"; fi
covered=/proc/sys/fs/suid_dumpable
echo 1 >"$work/one"
if root mount --bind "$work/one" $covered 2>/dev/null; then
  start
  ask status >/dev/null
  expect "it does not start where Linux protects no program" "set fs.suid_dumpable to 0" "$(lines)"
  root umount $covered
  covered=""
else
  covered=""
  skip suid-dumpable "it cannot be covered here"
fi
start
expect "nothing runs before somebody connects" inactive "$(systemctl is-active secret.service || true)"
expect "the service starts and answers" "enrolled: false" "$(ask status)"
expect "secret says so" "The service is running" "$(run "$secret" service status)"
as "$user" cp "$secret" "$work/user/secret"
expect "a copy of secret cannot" "without the permission" "$(run "$work/user/secret" list)"
expect "only an administrator can change the computer" "Only an administrator" "$(run "$secret" service install)"
expect "secret keeps the variables for a command" "KEPT" \
  "$(run env KEPT=1 "$secret" __complete run --clean-env --keep '')"
if [[ $(run env "${loaders[@]}" "$secret" service status) = "The service is running"* ]]; then
  ok "loader variables do nothing to secret"
else
  bad "loader variables do nothing to secret"
fi
as "$user" touch "$work/user/backup"
: >"$work/waiting"
chmod 666 "$work/waiting"
sleep 60 | as "$user" script -qc "$work/attack after 3 $work/waiting $secret restore $work/user/backup" /dev/null \
  >/dev/null 2>&1 &
started+=($!)
sleep 1
waiting=$(pgrep -u "$user" -x secret | head -1)
group_ids=$(grep ^Gid: "/proc/${waiting:-0}/status" | tr '\t' ' ')
own_group=$(id -g "$user")
expect "secret gives the group up before it asks for anything" \
  "Gid: $own_group $own_group $own_group $own_group" "$group_ids"
for _ in $(seq 100); do if grep -q ^end "$work/waiting"; then break; fi; sleep 0.1; done
result=$(cat "$work/waiting")
if [[ $result = end ]]; then ok "and stays closed to its parent"; else
  bad "and stays closed to its parent: $result"
fi
root pkill -KILL -u "$user" -x secret || true
expect "without a chip, it says so" "the passphrase locks each vault" "$(lines)"
prepared=$(root "$real" ask create "$(id -u "$user")")
expect "an administrator can prepare a passphrase there" "proposed(" "$prepared"
code=$(sed -n 's/.*"\([^"]*\)".*/\1/p' <<<"$prepared")
expect "a user cannot" "Only an administrator" "$(ask create)"
for whose in "$user" "$other"; do
  expect "nor in the name of $whose" "Only an administrator" "$(run "$real" ask create "$(id -u "$whose")")"
done
expect "nor confirm it" "Only an administrator" "$(run "$real" ask confirm "$(id -u "$user")" "$code")"
expect "an administrator's setup" "confirmed done" "$(root "$real" ask setup "$(id -u "$other")")"
expect "is remembered beside the key" "$(id -u "$other")" "$(root cat $known)"
expect "works for that user" "enrolled: true" "$(as "$other" "$real" ask status 2>&1)"
expect "and nobody else" "enrolled: false" "$(ask status)"
# Preparing one takes a moment, and the service is asked to end in the middle of it.
root "$real" ask create "$(id -u "$user")" >"$work/last" 2>&1 &
last=$!
sleep 0.15
root systemctl stop secret.socket secret.service
wait $last || true
expect "it finishes that before it ends" "proposed(" "$(cat "$work/last")"
start
expect "a copy cannot even connect" "without the permission" "$(run "$copy" ask status)"
root chmod 666 /run/secret.socket
expect "and is refused if it could" "refused: " "$(run "$copy" raw /run/secret.socket "$number")"
root chmod 660 /run/secret.socket
expect "the folder is closed" "Permission denied" "$(run ls /var/lib/secret)"
expect "and belongs to the service" "700 $service" "$(root stat -c '%a %U' /var/lib/secret)"
main=$(systemctl show -P MainPID secret.service)
facts=$(root cat "/proc/$main/status")
for fact in "NoNewPrivs:	1" "Seccomp:	2" "CapEff:	0000000000000000" "CapBnd:	0000000000000000"; do
  expect "restricted ($fact)" "$fact" "$facts"
done
expect "no network" "network lo only" "network $(root cat "/proc/$main/net/dev" | grep : | cut -d: -f1 | tr -d ' ' | sort | tr '\n' ' ')only"
closed_to_own() { # what it shows, process. What another program of its account can do to it
  local ids result control
  mapfile -t ids < <(root sed -n 's/^[UG]id:\t\([0-9]*\).*/\1/p' "/proc/$2/status")
  own() { root setpriv --reuid "${ids[0]}" --regid "${ids[1]}" --clear-groups "$@"; }
  own sleep 60 2>/dev/null &
  started+=($!)
  # No message when it is ended.
  disown
  sleep 0.5
  control=$(own "$work/attack" running "$(pgrep -u "${ids[0]}" -x sleep | head -1)")
  [[ $control = *environ* ]] || bad "$1: an ordinary program is closed too, so this proves nothing: $control"
  root pkill -KILL -u "${ids[0]}" -x sleep
  result=$(own "$work/attack" running "$2")
  if [[ ! $result ]]; then ok "$1"; else bad "$1: $result"; fi
}
closed_to_own "it is closed to its own account" "$main"
inside() { root nsenter -t "$main" -m setpriv --reuid "$service" --regid "$service" --clear-groups "$@" 2>&1 || true; }
as "$user" script -qc "sleep 30" /dev/null </dev/null >/dev/null 2>&1 &
sleep 1
sleeper=$(pgrep -u "$user" -x sleep | head -1)
expect "it sees the terminal of a caller" "leader " "$(inside "$real" terminal "${sleeper:-0}")"
expect "it cannot write outside its folder" "Read-only file system" "$(inside touch /etc/secret-check)"
root systemctl kill --signal=KILL secret.service
sleep 0.5
expect "it starts again after a crash" "enrolled: false" "$(ask status)"
echo "        $(systemd-analyze security --no-pager secret.service 2>/dev/null | tail -1)"

echo "Who is there"
# With everything that the unit of the service forbids. It also hides /tmp.
root cp "$work/plain" "$installed/plain"
mapfile -t limits < <(sed -n '/^NoNewPrivileges/,$p' Linux/secret.service | grep -v '^#' | sed 's/^/--property=/')
# Its errors go through a pipe, because SELinux lets systemd write to no file in /tmp.
present() {
  {
    root systemd-run --quiet --wait --pipe --collect --property=User="$service" "${limits[@]}" \
      "$installed/plain" present "$(id -u "$user")" "${1:-1}" "${2:-30}" 2>&1 >&3 3>&- | cat >"$work/longest"
  } 3>&1
}
# With the time that the service gives, 0.5 seconds. Then it may be unknown who is there, but no answer may
# be wrong, and none may take longer. One second more is for a slow computer.
hurried() { # what it shows, expected text
  local found longest
  found=$(present 300 0.5)
  longest=$(sed -n 's/^longest \([0-9]*\) ms$/\1/p' "$work/longest")
  if [[ ( $found = "$2" || $found = "$2 unknown" ) && $longest && $longest -le 1500 ]]; then
    ok "$1 ($found, at most $longest ms)"
  else
    bad "$1: $found, $(cat "$work/longest")"
  fi
}
# With much time. dbus-broker, as on Fedora, can lose an answer because of the flood, and then it is unknown who is
# there. But no answer may be wrong.
steady() { # what it shows, expected text
  local found
  found=$(present 100)
  if [[ $found = "$2" || $found = "$2 unknown" ]]; then ok "$1 ($found)"; else bad "$1: $found"; fi
}
if systemctl is-active --quiet systemd-logind; then
  # logind refuses a session at the screen without the number of its terminal, if there are such terminals.
  # A container has none, and must not name one. Only the terminal in front has an active session.
  terminal=""
  if [[ -e /dev/tty0 ]]; then terminal=$(sed 's/^tty//' /sys/class/tty/tty0/active); fi
  # Newer versions also list the manager of the user, which stays for a while.
  sessions() { loginctl list-sessions --no-legend | awk -v user="$user" '$3 == user && $6 != "manager" {print $1}'; }
  session() { # name, type, desktop, seat
    local number=""
    if [[ $4 ]]; then number=$terminal; fi
    root systemd-run --quiet --collect --unit="secret-check-$1" --uid="$user" -p PAMName=login \
      -E XDG_SESSION_TYPE="$2" -E XDG_SESSION_DESKTOP="$3" -E XDG_SEAT="$4" -E XDG_VTNR="$number" \
      -E XDG_SESSION_CLASS=user sleep 3600
    current=""
    for _ in $(seq 50); do
      current=$(sessions | head -1)
      # At first it is only "opening".
      if [[ $current && $(loginctl show-session "$current" -p State --value) = active ]]; then return; fi
      sleep 0.1
    done
    bad "logind did not make the session \"$1\" (terminal \"$number\"), so nothing after it can be checked:"
    root journalctl --no-pager -o cat -n 20 -u systemd-logind -u "secret-check-$1" -t systemd-run -t "(sleep)"
    exit 1
  }
  end() { # name of the session
    root systemctl stop "secret-check-$1"
    for _ in $(seq 50); do
      if [[ ! $(sessions) ]]; then return; fi
      sleep 0.1
    done
    bad "the session \"$1\" does not end"
    exit 1
  }
  lock() { # true or false, as a screen lock does it
    local path
    path=$(busctl call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager \
      GetSession s "$current" | cut -d'"' -f2)
    root busctl call org.freedesktop.login1 "$path" org.freedesktop.login1.Session SetLockedHint b "$1"
  }
  expect "nobody is logged in" away "$(present)"
  session text tty "" ""
  expect "without a desktop" unknown "$(present)"
  end text
  session desktop wayland gnome seat0
  echo "        $(loginctl show-session "$current" \
    -p VTNr -p State -p Type -p Class -p Desktop -p Remote -p Seat -p LockedHint | tr '\n' ' ')"
  expect "at an unlocked GNOME" here "$(present)"
  lock true
  expect "at a locked one" away "$(present)"
  lock false
  expect "and unlocked again" here "$(present)"
  cp Integration/linux/flood.py "$work/flood.py"
  as "$other" python3 -I "$work/flood.py" flood >"$work/flood" 2>&1 &
  started+=($!)
  until grep -q ready "$work/flood"; do sleep 0.1; done
  reached=$(as "$service" python3 -I "$work/flood.py" victim)
  [[ $reached =~ ^reached\ [1-9] ]] || bad "the messages of another user do not arrive, so this proves nothing"
  steady "another user who fills the bus changes nothing" here
  hurried "nor takes the service longer than it allows" here
  lock true
  steady "nor at a locked screen" away
  hurried "nor there with little time" away
  lock false
  root pkill -KILL -u "$other"
  end desktop
  # What gdm really does: it opens the session without a name. Then only GNOME's own unit tells.
  session unnamed wayland "" seat0
  expect "at a desktop without a name" unknown "$(present)"
  # In this folder it also replaces the real one, where GNOME is installed.
  gnome=/run/user/$(id -u "$user")/systemd/user
  # Asked directly, because a computer without a desktop may have no bus for the user.
  manager() { as "$user" env XDG_RUNTIME_DIR="/run/user/$(id -u "$user")" systemctl --user "$@"; }
  root mkdir -p "$gnome"
  printf '[Service]\nSlice=session.slice\nExecStart=sleep 600\n' |
    root tee "$gnome/org.gnome.Shell@wayland.service" >/dev/null
  manager daemon-reload
  manager start org.gnome.Shell@wayland.service
  same "unless GNOME runs" here "$(present)"
  lock true
  same "and is not locked" away "$(present)"
  lock false
  manager stop org.gnome.Shell@wayland.service
  root rm "$gnome/org.gnome.Shell@wayland.service"
  same "and has not ended" unknown "$(present)"
  end unnamed
  session other wayland sway seat0
  expect "at a desktop that may not say so" unknown "$(present)"
  lock true
  expect "unless it does" away "$(present)"
  end other
  expect "and nobody is there afterwards" away "$(present)"
else
  skip logind "it does not run here"
fi

echo "The helper for websites"
root systemctl start secret-web.socket
if [[ $(systemd-analyze verify $units/secret-web@.service 2>&1) ]]; then
  bad "the unit: $(systemd-analyze verify $units/secret-web@.service 2>&1)"
else
  ok "the unit"
fi
authority=/usr/local/share/ca-certificates/secret-check.crt trust=update-ca-certificates
# Fedora has another place and another name for the same.
if [[ -d /etc/pki/ca-trust/source/anchors ]]; then
  authority=/etc/pki/ca-trust/source/anchors/secret-check.crt trust=update-ca-trust
fi
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" \
  -keyout "$work/site.key" -out "$work/site.crt" 2>/dev/null
root cp "$work/site.crt" $authority
root "$trust" >/dev/null 2>&1
python3 -I Integration/linux/website.py "$work/site.crt" "$work/site.key" >"$work/site" &
started+=($!)
until grep -q ^port "$work/site"; do sleep 0.1; done
site=https://localhost:$(sed -n 's/^port //p' "$work/site")
web() { as "$service" timeout 90 "$work/plain" web "$@" 2>&1 || true; }
expect "it reads" "fetched 200" "$(web GET "$site/")"
expect "it changes" "POST" "$(web POST "$site/")"
expect "it refuses a website that nobody vouches for" "refused: " "$(web GET "https://127.0.0.1:${site##*:}/")"
expect "another user cannot use it" "refused: " "$(run "$work/plain" web GET "$site/")"
requests=$(wc -l <"$work/site")
expect "nor can root" "refused: " "$(root "$work/plain" web GET "$site/" 2>&1)"
if [[ $(wc -l <"$work/site") = "$requests" ]]; then ok "and nothing is sent for them"; else
  bad "and nothing is sent for them"
fi
expect "a redirect to a harmful address is a failure" "refused: " "$(web GET "$site/crash")"
expect "and unknown after a change" "unknown(" "$(web POST "$site/crash")"
expect "it really was sent" "POST /crash" "$(cat "$work/site")"
find_helper() {
  systemctl show -P MainPID \
    "$(systemctl list-units --state=running --plain --no-legend 'secret-web@*' | cut -d' ' -f1 | head -1)"
}
web GET "$site/slow" >"$work/slow" &
slow=$!
sleep 1
closed_to_own "it is closed to its own account too" "$(find_helper)"
wait $slow || true
expect "and goes on meanwhile" "fetched 200" "$(cat "$work/slow")"
web POST "$site/endless" >"$work/endless" &
endless=$!
sleep 3
helper=$(find_helper)
account=$(root sed -n 's/^Uid:\t\([0-9]*\).*/\1/p' "/proc/$helper/status")
if ((account != number && account > 0)); then ok "it has an account of its own"; else
  bad "it has an account of its own: $account"
fi
expect "which cannot open the vault" "Permission denied" \
  "$(root nsenter -t "$helper" -m setpriv --reuid "$account" --regid "$account" --clear-groups ls /var/lib/secret 2>&1)"
expect "nor connect to the service" "Permission denied" \
  "$(root setpriv --reuid "$account" --regid "$account" --clear-groups python3 -Ic \
    'import socket; socket.socket(socket.AF_UNIX).connect("/run/secret.socket")' 2>&1)"
variables=$(root cat "/proc/$helper/environ" | tr '\0' '\n')
expect "its variables can be read here" "PATH=" "$variables"
same "none of them names a proxy" "" "$(grep -i proxy <<<"$variables" || true)"
began=$(date +%s%N)
expect "the service still answers during an endless redirect" "enrolled: false" "$(ask status)"
if (($(date +%s%N) - began < 2000000000)); then ok "and quickly"; else bad "and quickly"; fi
wait $endless || true
expect "whose outcome is unknown" "unknown(" "$(cat "$work/endless")"
web POST "$site/endless" >"$work/endless" &
endless=$!
sleep 1
root kill -SEGV "$(find_helper)"
wait $endless || true
expect "also if the helper crashes" "unknown(status: nil)" "$(cat "$work/endless")"
helpers() { systemctl list-units --plain --no-legend 'secret-web@*' | wc -l; }
# systemd may still be busy with the core dump.
for _ in $(seq 100); do if [[ $(helpers) = 0 ]]; then break; fi; sleep 0.1; done
expect "no helper stays" "0 left" "$(helpers) left"
expect "nothing about it was written down" "no lines" \
  "$(root journalctl --no-pager -o cat -u 'secret-web@*' | grep -E "localhost|token|endless" || echo no lines)"
echo "        $(systemd-analyze security --no-pager secret-web@.service 2>/dev/null | tail -1)"

echo "Keys"
enroll() { # account, number of entries
  root systemctl stop secret.socket secret.service
  root systemd-run --quiet --wait --pipe -p User="$service" -p StateDirectory=secret -p StateDirectoryMode=0700 \
    -p LoadCredentialEncrypted=secret.index-key "$real" enroll "$(id -u "$1")" "$2" 2>&1
}
vault() { root find /var/lib/secret -type f ! -name 'history*' -exec sha256sum {} + | sort; }
unchanged() {
  if [[ $(vault) = "$before" ]]; then ok "the vault did not change"; else bad "the vault changed"; fi
}
with_key() { # what locks it
  local folder left
  folder=$(dirname "$key")
  left=$folder/.tmp-$(cat /proc/sys/kernel/random/uuid)
  root mkdir -p "$folder"
  root touch "$left" "$folder/.tmp-of-somebody-else"
  expect "a key locked with $1" chip "$(root "$real" key "$1" 2>&1)"
  if root test -e "$left"; then bad "what an interrupted setup left is removed"; else
    ok "what an interrupted setup left is removed"
  fi
  if root test -e "$folder/.tmp-of-somebody-else"; then ok "but nothing else"; else bad "but nothing else"; fi
  root rm "$folder/.tmp-of-somebody-else"
  expect "an existing key is never replaced" "There is a key already" "$(root "$real" key "$1" 2>&1 || true)"
  expect "only root can read it" "600 root" "$(root stat -c '%a %U' $key)"
  expect "a new vault" "made 0" "$(enroll "$user" 0)"
  start
  expect "the key opens it without the user" "entries(" "$(ask list)"
  start
  expect "also after another start" "entries(" "$(ask list)"
  expect "the service says so" "opens the vaults" "$(lines)"
}
with_key host
echo "Load"
root systemctl stop secret.socket secret.service
root rm -rf /var/lib/secret "$known"
expect "a large vault" "made 600 made 3" "$(enroll "$user" 600) $(enroll "$other" 3)"
start
lists() { as "$1" "$real" lists "$2" "$3" 2>&1; } # account, connections, seconds
each() { sed -n 's/^lists [0-9]* each //p' <<<"$1"; }
expect "with a long list" "made-up/entry-599" "$(ask list | cut -c1-2000000)"
large=$(each "$(lists "$user" 1 3)") alone=$(each "$(lists "$other" 1 1)")
main=$(systemctl show -P MainPID secret.service)
# Almost as many as one user may have, each with one list after the other. And an administrator who prepares
# passphrases for an account without a vault.
lists "$user" 60 12 >"$work/lists" &
load=$!
root timeout 30 sh -c 'while :; do "$0" ask create "$1" >/dev/null; done' "$real" "$(id -u "$service")" 2>/dev/null &
started+=($!)
sleep 2
busy=$(each "$(lists "$other" 1 5)")
wait $load || true
echo "        one large list: $large us. A small one of another user: $alone us alone, $busy us now." \
  "$(cat "$work/lists"), $(root grep -E "Threads|VmHWM" "/proc/$main/status" | tr -s '\t\n ' ' ')"
# It may have to wait for one or two of them, but not for all 60, however slow this computer is.
if [[ $large && $busy && $(cat "$work/lists") =~ ^lists\ [0-9]{2} ]] && ((busy < 10 * large)); then
  ok "one user does not hold up another"
else
  bad "one user does not hold up another"
fi
root pkill -KILL -u "$user" || true
expect "the service is still the same one" "$main" "$(systemctl show -P MainPID secret.service)"
root systemctl stop secret.socket secret.service
root rm -rf /var/lib/secret "$known"
expect "the vault can be made again" "made 0" "$(enroll "$user" 0)"
start
expect "and a new vault opens" "entries(" "$(ask list)"
before=$(vault)
root mv $key "$work/key"
start
expect "a key that is gone is reported" "Nothing was deleted" "$(ask list)"
head -c 200 /dev/urandom | root tee $key >/dev/null
start
mkdir -m 700 "$work/closed"
expect "a key that systemd cannot open is reported, also in a folder closed to the user" \
  "Nothing was deleted" "$(cd "$work/closed" && ask list)"
root cp "$work/key" $key
start
unchanged
expect "and works again with its key" "entries(" "$(ask list)"
root rm -rf $key $known /var/lib/secret

chip=$(root cat /proc/1/environ | tr '\0' '\n' | sed -n 's/^SYSTEMD_TPM2_DEVICE=swtpm:path=//p')
if [[ ! $chip ]]; then
  if [[ ! -e /dev/tpmrm0 ]]; then
    expect "a computer without a chip" 'passphrase("This computer has no security chip")' \
      "$(root "$real" key host+tpm2 2>&1)"
  fi
  skip chip "Integration/linux/Dockerfile has a simulated one"
  exit $failed
fi
plug() { # folder of the chip
  root pkill -x swtpm || true
  root mkdir -p "$1"
  [[ -e $1/tpm2-00.permall ]] || root swtpm_setup --tpm2 --tpmstate "$1" >/dev/null
  root swtpm socket --tpm2 --tpmstate "dir=$1" --server "type=unixio,path=$chip" \
    --ctrl "type=unixio,path=$chip.ctrl" --flags not-need-init,startup-clear --daemon
}
export TPM2TOOLS_TCTI=swtpm:path=$chip SYSTEMD_TPM2_DEVICE=swtpm:path=$chip
expect "a missing chip is reported before anything is made" "passphrase(" "$(root "$real" key host+tpm2 2>&1)"
root test ! -e $key || bad "a key without a chip"
plug /var/lib/chip-one
# If this were used, the next version of the system could need a new signature.
openssl genrsa 2048 2>/dev/null | openssl rsa -pubout 2>/dev/null | root tee /etc/systemd/tpm2-pcr-public-key.pem >/dev/null
with_key host+tpm2
before=$(vault)
for register in 0 4 7 11; do root tpm2_pcrextend "$register:sha256=$(printf '%064d' 1)"; done
start
expect "an update of the system changes nothing" "entries(" "$(ask list)"
plug /var/lib/chip-two
start
expect "another or a cleared chip is reported" "Nothing was deleted" "$(ask list)"
root pkill -x swtpm
start
expect "a missing chip is reported" "Nothing was deleted" "$(ask list)"
plug /var/lib/chip-one
start
unchanged
expect "and works again with its chip" "entries(" "$(ask list)"
root pkill -x swtpm
root rm -rf /var/lib/chip-one /var/lib/chip-two /etc/systemd/tpm2-pcr-public-key.pem

exit $failed
