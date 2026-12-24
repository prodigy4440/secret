#!/bin/bash
# Checks what the design for Linux relies on: that no other program of the user can become the real
# `secret`. Makes accounts and files, so it only runs on a computer that is thrown away afterwards.
# Usage: linux.sh --disposable. Needs root or sudo without a password, swift and clang.
# SWIFT_SDK names an installed static Linux SDK, which makes a program that cannot load any library.
set -euo pipefail
# Some computers start with a mask that lets everybody write.
umask 022
cd "$(dirname "$0")/.."
[[ ${1:-} = --disposable && $(uname) = Linux ]] || {
  echo "Usage: Integration/linux.sh --disposable, only on a Linux computer made for tests" >&2
  exit 64
}
root() { if [[ $(id -u) = 0 ]]; then "$@"; else sudo "$@"; fi; }
scratch=${SCRATCH:-.build}
work=$(mktemp -d)
installed=/usr/local/lib/secret-check
user=secret-check-user
service=secret-check-service
group=secret-check-client
started=()
cleanup() {
  for pid in ${started[@]+"${started[@]}"}; do root kill -KILL "$pid" 2>/dev/null || true; done
  root pkill -KILL -u "$user" 2>/dev/null || true
  root userdel "$user" 2>/dev/null || true
  root userdel "$service" 2>/dev/null || true
  root groupdel "$group" 2>/dev/null || true
  root rm -rf "$installed" "$work"
  [[ ${scope:-0} = 0 ]] || echo "$scope" | root tee $yama >/dev/null
}
trap cleanup EXIT
failed=0
ok() { echo "ok      $1"; }
bad() { echo "FAILED  $1"; failed=1; }
skip() { echo "skipped $1"; }
# The output has to contain this, and must not contain the made-up value unless that is what is expected.
expect() { # what it shows, expected text, output
  if [[ $3 = *"$2"* && ( $2 = made-up-value || $3 != *made-up-value* ) ]]; then ok "$1"; else bad "$1: $3"; fi
}
as() { root setpriv --reuid "$1" --regid "$1" --init-groups --reset-env "${@:2}"; }

# Where only a parent may debug a program, most of these attacks would fail for that reason alone.
yama=/proc/sys/kernel/yama/ptrace_scope
scope=$(cat $yama 2>/dev/null || echo 0)
[[ $scope = 0 ]] || echo 0 | root tee $yama >/dev/null

echo "Building"
build=(--scratch-path "$scratch" -c release --product linux-check)
if [[ ${SWIFT_SDK:-} ]]; then
  build+=(--swift-sdk "$SWIFT_SDK")
else
  # The linker cannot remove unused parts of the C library.
  build+=(--static-swift-stdlib --disable-dead-strip -Xswiftc -static-executable)
fi
# The linker warns about functions that could load a library. None of them is used here.
swift build "${build[@]}" 2>&1 | grep -v "warning: \(Using\|the use of\)"
program=$(swift build "${build[@]}" --show-bin-path)/linux-check
clang -Wall -Werror -o "$work/attack" Integration/linux/attack.c
clang -shared -fPIC -o "$work/evil.so" Integration/linux/evil.c
chmod 755 "$work"

root groupadd --system "$group"
root useradd --system --shell /usr/sbin/nologin "$service"
root useradd --user-group --shell /bin/bash "$user"
number=$(id -u "$service") group_number=$(getent group "$group" | cut -d: -f3)
root mkdir -p "$installed" "$work/run" "$work/user"
root cp "$program" "$installed/secret"
root chown "root:$group" "$installed/secret"
root chmod 2755 "$installed/secret"
root chown "$service" "$work/run"
root chown "$user" "$work/user"
real=$installed/secret copy=$work/user/copy socket=$work/run/socket
as "$user" cp "$real" "$copy"

if readelf -l "$real" | grep -q INTERP; then bad "one static file"; else ok "one static file"; fi

as "$service" "$program" listen "$socket" "$group_number" >"$work/listen" 2>&1 &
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
expect "the group cannot be entered without being a member" "" \
  "$(run sg "$group" "$copy ${raw[*]}" </dev/null)"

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
result=$(run "$work/attack" user-namespace "$real" "${raw[@]}")
if [[ $result = "unshare: "* || $result = *"_map: "* ]]; then
  skip "a user namespace, which is switched off here"
else
  expect "a user namespace" "" "$result"
fi
expect "opened files and connections of another program" made-up-value \
  "$(run "$work/attack" given "$socket" "$real" "${hello[@]}")"
expect "a copy with them is still not recognised" "not recognised" \
  "$(run "$work/attack" given "$socket" "$copy" "${raw[@]}")"
expect "sharing the table of open files does not show the connection" made-up-value \
  "$(run "$work/attack" shared-files "$real" "${hello[@]}")"
expect "sharing the current folder" "" "$(run "$work/attack" shared-folder "$real" "${raw[@]}")"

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
  # The attacker starts it, as in real life. That also satisfies systems where only a parent may debug.
  as "$user" env SWIFT_BACKTRACE="${handler:-enable=yes,interactive=no,swift-backtrace=$work/user/evil}" \
    bash -c '
    cd "$1"
    ulimit -c unlimited
    exec 3<>"$2"
    "$3" "$9" "$4" "$5" <&3 >"$6" 2>&1 &
    pid=$!
    for stage in started connected dropped; do
      until grep -q "^$stage" "$6" || ! kill -0 $pid; do sleep 0.02; done
      grep -q "^$stage" "$6" || { echo "$stage: ended: $(cat "$6")"; exit; }
      echo "$stage: $("$7" running $pid 2>&1 | sort -u | tr "\n" ";")"
      # The crash handler can wait forever, so the program is ended afterwards.
      [ $stage = "$8" ] && { kill -SEGV $pid; sleep 1; kill -KILL $pid; break; }
      echo >&3
    done
    wait $pid 2>/dev/null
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
[[ $control = *"core dump"* ]] || skip "core dumps, which this computer does not put into the current folder"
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
mkfifo "$work/hold"
chmod 666 "$work/hold"
result=$(as "$user" bash -c '
  exec 3<>"$1"
  "$2" fork <&3 >"$3" 2>&1 &
  until grep -q "^forked" "$3"; do sleep 0.02; done
  pid=$(sed -n "s/^forked //p" "$3")
  grep -q "^Gid:.*$5" /proc/$pid/status && echo "has the group"
  "$4" running $pid
  echo >&3; wait' - "$work/hold" "$real" "$work/user/forked" "$work/attack" "$group_number" 2>&1)
if [[ $result = "has the group" ]]; then ok "a fork that keeps the group"; else
  bad "a fork that keeps the group: $result"
fi
expect "a program that it starts is not recognised" "not recognised" \
  "$(run "$real" child "$socket" "$number" "$copy" raw)"
expect "and gets neither the group nor the connection" "group gone connections 0" \
  "$(run "$real" child "$socket" "$number" "$copy" files)"
status=0
as "$user" "$work/attack" closed "$real" number "$socket" "$number" || status=$?
if [[ $status = 10 ]]; then ok "a start without input and output"; else
  bad "a start without input and output: the connection took their place ($status)"
fi

exit $failed
