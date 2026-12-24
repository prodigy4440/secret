#!/bin/bash
# Uses every command of `secret` on Linux with the real service, the real fido2-tools and fprintd, and pretend
# devices. Makes accounts, changes system files and removes them again, so it only runs on a computer that is
# thrown away afterwards.
# Usage: linux-commands.sh --disposable. Needs systemd, and root or sudo without a password.
# It tests the programs in the folder PROGRAMS. Without that, it builds them as Integration/linux.sh does.
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."
[[ ${1:-} = --disposable && $(uname) = Linux ]] || {
  echo "Usage: Integration/linux-commands.sh --disposable, only on a Linux computer made for tests" >&2
  exit 64
}
for path in /usr/libexec/secret /var/lib/secret /etc/systemd/system/secret.service /etc/ld.so.preload; do
  [[ ! -e $path ]] || { echo "$path is there already" >&2; exit 1; }
done
if [[ ! ${PROGRAMS:-} ]]; then
  build=(swift build -c release --swift-sdk "$(uname -m)-swift-linux-musl")
  for product in secret linux-check; do "${build[@]}" --product "$product"; done
  PROGRAMS=$("${build[@]}" --show-bin-path)
fi
run=(env "KEEP=${KEEP:-}" python3 Integration/linux/commands.py "$PROGRAMS")
if [[ $(id -u) = 0 ]]; then "${run[@]}"; else sudo "${run[@]}"; fi
