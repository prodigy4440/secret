#!/usr/bin/env bash
# Approvals with the distribution's own fido2-tools, fprintd and polkit, and pretend devices. It changes the
# whole system, so run it only as root in a container that is thrown away afterwards:
#   docker run --rm -v "$PWD:/from:ro" swift:6.4.4-noble bash /from/Integration/linux-approval/test.sh
set -euo pipefail
[ -e /.dockerenv ] && [ "$(id -u)" = 0 ] || { echo "Only as root in a container" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
export DEBIAN_FRONTEND=noninteractive
apt-get -qq update
apt-get -qq install -y fido2-tools fprintd polkitd dbus python3-cryptography gcc >/dev/null

# Built from a copy, so that nothing of the caller changes.
mkdir -p /tmp/build
tar -C "$here/../.." --exclude=.git --exclude=.build --exclude=.claude -cf - . | tar -C /tmp/build -xf -
cd /tmp/build
swift build --build-tests 2>&1 | tail -n 3
tests=$(swift build --show-bin-path)/VaultLinuxTests-test-runner

useradd --system secret-service
useradd alice
useradd bob
install -m 644 Linux/secret-fingerprint.rules /usr/share/polkit-1/rules.d/50-secret.rules
mkdir -p /run/keys /run/dbus
chmod 777 /run/keys
dbus-daemon --system --fork
/usr/lib/polkit-1/polkitd --no-debug >/dev/null 2>&1 &
# This device of libfprint reads a socket instead of a finger.
FP_VIRTUAL_DEVICE=/run/keys/finger /usr/libexec/fprintd -t >/dev/null 2>&1 &
sleep 2
fprintd-enroll -f right-index-finger alice >/dev/null &
enrolling=$!
python3 Integration/linux-approval/scan.py &
while kill -0 "$enrolling" 2>/dev/null; do
  [ -e /run/keys/scan ] || { printf alice-finger > /run/keys/next && mv /run/keys/next /run/keys/scan; }
  sleep 0.3
done
rm -f /run/keys/scan
wait "$enrolling"

python3 Integration/linux-approval/keys.py &
gcc -shared -fPIC -Wall -o /run/keys/devices.so Integration/linux-approval/devices.c -ldl
export SECRET_TEST_TOOLS=1
echo "Fingerprints, as the service's own account"
chmod -R a+rX /tmp/build
setpriv --reuid secret-service --regid secret-service --clear-groups --no-new-privs --bounding-set=-all \
  "$tests" VaultLinuxTests.RealToolsTests/testFingerprints
rm /usr/share/polkit-1/rules.d/50-secret.rules
sleep 2
# Without the rule, fprintd refuses this account.
if setpriv --reuid secret-service --regid secret-service --clear-groups fprintd-verify -f any -- alice; then
  echo "fprintd answered without the rule" >&2
  exit 1
fi

echo "No tool runs with the group of the service"
groupadd --system secret-client
test=VaultLinuxTests.SystemToolTests/testNoToolRunsWithAnotherGroup
SECRET_TEST_GROUP=other "$tests" "$test"
SECRET_TEST_GROUP=additional setpriv --reuid alice --regid alice --groups secret-client "$tests" "$test"

echo "Security keys, in a terminal"
echo /run/keys/devices.so > /etc/ld.so.preload
# A program of the user with the same name is never started.
mkdir /tmp/false
for name in fido2-assert fido2-cred fido2-token; do
  printf '#!/bin/sh\ntouch /tmp/false/used\n' > "/tmp/false/$name"
  chmod +x "/tmp/false/$name"
done
export PATH="/tmp/false:$PATH"
for part in testSecurityKeys testThePIN; do
  python3 Integration/linux-approval/person.py "$tests" "VaultLinuxTests.RealToolsTests/$part"
done
[ ! -e /tmp/false/used ] || { echo "The false tool was started" >&2; exit 1; }
echo "Approvals work with the real tools."
