#!/bin/bash
# Runs Integration/install.sh in disposable containers with systemd. Also works on a Mac with Docker.
# Usage: install-containers.sh OLD NEW [IMAGE...]
set -euo pipefail
(($# >= 2)) || { echo "Usage: Integration/install-containers.sh OLD NEW [IMAGE...]" >&2; exit 64; }
old=$(cd "$1" && pwd) new=$(cd "$2" && pwd)
shift 2
cd "$(dirname "$0")/.."
(($#)) || set -- ubuntu:24.04 debian:13 fedora:42
name=
trap '[[ ! $name ]] || docker rm -f "$name" >/dev/null' EXIT
failed=0
for system in "$@"; do
  echo "== $system"
  image=secret-install-check-${system%:*}
  docker build -q -t "$image" - >/dev/null <<END
FROM $system
RUN if command -v apt-get; then \
    apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y systemd systemd-sysv dbus sudo python3 \
      libtss2-esys-3.0.2-0t64 libtss2-rc0t64 libtss2-tcti-device0t64; \
  else dnf -y install systemd sudo python3 tpm2-tss shadow-utils util-linux findutils diffutils; fi
RUN systemctl mask console-getty.service systemd-udevd.service
CMD ["/bin/sh", "-c", "mount --make-rshared / && exec /sbin/init"]
END
  name=secret-install-check-$$
  docker run -d --name "$name" --cgroupns=private --cap-add SYS_ADMIN --security-opt seccomp=unconfined \
    --security-opt apparmor=unconfined --security-opt writable-cgroups=true --tmpfs /run "$image" >/dev/null
  docker exec "$name" mkdir -p /check/Integration
  docker cp -q "$old" "$name:/check/old"
  docker cp -q "$new" "$name:/check/new"
  docker cp -q Integration/install.sh "$name:/check/Integration/"
  docker cp -q Integration/mcp-restart.py "$name:/check/Integration/"
  docker cp -q Linux "$name:/check/Linux"
  docker exec "$name" chown -R root:root /check
  docker exec "$name" systemctl is-system-running --wait >/dev/null || true
  docker exec "$name" /check/Integration/install.sh --disposable /check/old /check/new || failed=1
  docker rm -f "$name" >/dev/null
  name=
done
exit $failed
