#!/bin/bash
# Runs Integration/linux.sh and Integration/linux-commands.sh in a container with systemd, logind and a
# simulated security chip. Also works on a Mac with Docker. It copies this folder, and removes the container afterwards.
set -euo pipefail
cd "$(dirname "$0")/.."
name=secret-linux-check-$$
docker build -q -t secret-linux-check Integration/linux
trap 'docker rm -f "$name" >/dev/null' EXIT
docker run -d --name "$name" --cgroupns=private --cap-add SYS_ADMIN --cap-add NET_ADMIN --cap-add SYS_PTRACE \
  --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  --security-opt writable-cgroups=true --tmpfs /run secret-linux-check >/dev/null
COPYFILE_DISABLE=1 tar --exclude=.git --exclude=.build -cf - . |
  docker exec -i "$name" tar -xf - -C /src --no-same-owner
docker exec "$name" systemctl is-system-running --wait >/dev/null || true
# The setting for core dumps belongs to the computer around the container.
docker exec -e SKIPS="${SKIPS:-suid-dumpable}" "$name" Integration/linux.sh --disposable
docker exec "$name" Integration/linux-commands.sh --disposable
