#!/bin/bash
# Builds one static program for each processor, and the packages with it. Runs in the container of
# Integration/linux/Dockerfile, which has Swift, its static SDK and the tools for packages.
# Usage: build.sh OUTPUT_FOLDER [SWIFT_OPTION...], for example with -Xswiftc -DFIXTURE for tests.
# MACHINES="x86_64" builds for one processor only.
# The same sources give the same program only in the same folder, because C code remembers where it was
# built. That container always has them in /src.
set -euo pipefail
(($#)) || { echo "Usage: LinuxPackages/build.sh OUTPUT_FOLDER [SWIFT_OPTION...]" >&2; exit 64; }
mkdir -p "$1"
output=$(realpath "$1")
shift
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
programs=()
for machine in ${MACHINES:-x86_64 aarch64}; do
  # Without symbols, which would only make it several times as large.
  options=(-c release --swift-sdk "$machine-swift-linux-musl" -Xlinker -s "$@")
  # Swift's build planner (swift-package) crashes with a segfault (exit 139) now and then, before any of our
  # code is compiled. It is not our bug and a clean repeat succeeds, so retry on 139 only, up to three times,
  # with a fresh .build each time. Any other failure stops at once.
  attempt=1
  until swift build "${options[@]}" --product secret; do
    rc=$?
    if [ "$rc" -eq 139 ] && [ "$attempt" -lt 3 ]; then
      echo "build.sh: swift build crashed (exit 139) on attempt $attempt for $machine; clearing .build and retrying" >&2
      rm -rf .build
      attempt=$((attempt + 1))
    else
      exit "$rc"
    fi
  done
  mkdir "$work/$machine"
  # Notes of the compiler and a number made from them. The program does not need them, and they are the only
  # part that differs from one build to the next.
  llvm-objcopy --remove-section .swift_modhash --remove-section .note.gnu.build-id \
    "$(swift build "${options[@]}" --show-bin-path)/secret" "$work/$machine/secret"
  programs+=("$work/$machine/secret")
done
LinuxPackages/package.sh "$output" "${programs[@]}"
