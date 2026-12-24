#!/bin/bash
# Runs a build, and starts it again if it hangs. build-again.sh COMMAND...
# Swift on Windows sometimes does nothing more after "Pre-planning". A healthy build is never silent for
# much longer than two minutes. An error is not tried again.
# Each build is a group of processes, so that all of it can be stopped.
set -muo pipefail
limit=${SILENT_SECONDS:-240}
log=$(mktemp)
trap 'rm -f "$log"' EXIT
for try in 1 2 3; do
  : > "$log"
  "$@" > >(tee "$log") 2>&1 &
  build=$!
  size=-1 silent=0
  while kill -0 "$build" 2>/dev/null; do
    sleep 1
    now=$(wc -c < "$log")
    if ((now == size)); then silent=$((silent + 1)); else size=$now silent=0; fi
    if ((silent >= limit)); then break; fi
  done
  if ((silent < limit)); then
    wait "$build"
    exit
  fi
  echo "::warning::The build hung (try $try)"
  if [[ ${RUNNER_OS:-} == Windows ]]; then
    taskkill //F //T //IM swift-build.exe || true
  fi
  kill -9 -- "-$build" 2>/dev/null
  wait "$build" 2>/dev/null
  rm -rf .build
done
exit 1
