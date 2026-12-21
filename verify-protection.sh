#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
cli="${1:-./secret}"
[[ -x $cli ]] || { echo "Pass the path to the candidate executable." >&2; exit 1; }
[[ "$("$cli" version)" = 'secret 0.3.0' ]] || { echo "Expected the v0.3.0 candidate." >&2; exit 1; }
name="smoke/$(uuidgen)"
"$cli" generate "$name"
cleanup() {
  "$cli" delete "$name" --yes || echo "Cleanup required for $name" >&2
}
trap cleanup EXIT
"$cli" protect "$name"
echo 'Enter the disposable word demo at the rotation prompt.'
"$cli" rotate "$name"
"$cli" info "$name" | grep -Fx 'CLI policy touch'
echo 'Cancel the next biometric prompt to check denial.'
if "$cli" get "$name" >/dev/null; then
  echo 'Expected cancellation. No credential was displayed.' >&2
  exit 1
fi
"$cli" history | grep -F "get $name denied" >/dev/null
echo 'Approve the next prompts to verify injection, remove protection and clean up.'
unset SAMPLE
"$cli" run --env SAMPLE="$name" -- /bin/sh -c 'test "$SAMPLE" = demo'
"$cli" unprotect "$name" --yes
"$cli" info "$name" | grep -Fx 'CLI policy default'
"$cli" delete "$name" --yes
trap - EXIT
if "$cli" exists "$name"; then exit 1; else test "$?" -eq 2; fi
echo 'Rotation, cancellation, injection, protection removal and cleanup passed.'
