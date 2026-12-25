#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
cli="${1:-./secret}"
[[ -x $cli ]] || { echo "Pass the path to the candidate executable." >&2; exit 1; }
[[ "$("$cli" version)" = 'secret 0.8.3' ]] || { echo "Expected the v0.8.3 candidate." >&2; exit 1; }
name="smoke/$(uuidgen)"
"$cli" generate "$name" --login
cleanup() {
  "$cli" delete "$name" --yes || echo "Cleanup required for $name" >&2
}
trap cleanup EXIT
echo 'Touch ID prompt 1 of 5: APPROVE to protect a disposable entry.'
"$cli" protect "$name"
echo 'Touch ID prompt 2 of 5: APPROVE to replace its value. Then type demo and press Return.'
"$cli" rotate "$name"
"$cli" info "$name" | grep -Fx 'CLI policy touch'
echo 'Touch ID prompt 3 of 5: CANCEL to check denial.'
if "$cli" get "$name" >/dev/null; then
  echo 'Expected cancellation. No credential was displayed.' >&2
  exit 1
fi
"$cli" history | grep -F "get $name denied" >/dev/null
echo 'Touch ID prompts 4 and 5 of 5: APPROVE both to use the value, then remove protection.'
unset SAMPLE
"$cli" run --env SAMPLE="$name" -- /bin/sh -c 'test "$SAMPLE" = demo'
"$cli" unprotect "$name" --yes
"$cli" info "$name" | grep -Fx 'CLI policy default'
"$cli" delete "$name" --yes
trap - EXIT
if "$cli" exists "$name"; then exit 1; else test "$?" -eq 2; fi
echo 'Rotation, cancellation, injection, protection removal and cleanup passed.'
