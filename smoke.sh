#!/bin/sh
set -eu
name="smoke/$(uuidgen)"
fail() {
  echo "Smoke test failed: $1" >&2
  exit 1
}
secret generate "$name" 32 --login || fail "create disposable credential"
trap 'secret delete "$name" --yes || echo "Cleanup failed for $name" >&2' EXIT
secret exists "$name" || fail "find credential"
# Compare independent reads inside the child. Never print the generated value.
unset SAMPLE
secret get "$name" | secret run --env SAMPLE="$name" -- /bin/sh -c '
  IFS= read -r expected || exit 10
  [ "${#expected}" = 32 ] || exit 11
  [ "${SAMPLE+x}" = x ] || exit 12
  [ "$SAMPLE" = "$expected" ] || exit 13
' || {
  case $? in
    10) fail "read credential from Keychain" ;;
    11) fail "unexpected generated length" ;;
    12) fail "environment variable missing" ;;
    13) fail "injected value differs from stored value" ;;
    *) fail "launch command with credential" ;;
  esac
}
secret delete "$name" --yes || fail "delete disposable credential"
trap - EXIT
if secret exists "$name"; then
  fail "credential still present after deletion"
else
  [ "$?" -eq 2 ] || fail "verify deletion"
fi
echo 'Keychain and command injection passed.'
