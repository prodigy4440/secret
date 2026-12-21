#!/bin/sh
set -eu
name="smoke/$(uuidgen)"
echo 'Enter the disposable word demo at the prompt.'
secret set "$name"
trap 'secret delete "$name" --yes' EXIT
secret list smoke/ | grep -Fx "$name"
secret run --env SAMPLE="$name" -- /bin/sh -c 'test "$SAMPLE" = demo'
echo 'Keychain and command injection passed.'
