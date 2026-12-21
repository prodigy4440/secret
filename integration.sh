#!/bin/bash
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
swiftc -I Sources/Prompt/include Integration/Fixture.swift Sources/secret/{secret,Extras,Policy,Broker}.swift -o "$work/secret"
cd "$work"
export PATH="$work:$PATH"
[ "$(secret list fixture/dev)" = fixture/dev ]
[ "$(secret search BROKER)" = fixture/broker ]
secret run --env SAMPLE=fixture/dev -- /bin/sh -c 'test "$SAMPLE" = fixture-value'
printf '[dev]\nSAMPLE="fixture/dev"\n' > .secret.toml
secret run dev -- /bin/sh -c 'test "$SAMPLE" = fixture-value'
if secret run --env SAMPLE=fixture/broker -- /usr/bin/true 2>error; then exit 1; fi
grep -q 'Broker-only entry' error
printf 'TOKEN=fixture-value\n' > .env
secret import .env fixture > preview
grep -qx 'fixture/TOKEN' preview
if grep -q fixture-value preview; then exit 1; fi
secret completions bash | /bin/bash -n
secret completions zsh | /bin/zsh -n
echo "Fixture integration passed"
