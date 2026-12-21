#!/bin/bash
set -eu
cd "$(dirname "$0")"
terminal_test="$PWD/Integration/terminal.py"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
echo "Building fixture executable"
swiftc -I Sources/Prompt/include Integration/Fixture.swift Sources/secret/{secret,Extras,Policy,Broker,Preflight,Agents,Project}.swift -o "$work/secret"
echo "Checking metadata and injection"
cd "$work"
export PATH="$work:$PATH"
[ "$(secret list fixture/dev)" = fixture/dev ]
[ "$(secret search BROKER)" = fixture/broker ]
secret run --env SAMPLE=fixture/dev -- /bin/sh -c 'test "$SAMPLE" = fixture-value'
secret init dev --env SAMPLE=fixture/dev
if secret init 2>error; then exit 1; fi
if secret add fixture/new </dev/null 2>error; then exit 1; fi
echo "Checking pseudo-terminal interaction"
python3 "$terminal_test"
echo "Checking profiles and broker denial"
secret run dev -- /bin/sh -c 'test "$SAMPLE" = fixture-value'
if secret run --env SAMPLE=fixture/broker -- /usr/bin/true 2>error; then exit 1; fi
grep -q 'Broker-only entry' error
printf 'TOKEN=fixture-value\n' > .env
secret import .env fixture > preview
grep -qx 'fixture/TOKEN' preview
if grep -q fixture-value preview; then exit 1; fi
secret completions bash | /bin/bash -n
secret completions zsh | /bin/zsh -n
[ "$(secret list fixture/dev --json)" = '["fixture/dev"]' ]
[ "$(secret search BROKER --json)" = '["fixture/broker"]' ]
[ "$(secret exists fixture/dev --json)" = '{"exists":true}' ]
secret exists fixture/missing --json > result && exit 1 || [ "$?" = 2 ]
grep -Fxq '{"exists":false}' result
secret exists ../invalid > result 2>error && exit 1 || [ "$?" = 1 ]
[ "$(secret validate dev --json)" = '{"brokerOnly":[],"missing":[]}' ]
printf 'BAD="fixture/broker"\nKEY="fixture/missing"\n' >> .secret.toml
secret validate dev --json > result && exit 1 || [ "$?" = 2 ]
grep -Fxq '{"brokerOnly":["fixture/broker"],"missing":["fixture/missing"]}' result
echo "Checking diagnostics and generation"
secret doctor --json > result
grep -q '"keychain":true' result
[ "$(secret generate fixture/new)" = 'Saved fixture/new' ]
if secret generate fixture/dev > result 2>error; then exit 1; fi
secret edit fixture/dev --description demo
[ "$(secret run --env SAMPLE=fixture/dev -- /bin/echo --json)" = '--json' ]
echo "Checking agent discovery"
secret agents list --json > agents.json
grep -q '"name":"orca","skill":"hosted"' agents.json
if secret setup </dev/null > result 2>error; then exit 1; fi
grep -q 'interactive terminal' error
echo "Fixture integration passed"
