#!/bin/bash
set -eu
cd "$(dirname "$0")"
terminal_test="$PWD/Integration/terminal.py"
mcp_test="$PWD/Integration/mcp.py"
action_test="$PWD/Integration/actions.py"
completion_test="$PWD/Integration/completion.py"
backup_test="$PWD/Integration/backup.py"
isolated_test="$PWD/Integration/isolated.py"
agents_test="$PWD/Integration/agents.py"
no_chip_test="$PWD/Integration/nochip.py"
privacy_test="$PWD/Integration/privacy.py"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
echo "Building fixture executable"
Integration/build.sh "$work/secret"
echo "Checking metadata and injection"
cd "$work"
export PATH="$work:$PATH"
# This Mac may have the real service. These tests must not depend on it or reach it.
export FIXTURE_SERVICE=none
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
echo "Checking that a launched command can be stopped"
python3 - <<'PY'
import signal, subprocess, sys, time
run = ["secret", "run", "--env", "SAMPLE=fixture/dev", "--"]
blocked = "import signal; print(list(signal.pthread_sigmask(signal.SIG_BLOCK, [])))"
result = subprocess.run([*run, sys.executable, "-c", blocked], capture_output=True, text=True)
assert result.stdout == "[]\n", result.stdout
for stop in (signal.SIGINT, signal.SIGTERM):
    # A background shell job ignores Ctrl-C, so restore the normal behaviour first.
    process = subprocess.Popen(
        [*run, "/bin/sleep", "20"],
        preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
    time.sleep(0.5)
    process.send_signal(stop)
    try:
        assert process.wait(3) == -stop
    finally:
        process.kill()
PY
echo "Checking agent discovery"
secret agents list --json > agents.json
grep -q '"name":"orca","skill":"hosted"' agents.json
if secret setup </dev/null > result 2>error; then exit 1; fi
grep -q 'interactive terminal' error
echo "Checking protection and audit outcomes"
secret unprotect fixture/locked --yes 2>error
grep -q 'Fixture confirmation requested' error
for key in fixture/cancel fixture/broker fixture/prod/key fixture/dev; do
  if secret unprotect "$key" --yes 2>error; then exit 1; fi
done
if secret unprotect fixture/locked 2>error; then exit 1; fi
if secret --native get fixture/dev > result 2>error; then exit 1; fi
test ! -s result
secret run --env SAMPLE=fixture/dev -- /bin/echo private-argument >/dev/null
secret history > history
grep -q 'unprotect fixture/locked success$' history
grep -q 'unprotect fixture/cancel denied$' history
grep -q 'run fixture/broker denied$' history
grep -q 'run fixture/dev injected$' history
grep -q 'rotate fixture/missing failed$' history
grep -q 'rotate fixture/locked success$' history
if grep -Eq 'fixture-value|private-argument|replacement|example.invalid|--env|demo' history; then exit 1; fi
python3 "$backup_test"
# The test build can also keep the files of v0.7.0, to test updating and going back.
mkdir plain
(cd plain && export FIXTURE_PLAIN=1 && python3 "$isolated_test" && python3 "$agents_test") > plain/output 2>&1 &
plain=$!
python3 "$isolated_test"
python3 "$agents_test"
python3 "$no_chip_test"
echo "Looking for credentials where they should not be"
python3 "$privacy_test"
wait "$plain" || { cat plain/output; exit 1; }
tail -1 plain/output
python3 "$completion_test"
python3 "$mcp_test"
python3 "$action_test"
mv audit/audit.log audit/old
ln -s old audit/audit.log
if secret history >result 2>error; then exit 1; fi
test ! -s result
echo "Fixture integration passed"
