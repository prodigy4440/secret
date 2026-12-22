#!/bin/bash
# Tests the title check.
set -euo pipefail
cd "$(dirname "$0")"
file=$(mktemp)
trap 'rm -f "$file"' EXIT
expect() {
  local want=$1 got=pass
  printf '%s\n' "$2" > "$file"
  ./commit-msg "$file" 2>/dev/null || got=fail
  [[ $got = "$want" ]] || { echo "Expected $want: $2" >&2; exit 1; }
}
expect pass 'feat: add a command'
expect pass 'fix(service): hide harmless messages from macOS tools'
expect pass 'feat(cli)!: rename a command'
expect pass 'ci: bump actions/checkout from 4.2.0 to 5.0.0'
expect pass "Merge branch 'main' into fix/example"
expect pass 'fixup! feat: add a command'
expect fail ''
expect fail 'Add a command'
expect fail 'feature: add a command'
expect fail 'Feat: add a command'
expect fail 'feat:add a command'
expect fail 'feat: '
expect fail 'feat(): add a command'
expect fail 'feat: add a command.'
expect fail 'x feat: add a command'
expect fail "feat: $(printf 'a%.0s' {1..100})"
export PULL_REQUEST=1
expect fail 'Merge everything'
expect pass 'feat: add a command'
# A title is text, never a command.
expect pass 'docs: explain $(touch injected) and `touch injected`'
[[ ! -e injected ]] || { echo 'The title was run as a command' >&2; exit 1; }
echo 'Title checks passed'
