#!/bin/bash
# Checks that the storage code of v0.7.0 can read an entry with the details that v0.8.0 adds, so that
# going back is possible. Uses software keys and a temporary folder. Never the installed service.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git rev-parse -q --verify refs/tags/v0.7.0 >/dev/null || git fetch -q --depth 1 origin refs/tags/v0.7.0:refs/tags/v0.7.0
mkdir "$work/source"
git archive v0.7.0 | tar -x -C "$work/source"
# Its own command line would start instead of the test.
sed -i '' 's/^@main$//' "$work/source/Sources/secret/secret.swift"
cp Integration/older.swift "$work/source/Integration/main.swift"
cd "$work/source"
shopt -s extglob
swiftc -D FIXTURE -I Sources/Prompt/include Integration/{main,Fixture,SoftwareKeys}.swift \
  Sources/secret/!(Store|Review|Platform).swift -o "$work/older"
"$work/older" "$work/vault"
