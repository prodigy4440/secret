#!/bin/bash
# Builds the test version of secret, without the Keychain or Touch ID.
# Usage: build.sh OUTPUT [SOURCE_FOLDER]
set -euo pipefail
output=$1
cd "${2:-$(dirname "$0")/..}"
shopt -s extglob
# Integration/ has its own version of the parts left out here.
swiftc -D FIXTURE -I Sources/Prompt/include Integration/{Fixture,SoftwareKeys}.swift \
  Sources/secret/!(Store|Review|Platform).swift -o "$output"
codesign --force --sign - --timestamp=none --options runtime "$output" 2>/dev/null
