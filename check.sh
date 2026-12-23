#!/bin/sh
set -eu
cd "$(dirname "$0")"
# Other systems share this part, so it may use only what they have too.
if grep -nE '^ *(@[A-Za-z_]+ )*(package |private |internal )?import ' Sources/VaultCore/*.swift |
  grep -vE 'import (CryptoKit|Foundation)$'; then
  echo "Sources/VaultCore may import only CryptoKit and Foundation." >&2
  exit 1
fi
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
swift test --disable-sandbox -debug-info-format none
