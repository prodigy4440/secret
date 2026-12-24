#!/bin/sh
set -eu
cd "$(dirname "$0")"
# Other systems share this part, so it may use only what they have too. Any other line with this word
# is refused as well, even in a comment, so that no spelling gets past.
if grep -rnE --include='*.swift' '(^|[[:space:];])import[[:space:]]' Sources/VaultCore |
  grep -vE ':[0-9]+:(import (Foundation|Argon2)|  import (Crypto|CryptoKit|CommonCrypto|FoundationNetworking))$'; then
  echo "Sources/VaultCore may import only Foundation, FoundationNetworking, Argon2, CryptoKit and Crypto." >&2
  exit 1
fi
# The commands reach each system only through its own part, which System.swift chooses.
if grep -rnE --include='*.swift' '^ *(@[_a-z]+ +)*import +[A-Z]' Sources/secret |
  grep -vE '^Sources/secret/System\.swift:|:[0-9]+: *import (Foundation|VaultCore)$'; then
  echo "Sources/secret may import only Foundation and VaultCore, except in System.swift." >&2
  exit 1
fi
(cd Sources/Argon2 && shasum -a 256 -c --quiet SHA256SUMS) || {
  echo "Sources/Argon2 must stay exactly as its authors published it." >&2
  exit 1
}
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
swift test --disable-sandbox --parallel -debug-info-format none
