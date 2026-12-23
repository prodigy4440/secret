#!/bin/sh
set -eu
cd "$(dirname "$0")"
# Other systems share this part, so it may use only what they have too. Any other line with this word
# is refused as well, even in a comment, so that no spelling gets past.
if grep -rnE --include='*.swift' '(^|[[:space:];])import[[:space:]]' Sources/VaultCore |
  grep -vE ':[0-9]+:(import (Foundation|Argon2)|  import (Crypto|CryptoKit|CommonCrypto))$'; then
  echo "Sources/VaultCore may import only Foundation, Argon2, CryptoKit and Crypto." >&2
  exit 1
fi
(cd Sources/Argon2 && shasum -a 256 -c --quiet SHA256SUMS) || {
  echo "Sources/Argon2 must stay exactly as its authors published it." >&2
  exit 1
}
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
swift test --disable-sandbox --parallel -debug-info-format none
