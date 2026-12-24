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
# Outside a Mac, Swift finds the tests that a class inherits only if the class also has a test of its own. One
# inside #if may be missing there, so it does not count. format.sh makes sure that it is further to the right.
find Tests -name '*.swift' -exec awk '
  function check() { if (name != "" && !found) { print name; failed = 1 } name = "" }
  FNR == 1 { check() }
  { match($0, /^ */); indent = RLENGTH }
  /^ *([@A-Za-z]+ +)*class +[A-Za-z0-9_]+ *:/ && (name == "" || indent <= start) {
    check()
    if ($0 ~ /Tests *:|: *[A-Za-z0-9_.]*Tests[^A-Za-z0-9_]/) { name = FILENAME ": " $0; found = 0; start = indent }
  }
  /^ *([@A-Za-z]+ +)*func +test/ && indent == start + 2 { found = 1 }
  END { check(); exit failed }' {} + || {
  echo "Each of these classes needs a test of its own, or Linux and Windows skip all of its tests." >&2
  exit 1
}
(cd Sources/Argon2 && shasum -a 256 -c --quiet SHA256SUMS) || {
  echo "Sources/Argon2 must stay exactly as its authors published it." >&2
  exit 1
}
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
swift test --disable-sandbox --parallel -debug-info-format none
