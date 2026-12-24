#!/bin/bash
# Builds the test version of secret, without the Keychain or Touch ID.
# Usage: build.sh OUTPUT [SOURCE_FOLDER]
set -euo pipefail
output=$1
cd "${2:-$(dirname "$0")/..}"
shopt -s extglob
objects=$(mktemp -d)
trap 'rm -rf "$objects"' EXIT
# The same parts as in Package.swift. Integration/ has its own version of the files left out here.
part() { # name, source files
  local name=$1
  shift
  swiftc -D FIXTURE -package-name secret -module-name "$name" -parse-as-library -static -emit-library \
    -emit-module -emit-module-path "$objects/$name.swiftmodule" -I "$objects" -I Sources/Prompt/include \
    -I Sources/Argon2/include "$@" -o "$objects/lib$name.a"
}
for file in Sources/Argon2/src/*.c Sources/Argon2/src/blake2/*.c; do
  clang -O2 -c -DARGON2_NO_THREADS -I Sources/Argon2/include -I Sources/Argon2/src "$file" \
    -o "$objects/argon2-$(basename "$file" .c).o"
done
ar -rcs "$objects/libArgon2.a" "$objects"/argon2-*.o
part VaultCore Sources/VaultCore/*.swift
part VaultUnix Sources/VaultUnix/*.swift
part VaultMac Integration/{Fixture,SoftwareKeys}.swift Sources/VaultMac/!(Store|Review|Platform|PassphraseWindow).swift
swiftc -D FIXTURE -package-name secret -module-name secret -parse-as-library -I "$objects" \
  -I Sources/Prompt/include -I Sources/Argon2/include -L "$objects" -lVaultMac -lVaultUnix -lVaultCore -lArgon2 \
  Integration/Hooks.swift Sources/secret/!(Hooks).swift -o "$output"
codesign --force --sign - --timestamp=none --options runtime "$output" 2>/dev/null
