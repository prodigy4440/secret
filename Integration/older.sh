#!/bin/bash
# Checks that the storage code of v0.7.0 can read an entry with the details that v0.8.0 adds, so that
# going back is possible, and that each version reads the files of the other. Uses software keys and a
# temporary folder. Never the installed service.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git rev-parse -q --verify refs/tags/v0.7.0 >/dev/null || git fetch -q --depth 1 origin refs/tags/v0.7.0:refs/tags/v0.7.0
mkdir "$work/source"
# Not through a pipe, because tar can stop reading before git has written the end.
git archive -o "$work/source.tar" v0.7.0
tar -xf "$work/source.tar" -C "$work/source"
# Its own command line would start instead of the test.
sed -i '' 's/^@main$//' "$work/source/Sources/secret/secret.swift"
cp Integration/older.swift "$work/source/Integration/main.swift"
mkdir "$work/source/Exchange" "$work/new"
cp Integration/exchange.swift "$work/source/Exchange/main.swift"
shopt -s extglob
(
  cd "$work/source"
  old() { # test program, output
    swiftc -D FIXTURE -I Sources/Prompt/include "$1" Integration/{Fixture,SoftwareKeys}.swift \
      Sources/secret/!(Store|Review|Platform).swift -o "$2"
  }
  old Integration/main.swift "$work/older" & first=$!
  old Exchange/main.swift "$work/exchange-old"
  wait "$first"
) & older=$!
options=(-D FIXTURE -D SPLIT -enable-testing -package-name secret -I "$work/new" -I Sources/Prompt/include
  -I Sources/Argon2/include)
for file in Sources/Argon2/src/*.c Sources/Argon2/src/blake2/*.c; do
  clang -O2 -c -DARGON2_NO_THREADS -I Sources/Argon2/include -I Sources/Argon2/src "$file" \
    -o "$work/new/argon2-$(basename "$file" .c).o"
done
ar -rcs "$work/new/libArgon2.a" "$work"/new/argon2-*.o
part() { # name, source files
  swiftc "${options[@]}" -module-name "$1" -parse-as-library -static -emit-library -emit-module \
    -emit-module-path "$work/new/$1.swiftmodule" "${@:2}" -o "$work/new/lib$1.a"
}
part VaultCore Sources/VaultCore/*.swift
part VaultUnix Sources/VaultUnix/*.swift
part VaultMac Integration/{Fixture,SoftwareKeys}.swift Sources/VaultMac/!(Store|Review|Platform|PassphraseWindow).swift
swiftc "${options[@]}" "$work/source/Exchange/main.swift" -L "$work/new" -lVaultMac -lVaultUnix -lVaultCore -lArgon2 \
  -o "$work/exchange-new"
wait "$older"

"$work/older" "$work/vault"
mkdir "$work/from-old" "$work/from-new"
"$work/exchange-old" write "$work/from-old"
"$work/exchange-new" write "$work/from-new"
echo "This version reads the files of v0.7.0"
"$work/exchange-new" read "$work/from-old"
echo "v0.7.0 reads the files of this version"
"$work/exchange-old" read "$work/from-new"
