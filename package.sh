#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
version=$(cat VERSION)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
options=("$@" -c release -debug-info-format none --arch arm64 --arch x86_64 --scratch-path .build/universal)
swift build "${options[@]}"
bin=$(swift build "${options[@]}" --show-bin-path)
if [[ ! -x "$bin/secret" ]]; then
  # Older SwiftPM XCBuild versions use the Apple products directory.
  bin=.build/universal/apple/Products/Release
fi
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
name="secret-$version-macos-universal"
root="$stage/$name"
mkdir -p "$root/skills/secret" "$root/extension" dist
install -m 755 "$bin/secret" "$root/secret"
cp LICENSE README.md smoke.sh verify-protection.sh "$root/"
cp skills/secret/SKILL.md "$root/skills/secret/"
cp extension/manifest.json extension/background.js "$root/extension/"
install -m 755 install-binary.sh "$root/install.sh"
# The hardened runtime stops other programs inserting libraries or attaching a debugger.
codesign --force --sign - --timestamp=none --options runtime "$root/secret"
codesign --verify --strict --all-architectures "$root/secret"
architectures=$(lipo -archs "$root/secret")
for arch in arm64 x86_64; do
  grep -qw "$arch" <<< "$architectures"
done
[ "$("$root/secret" version)" = "secret $version" ]
COPYFILE_DISABLE=1 tar -czf "dist/$name.tar.gz" -C "$stage" "$name"
cd dist
shasum -a 256 "$name.tar.gz" > "$name.tar.gz.sha256"
shasum -a 256 -c "$name.tar.gz.sha256"
