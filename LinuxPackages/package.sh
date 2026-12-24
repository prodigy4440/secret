#!/bin/bash
# Makes the .deb, the .rpm and the archive from finished programs. Publishes nothing. The same programs
# always give the same files. Needs dpkg-deb and rpmbuild. Integration/linux/Dockerfile has both.
# Usage: package.sh OUTPUT_FOLDER PROGRAM...
# Each program is one static file for Intel or ARM. One of them has to run here, for the completions.
set -euo pipefail
(($# >= 2)) || { echo "Usage: LinuxPackages/package.sh OUTPUT_FOLDER PROGRAM..." >&2; exit 64; }
umask 022
mkdir -p "$1"
output=$(realpath "$1")
shift
programs=()
for program in "$@"; do programs+=("$(realpath "$program")"); done
cd "$(dirname "$0")/.."
# The day of the commit, or a fixed one without git.
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 1767225600)}
export SOURCE_DATE_EPOCH LC_ALL=C TZ=UTC
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

machine() { # program. Its processor, as `uname -m` prints it
  case $(od -An -tx1 -j18 -N2 "$1" | tr -d ' ') in
    3e00) echo x86_64 ;;
    b700) echo aarch64 ;;
    *) echo "$1 is not a program for Intel or ARM" >&2; return 1 ;;
  esac
}
same_time() { find "$1" -exec touch --no-dereference --date="@$SOURCE_DATE_EPOCH" {} +; }

version=
for program in "${programs[@]}"; do
  [[ $(machine "$program") = "$(uname -m)" ]] || continue
  version=$("$program" --version)
  version=${version#secret }
  mkdir "$work/completions"
  for shell in bash zsh fish; do "$program" completions "$shell" >"$work/completions/$shell"; done
done
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "None of the programs runs here" >&2; exit 1; }

release() { # folder, program
  mkdir -p "$1/units"
  install -m 755 "$2" "$1/secret"
  install -m 644 Linux/*.service Linux/*.socket Linux/*.rules "$1/units/"
}

for program in "${programs[@]}"; do
  machine=$(machine "$program")
  case $machine in x86_64) debian=amd64 ;; aarch64) debian=arm64 ;; esac

  name=secret-$version-linux-$machine
  release "$work/tar/$name" "$program"
  mkdir -p "$work/tar/$name/skills/secret"
  cp -R "$work/completions" LICENSE README.md "$work/tar/$name/"
  cp skills/secret/SKILL.md "$work/tar/$name/skills/secret/"
  install -m 755 LinuxPackages/install.sh "$work/tar/$name/install.sh"
  same_time "$work/tar/$name"
  tar --sort=name --owner=0 --group=0 --numeric-owner --format=gnu -C "$work/tar" -cf - "$name" |
    gzip -9n >"$output/$name.tar.gz"

  # What both packages have.
  tree=$work/$machine/common
  release "$tree/usr/libexec/secret/package" "$program"
  mkdir -p "$tree/usr/bin" "$tree/usr/share/fish/vendor_completions.d"
  ln -s ../libexec/secret/secret "$tree/usr/bin/secret"
  install -D -m 644 "$work/completions/bash" "$tree/usr/share/bash-completion/completions/secret"
  install -m 644 "$work/completions/fish" "$tree/usr/share/fish/vendor_completions.d/secret.fish"
  install -D -m 644 skills/secret/SKILL.md "$tree/usr/share/secret/skills/secret/SKILL.md"

  deb=$work/$machine/deb
  cp -a "$tree" "$deb"
  install -D -m 644 "$work/completions/zsh" "$deb/usr/share/zsh/vendor-completions/_secret"
  install -D -m 644 LICENSE "$deb/usr/share/doc/secret/copyright"
  mkdir "$deb/DEBIAN"
  install -m 755 LinuxPackages/deb/* "$deb/DEBIAN/"
  # systemd only suggests the libraries for the security chip, and cannot use it without them. The names
  # are those of Ubuntu 24.04 and Debian 13, and those before.
  cat >"$deb/DEBIAN/control" <<END
Package: secret
Version: $version
Architecture: $debian
Maintainer: Isau Opeyemi AZEEZ <prodigy4440@users.noreply.github.com>
Installed-Size: $(du -sk --apparent-size --exclude=DEBIAN "$deb" | cut -f1)
Depends: systemd (>= 250), passwd, libtss2-esys-3.0.2-0t64 | libtss2-esys-3.0.2-0, libtss2-rc0t64 | libtss2-rc0, libtss2-mu-4.0.1-0t64 | libtss2-mu0, libtss2-tcti-device0t64 | libtss2-tcti-device0
Recommends: fido2-tools, fprintd
Section: utils
Priority: optional
Homepage: https://github.com/prodigy4440/secret
Description: Keeps credentials away from other programs
 An isolated service keeps credentials, and gives them to commands and coding
 agents only after the user has approved it.
END
  same_time "$deb"
  dpkg-deb --root-owner-group -Zxz --build "$deb" "$output/secret_${version}_$debian.deb" >/dev/null

  rpm=$work/$machine/rpm
  cp -a "$tree" "$rpm"
  install -D -m 644 "$work/completions/zsh" "$rpm/usr/share/zsh/site-functions/_secret"
  install -D -m 644 LICENSE "$rpm/usr/share/licenses/secret/LICENSE"
  same_time "$rpm"
  # Nothing may be changed in the finished program, and nothing may tell where or when this ran.
  rpmbuild -bb --quiet --target "$machine-linux" --define "_topdir $work/$machine/build" \
    --define "given_version $version" --define "tree $rpm" --define "_rpmdir $output" \
    --define "_rpmfilename %{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm" --define "debug_package %{nil}" \
    --define "__os_install_post %{nil}" --define "_build_id_links none" --define "_buildhost localhost" \
    --define "use_source_date_epoch_as_buildtime 1" --define "clamp_mtime_to_source_date_epoch 1" \
    --define "_binary_payload w19.zstdio" --define "_licensedir /usr/share/licenses" LinuxPackages/rpm/secret.spec
done

cd "$output"
for file in secret*"$version"*; do
  [[ $file = *.sha256 ]] || sha256sum "$file" >"$file.sha256"
done
sha256sum --quiet -c ./*.sha256
