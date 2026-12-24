# LinuxPackages/package.sh gives the version, and a finished folder as `tree`.
Name: secret
Version: %{given_version}
Release: 1
Summary: Keeps credentials away from other programs
License: MIT
URL: https://github.com/prodigy4440/secret
# One static program, so nothing has to be looked for in it.
AutoReqProv: no
Requires: systemd >= 250
Requires: shadow-utils
# Without it, systemd cannot use the security chip.
Requires: tpm2-tss
# For approvals with a security key or a finger. Each is only needed for that way.
Recommends: fido2-tools
Recommends: fprintd

%description
An isolated service keeps credentials, and gives them to commands and coding
agents only after the user has approved it.

%install
cp -a %{tree}/. %{buildroot}/

# The files in use are not part of the package, so that an update that fails can go back.
%post
/usr/libexec/secret/package/secret service package-install

%preun
if [ "$1" = 0 ]; then /usr/libexec/secret/package/secret service package-remove; fi

%files
%license /usr/share/licenses/secret/LICENSE
/usr/bin/secret
%dir /usr/libexec/secret
/usr/libexec/secret/package
/usr/share/bash-completion/completions/secret
/usr/share/fish/vendor_completions.d/secret.fish
/usr/share/zsh/site-functions/_secret
/usr/share/secret
