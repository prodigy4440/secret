# systemd with a simulated security chip, for Integration/linux-container.sh.
FROM swift:6.4.4-noble
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y systemd systemd-sysv dbus libpam-systemd swtpm \
  swtpm-tools tpm2-tools openssl strace python3 python3-cryptography ca-certificates rpm fido2-tools fprintd polkitd sudo \
  libsecret-tools gnome-keyring \
  libtss2-esys-3.0.2-0t64 libtss2-rc0t64 libtss2-tcti-swtpm0t64
# For programs that are one file. The network code of Swift cannot be linked that way with Ubuntu's own library.
RUN swift sdk install --checksum 3360d7f1266fa76c74dd5ab91faab000486d536b3fcebea7166e36580c398e2c \
  https://download.swift.org/swift-6.4.4-release/static-sdk/swift-6.4.4-RELEASE/swift-6.4.4-RELEASE_static-linux-0.1.0.artifactbundle.tar.gz
RUN systemctl mask console-getty.service systemd-udevd.service
RUN mkdir /src
WORKDIR /src
# The first one tells systemd where the chip is. The second lets it hand keys to a service.
ENV SYSTEMD_TPM2_DEVICE=swtpm:path=/var/lib/linux-check-chip
CMD ["/bin/sh", "-c", "mount --make-rshared / && exec /sbin/init"]
