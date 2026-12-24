# Starts systemd with a simulated security chip, for Integration/linux.sh on a computer that is not Linux:
#   docker build -t linux-check Integration/linux
#   docker run -d --name linux-check --cgroupns=private --cap-add SYS_ADMIN --cap-add NET_ADMIN --cap-add SYS_PTRACE \
#     --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
#     --security-opt writable-cgroups=true --tmpfs /run linux-check
#   tar --exclude=.git --exclude=.build -cf - . | docker exec -i linux-check tar -xf - -C /src
#   docker exec linux-check Integration/linux.sh --disposable
FROM swift:6.4.4-noble
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y systemd systemd-sysv swtpm \
  swtpm-tools tpm2-tools openssl libtss2-esys-3.0.2-0t64 libtss2-rc0t64 libtss2-tcti-swtpm0t64
RUN systemctl mask systemd-logind.service console-getty.service systemd-udevd.service
RUN mkdir /src
WORKDIR /src
# The first one tells systemd where the chip is. The second lets it hand keys to a service.
ENV SYSTEMD_TPM2_DEVICE=swtpm:path=/var/lib/linux-check-chip
CMD ["/bin/sh", "-c", "mount --make-rshared / && exec /sbin/init"]
