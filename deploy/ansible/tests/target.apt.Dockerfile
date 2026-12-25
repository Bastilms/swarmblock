# Test target for Debian and Ubuntu: systemd as PID 1, sshd, python3 for ansible, nftables for the enforcer.
# Used by deploy/ansible/tests/run.sh only. Build argument BASE: debian:12, debian:13 or ubuntu:24.04.
ARG BASE
FROM ${BASE}
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus openssh-server python3 sudo nftables iproute2 procps ca-certificates \
 && apt-get clean && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/bash ansible \
 && echo 'ansible ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/ansible \
 && chmod 0440 /etc/sudoers.d/ansible
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
