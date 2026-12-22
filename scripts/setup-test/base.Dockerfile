# Base image for the setup test: Debian 12 with systemd as PID 1 and the tools the guide needs on the hosts.
FROM debian:12
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus openssh-server openssh-client nginx nftables iproute2 \
      curl ca-certificates openssl procps util-linux netcat-openbsd sudo \
 && apt-get clean && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
