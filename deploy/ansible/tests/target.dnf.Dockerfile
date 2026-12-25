# Test target for Rocky Linux and Alma 9: systemd as PID 1, sshd, python3 for ansible, nftables for the enforcer.
# Used by deploy/ansible/tests/run.sh only. Build argument BASE: rockylinux:9.
ARG BASE
FROM ${BASE}
RUN dnf -y install systemd openssh-server python3 sudo nftables iproute procps-ng ca-certificates \
 && dnf clean all \
 && useradd -m -s /bin/bash ansible \
 && passwd -d ansible \
 && echo 'ansible ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/ansible \
 && chmod 0440 /etc/sudoers.d/ansible \
 && sed -i 's/^UsePAM yes/UsePAM no/' /etc/ssh/sshd_config.d/50-redhat.conf \
 && sed -i -E 's/^account\s+required\s+pam_unix\.so.*/account required pam_permit.so/' /etc/pam.d/system-auth /etc/pam.d/password-auth
# Test only, for Rocky/Alma images: useradd leaves the account locked ("!!"), and sshd refuses locked accounts even
# for key logins. passwd -d unlocks it without a password (key login only). With PAM on, sshd still refused the
# key login in this image, so UsePAM is off for sshd here. Also, pam_unix's account check fails in this container
# ("could not obtain user info" in unix_chkpwd), so sudo refused the ansible user: the account step is pam_permit here.
# The playbook does not depend on any of this; it is a property of the test image only.
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/sbin/init"]
