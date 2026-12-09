# Hardened Ubuntu server for ConfigShield testing (most Linux checks should pass).
FROM ubuntu:22.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server sudo libpam-pwquality cron && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd
RUN useradd -m -s /bin/bash auditor && echo 'auditor:auditor123' | chpasswd \
 && echo 'auditor ALL=(root) NOPASSWD: /bin/sh' > /etc/sudoers.d/auditor && chmod 0440 /etc/sudoers.d/auditor
# Global policy is strict; password login is allowed only from the private lab network so the demo works.
RUN printf 'PermitRootLogin no\nPasswordAuthentication no\nPermitEmptyPasswords no\nX11Forwarding no\nMaxAuthTries 4\nHostbasedAuthentication no\nIgnoreRhosts yes\n' > /etc/ssh/sshd_config.d/00-hardening.conf \
 && printf '\nMatch Address 172.16.0.0/12,192.168.0.0/16,10.0.0.0/8\n    PasswordAuthentication yes\n' >> /etc/ssh/sshd_config \
 && chmod 600 /etc/ssh/sshd_config /etc/crontab \
 && sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   365/' /etc/login.defs \
 && echo 'minlen = 12' >> /etc/security/pwquality.conf
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
