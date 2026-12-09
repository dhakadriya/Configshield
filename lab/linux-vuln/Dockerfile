# Deliberately MISCONFIGURED Ubuntu server for ConfigShield testing. Never expose it to a real network.
FROM ubuntu:22.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server sudo vsftpd telnetd cron && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd
RUN useradd -m -s /bin/bash auditor && echo 'auditor:auditor123' | chpasswd && echo 'root:toor' | chpasswd \
 && useradd -o -u 0 -g 0 -M -s /bin/bash backdoor \
 && echo 'auditor ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/auditor && chmod 0440 /etc/sudoers.d/auditor
RUN sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/; s/^#\?PasswordAuthentication.*/PasswordAuthentication yes/; s/^#\?X11Forwarding.*/X11Forwarding yes/' /etc/ssh/sshd_config \
 && echo 'MaxAuthTries 10' >> /etc/ssh/sshd_config \
 && sed -i 's/^anonymous_enable=.*/anonymous_enable=YES/' /etc/vsftpd.conf \
 && chmod 644 /etc/shadow /etc/crontab && touch /etc/app.conf && chmod 666 /etc/app.conf
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
