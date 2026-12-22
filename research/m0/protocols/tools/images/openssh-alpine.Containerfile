# OpenSSH on Alpine, used for the russh live checks. The Alpine release picks the OpenSSH
# version (latest: current, 3.15: 8.8, 3.12: 8.3, 3.9: 7.9). Nothing secret is baked into the
# image: keys, certificates and the password are mounted at run time (see ../servers.sh).
ARG BASE=docker.io/library/alpine:latest
FROM ${BASE}
RUN apk add --no-cache openssh-server-pam openssh-client openssh-sftp-server openssh-keygen \
        xauth socat bash \
    && adduser -D -s /bin/bash tester
COPY openssh-entrypoint.sh /usr/local/bin/m0-entrypoint
RUN chmod 0755 /usr/local/bin/m0-entrypoint
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/m0-entrypoint"]
