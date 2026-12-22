# Dropbear on Alpine, for the russh live checks. Throwaway material is mounted at run time.
FROM docker.io/library/alpine:latest
RUN apk add --no-cache dropbear dropbear-convert openssh-sftp-server openssh-client socat bash \
    && adduser -D -s /bin/bash tester
COPY dropbear-entrypoint.sh /usr/local/bin/m0-entrypoint
RUN chmod 0755 /usr/local/bin/m0-entrypoint
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/m0-entrypoint"]
