# xrdp with the xorgxrdp back end on Fedora, for the IronRDP live checks. The session runs a
# bare X desktop (a solid background and an xterm); no desktop environment is needed to measure
# the protocol. Nothing secret is baked into the image: the throwaway password and the TLS key
# and certificate are mounted at run time (see ../servers.sh).
FROM registry.fedoraproject.org/fedora:latest
RUN dnf -y --setopt=install_weak_deps=False install \
        xrdp xorgxrdp xorg-x11-server-Xorg xterm xsetroot xeyes passwd procps-ng \
    && dnf clean all \
    && useradd -m -s /bin/bash tester
COPY xrdp-entrypoint.sh /usr/local/bin/m0-entrypoint
COPY xrdp-startwm.sh /etc/xrdp/m0-startwm.sh
RUN chmod 0755 /usr/local/bin/m0-entrypoint /etc/xrdp/m0-startwm.sh
EXPOSE 3389
ENTRYPOINT ["/usr/local/bin/m0-entrypoint"]
