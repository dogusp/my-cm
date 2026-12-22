# FreeRDP's shadow server on a virtual X display: the only local server that speaks CredSSP
# (NLA, MS-CSSP) with NTLM, which xrdp does not implement. Used to test IronRDP's CredSSP.
FROM registry.fedoraproject.org/fedora:latest
RUN dnf -y install --setopt=install_weak_deps=False freerdp-server xorg-x11-server-Xvfb xsetroot python3 \
    && dnf clean all
COPY freerdp-shadow-entrypoint.sh /usr/local/bin/m0-entrypoint
COPY ntlm_sam.py /usr/local/bin/m0-ntlm-sam
RUN chmod 0755 /usr/local/bin/m0-entrypoint /usr/local/bin/m0-ntlm-sam
ENTRYPOINT ["/usr/local/bin/m0-entrypoint"]
