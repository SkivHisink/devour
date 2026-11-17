ARG DEVOUR_UBUNTU_BASE=ubuntu@sha256:3b06811b2afd352be909dd088a004166d665dc76d38b13eada33522a9d915c6f
FROM ${DEVOUR_UBUNTU_BASE}

# Privileged runtime acceptance is intentionally separate from the compiler
# image. This image supplies a real system bus, PolicyKit, systemd-resolved,
# /dev/net/tun tooling, netlink utilities, and nftables on the selected
# supported Ubuntu baseline identified by an immutable manifest digest. The
# Devour TGZ is installed only when the verifier runs.
ENV DEBIAN_FRONTEND=noninteractive \
    container=docker \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

RUN apt-get update \
    && resolved_package='' \
    && if apt-cache show systemd-resolved >/dev/null 2>&1; then \
        resolved_package=systemd-resolved; \
    fi \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        dbus \
        iproute2 \
        iputils-ping \
        libnftables1 \
        nftables \
        policykit-1 \
        procps \
        socat \
        systemd \
        tar \
        wireguard-tools \
        ${resolved_package} \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* \
    && systemctl mask \
        console-getty.service \
        getty@.service \
        systemd-logind.service

# System dependencies of the deployed Qt libraries are intentionally supplied
# by the supported distro baseline rather than duplicated in the application
# TGZ. Keep this list aligned with CPACK_DEBIAN_PACKAGE_DEPENDS: the TGZ runtime
# proof must exercise the same closure that a clean DEB install resolves. The
# Ubuntu container base also suppresses service starts through policy-rc.d.
# This image deliberately boots systemd as PID 1 and exercises package
# postinst/prerm service transitions, so retaining that container-build policy
# would turn the lifecycle proof into a false failure.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libbrotli1 \
        libdbus-1-3 \
        libegl1 \
        libfontconfig1 \
        libfreetype6 \
        libgl1 \
        libglib2.0-0 \
        libgssapi-krb5-2 \
        libpcre2-16-0 \
        libpng16-16 \
        libsecret-1-0 \
        libwayland-client0 \
        libwayland-cursor0 \
        libwayland-egl1 \
        libx11-6 \
        libx11-xcb1 \
        libxcb1 \
        libxcb-cursor0 \
        libxcb-glx0 \
        libxcb-icccm4 \
        libxcb-image0 \
        libxcb-keysyms1 \
        libxcb-randr0 \
        libxcb-render0 \
        libxcb-render-util0 \
        libxcb-shape0 \
        libxcb-shm0 \
        libxcb-sync1 \
        libxcb-xfixes0 \
        libxcb-xkb1 \
        libxkbcommon0 \
        libxkbcommon-x11-0 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /usr/sbin/policy-rc.d

STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
