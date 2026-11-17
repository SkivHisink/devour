FROM ubuntu@sha256:3b06811b2afd352be909dd088a004166d665dc76d38b13eada33522a9d915c6f

# Oldest supported Linux runtime baseline. Keep this image separate from the
# distro-Qt local-compatibility image: binaries produced here must remain
# runnable on Ubuntu 22.04 as well as newer supported distributions.
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get --download-only install -y --no-install-recommends \
        binutils \
        build-essential \
        ca-certificates \
        curl \
        dbus \
        file \
        git \
        iproute2 \
        libatspi2.0-dev \
        libdbus-1-dev \
        libegl-dev \
        libfontconfig1-dev \
        libfreetype-dev \
        libgl-dev \
        libglib2.0-dev \
        libnftables-dev \
        libwayland-dev \
        libx11-dev \
        libx11-xcb-dev \
        libxcb-cursor-dev \
        libxcb-glx0-dev \
        libxcb-icccm4-dev \
        libxcb-image0-dev \
        libxcb-keysyms1-dev \
        libxcb-randr0-dev \
        libxcb-render-util0-dev \
        libxcb-shape0-dev \
        libxcb-shm0-dev \
        libxcb-sync-dev \
        libxcb-util-dev \
        libxcb-xfixes0-dev \
        libxcb1-dev \
        libxi-dev \
        libxkbcommon-dev \
        libxkbcommon-x11-dev \
        libxrender-dev \
        ninja-build \
        patch \
        patchelf \
        perl \
        pkg-config \
        python3 \
        tar \
        unzip \
        xz-utils \
        zip

# Docker Desktop can spend minutes waiting for an ext4 journal commit for
# every dpkg transaction. The build image does not need maintainer scripts:
# extract the exact resolved package payload into a staging root, then merge
# legacy /bin, /sbin, and /lib entries into their Ubuntu usrmerge locations.
RUN set -eux; \
    mkdir -p /opt/devour-package-root; \
    for archive in /var/cache/apt/archives/*.deb; do \
        dpkg-deb -x "${archive}" /opt/devour-package-root; \
    done; \
    cp -a /opt/devour-package-root/usr/. /usr/; \
    if [ -d /opt/devour-package-root/bin ]; then \
        cp -a /opt/devour-package-root/bin/. /usr/bin/; \
    fi; \
    if [ -d /opt/devour-package-root/sbin ]; then \
        cp -a /opt/devour-package-root/sbin/. /usr/sbin/; \
    fi; \
    if [ -d /opt/devour-package-root/lib ]; then \
        cp -a /opt/devour-package-root/lib/. /usr/lib/; \
    fi; \
    if [ -d /opt/devour-package-root/etc ]; then \
        cp -a /opt/devour-package-root/etc/. /etc/; \
    fi; \
    ldconfig; \
    update-ca-certificates; \
    # The payload-only installation intentionally skips package maintainer
    # scripts, including the ca-certificates postinst that normally creates
    # this bundle.  Generate it explicitly so pinned HTTPS tool downloads keep
    # full certificate verification instead of requiring an insecure bypass.
    find /usr/share/ca-certificates/mozilla -type f -name '*.crt' -print \
        | sort \
        | xargs cat > /etc/ssl/certs/ca-certificates.crt; \
    test -s /etc/ssl/certs/ca-certificates.crt; \
    rm -rf \
        /opt/devour-package-root \
        /var/cache/apt/archives/*.deb \
        /var/lib/apt/lists/*

WORKDIR /workspace
CMD ["sleep", "infinity"]
