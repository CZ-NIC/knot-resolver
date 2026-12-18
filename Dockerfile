# SPDX-License-Identifier: GPL-3.0-or-later

# Intermediate container for build
FROM debian:13 AS build

RUN apt-get update -qq && \
    apt-get -qqq -y install \
        apt-transport-https ca-certificates wget \
        pipx devscripts && \
    pipx install apkg

RUN wget -O /usr/share/keyrings/cznic-labs-pkg.gpg https://pkg.labs.nic.cz/gpg && \
    echo "deb [signed-by=/usr/share/keyrings/cznic-labs-pkg.gpg] https://pkg.labs.nic.cz/knot-resolver trixie main" \
        > /etc/apt/sources.list.d/cznic-labs-knot-resolver.list && \
    apt-get update -qq

COPY . /source

RUN cd /source && \
    export PATH="$PATH:/root/.local/bin" && \
    git submodule update --init --recursive && \
    git config --global user.name "Docker Build" && \
    git config --global user.email docker-build@knot-resolver && \
    \
    /root/.local/bin/apkg build-dep -y && \
    /root/.local/bin/apkg build

# Real container
FROM debian:13-slim AS runtime

RUN apt-get update -qq && \
    apt-get -qqq -y install --no-install-recommends \
        adduser \
        apt-transport-https \
        ca-certificates \
        libcap2-bin \
        util-linux && \
    rm -rf /var/lib/apt/lists/*

# Create dedicated user and group
RUN addgroup --system knot-resolver && \
    adduser --system --no-create-home \
        --ingroup knot-resolver knot-resolver

COPY --from=build \
    usr/share/keyrings/cznic-labs-pkg.gpg \
    /usr/share/keyrings/cznic-labs-pkg.gpg
COPY --from=build \
    /etc/apt/sources.list.d/cznic-labs-knot-resolver.list \
    /etc/apt/sources.list.d/cznic-labs-knot-resolver.list

RUN apt-get update -qq && \
    apt-get upgrade -qq

COPY --from=build /source/pkg/pkgs/debian-13 /pkg

# install resolver, minimize image and prepare config directory
RUN apt-get install -y /pkg/*/*.deb && \
    rm -r /pkg && \
    apt-get remove -y -qq curl gnupg2 && \
    apt-get autoremove -y && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

# Copy default configuration (read-only, owned by root)
COPY etc/config/config.example.docker.yaml /etc/knot-resolver/config.yaml

LABEL cz.knot-resolver.vendor="CZ.NIC"
LABEL maintainer="knot-resolver-users@lists.nic.cz"

# Export plain DNS, DoT, DoH and management interface
EXPOSE 53/udp 53/tcp 443/tcp 853/tcp 5000/tcp

# prepare directories
RUN install -d -o knot-resolver -g knot-resolver -m 0750 \
    /var/lib/knot-resolver \
    /var/cache/knot-resolver \
    /run/knot-resolver
    
# Prepare shared volumes
VOLUME /etc/knot-resolver
VOLUME /var/cache/knot-resolver

RUN setcap 'cap_net_bind_service=+ep' "$(command -v kresd)"

USER knot-resolver:knot-resolver

ENTRYPOINT ["/usr/bin/knot-resolver"]
CMD ["-c", "/etc/knot-resolver/config.yaml"]