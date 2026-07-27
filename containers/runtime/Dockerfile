FROM debian:bookworm-slim

ARG DEBIAN_FRONTEND=noninteractive

RUN dpkg --add-architecture i386 \
    && apt-get update \
    && apt-get install --yes --no-install-recommends \
        ca-certificates \
        coreutils \
        strace \
        wine \
        wine64 \
        wine32:i386 \
    && rm -rf /var/lib/apt/lists/*

COPY --chmod=0555 entrypoint.sh /usr/local/bin/flence-runtime

ENV HOME=/scratch \
    TMPDIR=/scratch/tmp \
    WINEDEBUG=-all \
    WINEPREFIX=/scratch/wine

USER 65534:65534
WORKDIR /scratch
ENTRYPOINT ["/usr/local/bin/flence-runtime"]
