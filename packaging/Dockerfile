# The toolchain of the portable build (packaging/build-package.sh): a plain
# Debian, whose C and C++ libraries are built for any x86-64 processor.
# A workstation distribution optimised for recent processors (CachyOS: glibc
# for x86-64-v4) cannot provide them: a binary linked statically with its
# libraries stops with "illegal instruction" on a lesser processor.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential pkg-config meson ninja-build python3 python3-pyelftools \
        libnuma-dev curl ca-certificates xz-utils qemu-user \
    && rm -rf /var/lib/apt/lists/*
