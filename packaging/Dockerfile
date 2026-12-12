# The toolchain of the portable build (packaging/build-package.sh): a plain
# Debian, whose C and C++ libraries are built for any x86-64 processor.
# A workstation distribution optimised for recent processors (CachyOS: glibc
# for x86-64-v4) cannot provide them: a binary linked statically with its
# libraries stops with "illegal instruction" on a lesser processor.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential pkg-config meson ninja-build python3 python3-pyelftools \
        libnuma-dev curl ca-certificates xz-utils qemu-user \
    && rm -rf /var/lib/apt/lists/*
