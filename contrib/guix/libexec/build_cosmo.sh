#!/usr/bin/env bash
# Copyright (c) The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit.
#
# Build Actually Portable Executables with Cosmopolitan Libc: Bitcoin Core is
# built separately for x86_64 and aarch64, then each pair of executables is
# joined into one file with apelink.
export LC_ALL=C.UTF-8
set -o errexit -o pipefail

# shellcheck source=setup.sh
source "$(dirname "${BASH_SOURCE[0]}")/setup.sh"

COSMOCC="$(store_path cosmopolitan-toolchain)"

BASE_CACHE="${BASE_CACHE:-$PWD/depends/built}/GUIX/BUILD"

HOST_CFLAGS="-O2 -g"
HOST_CFLAGS+=$(find /gnu/store -maxdepth 1 -mindepth 1 -type d -exec echo -n " -ffile-prefix-map={}=/usr" \;)
HOST_CFLAGS+=" -fdebug-prefix-map=${DISTSRC}/src=."
HOST_CXXFLAGS="$HOST_CFLAGS"

mkdir -p "$DISTSRC"
(
    cd "$DISTSRC"

    # Extract the source tarball
    tar --strip-components=1 -xf "${GIT_ARCHIVE}"

    for arch in x86_64 aarch64; do
        # A distinct vendor keeps the depends prefix separate from the
        # $arch-linux-gnu one.
        depends_host="${arch}-cosmo-linux-gnu"
        t="${COSMOCC}/bin/${arch}"

        case "$arch" in
            x86_64) arch_flags="" ;;
            # Overrides the build system's -mbranch-protection=standard (so it
            # must come after it, in APPEND_*FLAGS). Cosmopolitan's unwinder
            # can't unwind through PAC-signed frames, so exceptions wouldn't be
            # caught.
            aarch64) arch_flags="-mbranch-protection=none" ;;
        esac

        # The single-architecture compilers define __linux__, which would
        # enable Linux-only code in an executable that runs on every OS.
        make -C "${BASEPREFIX}" --jobs="$JOBS" HOST="$depends_host" \
            ${V:+V=1} \
            ${SOURCES_PATH+SOURCES_PATH="$SOURCES_PATH"} \
            ${BASE_CACHE+BASE_CACHE="$BASE_CACHE"} \
            NO_QT=1 NO_WALLET=1 NO_ZMQ=1 NO_USDT=1 NO_IPC=1 \
            CC="${t}-unknown-cosmo-cc -U__linux__" CXX="${t}-unknown-cosmo-c++ -U__linux__" \
            AR="${t}-linux-cosmo-ar" RANLIB="${t}-linux-cosmo-ranlib" NM="${t}-linux-cosmo-nm" \
            STRIP="${t}-linux-cosmo-strip" OBJCOPY="${t}-linux-cosmo-objcopy" OBJDUMP="${t}-linux-cosmo-objdump"

        # _LIBCPP_WORKAROUND_OBJCXX_COMPILER_INTRINSICS stops libc++ from using
        # compiler builtins (such as __add_pointer) that GCC rejects there.
        # -fno-devirtualize-speculatively: with GCC, libc++ marks its internal
        # functions always_inline, and speculative devirtualization can turn
        # std::function's virtual __clone() call into a recursive one, which
        # can't be inlined.
        # -fno-stack-protector overrides the build system's
        # -fstack-protector-all, as Cosmopolitan has no __stack_chk_fail.
        # -Wl,-z,noseparate-code overrides the build system's
        # -Wl,-z,separate-code, which gives aarch64 executables overlapping
        # segments, which apelink rejects.
        # Tests are disabled, as Boost.Test's signal reporting uses signal
        # codes (SI_USER, ...) as case labels, and a stock GCC can't build
        # that for Cosmopolitan (cosmocc's GCC rewrites it, -fportcosmo).
        env CFLAGS="${HOST_CFLAGS}" CXXFLAGS="${HOST_CXXFLAGS}" \
        cmake -S . -B "build-${arch}" \
              --toolchain "${BASEPREFIX}/${depends_host}/toolchain.cmake" \
              -DBUILD_BENCH=OFF \
              -DBUILD_FUZZ_BINARY=OFF \
              -DBUILD_GUI=OFF \
              -DBUILD_TESTS=OFF \
              -DCMAKE_INSTALL_PREFIX="${DISTSRC}/installed-${arch}" \
              -DCMAKE_SKIP_RPATH=TRUE \
              -DWITH_CCACHE=OFF \
              -DAPPEND_CPPFLAGS=-D_LIBCPP_WORKAROUND_OBJCXX_COMPILER_INTRINSICS \
              -DAPPEND_CFLAGS="${arch_flags}" \
              -DAPPEND_CXXFLAGS="-fno-devirtualize-speculatively -fno-stack-protector ${arch_flags}" \
              -DAPPEND_LDFLAGS="-Wl,--gc-sections -Wl,-z,noseparate-code"

        cmake --build "build-${arch}" -j "$JOBS"
        cmake --install "build-${arch}"
    done

    # Everything except the executables is the same for both architectures.
    mkdir -p "$(dirname "$INSTALLPATH")"
    cp -R installed-x86_64 "$INSTALLPATH"
    for dir in bin libexec; do
        [ -d "installed-x86_64/${dir}" ] || continue
        for exe in "installed-x86_64/${dir}"/*; do
            name="$(basename "$exe")"
            out="${INSTALLPATH}/${dir}/${name}"
            # Keep the executables as debug files. apelink only copies their
            # loadable segments and zip assets, so they aren't stripped first
            # (strip moves the zip's end record away from the end of the file).
            for arch in x86_64 aarch64; do
                cp "installed-${arch}/${dir}/${name}" "${out}.${arch}.dbg"
            done
            "${COSMOCC}/bin/apelink" -V -1 \
                -l "${COSMOCC}/bin/ape-x86_64.elf" \
                -l "${COSMOCC}/bin/ape-aarch64.elf" \
                -M "${COSMOCC}/bin/ape-m1.c" \
                -o "$out" "installed-x86_64/${dir}/${name}" "installed-aarch64/${dir}/${name}"
        done
    done
)

rm -rf "$DISTSRC"/build-* "$DISTSRC"/installed-*

# shellcheck source=package.sh
source "$(dirname "${BASH_SOURCE[0]}")/package.sh"
