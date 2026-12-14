#!/bin/sh
# Copyright (c) The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit.
#
# Build a cosmocc-compatible toolchain (x86_64 + aarch64) from Cosmopolitan
# Libc sources, using stock GCC/binutils instead of cosmocc's prebuilt GCC.
#
# Cosmopolitan normally builds itself with a downloaded cosmocc, including
# prebuilt helper programs (fixupobj, zipobj, tlscc, ...). Here they are
# bootstrapped instead:
#
#   stage 1: build libc and the helper programs for the build machine, with
#            the helpers replaced by stubs or coreutils;
#   stage 2: rebuild libc for each target with the stage 1 helpers;
#   finally: assemble bin/, include/ and <arch>-linux-cosmo/lib/ in the same
#            layout as a cosmocc release, so cosmocross works unchanged.
#
# Required environment:
#   SRC                 patched Cosmopolitan source tree (built in place)
#   OUT                 output directory
#   BUILD_ARCH          x86_64 or aarch64: the machine running this script
#   X86_64_PREFIX       GCC/binutils prefix targeting x86_64, e.g. x86_64-linux-gnu-
#                       (looked up in PATH unless it contains a directory)
#   AARCH64_PREFIX      GCC/binutils prefix targeting aarch64
# Optional: JOBS
#
# Differences from native builds
#
# Bitcoin Core is compiled as a generic POSIX program (__linux__, __APPLE__ and
# _WIN32 are undefined), so none of the platform specific code is compiled in:
#
#   - Data directory: the default is always $HOME/.bitcoin (or /.bitcoin when
#     HOME is not set). On macOS and Windows, pass -datadir explicitly to share
#     a data directory with a native install.
#   - Durability on macOS: native macOS builds flush with fcntl(F_FULLFSYNC),
#     both in FileCommit() and LevelDB. Under Cosmopolitan, fsync() is used
#     instead, which on macOS does not flush the drive's write cache. A power
#     loss is more likely to corrupt the block or chainstate databases.
#   - No Windows specific code: Cosmopolitan emulates POSIX semantics on top of
#     the Win32 API instead.
#   - SHA256 acceleration: runtime detection of the aarch64 SHA256 extensions
#     is Linux specific, so that implementation is compiled in but never used.
#   - Hardening: the executables are statically linked and not position
#     independent. -fstack-protector-all, -Wl,-z,separate-code and aarch64's
#     -mbranch-protection are disabled (see build_cosmo.sh).
#   - Performance: Cosmopolitan's system call translation and malloc differ
#     from glibc's. Do not use these builds for benchmarking.
set -eu

: "${SRC:?}" "${OUT:?}" "${BUILD_ARCH:?}" "${X86_64_PREFIX:?}" "${AARCH64_PREFIX:?}"
JOBS=${JOBS:-$(nproc)}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# There is no /bin/sh in a Guix build, so generated scripts and make use this.
SH=$(command -v sh)

prefix_for() {
  case $1 in
    x86_64) echo "$X86_64_PREFIX" ;;
    aarch64) echo "$AARCH64_PREFIX" ;;
  esac
}

# Absolute path of a tool from the GCC/binutils for ARCH.
tool() { # arch tool
  command -v "$(prefix_for "$1")$2" || { echo "$(prefix_for "$1")$2 not found" >&2; exit 1; }
}

# Wrap a stock GCC so it behaves like cosmocc's, whatever the GCC enables by
# default: no PIE or stack protector (Cosmopolitan has no __stack_chk_fail), no
# CET or branch protection (Cosmopolitan's unwinder can't handle PAC-signed
# frames), no fortify, no distro warning defaults. Flags passed later still
# override these. -fportcosmo, which only cosmocc's patched GCC understands,
# is dropped.
make_toolchain() { # arch dir
  defaults="-fno-pie -no-pie -fno-stack-protector -fno-stack-clash-protection -U_FORTIFY_SOURCE -Wno-format-security"
  case $1 in
    x86_64) defaults="$defaults -fcf-protection=none" ;;
    aarch64) defaults="$defaults -mbranch-protection=none" ;;
  esac
  mkdir -p "$2"
  for t in gcc g++; do
    cat > "$2/$t" <<EOF
#!$SH
for a; do shift; [ "\$a" = -fportcosmo ] || set -- "\$@" "\$a"; done
exec $(tool "$1" "$t") $defaults "\$@"
EOF
    chmod +x "$2/$t"
  done
  for t in addr2line ar as ld ld.bfd nm objcopy objdump ranlib readelf strip; do
    ln -sf "$(tool "$1" "$t")" "$2/$t"
  done
}

# Stand-ins for the helper programs, for stage 1.
S=$WORK/stubs
mkdir -p "$S"
cat > "$S/compile" <<'EOF'
#!/bin/sh
# compile.ape: drop its options, create the output directory, run the command.
while [ $# -gt 0 ]; do
  case $1 in
    -*T*) t=${1#*T}; [ -n "$t" ] && mkdir -p "$(dirname "$t")"; shift ;;
    -*) shift ;;
    *) break ;;
  esac
done
prev=
for a in "$@"; do
  case $prev in -o) mkdir -p "$(dirname "$a")" ;; esac
  case $a in -o?*) mkdir -p "$(dirname "${a#-o}")" ;; esac
  prev=$a
done
exec "$@"
EOF
cat > "$S/ar" <<'EOF'
#!/bin/sh
# Stand-in for ar.ape. Like ar.ape, ignore directories and .pkg files among
# the inputs, and add the members of input archives (in order, keeping
# duplicate names) rather than the archives themselves: that is how
# cosmopolitan.a is assembled.
set -eu
flags=$1 out=$2; shift 2
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
n=0
set -f
for a; do
  case $a in @*) a=$(cat "${a#@}") ;; esac
  for f in $a; do
    [ -d "$f" ] && continue
    case $f in
      *.pkg) ;;
      *.a)
        n=$((n + 1))
        abs=$(cd "$(dirname "$f")" && pwd)/$(basename "$f")
        if [ -z "$("$AR_PROG" t "$abs" | sort | uniq -d)" ]; then
          mkdir "$tmp/$n"
          (cd "$tmp/$n" && "$AR_PROG" x "$abs")
          "$AR_PROG" t "$abs" | sed "s|^|$tmp/$n/|" >> "$tmp/list"
        else
          # Extract each occurrence of a duplicated name separately.
          "$AR_PROG" t "$abs" | awk '{ c[$0]++; print c[$0] " " $0 }' |
            while read -r k m; do
              mkdir -p "$tmp/$n.$k"
              (cd "$tmp/$n.$k" && "$AR_PROG" xN "$k" "$abs" "$m")
              echo "$tmp/$n.$k/$m" >> "$tmp/list"
            done
        fi
        ;;
      *) echo "$f" >> "$tmp/list" ;;
    esac
  done
done
rm -f "$out"
"$AR_PROG" qcD "$out" @"$tmp/list"
"$AR_PROG" sD "$out"
EOF
cat > "$S/mkdeps" <<'EOF'
#!/bin/sh
# No header dependency tracking is needed for a one-shot build. Only create
# the file once: rewriting it would make GNU make restart forever.
while [ $# -gt 0 ]; do [ "$1" = -o ] && { [ -e "$2" ] || : > "$2"; exit 0; }; shift; done
EOF
cat > "$S/package" <<'EOF'
#!/bin/sh
# Skip the package layering checks in stage 1.
while [ $# -gt 0 ]; do [ "$1" = -o ] && { : > "$2"; exit 0; }; shift; done
EOF
cat > "$S/zipobj" <<'EOF'
#!/bin/sh
# Stage 1 needs no embedded assets (tzdata, CA certificates).
while [ $# -gt 0 ]; do [ "$1" = -o ] && { echo | "$AS_PROG" -o "$2"; exit; }; shift; done
exit 1
EOF
cat > "$S/objbincopy" <<'EOF'
#!/bin/sh
# On x86_64, programs embed the APE loader (ape.elf), which objbincopy makes
# from ape.elf.dbg. Stage 1 programs are run as plain ELF (.dbg), never through
# the APE shell script, so the embedded loader is unused: copy it unchanged.
while getopts fmo: opt; do [ "$opt" = o ] && out=$OPTARG; done
shift $((OPTIND - 1))
cp "$1" "$out"
EOF
printf '#!/bin/sh\nexit 0\n' > "$S/fixupobj"
printf '#!/bin/sh\nexit 0\n' > "$S/zipcopy"
for t in elf2pe pecheck; do
  printf '#!/bin/sh\necho "%s: not available in stage 1" >&2\nexit 1\n' "$t" > "$S/$t"
done
# Cosmopolitan's x86_64 runtime keeps TLS in %gs, so code must not read %fs.
# tlscc compiles to assembly and rewrites %fs TLS accesses into calls. The
# stand-in does the same rewrite in an assembler wrapper, which GCC runs via -B.
cat > "$S/tlscc" <<'EOF'
#!/bin/sh
while [ "${1#-}" != "$1" ]; do shift; done
cc=$1; shift
exec "$cc" -B"$(dirname "$0")/../tlsas/" -mno-red-zone -mno-tls-direct-seg-refs "$@"
EOF
mkdir -p "$WORK/tlsas"
cat > "$WORK/tlsas/as" <<'EOF'
#!/bin/sh
# Rewrite the exact lines tlscc rewrites, then run the real assembler.
r='rax|rbx|rcx|rdx|rsi|rdi|rbp|r8|r9|r10|r11|r12|r13|r14|r15'
fix() {
  sed -E -e "s/^\tmovq\t%fs:0, %($r)\$/\tcall\t__get_tls_\1/" \
         -e "s/^\taddq\t%fs:0, %($r)\$/\tcall\t__add_tls_\1/" "$@"
}
tmp=
for a; do
  shift
  case $a in
    *.s) if [ -f "$a" ]; then tmp=$a.tls.s; fix "$a" > "$tmp" || exit; a=$tmp; fi ;;
  esac
  set -- "$@" "$a"
done
if [ -n "$tmp" ]; then
  "$AS_PROG" "$@"; rc=$?; rm -f "$tmp"; exit $rc
fi
fix | "$AS_PROG" "$@"
EOF
sed -i "1s|^#!/bin/sh\$|#!$SH|" "$S"/* "$WORK/tlsas/as"
chmod +x "$S"/* "$WORK/tlsas/as"

for arch in x86_64 aarch64; do
  make_toolchain "$arch" "$WORK/tc-$arch"
done

# The Makefile downloads cosmocc into $(COSMOCC) unless that directory exists.
mkdir -p "$WORK/no-cosmocc"

# The Makefile's SHELL is the prebuilt APE build/bootstrap/cocmd, which only
# runs through /bin/sh (execvp's ENOEXEC fallback). The recipes are plain
# commands, so use $SH instead.

run_make() { # stage arch targets...
  stage=$1 arch=$2; shift 2
  tc=$WORK/tc-$arch
  if [ "$stage" = 1 ]; then
    R=$S
    tlscc=TLSCC=
    [ "$arch" = x86_64 ] && tlscc="TLSCC=$S/tlscc"
  else
    R=$WORK/tools
    tlscc=
    [ "$arch" = x86_64 ] && tlscc="TLSCC=$R/tlscc"
  fi
  # shellcheck disable=SC2086
  AR_PROG=$tc/ar AS_PROG=$tc/as \
  make -C "$SRC" -j"$JOBS" m="$arch" \
    SHELL="$SH" COSMOCC="$WORK/no-cosmocc" TOOLCHAIN="$tc/" \
    AR="$S/ar" CP=cp RM="rm -f" GZIP=gzip ECHO=echo CHMOD=chmod TOUCH=touch MKDIR="mkdir -p" \
    COMPILE="$S/compile" MKDEPS="$S/mkdeps" \
    PKG="$R/package" ZIPOBJ="$R/zipobj" ZIPCOPY="$R/zipcopy" ELF2PE="$R/elf2pe" \
    PECHECK="$R/pecheck" FIXUPOBJ="$R/fixupobj" OBJBINCOPY="$R/objbincopy" $tlscc \
    "$@"
}

TOOLS="apelink elf2pe fixupobj objbincopy package pecheck tlscc zipcopy zipobj"

# Stage 1
# On x86_64, __vex functions (strlen, memmove, ...) use target_clones, whose
# IFUNCs only work once fixupobj has turned them into init code. Build stage 1
# without them.
cinc=$SRC/libc/integral/c.inc
cp "$cinc" "$WORK/c.inc"
sed -i 's/^#define __vex __target_clones("avx")$/#define __vex/' "$cinc"
if cmp -s "$cinc" "$WORK/c.inc"; then echo "c.inc: __vex not found" >&2; exit 1; fi
rm -rf "$SRC/o"
set --
for t in $TOOLS; do set -- "$@" "o/$BUILD_ARCH/tool/build/$t.dbg"; done
run_make 1 "$BUILD_ARCH" "$@"
cp "$WORK/c.inc" "$cinc"
mkdir -p "$WORK/tools"
for t in $TOOLS; do cp "$SRC/o/$BUILD_ARCH/tool/build/$t.dbg" "$WORK/tools/$t"; done

# Stage 2
rm -rf "$SRC/o"
for arch in x86_64 aarch64; do
  o=o/$arch
  set -- "$o/libc/crt/crt.o" "$o/libc/crt/crtfastmath.o" "$o/ape/ape.elf" \
         "$o/cosmopolitan.a" "$o/third_party/libcxx/libcxx.a"
  case $arch in
    x86_64) set -- "$@" "$o/ape/ape.lds" "$o/ape/ape.macho" "$o/ape/ape.o" "$o/ape/ape-no-modify-self.o" ;;
    aarch64) set -- "$@" "$o/ape/aarch64.lds" ;;
  esac
  run_make 2 "$arch" o/cosmocc.h.txt "$@"
done

# Assemble
rm -rf "$OUT"
mkdir -p "$OUT/bin" "$OUT/include/libc/integral"
cp "$SRC/tool/cosmocc/bin/cosmocross" "$OUT/bin/"
for arch in x86_64 aarch64; do
  for t in cc c++; do ln -s cosmocross "$OUT/bin/$arch-unknown-cosmo-$t"; done
  # The assembler and linker go where cosmocc keeps them. A stock cross GCC
  # doesn't look there, and has no ld.bfd (cosmocross uses -fuse-ld=bfd), so
  # the compiler wrappers point -B at them.
  tooldir=$OUT/$arch-linux-cosmo/bin
  mkdir -p "$tooldir"
  for t in as ld ld.bfd; do ln -s "$(tool "$arch" "$t")" "$tooldir/$t"; done
  for t in gcc g++; do
    sed "s|^exec \([^ ]*\) |exec \1 -B$tooldir/ |" "$WORK/tc-$arch/$t" > "$OUT/bin/$arch-linux-cosmo-$t"
    chmod +x "$OUT/bin/$arch-linux-cosmo-$t"
  done
  for t in addr2line ar nm objcopy objdump ranlib readelf strip; do
    ln -s "$(tool "$arch" "$t")" "$OUT/bin/$arch-linux-cosmo-$t"
  done
done
for t in $TOOLS; do cp "$WORK/tools/$t" "$OUT/bin/"; done
cp "$SRC/o/x86_64/ape/ape.elf" "$OUT/bin/ape-x86_64.elf"
cp "$SRC/o/x86_64/ape/ape.macho" "$OUT/bin/ape-x86_64.macho"
cp "$SRC/o/aarch64/ape/ape.elf" "$OUT/bin/ape-aarch64.elf"
cp "$SRC/ape/ape-m1.c" "$OUT/bin/"

(
  cd "$SRC"
  cp -R libc/isystem/* "$OUT/include/"
  cp libc/integral/* "$OUT/include/libc/integral/"
  # o/cosmocc.h.txt is a single line of space-separated paths.
  # shellcheck disable=SC2013
  for x in $(cat o/cosmocc.h.txt); do
    mkdir -p "$OUT/include/${x%/*}/"
    cp -f "$x" "$OUT/include/${x%/*}/"
  done
)

for arch in x86_64 aarch64; do
  lib=$OUT/$arch-linux-cosmo/lib
  o=$SRC/o/$arch
  mkdir -p "$lib"
  cp "$o/libc/crt/crt.o" "$o/libc/crt/crtfastmath.o" "$o/third_party/libcxx/libcxx.a" "$lib/"
  cp "$o/cosmopolitan.a" "$lib/libcosmo.a"
  # Empty archives, so that -lc, -lm, -lpthread etc. resolve to libcosmo.
  for l in c dl gcc_s m crypt pthread resolv rt unwind gomp stdc++; do
    printf '!<arch>\n' > "$lib/lib$l.a"
  done
done
cp "$SRC/o/x86_64/ape/ape.o" "$SRC/o/x86_64/ape/ape.lds" "$SRC/o/x86_64/ape/ape-no-modify-self.o" \
   "$OUT/x86_64-linux-cosmo/lib/"
cp "$SRC/o/aarch64/ape/aarch64.lds" "$OUT/aarch64-linux-cosmo/lib/"
