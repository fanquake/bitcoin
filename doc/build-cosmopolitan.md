# COSMOPOLITAN BUILD NOTES

Notes on building `bitcoind` with [Cosmopolitan Libc](https://github.com/jart/cosmopolitan),
producing a single [Actually Portable Executable](https://justine.lol/ape.html) (APE) that
runs on Linux, macOS, Windows, FreeBSD, NetBSD and OpenBSD, on both x86_64 and aarch64.

This is an experimental, unsupported build. Release binaries are produced with
[Guix](/contrib/guix/README.md).

## How it works

`cosmocc` is a GCC-based toolchain that compiles every source file twice, once for
x86_64 and once for aarch64, then links both against Cosmopolitan Libc and merges
them into one file. That file is simultaneously a valid shell script, Windows PE,
and ELF/Mach-O loader. At runtime, Cosmopolitan translates POSIX calls to the host
operating system.

Bitcoin Core is compiled as a generic POSIX program: `__linux__`, `__APPLE__` and
`_WIN32` are all undefined, so none of the platform specific code paths are used.

## Prerequisites

A Linux x86_64 host with the [depends](/depends/README.md) build requirements, and `unzip`.

### cosmocc

```bash
COSMOCC_VERSION=5.0.0  # see https://github.com/jart/cosmopolitan/releases
mkdir -p ~/cosmocc && cd ~/cosmocc
curl -LO https://github.com/jart/cosmopolitan/releases/download/${COSMOCC_VERSION}/cosmocc-${COSMOCC_VERSION}.zip
unzip cosmocc-${COSMOCC_VERSION}.zip
export COSMOCC=~/cosmocc
export PATH="$COSMOCC/bin:$PATH"
```

If WINE, or some other `binfmt_misc` handler, is registered for `MZ` executables, APE
binaries (including the ones inside `cosmocc`) will be misrouted. Register the APE
loader so they run directly:

```bash
sudo cp "$COSMOCC/bin/ape-$(uname -m).elf" /usr/bin/ape
sudo sh -c "echo ':APE:M::MZqFpD::/usr/bin/ape:' >/proc/sys/fs/binfmt_misc/register"
sudo sh -c "echo ':APE-jart:M::jartsr::/usr/bin/ape:' >/proc/sys/fs/binfmt_misc/register"
```

## Building

Dependencies are built with [depends](/depends/README.md), using `cosmocc` as the
host compiler. `cosmoar` must be used as `AR`, as it also archives the aarch64 objects
that `cosmocc` writes alongside each `.o` (in `.aarch64/`).

From the root of the Bitcoin Core source tree:

```bash
make -C depends NO_WALLET=1 NO_QT=1 NO_ZMQ=1 NO_USDT=1 NO_IPC=1 \
  CC="$COSMOCC/bin/cosmocc" CXX="$COSMOCC/bin/cosmoc++" AR="$COSMOCC/bin/cosmoar"
cmake -B build --toolchain depends/x86_64-pc-linux-gnu/toolchain.cmake -DWITH_CCACHE=OFF \
  -DAPPEND_CPPFLAGS=-D_LIBCPP_WORKAROUND_OBJCXX_COMPILER_INTRINSICS \
  -DAPPEND_CXXFLAGS="-fno-devirtualize-speculatively -fno-stack-protector"
cmake --build build --target bitcoind bitcoin-cli  # Append "-j N" for N parallel jobs.
```

`_LIBCPP_WORKAROUND_OBJCXX_COMPILER_INTRINSICS` stops `cosmocc`'s libc++ from using
compiler builtins (such as `__add_pointer`) that GCC does not accept in that context.

`-fno-devirtualize-speculatively` avoids an "inlining failed in call to 'always_inline'"
error in libc++'s `std::function`. When compiled with GCC, libc++ marks its internal
functions `always_inline`, and speculative devirtualization can turn a virtual
`__clone()` call into a recursive one, which can't be inlined.

`-fno-stack-protector` overrides the `-fstack-protector-all` added by the build system,
as `cosmocc`'s libc does not provide `__stack_chk_fail`.

`ccache` is disabled because it does not know about the aarch64 objects that `cosmocc`
writes as a side effect, so cached builds would be missing them.

The resulting files in `build/bin/` are:

| File | Description |
| --- | --- |
| `bitcoind` | The portable executable. This is the file to distribute. |
| `bitcoind.com.dbg` | x86_64 ELF, with debug info. |
| `bitcoind.aarch64.elf` | aarch64 ELF, with debug info. |

## Running

### Linux and BSDs

```bash
./bitcoind
```

If this fails with an exec format error, or launches WINE, see the `binfmt_misc` notes
above, or run it as `sh ./bitcoind`.

### macOS

```bash
./bitcoind -datadir="$HOME/Library/Application Support/Bitcoin"
```

On Apple Silicon, the first run compiles a small loader using the system `cc`, so the
Xcode Command Line Tools must be installed. Files downloaded through a browser may need
their quarantine attribute removed: `xattr -d com.apple.quarantine bitcoind`.

### Windows

Rename the file to `bitcoind.exe`, then:

```
bitcoind.exe -datadir=%APPDATA%\Bitcoin
```

### Converting to a native binary

`assimilate`, shipped with `cosmocc`, rewrites an APE in place into a plain native
executable (ELF or Mach-O) for the current platform, removing the shell script header:

```bash
assimilate bitcoind
```

## Differences from native builds

As none of the platform specific code is compiled in:

- **Data directory.** The default is always `$HOME/.bitcoin` (or `/.bitcoin` when `HOME`
  is not set). On macOS and Windows, pass `-datadir` explicitly, as shown above, to
  share a data directory with a native install.
- **Durability on macOS.** Native macOS builds flush with `fcntl(F_FULLFSYNC)`, both in
  `FileCommit()` and LevelDB. Under Cosmopolitan, `fsync()` is used instead, which on
  macOS does not flush the drive's write cache. A power loss is more likely to corrupt
  the block or chainstate databases.
- **No Windows specific code.** Cosmopolitan emulates POSIX semantics on top of the
  Win32 API instead.
- **SHA256 and CRC32C acceleration.** In `cosmocc`'s two-architecture mode, compiler
  checks for flags such as `-msse4.1`, `-mavx2`, `-msha`, `-msse4.2` and
  `-march=armv8-a+crc+crypto` may fail, as each flag is only valid for one of the two
  compilers. The corresponding implementations are then omitted (see the `HAVE_*`
  entries in `build/CMakeCache.txt`). The x86_64 SSE4 assembly SHA256
  implementation needs no extra flags and is always included.
- **Hardening.** The executable is statically linked and not position independent.
  Flags only valid for one architecture, such as `-fcf-protection`, may be dropped,
  for the same reason as above.
- **Performance.** Cosmopolitan's system call translation and `malloc` differ from
  glibc's. Do not use this build for benchmarking.
