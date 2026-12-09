# `Lib`: Capstone 5 libraries for Free Pascal and other targets

This folder holds prebuilt Capstone 5 libraries named after **Free Pascal targets** (`$(TargetCPU)-$(TargetOS)`). It covers more targets than [Bin](../Bin/README.md), which uses Delphi platform names and only covers what Delphi can build.

For general deployment steps see the [Deployment section of the main README](../README.md#deployment).

## Contents

| Folder | File | CPU / format | Name the app looks for | Delphi equivalent in `Bin` |
|--------|------|--------------|------------------------|--------------|
| `i386-win32` | `capstone.dll` | x86, PE32 | `capstone.dll` | `Win32` |
| `x86_64-win64` | `capstone.dll` | x86-64, PE32+ | `capstone.dll` | `Win64` |
| `i386-linux` | `libcapstone.so` | x86, ELF | `libcapstone.so.5` | none |
| `x86_64-linux` | `libcapstone.so` | x86-64, ELF | `libcapstone.so.5` | `Linux64` |
| `arm-linux` | `libcapstone.so` | ARMv7 hard-float, ELF | `libcapstone.so.5` | none |
| `aarch64-linux` | `libcapstone.so` | AArch64, ELF | `libcapstone.so.5` | `LinuxARM64` |
| `x86_64-darwin` | `libcapstone.dylib` | x86-64, Mach-O | `@rpath/libcapstone.5.dylib` | `OSX64` |
| `aarch64-darwin` | `libcapstone.dylib` | arm64, Mach-O | `@rpath/libcapstone.5.dylib` | `OSXARM64` |
| `arm-android` | `libcapstone.so` | ARMv7, ELF | `libcapstone.so.5` | `Android` |
| `aarch64-android` | `libcapstone.so` | AArch64, ELF | `libcapstone.so.5` | `Android64` |
| `i386-android` | `libcapstone.so` | x86, ELF | `libcapstone.so.5` | none |
| `x86_64-android` | `libcapstone.so` | x86-64, ELF | `libcapstone.so.5` | none |

Files that have a Delphi equivalent are identical to the copy in `Bin`.

## Using with Free Pascal / Lazarus
Point the linker at the folder for the current target so cross-compiling picks the right file automatically:

* Lazarus: Project Options → Compiler Options → Paths → *Libraries (-Fl)*: `../Lib/$(TargetCPU)-$(TargetOS)` (relative to your project).
* Command line: `fpc -Fu<repo>/Source -Fl<repo>/Lib/x86_64-linux YourApp.lpr`

On Linux and Android FPC links against `libcapstone.so` at build time, so the `-Fl` path is required. On Windows the DLL is only needed at run time. On macOS (`darwin`) the binding adds `{$LINKLIB libcapstone}`, so the dylib must also be on the `-Fl` path.

Static linking (`CS_STATICLINK`) is not supported with Free Pascal.

## Per platform notes

### i386-win32 / x86_64-win64
Ship `capstone.dll` next to the executable. Its only dependency is `KERNEL32.dll`.

### Linux (i386, x86_64, arm, aarch64)
* The executable records a dependency on `libcapstone.so.5` (the SONAME), not `libcapstone.so`. On the target, either install Capstone 5 from the distribution, copy the file to `/usr/local/lib/libcapstone.so.5` and run `ldconfig`, or ship it next to the executable as `libcapstone.so.5` and use `LD_LIBRARY_PATH=.` or an `$ORIGIN` rpath (with FPC, `-k'-rpath=$ORIGIN'`).
* All depend on glibc. `arm-linux` is a hard-float build (`ld-linux-armhf.so.3`, `libgcc_s.so.1`) for distributions such as Raspberry Pi OS 32-bit and Arch Linux ARM `armv7h`.

### x86_64-darwin / aarch64-darwin
* Install name `@rpath/libcapstone.5.dylib`, with an rpath of `@loader_path/`. Put the dylib next to the executable (in an app bundle, `Contents/MacOS/`).
* The two files are single-architecture. For a universal binary, combine them with `lipo -create`.

### Android (arm, aarch64, i386, x86_64)
* Package each file under the matching ABI folder: `lib/armeabi-v7a`, `lib/arm64-v8a`, `lib/x86`, `lib/x86_64`.
* **Known issue:** all four link against glibc (`libc.so.6`, and `ld-linux-*` for the ARM builds), and `arm-android` is byte-for-byte the same as `arm-linux`. Android uses Bionic, not glibc, so these are unlikely to load on a real device. If loading fails, build Capstone 5 with the Android NDK (CMake with the NDK toolchain file, `-DANDROID_ABI=<abi>`, `-DCAPSTONE_BUILD_SHARED=ON`) and replace them.

## Sources
1. i386-win32 from <https://github.com/capstone-engine/capstone/releases>
2. x86_64-darwin, x86_64-win64, aarch64-linux, aarch64-darwin from <https://anaconda.org/conda-forge/libcapstone>
3. x86_64-linux: identical to `Bin/Linux64`, which [`Bin/README.md`](../Bin/README.md) lists as coming from <https://pypi.org/project/capstone>. The two READMEs disagree on this source.
4. i386-linux from< https://pypi.org/project/capstone>
5. arm-linux from <https://archlinuxarm.org/packages/armv7h/capstone>
6. i386-android, x86_64-android, arm-android, aarch64-android from <https://github.com/yhs0602/Android-Disassembler/tree/master/capstone>
7. The source for 5.0.9 is on GitHub <https://github.com/capstone-engine/capstone/releases/tag/5.0.9>

## Updating
Replace files with another Capstone **5.x** build for the same CPU and OS, keeping the file names. When a target also exists in `Bin`, update both copies so they stay identical. The [Build Capstone libraries](../.github/workflows/build-capstone.yml) workflow builds both folders at once; see [`Bin/README.md`](../Bin/README.md#updating).
