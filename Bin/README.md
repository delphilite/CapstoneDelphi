# `Bin`: Capstone 5 libraries for Delphi

This folder holds prebuilt Capstone 5 libraries, one folder per **Delphi target platform**. Delphi platform names make it easy to use `$(Platform)` in project paths. It is also where the demos and tests write their executables (`DCC_ExeOutput` = `Bin\$(Platform)`), so on Windows the DLL is already next to the `.exe` you build.

For general deployment steps see the [Deployment section of the main README](../README.md#deployment). For Free Pascal, or targets Delphi doesn't support, see [Lib](../Lib/README.md).

## Contents

| Folder | Platform | File | CPU / format | Name the app looks for | Same file as |
|--------|----------|------|--------------|------------------------|---------|
| `Win32` | Win32 | `capstone.dll` | x86, PE32 | `capstone.dll` | `Lib/i386-win32` |
| `Win64` | Win64/Win64x | `capstone.dll` | x86-64, PE32+ | `capstone.dll` | `Lib/x86_64-win64` |
| `Linux64` | Linux64 | `libcapstone.so` | x86-64, ELF | `libcapstone.so.5` (SONAME) | `Lib/x86_64-linux` |
| `LinuxARM64` | none (no Delphi target) | `libcapstone.so` | AArch64, ELF | `libcapstone.so.5` | `Lib/aarch64-linux` |
| `OSX64` | OSX64 | `libcapstone.dylib` | x86-64, Mach-O | `@rpath/libcapstone.5.dylib` | `Lib/x86_64-darwin` |
| `OSXARM64` | OSXARM64 | `libcapstone.dylib` | arm64, Mach-O | `@rpath/libcapstone.5.dylib` | `Lib/aarch64-darwin` |
| `Android` | Android (32-bit) | `libcapstone.so` | ARMv7 (EABI5), ELF | `libcapstone.so.5` | `Lib/arm-android`, `Lib/arm-linux` |
| `Android64` | Android64 | `libcapstone.so` | AArch64, ELF | `libcapstone.so.5` | `Lib/aarch64-android` |

`Debug` and `Release` subfolders created by builds (packages, `.bpi`, `.dcp`, `.a`) are build output and are ignored by git.

## Per platform notes

### Win32 / Win64
* Ship `capstone.dll` in the same folder as the executable. Its only dependency is `KERNEL32.dll`, so no Visual C++ runtime is needed.
* The bitness must match the application. Win64x (the Clang-based Win64 compiler) uses the same 64-bit DLL; copy it into `Bin\Win64x` if you build that platform.
* `CS_STATICLINK` can link Capstone into the executable instead. It needs `.obj`/`.o` files that are **not** in this repository; see `Capstone.Api.pas`.

### Linux64
* Add `Bin\$(Platform)` to the Linux64 search path. The Delphi Linux linker must find `libcapstone.so` while building, unlike Windows where the DLL is only needed at run time.
* The resulting executable depends on `libcapstone.so.5`. Delphi links with `-rpath $ORIGIN`, so the simplest option is to ship the library next to the executable as `libcapstone.so.5`. Installing it system-wide (distribution package, or `/usr/local/lib` + `ldconfig`) also works.
* With PAServer: Project → Deployment → add `Bin\Linux64\libcapstone.so`, remote path `.\`, remote name `libcapstone.so.5`. `Demos/Delphi/Demo.dproj` already has this entry.
* Requires glibc on the target (depends only on `libc.so.6`).

### LinuxARM64
Delphi has no Linux ARM64 target. This copy is kept for convenience; Free Pascal users should use `Lib/aarch64-linux`.

### OSX64 / OSXARM64
* Deploy the dylib to `Contents\MacOS\` inside the app bundle. Its install name is `@rpath/libcapstone.5.dylib`.
* `Capstone.Api.pas` currently declares the library as `/usr/lib/libcapstone.dylib` for 64-bit macOS (`MACOS64`). `/usr/lib` is read-only on current macOS, so if loading fails, change that constant to `libcapstone.dylib` or `@executable_path/libcapstone.dylib`.
* For a universal app, deploy the matching dylib per platform; they are not fat binaries.

### Android / Android64
* Deploy to `library\lib\armeabi-v7a\` (Android) or `library\lib\arm64-v8a\` (Android64). The demo project already adds `Bin\$(Platform)` to the Android search paths.
* **Known issue:** these files link against glibc (`libc.so.6`, `ld-linux-armhf.so.3` / `ld-linux-aarch64.so.1`). The 32-bit file is byte-for-byte the same as the ARM Linux build in `Lib/arm-linux`. Android uses Bionic, not glibc, so loading is likely to fail with *library "libc.so.6" not found*. If it does, build Capstone 5 with the Android NDK (CMake, `-DANDROID_ABI=armeabi-v7a` or `arm64-v8a`, `-DCAPSTONE_BUILD_SHARED=ON`) and replace these files.

## Sources
1. Win32, Win64, Linux64 from <https://pypi.org/project/capstone>
2. OSX64, OSXARM64 from <https://anaconda.org/conda-forge/libcapstone>
3. Android, Android64 from <https://github.com/yhs0602/Android-Disassembler/tree/master/capstone>
4. LinuxARM64: the same file as `Lib/aarch64-linux` (<https://anaconda.org/conda-forge/libcapstone>)
5. The source for 5.0.9 is on GitHub <https://github.com/capstone-engine/capstone/releases/tag/5.0.9>

[`Lib/README.md`](../Lib/README.md) lists `x86_64-linux` as coming from conda-forge, but its file is identical to `Linux64` here.

## Updating
To move to a newer Capstone 5.x, replace the file in this folder **and** the matching file in `Lib` so the two stay identical. Keep the file names (`capstone.dll`, `libcapstone.so`, `libcapstone.dylib`) because that is what the binding links against. Don't use a Capstone 4 or 6 library: the record layouts in `Source` match Capstone 5.

The [Build Capstone libraries](../.github/workflows/build-capstone.yml) GitHub Actions workflow builds every file in `Bin` and `Lib` from an official Capstone source release. Run it from the repository's Actions tab with the release tag (and, optionally, the tarball's SHA-256 to pin the exact source), then extract the `capstone-<version>-libraries` artifact over the repository root. It replaces both folders together and includes a `SHA256SUMS.txt`.
