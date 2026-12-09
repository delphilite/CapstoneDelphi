# CapstoneDelphi <img src="Ref/Capstone-Delphi-logo.svg" align="right" style="float: right;" width="300">
![Version](https://img.shields.io/badge/version-v5.0.7-yellow.svg)
![License](https://img.shields.io/github/license/delphilite/CapstoneDelphi)
![Lang](https://img.shields.io/github/languages/top/delphilite/CapstoneDelphi.svg)
![stars](https://img.shields.io/github/stars/delphilite/CapstoneDelphi.svg)

CapstoneDelphi is a [Delphi](http://www.embarcadero.com/products/delphi) and [Free Pascal](https://www.freepascal.org/) binding for the [Capstone Disassembler Library](http://www.capstone-engine.org/). It supports Capstone 5 and provides a friendly and simple type-safe API that is ridiculously easy to learn and quick to pick up.

Capstone is a disassembly framework with the target of becoming the ultimate disasm engine for binary analysis and reversing in the security community.

## Features
* **Supports** Capstone 5 multiple hardware architectures: ARM, AArch64, Alpha, BPF, Ethereum VM, HP PA-RISC (HPPA), M68K, M680X, Mips, MOS65XX, PPC, RISC-V(rv32G/rv64G), SH, Sparc, SystemZ, TMS320C64X, TriCore, Webassembly, XCore and X86 (16, 32, 64).
* **Supports** Delphi XE2 and greater, and FPC 3 and greater.
* **Provides** a friendly, type-safe, and easy-to-learn API.

## Installation: Manual
To install the CapstoneDelphi binding, follow these steps:

1. Clone the repository:
    ```sh
    git clone https://github.com/delphilite/CapstoneDelphi.git
    ```

2. Add the CapstoneDelphi\Source directory to the project or IDE's search path.

3. Ensure you have the Capstone 5 library installed on your system. You can update precompiled Capstone 5 binary libraries from [PyPI](https://pypi.org/project/capstone/), [Anaconda](https://anaconda.org/conda-forge/capstone), [ArchLinuxARM](https://archlinuxarm.org/packages), etc. Prebuilt copies for each platform are included in the [Bin](Bin/README.md) and [Lib](Lib/README.md) folders; see [Deployment](#deployment) for how to ship them with your application.

## Installation: Delphinus-Support
CapstoneDelphi should now be listed in [Delphinus package manager](https://github.com/Memnarch/Delphinus/wiki/Installing-Delphinus).

Be sure to restart Delphi after installing via Delphinus otherwise the units may not be found in your test projects.

## Usage
Included is the wrapper class `TCapstone` in `Capstone.pas`. The example bellow is incomplete, but it may give you an impression how to use it.

```pas
uses
  SysUtils, Capstone;

procedure DisAsmFunctionCode(const AFunc: Pointer; ASize: Integer = -1);
var
  aInsn: TCsInsn;
  disasm: TCapstone;
  nAddr: UInt64;
  nSize: NativeUInt;
begin
  if ASize < 0 then
    nSize := MaxInt
  else nSize := ASize;
  disasm := TCapstone.Create;
  with disasm do
  try
{$IFDEF CPUX64}
    Mode := [csm64];
{$ELSE}
    Mode := [csm32];
{$ENDIF}
    Arch := csaX86;
    nAddr := UInt64(AFunc);
    if Open(AFunc, nSize) then
      while GetNext(nAddr, aInsn) do
    begin
      WriteLn(aInsn.ToString);
      if (ASize < 0) and (aInsn.mnemonic = 'ret') then
        Break;
    end;
  finally
    Free;
  end;
end;

begin
  try
    WriteLn(Format('Capstone Engine: v%s(%s), DisAsm ExpandFileNameCase ...', [TCapstone.LibraryVersion, TCapstone.EngineVersion]));
    WriteLn('');
    DisAsmFunctionCode(@SysUtils.ExpandFileNameCase);
    WriteLn('');
    WriteLn('Done.');
    ReadLn;
  except
    on E: Exception do
      WriteLn(Format('Error Decompiler: %s', [E.Message]));
  end;
end.
```

For more examples based on low-level API, refer to the test cases under the tests directory.

## Deployment
CapstoneDelphi is only a binding: your application loads the native Capstone 5 library (`capstone.dll`, `libcapstone.so` or `libcapstone.dylib`) and that file must be shipped with it. Static linking (`CS_STATICLINK` in `Capstone.Api.pas`) is only supported for Delphi on Windows; every other platform uses the shared library.

The repository carries the same prebuilt libraries in two layouts:

| Folder | Layout | Usage |
|--------|--------|------------|
| [Bin](Bin/README.md) | Delphi platform names (`Win32`, `Win64`, `Linux64`, `OSX64`, ...) | **Delphi projects**. The demos and tests write their executables to `Bin\$(Platform)`, so the library already sits next to them. |
| [Lib](Lib/README.md) | Free Pascal `cpu-os` names (`i386-win32`, `x86_64-linux`, ...) | **Free Pascal / Lazarus projects** (`-Fl../Lib/$(TargetCPU)-$(TargetOS)`). |

Where a platform appears in both folders the files are identical. All of them are Capstone 5 builds; any other Capstone 5.x build for the same CPU and OS can be used instead.

### Windows (Win32, Win64)
* Put `capstone.dll` for the matching bitness next to your `.exe`. That's all; the DLLs only depend on `KERNEL32.dll`.
* A 32-bit application needs the 32-bit DLL (`Bin\Win32`) and a 64-bit application the 64-bit one (`Bin\Win64`). Loading the wrong one fails at startup.

### Linux (Linux64)
Linux needs the library at **link time** as well as at run time.

1. **Building:** add the folder holding `libcapstone.so` to the Linux64 search path, e.g. `..\..\Bin\$(Platform)` (Project Options → Building → Delphi Compiler → Search path, target *Linux64*). Without it the link step fails because it can't find `libcapstone.so`. Free Pascal: `-Fl../Lib/x86_64-linux`.
2. **Running:** the library's internal name (SONAME) is `libcapstone.so.5`, so the executable asks for `libcapstone.so.5`, not `libcapstone.so`. Pick one:
    * Ship it **next to your executable as `libcapstone.so.5`**. Delphi links Linux executables with `-rpath $ORIGIN`, so they look in their own folder first. (Free Pascal doesn't do this by default; add `-k'-rpath=$ORIGIN'` or use `LD_LIBRARY_PATH=.`.)
    * Install Capstone 5 from your distribution (for example `libcapstone5` on Debian/Ubuntu, `capstone` on Fedora/Arch). Check that it really is version 5.
    * Copy the library to `/usr/local/lib/libcapstone.so.5` and run `sudo ldconfig`.
3. **Deploying from the IDE (PAServer):** add `Bin\Linux64\libcapstone.so` in Project → Deployment, with remote path `.\` and *Remote Name* `libcapstone.so.5`. [Demos/Delphi/Demo.dproj](Demos/Delphi/Demo.dproj) is set up this way.

### macOS (OSX64, OSXARM64)
* Use `Bin\OSX64` for Intel and `Bin\OSXARM64` for Apple silicon builds.
* Add the dylib in Project → Deployment with the remote path `Contents\MacOS\` so it is placed inside the `.app` bundle next to the executable. The shipped dylibs have the install name `@rpath/libcapstone.5.dylib`.
* Note: for 64-bit macOS `Capstone.Api.pas` declares the library as `/usr/lib/libcapstone.dylib`. Modern macOS doesn't allow installing into `/usr/lib`, so if the library isn't found at run time, change that constant to `libcapstone.dylib` (or `@executable_path/libcapstone.dylib`) and deploy the dylib in the bundle as above.
* Signed or notarized apps must also sign the bundled dylib.

### Android (Android, Android64)
* `Bin\Android` (32-bit ARM, `armeabi-v7a`) and `Bin\Android64` (`arm64-v8a`) are already on the Android search path of the demo project.
* In Project → Deployment, deploy the library to `library\lib\armeabi-v7a\` or `library\lib\arm64-v8a\` respectively.
* **Caution:** the bundled Android libraries depend on glibc (`libc.so.6`, `ld-linux-*.so`), which Android doesn't have, so they may fail to load on a device. If that happens, build Capstone 5 with the Android NDK and use that library instead. See [Bin/README.md](Bin/README.md).

### iOS
No iOS library is included. iOS apps can't load arbitrary dynamic libraries, so you would need to build Capstone yourself for iOS.

### Checking the deployment
Calling `TCapstone.LibraryVersion` (see [Usage](#usage)) is a quick way to confirm that the library was found and is version 5. If the library is missing, Delphi on Windows reports it at startup, and on Linux the loader reports `error while loading shared libraries: libcapstone.so.5`.

## Documentation
For more detailed information, refer to the [Capstone documentation](https://www.capstone-engine.org/documentation.html).

## Contributing
Contributions are welcome! Please fork this repository and submit pull requests with your improvements.

## License
This project is licensed under the Mozilla Public License 2.0. See the [LICENSE](LICENSE) file for details.

## Acknowledgements
Special thanks to the Capstone development team for creating and maintaining the Capstone disassembly framework.
