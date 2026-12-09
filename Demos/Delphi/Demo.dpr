{ ***************************************************** }
{                                                       }
{  Pascal language binding for the Capstone engine      }
{                                                       }
{  Unit Name: Demo                                      }
{     Author: Lsuper 2024.05.01                         }
{    Purpose: Demo                                      }
{    License: Mozilla Public License 2.0                }
{                                                       }
{  Copyright (c) 1998-2024 Super Studio                 }
{                                                       }
{ ***************************************************** }

program Demo;

{$IF CompilerVersion >= 21.0}
  {$WEAKLINKRTTI ON}
  {$RTTI EXPLICIT METHODS([]) PROPERTIES([]) FIELDS([])}
{$IFEND}

{$APPTYPE CONSOLE}

{$R *.res}

uses
  SysUtils,
  Classes,
{$IFDEF MSWINDOWS}
  Winapi.Windows,
{$ENDIF}
{$IFDEF POSIX}
  Posix.Unistd,
{$ENDIF}
  Capstone,
  Capstone.Util;

type
  // The $RTTI line above turns off extended method RTTI for this program, so
  // DisasmMethod finds this method because it is published ($M+ adds the
  // published RTTI that TObject.MethodAddress uses).
{$M+}
  TCalculator = class
  published
    function Triple(X: Integer): Integer;
  end;
{$M-}

function TCalculator.Triple(X: Integer): Integer;
begin
  Result := X * 3 + 1;
end;

// Has an early return in the middle, to show that GetFunctionExtent doesn't
// stop at the first return.
function SumTo(X: Integer): Integer;
begin
  if X < 0 then
    Exit(-1);
  Result := 0;
  while X > 0 do
  begin
    Inc(Result, X);
    Dec(X);
  end;
end;

const
  ArchNames: array[TCsArch] of string = ('Unknown', 'ARM', 'ARM64', 'MIPS',
    'x86', 'PowerPC', 'SPARC', 'SystemZ', 'XCore', 'M68K', 'TMS320C64x',
    'M680X', 'EVM', 'MOS65XX', 'WASM', 'BPF', 'RISC-V', 'SH', 'TriCore');

procedure Heading(const ATitle: string);
begin
  WriteLn('');
  WriteLn('=== ', ATitle, ' ===');
end;

procedure ShowEngine;
var
  arch: TCsArch;
  mode: TCsModeSet;
begin
  GetNativeArchMode(arch, mode);
  // LibraryVersion is the version this binding was written for; EngineVersion
  // is the API version reported by the library that was loaded (hex, $0500 = 5.0).
  WriteLn(Format('Capstone binding: v%s, loaded engine API: %s', [TCapstone.LibraryVersion, TCapstone.EngineVersion]));
  WriteLn(Format('Running on: %s, %d-bit', [ArchNames[arch], SizeOf(Pointer) * 8]));
end;

procedure ShowRtlFunction;
begin
  Heading('DisAsmFunctionCode: SysUtils.ExpandFileNameCase');
  Write(DisAsmFunctionCode(@SysUtils.ExpandFileNameCase));
end;

procedure ShowFunctionExtent;
var
  opts: TCsFormatOptions;
begin
  Heading('GetFunctionExtent and format options: SumTo');
  WriteLn(Format('SumTo is %d bytes long', [GetFunctionExtent(@SumTo)]));
  opts := TCsFormatOptions.Default;
  opts.RelativeAddress := True;
  Write(DisAsmFunctionCode(@SumTo, opts));
end;

procedure ShowBranches;
var
  arch: TCsArch;
  mode: TCsModeSet;
  calls, jumps, rets: Integer;
  count: Integer;
  code: Pointer;
begin
  Heading('ForEachInsn and instruction checks: ExpandFileNameCase');
  GetNativeArchMode(arch, mode);
  code := ResolveJumpThunk(@SysUtils.ExpandFileNameCase);
  calls := 0;
  jumps := 0;
  rets := 0;
  count := ForEachInsn(code, GetFunctionExtent(code),
    function(const AInsn: TCsInsn): Boolean
    var
      target: UInt64;
    begin
      if IsCall(AInsn) then
      begin
        Inc(calls);
        if BranchTarget(AInsn, arch, target) then
          WriteLn(Format('  call at %x -> %x', [AInsn.address, target]))
        else
          WriteLn(Format('  call at %x -> indirect (%s)', [AInsn.address, AInsn.op_str]));
      end
      else if IsJump(AInsn) then
        Inc(jumps)
      else if IsRet(AInsn) then
        Inc(rets);
      Result := True;
    end);
  WriteLn(Format('%d instructions: %d calls, %d jumps, %d returns', [count, calls, jumps, rets]));
end;

procedure ShowThunk;
var
  stub, real: Pointer;
  opts: TCsFormatOptions;
begin
  Heading('ResolveJumpThunk: an imported OS function');
{$IFDEF MSWINDOWS}
  stub := @Winapi.Windows.GetCurrentProcessId;
{$ELSE}
  stub := @Posix.Unistd.getpid;
{$ENDIF}
  real := ResolveJumpThunk(stub);
  WriteLn(Format('@function = %p, real code = %p', [stub, real]));
  if real <> stub then
  begin
    // DisAsmFunctionCode follows stubs by default, so turn that off to see it.
    opts := TCsFormatOptions.Default;
    opts.FollowThunks := False;
    WriteLn('The address the compiler gives is a stub that jumps into the OS library:');
    Write(DisAsmFunctionCode(stub, opts));
    WriteLn('The OS code it jumps to:');
    Write(DisAsmFunctionCode(real));
  end
  else
    WriteLn('No stub: the address is already the real code.');
end;

procedure ShowMethod;
begin
  Heading('DisasmMethod: TCalculator.Triple');
  Write(DisasmMethod(TCalculator, 'Triple'));
  try
    DisasmMethod(TCalculator, 'Missing');
  except
    on E: ECapstone do
      WriteLn('Looking up a missing method raises: ', E.Message);
  end;
end;

procedure ShowOtherArchitectures;
var
  att: TCsFormatOptions;
begin
  att := TCsFormatOptions.Default;
  att.Syntax := cssAtt;
  Heading('DisassembleHex: code for other CPUs');
  WriteLn('x86-64:');
  Write(DisassembleHex('55 48 89 E5 48 83 EC 20 E8 00 00 00 00 C9 C3', csaX86, [csm64], $401000));
  WriteLn('x86-64, AT&T syntax:');
  Write(DisassembleHex('55 48 89 E5 C9 C3', csaX86, [csm64], att, $401000));
  WriteLn('ARM64:');
  Write(DisassembleHex('fd7bbfa9 fd030091 00008052 fd7bc1a8 c0035fd6', csaARM64, [csmLittleEndian], $10000));
  WriteLn('ARM (32-bit):');
  Write(DisassembleHex('04 e0 2d e5 00 00 a0 e3 04 f0 9d e4', csaARM, [csmARM], $8000));
end;

procedure ShowBytesAndFormatting;
var
  insns: TCsInsnArray;
  opts: TCsFormatOptions;
  i: Integer;
begin
  Heading('DisassembleBytes and FormatInsn: custom listing');
  insns := DisassembleBytes(HexToBytes('\x31\xc0\x40\x0f\xa2\xc3'), csaX86, [csm32], $1000);
  opts := TCsFormatOptions.Default;
  opts.ShowBytes := False;
  opts.UpperCase := True;
  opts.RelativeAddress := True;
  for i := 0 to High(insns) do
    WriteLn(Format('%2d: %-24s (%d bytes)', [i + 1, FormatInsn(insns[i], opts, $1000), insns[i].size]));
end;

procedure ShowStrings;
var
  lines: TStringList;
begin
  Heading('DisasmToStrings: fill a TStrings');
  lines := TStringList.Create;
  try
    DisasmToStrings(@SumTo, lines);
    WriteLn(Format('SumTo: %d lines; first "%s", last "%s"', [lines.Count, lines[0], lines[lines.Count - 1]]));
  finally
    lines.Free;
  end;
end;

procedure ShowMemoryChecks;
begin
  Heading('IsReadableMemory and ReadableSize');
  WriteLn('nil:            ', IsReadableMemory(nil, 4));
  WriteLn('Address 16:     ', IsReadableMemory(Pointer(16), 4));
  WriteLn('Code of SumTo:  ', IsReadableMemory(@SumTo, 16));
  WriteLn('Readable bytes at SumTo, up to 64: ', ReadableSize(@SumTo, 64));
end;

begin
  ReportMemoryLeaksOnShutdown := True;
  try
    ShowEngine;
    ShowRtlFunction;
    ShowFunctionExtent;
    ShowBranches;
    ShowThunk;
    ShowMethod;
    ShowOtherArchitectures;
    ShowBytesAndFormatting;
    ShowStrings;
    ShowMemoryChecks;
    WriteLn('');
    WriteLn('Done.');
  except
    on E: Exception do
      WriteLn(Format('Error: %s: %s', [E.ClassName, E.Message]));
  end;
  if FindCmdLineSwitch('pause') then
  begin
    Writeln('Press [Return] to exit.');
    ReadLn;
  end;
end.
