// *************************************************************
//
//  Utility functions for use with Capstone Delphi
//
//  Unit Name: Capstone.Util.pas
//     Author: James McKeeth and CapstoneDelphi team
//    Purpose: Utility functions
//    License: Mozilla Public License 2.0
//
//  Copyright (c) 2026 James McKeeth and Capstone Delphi team
//
// *************************************************************

unit Capstone.Util;

{$I Capstone.inc}

{$IFDEF FPC}
  {$MODESWITCH NESTEDPROCVARS}
{$ENDIF}

// CPU the code is running on. Delphi and FPC use different symbol names.
{$IF Defined(CPUX64) or Defined(CPUX86_64)}
  {$DEFINE CS_NATIVE_X64}
{$ELSEIF Defined(CPUX86) or Defined(CPU386) or Defined(CPUI386)}
  {$DEFINE CS_NATIVE_X86}
{$ELSEIF Defined(CPUARM64) or Defined(CPUAARCH64)}
  {$DEFINE CS_NATIVE_ARM64}
{$ELSEIF Defined(CPUARM)}
  {$DEFINE CS_NATIVE_ARM}
{$IFEND}

interface

uses
  SysUtils, Classes,
  Capstone;

type
  /// <summary>Dynamic array of disassembled instructions.</summary>
  TCsInsnArray = array of TCsInsn;

  /// <summary>Callback that ForEachInsn calls for each instruction.</summary>
  /// <param name="AInsn">The instruction. Its detail pointer is only valid
  /// inside the callback.</param>
  /// <returns>True to continue, False to stop.</returns>
{$IFDEF FPC}
  TCsInsnCallback = function(const AInsn: TCsInsn): Boolean is nested;
{$ELSE}
  TCsInsnCallback = reference to function(const AInsn: TCsInsn): Boolean;
{$ENDIF}

  /// <summary>Controls how instructions are turned into text.</summary>
  /// <remarks>Start from TCsFormatOptions.Default and change the fields you
  /// need.</remarks>
  TCsFormatOptions = record
    /// <summary>Show the instruction address.</summary>
    ShowAddress: Boolean;
    /// <summary>Show the address as an offset from the start (+0x001A)
    /// instead of as an absolute address.</summary>
    RelativeAddress: Boolean;
    /// <summary>Show the instruction bytes in hex.</summary>
    ShowBytes: Boolean;
    /// <summary>Upper-case the mnemonic and operands.</summary>
    UpperCase: Boolean;
    /// <summary>Intel or AT&amp;T syntax. Only applies to x86.</summary>
    Syntax: TCsSyntax;
    /// <summary>Follow import, runtime package and linker jump stubs before
    /// disassembling a function.</summary>
    FollowThunks: Boolean;
    /// <summary>Largest function, in bytes, that DisAsmFunctionCode reads
    /// when no size is given.</summary>
    MaxFunctionSize: Integer;
    /// <summary>Default options: absolute address, bytes, lower case, Intel
    /// syntax, follow stubs, 4096-byte limit.</summary>
    class function Default: TCsFormatOptions; static;
  end;

{ Engine setup }

/// <summary>Gets the architecture and mode of the CPU this code is running
/// on.</summary>
/// <param name="AArch">Receives the architecture, or csaUnknown on an
/// unsupported CPU.</param>
/// <param name="AMode">Receives the mode.</param>
/// <remarks>32-bit ARM reports ARM mode. Pass an odd (Thumb) function
/// address to the native helpers to get Thumb mode.</remarks>
procedure GetNativeArchMode(out AArch: TCsArch; out AMode: TCsModeSet);

/// <summary>Creates a TCapstone configured for the CPU this code is running
/// on.</summary>
/// <param name="ADetails">Turn on instruction details, which the
/// classification functions need.</param>
/// <param name="ASyntax">Intel or AT&amp;T syntax (x86 only).</param>
/// <returns>A new engine. The caller frees it.</returns>
function CreateNativeDisassembler(ADetails: Boolean = True;
  ASyntax: TCsSyntax = cssIntel): TCapstone;

{ Iterating }

/// <summary>Calls AProc for each instruction of native code in this
/// process.</summary>
/// <param name="ACode">Start of the code. Reported addresses are real
/// addresses in this process.</param>
/// <param name="ASize">Number of bytes to disassemble.</param>
/// <param name="AProc">Called for each instruction; return False to
/// stop.</param>
/// <returns>Number of instructions visited.</returns>
/// <remarks>Details are turned on. Raises ECapstone if the engine can't
/// open.</remarks>
function ForEachInsn(ACode: Pointer; ASize: NativeUInt;
  const AProc: TCsInsnCallback): Integer; overload;

/// <summary>Calls AProc for each instruction in a buffer, for any
/// architecture.</summary>
/// <param name="ACode">Start of the buffer.</param>
/// <param name="ASize">Number of bytes to disassemble.</param>
/// <param name="AAddr">Address reported for the first instruction.</param>
/// <param name="AArch">Architecture of the code.</param>
/// <param name="AMode">Mode of the code.</param>
/// <param name="AProc">Called for each instruction; return False to
/// stop.</param>
/// <param name="ADetails">Turn on instruction details.</param>
/// <returns>Number of instructions visited.</returns>
/// <remarks>Raises ECapstone if the engine can't open.</remarks>
function ForEachInsn(ACode: Pointer; ASize: NativeUInt; AAddr: UInt64;
  AArch: TCsArch; const AMode: TCsModeSet; const AProc: TCsInsnCallback;
  ADetails: Boolean = True): Integer; overload;

{ Buffers }

/// <summary>Converts hex text to bytes.</summary>
/// <param name="AHex">Hex text such as '55 48 8B EC', '5548 8bec',
/// '0x55,0x48' or '\x55\x48'.</param>
/// <returns>The bytes.</returns>
/// <exception cref="EConvertError">The text has an odd digit or a character
/// that isn't hex or a separator.</exception>
function HexToBytes(const AHex: string): TBytes;

/// <summary>Disassembles a byte array.</summary>
/// <param name="ABytes">The machine code.</param>
/// <param name="AArch">Architecture of the code.</param>
/// <param name="AMode">Mode of the code.</param>
/// <param name="ABase">Address reported for the first instruction.</param>
/// <returns>The instructions. Their detail field is nil.</returns>
function DisassembleBytes(const ABytes: TBytes; AArch: TCsArch;
  const AMode: TCsModeSet; ABase: UInt64 = 0): TCsInsnArray; overload;

/// <summary>Disassembles a memory buffer.</summary>
/// <param name="ACode">Start of the buffer.</param>
/// <param name="ASize">Number of bytes.</param>
/// <param name="AArch">Architecture of the code.</param>
/// <param name="AMode">Mode of the code.</param>
/// <param name="ABase">Address reported for the first instruction.</param>
/// <returns>The instructions. Their detail field is nil.</returns>
function DisassembleBytes(ACode: Pointer; ASize: NativeUInt; AArch: TCsArch;
  const AMode: TCsModeSet; ABase: UInt64 = 0): TCsInsnArray; overload;

/// <summary>Disassembles hex text into a listing with the default
/// format.</summary>
/// <param name="AHex">Hex text, in any form HexToBytes accepts.</param>
/// <param name="AArch">Architecture of the code.</param>
/// <param name="AMode">Mode of the code.</param>
/// <param name="ABase">Address reported for the first instruction.</param>
/// <returns>One instruction per line.</returns>
function DisassembleHex(const AHex: string; AArch: TCsArch;
  const AMode: TCsModeSet; ABase: UInt64 = 0): string; overload;

/// <summary>Disassembles hex text into a listing.</summary>
/// <param name="AHex">Hex text, in any form HexToBytes accepts.</param>
/// <param name="AArch">Architecture of the code.</param>
/// <param name="AMode">Mode of the code.</param>
/// <param name="AOptions">How each line is formatted.</param>
/// <param name="ABase">Address reported for the first instruction.</param>
/// <returns>One instruction per line.</returns>
function DisassembleHex(const AHex: string; AArch: TCsArch;
  const AMode: TCsModeSet; const AOptions: TCsFormatOptions;
  ABase: UInt64 = 0): string; overload;

{ Functions in this process }

/// <summary>Counts how many bytes can be read starting at P.</summary>
/// <param name="P">Start address.</param>
/// <param name="AMax">Largest count to check.</param>
/// <returns>Readable bytes, from 0 to AMax.</returns>
/// <remarks>Uses VirtualQuery on Windows. On POSIX the memory is written to
/// a pipe, so the kernel reports unreadable memory instead of the process
/// crashing.</remarks>
function ReadableSize(P: Pointer; AMax: NativeUInt): NativeUInt;

/// <summary>Checks that a block of memory can be read.</summary>
/// <param name="P">Start address.</param>
/// <param name="ASize">Number of bytes.</param>
/// <returns>True if all ASize bytes can be read. False for nil.</returns>
function IsReadableMemory(P: Pointer; ASize: NativeUInt): Boolean;

/// <summary>Follows jump stubs to the real code of a function.</summary>
/// <param name="AFunc">Function address, for example from @SomeFunction.</param>
/// <param name="AMaxHops">Most stubs to follow in a row.</param>
/// <returns>The address the stub jumps to, or AFunc unchanged when it
/// doesn't start with a stub.</returns>
/// <remarks>Recognizes import, runtime package and linker stubs: x86
/// jmp [rip+x], jmp [abs] and jmp imm; ARM64 adrp/ldr/br and b; ARM b and
/// ldr pc.</remarks>
function ResolveJumpThunk(AFunc: Pointer; AMaxHops: Integer = 4): Pointer;

/// <summary>Estimates the size of a native function in this
/// process.</summary>
/// <param name="AFunc">Function address.</param>
/// <param name="AMaxSize">Largest size, in bytes, to scan.</param>
/// <returns>Estimated size in bytes, or 0 if the address can't be
/// read.</returns>
/// <remarks>Stops at a return, unconditional jump or trap that no earlier
/// branch jumps past, at invalid code, at unreadable memory, or at
/// AMaxSize. On x86 a pushed address inside the function also counts as
/// reachable, which covers Win32 try/finally and try/except blocks. A function that ends in a call that never returns, such as
/// raise, runs on into the next function.</remarks>
function GetFunctionExtent(AFunc: Pointer; AMaxSize: Integer = 4096): Integer;

/// <summary>Disassembles a native function in this process with the
/// default format.</summary>
/// <param name="AFunc">Function address, for example from @SomeFunction.</param>
/// <param name="ASize">Bytes to disassemble. Negative means use
/// GetFunctionExtent.</param>
/// <returns>One instruction per line.</returns>
/// <exception cref="ECapstone">AFunc is nil or the engine can't
/// open.</exception>
function DisAsmFunctionCode(const AFunc: Pointer; ASize: Integer = -1): string; overload;

/// <summary>Disassembles a native function in this process.</summary>
/// <param name="AFunc">Function address, for example from @SomeFunction.</param>
/// <param name="AOptions">How each line is formatted, whether to follow
/// stubs, and the size limit.</param>
/// <param name="ASize">Bytes to disassemble. Negative means use
/// GetFunctionExtent.</param>
/// <returns>One instruction per line.</returns>
/// <exception cref="ECapstone">AFunc is nil or the engine can't
/// open.</exception>
function DisAsmFunctionCode(const AFunc: Pointer; const AOptions: TCsFormatOptions;
  ASize: Integer = -1): string; overload;

/// <summary>Disassembles a native function into a string list, with the
/// default format.</summary>
/// <param name="AFunc">Function address.</param>
/// <param name="AList">Receives one line per instruction. Existing lines
/// are kept.</param>
/// <param name="ASize">Bytes to disassemble. Negative means use
/// GetFunctionExtent.</param>
procedure DisasmToStrings(const AFunc: Pointer; AList: TStrings;
  ASize: Integer = -1); overload;

/// <summary>Disassembles a native function into a string list.</summary>
/// <param name="AFunc">Function address.</param>
/// <param name="AList">Receives one line per instruction. Existing lines
/// are kept.</param>
/// <param name="AOptions">How each line is formatted.</param>
/// <param name="ASize">Bytes to disassemble. Negative means use
/// GetFunctionExtent.</param>
procedure DisasmToStrings(const AFunc: Pointer; AList: TStrings;
  const AOptions: TCsFormatOptions; ASize: Integer = -1); overload;

/// <summary>Finds the code address of a method by name.</summary>
/// <param name="AClass">Class that declares or inherits the method.</param>
/// <param name="AName">Method name.</param>
/// <returns>The code address, or nil when not found.</returns>
/// <remarks>Delphi uses extended RTTI, so public and published methods are
/// found. FPC finds published methods only.</remarks>
function GetMethodCodeAddress(AClass: TClass; const AName: string): Pointer;

/// <summary>Disassembles a method found by name, with the default
/// format.</summary>
/// <param name="AClass">Class that declares or inherits the method.</param>
/// <param name="AName">Method name.</param>
/// <param name="ASize">Bytes to disassemble. Negative means use
/// GetFunctionExtent.</param>
/// <returns>One instruction per line.</returns>
/// <exception cref="ECapstone">The method isn't found.</exception>
function DisasmMethod(AClass: TClass; const AName: string;
  ASize: Integer = -1): string; overload;

/// <summary>Disassembles a method found by name.</summary>
/// <param name="AClass">Class that declares or inherits the method.</param>
/// <param name="AName">Method name.</param>
/// <param name="AOptions">How each line is formatted.</param>
/// <param name="ASize">Bytes to disassemble. Negative means use
/// GetFunctionExtent.</param>
/// <returns>One instruction per line.</returns>
/// <exception cref="ECapstone">The method isn't found.</exception>
function DisasmMethod(AClass: TClass; const AName: string;
  const AOptions: TCsFormatOptions; ASize: Integer = -1): string; overload;

{ Formatting }

/// <summary>Formats one instruction as text.</summary>
/// <param name="AInsn">The instruction.</param>
/// <param name="AOptions">Which parts to show and how.</param>
/// <param name="ABase">Start address, subtracted when RelativeAddress is
/// set.</param>
/// <returns>The formatted line, without a line break.</returns>
function FormatInsn(const AInsn: TCsInsn; const AOptions: TCsFormatOptions;
  ABase: UInt64 = 0): string;

{ Instruction classification. These need instruction details
  (TCapstone.Details := True); without them they return False. }

/// <summary>Checks whether an instruction belongs to a Capstone
/// group.</summary>
/// <param name="AInsn">The instruction. Needs details.</param>
/// <param name="AGroup">A CS_GRP_* constant or an architecture group
/// constant.</param>
/// <returns>True if the instruction is in the group. False without
/// details.</returns>
function InsnInGroup(const AInsn: TCsInsn; AGroup: Byte): Boolean;

/// <summary>Checks for a call instruction (CS_GRP_CALL).</summary>
/// <param name="AInsn">The instruction. Needs details.</param>
/// <returns>True for a call. False without details.</returns>
function IsCall(const AInsn: TCsInsn): Boolean;

/// <summary>Checks for a jump, conditional or not (CS_GRP_JUMP).</summary>
/// <param name="AInsn">The instruction. Needs details.</param>
/// <returns>True for a jump. False without details.</returns>
function IsJump(const AInsn: TCsInsn): Boolean;

/// <summary>Checks for a return (CS_GRP_RET or CS_GRP_IRET).</summary>
/// <param name="AInsn">The instruction. Needs details.</param>
/// <returns>True for a return. False without details.</returns>
function IsRet(const AInsn: TCsInsn): Boolean;

/// <summary>Checks for an interrupt instruction (CS_GRP_INT).</summary>
/// <param name="AInsn">The instruction. Needs details.</param>
/// <returns>True for an interrupt. False without details.</returns>
function IsInterrupt(const AInsn: TCsInsn): Boolean;

/// <summary>Checks for a branch with a relative target
/// (CS_GRP_BRANCH_RELATIVE).</summary>
/// <param name="AInsn">The instruction. Needs details.</param>
/// <returns>True for a relative branch. False without details.</returns>
function IsRelativeBranch(const AInsn: TCsInsn): Boolean;

/// <summary>Checks for a jump that always transfers control.</summary>
/// <param name="AInsn">The instruction. Needs details.</param>
/// <param name="AArch">Architecture the instruction came from.</param>
/// <returns>True for jmp (x86), b and br (ARM64), or b, bx and loads into
/// pc (ARM). False without details.</returns>
function IsUnconditionalJump(const AInsn: TCsInsn; AArch: TCsArch): Boolean;

/// <summary>Checks for an instruction that stops execution.</summary>
/// <param name="AInsn">The instruction.</param>
/// <param name="AArch">Architecture the instruction came from.</param>
/// <returns>True for int3, ud2 and hlt (x86), brk and udf (ARM64), or udf
/// (ARM).</returns>
function IsTrap(const AInsn: TCsInsn; AArch: TCsArch): Boolean;

/// <summary>Gets the target address of a direct jump or call.</summary>
/// <param name="AInsn">The instruction. Needs details.</param>
/// <param name="AArch">Architecture the instruction came from.</param>
/// <param name="ATarget">Receives the target address, or 0.</param>
/// <returns>True if the instruction is a jump or call with an immediate
/// target. False for indirect branches and without details.</returns>
function BranchTarget(const AInsn: TCsInsn; AArch: TCsArch;
  out ATarget: UInt64): Boolean;

implementation

uses
{$IFDEF FPC}
  {$IFDEF MSWINDOWS} Windows, {$ELSE} BaseUnix, {$ENDIF}
{$ELSE}
  {$IFDEF MSWINDOWS} Winapi.Windows, {$ENDIF}
  {$IFDEF POSIX} Posix.Unistd, {$ENDIF}
  System.Rtti,
{$ENDIF}
  Capstone.Api, Capstone.X86, Capstone.Arm, Capstone.Arm64;

resourcestring
  rsErrOpenFmt = 'Capstone could not open the engine: %s';
  rsErrMethodNotFoundFmt = 'Method %s.%s not found (it needs RTTI: public or published)';
  rsErrNilCode = 'No code address given';

{ TCsFormatOptions }

class function TCsFormatOptions.Default: TCsFormatOptions;
begin
  Result.ShowAddress := True;
  Result.RelativeAddress := False;
  Result.ShowBytes := True;
  Result.UpperCase := False;
  Result.Syntax := cssIntel;
  Result.FollowThunks := True;
  Result.MaxFunctionSize := 4096;
end;

{ Engine setup }

procedure GetNativeArchMode(out AArch: TCsArch; out AMode: TCsModeSet);
begin
{$IF Defined(CS_NATIVE_X64)}
  AArch := csaX86;
  AMode := [csm64];
{$ELSEIF Defined(CS_NATIVE_X86)}
  AArch := csaX86;
  AMode := [csm32];
{$ELSEIF Defined(CS_NATIVE_ARM64)}
  AArch := csaARM64;
  AMode := [csmLittleEndian];
{$ELSEIF Defined(CS_NATIVE_ARM)}
  AArch := csaARM;
  AMode := [csmARM];
{$ELSE}
  AArch := csaUnknown;
  AMode := [];
{$IFEND}
end;

procedure OpenOrRaise(ADisasm: TCapstone; ACode: Pointer; ASize: NativeUInt);
begin
  if not ADisasm.Open(ACode, ASize) then
    raise ECapstone.CreateFmt(rsErrOpenFmt, [ADisasm.LastErrorMessage]);
end;

function CreateNativeDisassembler(ADetails: Boolean; ASyntax: TCsSyntax): TCapstone;
var
  A: TCsArch;
  M: TCsModeSet;
begin
  GetNativeArchMode(A, M);
  Result := TCapstone.Create;
  Result.Arch := A;
  Result.Mode := M;
  Result.Details := ADetails;
  Result.Syntax := ASyntax;
end;

// Native code address of a function pointer. On 32-bit ARM an odd address
// means Thumb code: the real start is one byte lower.
function NativeCodeStart(AFunc: Pointer; ADisasm: TCapstone): Pointer;
begin
  Result := AFunc;
{$IFDEF CS_NATIVE_ARM}
  if (NativeUInt(AFunc) and 1) <> 0 then
  begin
    Result := Pointer(NativeUInt(AFunc) and not NativeUInt(1));
    if ADisasm <> nil then
      ADisasm.Mode := [csmThumb];
  end;
{$ENDIF}
end;

{ Iterating }

function ForEachInsn(ACode: Pointer; ASize: NativeUInt; AAddr: UInt64;
  AArch: TCsArch; const AMode: TCsModeSet; const AProc: TCsInsnCallback;
  ADetails: Boolean): Integer;
var
  disasm: TCapstone;
  insn: TCsInsn;
  addr: UInt64;
begin
  Result := 0;
  disasm := TCapstone.Create;
  try
    disasm.Arch := AArch;
    disasm.Mode := AMode;
    disasm.Details := ADetails;
    OpenOrRaise(disasm, ACode, ASize);
    addr := AAddr;
    while disasm.GetNext(addr, insn) do
    begin
      Inc(Result);
      if not AProc(insn) then
        Break;
    end;
  finally
    disasm.Free;
  end;
end;

function ForEachInsn(ACode: Pointer; ASize: NativeUInt;
  const AProc: TCsInsnCallback): Integer;
var
  A: TCsArch;
  M: TCsModeSet;
  P: Pointer;
begin
  GetNativeArchMode(A, M);
  P := ACode;
{$IFDEF CS_NATIVE_ARM}
  if (NativeUInt(P) and 1) <> 0 then
  begin
    P := Pointer(NativeUInt(P) and not NativeUInt(1));
    M := [csmThumb];
  end;
{$ENDIF}
  Result := ForEachInsn(P, ASize, UInt64(NativeUInt(P)), A, M, AProc, True);
end;

{ Buffers }

function HexToBytes(const AHex: string): TBytes;
var
  S: string;
  I, N: Integer;
  C: Char;
begin
  // Drop separators and 0x / \x prefixes, keep only hex digits.
  S := StringReplace(AHex, '0x', ' ', [rfReplaceAll, rfIgnoreCase]);
  S := StringReplace(S, '\x', ' ', [rfReplaceAll, rfIgnoreCase]);
  N := 0;
  SetLength(Result, Length(S) div 2 + 1);
  I := 1;
  while I <= Length(S) do
  begin
    C := S[I];
    if CharInSet(C, [' ', #9, #10, #13, ',', ';', ':', '-', '$', 'h', 'H']) then
    begin
      Inc(I);
      Continue;
    end;
    if (I = Length(S)) or not CharInSet(S[I + 1], ['0'..'9', 'a'..'f', 'A'..'F']) then
      raise EConvertError.CreateFmt('Invalid hex near position %d in "%s"', [I, AHex]);
    Result[N] := StrToInt('$' + C + S[I + 1]);
    Inc(N);
    Inc(I, 2);
  end;
  SetLength(Result, N);
end;

function DisassembleBytes(ACode: Pointer; ASize: NativeUInt; AArch: TCsArch;
  const AMode: TCsModeSet; ABase: UInt64): TCsInsnArray;
var
  disasm: TCapstone;
  insn: TCsInsn;
  addr: UInt64;
  N: Integer;
begin
  SetLength(Result, 0);
  if (ACode = nil) or (ASize = 0) then
    Exit;
  N := 0;
  disasm := TCapstone.Create;
  try
    disasm.Arch := AArch;
    disasm.Mode := AMode;
    OpenOrRaise(disasm, ACode, ASize);
    addr := ABase;
    while disasm.GetNext(addr, insn) do
    begin
      if N = Length(Result) then
        SetLength(Result, N * 2 + 16);
      insn.detail := nil; // points into the engine; not valid after this loop
      Result[N] := insn;
      Inc(N);
    end;
  finally
    disasm.Free;
  end;
  SetLength(Result, N);
end;

function DisassembleBytes(const ABytes: TBytes; AArch: TCsArch;
  const AMode: TCsModeSet; ABase: UInt64): TCsInsnArray;
begin
  if Length(ABytes) = 0 then
    SetLength(Result, 0)
  else
    Result := DisassembleBytes(@ABytes[0], Length(ABytes), AArch, AMode, ABase);
end;

function DisassembleHex(const AHex: string; AArch: TCsArch;
  const AMode: TCsModeSet; const AOptions: TCsFormatOptions; ABase: UInt64): string;
var
  bytes: TBytes;
  disasm: TCapstone;
  insn: TCsInsn;
  addr: UInt64;
  lines: TStringList;
begin
  Result := '';
  bytes := HexToBytes(AHex);
  if Length(bytes) = 0 then
    Exit;
  lines := TStringList.Create;
  disasm := TCapstone.Create;
  try
    disasm.Arch := AArch;
    disasm.Mode := AMode;
    disasm.Syntax := AOptions.Syntax;
    OpenOrRaise(disasm, @bytes[0], Length(bytes));
    addr := ABase;
    while disasm.GetNext(addr, insn) do
      lines.Add(FormatInsn(insn, AOptions, ABase));
    Result := lines.Text;
  finally
    disasm.Free;
    lines.Free;
  end;
end;

function DisassembleHex(const AHex: string; AArch: TCsArch;
  const AMode: TCsModeSet; ABase: UInt64): string;
begin
  Result := DisassembleHex(AHex, AArch, AMode, TCsFormatOptions.Default, ABase);
end;

{ Memory }

{$IFDEF MSWINDOWS}
function ReadableSize(P: Pointer; AMax: NativeUInt): NativeUInt;
const
  READABLE = PAGE_READONLY or PAGE_READWRITE or PAGE_WRITECOPY or
    PAGE_EXECUTE_READ or PAGE_EXECUTE_READWRITE or PAGE_EXECUTE_WRITECOPY;
var
  mbi: TMemoryBasicInformation;
  cur, regionEnd: NativeUInt;
begin
  Result := 0;
  cur := NativeUInt(P);
  while Result < AMax do
  begin
    if VirtualQuery(Pointer(cur), mbi, SizeOf(mbi)) <> SizeOf(mbi) then
      Break;
    if (mbi.State <> MEM_COMMIT) or ((mbi.Protect and READABLE) = 0) or
      ((mbi.Protect and (PAGE_GUARD or PAGE_NOACCESS)) <> 0) then
      Break;
    regionEnd := NativeUInt(mbi.BaseAddress) + mbi.RegionSize;
    if regionEnd <= cur then
      Break;
    Inc(Result, regionEnd - cur);
    cur := regionEnd;
  end;
  if Result > AMax then
    Result := AMax;
end;
{$ELSE}
// POSIX has no portable "is this readable" call. Writing the memory into a
// pipe makes the kernel do the check: unreadable memory fails with EFAULT
// instead of crashing the process. Probing is done one page at a time.
function ReadableSize(P: Pointer; AMax: NativeUInt): NativeUInt;
const
  PAGE = 4096;
var
{$IFDEF FPC}
  fds: TFilDes;
{$ELSE}
  fds: TPipeDescriptors;
{$ENDIF}
  buf: array[0..PAGE - 1] of Byte;
  cur, chunk: NativeUInt;
  n: NativeInt;
  rd, wr: Integer;
begin
  Result := 0;
{$IFDEF FPC}
  if fpPipe(fds) <> 0 then
  begin
    Result := AMax; // can't check: assume readable
    Exit;
  end;
  rd := fds[0];
  wr := fds[1];
{$ELSE}
  if pipe(fds) <> 0 then
  begin
    Result := AMax; // can't check: assume readable
    Exit;
  end;
  rd := fds.ReadDes;
  wr := fds.WriteDes;
{$ENDIF}
  try
    cur := NativeUInt(P);
    while Result < AMax do
    begin
      chunk := PAGE - (cur mod PAGE);
      if chunk > AMax - Result then
        chunk := AMax - Result;
{$IFDEF FPC}
      n := fpWrite(wr, Pointer(cur), chunk);
      if n > 0 then
        fpRead(rd, @buf[0], n);
{$ELSE}
      n := __write(wr, Pointer(cur), chunk);
      if n > 0 then
        __read(rd, @buf[0], n);
{$ENDIF}
      if n <= 0 then
        Break;
      Inc(Result, NativeUInt(n));
      Inc(cur, NativeUInt(n));
    end;
  finally
{$IFDEF FPC}
    fpClose(rd);
    fpClose(wr);
{$ELSE}
    __close(rd);
    __close(wr);
{$ENDIF}
  end;
end;
{$ENDIF}

function IsReadableMemory(P: Pointer; ASize: NativeUInt): Boolean;
begin
  Result := (P <> nil) and (ReadableSize(P, ASize) = ASize);
end;

{ Classification }

function InsnInGroup(const AInsn: TCsInsn; AGroup: Byte): Boolean;
var
  I: Integer;
begin
  Result := False;
  if AInsn.detail = nil then
    Exit;
  for I := 0 to Integer(AInsn.detail^.groups_count) - 1 do
    if AInsn.detail^.groups[I] = AGroup then
    begin
      Result := True;
      Exit;
    end;
end;

function IsCall(const AInsn: TCsInsn): Boolean;
begin
  Result := InsnInGroup(AInsn, CS_GRP_CALL);
end;

function IsJump(const AInsn: TCsInsn): Boolean;
begin
  Result := InsnInGroup(AInsn, CS_GRP_JUMP);
end;

function IsRet(const AInsn: TCsInsn): Boolean;
begin
  Result := InsnInGroup(AInsn, CS_GRP_RET) or InsnInGroup(AInsn, CS_GRP_IRET);
end;

function IsInterrupt(const AInsn: TCsInsn): Boolean;
begin
  Result := InsnInGroup(AInsn, CS_GRP_INT);
end;

function IsRelativeBranch(const AInsn: TCsInsn): Boolean;
begin
  Result := InsnInGroup(AInsn, CS_GRP_BRANCH_RELATIVE);
end;

// True if any register operand of an ARM instruction is PC.
function ArmWritesPC(const AInsn: TCsInsn): Boolean;
var
  I: Integer;
begin
  Result := False;
  if AInsn.detail = nil then
    Exit;
  for I := 0 to Integer(AInsn.detail^.arm.op_count) - 1 do
    if (AInsn.detail^.arm.operands[I].type_ = ARM_OP_REG) and
      (AInsn.detail^.arm.operands[I].detail.reg = ARM_REG_PC) then
    begin
      Result := True;
      Exit;
    end;
end;

function IsUnconditionalJump(const AInsn: TCsInsn; AArch: TCsArch): Boolean;
begin
  Result := False;
  if AInsn.detail = nil then
    Exit;
  case AArch of
    csaX86:
      Result := (AInsn.id = X86_INS_JMP) or (AInsn.id = X86_INS_LJMP);
    csaARM64:
      Result := (AInsn.id = ARM64_INS_BR) or
        ((AInsn.id = ARM64_INS_B) and
         ((AInsn.detail^.arm64.cc = ARM64_CC_INVALID) or (AInsn.detail^.arm64.cc = ARM64_CC_AL)));
    csaARM:
      if (AInsn.detail^.arm.cc = ARM_CC_AL) or (AInsn.detail^.arm.cc = ARM_CC_INVALID) then
        Result := (AInsn.id = ARM_INS_B) or (AInsn.id = ARM_INS_BX) or
          (((AInsn.id = ARM_INS_POP) or (AInsn.id = ARM_INS_LDM) or
            (AInsn.id = ARM_INS_LDR)) and ArmWritesPC(AInsn));
  end;
end;

function IsTrap(const AInsn: TCsInsn; AArch: TCsArch): Boolean;
begin
  case AArch of
    csaX86:
      Result := (AInsn.id = X86_INS_INT3) or (AInsn.id = X86_INS_UD2) or
        (AInsn.id = X86_INS_HLT);
    csaARM64:
      Result := (AInsn.id = ARM64_INS_BRK) or (AInsn.id = ARM64_INS_UDF);
    csaARM:
      Result := AInsn.id = ARM_INS_UDF;
  else
    Result := False;
  end;
end;

function BranchTarget(const AInsn: TCsInsn; AArch: TCsArch;
  out ATarget: UInt64): Boolean;
var
  I: Integer;
begin
  Result := False;
  ATarget := 0;
  if (AInsn.detail = nil) or not (IsJump(AInsn) or IsCall(AInsn)) then
    Exit;
  // The target is the last immediate operand (ARM64 tbz has a bit number first).
  case AArch of
    csaX86:
      for I := 0 to Integer(AInsn.detail^.x86.op_count) - 1 do
        if AInsn.detail^.x86.operands[I].type_ = X86_OP_IMM then
        begin
          ATarget := UInt64(AInsn.detail^.x86.operands[I].detail.imm);
          Result := True;
        end;
    csaARM64:
      for I := 0 to Integer(AInsn.detail^.arm64.op_count) - 1 do
        if AInsn.detail^.arm64.operands[I].type_ = ARM64_OP_IMM then
        begin
          ATarget := UInt64(AInsn.detail^.arm64.operands[I].detail.imm);
          Result := True;
        end;
    csaARM:
      for I := 0 to Integer(AInsn.detail^.arm.op_count) - 1 do
        if AInsn.detail^.arm.operands[I].type_ = ARM_OP_IMM then
        begin
          ATarget := UInt64(Cardinal(AInsn.detail^.arm.operands[I].detail.imm));
          Result := True;
        end;
  end;
end;

{ Thunks }

function ReadPointerAt(AAddr: UInt64; out AValue: Pointer): Boolean;
var
  P: Pointer;
begin
  P := Pointer(NativeUInt(AAddr));
  Result := IsReadableMemory(P, SizeOf(Pointer));
  if Result then
    AValue := PPointer(P)^
  else
    AValue := nil;
end;

// One hop: returns the stub's destination, or nil when P isn't a stub.
function ResolveOneThunk(P: Pointer): Pointer;
var
  disasm: TCapstone;
  insn: array[0..2] of TCsInsn;
  addr, target, page: UInt64;
  avail: NativeUInt;
  count: Integer;
  reg: Integer;
  disp: Int64;
  mem: x86_op_mem;
begin
  Result := nil;
  avail := ReadableSize(P, 16);
  if avail = 0 then
    Exit;
  disasm := CreateNativeDisassembler(True);
  try
    P := NativeCodeStart(P, disasm);
    OpenOrRaise(disasm, P, avail);
    addr := UInt64(NativeUInt(P));
    count := 0;
    case disasm.Arch of
      csaX86:
        begin
          if not disasm.GetNext(addr, insn[0]) or (insn[0].id <> X86_INS_JMP) or
            (insn[0].detail^.x86.op_count <> 1) then
            Exit;
          case insn[0].detail^.x86.operands[0].type_ of
            X86_OP_IMM:
              Result := Pointer(NativeUInt(insn[0].detail^.x86.operands[0].detail.imm));
            X86_OP_MEM_:
              begin
                mem := insn[0].detail^.x86.operands[0].detail.mem;
                if mem.index <> X86_REG_INVALID then
                  Exit;
                if mem.base = X86_REG_RIP then
                  target := insn[0].address + insn[0].size + UInt64(mem.disp)
                else if mem.base = X86_REG_INVALID then
                  target := UInt64(mem.disp)
                else
                  Exit;
                ReadPointerAt(target, Result);
              end;
          end;
        end;
      csaARM64:
        begin
          if not disasm.GetNext(addr, insn[0]) then
            Exit;
          // b <target>
          if (insn[0].id = ARM64_INS_B) and IsUnconditionalJump(insn[0], csaARM64) and
            BranchTarget(insn[0], csaARM64, target) then
          begin
            Result := Pointer(NativeUInt(target));
            Exit;
          end;
          // adrp xN, page / ldr xN, [xN, #off] / br xN
          if (insn[0].id <> ARM64_INS_ADRP) or (insn[0].detail^.arm64.op_count < 2) then
            Exit;
          reg := insn[0].detail^.arm64.operands[0].detail.reg;
          page := UInt64(insn[0].detail^.arm64.operands[1].detail.imm);
          if not disasm.GetNext(addr, insn[1]) or (insn[1].id <> ARM64_INS_LDR) or
            (insn[1].detail^.arm64.op_count < 2) or
            (insn[1].detail^.arm64.operands[0].detail.reg <> reg) or
            (insn[1].detail^.arm64.operands[1].type_ <> ARM64_OP_MEM_) or
            (insn[1].detail^.arm64.operands[1].detail.mem.base <> reg) then
            Exit;
          disp := insn[1].detail^.arm64.operands[1].detail.mem.disp;
          if not disasm.GetNext(addr, insn[2]) or (insn[2].id <> ARM64_INS_BR) or
            (insn[2].detail^.arm64.operands[0].detail.reg <> reg) then
            Exit;
          ReadPointerAt(page + UInt64(disp), Result);
        end;
      csaARM:
        begin
          if not disasm.GetNext(addr, insn[0]) then
            Exit;
          // b <target>
          if (insn[0].id = ARM_INS_B) and IsUnconditionalJump(insn[0], csaARM) and
            BranchTarget(insn[0], csaARM, target) then
            Result := Pointer(NativeUInt(target))
          // ldr pc, [pc, #off]  (pc reads as the instruction address + 8 in ARM mode)
          else if (insn[0].id = ARM_INS_LDR) and (insn[0].detail^.arm.op_count = 2) and
            ArmWritesPC(insn[0]) and (insn[0].detail^.arm.operands[1].type_ = ARM_OP_MEM_) and
            (insn[0].detail^.arm.operands[1].detail.mem.base = ARM_REG_PC) then
            ReadPointerAt(insn[0].address + 8 +
              UInt64(Int64(insn[0].detail^.arm.operands[1].detail.mem.disp)), Result);
        end;
    end;
    if count < 0 then; // keeps some compilers quiet about an unused local
  finally
    disasm.Free;
  end;
end;

function ResolveJumpThunk(AFunc: Pointer; AMaxHops: Integer): Pointer;
var
  next: Pointer;
  hop: Integer;
begin
  Result := AFunc;
  for hop := 1 to AMaxHops do
  begin
    next := ResolveOneThunk(Result);
    if (next = nil) or (next = Result) then
      Break;
    Result := next;
  end;
end;

{ Function extent }

function GetFunctionExtent(AFunc: Pointer; AMaxSize: Integer): Integer;
var
  disasm: TCapstone;
  insn: TCsInsn;
  start, addr, insnEnd, furthest, target: UInt64;
  avail: NativeUInt;
  P: Pointer;
begin
  Result := 0;
  if (AFunc = nil) or (AMaxSize <= 0) then
    Exit;
  disasm := CreateNativeDisassembler(True);
  try
    P := NativeCodeStart(AFunc, disasm);
    avail := ReadableSize(P, NativeUInt(AMaxSize));
    if avail = 0 then
      Exit;
    OpenOrRaise(disasm, P, avail);
    start := UInt64(NativeUInt(P));
    addr := start;
    furthest := start;
    while disasm.GetNext(addr, insn) do
    begin
      insnEnd := insn.address + insn.size;
      Result := Integer(insnEnd - start);
      // id 0 is data skipped by SKIPDATA: not code, so the function ended.
      if insn.id = 0 then
      begin
        Result := Integer(insn.address - start);
        Break;
      end;
      // Remember the furthest forward branch inside the function, so an
      // early return or jump doesn't end it while code after it is reachable.
      if IsJump(insn) and BranchTarget(insn, disasm.Arch, target) and
        (target > insn.address) and (target < start + avail) and (target > furthest) then
        furthest := target;
      // Win32 try/finally and try/except push the address of code later in
      // the function (the finally epilogue or the handler) and reach it with
      // "pop eax; jmp eax" or an exception, not with a branch.
      if (disasm.Arch = csaX86) and (insn.id = X86_INS_PUSH) and
        (insn.detail^.x86.op_count = 1) and
        (insn.detail^.x86.operands[0].type_ = X86_OP_IMM) then
      begin
        target := UInt64(insn.detail^.x86.operands[0].detail.imm);
        if (target > insn.address) and (target < start + avail) and (target > furthest) then
          furthest := target;
      end;
      if (IsRet(insn) or IsUnconditionalJump(insn, disasm.Arch) or IsTrap(insn, disasm.Arch)) and
        (insnEnd > furthest) then
        Break;
    end;
  finally
    disasm.Free;
  end;
end;

{ Formatting }

function FormatInsn(const AInsn: TCsInsn; const AOptions: TCsFormatOptions;
  ABase: UInt64): string;
var
  S: string;
begin
  Result := '';
  if AOptions.ShowAddress then
  begin
    if AOptions.RelativeAddress then
      Result := Format('+0x%.4x  ', [AInsn.address - ABase])
    else
      Result := Format('%.*x  ', [SizeOf(Pointer) * 2, AInsn.address]);
  end;
  if AOptions.ShowBytes then
  begin
    if AInsn.size > 0 then
      S := TCapstoneUtils.BufferToHex(@AInsn.bytes[0], AInsn.size)
    else
      S := '';
    Result := Result + Format('%-24s', [S]);
  end;
  if AInsn.op_str <> '' then
    S := AInsn.mnemonic + ' ' + AInsn.op_str
  else
    S := AInsn.mnemonic;
  if AOptions.UpperCase then
    S := SysUtils.UpperCase(S);
  Result := TrimRight(Result + S);
end;

{ Functions in this process }

procedure FunctionLines(AFunc: Pointer; const AOptions: TCsFormatOptions;
  ASize: Integer; ALines: TStrings);
var
  disasm: TCapstone;
  insn: TCsInsn;
  P: Pointer;
  size: NativeUInt;
  start, addr: UInt64;
begin
  if AFunc = nil then
    raise ECapstone.Create(rsErrNilCode);
  if AOptions.FollowThunks then
    AFunc := ResolveJumpThunk(AFunc);
  if ASize < 0 then
    size := NativeUInt(GetFunctionExtent(AFunc, AOptions.MaxFunctionSize))
  else
    size := ReadableSize(NativeCodeStart(AFunc, nil), NativeUInt(ASize));
  if size = 0 then
    Exit;
  disasm := CreateNativeDisassembler(False, AOptions.Syntax);
  try
    P := NativeCodeStart(AFunc, disasm);
    OpenOrRaise(disasm, P, size);
    start := UInt64(NativeUInt(P));
    addr := start;
    while disasm.GetNext(addr, insn) do
      ALines.Add(FormatInsn(insn, AOptions, start));
  finally
    disasm.Free;
  end;
end;

function DisAsmFunctionCode(const AFunc: Pointer; const AOptions: TCsFormatOptions;
  ASize: Integer): string;
var
  lines: TStringList;
begin
  lines := TStringList.Create;
  try
    FunctionLines(AFunc, AOptions, ASize, lines);
    Result := lines.Text;
  finally
    lines.Free;
  end;
end;

function DisAsmFunctionCode(const AFunc: Pointer; ASize: Integer): string;
begin
  Result := DisAsmFunctionCode(AFunc, TCsFormatOptions.Default, ASize);
end;

procedure DisasmToStrings(const AFunc: Pointer; AList: TStrings;
  const AOptions: TCsFormatOptions; ASize: Integer);
begin
  AList.BeginUpdate;
  try
    FunctionLines(AFunc, AOptions, ASize, AList);
  finally
    AList.EndUpdate;
  end;
end;

procedure DisasmToStrings(const AFunc: Pointer; AList: TStrings; ASize: Integer);
begin
  DisasmToStrings(AFunc, AList, TCsFormatOptions.Default, ASize);
end;

function GetMethodCodeAddress(AClass: TClass; const AName: string): Pointer;
{$IFNDEF FPC}
var
  ctx: TRttiContext;
  typ: TRttiType;
  method: TRttiMethod;
{$ENDIF}
begin
  Result := nil;
  if AClass = nil then
    Exit;
{$IFNDEF FPC}
  ctx := TRttiContext.Create;
  try
    typ := ctx.GetType(AClass);
    if typ <> nil then
    begin
      method := typ.GetMethod(AName);
      if method <> nil then
        Result := method.CodeAddress;
    end;
  finally
    ctx.Free;
  end;
{$ENDIF}
  if Result = nil then
    Result := AClass.MethodAddress(AName); // published methods
end;

function DisasmMethod(AClass: TClass; const AName: string;
  const AOptions: TCsFormatOptions; ASize: Integer): string;
var
  P: Pointer;
  className: string;
begin
  P := GetMethodCodeAddress(AClass, AName);
  if P = nil then
  begin
    if AClass <> nil then
      className := AClass.ClassName
    else
      className := 'nil';
    raise ECapstone.CreateFmt(rsErrMethodNotFoundFmt, [className, AName]);
  end;
  Result := DisAsmFunctionCode(P, AOptions, ASize);
end;

function DisasmMethod(AClass: TClass; const AName: string; ASize: Integer): string;
begin
  Result := DisasmMethod(AClass, AName, TCsFormatOptions.Default, ASize);
end;

end.
