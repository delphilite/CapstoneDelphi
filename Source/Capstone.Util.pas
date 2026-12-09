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

interface

uses
  SysUtils,
  Capstone;

function DisAsmFunctionCode(const AFunc: Pointer; ASize: Integer = -1): string;

implementation

function DisAsmFunctionCode(const AFunc: Pointer; ASize: Integer = -1): string;
var
  aInsn: TCsInsn;
  disasm: TCapstone;
  nAddr: UInt64;
  nSize: NativeUInt;
  builder: TStringBuilder;
begin
  if ASize < 0 then
    nSize := MaxInt
  else nSize := ASize;
  builder := nil;
  disasm := TCapstone.Create;
  try
    builder := TStringBuilder.Create;
{$IFDEF CPUX64}
    disasm.Mode := [csm64];
{$ELSE}
    Mode := [csm32];
{$ENDIF}
    disasm.Arch := csaX86;
    nAddr := UInt64(AFunc);
    if disasm.Open(AFunc, nSize) then
      while disasm.GetNext(nAddr, aInsn) do
      begin
        builder.appendLine(aInsn.ToString);
        if (ASize < 0) and (aInsn.mnemonic = 'ret') then
          Break;
      end;
    Result := builder.ToString;
  finally
    disasm.Free;
    builder.Free;
  end;
end;

end.
