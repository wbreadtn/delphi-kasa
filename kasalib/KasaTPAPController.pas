unit KasaTPAPController;

{ TPAP HTTP transport for plug-class Kasa/Tapo devices (SMART.KASASWITCH/
  SMART.KASAPLUG/SMART.TAPOPLUG), ported from python-kasa's
  kasa/transports/tpaptransport.py - verified against a local clone of
  commit 8aa83923ee875a3b7e71c50e614af4f4b1ef7ba8 (branch
  ZeliardM:feature/tpap). See KasaTPAPCrypto.pas's unit header for why this
  is NOT re-derived from a web-fetched copy of that file.

  SCOPE: only the "tls:0, dac:0, noc:0, pake:[2]" plug-class TPAP variant is
  implemented - plain HTTP on port 80, SPAKE2+ suite type 1 (cipher_suites:
  [1], as the real client always offers), AES-128-CCM session encryption,
  passcode_type "userpw" (account password) with a "default_userpw"
  (MAC-derived) fallback. DAC (device attestation certificate) and NOC
  (network-onboarding certificate) handling - needed only for TLS-mode-2
  cameras/robots/hubs - is deliberately NOT implemented; this mirrors
  KasaTPAPCrypto.pas's own scope restriction. If a plug is ever seen
  advertising a different "pake"/"tls" combination, extend accordingly
  rather than assuming this path still applies.

  This is a NEW, ISOLATED unit - it does not touch/modify
  KasaKLAPController.pas or KasaXORController.pas, and has no dependency on
  HomeAuto13+'s ThreadSafeInifileU/AutoMisc, consistent with the rest of the
  standalone Kasa library (C:\Dvlp\Kasa, synced to the public delphi-kasa
  repo). }

interface

uses
  System.SysUtils, System.Classes, IdHTTP, IdSSLOpenSSL, IdGlobal,
  IdCoder, IdCoderMIME, IdException, IdExceptionCore, IdStack,
  SuperObject,
  KasaCrypto, KasaTPAPCrypto;

type
  TKasaLogger = procedure(Sender: TObject; Text: string) of object;

  // Mirrors KasaKLAPController's TKasaKLAPClient shape (constructor
  // parameters, TurnOn/TurnOff/GetDeviceInfo/PerformSend method names and
  // KasaLogger callback) for consistency, so ExecKasaCommand's dispatch code
  // in AutoMisc.pas reads the same way for both transports.
  TKasaTPAPClient = class
  private
    FHost: string;
    FPort: Integer;
    FUsername: string;
    FPassword: string;
    FDeviceMac: string;        // colon-separated, e.g. 'AA:BB:CC:11:22:33' - required for default-passcode login and TpapMacPassFromDeviceMac
    FSessionKey: TBytes;
    FBaseNonce: TBytes;
    FSequence: Cardinal;
    FDsUrl: string;
    FKasaLogger: TKasaLogger;
    function DoLogin: Boolean;
    function PerformLoginStep(const Params: ISuperObject; const StepName: string;
      out Result_: ISuperObject; var ErrorMsg: string): Boolean;
    function PostJSON(const Url: string; const Body: ISuperObject; out ResponseText: string;
      out ErrorMsg: string): Boolean;
    function PostOctetStream(const Url: string; const Body: TBytes; out ResponseBytes: TBytes;
      out ErrorMsg: string): Boolean;
    procedure InvalidateSession;
    procedure Log(const Text: string);
  public
    constructor Create(const AHost: string; APort: Integer = 80;
      const AUsername: string = ''; const APassword: string = ''; const ADeviceMac: string = '');
    destructor Destroy; override;

    function SendCommand(ACommand: string; var Res: string): Boolean;
    function PerformSend(Command: string): Boolean;
    function TurnOn: Boolean;
    function TurnOff: Boolean;
    function GetDeviceInfo(var Res: string): Boolean;

    // True once a login (pake_register/pake_share) has succeeded and the
    // resulting session key/ds_url are still considered valid - i.e. this
    // instance can be reused by a caller to skip a fresh login/handshake.
    // Becomes False again after InvalidateSession (session-lost response,
    // encrypt/decrypt failure, or /ds POST failure) - see SendCommand.
    function HasSession: Boolean;

    property Host: string read FHost write FHost;
    property Port: Integer read FPort write FPort;
    property Username: string read FUsername write FUsername;
    property Password: string read FPassword write FPassword;
    property DeviceMac: string read FDeviceMac write FDeviceMac;
    property KasaLogger: TKasaLogger read FKasaLogger write FKasaLogger;
  end;

implementation

const
  // python-kasa always sends cipher_suites: [1] in pake_register (suite 1 =
  // P-256/SHA-256 HMAC confirmation) - see tpaptransport.py's try_login.
  TPAP_CIPHER_SUITES_OFFERED = 1;

function Base64EncodeBytes(const B: TBytes): string;
var
  IdB: TIdBytes;
begin
  SetLength(IdB, Length(B));
  if Length(B) > 0 then
    Move(B[0], IdB[0], Length(B));
  Result := TIdEncoderMIME.EncodeBytes(IdB);
end;

function Base64DecodeBytes(const S: string): TBytes;
var
  IdB: TIdBytes;
begin
  IdB := TIdDecoderMIME.DecodeBytes(S);
  SetLength(Result, Length(IdB));
  if Length(IdB) > 0 then
    Move(IdB[0], Result[0], Length(IdB));
end;

// user_random only needs to be unpredictable per-login, not cryptographically
// bound to anything else client-side (the real security comes from the
// SPAKE2+ math itself, which already uses OpenSSL's RAND_bytes for the
// scalar x inside TpapSpake2PShare) - a plain PRNG is what
// TKasaKLAPClient.GenerateRandomBytes already uses for the equivalent KLAP
// local_seed, so this mirrors that existing pattern rather than introducing
// a second OpenSSL RAND_bytes binding just for this one non-secret value.
function GenerateRandomBytes(ALength: Integer): TBytes;
var
  I: Integer;
begin
  SetLength(Result, ALength);
  Randomize;
  for I := 0 to ALength - 1 do
    Result[I] := Random(256);
end;

constructor TKasaTPAPClient.Create(const AHost: string; APort: Integer;
  const AUsername, APassword, ADeviceMac: string);
begin
  inherited Create;
  FHost := AHost;
  FPort := APort;
  FUsername := AUsername;
  FPassword := APassword;
  FDeviceMac := ADeviceMac;
  FSequence := 0;
  FDsUrl := '';
end;

destructor TKasaTPAPClient.Destroy;
begin
  inherited;
end;

procedure TKasaTPAPClient.Log(const Text: string);
begin
  if Assigned(FKasaLogger) then
    FKasaLogger(Self, Text);
end;

procedure TKasaTPAPClient.InvalidateSession;
begin
  SetLength(FSessionKey, 0);
  SetLength(FBaseNonce, 0);
  FSequence := 0;
  FDsUrl := '';
end;

function TKasaTPAPClient.HasSession: Boolean;
begin
  Result := (Length(FSessionKey) > 0) and (FDsUrl <> '');
end;

function TKasaTPAPClient.PostJSON(const Url: string; const Body: ISuperObject;
  out ResponseText: string; out ErrorMsg: string): Boolean;
var
  Http: TIdHTTP;
  RequestStream, ResponseStream: TStringStream;
begin
  Result := False;
  ResponseText := '';
  ErrorMsg := '';
  Http := TIdHTTP.Create(nil);
  try
    Http.ConnectTimeout := 2000;
    Http.ReadTimeout := 10000;
    Http.Request.ContentType := 'application/json';
    Http.Request.Accept := 'application/json';
    RequestStream := TStringStream.Create(Body.AsJSon, TEncoding.UTF8);
    ResponseStream := TStringStream.Create('', TEncoding.UTF8);
    try
      try
        Http.Post(Url, RequestStream, ResponseStream);
        ResponseText := ResponseStream.DataString;
        Result := True;
      except
        on E: EIdHTTPProtocolException do
        begin
          // The device can still answer a login step with a JSON error body
          // on a non-200 status (e.g. a locked-out device) - capture it the
          // same way a 200 response would be, callers inspect error_code.
          ResponseText := E.ErrorMessage;
          if ResponseText <> '' then
            Result := True
          else
            ErrorMsg := Format('TPAP HTTP error posting to %s: %s', [Url, E.Message]);
        end;
        on E: Exception do
          ErrorMsg := Format('TPAP HTTP request to %s failed: %s', [Url, E.Message]);
      end;
    finally
      RequestStream.Free;
      ResponseStream.Free;
    end;
  finally
    Http.Free;
  end;
end;

function TKasaTPAPClient.PostOctetStream(const Url: string; const Body: TBytes;
  out ResponseBytes: TBytes; out ErrorMsg: string): Boolean;
var
  Http: TIdHTTP;
  RequestStream, ResponseStream: TMemoryStream;
begin
  Result := False;
  SetLength(ResponseBytes, 0);
  ErrorMsg := '';
  Http := TIdHTTP.Create(nil);
  try
    Http.ConnectTimeout := 2000;
    Http.ReadTimeout := 10000;
    Http.Request.ContentType := 'application/octet-stream';
    RequestStream := TMemoryStream.Create;
    ResponseStream := TMemoryStream.Create;
    try
      if Length(Body) > 0 then
        RequestStream.WriteBuffer(Body[0], Length(Body));
      RequestStream.Position := 0;
      try
        Http.Post(Url, RequestStream, ResponseStream);
        SetLength(ResponseBytes, ResponseStream.Size);
        if ResponseStream.Size > 0 then
        begin
          ResponseStream.Position := 0;
          ResponseStream.ReadBuffer(ResponseBytes[0], ResponseStream.Size);
        end;
        Result := True;
      except
        on E: EIdHTTPProtocolException do
        begin
          // A dropped session answers /ds with a plain JSON error body
          // instead of an encrypted one - surface the bytes so the caller's
          // decrypt attempt fails cleanly and the session-lost path (see
          // SendCommand) can detect it via the plain-JSON fallback check.
          SetLength(ResponseBytes, Length(E.ErrorMessage));
          if Length(E.ErrorMessage) > 0 then
            Move(TEncoding.UTF8.GetBytes(E.ErrorMessage)[0], ResponseBytes[0], Length(ResponseBytes));
          Result := True;
        end;
        on E: Exception do
          ErrorMsg := Format('TPAP HTTP request to %s failed: %s', [Url, E.Message]);
      end;
    finally
      RequestStream.Free;
      ResponseStream.Free;
    end;
  finally
    Http.Free;
  end;
end;

function TKasaTPAPClient.PerformLoginStep(const Params: ISuperObject;
  const StepName: string; out Result_: ISuperObject; var ErrorMsg: string): Boolean;
var
  Body, Response: ISuperObject;
  ResponseText: string;
  ErrorCode: Integer;
begin
  Result := False;
  Result_ := nil;
  Body := SO;
  Body.S['method'] := 'login';
  Body.O['params'] := Params;

  if not PostJSON(Format('http://%s:%d/', [FHost, FPort]), Body, ResponseText, ErrorMsg) then
    Exit;

  Response := SO(ResponseText);
  if Response = nil then
  begin
    ErrorMsg := Format('TPAP %s: response was not valid JSON: %s', [StepName, ResponseText]);
    Exit;
  end;

  ErrorCode := Response.I['error_code'];
  if ErrorCode <> 0 then
  begin
    ErrorMsg := Format('TPAP %s failed for %s: error_code %d (%s)',
      [StepName, FHost, ErrorCode, ResponseText]);
    Exit;
  end;

  Result_ := Response.O['result'];
  if Result_ = nil then
  begin
    ErrorMsg := Format('TPAP %s: response missing result object.', [StepName]);
    Exit;
  end;
  Result := True;
end;

function TKasaTPAPClient.DoLogin: Boolean;
var
  UserRandomBytes: TBytes;
  UserRandomB64: string;
  RegisterParams, RegisterResult, ExtraCryptObj, ExtraCryptParams: ISuperObject;
  ShareParams, ShareResult: ISuperObject;
  ErrorMsg: string;
  DevSaltB64, DevRandomB64, DevShareB64: string;
  Iterations, SuiteType: Integer;
  CredentialsString: string;
  Passcode: string;
  ExtraCrypt: TTpapExtraCrypt;
  UserShare, UserConfirm, ExpectedDevConfirm, SharedKey: TBytes;
  DevConfirmB64, ExpectedDevConfirmB64: string;
  SessionId: string;
  StartSeq: Int64;
begin
  Result := False;
  InvalidateSession;

  if FDeviceMac = '' then
  begin
    Log('TPAP login failed: DeviceMac is required (for the default-passcode fallback and, when no account password is set, as the login credential).');
    Exit;
  end;

  // --- pake_register ---
  UserRandomBytes := GenerateRandomBytes(32);
  UserRandomB64 := Base64EncodeBytes(UserRandomBytes);

  RegisterParams := SO;
  RegisterParams.S['sub_method'] := 'pake_register';
  RegisterParams.S['username'] := KasaCrypto.BytesToHex(KasaCrypto.MD5Hash('admin')); // crypto.py's md5_hex("admin")
  RegisterParams.S['user_random'] := UserRandomB64;
  RegisterParams.O['cipher_suites'] := SA([TPAP_CIPHER_SUITES_OFFERED]);
  RegisterParams.O['encryption'] := SA(['aes_128_ccm']);
  // "userpw" if an account password was supplied, else fall back to the
  // MAC-derived default passcode (passcode_type "default_userpw") - mirrors
  // tpaptransport.py's _get_passcode_type/_get_candidate_secrets for the
  // Kasa IOT device family (pake intersecting {2} -> userpw, else default).
  if FPassword <> ''
    then RegisterParams.S['passcode_type'] := 'userpw'
    else RegisterParams.S['passcode_type'] := 'default_userpw';

  Log('TPAP pake_register -> ' + RegisterParams.AsJSon);
  if not PerformLoginStep(RegisterParams, 'pake_register', RegisterResult, ErrorMsg) then
  begin
    Log(ErrorMsg);
    Exit;
  end;
  Log('TPAP pake_register result: ' + RegisterResult.AsJSon);

  DevRandomB64 := RegisterResult.S['dev_random'];
  DevSaltB64 := RegisterResult.S['dev_salt'];
  DevShareB64 := RegisterResult.S['dev_share'];
  if (DevRandomB64 = '') or (DevSaltB64 = '') or (DevShareB64 = '') then
  begin
    Log('TPAP pake_register response missing dev_random/dev_salt/dev_share.');
    Exit;
  end;
  SuiteType := RegisterResult.I['cipher_suites'];
  if SuiteType = 0 then
    SuiteType := TPAP_CIPHER_SUITES_OFFERED;
  Iterations := RegisterResult.I['iterations'];
  if Iterations <= 0 then
    Iterations := 10000; // DEFAULT_PAKE_ITERATIONS, matches tpaptransport.py

  // --- credentials string, encoded per the device's extra_crypt (see
  // TpapBuildCredentials in KasaTPAPCrypto.pas) - mirrors tpaptransport.py's
  // _resolve_credentials: default-passcode logins use an empty username
  // (the device doesn't want a "username/passcode" shape for those), an
  // account-password login passes the real username through.
  if FPassword <> '' then
  begin
    Passcode := FPassword;
  end
  else
  begin
    Passcode := TpapMacPassFromDeviceMac(FDeviceMac, ErrorMsg);
    if ErrorMsg <> '' then
    begin
      Log('TPAP: failed to derive default passcode: ' + ErrorMsg);
      Exit;
    end;
  end;

  FillChar(ExtraCrypt, SizeOf(ExtraCrypt), 0);
  ExtraCryptObj := RegisterResult.O['extra_crypt'];
  if (ExtraCryptObj <> nil) and (ExtraCryptObj.DataType = stObject) then
  begin
    ExtraCrypt.HasValue := True;
    ExtraCrypt.CryptType := ExtraCryptObj.S['type'];
    ExtraCryptParams := ExtraCryptObj.O['params'];
    if (ExtraCryptParams <> nil) and (ExtraCryptParams.DataType = stObject) then
    begin
      ExtraCrypt.PasswdId := ExtraCryptParams.I['passwd_id'];
      ExtraCrypt.PasswdPrefix := ExtraCryptParams.S['passwd_prefix'];
      ExtraCrypt.AuthkeyTmpkey := ExtraCryptParams.S['authkey_tmpkey'];
      ExtraCrypt.AuthkeyDictionary := ExtraCryptParams.S['authkey_dictionary'];
      ExtraCrypt.ShaName := ExtraCryptParams.I['sha_name'];
      ExtraCrypt.ShaSalt := ExtraCryptParams.S['sha_salt'];
    end;
  end;

  if FPassword <> ''
    then CredentialsString := TpapBuildCredentials(ExtraCrypt, FUsername, Passcode, StringReplace(StringReplace(FDeviceMac, ':', '', [rfReplaceAll]), '-', '', [rfReplaceAll]))
    else CredentialsString := TpapBuildCredentials(ExtraCrypt, '', Passcode, StringReplace(StringReplace(FDeviceMac, ':', '', [rfReplaceAll]), '-', '', [rfReplaceAll]));

  // --- SPAKE2+ pake_share math ---
  if not TpapSpake2PShare(TEncoding.ASCII.GetBytes(CredentialsString), SuiteType,
       Base64DecodeBytes(DevSaltB64), Iterations, UserRandomBytes,
       Base64DecodeBytes(DevRandomB64), Base64DecodeBytes(DevShareB64),
       UserShare, UserConfirm, ExpectedDevConfirm, SharedKey, ErrorMsg) then
  begin
    Log('TPAP SPAKE2+ pake_share computation failed: ' + ErrorMsg);
    Exit;
  end;
  ExpectedDevConfirmB64 := Base64EncodeBytes(ExpectedDevConfirm);

  ShareParams := SO;
  ShareParams.S['sub_method'] := 'pake_share';
  ShareParams.S['user_share'] := Base64EncodeBytes(UserShare);
  ShareParams.S['user_confirm'] := Base64EncodeBytes(UserConfirm);

  Log('TPAP pake_share -> ' + ShareParams.AsJSon);
  if not PerformLoginStep(ShareParams, 'pake_share', ShareResult, ErrorMsg) then
  begin
    // A rejected pake_share counts toward the device's lockout - do not
    // retry automatically (matches tpaptransport.py's comment/behavior).
    Log(ErrorMsg);
    Exit;
  end;
  Log('TPAP pake_share result: ' + ShareResult.AsJSon);

  DevConfirmB64 := ShareResult.S['dev_confirm'];
  if DevConfirmB64 = '' then
  begin
    Log('TPAP pake_share response missing dev_confirm.');
    Exit;
  end;
  if DevConfirmB64 <> ExpectedDevConfirmB64 then
  begin
    Log('TPAP confirmation mismatch - credentials rejected by device.');
    Exit;
  end;

  SessionId := ShareResult.S['sessionId'];
  if SessionId = '' then
    SessionId := ShareResult.S['stok'];
  if SessionId = '' then
  begin
    Log('TPAP pake_share response missing sessionId/stok.');
    Exit;
  end;
  StartSeq := ShareResult.I['start_seq'];

  if not TpapAes128CcmKeyNonceFromShared(SharedKey, FSessionKey, FBaseNonce, ErrorMsg) then
  begin
    Log('TPAP session key/nonce derivation failed: ' + ErrorMsg);
    Exit;
  end;
  FSequence := Cardinal(StartSeq);
  FDsUrl := Format('http://%s:%d/stok=%s/ds', [FHost, FPort, SessionId]);
  Log(Format('TPAP session established: ds_url=%s, start_seq=%d', [FDsUrl, FSequence]));
  Result := True;
end;

function TKasaTPAPClient.SendCommand(ACommand: string; var Res: string): Boolean;
var
  ErrorMsg: string;
  PlaintextBytes, WirePayload, ResponseBytes, DecryptedBytes: TBytes;
  ResponseSeq: Cardinal;
  ReqSeq: Cardinal;
  PlainReply: ISuperObject;
  ReplyErrorCode: Integer;
const
  // tpaptransport.py's SESSION_LOST_ERROR_CODES - a device answering with
  // one of these (on a plain, unencrypted JSON body) means it dropped the
  // session; log in again and resend once.
  SESSION_LOST_ERROR_CODES: array[0..4] of Integer = (-2402, -2101, -40420, -40421, -40401);

  function IsSessionLostCode(Code: Integer): Boolean;
  var
    I: Integer;
  begin
    Result := False;
    for I := Low(SESSION_LOST_ERROR_CODES) to High(SESSION_LOST_ERROR_CODES) do
      if SESSION_LOST_ERROR_CODES[I] = Code then
      begin
        Result := True;
        Exit;
      end;
  end;

  function Attempt: Boolean;
  begin
    Result := False;
    Res := '';

    ReqSeq := FSequence;
    PlaintextBytes := TEncoding.UTF8.GetBytes(ACommand);
    if not TpapAes128CcmEncrypt(FSessionKey, FBaseNonce, ReqSeq, PlaintextBytes, WirePayload, ErrorMsg) then
    begin
      Log('TPAP encrypt failed: ' + ErrorMsg);
      Exit;
    end;
    Inc(FSequence);

    if not PostOctetStream(FDsUrl, WirePayload, ResponseBytes, ErrorMsg) then
    begin
      Log('TPAP /ds POST failed: ' + ErrorMsg);
      InvalidateSession;
      Exit;
    end;

    // A dropped session answers with a plain JSON error body instead of an
    // encrypted payload - detect that before attempting to decrypt it as
    // ciphertext (matches tpaptransport.py's _json_reply/_raise_if_session_lost).
    PlainReply := nil;
    try
      PlainReply := SO(TEncoding.UTF8.GetString(ResponseBytes));
    except
      PlainReply := nil;
    end;
    if (PlainReply <> nil) and (PlainReply.DataType = stObject) then
    begin
      ReplyErrorCode := PlainReply.I['error_code'];
      if ReplyErrorCode = 0 then
        ReplyErrorCode := PlainReply.I['err_code'];
      if IsSessionLostCode(ReplyErrorCode) then
      begin
        Log(Format('TPAP: device dropped the session (error_code %d) - will re-login and retry.', [ReplyErrorCode]));
        InvalidateSession;
        Exit;
      end;
      Log(Format('TPAP: device returned an unencrypted error reply (error_code %d): %s',
        [ReplyErrorCode, TEncoding.UTF8.GetString(ResponseBytes)]));
      Exit;
    end;

    if not TpapAes128CcmDecrypt(FSessionKey, FBaseNonce, ResponseBytes, ResponseSeq, DecryptedBytes, ErrorMsg) then
    begin
      Log('TPAP decrypt failed: ' + ErrorMsg);
      InvalidateSession;
      Exit;
    end;

    Res := TEncoding.UTF8.GetString(DecryptedBytes);
    Result := True;
  end;

begin
  Result := False;
  Res := '';

  if (Length(FSessionKey) = 0) or (FDsUrl = '') then
    if not DoLogin then
      Exit;

  if Attempt then
  begin
    Result := True;
    Exit;
  end;

  // One re-login-and-retry, same as the real transport's "logs in again and
  // resends" behavior for a dropped session - never retried if DoLogin
  // itself fails (e.g. credentials rejected, device locked).
  if (Length(FSessionKey) = 0) or (FDsUrl = '') then
  begin
    if not DoLogin then
      Exit;
    Result := Attempt;
  end;
end;

function TKasaTPAPClient.PerformSend(Command: string): Boolean;
var
  Response: string;
begin
  if SendCommand(Command, Response) then
    Result := (Pos('"error_code":0', Response) > 0) or (Pos('"result":', Response) > 0)
  else
    Result := False;
end;

function TKasaTPAPClient.TurnOn: Boolean;
begin
  Result := PerformSend('{"method":"set_device_info","params":{"device_on":true}}');
end;

function TKasaTPAPClient.TurnOff: Boolean;
begin
  Result := PerformSend('{"method":"set_device_info","params":{"device_on":false}}');
end;

function TKasaTPAPClient.GetDeviceInfo(var Res: string): Boolean;
begin
  Result := SendCommand('{"method":"get_device_info","params":null}', Res);
end;

end.
