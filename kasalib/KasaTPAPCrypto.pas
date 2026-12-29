unit KasaTPAPCrypto;

{ SPAKE2+ and supporting crypto primitives for the TPAP login, ported from
  python-kasa's kasa/transports/tpap/crypto.py - verified byte-for-byte
  against a local clone of commit 8aa83923ee875a3b7e71c50e614af4f4b1ef7ba8
  (branch ZeliardM:feature/tpap) before writing a single line of this unit,
  specifically BECAUSE web-fetched copies of that file were observed to
  corrupt long hex literals and byte-string constants (spurious line breaks
  inserted mid-token) - never re-derive the M/N curve point constants or any
  other byte constant below from a web-fetched rendering; re-clone the repo
  and read the file from disk instead.

  SCOPE: only SPAKE2+ suite types 1 and 2 are implemented - P-256
  (secp256r1), HMAC confirmation (not CMAC), SHA-256 transcript hash for
  suite 1 / SHA-512 for suite 2. That is the only suite type any live TPAP
  test report (HS200/EP25/P100/P110/P125M) has shown a Kasa/Tapo plug
  advertise - cipher_suites comes back as 1 in every report seen, and the
  client's pake_register request itself only ever offers cipher_suites: [1].
  Suite types 3/4 (P-384), 5 (P-521) and the CMAC-confirmation suites (8/9)
  are for camera/robot/hub device families this unit deliberately does not
  support - TpapSpake2PShare raises a clear "unsupported suite type" error
  for those rather than silently producing wrong output. Extend
  SuiteParameters/suite-hash/suite-mac dispatch if a plug is ever seen
  advertising a different suite.

  DAC (device attestation certificate) and NOC (network-onboarding
  certificate) handling - needed only for TLS-mode-2 cameras/robots/hubs -
  is NOT implemented here. This unit is for the "tls:0, dac:0, noc:0,
  pake:[2]" plug-class TPAP variant only (confirmed via live discovery data
  for HS200(US) hw5.26 fw1.4.0, EP25(US), P100/P110/P125M).

  Like AnkerSolixCrypto.pas (the HomeAuto-internal copy), the BIGNUM/EC/EVP
  primitives needed here are not exposed by Indy's IdSSLOpenSSLHeaders (only
  the newer EVP_PKEY_derive family is bound there), so this unit loads them
  directly from a libeay32.dll it locates via KasaTPAPOpenSSLLibPath (see
  below) - unlike AnkerSolixCrypto.pas, this unit has NO dependency on
  HomeAuto13+'s ThreadSafeInifileU/AutoMisc, since it lives in the standalone
  Kasa library (C:\Dvlp\Kasa) synced to the public delphi-kasa repo and must
  build and run independently of the full HomeAuto13+ application. }

interface

uses
  Windows, SysUtils, IdGlobal, IdCTypes, IdSSLOpenSSLHeaders;

var
  // Full path (or bare filename, resolved via the OS's normal DLL search
  // order) to the OpenSSL libeay32.dll this unit should load. Defaults to
  // '' (-> bare 'libeay32.dll'). HomeAuto13+'s integration code should set
  // this from its own [OpenSSL] ini keys before the first TPAP call, same as
  // it already does for Indy's OpenSSL path in AutoMainNew.pas's FormCreate -
  // mirrors the public-repo pattern already used for AnkerSolixCrypto.pas's
  // published copy (AnkerSolixOpenSSLLibPath).
  KasaTPAPOpenSSLLibPath: string = '';

  // TEST-ONLY HOOK: when non-empty, TpapSpake2PShare uses this EXACT hex-
  // encoded scalar for its internal random value x instead of calling
  // RAND_bytes - this is what makes a byte-for-byte cross-check against a
  // reference implementation (e.g. python-kasa's spake2p_share with
  // secrets.randbelow monkeypatched to a fixed value) possible at all, since
  // x is otherwise randomly generated per spec and the real function has no
  // parameter for it. MUST remain '' (empty) in any production code path -
  // setting it makes every SPAKE2+ login use the SAME ephemeral scalar, which
  // is a serious security defect (breaks the protocol's forward secrecy and
  // replay resistance) if ever left enabled outside a controlled test. Not
  // read anywhere except TpapSpake2PShare's x-generation step below.
  KasaTPAPTestForcedScalarHex: string = '';

type
  // Mirrors python-kasa's build_credentials "extra_crypt" dict (parsed by the
  // caller from pake_register's JSON response) - how the device wants the
  // passcode encoded before it's used as SPAKE2+ credentials.
  TTpapExtraCrypt = record
    HasValue: Boolean;
    CryptType: string;         // 'password_shadow' / 'password_authkey' / 'password_sha_with_salt' / other (falls back to username/passcode)
    PasswdId: Integer;         // password_shadow only: 1=md5crypt, 2=sha1, 3=sha1-username-mac-shadow, 5=sha256crypt
    PasswdPrefix: string;      // password_shadow only: glibc crypt() prefix, e.g. '$1$salt$' or '$5$rounds=N$salt$'
    AuthkeyTmpkey: string;     // password_authkey only
    AuthkeyDictionary: string; // password_authkey only
    ShaName: Integer;          // password_sha_with_salt only: 0 = "admin" username hint, else "user"
    ShaSalt: string;           // password_sha_with_salt only: base64-encoded salt
  end;

// HKDF (RFC 5869), full extract-then-expand, hash selectable by name ('SHA256'
// or 'SHA512') - matches Python cryptography's HKDF(algorithm, length, salt,
// info).derive(ikm) exactly, including that "ikm" here is the un-extracted
// input keying material, not a pre-extracted PRK.
function HKDF(const HashName: string; const IKM, Salt, Info: TBytes; OutLen: Integer; out ErrorMsg: string): TBytes;

// Returns the TPAP default passcode derived from the device's MAC address
// (crypto.py's mac_pass_from_device_mac) - used for passcode_type
// "default_userpw"/"setupcode" logins when no account password applies.
function TpapMacPassFromDeviceMac(const MacColon: string; out ErrorMsg: string): string;

// Encodes Passcode as the device's extra_crypt (from pake_register's
// response) requires, mirroring crypto.py's build_credentials. If
// ExtraCrypt.HasValue is False (or its CryptType is unrecognized), returns
// Username+'/'+Passcode (or just Passcode if Username = '').
function TpapBuildCredentials(const ExtraCrypt: TTpapExtraCrypt; const Username,
  Passcode, MacNoColon: string): string;

// Performs the pake_share half of the SPAKE2+ exchange (suite types 1/2,
// P-256 only - see unit header). Credentials/Salt/UserRandom/DevRandom/
// DevShare are all RAW bytes (caller base64-decodes the JSON fields first);
// UserShare/UserConfirm/ExpectedDevConfirm/SharedKey are returned RAW too
// (caller base64-encodes UserShare/UserConfirm before sending, and compares
// ExpectedDevConfirm byte-for-byte against the device's base64-decoded
// dev_confirm). Returns False with ErrorMsg set rather than raising,
// consistent with this codebase's existing Kasa client style.
function TpapSpake2PShare(const Credentials: TBytes; SuiteType: Integer;
  const Salt: TBytes; Iterations: Integer; const UserRandom, DevRandom,
  DevShare: TBytes; out UserShare, UserConfirm, ExpectedDevConfirm,
  SharedKey: TBytes; out ErrorMsg: string): Boolean;

// Derives the TPAP session key (16 bytes) and base nonce (12 bytes) from the
// SPAKE2+ shared key, mirroring TpapEncryptionSession.key_nonce_from_shared
// for the "aes_128_ccm" cipher ID (the only one plug-class devices have been
// observed to select - see unit header scope note). Both derivations use
// plain HKDF-SHA256 with FIXED salt/info byte strings (standard RFC 5869
// usage here, NOT the output-length-as-salt-length quirk that applies only
// inside TpapSpake2PShare's internal confirmation-key derivation).
function TpapAes128CcmKeyNonceFromShared(const SharedKey: TBytes;
  out SessionKey, BaseNonce: TBytes; out ErrorMsg: string): Boolean;

// Encrypts Plaintext for sending over the TPAP session, mirroring
// TpapEncryptionSession.encrypt: derives the per-request nonce from BaseNonce
// and Seq (big-endian, last 4 bytes replaced), AES-128-CCM-encrypts with a
// 16-byte tag and no AAD, and returns the full wire payload (4-byte
// big-endian Seq prefix + ciphertext+tag) ready to POST as
// application/octet-stream to /stok=<id>/ds.
function TpapAes128CcmEncrypt(const SessionKey, BaseNonce: TBytes; Seq: Cardinal;
  const Plaintext: TBytes; out WirePayload: TBytes; out ErrorMsg: string): Boolean;

// Decrypts a TPAP response payload (4-byte big-endian response-sequence
// prefix + ciphertext+tag, as received from /stok=<id>/ds), mirroring
// TpapEncryptionSession.decrypt. ResponseSeq is the sequence number found in
// the response's own prefix (python-kasa logs, but does not hard-require, a
// match against the request's sequence - see tpaptransport.py's comment on
// response_seq != request_seq). Returns False (with ErrorMsg set) if the
// AEAD tag fails to verify - treat that as a dropped/corrupted session, same
// as the real transport does (InvalidTag -> KasaException).
function TpapAes128CcmDecrypt(const SessionKey, BaseNonce: TBytes;
  const WirePayload: TBytes; out ResponseSeq: Cardinal; out Plaintext: TBytes;
  out ErrorMsg: string): Boolean;

implementation

uses
  KasaCrypto;

const
  NID_X9_62_prime256v1 = 415;
  POINT_CONVERSION_UNCOMPRESSED = 4;
  P256_FIELD_LEN = 32;    // P-256 field/order size in bytes
  P256_POINT_LEN = 65;    // uncompressed P-256 point: 0x04 + 32 + 32
  PAKE_CONTEXT_TAG: AnsiString = 'PAKE V1';

  // Suite 1/2's fixed M/N curve point constants (uncompressed P-256 points),
  // verified byte-for-byte against tpap/crypto.py's _suite_parameters() read
  // directly off disk from the cloned repo - do not re-derive from a
  // web-fetched copy of that file (see unit header).
  SUITE12_M_HEX = '02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f';
  SUITE12_N_HEX = '03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49';

  // EVP_CIPHER_CTX_ctrl "type" values for AEAD tag/IV-length handling - these
  // are the modern EVP_CTRL_AEAD_* names/values (EVP_CTRL_CCM_SET_IVLEN etc.
  // are just #defines aliasing these in OpenSSL's own evp.h), confirmed
  // unchanged since GCM/CCM support was added in OpenSSL 1.0.1, so valid for
  // the 1.0.2-era libeay32.dll this project links. Values verified against
  // openssl/openssl's actual include/openssl/evp.h.in source, not guessed.
  EVP_CTRL_AEAD_SET_IVLEN = $09;
  EVP_CTRL_AEAD_GET_TAG   = $10;
  EVP_CTRL_AEAD_SET_TAG   = $11;
  TPAP_CCM_TAG_LEN  = 16; // bytes - matches TpapEncryptionSession.TAG_LEN
  TPAP_CCM_NONCE_LEN = 12; // bytes - matches TpapEncryptionSession.NONCE_LEN (NOT OpenSSL's CCM default of 7)

type
  PEVP_MD = Pointer;
  PEVP_CIPHER = Pointer;

  TEC_GROUP_new_by_curve_name = function(nid: TIdC_INT): PEC_GROUP; cdecl;
  TEC_GROUP_free = procedure(group: PEC_GROUP); cdecl;
  TEC_GROUP_get0_generator = function(group: PEC_GROUP): PEC_POINT; cdecl;
  TEC_GROUP_get_order = function(group: PEC_GROUP; order: PBIGNUM; ctx: PBN_CTX): TIdC_INT; cdecl;
  TEC_POINT_new = function(group: PEC_GROUP): PEC_POINT; cdecl;
  TEC_POINT_free = procedure(point: PEC_POINT); cdecl;
  TEC_POINT_oct2point = function(group: PEC_GROUP; p: PEC_POINT;
    buf: PByte; len: NativeUInt; ctx: PBN_CTX): TIdC_INT; cdecl;
  TEC_POINT_point2oct = function(group: PEC_GROUP; p: PEC_POINT; form: TIdC_INT;
    buf: PByte; len: NativeUInt; ctx: PBN_CTX): NativeUInt; cdecl;
  TEC_POINT_mul = function(group: PEC_GROUP; r: PEC_POINT; n: PBIGNUM;
    q: PEC_POINT; m: PBIGNUM; ctx: PBN_CTX): TIdC_INT; cdecl;
  TEC_POINT_add = function(group: PEC_GROUP; r: PEC_POINT; a: PEC_POINT;
    b: PEC_POINT; ctx: PBN_CTX): TIdC_INT; cdecl;
  TEC_POINT_invert = function(group: PEC_GROUP; a: PEC_POINT; ctx: PBN_CTX): TIdC_INT; cdecl;

  TBN_new = function: PBIGNUM; cdecl;
  TBN_free = procedure(bn: PBIGNUM); cdecl;
  TBN_bin2bn = function(s: PByte; len: TIdC_INT; ret: PBIGNUM): PBIGNUM; cdecl;
  TBN_bn2bin = function(bn: PBIGNUM; too: PByte): TIdC_INT; cdecl;
  TBN_div = function(dv: PBIGNUM; rem_: PBIGNUM; a: PBIGNUM; d: PBIGNUM; ctx: PBN_CTX): TIdC_INT; cdecl;
  TBN_CTX_new = function: PBN_CTX; cdecl;
  TBN_CTX_free = procedure(ctx: PBN_CTX); cdecl;

  TEVP_sha256 = function: PEVP_MD; cdecl;
  TEVP_sha512 = function: PEVP_MD; cdecl;
  THMAC = function(evp_md: PEVP_MD; key: Pointer; key_len: TIdC_INT;
    d: PByte; n: NativeUInt; md: PByte; md_len: PCardinal): PByte; cdecl;
  TPKCS5_PBKDF2_HMAC = function(pass: PAnsiChar; passlen: TIdC_INT;
    salt: PByte; saltlen: TIdC_INT; iter: TIdC_INT; digest: PEVP_MD;
    keylen: TIdC_INT; outbuf: PByte): TIdC_INT; cdecl;
  TRAND_bytes = function(buf: PByte; num: TIdC_INT): TIdC_INT; cdecl;
  // One-shot digest convenience exports (distinct from the EVP_* streaming
  // API) - signature is `unsigned char *SHA256(const unsigned char *d,
  // size_t n, unsigned char *md)`, returns md on success.
  TSHA256_oneshot = function(d: PByte; n: NativeUInt; md: PByte): PByte; cdecl;
  TSHA512_oneshot = function(d: PByte; n: NativeUInt; md: PByte): PByte; cdecl;

  // AES-128-CCM (AEAD) via the EVP streaming interface - needed because CCM's
  // calling convention differs from CBC/GCM (see TpapAes128CcmEncrypt/Decrypt
  // for the exact sequence; verified against OpenSSL's own documented example
  // at wiki.openssl.org/index.php/EVP_Authenticated_Encryption_and_Decryption,
  // and the EVP_CTRL_* numeric values cross-checked against openssl/openssl's
  // actual evp.h.in source - these constants are unchanged since GCM/CCM were
  // introduced in OpenSSL 1.0.1, so they work with the 1.0.2-era DLL this
  // project links).
  PEVP_CIPHER_CTX = Pointer;
  TEVP_CIPHER_CTX_new = function: PEVP_CIPHER_CTX; cdecl;
  TEVP_CIPHER_CTX_free = procedure(ctx: PEVP_CIPHER_CTX); cdecl;
  TEVP_CIPHER_CTX_ctrl = function(ctx: PEVP_CIPHER_CTX; type_: TIdC_INT;
    arg: TIdC_INT; ptr: Pointer): TIdC_INT; cdecl;
  TEVP_aes_128_ccm = function: PEVP_CIPHER; cdecl;
  TEVP_EncryptInit_ex = function(ctx: PEVP_CIPHER_CTX; cipher: PEVP_CIPHER;
    impl: Pointer; key: PByte; iv: PByte): TIdC_INT; cdecl;
  TEVP_EncryptUpdate = function(ctx: PEVP_CIPHER_CTX; outbuf: PByte;
    outl: PIdC_INT; inbuf: PByte; inl: TIdC_INT): TIdC_INT; cdecl;
  TEVP_EncryptFinal_ex = function(ctx: PEVP_CIPHER_CTX; outbuf: PByte;
    outl: PIdC_INT): TIdC_INT; cdecl;
  TEVP_DecryptInit_ex = function(ctx: PEVP_CIPHER_CTX; cipher: PEVP_CIPHER;
    impl: Pointer; key: PByte; iv: PByte): TIdC_INT; cdecl;
  TEVP_DecryptUpdate = function(ctx: PEVP_CIPHER_CTX; outbuf: PByte;
    outl: PIdC_INT; inbuf: PByte; inl: TIdC_INT): TIdC_INT; cdecl;

var
  hCrypto: HMODULE = 0;
  _EC_GROUP_new_by_curve_name: TEC_GROUP_new_by_curve_name;
  _EC_GROUP_free: TEC_GROUP_free;
  _EC_GROUP_get0_generator: TEC_GROUP_get0_generator;
  _EC_GROUP_get_order: TEC_GROUP_get_order;
  _EC_POINT_new: TEC_POINT_new;
  _EC_POINT_free: TEC_POINT_free;
  _EC_POINT_oct2point: TEC_POINT_oct2point;
  _EC_POINT_point2oct: TEC_POINT_point2oct;
  _EC_POINT_mul: TEC_POINT_mul;
  _EC_POINT_add: TEC_POINT_add;
  _EC_POINT_invert: TEC_POINT_invert;
  _BN_new: TBN_new;
  _BN_free: TBN_free;
  _BN_bin2bn: TBN_bin2bn;
  _BN_bn2bin: TBN_bn2bin;
  _BN_div: TBN_div;
  _BN_CTX_new: TBN_CTX_new;
  _BN_CTX_free: TBN_CTX_free;
  _EVP_sha256: TEVP_sha256;
  _EVP_sha512: TEVP_sha512;
  _HMAC: THMAC;
  _PKCS5_PBKDF2_HMAC: TPKCS5_PBKDF2_HMAC;
  _RAND_bytes: TRAND_bytes;
  _SHA256_oneshot: TSHA256_oneshot;
  _SHA512_oneshot: TSHA512_oneshot;
  _EVP_CIPHER_CTX_new: TEVP_CIPHER_CTX_new;
  _EVP_CIPHER_CTX_free: TEVP_CIPHER_CTX_free;
  _EVP_CIPHER_CTX_ctrl: TEVP_CIPHER_CTX_ctrl;
  _EVP_aes_128_ccm: TEVP_aes_128_ccm;
  _EVP_EncryptInit_ex: TEVP_EncryptInit_ex;
  _EVP_EncryptUpdate: TEVP_EncryptUpdate;
  _EVP_EncryptFinal_ex: TEVP_EncryptFinal_ex;
  _EVP_DecryptInit_ex: TEVP_DecryptInit_ex;
  _EVP_DecryptUpdate: TEVP_DecryptUpdate;

// This unit lives in the standalone Kasa library (C:\Dvlp\Kasa, synced to the
// public delphi-kasa repo alongside KasaKLAPController.pas/KasaXORController.pas/
// KasaCrypto.pas) and so, unlike HomeAuto13+'s own AnkerSolixCrypto.pas, must
// NOT depend on the host app's ThreadSafeInifileU/AutoMisc (SettingsFileName) -
// those units don't exist outside the full HomeAuto13+ project and would break
// this library for any other consumer (including the public repo's own demo
// console app). Instead, expose a plain public path override variable -
// defaults to a bare filename (resolved via the OS's normal DLL search order:
// the exe's own folder, then PATH), same pattern the published (public-repo)
// copy of AnkerSolixCrypto.pas already uses for exactly this reason (see
// anker-solix-delphi-repo memory note: "AnkerSolixOpenSSLLibPath" public var).
// HomeAuto13+'s own integration code (AutoMisc.pas) should set
// KasaTPAPOpenSSLLibPath from its existing [OpenSSL] ini keys before first use,
// the same way it already configures Indy's OpenSSL path in FormCreate.
function ResolveCryptoLibPath: string;
begin
  if KasaTPAPOpenSSLLibPath <> ''
    then Result := KasaTPAPOpenSSLLibPath
    else Result := 'libeay32.dll';
end;

function EnsureLoaded(out ErrorMsg: string): boolean;
begin
  ErrorMsg := '';
  if hCrypto <> 0 then
    Exit(true);
  hCrypto := LoadLibrary(PChar(ResolveCryptoLibPath));
  if hCrypto = 0 then
  begin
    ErrorMsg := format('KasaTPAPCrypto: could not load libeay32.dll from "%s" (Win32 error %d).',
      [ResolveCryptoLibPath, GetLastError]);
    Exit(false);
  end;

  @_EC_GROUP_new_by_curve_name := GetProcAddress(hCrypto, 'EC_GROUP_new_by_curve_name');
  @_EC_GROUP_free := GetProcAddress(hCrypto, 'EC_GROUP_free');
  @_EC_GROUP_get0_generator := GetProcAddress(hCrypto, 'EC_GROUP_get0_generator');
  @_EC_GROUP_get_order := GetProcAddress(hCrypto, 'EC_GROUP_get_order');
  @_EC_POINT_new := GetProcAddress(hCrypto, 'EC_POINT_new');
  @_EC_POINT_free := GetProcAddress(hCrypto, 'EC_POINT_free');
  @_EC_POINT_oct2point := GetProcAddress(hCrypto, 'EC_POINT_oct2point');
  @_EC_POINT_point2oct := GetProcAddress(hCrypto, 'EC_POINT_point2oct');
  @_EC_POINT_mul := GetProcAddress(hCrypto, 'EC_POINT_mul');
  @_EC_POINT_add := GetProcAddress(hCrypto, 'EC_POINT_add');
  @_EC_POINT_invert := GetProcAddress(hCrypto, 'EC_POINT_invert');
  @_BN_new := GetProcAddress(hCrypto, 'BN_new');
  @_BN_free := GetProcAddress(hCrypto, 'BN_free');
  @_BN_bin2bn := GetProcAddress(hCrypto, 'BN_bin2bn');
  @_BN_bn2bin := GetProcAddress(hCrypto, 'BN_bn2bin');
  @_BN_div := GetProcAddress(hCrypto, 'BN_div');
  @_BN_CTX_new := GetProcAddress(hCrypto, 'BN_CTX_new');
  @_BN_CTX_free := GetProcAddress(hCrypto, 'BN_CTX_free');
  @_EVP_sha256 := GetProcAddress(hCrypto, 'EVP_sha256');
  @_EVP_sha512 := GetProcAddress(hCrypto, 'EVP_sha512');
  @_HMAC := GetProcAddress(hCrypto, 'HMAC');
  @_PKCS5_PBKDF2_HMAC := GetProcAddress(hCrypto, 'PKCS5_PBKDF2_HMAC');
  @_RAND_bytes := GetProcAddress(hCrypto, 'RAND_bytes');
  @_SHA256_oneshot := GetProcAddress(hCrypto, 'SHA256');
  @_SHA512_oneshot := GetProcAddress(hCrypto, 'SHA512');
  @_EVP_CIPHER_CTX_new := GetProcAddress(hCrypto, 'EVP_CIPHER_CTX_new');
  @_EVP_CIPHER_CTX_free := GetProcAddress(hCrypto, 'EVP_CIPHER_CTX_free');
  @_EVP_CIPHER_CTX_ctrl := GetProcAddress(hCrypto, 'EVP_CIPHER_CTX_ctrl');
  @_EVP_aes_128_ccm := GetProcAddress(hCrypto, 'EVP_aes_128_ccm');
  @_EVP_EncryptInit_ex := GetProcAddress(hCrypto, 'EVP_EncryptInit_ex');
  @_EVP_EncryptUpdate := GetProcAddress(hCrypto, 'EVP_EncryptUpdate');
  @_EVP_EncryptFinal_ex := GetProcAddress(hCrypto, 'EVP_EncryptFinal_ex');
  @_EVP_DecryptInit_ex := GetProcAddress(hCrypto, 'EVP_DecryptInit_ex');
  @_EVP_DecryptUpdate := GetProcAddress(hCrypto, 'EVP_DecryptUpdate');

  if not (Assigned(_EC_GROUP_new_by_curve_name) and Assigned(_EC_GROUP_free)
      and Assigned(_EC_GROUP_get0_generator) and Assigned(_EC_GROUP_get_order)
      and Assigned(_EC_POINT_new) and Assigned(_EC_POINT_free)
      and Assigned(_EC_POINT_oct2point) and Assigned(_EC_POINT_point2oct)
      and Assigned(_EC_POINT_mul) and Assigned(_EC_POINT_add) and Assigned(_EC_POINT_invert)
      and Assigned(_BN_new) and Assigned(_BN_free) and Assigned(_BN_bin2bn)
      and Assigned(_BN_bn2bin) and Assigned(_BN_div) and Assigned(_BN_CTX_new) and Assigned(_BN_CTX_free)
      and Assigned(_EVP_sha256) and Assigned(_EVP_sha512) and Assigned(_HMAC)
      and Assigned(_PKCS5_PBKDF2_HMAC) and Assigned(_RAND_bytes)
      and Assigned(_SHA256_oneshot) and Assigned(_SHA512_oneshot)
      and Assigned(_EVP_CIPHER_CTX_new) and Assigned(_EVP_CIPHER_CTX_free)
      and Assigned(_EVP_CIPHER_CTX_ctrl) and Assigned(_EVP_aes_128_ccm)
      and Assigned(_EVP_EncryptInit_ex) and Assigned(_EVP_EncryptUpdate)
      and Assigned(_EVP_EncryptFinal_ex) and Assigned(_EVP_DecryptInit_ex)
      and Assigned(_EVP_DecryptUpdate)) then
  begin
    ErrorMsg := 'KasaTPAPCrypto: one or more required BIGNUM/EC/EVP exports were not found in libeay32.dll.';
    FreeLibrary(hCrypto);
    hCrypto := 0;
    Exit(false);
  end;
  Result := true;
end;

function EvpMdForHash(const HashName: string): PEVP_MD;
begin
  if SameText(HashName, 'SHA512')
    then Result := _EVP_sha512
    else Result := _EVP_sha256;
end;

function DigestLenForHash(const HashName: string): Integer;
begin
  if SameText(HashName, 'SHA512')
    then Result := 64
    else Result := 32;
end;

function HMACBytes(const HashName: string; const Key, Data: TBytes; out ErrorMsg: string): TBytes;
var
  MdLen: Cardinal;
  KeyPtr, DataPtr: Pointer;
begin
  SetLength(Result, 0);
  ErrorMsg := '';
  if not EnsureLoaded(ErrorMsg) then Exit;
  SetLength(Result, DigestLenForHash(HashName));
  if Length(Key) > 0 then KeyPtr := @Key[0] else KeyPtr := nil;
  if Length(Data) > 0 then DataPtr := @Data[0] else DataPtr := nil;
  if _HMAC(EvpMdForHash(HashName), KeyPtr, Length(Key), DataPtr, Length(Data), @Result[0], @MdLen) = nil then
  begin
    ErrorMsg := 'KasaTPAPCrypto: HMAC computation failed.';
    SetLength(Result, 0);
  end;
end;

function HKDF(const HashName: string; const IKM, Salt, Info: TBytes; OutLen: Integer; out ErrorMsg: string): TBytes;
var
  Prk, T, TInput: TBytes;
  DigestLen, NumBlocks, I: Integer;
begin
  SetLength(Result, 0);
  ErrorMsg := '';
  if not EnsureLoaded(ErrorMsg) then Exit;
  DigestLen := DigestLenForHash(HashName);

  // Extract: PRK = HMAC-Hash(salt, ikm)
  Prk := HMACBytes(HashName, Salt, IKM, ErrorMsg);
  if ErrorMsg <> '' then Exit;

  // Expand: T(0)=empty, T(n)=HMAC-Hash(PRK, T(n-1) | info | n), output = T(1)||T(2)||...
  NumBlocks := (OutLen + DigestLen - 1) div DigestLen;
  SetLength(Result, 0);
  SetLength(T, 0);
  for I := 1 to NumBlocks do
  begin
    SetLength(TInput, Length(T) + Length(Info) + 1);
    if Length(T) > 0 then Move(T[0], TInput[0], Length(T));
    if Length(Info) > 0 then Move(Info[0], TInput[Length(T)], Length(Info));
    TInput[Length(TInput)-1] := Byte(I);
    T := HMACBytes(HashName, Prk, TInput, ErrorMsg);
    if ErrorMsg <> '' then begin SetLength(Result, 0); Exit; end;
    SetLength(Result, Length(Result) + Length(T));
    Move(T[0], Result[Length(Result)-Length(T)], Length(T));
  end;
  SetLength(Result, OutLen);
end;

function TpapMacPassFromDeviceMac(const MacColon: string; out ErrorMsg: string): string;
var
  MacHex: string;
  MacBytes, Seed, Ikm, Derived: TBytes;
  I: Integer;
begin
  Result := '';
  ErrorMsg := '';
  MacHex := StringReplace(StringReplace(MacColon, ':', '', [rfReplaceAll]), '-', '', [rfReplaceAll]);
  if Length(MacHex) < 12 then
  begin
    ErrorMsg := 'Invalid device MAC for TPAP default passcode derivation';
    Exit;
  end;
  MacBytes := HexToBytes(MacHex);
  if Length(MacBytes) < 6 then
  begin
    ErrorMsg := 'Device MAC is too short for TPAP default passcode derivation';
    Exit;
  end;
  Seed := TEncoding.ASCII.GetBytes('GqY5o136oa4i6VprTlMW2DpVXxmfW8');
  SetLength(Ikm, Length(Seed) + 6);
  Move(Seed[0], Ikm[0], Length(Seed));
  Move(MacBytes[3], Ikm[Length(Seed)], 3);   // mac_bytes[3:6]
  Move(MacBytes[0], Ikm[Length(Seed)+3], 3); // mac_bytes[0:3]
  Derived := HKDF('SHA256', Ikm, TEncoding.ASCII.GetBytes('tp-kdf-salt-default-passcode'),
    TEncoding.ASCII.GetBytes('tp-kdf-info-default-passcode'), 32, ErrorMsg);
  if ErrorMsg <> '' then Exit;
  Result := '';
  for I := 0 to High(Derived) do
    Result := Result + Format('%.2x', [Derived[I]]);
  Result := UpperCase(Result);
end;

function TpapBuildCredentials(const ExtraCrypt: TTpapExtraCrypt; const Username,
  Passcode, MacNoColon: string): string;
begin
  // "No extra_crypt" fallback - exactly matches build_credentials' own
  // fallback for an empty/unrecognized extra_crypt.
  if not ExtraCrypt.HasValue or (ExtraCrypt.CryptType = '') then
  begin
    if Username <> ''
      then Result := Username + '/' + Passcode
      else Result := Passcode;
    Exit;
  end;

  // password_shadow/passwd_id=2: plain SHA1 hex of the passcode, no
  // username/MAC/salt involved - confirmed via a live HS200(US) hw5.26
  // pake_register response ({"type":"password_shadow","params":{"passwd_id":2}})
  // and verified against crypto.py's build_credentials/_sha1_hex exactly
  // (hashlib.sha1(password).hexdigest(), i.e. lowercase hex).
  if SameText(ExtraCrypt.CryptType, 'password_shadow') and (ExtraCrypt.PasswdId = 2) then
  begin
    Result := LowerCase(BytesToHex(SHA1Hash(Passcode)));
    Exit;
  end;

  // Other password_shadow passwd_id values (1=md5crypt, 3=sha1-username-mac-
  // shadow, 5=sha256crypt) and the password_authkey/password_sha_with_salt
  // crypt types are NOT implemented - no live TPAP report fetched for this
  // port showed a Kasa-plug pake_register response requesting them (only
  // camera/robot devices in the reports read used those), so porting
  // untested glibc crypt()-equivalent code for a path that may never be
  // exercised by this device class was deliberately deferred. If a plug is
  // ever seen requesting one of these, treat that as the signal to port the
  // matching branch from crypto.py's build_credentials (byte-exact from a
  // fresh clone, not a web fetch) before relying on it.
  // Fallback shape mirrors build_credentials' own "type without params" (or
  // otherwise-unrecognized) case - a deliberate, visible failure (wrong
  // credentials -> clean AuthenticationError) rather than a silent
  // miscalculation.
  if Username <> ''
    then Result := Username + '/' + Passcode
    else Result := Passcode;
end;

function Len8LE(const Value: TBytes): TBytes;
var
  L: Int64;
begin
  L := Length(Value);
  SetLength(Result, 8 + Length(Value));
  Move(L, Result[0], 8); // Delphi is little-endian on all supported targets
  if Length(Value) > 0 then
    Move(Value[0], Result[8], Length(Value));
end;

function Sha2Digest(const HashName: string; const Data: TBytes; out ErrorMsg: string): TBytes;
var
  DataPtr: Pointer;
begin
  SetLength(Result, DigestLenForHash(HashName));
  ErrorMsg := '';
  if Length(Data) > 0 then DataPtr := @Data[0] else DataPtr := nil;
  if SameText(HashName, 'SHA512') then
  begin
    if _SHA512_oneshot(DataPtr, Length(Data), @Result[0]) = nil then
    begin
      ErrorMsg := 'KasaTPAPCrypto: SHA512 computation failed.';
      SetLength(Result, 0);
    end;
  end
  else
  begin
    if _SHA256_oneshot(DataPtr, Length(Data), @Result[0]) = nil then
    begin
      ErrorMsg := 'KasaTPAPCrypto: SHA256 computation failed.';
      SetLength(Result, 0);
    end;
  end;
end;

function ConcatBytes(const A, B: TBytes): TBytes;
begin
  SetLength(Result, Length(A) + Length(B));
  if Length(A) > 0 then Move(A[0], Result[0], Length(A));
  if Length(B) > 0 then Move(B[0], Result[Length(A)], Length(B));
end;

function ZeroBytes(Len: Integer): TBytes;
begin
  SetLength(Result, Len);
  if Len > 0 then FillChar(Result[0], Len, 0);
end;

// BIGNUM <-> bytes helpers -----------------------------------------------

function BytesToBN(const B: TBytes): PBIGNUM;
begin
  if Length(B) = 0
    then Result := _BN_bin2bn(nil, 0, nil)
    else Result := _BN_bin2bn(@B[0], Length(B), nil);
end;

function BNToFixedBytes(BN: PBIGNUM; FixedLen: Integer): TBytes;
var
  Buf: array[0..127] of Byte;
  Len: Integer;
begin
  Len := _BN_bn2bin(BN, @Buf[0]);
  SetLength(Result, FixedLen);
  FillChar(Result[0], FixedLen, 0);
  if (Len > 0) and (Len <= FixedLen) then
    Move(Buf[0], Result[FixedLen - Len], Len);
end;

function EncodePoint(Group: PEC_GROUP; Point: PEC_POINT; out ErrorMsg: string): TBytes;
var
  Len: NativeUInt;
begin
  SetLength(Result, P256_POINT_LEN);
  Len := _EC_POINT_point2oct(Group, Point, POINT_CONVERSION_UNCOMPRESSED, @Result[0], P256_POINT_LEN, nil);
  if Len <> P256_POINT_LEN then
  begin
    ErrorMsg := format('KasaTPAPCrypto: unexpected encoded point length (%d).', [Len]);
    SetLength(Result, 0);
  end;
end;

function TpapSpake2PShare(const Credentials: TBytes; SuiteType: Integer;
  const Salt: TBytes; Iterations: Integer; const UserRandom, DevRandom,
  DevShare: TBytes; out UserShare, UserConfirm, ExpectedDevConfirm,
  SharedKey: TBytes; out ErrorMsg: string): Boolean;
var
  HashName: string;
  Group: PEC_GROUP;
  Ctx: PBN_CTX;
  Order, AVal, BVal, WVal, HVal, XVal, TmpRem: PBIGNUM;
  MPoint, NPoint, GPoint, LPoint, RPoint, WNPoint, RPrimePoint, ZPoint, VPoint: PEC_POINT;
  MBytes, NBytes: TBytes;
  Derived: TBytes;
  LEnc, REnc, ZEnc, VEnc, MEnc, NEnc, WEnc: TBytes;
  ContextInput, ContextHash, Transcript, TranscriptHash: TBytes;
  DigestLen, MacLen: Integer;
  ConfirmationKeys, KeyConfirmA, KeyConfirmB: TBytes;
  RandBuf: TBytes;
  Attempts: Integer;
begin
  Result := false;
  ErrorMsg := '';
  SetLength(UserShare, 0); SetLength(UserConfirm, 0);
  SetLength(ExpectedDevConfirm, 0); SetLength(SharedKey, 0);

  if not (SuiteType in [1, 2]) then
  begin
    ErrorMsg := format('KasaTPAPCrypto: unsupported SPAKE2+ suite type %d (only 1/2, P-256, are implemented - see unit header).', [SuiteType]);
    Exit;
  end;
  if not EnsureLoaded(ErrorMsg) then Exit;

  if SuiteType = 2
    then HashName := 'SHA512'
    else HashName := 'SHA256';
  DigestLen := DigestLenForHash(HashName);
  MacLen := DigestLen; // suites 1/2 use HMAC confirmation, not CMAC - mac_len = digest_len

  Group := nil; Ctx := nil;
  Order := nil; AVal := nil; BVal := nil; WVal := nil; HVal := nil; XVal := nil; TmpRem := nil;
  MPoint := nil; NPoint := nil; LPoint := nil; RPoint := nil; WNPoint := nil; RPrimePoint := nil;
  ZPoint := nil; VPoint := nil;
  try
    Group := _EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    Ctx := _BN_CTX_new;
    if (Group = nil) or (Ctx = nil) then
    begin
      ErrorMsg := 'KasaTPAPCrypto: failed to create EC_GROUP/BN_CTX for P-256.';
      Exit;
    end;

    Order := _BN_new;
    if (Order = nil) or (_EC_GROUP_get_order(Group, Order, Ctx) <> 1) then
    begin
      ErrorMsg := 'KasaTPAPCrypto: failed to get P-256 curve order.';
      Exit;
    end;

    GPoint := _EC_GROUP_get0_generator(Group); // owned by Group - do not free

    MBytes := HexToBytes(SUITE12_M_HEX);
    NBytes := HexToBytes(SUITE12_N_HEX);
    MPoint := _EC_POINT_new(Group);
    NPoint := _EC_POINT_new(Group);
    RPoint := _EC_POINT_new(Group);
    LPoint := _EC_POINT_new(Group);
    WNPoint := _EC_POINT_new(Group);
    RPrimePoint := _EC_POINT_new(Group);
    ZPoint := _EC_POINT_new(Group);
    VPoint := _EC_POINT_new(Group);
    if (MPoint = nil) or (NPoint = nil) or (RPoint = nil) or (LPoint = nil)
       or (WNPoint = nil) or (RPrimePoint = nil) or (ZPoint = nil) or (VPoint = nil) then
    begin
      ErrorMsg := 'KasaTPAPCrypto: failed to allocate EC_POINTs.';
      Exit;
    end;

    if (_EC_POINT_oct2point(Group, MPoint, @MBytes[0], Length(MBytes), Ctx) <> 1)
       or (_EC_POINT_oct2point(Group, NPoint, @NBytes[0], Length(NBytes), Ctx) <> 1) then
    begin
      ErrorMsg := 'KasaTPAPCrypto: failed to decode suite M/N constants.';
      Exit;
    end;
    if _EC_POINT_oct2point(Group, RPoint, @DevShare[0], Length(DevShare), Ctx) <> 1 then
    begin
      ErrorMsg := 'KasaTPAPCrypto: failed to decode device''s dev_share point (malformed TPAP register response).';
      Exit;
    end;

    // a,b = PBKDF2-HMAC-SHA256(credentials, salt, iterations, 2*40 bytes), split
    SetLength(Derived, 80);
    if Length(Credentials) = 0 then
    begin
      ErrorMsg := 'KasaTPAPCrypto: empty credentials for SPAKE2+.';
      Exit;
    end;
    if _PKCS5_PBKDF2_HMAC(@Credentials[0], Length(Credentials), @Salt[0], Length(Salt),
         Iterations, _EVP_sha256, 80, @Derived[0]) <> 1 then
    begin
      ErrorMsg := 'KasaTPAPCrypto: PBKDF2-HMAC-SHA256 derivation failed.';
      Exit;
    end;
    AVal := BytesToBN(Copy(Derived, 0, 40));
    BVal := BytesToBN(Copy(Derived, 40, 40));
    WVal := _BN_new; HVal := _BN_new; TmpRem := _BN_new;
    if (_BN_div(nil, WVal, AVal, Order, Ctx) <> 1) or (_BN_div(nil, HVal, BVal, Order, Ctx) <> 1) then
    begin
      ErrorMsg := 'KasaTPAPCrypto: BN_div (mod order) failed.';
      Exit;
    end;

    // x = random scalar in [1, order-1] (rejection sampling on zero, matches
    // secrets.randbelow(order-1)+1's uniformity closely enough for this use) -
    // UNLESS KasaTPAPTestForcedScalarHex is set (test cross-check only, see
    // its declaration), in which case x is taken directly from that hex value
    // with no RNG/rejection sampling involved at all.
    XVal := nil;
    if KasaTPAPTestForcedScalarHex <> '' then
    begin
      XVal := BytesToBN(HexToBytes(KasaTPAPTestForcedScalarHex));
    end
    else
    begin
      SetLength(RandBuf, P256_FIELD_LEN);
      Attempts := 0;
      repeat
        Inc(Attempts);
        if _RAND_bytes(@RandBuf[0], P256_FIELD_LEN) <> 1 then
        begin
          ErrorMsg := 'KasaTPAPCrypto: RAND_bytes failed.';
          Exit;
        end;
        if XVal <> nil then _BN_free(XVal);
        XVal := BytesToBN(RandBuf);
        if _BN_div(nil, TmpRem, XVal, Order, Ctx) <> 1 then
        begin
          ErrorMsg := 'KasaTPAPCrypto: BN_div (x mod order) failed.';
          Exit;
        end;
        _BN_free(XVal);
        XVal := TmpRem;
        TmpRem := _BN_new;
      until (_BN_bn2bin(XVal, @RandBuf[0]) > 0) or (Attempts > 10);
      if Attempts > 10 then
      begin
        ErrorMsg := 'KasaTPAPCrypto: failed to generate a nonzero SPAKE2+ scalar after 10 attempts.';
        Exit;
      end;
    end;

    // L = x*G + w*M
    if _EC_POINT_mul(Group, LPoint, XVal, MPoint, WVal, Ctx) <> 1 then
    begin
      ErrorMsg := 'KasaTPAPCrypto: EC_POINT_mul (L = x*G + w*M) failed.';
      Exit;
    end;
    // wN = w*N ; invert -> -wN ; R' = R + (-wN)
    if (_EC_POINT_mul(Group, WNPoint, nil, NPoint, WVal, Ctx) <> 1)
       or (_EC_POINT_invert(Group, WNPoint, Ctx) <> 1)
       or (_EC_POINT_add(Group, RPrimePoint, RPoint, WNPoint, Ctx) <> 1) then
    begin
      ErrorMsg := 'KasaTPAPCrypto: EC_POINT math (R'' = R - w*N) failed.';
      Exit;
    end;
    // Z = x*R' ; V = h*R'
    if (_EC_POINT_mul(Group, ZPoint, nil, RPrimePoint, XVal, Ctx) <> 1)
       or (_EC_POINT_mul(Group, VPoint, nil, RPrimePoint, HVal, Ctx) <> 1) then
    begin
      ErrorMsg := 'KasaTPAPCrypto: EC_POINT_mul (Z, V) failed.';
      Exit;
    end;

    LEnc := EncodePoint(Group, LPoint, ErrorMsg); if ErrorMsg <> '' then Exit;
    REnc := EncodePoint(Group, RPoint, ErrorMsg); if ErrorMsg <> '' then Exit;
    ZEnc := EncodePoint(Group, ZPoint, ErrorMsg); if ErrorMsg <> '' then Exit;
    VEnc := EncodePoint(Group, VPoint, ErrorMsg); if ErrorMsg <> '' then Exit;
    MEnc := EncodePoint(Group, MPoint, ErrorMsg); if ErrorMsg <> '' then Exit;
    NEnc := EncodePoint(Group, NPoint, ErrorMsg); if ErrorMsg <> '' then Exit;
    WEnc := BNToFixedBytes(WVal, P256_FIELD_LEN);

    // context_hash = Hash(PAKE_CONTEXT_TAG + user_random + dev_random)
    SetLength(ContextInput, Length(PAKE_CONTEXT_TAG) + Length(UserRandom) + Length(DevRandom));
    Move(PAKE_CONTEXT_TAG[1], ContextInput[0], Length(PAKE_CONTEXT_TAG));
    if Length(UserRandom) > 0 then Move(UserRandom[0], ContextInput[Length(PAKE_CONTEXT_TAG)], Length(UserRandom));
    if Length(DevRandom) > 0 then Move(DevRandom[0], ContextInput[Length(PAKE_CONTEXT_TAG)+Length(UserRandom)], Length(DevRandom));

    // Plain hash (no key) via HMAC with an empty key is NOT equivalent to a
    // digest for SHA-2 (HMAC's key-padding changes the computation even for
    // an empty key is actually fine for HMAC *as HMAC*, but we need a PLAIN
    // SHA-256/512 digest here, not an HMAC) - use PBKDF2 with iterations=1
    // and a zero-length salt replaced by a single-block equivalent is not a
    // plain hash either. Bind and use the real one-shot digest instead.
    ContextHash := Sha2Digest(HashName, ContextInput, ErrorMsg);
    if ErrorMsg <> '' then Exit;

    Transcript := Len8LE(ContextHash);
    Transcript := ConcatBytes(Transcript, Len8LE(nil));
    Transcript := ConcatBytes(Transcript, Len8LE(nil));
    Transcript := ConcatBytes(Transcript, Len8LE(MEnc));
    Transcript := ConcatBytes(Transcript, Len8LE(NEnc));
    Transcript := ConcatBytes(Transcript, Len8LE(LEnc));
    Transcript := ConcatBytes(Transcript, Len8LE(REnc));
    Transcript := ConcatBytes(Transcript, Len8LE(ZEnc));
    Transcript := ConcatBytes(Transcript, Len8LE(VEnc));
    Transcript := ConcatBytes(Transcript, Len8LE(WEnc));

    TranscriptHash := Sha2Digest(HashName, Transcript, ErrorMsg);
    if ErrorMsg <> '' then Exit;

    // python-kasa's _hkdf_expand(label, prk, digest_len, algorithm) uses
    // "digest_len" for BOTH the requested output length AND the zero-salt
    // length (zero_salt = b"\x00" * digest_len, length=digest_len - the same
    // variable, not the hash's own digest size) - the salt length always
    // equals the OUTPUT length requested, which only coincidentally equals
    // the hash digest length for the SharedKey call below, NOT for
    // ConfirmationKeys (output MacLen*2, so salt must be MacLen*2 zero bytes,
    // not DigestLen zero bytes). Verified by reading _hkdf_expand's source
    // directly, not inferred - this one line differs from RFC 5869's usual
    // "salt length = hash length" convention.
    ConfirmationKeys := HKDF(HashName, TranscriptHash, ZeroBytes(MacLen * 2), TEncoding.ASCII.GetBytes('ConfirmationKeys'), MacLen * 2, ErrorMsg);
    if ErrorMsg <> '' then Exit;
    KeyConfirmA := Copy(ConfirmationKeys, 0, MacLen);
    KeyConfirmB := Copy(ConfirmationKeys, MacLen, MacLen);
    SharedKey := HKDF(HashName, TranscriptHash, ZeroBytes(DigestLen), TEncoding.ASCII.GetBytes('SharedKey'), DigestLen, ErrorMsg);
    if ErrorMsg <> '' then Exit;

    UserConfirm := HMACBytes(HashName, KeyConfirmA, REnc, ErrorMsg);
    if ErrorMsg <> '' then Exit;
    ExpectedDevConfirm := HMACBytes(HashName, KeyConfirmB, LEnc, ErrorMsg);
    if ErrorMsg <> '' then Exit;
    UserShare := LEnc;

    Result := true;
  finally
    if MPoint <> nil then _EC_POINT_free(MPoint);
    if NPoint <> nil then _EC_POINT_free(NPoint);
    if RPoint <> nil then _EC_POINT_free(RPoint);
    if LPoint <> nil then _EC_POINT_free(LPoint);
    if WNPoint <> nil then _EC_POINT_free(WNPoint);
    if RPrimePoint <> nil then _EC_POINT_free(RPrimePoint);
    if ZPoint <> nil then _EC_POINT_free(ZPoint);
    if VPoint <> nil then _EC_POINT_free(VPoint);
    if Order <> nil then _BN_free(Order);
    if AVal <> nil then _BN_free(AVal);
    if BVal <> nil then _BN_free(BVal);
    if WVal <> nil then _BN_free(WVal);
    if HVal <> nil then _BN_free(HVal);
    if XVal <> nil then _BN_free(XVal);
    if TmpRem <> nil then _BN_free(TmpRem);
    if Ctx <> nil then _BN_CTX_free(Ctx);
    if Group <> nil then _EC_GROUP_free(Group);
  end;
end;

function TpapAes128CcmKeyNonceFromShared(const SharedKey: TBytes;
  out SessionKey, BaseNonce: TBytes; out ErrorMsg: string): Boolean;
begin
  Result := false;
  SetLength(SessionKey, 0);
  SetLength(BaseNonce, 0);
  ErrorMsg := '';

  SessionKey := HKDF('SHA256', SharedKey, TEncoding.ASCII.GetBytes('tp-kdf-salt-aes128-key'),
    TEncoding.ASCII.GetBytes('tp-kdf-info-aes128-key'), 16, ErrorMsg);
  if ErrorMsg <> '' then Exit;

  BaseNonce := HKDF('SHA256', SharedKey, TEncoding.ASCII.GetBytes('tp-kdf-salt-aes128-iv'),
    TEncoding.ASCII.GetBytes('tp-kdf-info-aes128-iv'), TPAP_CCM_NONCE_LEN, ErrorMsg);
  if ErrorMsg <> '' then Exit;

  Result := true;
end;

// base_nonce[:-4] + big-endian 4-byte Seq - matches
// TpapEncryptionSession._nonce_from_base exactly.
function NonceFromBase(const BaseNonce: TBytes; Seq: Cardinal): TBytes;
begin
  SetLength(Result, Length(BaseNonce));
  Move(BaseNonce[0], Result[0], Length(BaseNonce) - 4);
  Result[Length(Result)-4] := Byte(Seq shr 24);
  Result[Length(Result)-3] := Byte(Seq shr 16);
  Result[Length(Result)-2] := Byte(Seq shr 8);
  Result[Length(Result)-1] := Byte(Seq);
end;

function TpapAes128CcmEncrypt(const SessionKey, BaseNonce: TBytes; Seq: Cardinal;
  const Plaintext: TBytes; out WirePayload: TBytes; out ErrorMsg: string): Boolean;
var
  Ctx: PEVP_CIPHER_CTX;
  Nonce: TBytes;
  Ciphertext, Tag: TBytes;
  OutLen, TotalLen: TIdC_INT;
  PlaintextPtr: PByte;
begin
  Result := false;
  SetLength(WirePayload, 0);
  ErrorMsg := '';
  if not EnsureLoaded(ErrorMsg) then Exit;
  if Length(SessionKey) <> 16 then
  begin
    ErrorMsg := 'KasaTPAPCrypto: AES-128-CCM session key must be 16 bytes.';
    Exit;
  end;

  Nonce := NonceFromBase(BaseNonce, Seq);
  Ctx := nil;
  try
    Ctx := _EVP_CIPHER_CTX_new;
    if Ctx = nil then
    begin
      ErrorMsg := 'KasaTPAPCrypto: EVP_CIPHER_CTX_new failed.';
      Exit;
    end;

    // 1) Init with cipher only (no key/iv yet)
    if _EVP_EncryptInit_ex(Ctx, _EVP_aes_128_ccm, nil, nil, nil) <> 1 then
    begin
      ErrorMsg := 'KasaTPAPCrypto: EVP_EncryptInit_ex (cipher select) failed.';
      Exit;
    end;
    // 2) Set IV length (TPAP uses 12 bytes, not OpenSSL's CCM default of 7)
    if _EVP_CIPHER_CTX_ctrl(Ctx, EVP_CTRL_AEAD_SET_IVLEN, Length(Nonce), nil) <> 1 then
    begin
      ErrorMsg := 'KasaTPAPCrypto: EVP_CTRL_AEAD_SET_IVLEN failed.';
      Exit;
    end;
    // 3) Set tag length (16 bytes)
    if _EVP_CIPHER_CTX_ctrl(Ctx, EVP_CTRL_AEAD_SET_TAG, TPAP_CCM_TAG_LEN, nil) <> 1 then
    begin
      ErrorMsg := 'KasaTPAPCrypto: EVP_CTRL_AEAD_SET_TAG (set length) failed.';
      Exit;
    end;
    // 4) Init with key and IV
    if _EVP_EncryptInit_ex(Ctx, nil, nil, @SessionKey[0], @Nonce[0]) <> 1 then
    begin
      ErrorMsg := 'KasaTPAPCrypto: EVP_EncryptInit_ex (key/iv) failed.';
      Exit;
    end;
    // 5) CCM requires the total plaintext length up front, via a dummy
    // EncryptUpdate call with a NULL output buffer, before any real data.
    TotalLen := 0;
    if _EVP_EncryptUpdate(Ctx, nil, @TotalLen, nil, Length(Plaintext)) <> 1 then
    begin
      ErrorMsg := 'KasaTPAPCrypto: EVP_EncryptUpdate (set total length) failed.';
      Exit;
    end;
    // No AAD for TPAP (python-kasa calls .encrypt(nonce, plaintext, None)).
    // 6) Encrypt the plaintext (CCM allows exactly one real EncryptUpdate call)
    SetLength(Ciphertext, Length(Plaintext));
    OutLen := 0;
    if Length(Plaintext) > 0
      then PlaintextPtr := @Plaintext[0]
      else PlaintextPtr := nil;
    if _EVP_EncryptUpdate(Ctx, @Ciphertext[0], @OutLen, PlaintextPtr, Length(Plaintext)) <> 1 then
    begin
      ErrorMsg := 'KasaTPAPCrypto: EVP_EncryptUpdate (encrypt) failed.';
      Exit;
    end;
    SetLength(Ciphertext, OutLen);
    // 7) Finalize (CCM writes no additional ciphertext bytes here)
    TotalLen := 0;
    if _EVP_EncryptFinal_ex(Ctx, nil, @TotalLen) <> 1 then
    begin
      ErrorMsg := 'KasaTPAPCrypto: EVP_EncryptFinal_ex failed.';
      Exit;
    end;
    // 8) Retrieve the tag
    SetLength(Tag, TPAP_CCM_TAG_LEN);
    if _EVP_CIPHER_CTX_ctrl(Ctx, EVP_CTRL_AEAD_GET_TAG, TPAP_CCM_TAG_LEN, @Tag[0]) <> 1 then
    begin
      ErrorMsg := 'KasaTPAPCrypto: EVP_CTRL_AEAD_GET_TAG failed.';
      Exit;
    end;

    // Wire payload: 4-byte big-endian Seq + ciphertext + tag (matches
    // TpapEncryptionSession.encrypt's "struct.pack('>I', seq) + encrypted").
    SetLength(WirePayload, 4 + Length(Ciphertext) + Length(Tag));
    WirePayload[0] := Byte(Seq shr 24);
    WirePayload[1] := Byte(Seq shr 16);
    WirePayload[2] := Byte(Seq shr 8);
    WirePayload[3] := Byte(Seq);
    if Length(Ciphertext) > 0 then
      Move(Ciphertext[0], WirePayload[4], Length(Ciphertext));
    Move(Tag[0], WirePayload[4 + Length(Ciphertext)], Length(Tag));

    Result := true;
  finally
    if Ctx <> nil then _EVP_CIPHER_CTX_free(Ctx);
  end;
end;

function TpapAes128CcmDecrypt(const SessionKey, BaseNonce: TBytes;
  const WirePayload: TBytes; out ResponseSeq: Cardinal; out Plaintext: TBytes;
  out ErrorMsg: string): Boolean;
var
  Ctx: PEVP_CIPHER_CTX;
  Nonce: TBytes;
  Ciphertext, Tag: TBytes;
  CiphertextLen, OutLen, TotalLen: TIdC_INT;
  CiphertextPtr: PByte;
begin
  Result := false;
  ResponseSeq := 0;
  SetLength(Plaintext, 0);
  ErrorMsg := '';
  if not EnsureLoaded(ErrorMsg) then Exit;
  if Length(SessionKey) <> 16 then
  begin
    ErrorMsg := 'KasaTPAPCrypto: AES-128-CCM session key must be 16 bytes.';
    Exit;
  end;
  if Length(WirePayload) < 4 + TPAP_CCM_TAG_LEN then
  begin
    ErrorMsg := 'KasaTPAPCrypto: TPAP response too short.';
    Exit;
  end;

  ResponseSeq := (Cardinal(WirePayload[0]) shl 24) or (Cardinal(WirePayload[1]) shl 16)
    or (Cardinal(WirePayload[2]) shl 8) or Cardinal(WirePayload[3]);
  Nonce := NonceFromBase(BaseNonce, ResponseSeq);

  CiphertextLen := Length(WirePayload) - 4 - TPAP_CCM_TAG_LEN;
  SetLength(Ciphertext, CiphertextLen);
  if CiphertextLen > 0 then
    Move(WirePayload[4], Ciphertext[0], CiphertextLen);
  SetLength(Tag, TPAP_CCM_TAG_LEN);
  Move(WirePayload[4 + CiphertextLen], Tag[0], TPAP_CCM_TAG_LEN);

  Ctx := nil;
  try
    Ctx := _EVP_CIPHER_CTX_new;
    if Ctx = nil then
    begin
      ErrorMsg := 'KasaTPAPCrypto: EVP_CIPHER_CTX_new failed.';
      Exit;
    end;

    if _EVP_DecryptInit_ex(Ctx, _EVP_aes_128_ccm, nil, nil, nil) <> 1 then
    begin
      ErrorMsg := 'KasaTPAPCrypto: EVP_DecryptInit_ex (cipher select) failed.';
      Exit;
    end;
    if _EVP_CIPHER_CTX_ctrl(Ctx, EVP_CTRL_AEAD_SET_IVLEN, Length(Nonce), nil) <> 1 then
    begin
      ErrorMsg := 'KasaTPAPCrypto: EVP_CTRL_AEAD_SET_IVLEN failed.';
      Exit;
    end;
    // Set the EXPECTED tag before finalizing - decrypt-side CCM verifies the
    // tag as part of the (single) real DecryptUpdate call, so the tag must
    // be supplied before that call, not after as with encryption.
    if _EVP_CIPHER_CTX_ctrl(Ctx, EVP_CTRL_AEAD_SET_TAG, Length(Tag), @Tag[0]) <> 1 then
    begin
      ErrorMsg := 'KasaTPAPCrypto: EVP_CTRL_AEAD_SET_TAG (set expected tag) failed.';
      Exit;
    end;
    if _EVP_DecryptInit_ex(Ctx, nil, nil, @SessionKey[0], @Nonce[0]) <> 1 then
    begin
      ErrorMsg := 'KasaTPAPCrypto: EVP_DecryptInit_ex (key/iv) failed.';
      Exit;
    end;
    TotalLen := 0;
    if _EVP_DecryptUpdate(Ctx, nil, @TotalLen, nil, CiphertextLen) <> 1 then
    begin
      ErrorMsg := 'KasaTPAPCrypto: EVP_DecryptUpdate (set total length) failed.';
      Exit;
    end;
    // No AAD for TPAP.
    SetLength(Plaintext, CiphertextLen);
    OutLen := 0;
    if CiphertextLen > 0
      then CiphertextPtr := @Ciphertext[0]
      else CiphertextPtr := nil;
    // A non-positive return here means the tag failed to verify - the
    // ciphertext/AAD is not trustworthy (mirrors python's InvalidTag ->
    // KasaException, "could not be decrypted" in tpaptransport.py's send()).
    if _EVP_DecryptUpdate(Ctx, @Plaintext[0], @OutLen, CiphertextPtr, CiphertextLen) <> 1 then
    begin
      ErrorMsg := 'KasaTPAPCrypto: AES-128-CCM tag verification failed (response could not be decrypted).';
      SetLength(Plaintext, 0);
      Exit;
    end;
    SetLength(Plaintext, OutLen);

    Result := true;
  finally
    if Ctx <> nil then _EVP_CIPHER_CTX_free(Ctx);
  end;
end;

end.
