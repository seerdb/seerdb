# SPDX-FileCopyrightText: 2019 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

import sys
from binascii import hexlify, unhexlify
from hashlib import md5, pbkdf2_hmac, sha1, sha512
from secrets import token_bytes

from Crypto.Cipher import AES, DES


# O3LOGON (DES): the pre-10g authenticator. The Oracle JDBC thin driver sends
# it to Oracle 9i in the positional TTI_3LOGA 0x52 -> TTI_3LOGON 0x51; seerdb,
# gated on the negotiated field version (#90), sends it in the key-value
# OSESSKEY/OAUTH envelope 9i also takes, as it does to 8i (#2342). (10g+ thin
# clients instead use OSESSKEY/0x76 with an AES session key over the same DES
# verifier; that's the o5logon path below. OCI/sqlplus uses OSESSKEY even on
# 9i, which is why the OCI capture first misled us — the *thin* 9i path is
# O3LOGON.) The flow: the server returns AUTH_SESSKEY (an 8-byte session key
# DES-encrypted under the account's DES verifier); we decrypt it with the
# verifier (`KeySess`, from des_verifier) to recover the plaintext session key,
# then DES-encrypt the zero-padded password under it to get AUTH_PASSWORD.
# VALIDATED 2026-06-17 against a real JDBC-thin -> 9.2.0.4 capture: verifier
# E242A414206906CB + sesskey 83B9CF7F17B84F76 reproduces AUTH_PASSWORD
# F18CC9AF1CE5A7E8 byte-for-byte (see tests/test_crypto.py).
def o3logon(Sess: bytes, KeySess: bytes, Password: bytes) -> tuple[bytes, bytes, bytes]:
    IVec = bytes(8)

    cipher = DES.new(KeySess[0:8], DES.MODE_CBC, IVec)
    SrvSess = cipher.decrypt(Sess)

    N = (8 - (len(Password) % 8)) % 8
    CliPass = Password + bytes(N)

    cipher = DES.new(SrvSess[0:8], DES.MODE_CBC, IVec)
    AuthPass = cipher.encrypt(CliPass)
    return (AuthPass, b'', b'')


# The server's half of O3LOGON (#2770), which o3logon above reverses: the
# session key goes out DES-encrypted under the account's verifier, and the
# client's password comes back DES-encrypted under the session key, zero-padded
# to whole blocks. Checked against JDBC thin 9.2's login to 11.2.0.2: the key
# and password captured there decrypt to the account's password.
def o3logon_sesskey(Verifier: bytes, Session: bytes) -> bytes:
    """The 8-byte ``Session`` key sealed under the account's DES ``Verifier``,
    as the server sends it (its hex goes on the wire)."""
    return DES.new(Verifier[0:8], DES.MODE_CBC, bytes(8)).encrypt(Session)


def o3logon_password(Session: bytes, Cipher: bytes, Pad: int) -> bytes:
    """The password a client sealed under the ``Session`` key: ``Cipher``
    decrypted, less the ``Pad`` zero bytes the client added. Raises
    ``ValueError`` for a cipher that is not whole blocks or a pad that does not
    fit in its last block."""
    if not Cipher or len(Cipher) % 8 or not 0 <= Pad < 8:
        raise ValueError('not an O3LOGON password')
    Plain = DES.new(Session[0:8], DES.MODE_CBC, bytes(8)).decrypt(Cipher)
    return Plain[: len(Plain) - Pad]


def des_verifier(User: bytes, Password: bytes) -> bytes:
    # The classic Oracle DES password verifier (pre-11g / O3LOGON): the
    # uppercased UTF-16BE username+password, DES-CBC encrypted under the fixed
    # key 0x0123456789ABCDEF, then DES-CBC encrypted again under the last 8
    # bytes of that — the verifier is the last 8 bytes of the second pass.
    IVec = bytes(8)
    CliPass = norm(User + Password)
    Inter = DES.new(unhexlify('0123456789ABCDEF'), DES.MODE_CBC, IVec).encrypt(CliPass)[
        -8:
    ]
    return DES.new(Inter, DES.MODE_CBC, IVec).encrypt(CliPass)[-8:]


# Historical / minimum PBKDF2 iteration counts. The server advertises the real
# ones as AUTH_PBKDF2_VGEN_COUNT (verifier / speedy-key derivation) and
# AUTH_PBKDF2_SDER_COUNT (session-key derivation) in the challenge; a hardened
# install raises them. These are the defaults when the fields are absent (10g /
# 11g) and the floors below which a bogus value is ignored.
PBKDF2_VGEN_COUNT = 4096
PBKDF2_SDER_COUNT = 3
_PBKDF2_COUNT_MAX = 100_000_000

# Verifier-type flags carried on the AUTH_VFR_DATA challenge pair. These are
# opaque identifiers Oracle assigns to each password-verifier generation (no
# structure to decode — the hex forms below carry no meaning); the flag tells
# the client which key schedule the server chose. On 10g the pair arrives with
# an EMPTY value (no salt) yet still carries the flag — so salt presence and
# verifier type are independent signals, which is exactly why inferring the
# scheme from salt presence alone misfires for a pre-SHA-2 account on a modern
# server (#311). All three confirmed live on the wire:
# The three password-verifier types, confirmed live on the wire. Public: they are
# the shared vocabulary the server side (the Mirror, seerdb/server/auth.py) uses
# to stamp AUTH_VFR_DATA, not just a client-side decode detail.
VFR_LEGACY = 2361  # 0x0939 — 10g / legacy DES  (confirmed: live 10.2.0.5, empty salt)
VFR_11G_SHA1 = 6949  # 0x1B25 — 11g SHA-1  (confirmed: real 11g capture + live XE 11.2)
VFR_12C_SHA2 = 18453  # 0x4815 — 12c SHA-2  (confirmed: live 23ai/26ai)

# O5LOGON runs every AES-CBC step with an all-zero 16-byte IV.
O5LOGON_IV = bytes(16)
# The plaintext marker the server encrypts under the ConnKey to prove it holds the
# session key; the client's validate() looks for this substring after decrypting
# AUTH_SVR_RESPONSE. Both halves of the mutual auth share it.
SERVER_TO_CLIENT = b'SERVER_TO_CLIENT'


def _clamp_count(value: int | None, minimum: int) -> int:
    # Use the server's count when it is a sane value; otherwise the default.
    if value is None or value < minimum or value > _PBKDF2_COUNT_MAX:
        return minimum
    return value


# The O5LOGON key widths, in bits: the 10g DES verifier's AES-128, the 11g SHA-1
# verifier's AES-192, the 12c SHA-2 verifier's AES-256.
KEY_BITS_10G = 128
KEY_BITS_11G = 192
KEY_BITS_12C = 256


def key_sess_11g(Password: bytes, Salt: bytes) -> bytes:
    # The 11g SHA-1 (192-bit) session-key material: SHA1(password + salt) (20
    # bytes) + 4 zero bytes = a 24-byte AES-192 key. Shared by o5logon's SHA-1
    # branches and the Mirror's challenge builder (seerdb/server/auth.py).
    return sha1(Password + Salt).digest() + bytes(4)


def key_sess_12c(
    Password: bytes, Salt: bytes, VgenCount: int = 4096
) -> tuple[bytes, bytes]:
    """The 12c SHA-2 (256-bit) key material, ``(speedy_key, key_sess)``: the
    PBKDF2-SHA512 "speedy key" of the password, salted with the verifier salt
    and ``AUTH_PBKDF2_SPEEDY_KEY``, and the AES-256 key that seals the session
    keys, the first 32 bytes of the SHA-512 of the speedy key and the salt.
    The client's o5logon and the Mirror's challenge builder each derived it
    (#2913)."""
    Speedy = pbkdf2_hmac(
        'sha512', Password, Salt + b'AUTH_PBKDF2_SPEEDY_KEY', VgenCount
    )
    return (Speedy, sha512(Speedy + Salt).digest()[0:32])


def o5logon(
    Sess: bytes,
    Salt: bytes | None,
    DerivedSalt: bytes | None,
    User: bytes,
    Password: bytes,
    VgenCount: int | None = None,
    SderCount: int | None = None,
    VerifierType: int | None = None,
) -> tuple[bytes, bytes, bytes, int, bytes]:
    # VgenCount / SderCount come from the server's AUTH_PBKDF2_VGEN_COUNT /
    # AUTH_PBKDF2_SDER_COUNT (256-bit scheme). Hardcoding them broke auth
    # against servers with non-default counts (#309); fall back to the defaults
    # when absent.
    VgenCount = _clamp_count(VgenCount, PBKDF2_VGEN_COUNT)
    SderCount = _clamp_count(SderCount, PBKDF2_SDER_COUNT)
    # #311: a modern server (it sent AUTH_PBKDF2_CSK_SALT, so DerivedSalt is set)
    # can still choose an 11g SHA-1 verifier for an account that has no SHA-2
    # verifier. It sends both salts, so the salt-presence heuristic below would
    # wrongly pick the 256-bit SHA-2 scheme. When the AUTH_VFR_DATA flag says
    # SHA-1, use the SHA-1 key material with the modern PBKDF2 session-key
    # derivation (192-bit). Only this pre-SHA-2-on-modern case is special-cased;
    # every other path falls through unchanged.
    if VerifierType == VFR_11G_SHA1 and Salt is not None and DerivedSalt is not None:
        KeySess = key_sess_11g(Password, Salt)
        return o5logon0(
            Sess, KeySess, DerivedSalt, None, Password, KEY_BITS_11G, SderCount
        )
    # 10g (#47): an AES session key but NO verifier salt — the account has only
    # the legacy DES verifier. The AES key is that 8-byte verifier zero-padded to
    # 16; the rest is the salt-less 128-bit path (XOR cat_key + md5 ConnKey).
    if (Salt is None) and (DerivedSalt is None):
        KeySess = des_verifier(User, Password) + bytes(8)
        return o5logon0(Sess, KeySess, None, None, Password, KEY_BITS_10G, SderCount)
    # The same legacy DES verifier on a 12.1+ server, which allows legacy logons
    # (SQLNET.ALLOWED_LOGON_VERSION_SERVER of 11 or lower): AUTH_VFR_DATA is
    # empty, flagged 0x0939, and the challenge adds a CSK salt. The AES key is
    # the 10g one; the session key is combined and derived as the modern paths
    # do, with that salt, at 128 bits (measured live against 18.4, #2908). This
    # branch used to key DES with all but the last block of the first pass and
    # raised for every password.
    if (Salt is None) and (DerivedSalt is not None):
        KeySess = des_verifier(User, Password) + bytes(8)
        return o5logon0(
            Sess, KeySess, DerivedSalt, None, Password, KEY_BITS_10G, SderCount
        )
    # 192 bits
    elif (Salt is not None) and (DerivedSalt is None):
        KeySess = key_sess_11g(Password, Salt)
        return o5logon0(
            Sess, KeySess, DerivedSalt, None, Password, KEY_BITS_11G, SderCount
        )
    # 256 bits
    elif (Salt is not None) and (DerivedSalt is not None):
        (Data, KeySess) = key_sess_12c(Password, Salt, VgenCount)
        DerivedKey = token_bytes(16) + Data
        return o5logon0(
            Sess, KeySess, DerivedSalt, DerivedKey, Password, KEY_BITS_12C, SderCount
        )
    # something else we don't know anything about it
    else:
        raise Exception('unsupported key scheme')


def o5logon0(
    Sess: bytes,
    KeySess: bytes,
    DerivedSalt: bytes | None,
    DerivedKey: bytes | None,
    Password: bytes,
    Bits: int,
    SderCount: int = PBKDF2_SDER_COUNT,
) -> tuple[bytes, bytes, bytes, int, bytes]:
    IVec = O5LOGON_IV

    cipher = AES.new(KeySess, AES.MODE_CBC, IVec)
    SrvSess = cipher.decrypt(Sess)

    CliSess = (
        pad2(token_bytes(40), 8)
        if SrvSess[40:] == pad2(b'', 8)
        else token_bytes(len(SrvSess))
    )

    cipher = AES.new(KeySess, AES.MODE_CBC, IVec)
    AuthSess = cipher.encrypt(CliSess)

    CatKey = cat_key(SrvSess, CliSess, DerivedSalt, Bits)

    ConnKey = conn_key(CatKey, DerivedSalt, Bits, SderCount)

    AuthPass = encrypt_password(ConnKey, Password)

    SpeedyKey = b''
    SpeedyKeyInd = 0
    if DerivedKey is not None:
        cipher = AES.new(ConnKey, AES.MODE_CBC, IVec)
        SpeedyKey = cipher.encrypt(DerivedKey)
        SpeedyKeyInd = 1

    return (AuthPass, AuthSess, SpeedyKey, SpeedyKeyInd, ConnKey)


def encrypt_password(ConnKey: bytes, Password: bytes) -> bytes:
    # AES-CBC (IV = 0) of the padded password under the session ConnKey — the
    # exact transform o5logon uses for AUTH_PASSWORD. Factored out so the
    # changepassword flow can reuse it for AUTH_NEWPASSWORD with the session key
    # established at login (#21). pad1 prepends a fixed 16-byte block the server
    # discards, so a fresh random prefix (as oracledb sends) is not required.
    cipher = AES.new(ConnKey, AES.MODE_CBC, O5LOGON_IV)
    return cipher.encrypt(pad1(Password))


def decrypt_password(ConnKey: bytes, Cipher: bytes) -> bytes:
    # The inverse of encrypt_password: AES-CBC decrypt under the session ConnKey,
    # drop the leading 16-byte block pad1 prepends, then strip the PKCS7 tail
    # pad2 appended. The Mirror uses this to recover the changepassword old / new
    # passwords a client encrypted under the login ConnKey (#21/#486).
    plain = AES.new(ConnKey, AES.MODE_CBC, O5LOGON_IV).decrypt(Cipher)
    body = plain[16:]
    pad_len = body[-1] if body else 0
    if 0 < pad_len <= len(body):
        body = body[:-pad_len]
    return body


def validate(Resp: bytes, Key: bytes) -> bool:
    # The client half of the mutual auth: decrypt AUTH_SVR_RESPONSE under the
    # ConnKey and confirm the server's proof marker is present.
    Haystack = AES.new(Key, AES.MODE_CBC, O5LOGON_IV).decrypt(Resp)
    return SERVER_TO_CLIENT in Haystack


def server_proof(SessionKey: bytes) -> bytes:
    """The AUTH_SVR_RESPONSE value: SERVER_TO_CLIENT encrypted under the ConnKey.

    The server half of the mutual auth — the token the client's :func:`validate`
    decrypts and checks. Used by the Mirror (seerdb/server/auth.py)."""
    return AES.new(SessionKey, AES.MODE_CBC, O5LOGON_IV).encrypt(SERVER_TO_CLIENT)


# The padded proof puts the marker in the SECOND block, which is where a real
# 11g listener puts it and where python-oracledb looks — it checks
# ``response[16:32] == b"SERVER_TO_CLIENT"`` exactly, not a substring. seerdb's
# own validate() searches the whole plaintext, so this form satisfies both while
# the bare 16-byte one above only satisfies seerdb (#829).
PROOF_NONCE_LEN = 16
_PKCS7_FULL_BLOCK = bytes([16]) * 16


def server_proof_padded(SessionKey: bytes, *, nonce: bytes | None = None) -> bytes:
    """The 48-byte AUTH_SVR_RESPONSE: ``AES-CBC(nonce16 + SERVER_TO_CLIENT +
    PKCS7pad)`` under the ConnKey.

    ``nonce`` is injectable for deterministic tests; it defaults to a fresh
    random value and no client checks it.
    """
    if nonce is None:
        nonce = token_bytes(PROOF_NONCE_LEN)
    if len(nonce) != PROOF_NONCE_LEN:
        raise ValueError(f'proof nonce must be {PROOF_NONCE_LEN} bytes')
    plain = nonce + SERVER_TO_CLIENT + _PKCS7_FULL_BLOCK
    return AES.new(SessionKey, AES.MODE_CBC, O5LOGON_IV).encrypt(plain)


##
## Private funs
##


def norm(Bytes: bytes) -> bytes:
    Data = [
        item
        for sublist in map(lambda x: norm_utf8_char(ord(x)), Bytes.decode('utf-8'))
        for item in sublist
    ]
    N = (8 - (len(Data) % 8)) % 8
    return bytes(Data) + bytes(N)


def norm_utf8_char(C: int) -> tuple[int, int]:
    if C > 255:
        return (0, 63)
    elif (97 <= C) and (C <= 122):
        return (0, C - 32)
    else:
        return (0, C)


def pad1(Bytes: bytes) -> bytes:
    Remainder = 16 - (len(Bytes) % 16)
    return pad2(b'', 16) + pad2(Bytes, Remainder)


def pad2(Bytes: bytes, PaddingSymbol: int) -> bytes:
    return Bytes + bytes([PaddingSymbol for x in range(PaddingSymbol)])


def cat_key(X: bytes, Y: bytes, DerivedSalt: bytes | None, Bits: int) -> bytes:
    if Bits == 128:
        if DerivedSalt is None:
            return bin_xor(X[16:32], Y[16:32])
        else:
            return Y[0:16] + X[0:16]
    elif Bits == 192:
        if DerivedSalt is None:
            return bin_xor(X[16:40], Y[16:40])
        else:
            # #311: SHA-1 verifier on a modern server — combine the first 24
            # bytes of each session key (client then server), like the 256-bit
            # form but truncated to the 192-bit key length.
            return Y[:24] + X[:24]
    elif Bits == 256:
        return Y + X
    else:
        raise Exception('unsupported key size', Bits)


def bin_xor(X: bytes, Y: bytes) -> bytes:
    p = int.from_bytes(X, sys.byteorder)
    q = int.from_bytes(Y, sys.byteorder)
    return (p ^ q).to_bytes(len(X), sys.byteorder)


def conn_key(
    Data: bytes,
    DerivedSalt: bytes | None,
    Bits: int,
    SderCount: int = PBKDF2_SDER_COUNT,
) -> bytes:
    if Bits == 128:
        if DerivedSalt is None:
            return md5(Data).digest()
        else:
            # The legacy verifier on a 12.1+ server (#2908): the modern
            # derivation, the key material's UPPERCASE hex as for 192 and 256
            # bits, cut to AES-128's 16 bytes. Lowercase hex, or the full
            # 64-byte digest, is refused (measured live against 18.4).
            return pbkdf2_hmac(
                'sha512', hexlify(Data).upper(), DerivedSalt, SderCount, dklen=16
            )
    elif Bits == 192:
        if DerivedSalt is None:
            return md5(Data[0:16]).digest() + md5(Data[16:24]).digest()[0:8]
        else:
            # #311: modern (PBKDF2) session-key derivation for a SHA-1 verifier —
            # same transform as the 256-bit path, truncated to a 24-byte key.
            return pbkdf2_hmac(
                'sha512', hexlify(Data).upper(), DerivedSalt, SderCount, dklen=24
            )
    elif Bits == 256:
        # AES-256 needs a 32-byte key; pbkdf2_hmac('sha512', ...) defaults to the
        # full 64-byte digest, so request 32 explicitly. SderCount is the server's
        # AUTH_PBKDF2_SDER_COUNT (default 3). The PBKDF2 password must be the
        # UPPERCASE hex of the key material — lowercase hex yields a different
        # ConnKey and the server rejects AUTH_PASSWORD with ORA-01017.
        if DerivedSalt is None:
            raise ValueError('AES-256 connection key requires a PBKDF2 salt')
        return pbkdf2_hmac(
            'sha512', hexlify(Data).upper(), DerivedSalt, SderCount, dklen=32
        )
    else:
        raise Exception('unsupported key size', Bits)
