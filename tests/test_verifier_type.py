# SPDX-FileCopyrightText: 2019 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""#311: select the O5LOGON key schedule by the AUTH_VFR_DATA verifier-type flag.

A modern server can choose an 11g SHA-1 verifier for an account with no SHA-2
verifier: it sends both salts, so salt-presence alone mis-selects the 256-bit
SHA-2 scheme. The verifier-type flag disambiguates.

Note: the new SHA-1-on-modern derivation is reverse-engineered from a public
reference and could not be validated against a live server (a modern DB won't
produce a SHA-1-only account). These fixtures pin the *selection* and the
deterministic key transforms; the exact bytes await a real capture.
"""

from __future__ import annotations

from hashlib import sha1

import pytest
from Crypto.Cipher import AES

from seerdb.common.crypto import (
    VFR_11G_SHA1,
    cat_key,
    conn_key,
    decrypt_password,
    des_verifier,
    o5logon,
)
from seerdb.common.tns import decode_token_rpa, encode_kv, encode_sb4


def test_decode_surfaces_the_verifier_type_flag() -> None:
    data = (
        encode_sb4(2)
        + encode_kv(b'AUTH_SESSKEY', b'AABBCC', 1)
        + encode_kv(b'AUTH_VFR_DATA', b'DDEEFF', VFR_11G_SHA1)
    )
    _kind, _sess, _salt, _derived, _vgen, _sder, vfr = decode_token_rpa(data, ())
    assert vfr == VFR_11G_SHA1


def test_192_with_derived_salt_is_additive() -> None:
    # These cases used to raise; now they produce the modern SHA-1 24-byte key.
    data, salt = b'\x11' * 48, b'\x22' * 16
    combined = cat_key(b'\xaa' * 48, b'\xbb' * 48, salt, 192)
    assert combined == b'\xbb' * 24 + b'\xaa' * 24  # Y[:24] + X[:24]
    key = conn_key(data, salt, 192, 3)
    assert len(key) == 24  # 192-bit


def test_o5logon_picks_192_for_sha1_verifier_on_a_modern_server() -> None:
    # With both salts present, the SHA-1 verifier-type flag selects the 192-bit
    # schedule (24-byte ConnKey); without it, salt-presence picks 256 (32 bytes).
    password, salt, derived = b'pyo123', bytes(16), bytes(16)
    key_sess = sha1(password + salt).digest() + bytes(4)  # 24-byte AES-192 key
    server_session = bytes(40) + bytes([8]) * 8  # 48 bytes, pad2(b'', 8) tail
    sess = AES.new(key_sess, AES.MODE_CBC, bytes(16)).encrypt(server_session)

    *_, conn_192 = o5logon(
        sess, salt, derived, b'PYO', password, None, None, VFR_11G_SHA1
    )
    assert len(conn_192) == 24

    *_, conn_256 = o5logon(sess, salt, derived, b'PYO', password, None, None, None)
    assert len(conn_256) == 32


# #2908: a login 18.4 accepted, for an account holding only the legacy DES
# verifier, on a server allowing legacy logons (captured 2026-12-01 through
# tools/capture_proxy.py; a throwaway user, PYO2908 / PW2908, since dropped).
# The challenge's AUTH_VFR_DATA is empty, flagged 0x0939, and it carries a CSK
# salt and an SDER count of 3.
_LEGACY_USER, _LEGACY_PASSWORD = b'PYO2908', b'PW2908'
_LEGACY_SERVER_SESSKEY = bytes.fromhex(
    '04AFE77FE086169DF3263B70E43B0E7EE0328DAE390BE90B18891002662BDA92'
)
_LEGACY_CSK_SALT = bytes.fromhex('8D57660BD28FFE0284404484E46AEC8F')
_LEGACY_SDER_COUNT = 3
_LEGACY_CLIENT_SESSKEY = bytes.fromhex(
    '4F62B959981DD01D76EC71C581FC2F2CFF209A8F79838DC372A18BD0690B8B75'
)
_LEGACY_CLIENT_PASSWORD = bytes.fromhex(
    '39F14468DCBE25A758284666D3F2E353FFEC5DD1CA707F6B6B1CF4FC78057556'
)


def _legacy_server_password(
    server_sesskey: bytes,
    client_sesskey: bytes,
    cipher: bytes,
    user: bytes,
    password: bytes,
) -> bytes:
    # The server's side of the legacy-verifier login on a 12.1+ server: the
    # 10g key opens both session keys, which combine and derive the connection
    # key with the CSK salt at 128 bits; that opens the client's password.
    key_sess = des_verifier(user, password) + bytes(8)
    server = AES.new(key_sess, AES.MODE_CBC, bytes(16)).decrypt(server_sesskey)
    client = AES.new(key_sess, AES.MODE_CBC, bytes(16)).decrypt(client_sesskey)
    combined = cat_key(server, client, _LEGACY_CSK_SALT, 128)
    key = conn_key(combined, _LEGACY_CSK_SALT, 128, _LEGACY_SDER_COUNT)
    return decrypt_password(key, cipher)


def test_the_legacy_verifier_login_18_4_accepted_derives_this_connection_key() -> None:
    # The connection key the codec derives opens the password in the login 18.4
    # took, so the server derived the same key. The 64-byte or lowercase-hex
    # key the 128-bit branch derived before can't open it.
    assert (
        _legacy_server_password(
            _LEGACY_SERVER_SESSKEY,
            _LEGACY_CLIENT_SESSKEY,
            _LEGACY_CLIENT_PASSWORD,
            _LEGACY_USER,
            _LEGACY_PASSWORD,
        )
        == _LEGACY_PASSWORD
    )


@pytest.mark.parametrize(
    ('user', 'password'),
    [
        (b'AB', b'CD'),
        (b'ABCD', b'EFGH'),
        (b'PYO', b'PYO123'),
        (_LEGACY_USER, _LEGACY_PASSWORD),
    ],
)
def test_o5logon_logs_a_legacy_verifier_in_on_a_modern_server(
    user: bytes, password: bytes
) -> None:
    # A CSK salt and no verifier salt: the branch used to raise for every
    # password. Now its login is one the server's side above takes.
    (auth_pass, auth_sess, _speedy, _speedy_ind, conn) = o5logon(
        _LEGACY_SERVER_SESSKEY,
        None,
        _LEGACY_CSK_SALT,
        user,
        password,
        None,
        _LEGACY_SDER_COUNT,
    )
    assert len(conn) == 16
    assert (
        _legacy_server_password(
            _LEGACY_SERVER_SESSKEY, auth_sess, auth_pass, user, password
        )
        == password
    )
