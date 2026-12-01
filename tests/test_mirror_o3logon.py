# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""JDBC thin 9.2's O3LOGON, served at --allowed-logon-version 8 (#2770).

ojdbc14 asks for a session key (TTI_3LOGA, 0x52), and answers it with its
password sealed under that key (TTI_3LOGON, 0x51). 11.2.0.2 sends the key sealed
under the account's DES verifier, takes the login with a bare status, and
refuses a bad one after a break and a reset with ORA-01017. Captured from
ojdbc14 against 11.2.0.2 on 2026-11-29, as the bed account pyo / pyo123.
"""

from __future__ import annotations

import socket
import threading
from typing import Any

import pytest
from Crypto.Cipher import DES

from seerdb.common.crypto import des_verifier, o3logon
from seerdb.common.exceptions import InterfaceError
from seerdb.common.tns import (
    _O3LOGON_CALL_TO_THIN,
    FV2_CALL_END,
    decode_marker_type,
    decode_o3logon_call,
    encode_fv2_error,
    encode_fv2_version_reply,
    encode_marker_body,
    encode_o3logon_sesskey_reply,
)
from seerdb.common.tns_consts import (
    ORA_INVALID_USERNAME_PASSWORD,
    ORA_UNSUPPORTED_NETWORK_DATATYPE,
    TNS_ACCEPT,
    TNS_DATA,
    TNS_MARKER,
    TNS_MARKER_TYPE_BREAK,
    TNS_MARKER_TYPE_RESET,
    TTI_3LOGA,
    TTI_3LOGON,
)
from seerdb.server.auth import make_o3logon_challenge, verify_o3logon_password
from seerdb.server.framing import PacketStream
from seerdb.server.identity import IDENTITY_11_2
from seerdb.server.service import Server, check_allowed_logon_version
from seerdb.server.session import serve_session
from tests.replay import load_capture

_CONNECT = load_capture('jdbc14_connect_11g.hexdump')
_DTY_REQUEST = load_capture('jdbc14_dty_request_11g.hexdump')
_DTY_REPLY_11G = load_capture('oracle11g_dty_reply_jdbc14.hexdump')
_SESSKEY_CALL = load_capture('jdbc14_o3logon_sesskey_call_11g.hexdump')
_SESSKEY_REPLY = load_capture('oracle11g_o3logon_sesskey_reply_jdbc14.hexdump')
_PASSWORD_CALL = load_capture('jdbc14_o3logon_password_call_11g.hexdump')
_LOGIN_REPLY = load_capture('oracle11g_o3logon_reply_jdbc14.hexdump')
_VERSION_CALL = load_capture('jdbc14_version_call_11g.hexdump')
_VERSION_REPLY = load_capture('oracle11g_version_reply_jdbc14.hexdump')
_REFUSAL = load_capture('oracle11g_o3logon_refusal_jdbc14.hexdump')
_PRO = bytes.fromhex('0106050403020100') + b'Java_TTC-8.2.0\x00'
_USER, _PASSWORD = 'pyo', 'pyo123'
_UNKNOWN = b'nosuc'


def _captured_key() -> bytes:
    # What 11.2.0.2 sent for the key, after the RPA and its length (`08 01 10`):
    # the hex of the session key sealed under pyo's verifier.
    return _SESSKEY_REPLY[3:19]


def _captured_session() -> bytes:
    verifier = des_verifier(_USER.encode(), _PASSWORD.encode())
    return DES.new(verifier, DES.MODE_CBC, bytes(8)).decrypt(
        bytes.fromhex(_captured_key().decode())
    )


# --- The calls ---------------------------------------------------------------


def test_the_session_key_call_reads_whole() -> None:
    call = decode_o3logon_call(_SESSKEY_CALL)
    assert call['function'] == TTI_3LOGA
    assert bytes(call['user']) == b'pyo'
    assert bytes(call['password']) == b''
    assert bytes(call['program']) == b'JDBC Thin Client'
    assert bytes(call['machine']) == b'testbox'
    assert bytes(call['osuser']) == b'osusr'
    assert bytes(call['terminal']) == b'unknown'


def test_the_password_call_reads_whole() -> None:
    call = decode_o3logon_call(_PASSWORD_CALL)
    assert call['function'] == TTI_3LOGON
    assert bytes(call['user']) == b'pyo'
    # 16 hex digits and the pad count: pyo123 is padded by 2.
    assert len(call['password']) == 17 and bytes(call['password'])[-1:] == b'2'


@pytest.mark.parametrize('captured', [_SESSKEY_CALL, _PASSWORD_CALL])
def test_the_schema_writes_the_call_back_as_captured(captured: bytes) -> None:
    # Every field is read where ojdbc14 put it: written back, the call is the
    # same bytes.
    assert _O3LOGON_CALL_TO_THIN(decode_o3logon_call(captured)) == captured


def test_a_call_with_bytes_left_over_is_refused() -> None:
    with pytest.raises(ValueError):
        decode_o3logon_call(_SESSKEY_CALL + b'\x00')


# --- The crypto --------------------------------------------------------------


def test_the_challenge_is_the_key_11_2_sends_for_its_session() -> None:
    session = _captured_session()
    assert make_o3logon_challenge(_USER, _PASSWORD, session=session) == (
        session,
        _captured_key(),
    )


def test_the_captured_password_verifies() -> None:
    field = bytes(decode_o3logon_call(_PASSWORD_CALL)['password'])
    assert verify_o3logon_password(_captured_session(), field, _PASSWORD)


@pytest.mark.parametrize('password', ['PYO123', 'pyo12', 'pyo1234', 'other'])
def test_another_password_does_not(password: str) -> None:
    # The DES verifier ignores case; the password compared does not.
    field = bytes(decode_o3logon_call(_PASSWORD_CALL)['password'])
    assert not verify_o3logon_password(_captured_session(), field, password)


@pytest.mark.parametrize('password', ['PYO123', 'Pyo123'])
def test_only_the_case_insensitive_check_takes_another_case(password: str) -> None:
    # --pre10g-case-insensitive-passwords (#2770): both sides upper-cased, as
    # a server before 11g compares them, for the ODBC driver 8.1.7.
    field = bytes(decode_o3logon_call(_PASSWORD_CALL)['password'])
    session = _captured_session()
    assert not verify_o3logon_password(session, field, password)
    assert verify_o3logon_password(session, field, password, case_insensitive=True)
    # A different password still isn't one.
    assert not verify_o3logon_password(session, field, 'PYO12', case_insensitive=True)


@pytest.mark.parametrize(
    'field', [b'', b'2', b'XYZ2', b'0011223344556677', b'00112233445566778']
)
def test_a_malformed_password_field_does_not_verify(field: bytes) -> None:
    assert not verify_o3logon_password(_captured_session(), field, _PASSWORD)


# --- The replies -------------------------------------------------------------


def test_the_key_reply_is_the_one_11_2_sends() -> None:
    assert encode_o3logon_sesskey_reply(_captured_key()) == _SESSKEY_REPLY


def test_the_login_reply_is_11_2s() -> None:
    assert encode_fv2_error(0, '') == _LOGIN_REPLY


def test_the_refusal_is_11_2s() -> None:
    message = 'ORA-01017: invalid username/password; logon denied\n'
    assert encode_fv2_error(ORA_INVALID_USERNAME_PASSWORD, message) == _REFUSAL


def test_the_version_reply_is_11_2s() -> None:
    assert (
        encode_fv2_version_reply(IDENTITY_11_2.banner, IDENTITY_11_2.version_no)
        == _VERSION_REPLY
    )


# --- A session, over a socket pair ---------------------------------------------


class _Backend:
    def __init__(self) -> None:
        self.identity: dict[str, str] = {}
        self.opened: list[dict[str, str]] = []

    def authenticate(self, user: str) -> str | None:
        return _PASSWORD if user.upper() == 'PYO' else None

    def set_client_identity(self, identity: dict[str, str]) -> None:
        self.identity = identity

    def open_session(self, attrs: dict[str, str]) -> None:
        self.opened.append(attrs)


def _read(stream: PacketStream) -> tuple[int, bytes]:
    packet = stream.read_packet()
    assert packet is not None, 'the Mirror closed the connection'
    return packet


def _password_call(key: bytes, password: str) -> bytes:
    # ojdbc14's own TTI_3LOGON, its password sealed under the key just sent.
    call = decode_o3logon_call(_PASSWORD_CALL)
    verifier = des_verifier(_USER.encode(), password.encode())
    cipher, _, _ = o3logon(bytes.fromhex(key.decode()), verifier, password.encode())
    pad = (8 - len(password) % 8) % 8
    field = cipher.hex().upper().encode() + str(pad).encode()
    return _O3LOGON_CALL_TO_THIN(
        {**call, 'password_length': len(field), 'password': field}
    )


class _Session:
    def __init__(self, allowed_logon_version: int = 8) -> None:
        self.backend = _Backend()
        self.left, right = socket.socketpair()
        self.right = right
        self.result: list[Any] = []

        def serve() -> None:
            try:
                self.result.append(
                    serve_session(
                        PacketStream(right, sdu=8192),
                        self.backend,  # type: ignore[arg-type]
                        allowed_logon_version=allowed_logon_version,
                    )
                )
            except BaseException as exc:  # checked by the tests
                self.result.append(exc)

        self.thread = threading.Thread(target=serve)
        self.thread.start()
        self.left.sendall(_CONNECT)
        self.client = PacketStream(self.left, sdu=8192)
        assert _read(self.client)[0] == TNS_ACCEPT
        self.client.write_packet(TNS_DATA, _PRO)
        _read(self.client)
        self.client.write_packet(TNS_DATA, _DTY_REQUEST)
        assert _read(self.client) == (TNS_DATA, _DTY_REPLY_11G)

    def call(self, body: bytes) -> tuple[int, bytes]:
        self.client.write_packet(TNS_DATA, body)
        return _read(self.client)

    def close(self) -> Any:
        self.thread.join(10)
        self.left.close()
        self.right.close()
        return self.result[0]


def test_ojdbc14_logs_in_and_asks_the_version() -> None:
    session = _Session()
    try:
        kind, reply = session.call(_SESSKEY_CALL)
        assert kind == TNS_DATA and reply[:3] == bytes.fromhex('080110')
        key = reply[3:19]
        assert reply[19:] == _LOGIN_REPLY
        assert session.call(_password_call(key, _PASSWORD)) == (TNS_DATA, _LOGIN_REPLY)
        assert session.call(_VERSION_CALL) == (TNS_DATA, _VERSION_REPLY)
        assert session.call(bytes.fromhex('030c00')) == (TNS_DATA, FV2_CALL_END)
        # A call not served, a 10g client's OALL8, is refused, and the session
        # stays open.
        kind, refusal = session.call(bytes.fromhex('035e01'))
        assert kind == TNS_DATA
        assert f'ORA-{ORA_UNSUPPORTED_NETWORK_DATATYPE:05d}'.encode() in refusal
        assert session.call(bytes.fromhex('030900')) == (TNS_DATA, FV2_CALL_END)
    finally:
        user = session.close()
    assert user == 'pyo'
    assert session.backend.identity == {
        'program': 'JDBC Thin Client',
        'machine': 'testbox',
        'terminal': 'unknown',
        'osuser': 'osusr',
    }
    # The backend's session opens with no field version of the client's.
    assert session.backend.opened == [{'service_name': 'XE'}]


def _assert_refused(session: _Session, body: bytes) -> None:
    session.client.write_packet(TNS_DATA, body)
    markers = [_read(session.client), _read(session.client)]
    assert [(k, decode_marker_type(b)) for k, b in markers] == [
        (TNS_MARKER, TNS_MARKER_TYPE_BREAK),
        (TNS_MARKER, TNS_MARKER_TYPE_RESET),
    ]
    session.client.write_packet(TNS_MARKER, encode_marker_body(TNS_MARKER_TYPE_RESET))
    assert _read(session.client) == (TNS_DATA, _REFUSAL)


def test_a_wrong_password_is_refused_as_11_2_refuses_it() -> None:
    session = _Session()
    try:
        key = session.call(_SESSKEY_CALL)[1][3:19]
        _assert_refused(session, _password_call(key, 'wrong1'))
    finally:
        failure = session.close()
    assert isinstance(failure, InterfaceError)
    assert not session.backend.opened


def test_an_unknown_user_gets_a_key_and_the_same_refusal() -> None:
    # As 11.2.0.2 answers one (captured): a key at the first call, so the
    # answers tell no account from no account, and ORA-01017 at the second.
    session = _Session()
    try:
        named = {'user_length': len(_UNKNOWN), 'user': _UNKNOWN}
        call = decode_o3logon_call(_SESSKEY_CALL)
        kind, reply = session.call(_O3LOGON_CALL_TO_THIN({**call, **named}))
        assert kind == TNS_DATA and reply[:3] == bytes.fromhex('080110')
        password = decode_o3logon_call(_password_call(reply[3:19], _PASSWORD))
        _assert_refused(session, _O3LOGON_CALL_TO_THIN({**password, **named}))
    finally:
        failure = session.close()
    assert isinstance(failure, InterfaceError)


# --- The option ----------------------------------------------------------------


@pytest.mark.parametrize('value', [0, 9, 11, 12])
def test_another_value_is_refused(value: int) -> None:
    with pytest.raises(ValueError, match='allowed_logon_version'):
        check_allowed_logon_version(value)
    with pytest.raises(ValueError, match='allowed_logon_version'):
        Server('127.0.0.1', 0, backend_factory=_Backend, allowed_logon_version=value)  # type: ignore[arg-type]


def test_serve_session_refuses_another_value_too() -> None:
    left, right = socket.socketpair()
    try:
        with pytest.raises(ValueError, match='allowed_logon_version'):
            serve_session(PacketStream(right), _Backend(), allowed_logon_version=9)  # type: ignore[arg-type]
    finally:
        left.close()
        right.close()
