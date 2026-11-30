# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""sqlplus 8.1.7, served at --allowed-logon-version 8 (#2770).

sqlplus 8.1.7 sends 11.2.0.2 the calls sqlplus 9.2 does, in 8i's widths: its
type request carries its type table, which 11.2.0.2 answers with its own;
then 0x76 and 0x73 with O3LOGON inside, 0x54 around VERSION, and its
statements. The tests replay its calls to 11.2.0.2 against the Mirror and
compare the replies with 11.2.0.2's:

- sqlplus81_session_11g.txt (2026-11-30): the login and a script's session;
- sqlplus81_bad_password_11g.txt: a wrong password, refused with ORA-01017;
- sqlplus81_refused_18c.txt: 18c's refusal of its login, ORA-28040, which the
  Mirror sends when the option is off.

The Mirror serves its login so far; every other call is refused with
ORA-03115, the session going on. The session key is the Mirror's own, so the
password field of the 0x73 is made again for it, as sqlplus makes it.
"""

from __future__ import annotations

import socket
import threading
from binascii import unhexlify
from typing import Any

from seerdb.common import wire_schema
from seerdb.common.tns import _O8I, _O8I_STATUS, decode_marker_type, encode_marker_body
from seerdb.common.tns_consts import (
    ORA_UNSUPPORTED_NETWORK_DATATYPE,
    TNS_DATA,
    TNS_MARKER,
    TNS_MARKER_TYPE_BREAK,
    TNS_MARKER_TYPE_RESET,
)
from seerdb.server.framing import PacketStream
from seerdb.server.handshake import oci_dty_offers, opens_with_oci_ano
from seerdb.server.session import serve_session
from tests.test_mirror_oci92 import (
    _Backend,
    _calls,
    _exchange,
    _pairs,
    _password_field,
    _read,
    _replies,
    _with_password,
)

_SESSION = _exchange('sqlplus81_session_11g.txt')
_BAD = _exchange('sqlplus81_bad_password_11g.txt')
_REFUSED_18C = _exchange('sqlplus81_refused_18c.txt')
_STATUS_FROM_O8I = wire_schema.compile_decoder(_O8I_STATUS, _O8I)
# Its calls, in order: ANO, PRO, the type request, 0x76, 0x73, 0x54, VERSION,
# 0x54, then its first startup call, a cursor's open.
(_ANO, _PRO, _DTY, _SESSKEY, _AUTH, _SESSION_CALL, _VERSION, _, _OPEN) = range(9)


class _Sqlplus81:
    """sqlplus 8.1.7 at a Mirror over a socket pair, through its type round."""

    def __init__(self, allowed_logon_version: int = 8) -> None:
        self.backend = _Backend()
        self.left, self.right = socket.socketpair()
        self.result: list[Any] = []

        def serve() -> None:
            try:
                self.result.append(
                    serve_session(
                        PacketStream(self.right, sdu=8192),
                        self.backend,  # type: ignore[arg-type]
                        allowed_logon_version=allowed_logon_version,
                    )
                )
            except BaseException as exc:  # checked by the tests
                self.result.append(exc)

        self.thread = threading.Thread(target=serve)
        self.thread.start()
        connect = next(data for kind, data in _SESSION if kind == 'connect')
        self.left.sendall(connect)
        self.client = PacketStream(self.left, sdu=8192)
        _read(self.client)  # ACCEPT
        calls = _calls(_SESSION)
        self.call(calls[_ANO])
        self.call(calls[_PRO])
        self.dty = self.call(calls[_DTY])

    def call(self, body: bytes) -> bytes:
        self.client.write_packet(TNS_DATA, body)
        kind, reply = _read(self.client)
        assert kind == TNS_DATA
        return reply

    def refused(self, body: bytes) -> bytes:
        # A call the Mirror refuses after a break and a reset.
        self.client.write_packet(TNS_DATA, body)
        markers = [_read(self.client), _read(self.client)]
        assert [(k, decode_marker_type(b)) for k, b in markers] == [
            (TNS_MARKER, TNS_MARKER_TYPE_BREAK),
            (TNS_MARKER, TNS_MARKER_TYPE_RESET),
        ]
        self.client.write_packet(TNS_MARKER, encode_marker_body(TNS_MARKER_TYPE_RESET))
        kind, reply = _read(self.client)
        assert kind == TNS_DATA
        return reply

    def log_in(self, password: str = 'pyo123') -> tuple[bytes, bytes]:
        # The 0x76's reply and the 0x73, its password field made for the
        # Mirror's key.
        calls = _calls(_SESSION)
        sesskey_reply = self.call(calls[_SESSKEY])
        pairs, _ = _pairs(sesskey_reply)
        assert [key for key, _ in pairs] == [b'AUTH_SESSKEY']
        field = _password_field(unhexlify(pairs[0][1]), password)
        return sesskey_reply, _with_password(calls[_AUTH], field)

    def log_off(self) -> bytes:
        self.client.write_packet(TNS_DATA, _calls(_SESSION)[-1])
        return _read(self.client)[1]

    def close(self) -> Any:
        self.thread.join(10)
        self.left.close()
        self.right.close()
        return self.result[0]


def test_its_type_table_is_answered_as_11_2_answers_it() -> None:
    session = _Sqlplus81()
    try:
        dty = session.dty
        session.left.shutdown(socket.SHUT_RDWR)
    finally:
        session.close()
    # The time-zone block, then 11.2.0.2's table, its entries the client's.
    assert dty == _replies(_SESSION)[_DTY]
    assert len(dty) == 923


def test_sqlplus_8_1_7_logs_in_as_to_11_2() -> None:
    session = _Sqlplus81()
    replies = _replies(_SESSION)
    try:
        sesskey_reply, auth = session.log_in()
        result = session.call(auth)
        logoff = session.log_off()
    finally:
        user = session.close()
    assert user == 'pyo'
    # The session key's reply: one pair, the key 8 bytes, as 11.2.0.2's is,
    # then 8i's status, the same bytes.
    (mine, my_status) = _pairs(sesskey_reply)
    (theirs, their_status) = _pairs(replies[_SESSKEY])
    assert [len(value) for _, value in mine] == [len(value) for _, value in theirs]
    assert my_status == their_status
    # The result: 11.2.0.2's pairs, the Mirror's own session id and serial.
    (mine, my_status) = _pairs(result)
    (theirs, their_status) = _pairs(replies[_AUTH])
    ids = {b'AUTH_SESSION_ID', b'AUTH_SERIAL_NUM'}
    assert [p for p in mine if p[0] not in ids] == [
        p for p in theirs if p[0] not in ids
    ]
    assert my_status == their_status
    # The logoff's end, a bare `09`.
    assert logoff == replies[-1] == b'\x09'


def test_0x54_and_version_are_answered_as_11_2_answers_them() -> None:
    session = _Sqlplus81()
    calls = _calls(_SESSION)
    replies = _replies(_SESSION)
    try:
        _, auth = session.log_in()
        session.call(auth)
        first = session.call(calls[_SESSION_CALL])
        version = session.call(calls[_VERSION])
        session.log_off()
    finally:
        session.close()
    # The session's id and serial, the Mirror's, then the bare end.
    theirs = replies[_SESSION_CALL]
    assert first[:1] == theirs[:1] == b'\x08'
    assert len(first) == len(theirs) == 12
    assert first[9:] == theirs[9:] == b'\x00\x00\x09'
    # The banner in 8i's 64-byte chunks and the packed release, as 11.2.0.2's.
    assert version == replies[_VERSION]


def test_a_wrong_password_is_refused_as_11_2_refuses_it() -> None:
    session = _Sqlplus81()
    theirs = next(
        data for kind, data in _BAD if kind == 'reply' and data[:1] == b'\x04'
    )
    try:
        _, auth = session.log_in(password='wrongpass')
        refusal = session.refused(auth)
    finally:
        result = session.close()
    assert refusal == theirs
    assert 'wrong password' in str(result)


def test_without_the_option_its_login_is_refused_as_18c_refuses_it() -> None:
    session = _Sqlplus81(allowed_logon_version=10)
    theirs = next(
        data for kind, data in _REFUSED_18C if kind == 'reply' and data[:1] == b'\x04'
    )
    try:
        # 18c sends it a type table first, as the Mirror does: 18c's own, a
        # few entries off 11.2.0.2's, the same length.
        assert len(session.dty) == len(_replies(_REFUSED_18C)[2])
        refusal = session.refused(_calls(_SESSION)[_SESSKEY])
    finally:
        result = session.close()
    assert refusal == theirs
    assert 'pre-10g login' in str(result)
    assert session.backend.ran == []


def test_a_call_not_served_yet_is_refused_and_the_session_goes_on() -> None:
    session = _Sqlplus81()
    calls = _calls(_SESSION)
    try:
        _, auth = session.log_in()
        session.call(auth)
        # Refused as the 10.2 path refuses a call it doesn't serve, with no
        # break.
        refusal = session.call(calls[_OPEN])
        version = session.call(calls[_VERSION])
        session.log_off()
    finally:
        session.close()
    status = _STATUS_FROM_O8I(refusal)[0]
    assert status['code'] == ORA_UNSUPPORTED_NETWORK_DATATYPE
    assert version == _replies(_SESSION)[_VERSION]
    # Nothing ran but the commit at its logoff, as at any sqlplus EXIT.
    assert session.backend.ran == ['commit']


def test_its_ano_and_its_type_table_are_told_apart() -> None:
    calls = _calls(_SESSION)
    # Its ANO stamp is its release, 8.1.6.0: OCI's.
    assert calls[_ANO][6:10] == bytes.fromhex('08106000')
    assert opens_with_oci_ano(calls[_ANO])
    # Its type request carries a table; sqlplus 9.2's does not.
    offers = oci_dty_offers(calls[_DTY])
    assert offers is not None
    assert offers[25] == [(25, 24), (25, 1)]
    assert oci_dty_offers(_calls(_exchange('sqlplus92_session_11g.txt'))[2]) is None
