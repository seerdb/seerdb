# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""sqlplus 9.2's login, served at --allowed-logon-version 8 (#2770).

sqlplus 9.2 (OCI 9.2) logs in to 11.2.0.2 as OCI does, 0x76 then 0x73, with
O3LOGON inside, and calls 0x54 around VERSION. The tests replay its calls to
11.2.0.2 against the Mirror and compare the replies with 11.2.0.2's:

- sqlplus92_session_11g.txt (2026-11-30): the login and a script's session;
- sqlplus92_bad_password_11g.txt: a wrong password, refused with ORA-01017;
- sqlplus92_refused_18c.txt: 18c's refusal of its login, ORA-28040, which the
  Mirror sends when the option is off.

The session key is the Mirror's own, 8 bytes where 11.2.0.2 sends sqlplus 9.2
16, so the password field of the 0x73 is made again for it, as sqlplus makes
it. Its statements are not served yet: each is refused with ORA-03115.
"""

from __future__ import annotations

import os
import socket
import struct
import threading
from binascii import hexlify, unhexlify
from typing import Any

from seerdb.common.crypto import des_verifier, o3logon
from seerdb.common.tns import (
    decode_marker_type,
    encode_marker_body,
    encode_o9i_call_end,
    encode_o9i_session_reply,
    encode_o9i_status,
    encode_o9i_version_reply,
)
from seerdb.common.tns_consts import (
    ORA_UNSUPPORTED_NETWORK_DATATYPE,
    TNS_DATA,
    TNS_MARKER,
    TNS_MARKER_TYPE_BREAK,
    TNS_MARKER_TYPE_RESET,
)
from seerdb.server.framing import PacketStream
from seerdb.server.handshake import client_sends_tz_file_version, opens_with_oci_ano
from seerdb.server.session import serve_session

_PASSWORD = 'pyo123'


def _exchange(name: str) -> list[tuple[str, bytes]]:
    path = os.path.join(os.path.dirname(__file__), 'captures', name)
    out = []
    with open(path) as f:
        for line in f:
            if line.startswith('#') or not line.strip():
                continue
            kind, _, data = line.strip().partition(' ')
            out.append((kind, bytes.fromhex(data)))
    return out


_SESSION = _exchange('sqlplus92_session_11g.txt')
_BAD = _exchange('sqlplus92_bad_password_11g.txt')
_REFUSED_18C = _exchange('sqlplus92_refused_18c.txt')


def _calls(exchange: list[tuple[str, bytes]]) -> list[bytes]:
    return [data for kind, data in exchange if kind == 'call']


def _replies(exchange: list[tuple[str, bytes]]) -> list[bytes]:
    return [data for kind, data in exchange if kind == 'reply']


class _Backend:
    def __init__(self) -> None:
        self.ran: list[str] = []

    def authenticate(self, user: str) -> str | None:
        return _PASSWORD if user.upper() == 'PYO' else None

    def execute(self, sql: str, binds: Any = ()) -> Any:
        self.ran.append(sql)
        raise AssertionError(f'no statement is served yet: {sql!r}')

    def commit(self) -> None:
        self.ran.append('commit')

    def rollback(self) -> None:
        self.ran.append('rollback')


def _read(stream: PacketStream) -> tuple[int, bytes]:
    packet = stream.read_packet()
    assert packet is not None, 'the Mirror closed the connection'
    return packet


class _Sqlplus92:
    """sqlplus 9.2 at a Mirror over a socket pair, through its type round."""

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
        replies = _replies(_SESSION)
        # The ANO round: answered with the null algorithm, as 11.2.0.2 answers.
        self.ano = self.call(calls[0])
        self.call(calls[1])  # PRO
        self.dty = self.call(calls[2])
        self.expected_dty = replies[2]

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

    def close(self) -> Any:
        self.thread.join(10)
        self.left.close()
        self.right.close()
        return self.result[0]


def _pairs(body: bytes) -> tuple[list[tuple[bytes, bytes]], bytes]:
    # A login reply's pairs, in OCI's little-endian widths, and the status
    # after them.
    count = struct.unpack('<H', body[1:3])[0]
    at = 3
    pairs = []
    for _ in range(count):
        parts = []
        for _part in range(2):
            size = struct.unpack('<I', body[at : at + 4])[0]
            at += 4
            parts.append(body[at + 1 : at + 1 + body[at]] if size else b'')
            at += 1 + body[at] if size else 0
        at += 4  # the pair's flags
        pairs.append((parts[0], parts[1]))
    return pairs, body[at:]


def _status(data: bytes) -> bytes:
    # A 9.2 status with its error details' pointer zeroed: 11.2.0.2 writes its
    # heap address there, the Mirror its sentinel; sqlplus doesn't read it.
    return data[:70] + bytes(8) + data[78:]


def _password_field(sealed_key: bytes, password: str) -> bytes:
    # AUTH_PASSWORD as sqlplus makes it for an 8-byte key, as JDBC thin 9.2
    # does: the password sealed under the key, then the zero bytes padding it.
    secret = password.encode('utf-8')
    (cipher, _, _) = o3logon(sealed_key, des_verifier(b'PYO', secret), secret)
    pad = (8 - len(secret) % 8) % 8
    return (hexlify(cipher).decode('ascii').upper() + str(pad)).encode('ascii')


def _with_password(call: bytes, field: bytes) -> bytes:
    # The 0x73 with its AUTH_PASSWORD pair's value replaced: a ub4 and a ub1
    # length, then the value.
    at = call.index(b'AUTH_PASSWORD') + len(b'AUTH_PASSWORD')
    old = call[at + 5 : at + 5 + call[at + 4]]
    new_pair = struct.pack('<I', len(field)) + bytes([len(field)]) + field
    return call[:at] + new_pair + call[at + 5 + len(old) :]


def _log_in(session: _Sqlplus92, password: str = _PASSWORD) -> tuple[bytes, bytes]:
    # The 0x76 and the 0x73, its password field made for the Mirror's key.
    calls = _calls(_SESSION)
    sesskey_reply = session.call(calls[3])
    pairs, _ = _pairs(sesskey_reply)
    assert [key for key, _ in pairs] == [b'AUTH_SESSKEY']
    field = _password_field(unhexlify(pairs[0][1]), password)
    return sesskey_reply, _with_password(calls[4], field)


def test_sqlplus_9_2_logs_in_as_to_11_2() -> None:
    session = _Sqlplus92()
    replies = _replies(_SESSION)
    try:
        # The type reply carries no time-zone file version for it.
        assert session.dty == session.expected_dty
        sesskey_reply, auth = _log_in(session)
        result = session.call(auth)
    finally:
        session.client.write_packet(TNS_DATA, bytes.fromhex('030905'))
        assert _read(session.client) == (TNS_DATA, encode_o9i_call_end())
        user = session.close()
    assert user == 'pyo'
    # The session key's reply as 11.2.0.2's: one pair, then the status, the
    # key 8 bytes (16 hex digits) where 11.2.0.2's is 16.
    (mine, my_status) = _pairs(sesskey_reply)
    (theirs, their_status) = _pairs(replies[3])
    assert [len(value) for _, value in mine] == [16]
    assert [len(value) for _, value in theirs] == [32]
    assert _status(my_status) == _status(their_status)
    # The result: 11.2.0.2's pairs, the Mirror's own session id and serial.
    (mine, my_status) = _pairs(result)
    (theirs, their_status) = _pairs(replies[4])
    ids = {b'AUTH_SESSION_ID', b'AUTH_SERIAL_NUM'}
    assert [p for p in mine if p[0] not in ids] == [
        p for p in theirs if p[0] not in ids
    ]
    assert dict(mine)[b'AUTH_SESSION_ID'] == b'59'
    assert _status(my_status) == _status(their_status)


def test_0x54_and_version_are_answered_as_11_2_answers_them() -> None:
    session = _Sqlplus92()
    calls = _calls(_SESSION)
    replies = _replies(_SESSION)
    try:
        _, auth = _log_in(session)
        session.call(auth)
        first = session.call(calls[5])
        version = session.call(calls[6])
        second = session.call(calls[7])
        # The next call, opening a cursor, isn't served yet.
        refusal = session.refused(calls[8])
        # Nor is a statement behind a close piggyback.
        piggyback = next(c for c in calls if c[:2] == b'\x11\x69')
        refused_again = session.refused(piggyback)
        session.client.write_packet(TNS_DATA, bytes.fromhex('030909'))
        logoff = _read(session.client)
    finally:
        user = session.close()
    assert user == 'pyo'
    # 11.2.0.2's replies, with its session's id and serial number.
    assert replies[5] == replies[7] == encode_o9i_session_reply(161, 56365)
    assert first == second == encode_o9i_session_reply(59, 2021)
    assert version == replies[6]
    banner = version[4 : 4 + version[3]]
    assert version == encode_o9i_version_reply(banner, 0x0B200200)
    message = (
        f'ORA-{ORA_UNSUPPORTED_NETWORK_DATATYPE:05d}: unsupported network '
        'datatype or representation (function 0x02)\n'
    )
    assert refusal == encode_o9i_status(
        message, code=ORA_UNSUPPORTED_NETWORK_DATATYPE, call_status=5, call=calls[8][2]
    )
    # A piggyback's status names the call behind it, the next sequence number.
    assert refused_again == encode_o9i_status(
        message.replace('function 0x02', 'message'),
        code=ORA_UNSUPPORTED_NETWORK_DATATYPE,
        call_status=5,
        call=piggyback[2] + 1,
    )
    assert logoff == (TNS_DATA, replies[-1]) == (TNS_DATA, encode_o9i_call_end())


def test_a_wrong_password_is_refused_as_11_2_refuses_it() -> None:
    session = _Sqlplus92()
    theirs = next(
        data for kind, data in _BAD if kind == 'reply' and data[:1] == b'\x04'
    )
    try:
        _, auth = _log_in(session, password='wrongpass')
        refusal = session.refused(auth)
    finally:
        result = session.close()
    assert _status(refusal) == _status(theirs)
    assert 'wrong password' in str(result)


def test_without_the_option_its_login_is_refused_as_18c_refuses_it() -> None:
    session = _Sqlplus92(allowed_logon_version=10)
    theirs = next(
        data for kind, data in _REFUSED_18C if kind == 'reply' and data[:1] == b'\x04'
    )
    try:
        refusal = session.refused(_calls(_SESSION)[3])
    finally:
        result = session.close()
    # 18c repeats the code in the status's last 4 bytes, `88 6d 00 00`, where
    # 11.2.0.2, which the Mirror presents, leaves 0.
    theirs = theirs[:130] + bytes(4) + theirs[134:]
    assert _status(refusal) == _status(theirs)
    assert 'pre-10g login' in str(result)
    assert session.backend.ran == []


def test_its_ano_is_told_from_a_thin_clients() -> None:
    # sqlplus 9.2 stamps its ANO container with its release, 9.2.0.4.
    ano = _calls(_SESSION)[0]
    assert ano[6:10] == bytes.fromhex('09200400')
    assert opens_with_oci_ano(ano)
    # A thin client's stamp from 10g on is still a thin client's.
    assert not opens_with_oci_ano(ano[:6] + bytes.fromhex('0a200000') + ano[10:])
    assert not opens_with_oci_ano(ano[:6] + bytes.fromhex('0b200200') + ano[10:])
    assert opens_with_oci_ano(ano[:6] + bytes(4) + ano[10:])


def test_its_type_request_asks_no_time_zone_file_version() -> None:
    assert not client_sends_tz_file_version(_calls(_SESSION)[2])
