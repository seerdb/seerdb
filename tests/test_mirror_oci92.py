# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""sqlplus 9.2, served at --allowed-logon-version 8 (#2770).

sqlplus 9.2 (OCI 9.2) logs in to 11.2.0.2 as OCI does, 0x76 then 0x73, with
O3LOGON inside, and calls 0x54 around VERSION; its statements go as 10.2's
do, through OALL8, in 9.2's forms. The tests replay its calls to 11.2.0.2
against the Mirror and compare the replies with 11.2.0.2's:

- sqlplus92_session_11g.txt (2026-11-30): the login and a script's session;
- sqlplus92_bad_password_11g.txt: a wrong password, refused with ORA-01017;
- sqlplus92_refused_18c.txt: 18c's refusal of its login, ORA-28040, which the
  Mirror sends when the option is off.

The session key is the Mirror's own, 8 bytes where 11.2.0.2 sends sqlplus 9.2
16, so the password field of the 0x73 is made again for it, as sqlplus makes
it. A statement's reply is compared through the client's 9.2 schemas, field by
field (_shape): what the Mirror leaves zero or doesn't keep is named there.
sqlplus's own startup queries go through the v7 cursor calls, 0x02 open, 0x03
parse, an ALL7 (0x47), TTI_FETCH and 0x08 close, and it calls 0x68 after its
DECODE check.
"""

from __future__ import annotations

import datetime
import os
import re
import socket
import struct
import threading
from binascii import hexlify, unhexlify
from decimal import Decimal
from typing import Any

from seerdb.common import wire_schema
from seerdb.common.crypto import des_verifier, o3logon
from seerdb.common.tns import (
    _DESCRIBE_GIVEN,
    _O8I_RPA,
    _O9I,
    _O9I_DESC_BLOCK,
    _O9I_DESC_HEAD,
    _O9I_DESC_TRAILER_FRAME,
    _O9I_DESCRIBE,
    _O9I_RXH,
    _O9I_STATUS,
    _OCI,
    ColumnMeta,
    decode_marker_type,
    encode_marker_body,
    encode_o9i_call_end,
    encode_o9i_session_reply,
    encode_o9i_version_reply,
)
from seerdb.common.tns_consts import (
    TNS_DATA,
    TNS_MARKER,
    TNS_MARKER_TYPE_BREAK,
    TNS_MARKER_TYPE_RESET,
    TNS_TYPE_CLOB,
    TNS_TYPE_DATE,
    TNS_TYPE_NUMBER,
    TNS_TYPE_VARCHAR,
)
from seerdb.server.backend import Result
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


_O9I_STATUS_FROM_O9I = wire_schema.compile_decoder(_O9I_STATUS, _O9I)
_O9I_DESCRIBE_FROM_OCI = wire_schema.compile_decoder(_O9I_DESCRIBE, _OCI)
_O9I_RXH_FROM_O9I = wire_schema.compile_decoder(_O9I_RXH, _O9I)
_O8I_RPA_FROM_O9I = wire_schema.compile_decoder(_O8I_RPA, _O9I)
_SESSION = _exchange('sqlplus92_session_11g.txt')
_BAD = _exchange('sqlplus92_bad_password_11g.txt')
_REFUSED_18C = _exchange('sqlplus92_refused_18c.txt')


def _calls(exchange: list[tuple[str, bytes]]) -> list[bytes]:
    return [data for kind, data in exchange if kind == 'call']


def _replies(exchange: list[tuple[str, bytes]]) -> list[bytes]:
    return [data for kind, data in exchange if kind == 'reply']


class _Backend:
    """What 11.2.0.2 gave each statement of the captured session, by the
    statement's start."""

    def __init__(self, results: dict[str, Result] | None = None) -> None:
        self.results = results or {}
        self.ran: list[str] = []

    def authenticate(self, user: str) -> str | None:
        return _PASSWORD if user.upper() == 'PYO' else None

    def execute(self, sql: str, binds: Any = ()) -> Any:
        self.ran.append(sql)
        for start, result in self.results.items():
            if sql.startswith(start):
                return result
        raise AssertionError(f'no result for {sql!r}')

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

    def __init__(
        self, allowed_logon_version: int = 8, results: dict[str, Result] | None = None
    ) -> None:
        self.backend = _Backend(results)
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


# --- Its statements, as 11.2.0.2 answered them ------------------------------
_BANNER = 'Oracle Database 11g Express Edition Release 11.2.0.2.0 - 64bit Production'
_E2E92 = [
    ColumnMeta(b'ID', TNS_TYPE_NUMBER, 22, 22, charset=0, csfrm=0, precision=9),
    ColumnMeta(b'NAME', TNS_TYPE_VARCHAR, 40, 40),
    ColumnMeta(
        b'AMOUNT', TNS_TYPE_NUMBER, 22, 22, charset=0, csfrm=0, precision=10, scale=2
    ),
    ColumnMeta(b'BORN', TNS_TYPE_DATE, 7, 7, charset=0, csfrm=0),
    ColumnMeta(b'NOTE', TNS_TYPE_CLOB, 4000, 0),
]
_RESULTS: dict[str, Result] = {
    'SELECT banner': Result(
        columns=[ColumnMeta(b'BANNER', TNS_TYPE_VARCHAR, 80, 80)], rows=[(_BANNER,)]
    ),
    'CREATE TABLE': Result(),
    'SELECT * FROM pyoracle_e2e92 WHERE 1 = 0': Result(columns=_E2E92, rows=[]),
    'INSERT INTO pyoracle_e2e92 VALUES (1': Result(rowcount=1),
    'SELECT id, name, amount, born, note': Result(
        columns=_E2E92,
        rows=[
            (
                1,
                'first',
                Decimal('12.34'),
                datetime.datetime(2026, 11, 29),
                'a small clob',
            ),
            (2, 'second', None, None, None),
            (3, None, None, None, None),
        ],
    ),
}


def _after(needle: bytes) -> list[tuple[str, bytes]]:
    # The captured call carrying `needle` and everything after it.
    at = next(
        i
        for i, (kind, data) in enumerate(_SESSION)
        if kind == 'call' and needle in data
    )
    return _SESSION[at:]


def _shape(reply: bytes) -> list[tuple]:
    # A statement's reply read with the client's 9.2 schemas, the fields
    # sqlplus acts on kept: each column the describe gives, the row header's
    # columns and opaque pair, each row's bytes, the RPA's transaction flag and
    # the status's call status, rows, code, command type and iterations. Left
    # out: the describe's preamble and time and the row header's pointer,
    # which 11.2.0.2 fills and the Mirror leaves zero; the RPA's SCN and
    # cursor, and the status's cursor and object offsets, which the Mirror
    # doesn't keep (docs/PROTOCOL.md 19.8e).
    out: list[tuple] = []
    rest = reply
    if rest[:1] == b'\x10':
        (describe, rest) = _O9I_DESCRIBE_FROM_OCI(rest, _DESCRIBE_GIVEN)
        out.append(
            (
                'DCB',
                [
                    (
                        bytes(c['name']),
                        c['data_type'],
                        c['buffer_size'],
                        c['charset'],
                        c['csfrm'],
                        c['precision'],
                        c['scale'],
                    )
                    for c in describe['columns']
                ],
            )
        )
    if rest[:1] == b'\x06':
        (header, rest) = _O9I_RXH_FROM_O9I(rest)
        out.append(('RXH', header['columns'], bytes(header['opaque_2'])))
    if rest[:1] == b'\x07':
        # Up to the RPA, or with none, the status: `04`, its call status as a
        # ub4 and its sequence, 1.
        end = re.search(rb'\x08\x06\x00|\x04[\x01\x02\x05]\x00\x00\x00\x01', rest)
        assert end is not None
        out.append(('rows', rest[: end.start()]))
        rest = rest[end.start() :]
    if rest[:1] == b'\x08':
        (rpa, rest) = _O8I_RPA_FROM_O9I(rest)
        out.append(('RPA', rpa['count'], rpa['parameters'][3]['value']))
    status = _O9I_STATUS_FROM_O9I(rest)[0]
    out.append(
        (
            'status',
            status['call_status'],
            status['rows'],
            status['code'],
            status['sql_type'],
            status['iterations'],
            bytes(status.get('message') or b''),
        )
    )
    return out


def _without_rows(shape: list[tuple]) -> list[tuple]:
    # A shape with its status's row count left out.
    return [part[:2] + part[3:] if part[0] == 'status' else part for part in shape]


def _run(calls: list[bytes], results: dict[str, Result] | None = None) -> list[bytes]:
    # Log sqlplus 9.2 in, send `calls`, and return the Mirror's replies, the
    # backend answering from `results` (_RESULTS by default).
    session = _Sqlplus92(results=_RESULTS if results is None else results)
    try:
        _, auth = _log_in(session)
        session.call(auth)
        return [session.call(call) for call in calls]
    finally:
        session.client.write_packet(TNS_DATA, bytes.fromhex('030909'))
        _read(session.client)
        session.close()


def test_a_query_and_its_fetch_are_answered_as_11_2_answers_them() -> None:
    exchange = _after(b'SELECT banner FROM v$version')
    (query, theirs, fetch, theirs_fetched) = [data for _, data in exchange[:4]]
    (mine, mine_fetched) = _run([query, fetch])
    assert _shape(mine) == _shape(theirs)
    assert _shape(mine_fetched) == _shape(theirs_fetched)


def test_ddl_and_dml_are_answered_as_11_2_answers_them() -> None:
    (create, theirs_created) = [
        d for _, d in _after(b'CREATE TABLE pyoracle_e2e92')[:2]
    ]
    (insert, theirs_inserted) = [
        d for _, d in _after(b"INSERT INTO pyoracle_e2e92 VALUES (1, 'first'")[:2]
    ]
    (created, inserted) = _run([create, insert])
    assert _shape(created) == _shape(theirs_created)
    assert _shape(inserted) == _shape(theirs_inserted)


_DESC_HEAD = wire_schema.compile_decoder(_O9I_DESC_HEAD, _OCI)
_DESC_BLOCK = wire_schema.compile_decoder(_O9I_DESC_BLOCK, _OCI)
_DESC_FRAME = wire_schema.compile_decoder(_O9I_DESC_TRAILER_FRAME, _OCI)


def _describe_shape(reply: bytes) -> list[tuple]:
    # A DESCRIBE reply read with the 9.2 schemas: the table, each column's
    # type, size, precision, nullability, character set and form, the
    # trailer's column count and the status. Left out: the describe time and
    # the object numbers, the Mirror's own.
    (head, rest) = _DESC_HEAD(reply, {'oci_12c': False})
    out: list[tuple] = [('table', bytes(head['schema']), bytes(head['table']))]
    count = head['column_count_plus_one'] - 1
    for index in range(count):
        last = index == count - 1
        given = {'oci_12c': False, 'last': last, 'more': 0 if last else 1}
        (block, rest) = _DESC_BLOCK(rest, given)
        out.append(
            (bytes(block['name']),)
            + tuple(block[k] for k in ('data_type', 'size', 'precision', 'nullable'))
            + (block['charset'], block['csfrm'])
        )
    (frame, rest) = _DESC_FRAME(rest, {'oci_12c': False})
    status = _O9I_STATUS_FROM_O9I(rest)[0]
    out.append(('frame', frame['column_count'], frame['unpinned_4']))
    out.append(('status', status['call_status'], status['code'], status['iterations']))
    return out


def test_describe_is_answered_as_11_2_answers_it() -> None:
    (call, theirs) = [d for _, d in _after(b'\x03\x77')[:2]]
    (mine,) = _run([call])
    shape = _describe_shape(mine)
    assert shape == _describe_shape(theirs)
    # A CLOB as 11.2.0.2 describes it: its locator's size and the database's
    # character set.
    assert shape[5] == (b'NOTE', TNS_TYPE_CLOB, 86, 0, 1, 873, 1)


def test_a_clob_is_fetched_and_read_as_11_2_serves_it() -> None:
    exchange = [d for _, d in _after(b'SELECT id, name, amount, born, note')[:12]]
    (query, theirs_described, fetch, theirs_row, read, theirs_read) = exchange[:6]
    # Then the rest, each by TTI_FETCH: a row without a LOB, one of NULLs, and
    # the end of the fetch.
    (fetches, theirs_fetched) = (exchange[6::2], exchange[7::2])
    # After an INSERT, as in the captured session, so a transaction is open.
    insert = _after(b"INSERT INTO pyoracle_e2e92 VALUES (1, 'first'")[0][1]
    (_, described, row, content, *fetched) = _run(
        [insert, query, fetch, read, *fetches]
    )
    assert _shape(described) == _shape(theirs_described)
    # A row fetched by TTI_FETCH has a fetch's row header and no RPA; the end,
    # ORA-01403, no RPA either. Left out: the third row, whose header names
    # the columns it repeats in a bit vector, where the Mirror sends them all;
    # and each status's rows, 11.2.0.2's counting the cursor's, the Mirror's
    # the call's.
    for mine, theirs in (
        (fetched[0], theirs_fetched[0]),
        (fetched[2], theirs_fetched[2]),
    ):
        assert _without_rows(_shape(mine)) == _without_rows(_shape(theirs))
    # The row header but its opaque tail -- 11.2.0.2's `00 00 c0 00 00 00`, a
    # pointer in its other headers, the Mirror's zero -- then the row up to its
    # LOB's locator, which is the Mirror's own.
    (mine_header, mine_row) = _O9I_RXH_FROM_O9I(row)
    (their_header, their_row) = _O9I_RXH_FROM_O9I(theirs_row)
    del mine_header['opaque_44'], their_header['opaque_44']
    assert mine_header == their_header
    lob_at = bytes(their_row).index(b'\x56\x00\x00\x00\x56')
    assert bytes(mine_row)[:lob_at] == bytes(their_row)[:lob_at]
    # The content as 11.2.0.2 sends it: UTF-16 little-endian, one chunk, then
    # the RPA echoing the locator.
    data = 3 + len('a small clob') * 2 + 1
    assert content[:data] == theirs_read[:data]
    assert content[data : data + 1] == b'\x08'


_STARTUP_RESULTS: dict[str, Result] = {
    'SELECT USER FROM DUAL': Result(
        columns=[ColumnMeta(b'USER', TNS_TYPE_VARCHAR, 30, 30)], rows=[('PYO',)]
    ),
    'SELECT CHAR_VALUE FROM SYSTEM.PRODUCT_PRIVS': Result(
        columns=[ColumnMeta(b'CHAR_VALUE', TNS_TYPE_VARCHAR, 240, 240)], rows=[]
    ),
    # The statements it runs between the two, through OALL8.
    'SELECT NULL FROM DUAL FOR UPDATE NOWAIT': Result(
        columns=[ColumnMeta(b'NULL', TNS_TYPE_VARCHAR, 0, 0)], rows=[(None,)]
    ),
    'BEGIN DBMS_OUTPUT.DISABLE': Result(),
    'SELECT ATTRIBUTE,SCOPE': Result(
        columns=[ColumnMeta(b'ATTRIBUTE', TNS_TYPE_VARCHAR, 30, 30)], rows=[]
    ),
}


def _startup_shape(reply: bytes) -> list[tuple]:
    # A startup call's reply: the ALL7's RPA count (its SCN left out, the
    # Mirror's own), then the status's fields, its pointer aside; or, with no
    # status, the reply itself.
    out: list[tuple] = []
    rest = reply
    if rest[:1] == b'\x08' and rest[1:3] == b'\x02\x00':
        out.append(('RPA', 2))
        rest = rest[11:]
    if rest[:1] != b'\x04':
        return [*out, ('reply', rest)]
    status = _O9I_STATUS_FROM_O9I(rest)[0]
    keep = ('call_status', 'code', 'cursor', 'sql_type', 'call', 'iterations')
    message = bytes(status.get('message') or b'')
    out.append(('status', *(status[k] for k in keep), message))
    return out


def test_its_startup_queries_are_answered_as_11_2_answers_them() -> None:
    # A cursor opened; SELECT USER FROM DUAL parsed on it, executed, fetched
    # and the cursor closed; four OALL8 calls, the first opening a transaction;
    # then the PRODUCT_PRIVS check, which finds no row, the same way on the
    # same cursor, its parse counting the cursor's first execute.
    opened = next(i for i, (_, d) in enumerate(_SESSION) if d[:2] == b'\x03\x02')
    exchange = _SESSION[opened : opened + 26]
    (calls, theirs) = ([d for _, d in exchange[0::2]], [d for _, d in exchange[1::2]])
    functions = bytes(call[1] for call in calls)
    assert functions == bytes.fromhex('02034705086b69696903470508')
    assert b'SELECT USER FROM DUAL' in calls[1]
    assert b'PRODUCT_PRIVS' in calls[9]
    replies = _run(calls, _STARTUP_RESULTS)
    startup = [i for i, call in enumerate(calls) if call[0] == 0x03]
    (mine, theirs) = ([replies[i] for i in startup], [theirs[i] for i in startup])
    # The open, as 11.2.0.2's: `08`, cursor 1, the call's end.
    assert mine[0] == theirs[0]
    fetches = [calls[i][1] == 0x05 for i in startup]
    for mine_reply, their_reply, fetch in zip(
        mine[1:], theirs[1:], fetches[1:], strict=True
    ):
        if fetch and their_reply[:1] == b'\x04':
            # The end of the fetch, read as a statement's (_shape), its rows
            # aside: 11.2.0.2 counts the cursor's, 0, the Mirror marks the
            # status as after rows, 1, as in a query's.
            assert _without_rows(_shape(mine_reply)) == _without_rows(
                _shape(their_reply)
            )
        elif fetch:
            # The row, `PYO`, under a header naming its one column. Left out:
            # the header's opaque pair, `02 01` from 11.2.0.2, `02 00` as in a
            # query's TTI_FETCH; and the status, 11.2.0.2 sending the one row
            # asked and the Mirror the row with ORA-01403, as it ends every
            # fetch -- sqlplus closes the cursor either way.
            (mine_shape, their_shape) = (_shape(mine_reply), _shape(their_reply))
            assert mine_shape[0][:2] == their_shape[0][:2] == ('RXH', 1)
            assert mine_shape[1] == their_shape[1] == ('rows', b'\x07\x03PYO')
        else:
            assert _startup_shape(mine_reply) == _startup_shape(their_reply)


def test_its_0x68_is_answered_as_11_2_answers_it() -> None:
    (call, theirs) = [d for _, d in _after(b'\x03\x68')[:2]]
    # 11.2.0.2's call is behind a piggyback that closes a cursor.
    call = call[call.index(b'\x03\x68') :]
    (mine,) = _run([call])
    assert mine == theirs
