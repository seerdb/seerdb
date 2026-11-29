# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""JDBC thin 9.2's statements, served at --allowed-logon-version 8 (#2770).

ojdbc14 runs every statement through TTI_ALL7 on a cursor TTI_OOPEN gave it: a
parse and execute, and for a query the describe (TTI_DNY) and fetches of the
rows each asks for. The test replays ojdbc14's own calls to 11.2.0.2
(jdbc14_statements_11g.txt, captured 2026-11-29) against the Mirror, with a
backend that gives 11.2.0.2's results, and compares each reply with 11.2.0.2's.
"""

from __future__ import annotations

import datetime
import os
import socket
import threading
from decimal import Decimal
from typing import Any

import pytest

from seerdb.common import wire_schema
from seerdb.common.tns import (
    _O7_EXEC_RPA,
    _O7_STATUS_HEAD_FROM_THIN,
    _O7_STATUS_SHORT_TAIL_FROM_THIN,
    _THIN,
    ColumnMeta,
    decode_marker_type,
    decode_o7_all7,
    encode_fv2_status,
    encode_marker_body,
)
from seerdb.common.tns_consts import (
    ORA_INVALID_CURSOR,
    ORA_UNSUPPORTED_NETWORK_DATATYPE,
    TNS_DATA,
    TNS_MARKER,
    TNS_MARKER_TYPE_BREAK,
    TNS_MARKER_TYPE_RESET,
    TNS_TYPE_BLOB,
    TNS_TYPE_CHAR,
    TNS_TYPE_DATE,
    TNS_TYPE_NUMBER,
    TNS_TYPE_RAW,
    TNS_TYPE_TIMESTAMP,
    TNS_TYPE_VARCHAR,
)
from seerdb.common.types import rowid_to_string
from seerdb.server.backend import BackendError, Result
from seerdb.server.framing import PacketStream
from seerdb.server.session import serve_session
from tests.replay import load_capture
from tests.test_mirror_o3logon import _PASSWORD, _PRO, _SESSKEY_CALL, _password_call

_CONNECT = load_capture('jdbc14_connect_11g.hexdump')
_DTY_REQUEST = load_capture('jdbc14_dty_request_11g.hexdump')
_EXEC_RPA_FROM_THIN = wire_schema.compile_decoder(_O7_EXEC_RPA, _THIN)


def _exchange() -> list[tuple[str, bytes]]:
    path = os.path.join(
        os.path.dirname(__file__), 'captures', 'jdbc14_statements_11g.txt'
    )
    out = []
    with open(path) as f:
        for line in f:
            if line.startswith('#') or not line.strip():
                continue
            kind, _, data = line.strip().partition(' ')
            out.append((kind, bytes.fromhex(data)))
    return out


# --- What 11.2.0.2 gave for each statement ----------------------------------
_ROWID = (317588, 4, 908)


def _rowid(slot: int) -> str:
    return rowid_to_string(*_ROWID, slot)


_COLUMNS = [
    ColumnMeta(b'ID', TNS_TYPE_NUMBER, 22, 22, charset=0, csfrm=0, precision=9),
    ColumnMeta(b'NAME', TNS_TYPE_VARCHAR, 30, 30),
    ColumnMeta(b'CODE', TNS_TYPE_CHAR, 4, 4),
    ColumnMeta(
        b'AMOUNT', TNS_TYPE_NUMBER, 22, 22, charset=0, csfrm=0, precision=10, scale=2
    ),
    ColumnMeta(b'BORN', TNS_TYPE_DATE, 7, 7, charset=0, csfrm=0),
    ColumnMeta(b'SEEN', TNS_TYPE_TIMESTAMP, 11, 11, charset=0, csfrm=0, scale=6),
    ColumnMeta(b'BIN', TNS_TYPE_RAW, 8, 8, charset=0, csfrm=0),
]
_ID = [_COLUMNS[0]]
_COUNT = ColumnMeta(b'COUNT(*)', TNS_TYPE_NUMBER, 22, 22, charset=0, csfrm=0)


def _row(i: int) -> tuple:
    if i == 2:
        return (2, None, None, None, None, None, None)
    return (
        i,
        f'name {i}',
        f'c{i % 7}'.ljust(4),
        Decimal(i) * Decimal('1.25'),
        datetime.datetime(2026, 1, 1) + datetime.timedelta(days=i),
        datetime.datetime(2026, 1, 1, 10, 0, 0, 123456) + datetime.timedelta(minutes=i),
        bytes.fromhex('0a0b0c'),
    )


_RESULTS: dict[str, Result | BackendError] = {
    "ALTER SESSION SET NLS_LANGUAGE = 'AMERICAN'": Result(),
    "ALTER SESSION SET NLS_TERRITORY = 'AMERICA'": Result(),
    "SELECT VALUE FROM NLS_INSTANCE_PARAMETERS WHERE PARAMETER ='NLS_DATE_FORMAT'": Result(
        columns=[ColumnMeta(b'VALUE', TNS_TYPE_VARCHAR, 160, 160)], rows=[(None,)]
    ),
    'CREATE TABLE': Result(),
    'INSERT INTO pyoracle_q14': Result(rowcount=25, last_rowid=_rowid(24)),
    'UPDATE pyoracle_q14 SET name = NULL': Result(rowcount=1, last_rowid=_rowid(1)),
    'SELECT id, name, code': Result(
        columns=_COLUMNS, rows=[_row(i) for i in range(1, 26)]
    ),
    'SELECT id FROM pyoracle_q14 WHERE id < 0': Result(columns=_ID, rows=[]),
    "SELECT COUNT(*), SYSDATE - SYSDATE, 'x'": Result(
        columns=[
            _COUNT,
            ColumnMeta(b'SYSDATE-SYSDATE', TNS_TYPE_NUMBER, 22, 22, charset=0, csfrm=0),
            ColumnMeta(b"'X'", TNS_TYPE_CHAR, 1, 1),
        ],
        rows=[(25, 0, 'x')],
    ),
    'DELETE FROM pyoracle_q14': Result(rowcount=5, last_rowid=_rowid(24)),
    'SELECT COUNT(*) FROM pyoracle_q14': Result(columns=[_COUNT], rows=[(25,)]),
    'UPDATE pyoracle_q14 SET amount': Result(rowcount=3, last_rowid=_rowid(2)),
    'SELECT nosuchcol': BackendError('"NOSUCHCOL": invalid identifier', ora_code=904),
    'SELECT id FROM pyoracle_q14 WHERE id = 1': Result(columns=_ID, rows=[(1,)]),
    'DROP TABLE': Result(),
}


class _Backend:
    def __init__(self, results: dict[str, Result | BackendError] | None = None) -> None:
        self.results = _RESULTS if results is None else results
        self.ran: list[str] = []

    def authenticate(self, user: str) -> str | None:
        return _PASSWORD if user.upper() == 'PYO' else None

    def execute(self, sql: str, binds: Any = ()) -> Result:
        self.ran.append(sql)
        for start, result in self.results.items():
            if sql.startswith(start):
                if isinstance(result, BackendError):
                    raise result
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


class _Session:
    """ojdbc14 logged in to a Mirror at --allowed-logon-version 8 over a socket
    pair."""

    def __init__(self, backend: _Backend) -> None:
        self.backend = backend
        self.left, self.right = socket.socketpair()
        self.result: list[Any] = []

        def serve() -> None:
            try:
                self.result.append(
                    serve_session(
                        PacketStream(self.right, sdu=8192),
                        backend,  # type: ignore[arg-type]
                        allowed_logon_version=8,
                    )
                )
            except BaseException as exc:  # checked by the tests
                self.result.append(exc)

        self.thread = threading.Thread(target=serve)
        self.thread.start()
        self.left.sendall(_CONNECT)
        self.client = PacketStream(self.left, sdu=8192)
        _read(self.client)
        self.client.write_packet(TNS_DATA, _PRO)
        _read(self.client)
        self.client.write_packet(TNS_DATA, _DTY_REQUEST)
        _read(self.client)
        key = self.call(_SESSKEY_CALL)[3:19]
        self.call(_password_call(key, _PASSWORD))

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
        self.client.write_packet(TNS_DATA, bytes.fromhex('030900'))
        self.thread.join(10)
        self.left.close()
        self.right.close()
        return self.result[0]


def _status(data: bytes) -> dict[str, Any]:
    head, rest = _O7_STATUS_HEAD_FROM_THIN(data)
    tail, rest = _O7_STATUS_SHORT_TAIL_FROM_THIN(rest, head)
    assert not rest
    return {**head, **tail}


# The two fields of an execute's status the Mirror leaves 0, which ojdbc14 does
# not act on: the offset of the statement's first object name, and the cursor
# options 11.2.0.2 sets after an error.
_NOT_KEPT = ('position', 'cursor_options')


def _kept(status: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in status.items() if k not in _NOT_KEPT}


def _same_execute_reply(got: bytes, want: bytes) -> None:
    # An execute's reply: the RPA, its SCN the Mirror's own, then the status.
    (got_rpa, got_rest) = _EXEC_RPA_FROM_THIN(got)
    (want_rpa, want_rest) = _EXEC_RPA_FROM_THIN(want)
    assert got_rpa['count'] == want_rpa['count'] == 2
    assert got_rpa['values'][1] == want_rpa['values'][1]
    assert _kept(_status(got_rest)) == _kept(_status(want_rest))


def test_ojdbc14s_statements_are_answered_as_11_2_answers_them() -> None:
    session = _Session(_Backend())
    exchange = _exchange()
    try:
        # 11.2.0.2 gave ojdbc14's first open cursor 2, and then the lowest free
        # id, as the Mirror does: a cursor of the test's own takes 1 until that
        # first open is answered, and the ids are 11.2.0.2's from then on.
        assert session.call(bytes.fromhex('0302000100')) == bytes.fromhex('08010109')
        first_open = True
        i = 0
        checked = 0
        while i < len(exchange):
            kind, call = exchange[i]
            assert kind == 'call', f'line {i}: {kind}'
            if call == bytes.fromhex('030900'):
                break
            if exchange[i + 1][0] == 'break-reset':
                # An error, after the break and the reset: its code and words.
                error = _status(session.refused(call))
                theirs = _status(exchange[i + 3][1])
                assert (error['code'], error['message']) == (
                    theirs['code'],
                    theirs['message'],
                )
                i += 4
                checked += 1
                continue
            got, want = session.call(call), exchange[i + 1][1]
            is_execute = call[:2] == b'\x03\x47' and decode_o7_all7(call)['sql']
            if is_execute and want[:1] == b'\x08':
                _same_execute_reply(got, want)
            else:
                assert got == want, (
                    f'call {call[:12].hex()}\n got {got.hex()}\nwant {want.hex()}'
                )
            if first_open and call[:2] == b'\x03\x02':
                first_open = False
                session.call(bytes.fromhex('0308000101'))
            checked += 1
            i += 2
    finally:
        user = session.close()
    assert user == 'pyo'
    # Every call between the login and the logoff, the error's exchange as one.
    assert checked == 45
    assert session.backend.ran.count('rollback') == 1
    assert session.backend.ran.count('commit') >= 1


def _ascii_all7(
    options: int, cursor: int, sql: str = '', rows: int = 1, binds: int = 0
) -> bytes:
    # A TTI_ALL7 call as seerdb's client writes one to 9.2, ojdbc14's layout.
    from seerdb.common.tns import _o7_all7

    return _o7_all7(0, options, cursor, sql or None, Binds=binds, Rows=rows)


def test_autocommit_commits_each_dml() -> None:
    backend = _Backend({'UPDATE t': Result(rowcount=2)})
    session = _Session(backend)
    try:
        session.call(bytes.fromhex('030c00'))
        session.call(bytes.fromhex('0302000100'))
        session.call(_ascii_all7(0x8021, 1, 'UPDATE t SET x = 1'))
        session.call(bytes.fromhex('030d00'))
        session.call(_ascii_all7(0x8021, 1, 'UPDATE t SET x = 2'))
    finally:
        session.close()
    assert backend.ran == ['UPDATE t SET x = 1', 'commit', 'UPDATE t SET x = 2']


def test_a_row_count_comes_back() -> None:
    session = _Session(_Backend({'UPDATE t': Result(rowcount=7)}))
    try:
        session.call(bytes.fromhex('0302000100'))
        reply = session.call(_ascii_all7(0x8021, 1, 'UPDATE t SET x = 1'))
    finally:
        session.close()
    status = _status(_EXEC_RPA_FROM_THIN(reply)[1])
    assert (status['rows'], status['sql_type'], status['code']) == (7, 6, 0)


def test_a_query_of_exactly_one_batch_ends_with_an_empty_fetch() -> None:
    rows = [(i,) for i in range(10)]
    session = _Session(_Backend({'SELECT': Result(columns=_ID, rows=rows)}))
    try:
        session.call(bytes.fromhex('0302000100'))
        session.call(_ascii_all7(0x8021, 1, 'SELECT id FROM t'))
        first = session.call(_ascii_all7(0x8050, 1, rows=10))
        second = session.call(_ascii_all7(0x8050, 1, rows=10))
    finally:
        session.close()
    assert first.count(b'\x07\x02') == 9  # rows 1 to 9; row 0 is `07 01 80`
    assert _status(first[first.rindex(b'\x08\x01\x02\x00\x00') + 5 :])['rows'] == 10
    assert _status(second)['code'] == 1403 and _status(second)['rows'] == 10


@pytest.mark.parametrize(
    ('options', 'sql', 'what'),
    [
        (0x8029, 'INSERT INTO t VALUES (:1)', 'bind variables'),
        (0x0021, 'BEGIN NULL; END;', 'PL/SQL blocks'),
    ],
)
def test_what_is_not_served_yet_is_refused_and_the_session_goes_on(
    options: int, sql: str, what: str
) -> None:
    session = _Session(_Backend({'SELECT 1': Result(columns=_ID, rows=[(1,)])}))
    try:
        session.call(bytes.fromhex('0302000100'))
        # One bind's descriptor and value would follow; the Mirror reads none.
        call = _ascii_all7(options, 1, sql, binds=1 if options & 0x08 else 0)
        status = _status(session.refused(call))
        assert status['code'] == ORA_UNSUPPORTED_NETWORK_DATATYPE
        assert what in bytes(status['message']).decode()
        reply = session.call(_ascii_all7(0x8021, 1, 'SELECT 1 FROM dual'))
    finally:
        session.close()
    assert _status(_EXEC_RPA_FROM_THIN(reply)[1])['code'] == 0


def test_a_column_type_not_served_yet_is_refused() -> None:
    blob = ColumnMeta(b'B', TNS_TYPE_BLOB, 0, 0, charset=0, csfrm=0)
    session = _Session(_Backend({'SELECT b': Result(columns=[blob], rows=[(b'x',)])}))
    try:
        session.call(bytes.fromhex('0302000100'))
        status = _status(session.refused(_ascii_all7(0x8021, 1, 'SELECT b FROM t')))
    finally:
        session.close()
    assert status['code'] == ORA_UNSUPPORTED_NETWORK_DATATYPE
    assert f'column type {TNS_TYPE_BLOB}' in bytes(status['message']).decode()


def test_a_cursor_never_opened_is_an_invalid_cursor() -> None:
    session = _Session(_Backend({}))
    try:
        status = _status(session.refused(_ascii_all7(0x8021, 5, 'SELECT 1 FROM dual')))
    finally:
        session.close()
    assert status['code'] == ORA_INVALID_CURSOR


def test_a_freed_cursor_is_opened_again() -> None:
    session = _Session(_Backend({}))
    try:
        assert session.call(bytes.fromhex('0302000100')) == bytes.fromhex('08010109')
        assert session.call(bytes.fromhex('0302000100')) == bytes.fromhex('08010209')
        session.call(bytes.fromhex('0308000101'))
        assert session.call(bytes.fromhex('0302000100')) == bytes.fromhex('08010109')
    finally:
        session.close()


def test_a_statement_longer_than_a_packet_is_read_whole() -> None:
    sql = 'SELECT 1 FROM dual WHERE ' + ' AND '.join(['1 = 1'] * 3000)
    backend = _Backend({'SELECT 1': Result(columns=_ID, rows=[(1,)])})
    session = _Session(backend)
    try:
        session.call(bytes.fromhex('0302000100'))
        reply = session.call(_ascii_all7(0x8021, 1, sql))
    finally:
        session.close()
    assert len(sql) > 8192
    assert backend.ran == [sql]
    assert _status(_EXEC_RPA_FROM_THIN(reply)[1])['code'] == 0


def test_the_status_encoder_takes_only_status_fields() -> None:
    with pytest.raises(ValueError, match='not a status field'):
        encode_fv2_status(row_count=1)
