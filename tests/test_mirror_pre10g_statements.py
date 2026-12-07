# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""JDBC thin 9.2's statements, served at --allowed-logon-version 8 (#2770).

ojdbc14 runs every statement through TTI_ALL7 on a cursor TTI_OOPEN gave it: a
parse and execute, its binds' descriptors and values with it, and for a query
the describe (TTI_DNY) and fetches of the rows each asks for. The tests replay
ojdbc14's own calls to 11.2.0.2 against the Mirror, with a backend that gives
11.2.0.2's results, and compare each reply with 11.2.0.2's:

- jdbc14_statements_11g.txt (2026-11-29): statements without binds;
- jdbc14_binds_11g.txt (2026-11-30): statements with binds, array DML, a
  query run again with new binds, and errors of both;
- jdbc14_errors_11g.txt (2026-11-30): what an error leaves in the statuses
  after it, on every cursor;
- jdbc14_blocks_11g.txt (2026-11-30): PL/SQL blocks;
- jdbc14_lobs_11g.txt (2026-11-30): CLOB, NCLOB and BLOB columns read, and
  binds into them. The Mirror's locators stand for 11.2.0.2's.
"""

from __future__ import annotations

import datetime
import os
import re
import socket
import threading
from collections.abc import Callable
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
    _o7_oac,
    decode_marker_type,
    encode_fv2_status,
    encode_marker_body,
    encode_o7_cell,
)
from seerdb.common.tns_consts import (
    ORA_INVALID_CURSOR,
    ORA_UNSUPPORTED_NETWORK_DATATYPE,
    TNS_DATA,
    TNS_MARKER,
    TNS_MARKER_TYPE_BREAK,
    TNS_MARKER_TYPE_RESET,
    TNS_TYPE_BFILE,
    TNS_TYPE_BLOB,
    TNS_TYPE_CHAR,
    TNS_TYPE_CLOB,
    TNS_TYPE_DATE,
    TNS_TYPE_LONG,
    TNS_TYPE_LONGRAW,
    TNS_TYPE_NUMBER,
    TNS_TYPE_RAW,
    TNS_TYPE_RID,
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


# A backend's answer to a statement: a result, an error, or what gives one
# from the statement's binds.
_Answer = Result | BackendError | Callable[[list], Result | BackendError]


class _Backend:
    def __init__(self, results: dict[str, _Answer] | None = None) -> None:
        self.results = _RESULTS if results is None else results
        self.ran: list[str] = []
        # Each statement run and the binds it came with.
        self.bound: list[tuple[str, list]] = []

    def authenticate(self, user: str) -> str | None:
        return _PASSWORD if user.upper() == 'PYO' else None

    def execute(self, sql: str, binds: Any = ()) -> Result:
        self.ran.append(sql)
        self.bound.append((sql, list(binds)))
        for start, answer in self.results.items():
            if sql.startswith(start):
                result = answer(list(binds)) if callable(answer) else answer
                if isinstance(result, BackendError):
                    raise result
                return result
        raise AssertionError(f'no result for {sql!r}')

    def commit(self) -> None:
        self.ran.append('commit')

    def rollback(self) -> None:
        self.ran.append('rollback')


def _error(code: int, message: str, offset: int) -> BackendError:
    return BackendError(message, ora_code=code, error_offset=offset)


def _number(name: bytes, precision: int = 0, scale: int = 0) -> ColumnMeta:
    return ColumnMeta(
        name,
        TNS_TYPE_NUMBER,
        22,
        22,
        charset=0,
        csfrm=0,
        precision=precision,
        scale=scale,
    )


# --- What 11.2.0.2 gave for each statement without binds ---------------------
_ROWID = (317588, 4, 908)


def _rowid(slot: int, rowid: tuple[int, int, int] = _ROWID) -> str:
    return rowid_to_string(*rowid, slot)


_COLUMNS = [
    _number(b'ID', 9),
    ColumnMeta(b'NAME', TNS_TYPE_VARCHAR, 30, 30),
    ColumnMeta(b'CODE', TNS_TYPE_CHAR, 4, 4),
    _number(b'AMOUNT', 10, 2),
    ColumnMeta(b'BORN', TNS_TYPE_DATE, 7, 7, charset=0, csfrm=0),
    ColumnMeta(b'SEEN', TNS_TYPE_TIMESTAMP, 11, 11, charset=0, csfrm=0, scale=6),
    ColumnMeta(b'BIN', TNS_TYPE_RAW, 8, 8, charset=0, csfrm=0),
]
_ID = [_COLUMNS[0]]
_COUNT = _number(b'COUNT(*)')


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


_NLS_RESULTS: dict[str, _Answer] = {
    "ALTER SESSION SET NLS_LANGUAGE = 'AMERICAN'": Result(),
    "ALTER SESSION SET NLS_TERRITORY = 'AMERICA'": Result(),
    "SELECT VALUE FROM NLS_INSTANCE_PARAMETERS WHERE PARAMETER ='NLS_DATE_FORMAT'": Result(
        columns=[ColumnMeta(b'VALUE', TNS_TYPE_VARCHAR, 160, 160)], rows=[(None,)]
    ),
}
_RESULTS: dict[str, _Answer] = {
    **_NLS_RESULTS,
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
            _number(b'SYSDATE-SYSDATE'),
            ColumnMeta(b"'X'", TNS_TYPE_CHAR, 1, 1),
        ],
        rows=[(25, 0, 'x')],
    ),
    'DELETE FROM pyoracle_q14': Result(rowcount=5, last_rowid=_rowid(24)),
    'SELECT COUNT(*) FROM pyoracle_q14': Result(columns=[_COUNT], rows=[(25,)]),
    'UPDATE pyoracle_q14 SET amount': Result(rowcount=3, last_rowid=_rowid(2)),
    'SELECT nosuchcol': _error(904, '"NOSUCHCOL": invalid identifier', 7),
    'SELECT id FROM pyoracle_q14 WHERE id = 1': Result(columns=_ID, rows=[(1,)]),
    'DROP TABLE': Result(),
}

# --- ... and for each statement with binds ----------------------------------
_B14_ROWID = (319567, 4, 924)
_B14_COLUMNS = [*_COLUMNS, _number(b'RATIO', 0, -127)]


def _b14_row(i: int) -> tuple:
    # A row of pyoracle_b14 as B14.java inserted it.
    if i == 2:
        return (2, None, None, None, None, None, None, None)
    if i == 3:
        return (
            3,
            'third',
            'wxyz',
            Decimal('-99999999.99'),
            datetime.datetime(1999, 12, 31),
            datetime.datetime(2000, 1, 1),
            bytes.fromhex('ff007f8001020304'),
            Decimal('12345678.875'),
        )
    return (
        i,
        f'batch {i}',
        f'b{i}'.ljust(4),
        i * 100,
        datetime.datetime(2026, 1, i),
        datetime.datetime(2026, 1, i, 1, 2, 3, 500000),
        bytes([i]),
        i,
    )


def _b14_insert(binds: list) -> Result:
    # Rows 1 to 3, then the batch's 10 to 12, in slots 0 to 5.
    slot = {1: 0, 2: 1, 3: 2, 10: 3, 11: 4, 12: 5}[int(binds[0])]
    return Result(rowcount=1, last_rowid=_rowid(slot, _B14_ROWID))


def _b14_query(binds: list) -> Result:
    ids = [2, 3, 10, 11, 12] if binds == [2, '%t%'] else [11, 12]
    return Result(columns=_B14_COLUMNS, rows=[_b14_row(i) for i in ids])


def _b14_short_insert(binds: list) -> Result | BackendError:
    # The INSERT of an id and a name: a name too long, then a good one.
    if binds[0] == 20:
        return _error(
            12899,
            'value too large for column "PYO"."PYORACLE_B14"."NAME" '
            '(actual: 42, maximum: 30)',
            49,
        )
    return Result(rowcount=1, last_rowid=_rowid(0, _B14_ROWID))


def _b14_batch(binds: list) -> Result | BackendError:
    # The batch of three whose second row's amount is too large.
    if binds[0] == 31:
        return _error(
            1438, 'value larger than specified precision allowed for this column', 51
        )
    return Result(rowcount=1, last_rowid=_rowid(1, _B14_ROWID))


_ECHO = ColumnMeta(b':1', TNS_TYPE_VARCHAR, 4000, 4000)
_B14_RESULTS: dict[str, _Answer] = {
    **_NLS_RESULTS,
    'CREATE TABLE': Result(),
    'INSERT INTO pyoracle_b14 (id, name, code': _b14_insert,
    'SELECT id, name, code': _b14_query,
    # Each literal's length in characters, as the PostgreSQL backend gives
    # it: 11.2.0.2 describes its bytes, 5 and 6.
    "SELECT 'café' FROM dual": Result(
        columns=[ColumnMeta("'CAFÉ'".encode(), TNS_TYPE_CHAR, 4, 4)],
        rows=[('café',)],
    ),
    "SELECT 'naïve', :1 FROM dual": Result(
        columns=[
            ColumnMeta("'NAÏVE'".encode(), TNS_TYPE_CHAR, 5, 5),
            ColumnMeta(b':1', TNS_TYPE_VARCHAR, 4000, 4000),
        ],
        rows=[('naïve', 'ü')],
    ),
    'SELECT :1, :2 + 1, :3 FROM dual': Result(
        columns=[
            _ECHO,
            _number(b':2+1'),
            ColumnMeta(b':3', TNS_TYPE_VARCHAR, 4000, 4000),
        ],
        rows=[('echo', 42, None)],
    ),
    'UPDATE pyoracle_b14': Result(rowcount=3, last_rowid=_rowid(5, _B14_ROWID)),
    'DELETE FROM pyoracle_b14': Result(rowcount=0),
    'INSERT INTO pyoracle_b14 (id, name)': _b14_short_insert,
    'INSERT INTO pyoracle_b14 (id, amount)': _b14_batch,
    'SELECT id FROM pyoracle_b14': Result(columns=_ID, rows=[(21,), (30,)]),
    'DROP TABLE': Result(),
}


# --- ... and for each statement of the errors' capture ----------------------
class _ErrorsBackend(_Backend):
    # SELECT n FROM dual answers n, for any n, described as 11.2.0.2 describes
    # a literal: a NUMBER of length 2.
    def execute(self, sql: str, binds: Any = ()) -> Result:
        literal = re.fullmatch(r'SELECT (\d+) FROM dual', sql)
        if literal is None:
            return super().execute(sql, binds)
        self.ran.append(sql)
        column = ColumnMeta(
            literal[1].encode(), TNS_TYPE_NUMBER, 2, 2, charset=0, csfrm=0, scale=-127
        )
        return Result(columns=[column], rows=[(int(literal[1]),)])


_ERR14_RESULTS: dict[str, _Answer] = {
    **_NLS_RESULTS,
    'CREATE TABLE': Result(),
    'SELECT nosuchcol': _error(904, '"NOSUCHCOL": invalid identifier', 7),
    'INSERT INTO pyoracle_err14 VALUES (10)': _error(
        1438, 'value larger than specified precision allowed for this column', 35
    ),
    'INSERT INTO pyoracle_err14 VALUES (1)': Result(
        rowcount=1, last_rowid=_rowid(0, (318617, 4, 924))
    ),
    'INSERT INTO pyoracle_err14 VALUES (:1)': _error(
        1438, 'value larger than specified precision allowed for this column', 36
    ),
    'DROP TABLE': Result(),
}


# --- ... and for each of the blocks -----------------------------------------
def _given(binds: list) -> list:
    # A block's binds as the backend gets them: each a BindVar, its value the
    # client's, None for an OUT.
    return [b.value for b in binds]


def _in_out(binds: list) -> Result:
    number, text = _given(binds)
    return Result(out_binds=[number * 2, text + '!'])


_NOSUCHPROC = BackendError(
    "line 1, column 7:\nPLS-00201: identifier 'NOSUCHPROC' must be declared\n"
    'ORA-06550: line 1, column 7:\nPL/SQL: Statement ignored',
    ora_code=6550,
    error_offset=6,
)
_P14_RESULTS: dict[str, _Answer] = {
    **_NLS_RESULTS,
    'CREATE TABLE': Result(),
    'BEGIN NULL; END;': Result(),
    'BEGIN INSERT INTO pyoracle_p14': lambda binds: Result(out_binds=_given(binds)),
    'BEGIN :1 := 42;': Result(
        out_binds=[
            42,
            'text café',
            datetime.datetime(2026, 11, 30),
            datetime.datetime(2026, 11, 30, 10, 11, 12, 500000),
            b'\x01\x02\xff',
            None,
            Decimal('12.5'),
        ]
    ),
    'BEGIN :1 := :1 * 2;': _in_out,
    'BEGIN :1 := UPPER(:2); END;': lambda binds: Result(
        out_binds=['LOWER', _given(binds)[1]]
    ),
    'BEGIN UPDATE pyoracle_p14': lambda binds: Result(out_binds=[0, 2]),
    'BEGIN RAISE_APPLICATION_ERROR': BackendError(
        'boom here\nORA-06512: at line 1', ora_code=20001
    ),
    'BEGIN :1 := 7;': Result(out_binds=[7]),
    'BEGIN :1 := 8;': Result(out_binds=[8]),
    'BEGIN :1 := 1 / 0;': BackendError(
        'divisor is equal to zero\nORA-06512: at line 1', ora_code=1476
    ),
    'BEGIN :1 := 9;': Result(out_binds=[9]),
    'DROP TABLE': Result(),
}


# --- ... and for each of the LOBs' ------------------------------------------
_L14_ROWID = (321610, 4, 1133)
_CLOB = ColumnMeta(b'C', TNS_TYPE_CLOB, 4000, 0)
_NCLOB = ColumnMeta(b'N', TNS_TYPE_CLOB, 4000, 0, charset=2000, csfrm=2)
_BLOB = ColumnMeta(b'B', TNS_TYPE_BLOB, 4000, 0, charset=0, csfrm=0)
_L14_LONG = (
    'x' + 'y' * 2999 + 'z' + 'w' * 2999,
    'n' + 'm' * 2999,
    bytes.fromhex('0a0b') * 1000,
)
_L14_RESULTS: dict[str, _Answer] = {
    **_NLS_RESULTS,
    'CREATE TABLE': Result(),
    **{
        f'INSERT INTO pyoracle_l14 VALUES ({i}': Result(
            rowcount=1, last_rowid=_rowid(i - 1, _L14_ROWID)
        )
        for i in range(1, 5)
    },
    'SELECT id, c, n, b': Result(
        columns=[_number(b'ID', 9), _CLOB, _NCLOB, _BLOB],
        rows=[
            (1, 'small café', 'nsmall', b'\x01\x02\xff'),
            (2, '', '', b''),
            (3, None, None, None),
            (4, *_L14_LONG),
        ],
    ),
    'SELECT c, b': Result(
        columns=[_CLOB, _BLOB], rows=[('small café', b'\x01\x02\xff')]
    ),
    'INSERT INTO pyoracle_l14 (id, c, b)': lambda binds: Result(
        rowcount=1, last_rowid=_rowid(binds[0] - 1, _L14_ROWID)
    ),
    'SELECT id, DBMS_LOB.GETLENGTH(c)': Result(
        columns=[
            _number(b'ID', 9),
            _number(b'DBMS_LOB.GETLENGTH(C)'),
            _number(b'DBMS_LOB.GETLENGTH(B)'),
        ],
        rows=[(5, 10, 3), (6, None, None)],
    ),
    'DROP TABLE': Result(),
}


# --- ... and for each of the LONG, LONG RAW and ROWID values' (#2983) --------
_RL14L_ROWID = (386473, 4, 926)
_RL14R_ROWID = (386474, 4, 934)
_RL14_ID = ColumnMeta(b'ID', TNS_TYPE_NUMBER, 22, 0, precision=0, scale=-127)
_RL14_AFTER = ColumnMeta(b'AFTER', TNS_TYPE_VARCHAR, 10, 0)
_RL14_LONG = 'x' + 'y' * 5998 + 'z'
_RL14_LONG_RAW = bytes(i % 256 for i in range(5000))


def _rl14_insert(table: tuple[int, int, int]) -> Callable[[list], Result]:
    return lambda binds: Result(rowcount=1, last_rowid=_rowid(binds[0] - 1, table))


_RL14_RESULTS: dict[str, _Answer] = {
    **_NLS_RESULTS,
    'drop table': Result(),
    'create table': Result(),
    'insert into pyoracle_rl14l': _rl14_insert(_RL14L_ROWID),
    'insert into pyoracle_rl14r': _rl14_insert(_RL14R_ROWID),
    'select id, l, after': Result(
        columns=[_RL14_ID, ColumnMeta(b'L', TNS_TYPE_LONG, 0, 0), _RL14_AFTER],
        rows=[(1, 'short', 'after'), (2, None, 'after'), (3, _RL14_LONG, 'after')],
    ),
    'select id, r, after': Result(
        columns=[
            _RL14_ID,
            ColumnMeta(b'R', TNS_TYPE_LONGRAW, 0, 0, charset=0, csfrm=0),
            _RL14_AFTER,
        ],
        rows=[
            (1, b'\x01\x02\xff', 'after'),
            (2, None, 'after'),
            (3, _RL14_LONG_RAW, 'after'),
        ],
    ),
    'select rowid, id, after': Result(
        columns=[
            ColumnMeta(b'ROWID', TNS_TYPE_RID, 0, 0, charset=0, csfrm=0, null_ok=0),
            _RL14_ID,
            _RL14_AFTER,
        ],
        rows=[(_rowid(i, _RL14L_ROWID), i + 1, 'after') for i in range(3)],
    ),
    'select rowid from': Result(
        columns=[
            ColumnMeta(b'ROWID', TNS_TYPE_RID, 0, 0, charset=0, csfrm=0, null_ok=0)
        ],
        rows=[(_rowid(2, _RL14L_ROWID),)],
    ),
    'select id, after': Result(columns=[_RL14_ID, _RL14_AFTER], rows=[(3, 'after')]),
}


class _BlocksBackend(_Backend):
    # One that parses a statement without running it, as the passthrough
    # does: a block that doesn't compile fails at its call.
    def parse(self, sql: str) -> None:
        if 'nosuchproc' in sql:
            raise _NOSUCHPROC


# What a packet of the session's SDU carries when a reply runs on past it:
# 8192 bytes less the header and the data flags.
_FULL_PACKET = 8192 - 10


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
        # The reply, read on into the packets after while each is full: a
        # LOB's content spans several.
        self.client.write_packet(TNS_DATA, body)
        kind, piece = _read(self.client)
        reply = piece
        while kind == TNS_DATA and len(piece) == _FULL_PACKET:
            kind, piece = _read(self.client)
            reply += piece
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


def _status_at(data: bytes, offset: int) -> dict[str, Any] | None:
    # The status at `offset` if it runs to the end of `data`.
    try:
        return _status(data[offset:])
    except (AssertionError, IndexError, ValueError):
        return None


# What a status of the Mirror's differs from 11.2.0.2's in, which ojdbc14
# doesn't act on: a statement's first object name's offset, which it leaves 0;
# and two fields 11.2.0.2 set after an ORA-12899 and kept, which it leaves 0
# too (one capture). An error's offset is kept: it is the backend's. Of an
# error's, the warnings 11.2.0.2 set for RAISE_APPLICATION_ERROR's (0x41) and
# not for ORA-01476's, left 0.
_NOT_KEPT = ('position', 'array_error', 'array_error_2')
_ERROR_NOT_KEPT = ('array_error', 'array_error_2', 'warnings')


def _kept(status: dict[str, Any], skip: tuple[str, ...] = _NOT_KEPT) -> dict[str, Any]:
    return {k: v for k, v in status.items() if k not in skip}


def _tail_at(data: bytes, offset: int) -> tuple[int | None, dict[str, Any]] | None:
    # What runs from `offset` to the end of `data`: a status, or an execute's
    # RPA and a status -- the RPA's second value, then the status -- or None.
    status = _status_at(data, offset)
    if status is not None:
        return (None, status)
    try:
        (rpa, rest) = _EXEC_RPA_FROM_THIN(data[offset:])
    except (IndexError, ValueError):
        return None
    status = _status_at(rest, 0)
    if status is None or rpa['count'] != 2:
        return None
    return (rpa['values'][1]['value'], status)


def _same_reply(got: bytes, want: bytes) -> None:
    # Byte for byte, or the same bytes up to an execute's RPA, whose SCN is
    # the Mirror's own, and a status that differs only in what _NOT_KEPT
    # names.
    if got == want:
        return
    common = next(
        (i for i, (g, w) in enumerate(zip(got, want)) if g != w),
        min(len(got), len(want)),
    )
    for offset in range(common, -1, -1):
        mine, theirs = _tail_at(got, offset), _tail_at(want, offset)
        if mine is not None and theirs is not None:
            assert mine[0] == theirs[0], f'the RPA at {offset}'
            assert _kept(mine[1]) == _kept(theirs[1]), f'the status at {offset}'
            return
    raise AssertionError(f'\n got {got.hex()}\nwant {want.hex()}')


_OPEN = bytes.fromhex('0302000100')


def _free(cursor: int) -> bytes:
    return bytes([0x03, 0x08, 0x00, 0x01, cursor])


# A LOB locator in a row or a LOB call's reply, 11.2.0.2's or the Mirror's: a
# ub2 length of 84, the version and the kind's flags, then the rest.
_LOCATOR = re.compile(rb'\x00\x54\x00\x01[\x01\x02\x04][\x0c\x4c].{80}', re.DOTALL)


def _replay(session: _Session, exchange: list[tuple[str, bytes]]) -> int:
    """Send each of ojdbc14's calls and compare the Mirror's reply with
    11.2.0.2's; the number of calls checked."""
    # The Mirror opens the lowest free cursor id, and 11.2.0.2 not always: its
    # first is 2, and after a free it has gone on to a new one (captured).
    # ojdbc14 uses the id it is given. So ahead of each open, cursors of the
    # test's own take the free ids below 11.2.0.2's, and are freed after it.
    in_use: set[int] = set()
    # A LOB's locator is the Mirror's own: each of 11.2.0.2's is the Mirror's
    # in the same place of a reply, and a call naming it names the Mirror's.
    locators: dict[bytes, bytes] = {}
    i = 0
    checked = 0
    while i < len(exchange):
        kind, call = exchange[i]
        assert kind == 'call', f'line {i}: {kind}'
        for theirs_at, mine_at in locators.items():
            call = call.replace(theirs_at, mine_at)
        if call == bytes.fromhex('030900'):
            break
        if call == _OPEN:
            opened = exchange[i + 1][1][2]
            below = [c for c in range(1, opened) if c not in in_use]
            for cursor in below:
                assert session.call(_OPEN) == bytes([8, 1, cursor, 9])
            assert session.call(_OPEN) == exchange[i + 1][1]
            for cursor in below:
                session.call(_free(cursor))
            in_use.add(opened)
            checked += 1
            i += 2
            continue
        if call[:2] == b'\x03\x08':
            in_use.discard(call[4])
        if exchange[i + 1][0] == 'break-reset':
            # An error, after the break and the reset.
            error = _status(session.refused(call))
            theirs = _status(exchange[i + 3][1])
            assert _kept(error, _ERROR_NOT_KEPT) == _kept(theirs, _ERROR_NOT_KEPT), (
                f'call {call[:12].hex()}'
            )
            i += 4
            checked += 1
            continue
        want = exchange[i + 1][1]
        got = session.call(call)
        given: list[bytes] = _LOCATOR.findall(want)
        minted: list[bytes] = _LOCATOR.findall(got)
        assert len(minted) == len(given), f'call {call[:12].hex()}: locators'
        for theirs_at, mine_at in zip(given, minted):
            locators[theirs_at] = mine_at
            got = got.replace(mine_at, theirs_at)
        _same_reply(got, want)
        checked += 1
        i += 2
    return checked


def test_ojdbc14s_statements_are_answered_as_11_2_answers_them() -> None:
    session = _Session(_Backend())
    try:
        checked = _replay(session, _exchange('jdbc14_statements_11g.txt'))
    finally:
        user = session.close()
    assert user == 'pyo'
    # Every call between the login and the logoff, the error's exchange as one.
    assert checked == 45
    assert session.backend.ran.count('rollback') == 1
    assert session.backend.ran.count('commit') >= 1


def test_ojdbc14s_binds_are_answered_as_11_2_answers_them() -> None:
    backend = _Backend(_B14_RESULTS)
    session = _Session(backend)
    try:
        checked = _replay(session, _exchange('jdbc14_binds_11g.txt'))
    finally:
        user = session.close()
    assert user == 'pyo'
    assert checked == 65
    bound = [binds for _sql, binds in backend.bound if binds]
    # Each type as B14.java set it, a NULL as None.
    assert bound[0] == [
        1,
        'first café',
        'ab',
        Decimal('12.34'),
        datetime.datetime(2026, 11, 29),
        datetime.datetime(2026, 11, 29, 10, 11, 12, 345678),
        b'\x01\x02\x03',
        Decimal('-0.5'),
    ]
    assert bound[1] == [2] + [None] * 7
    # The batch's three rows, each a statement of its own.
    assert [row[0] for row in bound[3:6]] == [10, 11, 12]
    # The query, then again with new binds on its cursor.
    assert bound[6:8] == [[2, '%t%'], [11, 'batch%']]
    assert bound[8] == ['echo', 41, None]
    # A bind beside non-ASCII SQL text, whose length counts its bytes.
    assert bound[9] == ['ü']
    assert "SELECT 'naïve', :1 FROM dual" in backend.ran
    # The failing batch stopped at its second row.
    assert [row[0] for row in bound[-2:]] == [30, 31]


def test_an_errors_state_is_carried_as_11_2_carries_it() -> None:
    session = _Session(_ErrorsBackend(_ERR14_RESULTS))
    try:
        checked = _replay(session, _exchange('jdbc14_errors_11g.txt'))
    finally:
        user = session.close()
    assert user == 'pyo'
    assert checked == 66


def test_ojdbc14s_blocks_are_answered_as_11_2_answers_them() -> None:
    backend = _BlocksBackend(_P14_RESULTS)
    session = _Session(backend)
    try:
        checked = _replay(session, _exchange('jdbc14_blocks_11g.txt'))
    finally:
        user = session.close()
    assert user == 'pyo'
    assert checked == 59
    blocks = {sql: _given(binds) for sql, binds in backend.bound if binds}
    # The IN values as P14.java set them, an OUT bind's as None, every bind a
    # BindVar of the type and size the client declared.
    assert blocks['BEGIN INSERT INTO pyoracle_p14 VALUES (:1, :2); END;'] == [2, None]
    assert blocks["BEGIN :1 := :1 * 2; :2 := :2 || '!'; END;"] == [5, 'again']
    assert blocks['BEGIN :1 := UPPER(:2); END;'] == [None, 'lower']
    bound = dict(backend.bound)['BEGIN :1 := UPPER(:2); END;']
    assert [(b.tns_type, b.max_size) for b in bound] == [
        (TNS_TYPE_VARCHAR, 32767),
        (TNS_TYPE_VARCHAR, 32767),
    ]
    # The block that doesn't compile never ran: its parse refused it.
    assert not any('nosuchproc' in sql for sql in backend.ran)


def test_ojdbc14s_lobs_are_answered_as_11_2_answers_them() -> None:
    backend = _Backend(_L14_RESULTS)
    session = _Session(backend)
    try:
        checked = _replay(session, _exchange('jdbc14_lobs_11g.txt'))
    finally:
        user = session.close()
    assert user == 'pyo'
    assert checked == 58
    # A String and bytes bound into LOB columns, then NULL LOBs.
    bound = [
        binds for sql, binds in backend.bound if sql.startswith('INSERT') and binds
    ]
    assert bound == [[5, 'bound text', b'\t\x08\x07'], [6, None, None]]


def test_ojdbc14s_longs_and_rowids_are_answered_as_11_2_answers_them() -> None:
    # A LONG or LONG RAW bound as a stream, its value after the others, and
    # LONG, LONG RAW and ROWID columns read; a value past 252 bytes in chunks
    # of 255 (#2983).
    backend = _Backend(_RL14_RESULTS)
    session = _Session(backend)
    try:
        checked = _replay(session, _exchange('jdbc14_longs_11g.txt'))
    finally:
        user = session.close()
    assert user == 'pyo'
    assert checked == 56
    bound = [
        binds for sql, binds in backend.bound if sql.startswith('insert') and binds
    ]
    assert bound == [
        [1, 'short'],
        [2, None],
        [3, _RL14_LONG],
        [1, b'\x01\x02\xff'],
        [2, None],
        [3, _RL14_LONG_RAW],
    ]
    # The ROWID read back, bound as its text.
    assert backend.bound[-3][1] == [_rowid(2, _RL14L_ROWID)]


def test_a_lob_bind_with_a_value_is_refused() -> None:
    # A CLOB bound with a locator, which isn't read yet.
    session = _Session(_Backend({'SELECT 1': Result(columns=_ID, rows=[(1,)])}))
    try:
        session.call(bytes.fromhex('0302000100'))
        call = _ascii_all7(0x8029, 1, 'INSERT INTO t VALUES (:1)', binds=1)
        oac = _o7_oac(TNS_TYPE_CLOB, 3876, 1, 873)
        locator = bytes.fromhex('0054') + bytes(84)
        status = _status(session.refused(call + oac + b'\x07\x56' + locator))
    finally:
        session.close()
    assert status['code'] == ORA_UNSUPPORTED_NETWORK_DATATYPE
    assert 'a LOB bind' in bytes(status['message']).decode()


def test_a_locator_the_mirror_did_not_give_is_invalid() -> None:
    from seerdb.common.tns import encode_o7_lob_getlen

    session = _Session(_Backend({}))
    try:
        locator = bytes.fromhex('0054') + bytes.fromhex('0001020c80') + bytes(79)
        status = _status(session.refused(encode_o7_lob_getlen(0, locator)))
    finally:
        session.close()
    assert status['code'] == 22275


def test_a_lob_is_read_in_parts() -> None:
    # A READ from an offset, of fewer characters than the LOB holds.
    from seerdb.common.tns import encode_o7_lob_read

    columns = [_CLOB]
    session = _Session(
        _Backend({'SELECT c': Result(columns=columns, rows=[('abcdéf',)])})
    )
    try:
        session.call(bytes.fromhex('0302000100'))
        session.call(_ascii_all7(0x8021, 1, 'SELECT c FROM t'))
        rows = session.call(_ascii_all7(0x8050, 1, rows=10))
        locator = _LOCATOR.findall(rows)[0]
        reply = session.call(encode_o7_lob_read(0, locator, 3, Offset=4))
    finally:
        session.close()
    assert reply.startswith(bytes.fromhex('0efe0201640201e9020166000800'))
    at = reply.index(b'\x08' + locator) + 1 + len(locator)
    assert reply[at : at + 2] == b'\x01\x03'


def test_a_blocks_io_vector_is_11_2s() -> None:
    from seerdb.common.tns import encode_o7_iov

    assert encode_o7_iov(['OUT', 'IN']) == bytes.fromhex('0b050102000101001020')
    assert encode_o7_iov(['IN OUT', 'IN OUT']) == bytes.fromhex('0b050102000101003030')
    assert encode_o7_iov(['OUT'] * 7) == bytes.fromhex('0b05010700010100') + b'\x10' * 7


def test_a_block_that_does_not_compile_fails_after_its_values_without_a_parse() -> None:
    # A backend that can't parse without running, as the PostgreSQL one: the
    # vector goes out, the client's values come, and the block's compile
    # error then fails it, as a parse error does a statement.
    backend = _Backend({'BEGIN nosuchproc': _NOSUCHPROC})
    session = _Session(backend)
    try:
        session.call(bytes.fromhex('0302000100'))
        call = _ascii_all7(0x0429, 1, 'BEGIN nosuchproc(:1); END;', binds=1)
        iov = session.call(call + _o7_oac(6, 22, 1, 873))
        status = _status(session.refused(bytes.fromhex('0702c102')))
    finally:
        session.close()
    # An argument of a routine it doesn't know: IN OUT, which loses nothing.
    assert iov == bytes.fromhex('0b05010100010100') + b'\x30'
    assert (status['code'], status['cursor_options'], status['position']) == (
        6550,
        2,
        6,
    )
    assert backend.ran == ['BEGIN nosuchproc(:1); END;']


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


def _bound_insert(oac: bytes, value: bytes) -> bytes:
    # An INSERT binding one value, as ojdbc14 sends one: its descriptor, then
    # a row of the value.
    head = _ascii_all7(0x8029, 1, 'INSERT INTO t VALUES (:1)', binds=1)
    return head + oac + b'\x07' + bytes([len(value)]) + value


@pytest.mark.parametrize(
    ('call', 'what'),
    [
        # A BINARY_DOUBLE, which ojdbc14 doesn't bind a double as.
        (_bound_insert(_o7_oac(101, 8, 0, 31), bytes(8)), 'bind type 101'),
        # A string declared past 4000 bytes, which a statement takes as LONG.
        (_bound_insert(_o7_oac(1, 32767, 1, 873), b'x'), 'a bind of 32767 bytes'),
    ],
    ids=['binary-double', 'long-class'],
)
def test_what_is_not_served_yet_is_refused_and_the_session_goes_on(
    call: bytes, what: str
) -> None:
    session = _Session(_Backend({'SELECT 1': Result(columns=_ID, rows=[(1,)])}))
    try:
        session.call(bytes.fromhex('0302000100'))
        status = _status(session.refused(call))
        assert status['code'] == ORA_UNSUPPORTED_NETWORK_DATATYPE
        assert what in bytes(status['message']).decode()
        reply = session.call(_ascii_all7(0x8021, 1, 'SELECT 1 FROM dual'))
    finally:
        session.close()
    assert _status(_EXEC_RPA_FROM_THIN(reply)[1])['code'] == 0


def test_a_column_type_not_served_yet_is_refused() -> None:
    bfile = ColumnMeta(b'F', TNS_TYPE_BFILE, 0, 0, charset=0, csfrm=0)
    session = _Session(_Backend({'SELECT f': Result(columns=[bfile], rows=[(b'x',)])}))
    try:
        session.call(bytes.fromhex('0302000100'))
        status = _status(session.refused(_ascii_all7(0x8021, 1, 'SELECT f FROM t')))
    finally:
        session.close()
    assert status['code'] == ORA_UNSUPPORTED_NETWORK_DATATYPE
    assert f'column type {TNS_TYPE_BFILE}' in bytes(status['message']).decode()


def test_text_past_252_bytes_is_chunked_as_11_2_chunks_it() -> None:
    # 11.2.0.2 sends ojdbc14 a 252-byte VARCHAR2 with a length byte, a 253-byte
    # one as a chunk of 253 and a 300-byte one as 255 and 45, each chunked
    # value ended with a chunk of 0, then the indicator (captured, #2983).
    assert encode_o7_cell('w' * 252, TNS_TYPE_VARCHAR) == b'\xfc' + b'w' * 252 + b'\x00'
    assert encode_o7_cell('x' * 253, TNS_TYPE_VARCHAR) == (
        b'\xfe\xfd' + b'x' * 253 + b'\x00\x00'
    )
    assert encode_o7_cell('v' * 300, TNS_TYPE_VARCHAR) == (
        b'\xfe\xff' + b'v' * 255 + b'\x2d' + b'v' * 45 + b'\x00\x00'
    )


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


def test_a_batch_longer_than_a_packet_is_read_whole_and_run_row_by_row() -> None:
    # 300 rows of binds, as seerdb's client and ojdbc14 send a batch to 9.2:
    # one call, its rows over several packets.
    from seerdb.common.tns import encode_o7_parse

    sql = 'INSERT INTO t VALUES (:1, :2)'
    rows = [[i, f'row {i} ' + 'x' * 40] for i in range(1, 301)]
    backend = _Backend({'INSERT INTO t': Result(rowcount=1)})
    session = _Session(backend)
    try:
        session.call(bytes.fromhex('030c00'))
        session.call(bytes.fromhex('0302000100'))
        call = encode_o7_parse(0, sql, Binds=rows[0], Batch=rows[1:], Cursor=1)
        reply = session.call(call)
    finally:
        session.close()
    assert len(call) > 8192
    assert backend.bound == [(sql, row) for row in rows]
    # Autocommit commits the batch once, after its last row.
    assert backend.ran[-1] == 'commit' and backend.ran.count('commit') == 1
    status = _status(_EXEC_RPA_FROM_THIN(reply)[1])
    assert (status['rows'], status['iterations'], status['code']) == (300, 300, 0)


def test_the_status_encoder_takes_only_status_fields() -> None:
    with pytest.raises(ValueError, match='not a status field'):
        encode_fv2_status(row_count=1)
