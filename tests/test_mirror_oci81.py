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
- sqlplus81_long_11g.txt: a LONG column's query, then an XMLTYPE column's,
  whose type 11.2.0.2 describes and sqlplus 8.1.7 hangs up on.

The Mirror serves its login, its startup queries through the v7 cursor
calls, its `commit` by TTI_EXEC, its statements by 8i's OALL8 with their
binds, SET_MODULE's ALL7 with its, its DESCRIBE, a CLOB column, its locator
in the row and its content by 8i's LOB read, and a LONG column, a row a
fetch, each reply in 8i's forms, compared through the client's 8i schemas
(_shape, _block_shape, _describe_shape). An XMLTYPE column is refused with
ORA-03115, the session going on: sqlplus 8.1.7 hangs up on 11.2.0.2's
(sqlplus81_long_11g.txt). The session key is the Mirror's own, so the
password field of the 0x73 is made again for it, as sqlplus makes it.
"""

from __future__ import annotations

import itertools
import socket
import threading
from binascii import unhexlify
from typing import Any

import pytest

from seerdb.common import wire_schema
from seerdb.common.tns import (
    _O7_LOBOPS,
    _O7_RXH,
    _O7_VECTORS,
    _O8I,
    _O8I_CELL,
    _O8I_DESC_BLOCK,
    _O8I_DESC_TRAILER_FRAME,
    _O8I_DESCRIBE,
    _O8I_IOV,
    _O8I_LOB_CELL,
    _O8I_LONG_CELL,
    _O8I_OUT_CELL,
    _O8I_RPA,
    _O8I_STATUS,
    _O9I_DESC_HEAD,
    _OCI_8I_CHARSET,
    _OCI_8I_SESSION,
    ColumnMeta,
    _db_charset,
    decode_marker_type,
    encode_marker_body,
)
from seerdb.common.tns_consts import (
    AL16UTF16_CHARSET,
    AL32UTF8_CHARSET,
    ORA_UNSUPPORTED_NETWORK_DATATYPE,
    TNS_DATA,
    TNS_MARKER,
    TNS_MARKER_TYPE_BREAK,
    TNS_MARKER_TYPE_RESET,
    TNS_TYPE_ADT,
    TNS_TYPE_CLOB,
    TNS_TYPE_LONG,
    TNS_TYPE_NUMBER,
    TNS_TYPE_VARCHAR,
    UTF8_CHARSET,
)
from seerdb.server.backend import BackendError, Result
from seerdb.server.framing import PacketStream
from seerdb.server.handshake import oci_dty_offers, opens_with_oci_ano
from seerdb.server.session import Pre10gOptions, serve_session
from tests.test_mirror_oci92 import (
    _E2E92,
    _Backend,
    _calls,
    _exchange,
    _pairs,
    _password_field,
    _read,
    _replies,
    _with_password,
)
from tests.test_mirror_oci92 import (
    _RESULTS as _RESULTS_92,
)

_SESSION = _exchange('sqlplus81_session_11g.txt')
_BAD = _exchange('sqlplus81_bad_password_11g.txt')
_REFUSED_18C = _exchange('sqlplus81_refused_18c.txt')
_LONGS = _exchange('sqlplus81_long_11g.txt')
_LOADER_9I = _exchange('sqlldr81_9i.txt')
_LOADER_CALLS = _calls(_exchange('sqlldr81_mirror_calls.txt'))
_DIRECT_9I = _exchange('sqlldr81_direct_9i.txt')
_STATUS_FROM_O8I = wire_schema.compile_decoder(_O8I_STATUS, _O8I)
# Its calls, in order: ANO, PRO, the type request, 0x76, 0x73, 0x54, VERSION,
# 0x54, then its first startup call, a cursor's open.
(_ANO, _PRO, _DTY, _SESSKEY, _AUTH, _SESSION_CALL, _VERSION, _, _OPEN) = range(9)
# Its first startup query's five calls; `commit`'s parse, run and close; the
# banner query and its fetch; CREATE TABLE; DESCRIBE; the first INSERT; the
# error.
_STARTUP = range(_OPEN, _OPEN + 5)
_COMMIT = range(30, 33)
(_BANNER, _BANNER_FETCH, _CREATE, _DESCRIBE, _INSERT) = range(45, 50)
_ERROR = 62


class _Backend81(_Backend):
    """The 9.2 tests' backend, a result that is an error raised, and the
    values each statement was bound."""

    def __init__(self, results: dict[str, Any] | None = None) -> None:
        super().__init__(results)
        self.binds: list[list[Any]] = []

    def execute(self, sql: str, binds: Any = ()) -> Any:
        self.binds.append(list(binds))
        result = super().execute(sql, binds)
        if isinstance(result, BackendError):
            raise result
        return result


class _Sqlplus81:
    """sqlplus 8.1.7 at a Mirror over a socket pair, through its type round."""

    def __init__(
        self,
        allowed_logon_version: int = 8,
        results: dict[str, Any] | None = None,
        pre10g: Pre10gOptions = Pre10gOptions(),
    ) -> None:
        self.backend = _Backend81(results)
        self.left, self.right = socket.socketpair()
        self.result: list[Any] = []

        def serve() -> None:
            try:
                self.result.append(
                    serve_session(
                        PacketStream(self.right, sdu=8192),
                        self.backend,  # type: ignore[arg-type]
                        allowed_logon_version=allowed_logon_version,
                        pre10g=pre10g,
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


# The ODBC driver 8.1.7's VERSION call, in a TTI_80SES piggyback, with a 64-byte
# buffer for the banner, and 10.2.0.5's reply: its banner cut to 64 bytes, one
# length byte before it, then its release, 10.2.0.5, and the call's end
# (captured from the 8i VM through tools/capture_proxy.py, 2026-12-01).
_ODBC_VERSION_CALL = bytes.fromhex('116b0499000000f8a0000001000000033b0501400000000101')
_ODBC_VERSION_REPLY_10G = (
    bytes.fromhex('08400040')
    + b'Oracle Database 10g Enterprise Edition Release 10.2.0.5.0 - 64bi'
    + bytes.fromhex('0005200a09')
)


def test_the_odbc_drivers_version_call_gets_a_banner_cut_to_its_buffer() -> None:
    # #2770: answered as 10.2.0.5 answers it, with 11.2.0.2's banner and
    # release, where the whole banner, 73 bytes in 8i's chunks, made the
    # driver break and give up.
    session = _Sqlplus81()
    calls = _calls(_SESSION)
    theirs = _replies(_SESSION)[_VERSION]
    try:
        _, auth = session.log_in()
        session.call(auth)
        session.call(calls[_SESSION_CALL])
        version = session.call(_ODBC_VERSION_CALL)
        session.log_off()
    finally:
        session.close()
    # 11.2.0.2's banner, its first 64-byte chunk to sqlplus, and its release.
    (banner, release) = (theirs[5:69], theirs[-4:-1])
    assert theirs[3:5] == b'\xfe\x40'
    assert release == bytes.fromhex('02200b')
    reply_10g = _ODBC_VERSION_REPLY_10G
    assert version == reply_10g[:4] + banner + b'\x00' + release + b'\x09'
    assert len(version) == len(reply_10g)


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
    # An XMLTYPE column, not served to it: 11.2.0.2 describes the type and
    # sqlplus 8.1.7 hangs up (sqlplus81_long_11g.txt). Its query is refused as
    # the 10.2 path refuses a call it doesn't serve, with no break.
    doc = ColumnMeta(
        b'DOC', TNS_TYPE_ADT, 0, 0, type_schema=b'SYS', type_name=b'XMLTYPE'
    )
    xml_banner = Result(columns=[doc], rows=[('<a/>',)])
    session = _Sqlplus81(results={'SELECT banner': xml_banner})
    calls = _calls(_SESSION)
    try:
        _, auth = session.log_in()
        session.call(auth)
        refusal = session.call(calls[_BANNER])
        version = session.call(calls[_VERSION])
        session.log_off()
    finally:
        session.close()
    status = _STATUS_FROM_O8I(refusal)[0]
    assert status['code'] == ORA_UNSUPPORTED_NETWORK_DATATYPE
    assert version == _replies(_SESSION)[_VERSION]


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


# --- Its statements, as 11.2.0.2 answered them -------------------------------
_BANNER_TEXT = (
    'Oracle Database 11g Express Edition Release 11.2.0.2.0 - 64bit Production'
)
_RESULTS: dict[str, Any] = {
    'SELECT USER FROM DUAL': Result(
        columns=[ColumnMeta(b'USER', TNS_TYPE_VARCHAR, 30, 30)], rows=[('PYO',)]
    ),
    'SELECT banner': Result(
        columns=[ColumnMeta(b'BANNER', TNS_TYPE_VARCHAR, 80, 80)],
        rows=[(_BANNER_TEXT,)],
    ),
    'CREATE TABLE': Result(),
    'INSERT INTO pyoracle_e2e81 VALUES (1': Result(rowcount=1),
    'SELECT nosuchcol': BackendError('"NOSUCHCOL": invalid identifier', ora_code=904),
    # Its bound statements: two blocks assigning OUT binds, an INSERT and a
    # query of IN binds, and DBMS_APPLICATION_INFO.SET_MODULE.
    'BEGIN :vid := 2': Result(out_binds=[2, 'second']),
    'INSERT INTO pyoracle_e2e81 (id, name)': Result(rowcount=1),
    'BEGIN SELECT COUNT(*) INTO :vcount': Result(out_binds=[3]),
    'SELECT :vcount': Result(
        columns=[ColumnMeta(b'VCOUNT', TNS_TYPE_NUMBER, 22, 22, charset=0, csfrm=0)],
        rows=[(3,)],
    ),
    'BEGIN DBMS_APPLICATION_INFO.SET_MODULE': Result(),
    # Its DESCRIBE of the table, and the query of its rows, a CLOB among them.
    'SELECT * FROM pyoracle_e2e81 WHERE 1 = 0': Result(columns=_E2E92, rows=[]),
    'SELECT id, name, amount, born, note': _RESULTS_92[
        'SELECT id, name, amount, born, note'
    ],
}
_PARTS = {
    0x10: wire_schema.compile_decoder(_O8I_DESCRIBE, _O8I),
    0x06: wire_schema.compile_decoder(_O7_RXH, _O8I),
    0x08: wire_schema.compile_decoder(_O8I_RPA, _O8I),
}
_VECTORS = wire_schema.compile_decoder(_O7_VECTORS, _O8I)
_CELL = wire_schema.compile_decoder(_O8I_CELL, _O8I)
_LOB_CELL = wire_schema.compile_decoder(_O8I_LOB_CELL, _O8I)
_LONG_CELL = wire_schema.compile_decoder(_O8I_LONG_CELL, _O8I)


def _shape(
    reply: bytes,
    *,
    trailers: bool = True,
    columns: int | None = None,
    lobs: frozenset[int] = frozenset(),
    longs: frozenset[int] = frozenset(),
) -> list[tuple]:
    # A statement's reply read with the client's 8i schemas, the fields
    # sqlplus acts on kept: each column the describe gives, the row header's,
    # each row's values, the RPA's count and transaction flag, and the
    # status's rows, code, command type, iterations and message. Left out: the
    # describe's preamble and time, which 11.2.0.2 fills and the Mirror leaves
    # zero; the RPA's SCN and cursor, and the status's cursor, error position
    # and call, which the Mirror doesn't keep. Given the row's `columns`, each
    # row is that many cells, those at `lobs` 8i's LOB cells, read as whether
    # a locator came and the indicator: the locator is the Mirror's own; those
    # at `longs` 8i's LONG cells, the value, the indicator and the return code.
    out: list[tuple] = []
    rest = reply
    while rest:
        tag = rest[0]
        if tag == 0x07:
            rest = rest[1:]
            values: list[Any] = []
            for index in itertools.count():
                if columns is None and not (rest and rest[0] not in (0x07, 0x08, 0x04)):
                    break
                if columns is not None and index == columns:
                    break
                if index in lobs:
                    (cell, rest) = _LOB_CELL(rest)
                    values.append(('lob', cell['length'] > 0, cell['indicator']))
                elif index in longs:
                    (cell, rest) = _LONG_CELL(rest)
                    values.append(
                        (
                            'long',
                            bytes(cell['value'] or b''),
                            cell['indicator'],
                            cell['return_code'],
                        )
                    )
                elif trailers:
                    (cell, rest) = _CELL(rest)
                    values.append((bytes(cell['value']), cell['indicator']))
                else:
                    values.append(bytes(rest[1 : 1 + rest[0]]))
                    rest = rest[1 + rest[0] :]
            out.append(('row', values))
        elif tag == 0x04:
            status = _STATUS_FROM_O8I(rest)[0]
            keep = ('rows', 'code', 'sql_type', 'iterations')
            message = bytes(status.get('message') or b'')
            out.append(('status', *(status[k] for k in keep), message))
            break
        else:
            (part, rest) = _PARTS[tag](rest)
            if tag == 0x10:
                described = [
                    {k: v for k, v in c.items() if k != 'name'}
                    | {'name': bytes(c['name'])}
                    for c in part['columns']
                ]
                out.append(('describe', part['max_row_size'], described))
            elif tag == 0x06:
                (vectors, rest) = _VECTORS(rest)
                out.append(('rxh', part['flags'], part['requests'], dict(vectors)))
            else:
                params = [p['value'] for p in part['parameters']]
                out.append(('rpa', part['count'], params[3]))
    return out


def _run(calls: list[bytes]) -> list[bytes]:
    # Log sqlplus 8.1.7 in, send `calls`, and return the Mirror's replies.
    return _run_session(calls)[0]


def _run_session(
    calls: list[bytes], pre10g: Pre10gOptions = Pre10gOptions()
) -> tuple[list[bytes], _Backend81]:
    # As _run, the backend too.
    session = _Sqlplus81(results=_RESULTS, pre10g=pre10g)
    try:
        _, auth = session.log_in()
        session.call(auth)
        return [session.call(call) for call in calls], session.backend
    finally:
        session.log_off()
        session.close()


_IOV = wire_schema.compile_decoder(_O8I_IOV, _O8I)
_OUT_CELL = wire_schema.compile_decoder(_O8I_OUT_CELL, _O8I)


def _block_shape(reply: bytes) -> list[tuple]:
    # A block's reply: its I/O vector's fields and each bind's marker, the
    # row of OUT values (8i's OUT cells, the value and its indicator), then
    # the RPA and the status as _shape reads them.
    (iov, rest) = _IOV(reply)
    count = iov['requests']
    out: list[tuple] = [('iov', dict(iov), bytes(rest[:count]))]
    rest = rest[count:]
    if rest[:1] == b'\x07':
        rest = rest[1:]
        cells = []
        for _ in range(count):
            (cell, rest) = _OUT_CELL(rest)
            cells.append((bytes(cell['value']), cell['indicator']))
        out.append(('out', cells))
    return out + _shape(bytes(rest))


def test_its_startup_query_is_answered_as_11_2_answers_it() -> None:
    # SELECT USER FROM DUAL: a cursor opened, the SQL parsed on it, run by an
    # ALL7, its row fetched by TTI_FETCH and the cursor closed.
    calls = [_calls(_SESSION)[i] for i in _STARTUP]
    theirs = [_replies(_SESSION)[i] for i in _STARTUP]
    mine = _run(calls)
    # The open and the close, 11.2.0.2's bytes.
    assert (mine[0], mine[4]) == (theirs[0], theirs[4])
    # The parse and the ALL7: the statuses, and the ALL7's RPA count.
    assert _shape(mine[1]) == _shape(theirs[1])
    assert mine[2][:3] == theirs[2][:3] == b'\x08\x02\x00'
    assert _shape(mine[2][11:]) == _shape(theirs[2][11:])
    # The row by TTI_FETCH: the fetch's row header and the bare value, no
    # trailer, as 11.2.0.2's. Its status left out: 11.2.0.2 sends the row
    # asked, the Mirror the row and ORA-01403, as it ends every fetch.
    assert _shape(mine[3], trailers=False)[:2] == _shape(theirs[3], trailers=False)[:2]
    assert _shape(mine[3], trailers=False)[1] == ('row', [b'PYO'])


def test_its_commit_by_a_parsed_cursor_is_answered_as_11_2_answers_it() -> None:
    # `commit`, parsed on a cursor of its own, run by TTI_EXEC, then closed.
    calls = [_calls(_SESSION)[i] for i in _COMMIT]
    theirs = [_replies(_SESSION)[i] for i in _COMMIT]
    mine = _run(calls)
    # The parse: command type 44, COMMIT's. Its rows and iterations left out:
    # 11.2.0.2 counts the cursor's earlier runs there.
    assert _shape(mine[0])[0][3] == _shape(theirs[0])[0][3] == 44
    assert _shape(mine[1]) == _shape(theirs[1])
    assert mine[2] == theirs[2] == b'\x09'


def test_a_query_and_its_fetch_are_answered_as_11_2_answers_them() -> None:
    calls = [_calls(_SESSION)[i] for i in (_BANNER, _BANNER_FETCH)]
    theirs = [_replies(_SESSION)[i] for i in (_BANNER, _BANNER_FETCH)]
    (mine, mine_fetched) = _run(calls)
    assert _shape(mine) == _shape(theirs[0])
    assert _shape(mine_fetched) == _shape(theirs[1])


def test_ddl_and_dml_are_answered_as_11_2_answers_them() -> None:
    calls = [_calls(_SESSION)[i] for i in (_CREATE, _INSERT)]
    theirs = [_replies(_SESSION)[i] for i in (_CREATE, _INSERT)]
    (created, inserted) = _run(calls)
    assert _shape(created) == _shape(theirs[0])
    assert _shape(inserted) == _shape(theirs[1])


def test_an_error_is_answered_with_11_2s_status() -> None:
    (mine,) = _run([_calls(_SESSION)[_ERROR]])
    theirs = _replies(_SESSION)[_ERROR]
    # 11.2.0.2 sends a break and a reset first; the Mirror sends the status
    # alone, as its 10.2 path does, and sqlplus 8.1.7 prints the same.
    assert _shape(mine) == _shape(theirs)


# Its bound statements: `EXEC :vid := 2; :vname := 'second'`, the INSERT of
# them, the block counting into :vcount, `SELECT :vcount` and its fetch.
(_EXEC_BLOCK, _BOUND_INSERT) = (50, 51)
(_COUNT_BLOCK, _COUNT_QUERY, _COUNT_FETCH) = (57, 58, 59)
# And DBMS_APPLICATION_INFO.SET_MODULE: the ALL7 and the row of its value.
(_SET_MODULE, _SET_MODULE_VALUE) = (25, 26)


def test_a_blocks_out_binds_are_answered_as_11_2_answers_them() -> None:
    calls = [_calls(_SESSION)[i] for i in (_EXEC_BLOCK, _BOUND_INSERT)]
    theirs = [_replies(_SESSION)[i] for i in (_EXEC_BLOCK, _BOUND_INSERT)]
    ((block, inserted), backend) = _run_session(calls)
    # The I/O vector, both binds marked OUT, the values as 8i's OUT cells,
    # then the RPA and the status.
    assert _block_shape(block) == _block_shape(theirs[0])
    # The INSERT of them, its two values bound as sqlplus sent them.
    assert _shape(inserted) == _shape(theirs[1])
    assert backend.binds[-1] == [2, 'second']


def test_a_query_of_a_bound_variable_is_answered_as_11_2_answers_it() -> None:
    which = (_COUNT_BLOCK, _COUNT_QUERY, _COUNT_FETCH)
    calls = [_calls(_SESSION)[i] for i in which]
    theirs = [_replies(_SESSION)[i] for i in which]
    ((block, queried, fetched), backend) = _run_session(calls)
    # Its SQL past 64 bytes, chunked: its bind behind the chunks' end.
    assert _block_shape(block) == _block_shape(theirs[0])
    assert _shape(queried) == _shape(theirs[1])
    assert _shape(fetched) == _shape(theirs[2])
    # The block ran with its OUT bind unset, the query with its value, 3.
    (block_binds, query_binds) = backend.binds[-2:]
    assert [(b.value, b.tns_type, b.max_size) for b in block_binds] == [(None, 2, 22)]
    assert query_binds == [3]


def test_set_module_is_answered_as_11_2_answers_it() -> None:
    calls = [_calls(_SESSION)[i] for i in (_OPEN, _SET_MODULE, _SET_MODULE_VALUE)]
    theirs = [_replies(_SESSION)[i] for i in (_OPEN, _SET_MODULE, _SET_MODULE_VALUE)]
    ((_opened, asked, ran), backend) = _run_session(calls)
    # The I/O vector asking for its one IN value, 11.2.0.2's bytes.
    assert asked == theirs[1]
    # Then the ALL7's RPA, its SCN aside, and the status.
    assert ran[:3] == theirs[2][:3] == b'\x08\x02\x00'
    assert _shape(ran[11:]) == _shape(theirs[2][11:])
    assert backend.binds[-1] == ['SQL*Plus']


_DESC_HEAD = wire_schema.compile_decoder(_O9I_DESC_HEAD, _O8I)
_DESC_BLOCK = wire_schema.compile_decoder(_O8I_DESC_BLOCK, _O8I)
_DESC_FRAME = wire_schema.compile_decoder(_O8I_DESC_TRAILER_FRAME, _O8I)


def _describe_shape(reply: bytes) -> list[tuple]:
    # A DESCRIBE reply read with sqlplus 8.1.7's schemas: the table, each
    # column's type, size, precision, nullability, character set and form,
    # the trailer's column count and the status. Left out: the describe time
    # and the object numbers, the Mirror's own.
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
    status = _STATUS_FROM_O8I(rest)[0]
    out.append(('frame', frame['column_count'], frame['unpinned_4']))
    out.append(('status', status['code'], status['iterations']))
    return out


def test_describe_is_answered_as_11_2_answers_it() -> None:
    (mine,) = _run([_calls(_SESSION)[_DESCRIBE]])
    shape = _describe_shape(mine)
    assert shape == _describe_shape(_replies(_SESSION)[_DESCRIBE])
    # A CLOB as 11.2.0.2 describes it: its locator's size and the database's
    # character set.
    assert shape[5] == (b'NOTE', TNS_TYPE_CLOB, 86, 0, 1, 873, 1)


def _as_utf8(reply: bytes) -> bytes:
    # A reply with AL32UTF8's id, 873, as UTF8's, 871, in either byte order.
    return reply.replace(b'\x69\x03', b'\x67\x03').replace(b'\x03\x69', b'\x03\x67')


def test_at_oci8i_charset_utf8_its_describes_name_utf8() -> None:
    # --oci8i-charset UTF8 (#2770): the DESCRIBE, the query's describe and its
    # CLOB's locator name UTF8 where they named AL32UTF8, and nothing else
    # changes. SQL*Loader 8.1.7 reads the DESCRIBE's, and stops at AL32UTF8.
    calls = _calls(_SESSION)
    asked = [calls[i] for i in (_DESCRIBE, _INSERT, _LOB_QUERY)]
    (theirs, _) = _run_session(asked)
    (mine, _) = _run_session(asked, Pre10gOptions(oci8i_charset='UTF8'))
    for default, utf8 in zip(theirs, mine):
        assert utf8 == _as_utf8(default)
    (described, _, queried) = mine
    assert _describe_shape(described)[5] == (b'NOTE', TNS_TYPE_CLOB, 86, 0, 1, 871, 1)
    assert queried != theirs[2]
    assert b'\x03\x67' in _first_locator(queried)


def test_the_utf8_charset_is_an_8i_sessions_alone() -> None:
    # Set for the session, read only where it is OCI 8.1.7's: a 9.2 or modern
    # session keeps AL32UTF8, and any other charset stays as it is.
    token = _OCI_8I_CHARSET.set(UTF8_CHARSET)
    try:
        assert _db_charset(AL32UTF8_CHARSET) == AL32UTF8_CHARSET
        flag = _OCI_8I_SESSION.set(True)
        try:
            assert _db_charset(AL32UTF8_CHARSET) == UTF8_CHARSET
            assert _db_charset(AL16UTF16_CHARSET) == AL16UTF16_CHARSET
        finally:
            _OCI_8I_SESSION.reset(flag)
    finally:
        _OCI_8I_CHARSET.reset(token)
    with pytest.raises(ValueError, match='oci8i_charset'):
        Pre10gOptions(oci8i_charset='WE8ISO8859P1')


# The query of the table's rows, a CLOB among them: its execute, the read of
# the first row's CLOB, and the fetch of the next row.
(_LOB_QUERY, _LOB_READ, _LOB_FETCH) = (53, 54, 55)
_LOB_COLUMN = 4


def _lob_shape(reply: bytes) -> list[tuple]:
    # _shape for the query's replies: five columns, the last a CLOB.
    return _shape(reply, columns=5, lobs=frozenset({_LOB_COLUMN}))


_LOBOPS = wire_schema.compile_decoder(_O7_LOBOPS, _O8I)
_LOBOPS_ENCODE = wire_schema.compile_encoder(_O7_LOBOPS, _O8I)


def _first_locator(reply: bytes) -> bytes:
    # The locator in the first row's LOB cell of an execute's reply: past the
    # describe, the row header and its vectors, and the row's four other cells.
    (_, rest) = _PARTS[0x10](reply)
    (_, rest) = _PARTS[0x06](rest)
    (_, rest) = _VECTORS(rest)
    rest = rest[1:]
    for _ in range(4):
        (_, rest) = _CELL(rest)
    return bytes(_LOB_CELL(rest)[0]['locator'])


def test_a_clob_is_fetched_and_read_as_11_2_serves_it() -> None:
    calls = _calls(_SESSION)
    theirs = [_replies(_SESSION)[i] for i in (_LOB_QUERY, _LOB_READ, _LOB_FETCH)]
    session = _Sqlplus81(results=_RESULTS)
    try:
        _, auth = session.log_in()
        session.call(auth)
        # After an INSERT, as in the captured session, so a transaction is open.
        session.call(calls[_INSERT])
        executed = session.call(calls[_LOB_QUERY])
        # The read, as sqlplus makes it, naming the locator the Mirror sent.
        (request, _) = _LOBOPS(calls[_LOB_READ])
        locator = _first_locator(executed)
        request = {**request, 'locator': locator, 'source_length': len(locator)}
        read = session.call(_LOBOPS_ENCODE(request))
        fetched = session.call(calls[_LOB_FETCH])
        session.log_off()
    finally:
        session.close()
    # The execute: the describe, the first row with its CLOB's locator, the
    # RPA and the status, as 11.2.0.2's but for the locator, the Mirror's own.
    assert _lob_shape(executed) == _lob_shape(theirs[0])
    # The content as 11.2.0.2 sends it: UTF-16 little-endian, chunked as 8i
    # frames a LONG; then the locator echoed, and the amount, 12 characters.
    data = 2 + len('a small clob') * 2 + 2
    assert read[:data] == theirs[1][:data]
    assert read[data] == theirs[1][data] == 0x08
    amount_at = data + 1 + len(locator)
    assert read[amount_at : amount_at + 4] == (12).to_bytes(4, 'little')
    # The next row by OALL8, its CLOB NULL. 11.2.0.2 sends the last two rows
    # in this fetch, the second naming the columns it repeats in a bit vector;
    # the Mirror one at a time, the next fetch drawing the rest.
    mine_row = _lob_shape(_first_row(fetched))
    their_row = _lob_shape(_first_row(theirs[2]))
    assert mine_row == their_row
    assert mine_row[1][1][4] == ('lob', False, 0xFFFF)


def _first_row(reply: bytes) -> bytes:
    # A fetch's reply up to the end of its first row: its row header and
    # vectors, then the row's five cells, the CLOB the last.
    (_, rest) = _PARTS[0x06](reply)
    (_, rest) = _VECTORS(rest)
    rest = rest[1:]
    for _ in range(4):
        (_, rest) = _CELL(rest)
    (_, rest) = _LOB_CELL(rest)
    return reply[: len(reply) - len(rest)]


# The query of a table with a LONG column (sqlplus81_long_11g.txt): its
# execute, then the fetches of its three rows and the one that ends them.
_LONG_QUERY = 49
_LONG_FETCHES = range(50, 54)
_LONG_INSERTS = range(46, 49)
_LONG_TABLE = [
    ColumnMeta(b'ID', TNS_TYPE_NUMBER, 22, 22, charset=0, csfrm=0, precision=9),
    ColumnMeta(b'TXT', TNS_TYPE_LONG, 0, 0),
]
_LONG_RESULTS: dict[str, Any] = {
    'INSERT INTO pyoracle_long81': Result(rowcount=1),
    'SELECT id, txt': Result(
        columns=_LONG_TABLE,
        rows=[(1, 'a short long value'), (2, None), (3, 'x' + 'y' * 149)],
    ),
}


def _rowless(shape: list[tuple]) -> list[tuple]:
    # A shape with its status's rows left out.
    return [part[:1] + part[2:] if part[0] == 'status' else part for part in shape]


def _long_shape(reply: bytes) -> list[tuple]:
    # _shape for its replies, two columns, the second a LONG. Left out: the
    # first fetch's row header flags, 0x22 from 11.2.0.2, which marks the
    # cursor's first rows, and 2 from the Mirror, as on every fetch after.
    return [
        part[:1] + part[2:] if part[0] == 'rxh' else part
        for part in _shape(reply, columns=2, longs=frozenset({1}))
    ]


def test_a_long_column_is_fetched_as_11_2_serves_it() -> None:
    calls = _calls(_LONGS)
    replies = _replies(_LONGS)
    session = _Sqlplus81(results=_LONG_RESULTS)
    try:
        _, auth = session.log_in()
        session.call(auth)
        # After its INSERTs, as in the captured session, so a transaction is open.
        for insert in _LONG_INSERTS:
            session.call(calls[insert])
        executed = session.call(calls[_LONG_QUERY])
        fetched = [session.call(calls[i]) for i in _LONG_FETCHES]
        session.log_off()
    finally:
        session.close()
    # The execute: the describe, then the RPA and the status, no row.
    assert _long_shape(executed) == _long_shape(replies[_LONG_QUERY])
    # A row a fetch: the LONG chunked in 64 bytes however short, a NULL one a
    # bare zero with return code 1405; then the end, ORA-01403. Each status's
    # rows left out: 11.2.0.2 counts the cursor's, 1, 2 and 3, the Mirror
    # doesn't keep that count, as for sqlplus 9.2's fetches.
    theirs = [replies[i] for i in _LONG_FETCHES]
    assert [_rowless(_long_shape(m)) for m in fetched] == [
        _rowless(_long_shape(t)) for t in theirs
    ]
    assert _long_shape(fetched[1])[1][1][1] == ('long', b'', 0xFFFF, 1405)


def _loader_inserts(exchange: list[tuple[str, bytes]]) -> list[tuple[bytes, bytes]]:
    # SQL*Loader's INSERTs in a capture, each with the server's reply.
    out: list[tuple[bytes, bytes]] = []
    call: bytes | None = None
    for kind, data in exchange:
        if kind == 'call':
            call = data if b'INSERT INTO PYORACLE_EXP81' in data else None
        elif kind == 'reply' and call is not None:
            out.append((call, data))
            call = None
    return out


def _status(reply: bytes) -> tuple:
    # A reply's status, past an RPA in 9.2.0.4's own form: its rows, code,
    # command type and iterations.
    status = _STATUS_FROM_O8I(reply[reply.index(b'\x04') :])[0]
    return tuple(status[k] for k in ('rows', 'code', 'sql_type', 'iterations'))


def test_sqlldrs_array_insert_runs_each_row_as_9_2_runs_it() -> None:
    # SQL*Loader 8.1.7's INSERT, one OALL8 of three iterations, a row of binds
    # each, runs a row at a time (#2770). The second row's blank date fails
    # after the first; the error counts the row before it and the iteration
    # it failed at, and SQL*Loader sends the third row again, at offset 2,
    # whose status says it got to the end. As 9.2.0.4 answers it, which the
    # Mirror's statuses match field for field.
    theirs = [reply for (_call, reply) in _loader_inserts(_LOADER_9I)]
    calls = [c for c in _LOADER_CALLS if b'INSERT INTO PYORACLE_EXP81' in c]
    assert len(calls) == len(theirs) == 2
    session = _Sqlplus81(results={'INSERT': Result(rowcount=1)})
    run: list[list[Any]] = []
    plain_execute = session.backend.execute

    def execute(sql: str, binds: Any = ()) -> Any:
        values = [getattr(b, 'value', b) for b in binds]
        run.append(values)
        if values[2] == ' ':
            raise BackendError(
                '(full) year must be between -4713 and +9999, and not be 0',
                ora_code=1841,
            )
        return plain_execute(sql, binds)

    session.backend.execute = execute  # type: ignore[method-assign]
    try:
        _, auth = session.log_in()
        session.call(auth)
        mine = [session.call(call) for call in calls]
        session.log_off()
    finally:
        session.close()
    assert run == [
        ['10', 'ten', '2026-12-01 '],
        ['11', 'eleven', ' '],
        ['12', None, '1999-12-31 '],
    ]
    # 9.2.0.4's: the error after one row, at iteration 1; then one row more,
    # at iteration 3.
    assert _status(theirs[0]) == (1, 1841, 2, 1)
    assert _status(theirs[1]) == (1, 0, 2, 3)
    assert [_status(reply) for reply in mine] == [_status(t) for t in theirs]


def test_sqlldrs_direct_path_is_refused_as_9_2_refuses_it() -> None:
    # SQL*Loader 8.1.7's direct path (#2770): its first direct-path call
    # refused after a break and a reset with ORA-02371, as 9.2.0.4 refuses it,
    # and the session goes on to its logoff.
    at = next(
        i
        for (i, (kind, data)) in enumerate(_DIRECT_9I)
        if kind == 'call' and data[:2] == b'\x03\x41'
    )
    call = _DIRECT_9I[at][1]
    assert [kind for (kind, _) in _DIRECT_9I[at + 1 : at + 4]] == [
        'break-reset',
        'reset',
        'reply',
    ]
    theirs = _STATUS_FROM_O8I(_DIRECT_9I[at + 3][1])[0]
    session = _Sqlplus81()
    try:
        _, auth = session.log_in()
        session.call(auth)
        # A Mirror that sends no break would leave the read waiting.
        session.left.settimeout(5)
        mine = _STATUS_FROM_O8I(session.refused(call))[0]
        session.log_off()
    finally:
        session.close()
    # Its rows and cursor left out: 9.2.0.4 repeats the call before's.
    keep = ('code', 'sql_type', 'position', 'iterations', 'message')
    assert {k: mine[k] for k in keep} == {k: theirs[k] for k in keep}
    assert theirs['code'] == 2371
