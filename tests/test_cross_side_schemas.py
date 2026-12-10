# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""The client and the Mirror read and write each message from one schema (#2960).

#2064 put every message onto a wire schema, but each side moved its own half:
the Mirror's encoder and the client's decoder of one reply could each have a
schema of its own, or one of them none. Each row here names a message both ends
handle, its writer and its reader -- the Mirror's and the client's for a reply,
the client's and the Mirror's for a request (#2970) -- the field versions the
pair meets at, and the schema both should compile from. For each field version
the test checks two things:

- **the values survive:** what the writer was given is what the reader returns.
  A failure is a bug in one end or the other.
- **one schema:** the writer encodes with the row's schema and the reader
  decodes with it. The compiled codecs in :mod:`seerdb.common.tns` are wrapped
  for the call, so the check sees what runs, not what the source names.

A row that doesn't share its schema yet says why in ``mismatch``. Its schema
check then has to fail, so the row whose reader moves onto the schema has its
mark removed in the same change.

And every schema compiled both ways is shared by some row, named by a row
marked as a mismatch, or listed in ``ONE_SIDED`` because only one side reaches
it (#2970).
"""

from __future__ import annotations

import ast
import contextlib
import contextvars
import inspect
import unittest
from collections.abc import Callable, Iterator
from dataclasses import astuple, dataclass
from types import SimpleNamespace
from typing import Any
from unittest import mock

from seerdb.client.connection import Xid
from seerdb.common import ano, schemas, tns, wire_schema
from seerdb.common.datatypes import TempLob
from seerdb.common.lob import LOB
from seerdb.common.tns_consts import (
    AL32UTF8_CHARSET,
    FIELD_VERSION_9_2,
    FIELD_VERSION_10_2,
    FIELD_VERSION_11_2,
    FIELD_VERSION_12_1,
    FIELD_VERSION_12_2,
    FIELD_VERSION_23_1,
    FIELD_VERSION_23_4,
    TNS_BIND_DIR_INPUT,
    TNS_BIND_DIR_INPUT_OUTPUT,
    TNS_BIND_DIR_OUTPUT,
    TNS_DATA,
    TNS_FUNC_ALTER_SESSION,
    TNS_FUNC_APP_CONTEXT,
    TNS_FUNC_PIPELINE_BEGIN,
    TNS_FUNC_SESSION_STATE,
    TNS_FUNC_SET_END_TO_END_ATTR,
    TNS_LOB_OP_READ,
    TNS_MARKER_TYPE_RESET,
    TNS_SESSION_STATE_EXPLICIT_BOUNDARY,
    TNS_SESSION_STATE_REQUEST_BEGIN,
    TNS_TPC_TXN_START,
    TNS_TYPE_BFILE,
    TNS_TYPE_BLOB,
    TNS_TYPE_CLOB,
    TNS_TYPE_LONG,
    TNS_TYPE_NUMBER,
    TNS_TYPE_REFCURSOR,
    TNS_TYPE_RID,
    TNS_TYPE_UROWID,
    TNS_TYPE_VARCHAR,
    TNS_VERSION_MIN_LARGE_SDU,
    TTI_AUTH,
    TTI_FETCH,
    TTI_FUN,
    TTI_OCCA,
)
from seerdb.server.auth import make_challenge


def _schema_names() -> set[str]:
    return {
        name
        for (name, annotation) in schemas.__annotations__.items()
        if annotation in (wire_schema.Schema, 'wire_schema.Schema')
    }


def _compiled() -> dict[str, tuple[str, str]]:
    # Each module-level `X = wire_schema.compile_encoder(SCHEMA, codec)` (or
    # _decoder) in tns.py: X -> (the schema it compiles, 'enc' or 'dec'). A
    # schema written as an expression (a slice, a field swapped) counts as the
    # named schema it starts from.
    schemas = _schema_names()
    out: dict[str, tuple[str, str]] = {}
    for node in ast.parse(inspect.getsource(tns)).body:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        value = node.value
        if not (
            isinstance(value, ast.Call)
            and isinstance(value.func, ast.Attribute)
            and value.func.attr in ('compile_encoder', 'compile_decoder')
            and value.args
        ):
            continue
        named = [
            sub.id
            for sub in ast.walk(value.args[0])
            if isinstance(sub, ast.Name) and sub.id in schemas
        ]
        if not named:
            continue
        direction = 'enc' if value.func.attr == 'compile_encoder' else 'dec'
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for target in targets:
            if isinstance(target, ast.Name):
                out[target.id] = (named[0], direction)
    return out


_COMPILED = _compiled()


@contextlib.contextmanager
def _recording() -> Iterator[set[tuple[str, str]]]:
    # The schemas the code run inside encodes and decodes with.
    used: set[tuple[str, str]] = set()

    def wrap(name: str, function: Callable[..., Any]) -> Callable[..., Any]:
        (schema, direction) = _COMPILED[name]

        def recorded(*args: Any, **kwargs: Any) -> Any:
            used.add((schema, direction))
            return function(*args, **kwargs)

        return recorded

    wrapped = {name: wrap(name, getattr(tns, name)) for name in _COMPILED}
    # A compiled codec a named tuple holds, as an OCI execute's preamble forms
    # hold their header's decoder (_OciAll8Form): the tuple was built at
    # import, so it is rebuilt around the wrapped codec.
    by_function = {id(getattr(tns, name)): wrapped[name] for name in _COMPILED}
    for name, value in list(vars(tns).items()):
        if (
            isinstance(value, tuple)
            and hasattr(value, '_fields')
            and hasattr(value, '_replace')
        ):
            swaps = {
                field: by_function[id(held)]
                for (field, held) in zip(value._fields, value)
                if id(held) in by_function
            }
            if swaps:
                wrapped[name] = value._replace(**swaps)
    with mock.patch.dict(tns.__dict__, wrapped):
        yield used


def _at(session: tuple[int, int], o8i: bool, call: Callable[[], Any]) -> Any:
    # `call` as a session runs it, both directions: its field version, and the
    # release the server presents, which the few fields that follow the
    # server's release go by (#1145). A fresh context, so nothing another test
    # left set leaks in.
    (field_version, server) = session

    def run() -> Any:
        tns._ENCODE_FIELD_VERSION.set(field_version)
        tns._DECODE_FIELD_VERSION.set(field_version)
        tns._ENCODE_SERVER_FIELD_VERSION.set(server)
        tns._DECODE_SERVER_FIELD_VERSION.set(server)
        tns._OCI_8I_SESSION.set(o8i)
        return call()

    return contextvars.Context().run(run)


def _sessions(field_versions: tuple[int, ...]) -> list[tuple[int, int]]:
    # Each field version with a server of its own release, and from 10g with
    # a 23ai one too: the Mirror presents 23ai to an older client.
    return [
        (fv, server)
        for fv in field_versions
        for server in sorted(
            {fv, FIELD_VERSION_23_4 if fv >= FIELD_VERSION_10_2 else fv}
        )
    ]


@dataclass(frozen=True)
class Row:
    name: str
    # The schema both ends should compile from.
    schema: str
    write: Callable[[], bytes]
    read: Callable[[bytes], Any]
    expected: Any
    field_versions: tuple[int, ...]
    # An 8i session (tns._OCI_8I_SESSION), whose OCI replies take 8i's form.
    o8i: bool = False
    # Why the two ends don't share the schema yet; None once they do.
    mismatch: str | None = None


_KEY = bytes.fromhex('0123456789abcdef')
_LOCATOR = bytes(range(40))
# A 9i LOB locator as a row gives it: its ub2 length, then 84 bytes.
_O7_LOCATOR = bytes([0, 84]) + bytes(range(84))
_BANNER = b'Oracle9i Enterprise Edition Release 9.2.0.4.0 - Production'
_RELEASE_9204 = 0x09204000
_PRE10 = (FIELD_VERSION_9_2,)
_PRE12 = (FIELD_VERSION_10_2, FIELD_VERSION_11_2)
_FROM12 = (FIELD_VERSION_12_1, FIELD_VERSION_23_1, FIELD_VERSION_23_4)
# A BFILE's file name past 255 bytes, which a name's length byte can't count.
_LONG_FILENAME = 'f' * 300 + '.txt'


def _bfile_names(locator: bytes) -> tuple[str | None, str | None]:
    # The names the client reads from a BFILE locator it was sent.
    lob = LOB(TNS_TYPE_BFILE, locator)
    return (lob.directory_name, lob.filename)


def _renamed_bfile() -> bytes:
    # The locator the client sends back once a BFILE points elsewhere.
    lob = LOB(TNS_TYPE_BFILE, tns.encode_bfile_locator('PYO_DIR', 'f.txt'))
    lob.setfilename('PYO_OTHER_DIR', _LONG_FILENAME)
    return lob.raw


_BLOB = bytes(range(10)) * 30
# The OCI locator the Mirror echoes in a READ's reply, whose length the
# client's reader is given: the one it sent.
_OCI_BLOB_LOCATOR = len(
    bytes(tns._oci_lob_locator_cell(False, False, slot=None, byte_size=len(_BLOB)))
)
_THIN_LOCATOR = bytes(range(40, 80))


def _pro() -> bytes:
    return tns.encode_token_pro(
        6, b'x86_64/Linux 2.4.xx', 873, 0, b'', b'', bytes([6] * 40), bytes(8)
    )


def _thin_lob_read(reply: bytes) -> bytes:
    # The client's walk over a READ reply, as _lob_content drives it.
    out = bytearray()
    (_, _, done) = tns.lob_read_reply_step(
        reply,
        0,
        out,
        False,
        tns._DECODE_FIELD_VERSION.get() >= FIELD_VERSION_12_1,
        len(_THIN_LOCATOR),
    )
    assert done
    return bytes(out)


_SCN = 0x01B6FF73


def _session_state(name: str, **kwargs: Any) -> bytes:
    # The reply to ALTER SESSION SET CURRENT_SCHEMA (or EDITION), its status
    # after it.
    return (
        tns.encode_session_state_response(name, scn=_SCN, seq=5, **kwargs)
        + tns.encode_status()
    )


def _token_loop(reply: bytes, rowcounts: bool = False) -> tuple[list, dict, Any]:
    # An execute's reply through decode_packet: the return parameters' al8o4l
    # words, the session keywords a SYNC piggyback reported, and the row
    # counts an array DML's reply carries.
    words: list[int] = []
    keywords: dict[int, str | bytes | None] = {}
    tns._DECODE_RPA_PARAMS.set(words)
    tns._DECODE_SESSION_KEYWORDS.set(keywords)
    tns._DECODE_DML_ROWCOUNTS.set(rowcounts)
    result = tns.decode_packet(reply, (None, [], [], None))
    return (words, keywords, result[8])


# An implicit result's columns: a NUMBER and a VARCHAR2 (#121, #2960).
_IMPLICIT_COLUMNS = [
    tns.ColumnMeta(name=b'N', data_type=TNS_TYPE_NUMBER, data_length=22, max_size=0),
    tns.ColumnMeta(name=b'S', data_type=TNS_TYPE_VARCHAR, data_length=10, max_size=10),
]


def _implicit_results(reply: bytes) -> list[tuple[int, list[tuple[bytes, int]]]]:
    # A PL/SQL block's implicit results through decode_packet: each cursor id,
    # with its columns' names and types.
    result = tns.decode_packet(reply, (None, [], [], None))
    (record,) = result[4]
    return [
        (
            r['cursor_id'],
            [(c['column_name'], c['data_type']) for c in r['row_format']],
        )
        for r in record['implicit_results']
    ]


def _call_status(reply: bytes) -> tuple[Any, list[int]]:
    # A reply through decode_packet with the call-status sink armed, as the
    # client reads every call's: what it returns, and the status it recorded.
    status: list[int] = []
    tns._DECODE_CALL_STATUS.set(status)
    return (tns.decode_packet(reply, (None, [], [], None)), status)


_ENV = {
    'host': 'h',
    'port': 1,
    'user': 'u',
    'password': 'p',
    'sid': 'XE',
    'app_name': 'a',
}


def _dty_head(dty: bytes) -> dict[str, Any]:
    head = tns.decode_dty_request_head(dty)
    assert head is not None
    return head[0]


def _fv() -> int:
    # The session's field version, which a piggyback's writer takes as an
    # argument.
    return tns._ENCODE_FIELD_VERSION.get()


# The call a piggyback rides in front of: what the Mirror's reader must leave.
_NEXT = bytes([TTI_FUN, TTI_FETCH])
_E2E = {
    'client_identifier': 'id',
    'module': 'mod',
    'action': 'act',
    'client_info': 'info',
    'dbop': 'op',
}


def _piggyback(body: bytes) -> tuple[int, Any, bytes]:
    carried = tns._decode_client_piggyback(body)
    assert carried is not None
    return carried


_SQL = 'select 1 from dual'


def _exec_dict(sql: str) -> dict[str, Any]:
    # An execute's dictionary, as the client's cursor builds it.
    return {
        'field_version': _fv(),
        'seq': 3,
        'query': {
            'type': 'select',
            'auto': 0,
            'fetch': 100,
            'server_version': 0,
            'cursor': 0,
            'query': sql,
            'bind': [],
            'batch': [],
            'def': [],
            'batcherrors': False,
            'arraydmlrowcounts': False,
            'return_binds': None,
            'scrollable': False,
            'scroll': None,
            'parse_only': False,
        },
    }


def _auth_dict() -> dict[str, Any]:
    challenge = make_challenge(b'pyo123')
    return {
        'seq': 1,
        'field_version': _fv(),
        'req': 'AL32UTF8',
        'auth': {
            'sess': challenge.auth_sesskey,
            'salt': challenge.salt,
            'derived_salt': None,
        },
        'env': {'user': 'PYO', 'password': 'pyo123'},
    }


def _create_temp_dict() -> dict[str, Any]:
    return {'seq': 3, 'field_version': _fv(), 'create_temp': True, 'is_blob': True}


def _oac_fields(walked: tuple) -> tuple:
    # A bind descriptor's type, size, charset, charset form, and what follows.
    return (walked[0], walked[3], walked[8], walked[9], walked[-1])


def _temp_lob_bind(read: tuple[Any, bytes]) -> tuple[bytes, bool, bytes]:
    (bound, rest) = read
    return (bound.locator, bound.is_blob, rest)


# A native bind's image: any bytes, as the bind carries them.
_IMAGE = bytes(range(70))


def _column(name: bytes, data_type: int, length: int) -> tns.ColumnMeta:
    return tns.ColumnMeta(
        name=name, data_type=data_type, data_length=length, max_size=length
    )


# A query's result: the implicit result's columns, a row with a NULL in it.
_QUERY_COLUMNS = _IMPLICIT_COLUMNS
_QUERY_ROWS = [(1, 'ab'), (2, None)]
_QUERY_ROWS_READ = [[1, 'ab'], [2, None]]
_QUERY_NAMES = [b'N', b'S']
_QUERY_NAMES_OCI = ['N', 'S']
_ROWID = 'AAAR3sAAEAAAACXAAA'
_UROWID = '*BAMAAAAAAAAA'
# Longer than a chunk, so the cell's chunks are read too.
_LONG = 'x' * 300


def _thin_query(reply: bytes) -> tuple[list[bytes], list]:
    # A query's reply through decode_packet: its columns' names and its rows.
    result = tns.decode_packet(reply, (None, [], [], None))
    return ([c['column_name'] for c in result[3][1]], result[4])


def _thin_cell_reply(column: tns.ColumnMeta, value: object) -> bytes:
    return tns.encode_query_response([column], [(value,)])


def _thin_cell(reply: bytes) -> Any:
    (_, ((cell,),)) = _thin_query(reply)
    return cell


def _oci_query() -> bytes:
    return tns.encode_query_response_oci(_QUERY_COLUMNS, _QUERY_ROWS, sequence=1)


def _oci11_query(reply: bytes) -> tuple[list, list, int]:
    # sqlplus's reply to a query as the client's 11g and 10g native readers
    # read it: the columns' names, the rows and the status's code.
    (columns, rest) = tns.decode_oci11_describe(reply)
    (rows, terminal, _) = tns.decode_oci11_rows(rest, columns)
    return (
        [c['column_name'] for c in columns],
        rows,
        tns.decode_oci11_status(terminal)['error_code'],
    )


def _o9i_query(reply: bytes) -> tuple[list, list, int]:
    (columns, rest) = tns.decode_9i_oall8_describe(reply)
    (rows, terminal, _) = tns.decode_9i_oall8_exec_response(rest, columns)
    status = tns.decode_9i_oall8_status(terminal)
    assert status is not None
    return ([c['column_name'] for c in columns], rows, status['code'])


def _o8i_query(reply: bytes) -> tuple[list, list, int]:
    (columns, rest) = tns.decode_8i_dcb_describe(reply)
    (rows, terminal, _) = tns.decode_8i_exec_response(rest, columns)
    status = tns._o8i_status(terminal)
    assert status is not None
    return ([c['column_name'] for c in columns], rows, status['code'])


def _o8i_column(data_type: int, values: list) -> Callable[[], bytes]:
    # A one-column query's reply to sqlplus 8.1.7, a row per value.
    return lambda: tns.encode_query_response_oci(
        [_column(b'C', data_type, 4000)], [(value,) for value in values], sequence=1
    )


def _o8i_cells(reply: bytes) -> list:
    # The one column's cells of an 8i reply, a LOB as True: its locator is the
    # Mirror's own.
    return [True if hasattr(cell, 'raw') else cell for (cell,) in _o8i_query(reply)[1]]


def _o7_rows(cells: list[list[bytes]]) -> bytes:
    # A 9i fetch's rows and the end of the fetch after them.
    rows = tns.encode_o7_rows(cells, len(cells[0]), len(cells))
    return rows + tns.encode_fv2_error(1403, '')


# The columns a 9i fetch's reader is given, as its describe left them.
_O7_BLOB_COLUMNS = [{'data_type': TNS_TYPE_BLOB, 'column_name': b'B'}]
_O7_TEXT_COLUMNS = [
    {'data_type': TNS_TYPE_VARCHAR, 'column_name': b'S', 'data_length': 10},
    {'data_type': TNS_TYPE_VARCHAR, 'column_name': b'T', 'data_length': 10},
    # Past 252 bytes, in chunks of 255 (#2983).
    {'data_type': TNS_TYPE_VARCHAR, 'column_name': b'U', 'data_length': 300},
    {'data_type': TNS_TYPE_VARCHAR, 'column_name': b'V', 'data_length': 300},
]
_O7_LONG_COLUMNS = [{'data_type': TNS_TYPE_LONG, 'column_name': b'L'}]


def _oci_read(body: bytes) -> dict[str, Any]:
    fields = tns._oci_lobops_read(body)
    assert fields is not None
    return fields


ROWS = (
    Row(
        name='a marker',
        schema='_MARKER',
        write=lambda: tns.encode_marker_body(TNS_MARKER_TYPE_RESET),
        read=tns.decode_marker_type,
        expected=TNS_MARKER_TYPE_RESET,
        field_versions=(FIELD_VERSION_11_2,),
    ),
    Row(
        name='an ACCEPT with a large SDU',
        schema='_ACCEPT_HEAD',
        write=lambda: tns.encode_accept_body(
            TNS_VERSION_MIN_LARGE_SDU, 0, 65535 * 2, 65535 * 4, 0, 1, 0, 0x8000
        ),
        read=lambda body: {
            key: tns.decode_accept_body(body)[key] for key in ('sdu', 'tdu', 'flags2')
        },
        expected={'sdu': 65535 * 2, 'tdu': 65535 * 4, 'flags2': 0x8000},
        field_versions=(FIELD_VERSION_11_2,),
    ),
    Row(
        name='an ACCEPT with a 16-bit SDU',
        schema='_ACCEPT_HEAD',
        write=lambda: tns.encode_accept_body(
            TNS_VERSION_MIN_LARGE_SDU - 1, 0, 8192, 32767, 0, 1, 0
        ),
        read=lambda body: {
            key: tns.decode_accept_body(body)[key] for key in ('sdu', 'tdu')
        },
        expected={'sdu': 8192, 'tdu': 32767},
        field_versions=(FIELD_VERSION_10_2,),
    ),
    Row(
        name='a PRO',
        schema='_PRO',
        write=_pro,
        read=lambda reply: (
            tns.decode_token_pro(reply)['banner'],
            tns.decode_token_pro(reply)['compile_caps'],
        ),
        expected=(b'x86_64/Linux 2.4.xx', bytes([6] * 40)),
        field_versions=(FIELD_VERSION_11_2,),
    ),
    Row(
        name='an error from 10g',
        schema='_OER_HEAD',
        write=lambda: tns.encode_error(942, 'ORA-00942: table or view does not exist'),
        read=tns.decode_error_reply,
        expected=(942, 'ORA-00942: table or view does not exist'),
        field_versions=(FIELD_VERSION_10_2, *_FROM12),
    ),
    Row(
        name="9i's FILE_OPEN reply",
        schema='_O7_LOBOPS_REPLY',
        write=lambda: tns.encode_o7_lobops_reply(b'\x00\x05' + bytes(5), 0),
        read=tns.decode_fv2_opened_locator,
        expected=b'\x00\x05' + bytes(5),
        field_versions=_PRE10,
    ),
    Row(
        name="9i's GET_LENGTH reply",
        schema='_O7_LOBOPS_REPLY',
        write=lambda: (
            tns.encode_o7_lobops_reply(b'\x00\x05' + bytes(5), 70000)
            + tns.encode_fv2_error(0, '')
        ),
        read=tns.decode_fv2_lob_getlen,
        expected=70000,
        field_versions=_PRE10,
    ),
    Row(
        name="8i's READ reply",
        schema='_O7_LOBOPS_REPLY',
        write=lambda: tns.encode_lob_read_response_oci(
            _BLOB, len(_BLOB), is_clob=False, sequence=1
        ),
        read=lambda reply: tns.decode_8i_lob_read(reply)[0],
        expected=_BLOB,
        field_versions=_PRE10,
        o8i=True,
    ),
    Row(
        name="11g OCI's READ reply",
        schema='_LOB_READ_REPLY',
        write=lambda: tns.encode_lob_read_response_oci(
            _BLOB, len(_BLOB), is_clob=False, sequence=1
        ),
        read=lambda reply: tns.decode_oci11_lob_read(reply, _OCI_BLOB_LOCATOR)[0],
        expected=_BLOB,
        field_versions=_PRE12,
    ),
    Row(
        name='a thin READ reply',
        schema='_LOB_READ_REPLY',
        write=lambda: tns.encode_lob_read_response_thin(_BLOB, locator=_THIN_LOCATOR),
        read=_thin_lob_read,
        expected=_BLOB,
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name='a refusal',
        schema='_REFUSE',
        write=lambda: tns.encode_refuse_body(
            4, 0, tns.encode_refuse_descriptor(12514, 0x0B200200)
        ),
        read=tns.decode_refuse,
        expected=12514,
        field_versions=(FIELD_VERSION_11_2,),
    ),
    Row(
        name="9i's version reply",
        schema='_FV2_VERSION_REPLY',
        write=lambda: tns.encode_fv2_version_reply(_BANNER, _RELEASE_9204),
        read=tns.decode_fv2_version,
        expected=_RELEASE_9204,
        field_versions=_PRE10,
    ),
    Row(
        name="9i's OOPEN reply",
        schema='_O7_OPENED',
        write=lambda: tns.encode_o7_opened(300),
        read=tns.decode_fv2_opened_cursor,
        expected=300,
        field_versions=_PRE10,
    ),
    Row(
        name="8i's OSESSKEY reply",
        schema='_PRE10_AUTH_REPLY',
        write=lambda: tns.encode_o3logon_sesskey_oci(_KEY.hex().upper().encode()),
        read=tns.parse_8i_auth_sesskey,
        expected=_KEY,
        field_versions=_PRE10,
        o8i=True,
    ),
    Row(
        name="native 9i's OSESSKEY reply",
        schema='_PRE10_AUTH_REPLY',
        write=lambda: tns.encode_o3logon_sesskey_oci(_KEY.hex().upper().encode()),
        read=tns.parse_oall8_auth_sesskey,
        expected=_KEY,
        field_versions=_PRE10,
    ),
    Row(
        name="a CREATE_TEMP's reply below 12.1",
        schema='_CREATE_TEMP_REPLY_PRE12',
        write=lambda: tns.encode_create_temp_response(_LOCATOR),
        read=lambda reply: tns.decode_create_temp_reply(reply)[0],
        expected=_LOCATOR,
        field_versions=_PRE12,
    ),
    Row(
        name="a CREATE_TEMP's reply from 12.1",
        schema='_CREATE_TEMP_RESPONSE',
        write=lambda: tns.encode_create_temp_response(_LOCATOR),
        read=lambda reply: tns.decode_create_temp_response(reply)[0],
        expected=_LOCATOR,
        field_versions=_FROM12,
    ),
    # Read through decode_packet's token loop, as an execute's reply is.
    Row(
        name="a CURRENT_SCHEMA change's return parameters",
        schema='_RPA_BLOCK',
        write=lambda: _session_state('HR'),
        read=lambda reply: _token_loop(reply)[:2],
        expected=([_SCN, 0, 5, 2, 0, 0], {168: 'HR', 169: None}),
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name="a CURRENT_SCHEMA change's SYNC piggyback",
        schema='_SYNC',
        write=lambda: _session_state('HR'),
        read=lambda reply: _token_loop(reply)[:2],
        expected=([_SCN, 0, 5, 2, 0, 0], {168: 'HR', 169: None}),
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name="an EDITION change's SYNC piggyback",
        schema='_SYNC',
        write=lambda: _session_state('ED1', key=tns._STATE_KEY_EDITION),
        read=lambda reply: _token_loop(reply)[:2],
        expected=([_SCN, 0, 5, 2, 0, 0], {172: 'ED1'}),
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name="an array DML's row counts",
        schema='_ROWCOUNTS_BLOCK',
        write=lambda: tns.encode_rowcounts_block([3, 0, 7]) + tns.encode_status(),
        read=lambda reply: _token_loop(reply, rowcounts=True)[2],
        expected=[3, 0, 7],
        field_versions=(*_PRE12, *_FROM12),
    ),
    # Implicit results are 12.1's: the Mirror refuses them below.
    Row(
        name="a PL/SQL block's implicit result",
        schema='_IMPLICIT_RESULTS',
        write=lambda: (
            tns.encode_implicit_results([(_IMPLICIT_COLUMNS, 7)]) + tns.encode_status()
        ),
        read=_implicit_results,
        expected=[(7, [(b'N', TNS_TYPE_NUMBER), (b'S', TNS_TYPE_VARCHAR)])],
        field_versions=_FROM12,
    ),
    Row(
        name="a PL/SQL block's two implicit results",
        schema='_IMPLICIT_RESULTS',
        write=lambda: (
            tns.encode_implicit_results(
                [(_IMPLICIT_COLUMNS, 7), (_IMPLICIT_COLUMNS[1:], 8)]
            )
            + tns.encode_status()
        ),
        read=_implicit_results,
        expected=[
            (7, [(b'N', TNS_TYPE_NUMBER), (b'S', TNS_TYPE_VARCHAR)]),
            (8, [(b'S', TNS_TYPE_VARCHAR)]),
        ],
        field_versions=_FROM12,
    ),
    # The end-of-response marker after it ends the response unread.
    Row(
        name="a logoff's reply",
        schema='_STA',
        write=tns.encode_logoff_status_thin,
        read=_call_status,
        expected=((True, (None, [], [], None)), [1, 0]),
        field_versions=(*_PRE12, *_FROM12),
    ),
    # Requests: the client writes, the Mirror reads (#2970).
    Row(
        name="a packet's header, large",
        schema='_PACKET_HEADER_LARGE',
        write=lambda: tns._packet_header(70000, TNS_DATA, True),
        read=lambda header: tns.decode_packet_header(header, True),
        expected={'size': 70000, 'type': TNS_DATA, 'flags': 0, 'header_checksum': 0},
        field_versions=(FIELD_VERSION_12_1,),
    ),
    Row(
        name="a packet's header, legacy",
        schema='_PACKET_HEADER_LEGACY',
        write=lambda: tns._packet_header(8000, TNS_DATA, False),
        read=lambda header: tns.decode_packet_header(header, False),
        expected={
            'size': 8000,
            'checksum': 0,
            'type': TNS_DATA,
            'flags': 0,
            'header_checksum': 0,
        },
        field_versions=(FIELD_VERSION_9_2, FIELD_VERSION_11_2),
    ),
    Row(
        name="a DATA packet's flags",
        schema='_DATA_FLAGS',
        write=lambda: bytes(8) + tns.encode_data_flags(0x0840),
        read=tns.decode_data_flags,
        expected=0x0840,
        field_versions=(FIELD_VERSION_11_2,),
    ),
    Row(
        name='a CONNECT',
        schema='_CONNECT_HEAD',
        write=lambda: tns.encode_dictionary_login(
            {'type': 0, 'env': _ENV, 'sdu': 8192}
        ),
        read=lambda body: {
            key: tns.decode_connect_head(body)[key]
            for key in ('version', 'lowest_version', 'sdu16', 'tdu16')
        },
        expected={'version': 319, 'lowest_version': 300, 'sdu16': 8192, 'tdu16': 8192},
        field_versions=(FIELD_VERSION_11_2,),
    ),
    Row(
        name="a DTY request's head",
        schema='_DTY_REQUEST_HEAD',
        write=lambda: tns.encode_dictionary_dty(
            {'type': 0, 'field_version': FIELD_VERSION_12_1, 'req': 'AL32UTF8'}
        ),
        read=lambda dty: _dty_head(dty)['compile_caps'],
        expected=tns.capability_arrays(FIELD_VERSION_12_1)[0],
        field_versions=(FIELD_VERSION_12_1,),
    ),
    Row(
        name="a DTY request's runtime capabilities",
        schema='_DTY_REQUEST_RUNTIME',
        write=lambda: tns.encode_dictionary_dty(
            {'type': 0, 'field_version': FIELD_VERSION_12_1, 'req': 'AL32UTF8'}
        ),
        read=lambda dty: _dty_head(dty)['runtime_caps'],
        expected=tns.capability_arrays(FIELD_VERSION_12_1)[1],
        field_versions=(FIELD_VERSION_12_1,),
    ),
    Row(
        name="a piggyback's head",
        schema='_PIGGYBACK_HEAD',
        write=lambda: tns.encode_alter_session_piggyback(3, _fv(), 'HIGH') + _NEXT,
        read=lambda body: _piggyback(body)[::2],
        expected=(TNS_FUNC_ALTER_SESSION, _NEXT),
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name='a close of cursors, piggybacked',
        schema='_CLOSE_CURSORS',
        write=lambda: tns.encode_close_cursors_piggyback(3, _fv(), [5, 6]) + _NEXT,
        read=_piggyback,
        expected=(TTI_OCCA, [5, 6], _NEXT),
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name="native 11g's close of cursors",
        schema='_CLOSE_CURSORS',
        write=lambda: tns.encode_oci11_close_cursors(3, [5, 6]) + _NEXT,
        read=tns.strip_oci_piggyback,
        expected=_NEXT,
        field_versions=(FIELD_VERSION_11_2,),
    ),
    Row(
        name="8i's close of cursors",
        schema='_CLOSE_CURSORS',
        write=lambda: tns.encode_8i_close_cursors(3, [5, 6]) + _NEXT,
        read=tns.strip_oci_piggyback,
        expected=_NEXT,
        field_versions=_PRE10,
        o8i=True,
    ),
    Row(
        name='an ALTER SESSION piggyback',
        schema='_PIG_ALTER_SESSION',
        write=lambda: tns.encode_alter_session_piggyback(3, _fv(), 'HIGH') + _NEXT,
        read=_piggyback,
        expected=(TNS_FUNC_ALTER_SESSION, [('TXN_PRIORITY', 'HIGH')], _NEXT),
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name='an application-context piggyback',
        schema='_PIG_APP_CONTEXT',
        write=lambda: (
            tns.encode_app_context_piggyback(
                3, _fv(), b'NS', [(b'K', b'V'), (b'K2', b'')]
            )
            + _NEXT
        ),
        read=_piggyback,
        expected=(TNS_FUNC_APP_CONTEXT, ('NS', {'K': 'V', 'K2': ''}), _NEXT),
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name='an end-to-end piggyback from 12.1',
        schema='_PIG_END_TO_END',
        write=lambda: tns.encode_end_to_end_piggyback(3, _fv(), _E2E) + _NEXT,
        read=_piggyback,
        expected=(TNS_FUNC_SET_END_TO_END_ATTR, _E2E, _NEXT),
        field_versions=_FROM12,
    ),
    Row(
        name='an end-to-end piggyback below 12.1',
        schema='_PIG_END_TO_END_10',
        write=lambda: tns.encode_end_to_end_piggyback(3, _fv(), _E2E) + _NEXT,
        read=_piggyback,
        expected=(
            TNS_FUNC_SET_END_TO_END_ATTR,
            {key: value for key, value in _E2E.items() if key != 'dbop'},
            _NEXT,
        ),
        field_versions=_PRE12,
    ),
    Row(
        name='a session-state piggyback',
        schema='_PIG_SESSION_STATE',
        write=lambda: (
            tns.encode_session_state_piggyback(
                3, _fv(), TNS_SESSION_STATE_REQUEST_BEGIN
            )
            + _NEXT
        ),
        read=_piggyback,
        expected=(
            TNS_FUNC_SESSION_STATE,
            TNS_SESSION_STATE_REQUEST_BEGIN | TNS_SESSION_STATE_EXPLICIT_BOUNDARY,
            _NEXT,
        ),
        field_versions=_FROM12,
    ),
    Row(
        name="a pipeline's begin",
        schema='_PIG_PIPELINE_BEGIN',
        write=lambda: tns.encode_pipeline_begin(3, _fv(), 9, 2) + _NEXT,
        read=_piggyback,
        expected=(TNS_FUNC_PIPELINE_BEGIN, 2, _NEXT),
        field_versions=(FIELD_VERSION_23_4,),
    ),
    Row(
        name='an execute',
        schema='_ALL8',
        write=lambda: tns.encode_dictionary_exec(_exec_dict(_SQL)),
        read=lambda payload: tns.parse_exec(payload).sql,
        expected=_SQL,
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name="native 10g's and 11g's execute",
        schema='_ALL8_HEAD',
        write=lambda: tns.encode_oci11_execute(3, _SQL.encode(), 3, FieldVersion=_fv()),
        read=lambda payload: tns.parse_exec_oci(payload).sql,
        expected=_SQL,
        field_versions=_PRE12,
    ),
    Row(
        name='a fetch',
        schema='_FETCH',
        write=lambda: tns.encode_dictionary_fetch(
            {'seq': 3, 'cursor': 2, 'fetch': 15, 'field_version': _fv()}
        ),
        read=lambda payload: astuple(tns.parse_fetch(payload)),
        expected=(2, 15),
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name="native 10g's and 11g's fetch",
        schema='_FETCH',
        write=lambda: tns.encode_oci11_fetch(3, 2, 15),
        read=lambda payload: (
            tns.fetch_cursor_oci(payload),
            tns.parse_fetch_oci(payload),
        ),
        expected=(2, 15),
        field_versions=_PRE12,
    ),
    Row(
        name="an AUTH's head",
        schema='_AUTH_HEAD',
        write=lambda: tns.encode_dictionary_auth(_auth_dict())[0],
        read=lambda payload: {
            key: tns.decode_auth_head(payload, _fv())[0][key]
            for key in ('subtype', 'seq', 'user')
        },
        expected={'subtype': TTI_AUTH, 'seq': 1, 'user': b'PYO'},
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name='a CREATE_TEMP below 12.1',
        schema='_LOBOPS_CREATE_TEMP',
        write=lambda: tns.encode_dictionary_lobops(_create_temp_dict()),
        read=lambda body: astuple(tns.parse_lobops_request(body)),
        expected=('create_temp', True, b'', b'', 1, 0),
        field_versions=_PRE12,
    ),
    Row(
        name='a CREATE_TEMP from 12.1',
        schema='_LOBOPS_REQUEST',
        write=lambda: tns.encode_dictionary_lobops(_create_temp_dict()),
        read=lambda body: astuple(tns.parse_lobops_request(body)),
        expected=('create_temp', True, b'', b'', 1, 0),
        field_versions=_FROM12,
    ),
    Row(
        name='a LOB READ',
        schema='_LOBOPS_REQUEST',
        write=lambda: tns.encode_dictionary_lobops(
            {
                'seq': 3,
                'field_version': _fv(),
                'locator': _LOCATOR,
                'operation': TNS_LOB_OP_READ,
                'source_offset': 5,
                'amount': 10,
            }
        ),
        read=lambda body: astuple(tns.parse_lobops_request(body)),
        expected=('read', False, _LOCATOR, b'', 5, 10),
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name="native 10g's and 11g's LOB READ",
        schema='_LOBOPS_READ',
        write=lambda: tns.encode_oci11_lobop(
            3, _LOCATOR, TNS_LOB_OP_READ, 5, 10, FieldVersion=_fv()
        ),
        read=lambda body: {
            key: _oci_read(body)[key] for key in ('locator', 'source_offset', 'amount')
        },
        expected={'locator': _LOCATOR, 'source_offset': 5, 'amount': 10},
        field_versions=_PRE12,
    ),
    Row(
        name="a two-phase commit's switch",
        schema='_TPC_SWITCH',
        write=lambda: tns.encode_tpc_switch(
            3, _fv(), TNS_TPC_TXN_START, Xid(100, b'gtrid', b'bqual'), 1, 60, None
        ),
        read=lambda body: tns.parse_tpc_switch(body, _fv()),
        expected=(TNS_TPC_TXN_START, 1, 60, b'gtrid'),
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name="a bind's descriptor",
        schema='_OAC',
        write=lambda: tns._thin_bind_oac(
            TNS_TYPE_VARCHAR,
            3,
            4000,
            Charset=AL32UTF8_CHARSET,
            Csfrm=1,
            MaxChars=100,
            Oaccolid=_fv() >= FIELD_VERSION_12_2,
        ),
        read=lambda oac: _oac_fields(
            tns._decode_oac_walk(oac, oaccolid=_fv() >= FIELD_VERSION_12_2)
        ),
        expected=(TNS_TYPE_VARCHAR, 4000, AL32UTF8_CHARSET, 1, b''),
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name="native 10g's and 11g's bind descriptor",
        schema='_OAC',
        write=lambda: tns._native_bind_oac(
            TNS_TYPE_VARCHAR, 3, 4000, AL32UTF8_CHARSET, 1
        ),
        read=lambda oac: tns._oci_bind_descriptors(oac, 1)[0],
        expected=[(TNS_TYPE_VARCHAR, 4000, b'', 1)],
        field_versions=_PRE12,
    ),
    Row(
        name='a CLOB bound by its locator',
        schema='_LOB_BIND',
        write=lambda: tns.encode_token_rxd(TempLob(_LOCATOR, False)) + _NEXT,
        read=lambda value: _temp_lob_bind(
            tns._read_bind_value(TNS_TYPE_CLOB, 1, value)
        ),
        expected=(_LOCATOR, False, _NEXT),
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name="a VECTOR's bind",
        schema='_NATIVE_BIND',
        write=lambda: tns._native_lob_bind_value(_IMAGE) + _NEXT,
        read=tns._read_native_bind,
        expected=(_IMAGE, _NEXT),
        field_versions=(FIELD_VERSION_23_4,),
    ),
    Row(
        name="a REF CURSOR's IN bind",
        schema='_REFCURSOR_BIND',
        write=lambda: tns._refcursor_bind_value(SimpleNamespace(id=3)) + _NEXT,
        read=lambda value: tns._read_bind_value(TNS_TYPE_REFCURSOR, 0, value),
        expected=(3, _NEXT),
        field_versions=(*_PRE12, *_FROM12),
    ),
    # 9i's calls, as the Mirror reads ojdbc14's.
    Row(
        name="9i's describe",
        schema='_O7_DESCRIBE_CALL',
        write=lambda: tns.encode_o7_describe(3, 7),
        read=tns.decode_o7_cursor_call,
        expected=7,
        field_versions=_PRE10,
    ),
    Row(
        name="9i's close",
        schema='_O7_CURSOR_CALL',
        write=lambda: tns.encode_o7_close(3, 7),
        read=tns.decode_o7_cursor_call,
        expected=7,
        field_versions=_PRE10,
    ),
    Row(
        name="9i's free of a cursor",
        schema='_O7_CURSOR_CALL',
        write=lambda: tns.encode_o7_free(3, 7),
        read=tns.decode_o7_cursor_call,
        expected=7,
        field_versions=_PRE10,
    ),
    Row(
        name="9i's LOB READ",
        schema='_O7_LOBOPS',
        write=lambda: tns._encode_o7_lobop(3, _O7_LOCATOR, TNS_LOB_OP_READ, 5, 10),
        read=lambda body: {
            key: tns.decode_o7_lobops(body)[key]
            for key in ('operation', 'locator', 'short_source_offset', 'short_amount')
        },
        expected={
            'operation': TNS_LOB_OP_READ,
            'locator': _O7_LOCATOR,
            'short_source_offset': 5,
            'short_amount': 10,
        },
        field_versions=_PRE10,
    ),
    Row(
        name="8i's LOB READ",
        schema='_O7_LOBOPS',
        write=lambda: tns._encode_o7_lobop(
            3, _O7_LOCATOR, TNS_LOB_OP_READ, 5, 10, O8i=True
        ),
        read=lambda body: {
            key: _oci_read(body)[key] for key in ('locator', 'source_offset', 'amount')
        },
        expected={'locator': _O7_LOCATOR, 'source_offset': 5, 'amount': 10},
        field_versions=_PRE10,
        o8i=True,
    ),
    Row(
        name="9i's bind descriptor",
        schema='_O7_OAC',
        write=lambda: tns.encode_o7_parse(3, 'select :1 from dual', Binds=['x']),
        read=lambda body: [
            (oac['data_type'], oac['csfrm'])
            for oac in tns.decode_o7_all7(body)['binds']
        ],
        expected=[(TNS_TYPE_VARCHAR, 1)],
        field_versions=_PRE10,
    ),
    # A query's replies, and the rest of each form's (#2970).
    Row(
        name="a query's describe and rows",
        schema='_DESCRIBE_BODY',
        write=lambda: tns.encode_query_response(_QUERY_COLUMNS, _QUERY_ROWS),
        read=_thin_query,
        expected=(_QUERY_NAMES, _QUERY_ROWS_READ),
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name='a ROWID cell',
        schema='_ROWID_CELL',
        write=lambda: _thin_cell_reply(_column(b'R', TNS_TYPE_RID, 18), _ROWID),
        read=_thin_cell,
        expected=_ROWID,
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name='a UROWID cell',
        schema='_UROWID_CELL',
        write=lambda: _thin_cell_reply(_column(b'U', TNS_TYPE_UROWID, 4000), _UROWID),
        read=_thin_cell,
        expected=_UROWID,
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name='a LONG cell, past one chunk',
        schema='_LONG_CELL',
        write=lambda: _thin_cell_reply(_column(b'L', TNS_TYPE_LONG, 0), _LONG),
        read=_thin_cell,
        expected=_LONG,
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name='a CURSOR(...) cell',
        schema='_REFCURSOR_OUT',
        write=lambda: _thin_cell_reply(
            _column(b'C', TNS_TYPE_REFCURSOR, 0),
            tns.NestedCursor(columns=_QUERY_COLUMNS, cursor_id=7),
        ),
        read=lambda reply: (
            _thin_cell(reply)['cursor_id'],
            [c['column_name'] for c in _thin_cell(reply)['row_format']],
        ),
        expected=(7, _QUERY_NAMES),
        field_versions=(*_PRE12, *_FROM12),
    ),
    Row(
        name="a pipelined call's reply",
        schema='_RESPONSE_TOKEN',
        write=lambda: (
            tns.encode_response_token(5) + tns.encode_status(rowcount=3, cursor_id=4)
        ),
        read=lambda reply: _call_status(reply)[0][2:4],
        expected=(4, (3, [])),
        field_versions=_FROM12,
    ),
    Row(
        name="a PL/SQL block's OUT binds",
        schema='_IOV',
        write=lambda: tns.encode_out_bind_response_thin(
            [
                tns.ScalarOutBind(7, TNS_TYPE_NUMBER),
                tns.ScalarOutBind('x', TNS_TYPE_VARCHAR),
            ],
            directions=[TNS_BIND_DIR_OUTPUT, TNS_BIND_DIR_INPUT_OUTPUT],
            cursor_id=3,
        ),
        read=lambda reply: tns.decode_packet(reply, (None, [], [], None))[4][0][
            'directions'
        ],
        expected=[TNS_BIND_DIR_OUTPUT, TNS_BIND_DIR_INPUT_OUTPUT],
        field_versions=(*_PRE12, *_FROM12),
    ),
    # The native forms': sqlplus's replies, as the client's 11g and 10g, 9i
    # and 8i native readers read them. A row shares the status's schemas too
    # (_OCI_OER, _O8I_RPA), and the row header's.
    Row(
        name="native 10g's and 11g's query reply",
        schema='_DESCRIBE_TRAILER',
        write=_oci_query,
        read=_oci11_query,
        expected=(_QUERY_NAMES_OCI, _QUERY_ROWS_READ, 0),
        field_versions=_PRE12,
    ),
    Row(
        name="native 10g's and 11g's describe",
        schema='_DESCRIBE_COLUMNS',
        write=_oci_query,
        read=_oci11_query,
        expected=(_QUERY_NAMES_OCI, _QUERY_ROWS_READ, 0),
        field_versions=_PRE12,
    ),
    Row(
        name="native 10g's and 11g's row header",
        schema='_O9I_RXH',
        write=_oci_query,
        read=_oci11_query,
        expected=(_QUERY_NAMES_OCI, _QUERY_ROWS_READ, 0),
        field_versions=_PRE12,
    ),
    Row(
        name="native 9i's query reply",
        schema='_O9I_DESCRIBE',
        write=_oci_query,
        read=_o9i_query,
        expected=(_QUERY_NAMES_OCI, _QUERY_ROWS_READ, 0),
        field_versions=_PRE10,
    ),
    Row(
        name="8i's query reply",
        schema='_O8I_DESCRIBE',
        write=_oci_query,
        read=_o8i_query,
        expected=(_QUERY_NAMES, _QUERY_ROWS_READ, 0),
        field_versions=_PRE10,
        o8i=True,
    ),
    Row(
        name="8i's cells",
        schema='_O8I_CELL',
        write=_o8i_column(TNS_TYPE_VARCHAR, ['ab', 'x' * 100, None]),
        read=_o8i_cells,
        expected=['ab', 'x' * 100, None],
        field_versions=_PRE10,
        o8i=True,
    ),
    Row(
        name="8i's LONG cells",
        schema='_O8I_LONG_CELL',
        write=_o8i_column(TNS_TYPE_LONG, [_LONG, None]),
        read=_o8i_cells,
        expected=[_LONG, None],
        field_versions=_PRE10,
        o8i=True,
    ),
    Row(
        name="8i's LOB cells",
        schema='_O8I_LOB_CELL',
        write=_o8i_column(TNS_TYPE_BLOB, [b'ab', None]),
        read=_o8i_cells,
        expected=[True, None],
        field_versions=_PRE10,
        o8i=True,
    ),
    Row(
        name="8i's ROWID cells",
        schema='_O8I_ROWID_CELL',
        write=_o8i_column(TNS_TYPE_RID, [_ROWID, None]),
        read=_o8i_cells,
        expected=[_ROWID, None],
        field_versions=_PRE10,
        o8i=True,
    ),
    Row(
        name="8i's UROWID cells",
        schema='_O8I_UROWID_CELL',
        write=_o8i_column(TNS_TYPE_UROWID, [_UROWID, _ROWID, None]),
        read=_o8i_cells,
        expected=[_UROWID, _ROWID, None],
        field_versions=_PRE10,
        o8i=True,
    ),
    Row(
        name="8i's bind prompt",
        schema='_O8I_IOV',
        write=lambda: tns.encode_o8i_bind_request(2),
        read=lambda reply: tns.decode_fv2_bind_directions(reply, O8i=True),
        expected=[TNS_BIND_DIR_INPUT, TNS_BIND_DIR_INPUT],
        field_versions=_PRE10,
        o8i=True,
    ),
    # 9i's, as the Mirror writes ojdbc14's and the client's 9i reader reads them.
    Row(
        name="9i's describe reply",
        schema='_O7_DESCRIBE',
        write=lambda: tns.encode_o7_describe_reply(_QUERY_COLUMNS),
        read=lambda reply: [
            (c['column_name'], c['data_type']) for c in tns.decode_fv2_describe(reply)
        ],
        expected=[(b'N', TNS_TYPE_NUMBER), (b'S', TNS_TYPE_VARCHAR)],
        field_versions=_PRE10,
    ),
    Row(
        name="9i's bind prompt",
        schema='_O7_IOV',
        write=lambda: tns.encode_o7_iov(['OUT', 'IN', 'IN OUT']),
        read=tns.decode_fv2_bind_directions,
        expected=[
            TNS_BIND_DIR_OUTPUT,
            TNS_BIND_DIR_INPUT,
            TNS_BIND_DIR_INPUT_OUTPUT,
        ],
        field_versions=_PRE10,
    ),
    Row(
        name="9i's LOB cells",
        schema='_O7_LOB_CELL',
        write=lambda: _o7_rows(
            [[tns.encode_o7_lob_cell(_O7_LOCATOR)], [tns.encode_o7_lob_cell(None)]]
        ),
        read=lambda reply: (
            [
                None if cell is None else cell.raw
                for (cell,) in tns.decode_fv2_exec_status(reply, _O7_BLOB_COLUMNS)[0]
            ],
            tns.decode_fv2_exec_status(reply, _O7_BLOB_COLUMNS)[1],
        ),
        expected=([_O7_LOCATOR, None], 1403),
        field_versions=_PRE10,
    ),
    Row(
        name="9i's cells",
        schema='_O7_CELL',
        write=lambda: _o7_rows(
            [
                [
                    tns.encode_o7_cell('ab', TNS_TYPE_VARCHAR),
                    tns.encode_o7_cell(None, TNS_TYPE_VARCHAR),
                    tns.encode_o7_cell('u' * 253, TNS_TYPE_VARCHAR),
                    tns.encode_o7_cell('v' * 300, TNS_TYPE_VARCHAR),
                ]
            ]
        ),
        read=lambda reply: tns.decode_fv2_exec_status(reply, _O7_TEXT_COLUMNS)[:2],
        expected=([['ab', None, 'u' * 253, 'v' * 300]], 1403),
        field_versions=_PRE10,
    ),
    Row(
        name="9i's LONG cells",
        schema='_O7_LONG_CELL',
        write=lambda: _o7_rows(
            [[tns.encode_o7_cell(_LONG, TNS_TYPE_LONG)]],
        ),
        read=lambda reply: tns.decode_fv2_exec_status(reply, _O7_LONG_COLUMNS)[:2],
        expected=([[_LONG]], 1403),
        field_versions=_PRE10,
    ),
    Row(
        name="9i's DML status",
        schema='_O7_STATUS_HEAD',
        write=lambda: tns.encode_fv2_status(rows=3, sql_type=2),
        read=tns.decode_fv2_dml_response,
        expected=(3, 0),
        field_versions=_PRE10,
    ),
    # A login's key-value pair (#2992), one past 252 bytes as a long verifier
    # value is: the client writes the AUTH's pairs and reads the server's, the
    # Mirror reads the AUTH's and writes its replies'.
    Row(
        name='a login key-value pair',
        schema='_KEY_VALUE_PAIR',
        write=lambda: tns.encode_kv(b'AUTH_VFR_DATA', bytes(range(256)) * 2, 6949),
        read=lambda reply: tns.decode_kv(reply, 1, [], {}),
        expected=([(b'AUTH_VFR_DATA', bytes(range(256)) * 2)], b''),
        field_versions=_PRE12 + _FROM12,
    ),
    # A BFILE locator's names (#2993): the Mirror mints a locator the client
    # reads, and the client renames a BFILE whose names the Mirror reads.
    Row(
        name='a BFILE locator the Mirror mints',
        schema='_BFILE_NAMES',
        write=lambda: tns.encode_bfile_locator('PYO_DIR', _LONG_FILENAME),
        read=_bfile_names,
        expected=('PYO_DIR', _LONG_FILENAME),
        field_versions=(FIELD_VERSION_23_4,),
    ),
    Row(
        name='a BFILE locator the client renames',
        schema='_BFILE_NAMES',
        write=_renamed_bfile,
        read=tns.decode_bfile_locator,
        expected=('PYO_OTHER_DIR', _LONG_FILENAME),
        field_versions=(FIELD_VERSION_23_4,),
    ),
    # A cached cursor's re-execute (#2991), as the client sends it to a native
    # 10g or 11g session, OCI 11.2's form with the second option word, and the
    # Mirror reads it.
    Row(
        name="a cached cursor's re-execute",
        schema='_EXEC_BY_CURSOR',
        write=lambda: tns.encode_oci11_reexecute(7, 3, ['seven']),
        read=lambda request: tns.parse_exec_by_cursor_oci(request, [TNS_TYPE_VARCHAR]),
        expected=(3, ['seven']),
        field_versions=(FIELD_VERSION_11_2,),
    ),
    # LOB_DATA (#2996), as the Mirror writes a LOB's content in OCI's chunks
    # and the client reads a 9i READ reply's.
    Row(
        name="a LOB's content",
        schema='_LOB_DATA',
        write=lambda: tns._oci_lob_data(_BLOB),
        read=tns.decode_fv2_lob_chunks,
        expected=(_BLOB, True),
        field_versions=_PRE10,
    ),
    # Native encryption's negotiation (#2998): the client's request, whose
    # offers the Mirror reads, and the Mirror's reply, whose choice the client
    # reads. ANO is big-endian whatever the session, so one version stands
    # for them all.
    Row(
        name='a native encryption request',
        schema='_ANO_SUBPACKET',
        write=ano.client_request,
        read=lambda request: ano.offered_algorithm_ids(
            ano.decode_container(request), ano.SERVICE_ENCRYPTION
        ),
        expected=[0]
        + [ano.ENCRYPTION_ALGO_IDS[name] for name in ano.CLIENT_ENCRYPTION_OFFER],
        field_versions=(FIELD_VERSION_11_2,),
    ),
    Row(
        name='a native encryption reply',
        schema='_ANO_HEADER',
        write=lambda: ano.encode_ano_response(17, 5, bytes(256)),
        read=lambda reply: astuple(ano.client_selection(ano.decode_container(reply)))[
            :2
        ],
        expected=(17, 5),
        field_versions=(FIELD_VERSION_11_2,),
    ),
)

# Schemas tns.py compiles both an encoder and a decoder for that only one side
# reaches, so no row can share them (#2970), from an audit of which codecs
# each side's code reaches.
ONE_SIDED = {
    # The client's alone: what the Mirror doesn't serve -- AQ, CQN, two-phase
    # commit's state and context, application continuity, the session's
    # signature -- and messages whose other half only the tests run.
    '_AC_REPLAY_CONTEXT',
    # Native encryption's supervisor service list (#2998): both sides write
    # it, and only the tests read it back.
    '_ANO_UB2_ARRAY',
    '_AQ_ARRAY_CALL',
    '_AQ_ARRAY_ENQ_HEAD',
    '_AQ_ARRAY_ENQ_ITEM',
    '_AQ_ARRAY_HEAD',
    '_AQ_ARRAY_TAIL',
    '_AQ_DEQ',
    '_AQ_DEQ_HEAD',
    '_AQ_ENQ',
    '_AQ_ENQ_REPLY',
    '_AQ_MSG_PROPS',
    '_CONNECT_REST',
    '_CQN_PAYLOAD',
    '_DCB_COLUMN',
    '_EXT_SYNC',
    '_LOB_LOCATOR_REPLY',
    '_LTXID',
    '_NOTIFICATION',
    '_OAC_111',
    '_OBJECT_IMAGE',
    '_OCI111_APP_CONTEXT',
    '_OCI11_APP_CONTEXT',
    '_OS_PID_MTS',
    '_PIG_END_USER_SEC',
    '_RPA_UB4',
    '_SESS_RET',
    '_SESS_SIGNATURE',
    '_SUBSCRIBE_REPLY',
    '_TPC_CHANGE_STATE',
    '_TPC_CONTEXT_REPLY',
    # The Mirror's alone: what it reads from clients other than seerdb --
    # ojdbc14's O3LOGON, python-oracledb's piggybacks, sqlplus's LOB locators
    # -- and what it writes to them alone: the short status tail Oracle sends
    # ojdbc14, not seerdb's client, is one.
    '_LOBOPS_HEAD',
    '_O3LOGON_CALL',
    '_O7_STATUS_SHORT_TAIL',
    '_OCI_DESC_BLOCK',
    '_OCI_DESC_HEAD',
    '_OCI_LOB_LOCATOR',
    '_PIG_FREE_TEMP_LOBS',
    '_PIG_SET_SCHEMA',
}


def _two_way() -> set[str]:
    # The schemas tns.py compiles both an encoder and a decoder for.
    directions: dict[str, set[str]] = {}
    for schema, direction in _COMPILED.values():
        directions.setdefault(schema, set()).add(direction)
    return {schema for schema, found in directions.items() if found == {'enc', 'dec'}}


def _shared_by_rows() -> set[str]:
    # Every schema some row's writer encodes and its reader decodes, not only
    # the one the row names: an error's OER tail rides in the error's row.
    shared: set[str] = set()
    for row in ROWS:
        for session in _sessions(row.field_versions):
            with _recording() as written:
                reply = _at(session, row.o8i, row.write)
            with _recording() as read:
                _at(session, row.o8i, lambda: row.read(reply))
            shared |= {
                schema
                for (schema, direction) in written
                if direction == 'enc' and (schema, 'dec') in read
            }
    return shared


class CrossSideTest(unittest.TestCase):
    def test_every_two_way_schema_is_shared_or_listed(self) -> None:
        (two_way, shared) = (_two_way(), _shared_by_rows())
        # A row marked as a mismatch fails its schema check until both ends
        # share the schema, so it holds the schema's place.
        marked = {row.schema for row in ROWS if row.mismatch is not None}
        self.assertEqual(
            two_way - shared - marked - ONE_SIDED, set(), 'no row shares these'
        )
        self.assertEqual(
            (shared | marked) & ONE_SIDED, set(), 'a row has these: unlist them'
        )
        self.assertEqual(ONE_SIDED - two_way, set(), 'not compiled both ways')

    def test_rows_name_known_schemas(self) -> None:
        schemas = _schema_names()
        for row in ROWS:
            with self.subTest(row.name):
                self.assertIn(row.schema, schemas)

    def test_values_survive(self) -> None:
        for row in ROWS:
            for session in _sessions(row.field_versions):
                with self.subTest(row.name, session=session):
                    reply = _at(session, row.o8i, row.write)
                    self.assertEqual(
                        _at(session, row.o8i, lambda: row.read(reply)), row.expected
                    )

    def test_one_schema(self) -> None:
        for row in ROWS:
            for session in _sessions(row.field_versions):
                with self.subTest(row.name, session=session):
                    with _recording() as written:
                        reply = _at(session, row.o8i, row.write)
                    with _recording() as read:
                        _at(session, row.o8i, lambda: row.read(reply))
                    shared = (row.schema, 'enc') in written and (
                        row.schema,
                        'dec',
                    ) in read
                    if row.mismatch is None:
                        self.assertTrue(
                            shared,
                            f'the writer encoded with {sorted(written)}, '
                            f'the reader decoded with {sorted(read)}',
                        )
                    else:
                        self.assertFalse(
                            shared,
                            f'{row.schema} is shared now: drop the mismatch mark',
                        )


if __name__ == '__main__':
    unittest.main()
