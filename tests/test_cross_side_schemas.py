# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""The client and the Mirror read and write each message from one schema (#2960).

#2064 put every message onto a wire schema, but each side moved its own half:
the Mirror's encoder and the client's decoder of one reply could each have a
schema of its own, or one of them none. Each row here names a message both ends
handle, the Mirror's writer, the client's reader, the field versions the pair
meets at, and the schema both should compile from. For each field version the
test checks two things:

- **the values survive:** what the writer was given is what the reader returns.
  A failure is a bug in one end or the other.
- **one schema:** the writer encodes with the row's schema and the reader
  decodes with it. The compiled codecs in :mod:`seerdb.common.tns` are wrapped
  for the call, so the check sees what runs, not what the source names.

A row that doesn't share its schema yet says why in ``mismatch``. Its schema
check then has to fail, so the row whose reader moves onto the schema has its
mark removed in the same change.
"""

from __future__ import annotations

import ast
import contextlib
import contextvars
import inspect
import unittest
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any
from unittest import mock

from seerdb.common import tns, wire_schema
from seerdb.common.tns_consts import (
    FIELD_VERSION_9_2,
    FIELD_VERSION_10_2,
    FIELD_VERSION_11_2,
    FIELD_VERSION_12_1,
    FIELD_VERSION_23_1,
    FIELD_VERSION_23_4,
    TNS_MARKER_TYPE_RESET,
    TNS_TYPE_NUMBER,
    TNS_TYPE_VARCHAR,
    TNS_VERSION_MIN_LARGE_SDU,
)


def _schema_names() -> set[str]:
    return {
        name
        for (name, annotation) in tns.__annotations__.items()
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
_BANNER = b'Oracle9i Enterprise Edition Release 9.2.0.4.0 - Production'
_RELEASE_9204 = 0x09204000
_PRE10 = (FIELD_VERSION_9_2,)
_PRE12 = (FIELD_VERSION_10_2, FIELD_VERSION_11_2)
_FROM12 = (FIELD_VERSION_12_1, FIELD_VERSION_23_1, FIELD_VERSION_23_4)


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
)


class CrossSideTest(unittest.TestCase):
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
