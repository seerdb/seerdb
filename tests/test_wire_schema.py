# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""One message schema, two serialisations (#2064): the messages written from a
schema keep their wire bytes, in both dialects, and decode back."""

from __future__ import annotations

import contextlib
import random
from collections.abc import Iterator

import pytest

from seerdb.common import tns, wire_schema

FIELD_VERSIONS = (6, 7, 24)  # 11g, 12.1, 23ai
LENGTHS = (0, 1, 63, 64, 65, 252, 253, 254, 255, 256, 510, 511, 3026, 70000)
CODECS = (tns._THIN, tns._OCI)


@contextlib.contextmanager
def _field_version(version: int) -> Iterator[None]:
    tokens = (
        tns._ENCODE_FIELD_VERSION.set(version),
        tns._DECODE_FIELD_VERSION.set(version),
    )
    try:
        yield
    finally:
        tns._ENCODE_FIELD_VERSION.reset(tokens[0])
        tns._DECODE_FIELD_VERSION.reset(tokens[1])


def test_the_live_captures_are_written_as_they_were() -> None:
    # 23ai's logoff reply, 18c's answer to sqlplus's ping after a cancel, and
    # 23ai's SYNC reporting transaction priority `low`.
    assert tns.encode_logoff_status_thin() == bytes.fromhex('090101001d')
    assert tns.encode_ping_status_oci(0xFA2F) == bytes.fromhex('09010000002ffa')
    assert tns.encode_sync_piggyback([(204, 'low')]) == bytes.fromhex(
        '17050101100101160103036c6f770001cc00'
    )


def test_a_long_value_is_chunked_as_each_dialect_reads_it() -> None:
    # 253 bytes: thin's 64-byte chunks with a ub1 length below 12.1 and a
    # variable-width one from it; OCI's 255-byte chunks with a ub1 length.
    data = bytes(253)
    with _field_version(6):
        assert tns._bytes_with_length(data) == (
            b'\xfe' + (b'\x40' + bytes(64)) * 3 + b'\x3d' + bytes(61) + b'\x00'
        )
    with _field_version(7):
        assert tns._bytes_with_length(data) == (
            b'\xfe' + (b'\x01\x40' + bytes(64)) * 3 + b'\x01\x3d' + bytes(61) + b'\x00'
        )
    assert tns._oci_value_bytes(data) == b'\xfe\xfd' + data + b'\x00'


@pytest.mark.parametrize('version', FIELD_VERSIONS)
@pytest.mark.parametrize('length', LENGTHS)
def test_values_and_lob_data_decode_back(version: int, length: int) -> None:
    data = random.Random(length).randbytes(length)
    with _field_version(version):
        for codec in CODECS:
            for schema in ((('value', 'v'),), tns._LOB_DATA):
                key = schema[-1][1]
                wire = wire_schema.compile_encoder(schema, codec)({key: data})
                decode = wire_schema.compile_decoder(schema, codec)
                assert decode(wire + b'rest') == ({key: data}, b'rest')


@pytest.mark.parametrize('version', FIELD_VERSIONS)
def test_sync_decodes_back_in_both_dialects(version: int) -> None:
    pairs = [(0x10, 'AMERICAN'), (7, ''), (0x23, 'x' * 300)]
    with _field_version(version):
        for codec, slot in ((tns._THIN, 'text'), (tns._OCI, 'binary')):
            fields = tns._sync_fields(pairs, slot)
            wire = wire_schema.compile_encoder(tns._SYNC, codec)(fields)
            assert wire_schema.compile_decoder(tns._SYNC, codec)(wire) == (
                fields,
                b'',
            )


def test_an_oci_sync_value_past_255_bytes_is_chunked() -> None:
    # A bare ub1 length couldn't frame it, and raised (#2064).
    wire = tns.encode_sync_piggyback_oci([(1, 'y' * 300)])
    (fields, rest) = wire_schema.compile_decoder(tns._SYNC, tns._OCI)(wire)
    assert rest == b''
    assert fields['pairs'][0]['binary'] == b'y' * 300


def test_sta_decodes_back_in_both_dialects() -> None:
    values = {'call_status': 5, 'has_sequence': 1, 'sequence': 0xFA2F}
    for codec in CODECS:
        wire = wire_schema.compile_encoder(tns._STA, codec)(values)
        decode = wire_schema.compile_decoder(tns._STA, codec)
        assert decode(wire, {'has_sequence': 1}) == (values, b'')


def test_tpc_replies_decode_back_in_both_dialects() -> None:
    context = {'app_value': 0, 'context_length': 3, 'context': b'ctx'}
    state = {'value': 4}
    for codec in CODECS:
        for schema, values in (
            (tns._TPC_CONTEXT_REPLY, context),
            (tns._RPA_UB4, state),
        ):
            wire = wire_schema.compile_encoder(schema, codec)(values)
            assert wire_schema.compile_decoder(schema, codec)(wire + b'\x09') == (
                values,
                b'\x09',
            )


def test_a_92_sta_ends_at_the_call_status() -> None:
    # 9.2's, to a thin OALL8 session: no end-to-end sequence, which is 10g's
    # (#2768).
    decode = wire_schema.compile_decoder(tns._STA, tns._THIN)
    assert decode(bytes.fromhex('090105'), {'has_sequence': 0}) == (
        {'call_status': 5, 'has_sequence': 0},
        b'',
    )


def test_an_unknown_field_kind_is_refused() -> None:
    with pytest.raises(ValueError, match='unknown field kind'):
        wire_schema.compile_encoder((('ub3', 'x'),), tns._THIN)


def test_a_decode_hands_each_field_a_view_of_the_message() -> None:
    # GHSA-jhv3-6267-8qhw: each field read the rest of the message as a copy,
    # so a message of many small items took time in the square of its size --
    # an OCI AUTH of 1 MiB about 4 s, before its client had authenticated.
    # Every primitive is now handed a view of the message itself, and the
    # values it reads are bytes of their own.
    seen: list[memoryview] = []

    class _Recording:
        name = 'oci'

        def __getattr__(self, name: str):
            read = getattr(tns._OCI, name)
            if not name.startswith('read_'):
                return read

            def recorded(data):
                seen.append(data)
                return read(data)

            return recorded

    schema = (
        ('const', b'\x03'),
        ('n4', 'count'),
        ('each', 'pairs', 'count', (('n4', 'key'), ('value', 'value'))),
    )
    pairs = [{'key': i, 'value': bytes([i % 251]) * (i % 7)} for i in range(500)]
    data = wire_schema.compile_encoder(schema, tns._OCI)(
        {'count': len(pairs), 'pairs': pairs}
    )
    (values, rest) = wire_schema.compile_decoder(schema, _Recording())(
        data + b'tail', None
    )
    assert [(p['key'], p['value']) for p in values['pairs']] == [
        (p['key'], p['value']) for p in pairs
    ]
    assert all(type(p['value']) is bytes for p in values['pairs'])
    assert rest == b'tail' and type(rest) is bytes
    # The count, then each pair's two fields: every one a view of one message.
    assert len(seen) == 1 + 2 * len(pairs)
    assert all(isinstance(view, memoryview) for view in seen)
    assert len({id(view.obj) for view in seen}) == 1


@pytest.mark.parametrize('version', (6, 24))
def test_fetch_and_exec_by_cursor_decode_back_in_both_dialects(version: int) -> None:
    # Thin sends a call's token number from 23ai, OCI never (#2064).
    fetch = {'seq': 15, 'cursor': 2, 'rows': 15}
    execute = {
        'function': 4,
        'seq': 8,
        'cursor': 3,
        'iterations': 1,
        'options': 0x20,
        'has_options_2': True,
        'options_2': 0,
    }
    # OCI 9.2's re-execute has no second option word (#2991).
    execute_92 = {
        key: value for key, value in execute.items() if key != 'options_2'
    } | {'has_options_2': False}
    with _field_version(version):
        for codec in CODECS:
            token = 0 if codec is tns._THIN and version >= 24 else None
            for schema, fields in (
                (tns._FETCH, fetch),
                (tns._EXEC_BY_CURSOR, execute),
                (tns._EXEC_BY_CURSOR, execute_92),
            ):
                values = fields | {'token_number': token}
                wire = wire_schema.compile_encoder(schema, codec)(values)
                decode = wire_schema.compile_decoder(schema, codec)
                given = {k: v for k, v in fields.items() if k == 'has_options_2'}
                assert decode(wire + b'rest', given) == (values, b'rest')


def test_an_oci_fetch_is_the_thin_fields_at_fixed_width() -> None:
    # Live 11g / 18c: `03 05 0f 02 00 00 00 0f 00 00 00` asks cursor 2 for 15 rows.
    wire = bytes.fromhex('03050f020000000f000000')
    assert tns.parse_fetch_oci(wire) == 15
    with _field_version(6):
        assert tns.encode_dictionary_fetch(
            {'seq': 15, 'cursor': 2, 'fetch': 15, 'field_version': 6}
        ) == bytes.fromhex('03050f0102010f')


@pytest.mark.parametrize('version', FIELD_VERSIONS)
@pytest.mark.parametrize(
    'content', (None, b'', b'x', bytes(252), bytes(253), bytes(600))
)
def test_a_long_cell_decodes_back_in_both_dialects(
    version: int, content: bytes | None
) -> None:
    # Thin's trailer has two indicators, OCI's one (#2064).
    with _field_version(version):
        for codec in CODECS:
            values = {'content': content, 'actual_length': 0, 'return_code': 0}
            if codec is tns._OCI:
                del values['return_code']
            wire = wire_schema.compile_encoder(tns._LONG_CELL, codec)(values)
            decode = wire_schema.compile_decoder(tns._LONG_CELL, codec)
            assert decode(wire) == (values, b'')


def test_the_describe_trailer_is_the_same_fields_in_both_dialects() -> None:
    # OCI's 33 bytes: a lead byte, the 7-byte date in the two-length form, four
    # ub4 flags and the query key's ub4 length; sqlplus 10.2's 29 lack the key.
    # A LOB describe sets the second flag (#405).
    with _field_version(24):
        oci = tns._describe_trailer(oci=True)
        assert oci == b'\x00\x07\x00\x00\x00\x07' + bytes(7) + bytes(16) + bytes(4)
        assert tns._describe_trailer(oci=False) == bytes(6)
        lob = tns._describe_trailer(oci=True, mdbz=8168)
        assert lob[17:21] == (8168).to_bytes(4, 'little')
    with _field_version(4):
        assert len(tns._describe_trailer(oci=True)) == 29
        assert tns._describe_trailer(oci=False) == bytes(5)


def test_a_ref_cursor_value_is_one_schema_with_its_dialects_lead() -> None:
    # A cursor with no columns: the lead, the max row size and the count, the
    # trailer, then the cursor id and the return code.
    with _field_version(24):
        values = {
            'lead': 1,
            'max_row_size': 0,
            'count': 0,
            'columns': [],
            **tns._describe_trailer_values(oci=False),
            'cursor': 300,
            'has_return_code': True,
            'return_code': 0,
        }
        trailer = tns._describe_trailer(oci=False)
        thin = tns._REFCURSOR_OUT_THIN(values)
        assert thin == b'\x01\x00\x00' + trailer + b'\x02\x01\x2c\x00'
        values.update(tns._describe_trailer_values(oci=True), lead=0x4C)
        trailer = tns._describe_trailer(oci=True)
        oci = tns._REFCURSOR_OUT_OCI(values)
        assert oci == b'\x4c' + bytes(8) + trailer + b'\x2c\x01\x00\x00\x00\x00'


def test_a_ref_cursor_value_reads_a_servers_describe_time_and_query_key() -> None:
    # A server fills in the describe time and the query key, each a ub4 length
    # then the value, which python-oracledb skips; the Mirror sends both empty.
    trailer = b'\x01\x07\x07' + bytes(range(7)) + b'\x00' * 4 + b'\x01\x02\x02AB'
    value = b'\x01\x00\x00' + trailer + b'\x02\x01\x2c\x00' + b'TAIL'
    with _field_version(24):
        (cell, rest) = tns._read_refcursor_out(value)
    assert (cell['cursor_id'], cell['row_format'], rest) == (300, [], b'TAIL')


def _columns() -> list:
    from seerdb.common.tns_consts import (
        TNS_TYPE_ADT,
        TNS_TYPE_CHAR,
        TNS_TYPE_NUMBER,
        TNS_TYPE_VARCHAR,
    )

    column = tns.ColumnMeta
    return [
        column(name=b'N', data_type=TNS_TYPE_NUMBER, data_length=22, max_size=22),
        column(name=b'NAME', data_type=TNS_TYPE_VARCHAR, data_length=80, max_size=20),
        column(
            name=b'NC',
            data_type=TNS_TYPE_CHAR,
            data_length=10,
            max_size=5,
            csfrm=2,
            charset=2000,
        ),
        column(
            name=b'XML',
            data_type=TNS_TYPE_ADT,
            data_length=0,
            max_size=0,
            type_schema=b'SYS',
            type_name=b'XMLTYPE',
        ),
    ]


@pytest.mark.parametrize('version', (6, 7, 8, 11, 17))
def test_a_describe_column_decodes_back_in_both_dialects(version: int) -> None:
    # One schema, _DCB_COLUMN, reads what each dialect's encoder writes; the
    # flags its `when`s test aren't on the wire, so the reader is given them,
    # as the encoder was (#2064).
    from seerdb.common.tns_consts import (
        FIELD_VERSION_11_2,
        FIELD_VERSION_12_2,
        FIELD_VERSION_23_1,
    )

    with _field_version(version):
        for col in _columns():
            thin = tns._encode_dcb_column(col, 3)
            given = {
                'has_oaccolid': version >= FIELD_VERSION_12_2,
                'has_position': 1,
                'has_uds': version >= FIELD_VERSION_11_2,
                'has_domain': version >= FIELD_VERSION_23_1,
                'has_annotations': False,
                'has_vector': False,
            }
            decode = wire_schema.compile_decoder(tns._DCB_COLUMN, tns._THIN)
            (fields, rest) = decode(thin, given)
            assert rest == b''
            assert (fields['position'], fields['name']) == (3, col.name)
            assert fields['charset'] == col.charset
            oci = tns._encode_dcb_column_oci(col, 3, first=True)
            typed = tns.oci_is_xmltype(col)
            given = {
                'oci_12c': version >= 7,
                'oci_plain': not typed,
                'has_oaccolid': not typed,
                'has_uds': version >= FIELD_VERSION_11_2,
            }
            decode = wire_schema.compile_decoder(tns._DCB_COLUMN, tns._OCI)
            (fields, rest) = decode(oci, given)
            assert rest == b''
            assert fields['name'] == col.name
            assert fields.get('type_name', b'') == (col.type_name if typed else b'')


def test_an_oci_column_is_48_bytes_ahead_of_its_name_and_8_more_from_12c() -> None:
    # The 11g block ahead of the name is 48 bytes, 56 from the 12c band, and a
    # typed column's is 6 bytes longer: its type id and version, without the
    # zero runs a plain column has (#265, #1282, #2050).
    plain, typed = _columns()[0], _columns()[3]
    for version, ahead in ((6, 48), (7, 56)):
        with _field_version(version):
            for col, extra in ((plain, 0), (typed, 6)):
                block = tns._encode_dcb_column_oci(col, 1, first=False)
                name_at = block.index(bytes([len(col.name)]) + col.name)
                assert name_at == ahead + extra


def test_a_rowid_cell_is_one_schema_in_both_dialects() -> None:
    # Thin: the present indicator and five fields, one unused. OCI: the length
    # 16 and four ub4s -- sqlplus 23.26 against a live 18c (#2017).
    rowid = 'AABAomAAMAAAACLAEr'  # object 264742, file 12, block 139, row 299
    assert tns.encode_rowid_value(rowid, tns._OCI) == bytes.fromhex(
        '10260a04000c0000008b0000002b010000'
    )
    assert tns.encode_rowid_value(rowid) == bytes.fromhex(
        '0a0304 0a26010c0001 8b02 012b'.replace(' ', '')
    )


@pytest.mark.parametrize('version', (6, 7))
def test_text_is_framed_as_each_dialect_frames_it(version: int) -> None:
    # The same up to 252 bytes; past them, OCI's 255-byte chunks with ub1
    # lengths, which sqlplus reads (#2053).
    with _field_version(version):
        for size in (0, 64, 65, 252):
            assert tns._OCI.chr(b'x' * size) == tns._THIN.chr(b'x' * size)
        assert tns._OCI.chr(b'x' * 300) == (
            b'\xfe\xff' + b'x' * 255 + b'\x2d' + b'x' * 45 + b'\x00'
        )


@pytest.mark.parametrize('metadata', (False, True))
def test_a_lob_cell_is_one_schema_in_both_dialects(metadata: bool) -> None:
    # The locator's length, the size and chunk size a client may read, then the
    # locator as a value (#405, #853, #1287).
    values = {
        'locator_length': 6,
        'has_metadata': metadata,
        'size': 3000,
        'chunk_size': 8132,
        'locator': b'\x00locat',
    }
    for codec in CODECS:
        wire = wire_schema.compile_encoder(tns._LOB_CELL, codec)(values)
        decode = wire_schema.compile_decoder(tns._LOB_CELL, codec)
        (fields, rest) = decode(wire, {'has_metadata': metadata})
        assert rest == b''
        assert fields['locator'] == values['locator']
        assert (fields.get('size'), fields.get('chunk_size')) == (
            (3000, 8132) if metadata else (None, None)
        )


def test_an_oci_lob_cell_reads_as_its_captured_lengths() -> None:
    # NULL is the length at zero, all four bytes; a value is 106, then -- to an
    # 11.2 client -- the locator's ub1 length 106 and its zero byte, which a
    # capture reads as a ub2 106 (#405, #1287).
    assert tns.encode_lob_locator_oci(None, True) == bytes(4)
    cell = tns.encode_lob_locator_oci('abc', True)
    assert cell[:6] == bytes.fromhex('6a000000 6a00'.replace(' ', ''))
    assert len(cell) == 4 + 1 + 106


def test_an_object_frame_ends_the_same_way_in_both_dialects() -> None:
    # Each dialect's own head, then the image's length, the TOP_LEVEL flags and
    # the image -- none for a NULL (#116, #2050).
    image = b'\x84\x01\x05\x00\x00'
    thin = tns._encode_object_frame(b'', image)
    (fields, rest) = wire_schema.compile_decoder(tns._OBJECT_FRAME, tns._THIN)(
        thin, {'has_image': True}
    )
    assert rest == b''
    assert (fields['image_length'], fields['flags'], fields['image']) == (5, 1, image)
    with _field_version(7):
        oci = tns._oci_object_frame(bytes(16), image)
        assert oci.endswith(b'\x05\x00\x00\x00' + b'\x01\x00' + b'\x05' + image)
        null = tns._oci_object_frame(bytes(16), None)
        assert null.endswith(b'\x00\x00\x00\x00' + b'\x01\x00')


@pytest.mark.parametrize('version', (6, 24))
def test_close_cursors_is_one_schema_in_both_dialects(version: int) -> None:
    # Thin's pointer flag and variable-width count, OCI's indicator and ub8
    # count, each closed cursor's id; the call behind it untouched (#191, #1517).
    call = bytes.fromhex('035e0799')
    live = bytes.fromhex('116911fe' + 'ff' * 7 + '02' + '00' * 7 + '0300000001000000')
    assert tns.strip_oci_piggyback(live + call) == call
    with _field_version(version):
        thin = tns.encode_close_cursors_piggyback(0x11, version, [3, 1])
        assert tns.skip_close_cursors_piggyback(thin + call) == call
        (fields, _rest) = tns._CLOSE_CURSORS_FROM_OCI(live)
        assert [c['cursor'] for c in fields['cursors']] == [3, 1]


def test_an_oci_lobops_read_is_thins_fields_at_fixed_width() -> None:
    # sqlplus 23.26 against 11g and Mirror-over-PG, and 10.2, whose pointers hold
    # addresses: the 135-byte head, the 106-byte locator, the ub8 amount
    # (#405, #1287, #2123).
    import sys

    sys.path.insert(0, 'tests')
    from test_server_query import _OCI_LOBOPS_READ_NARROW, _OCI_LOBOPS_READ_TWO_CLOBS
    from test_server_session import _OCI_LOB_READ_10_2

    for body, offset, amount in (
        (_OCI_LOBOPS_READ_TWO_CLOBS, 1, 7),
        (_OCI_LOBOPS_READ_NARROW, 51, 50),
        (_OCI_LOB_READ_10_2, 1, 80),
    ):
        (read, rest) = tns._LOBOPS_READ_FROM_OCI(body)
        assert rest == b''
        assert (read['operation'], read['source_length']) == (2, 106)
        assert (read['source_offset'], read['amount']) == (offset, amount)
        assert read['locator'][1:4] == b'\x68\x00\x01'


def test_a_truncated_thin_lobops_says_read_more() -> None:
    # A request spanning packets is parsed short first: Truncated, not a crash.
    with pytest.raises(tns.Truncated):
        tns.parse_lobops_request(b'\x03\x60\x01')


@pytest.mark.parametrize('version', (6, 7, 24))
def test_an_error_message_is_framed_by_each_dialects_value(version: int) -> None:
    # Thin's message is its codec's value, absent on success at every version
    # (#2854); OCI's is its own -- the 333-byte message a live 11g sends sqlplus
    # (#734, #1520).
    message = b'x' * 333
    with _field_version(version):
        assert tns._oer_message(20001, message) == tns._THIN.value(message)
        assert tns._oer_message(0, b'') == b''
    assert tns._oci_error_text(message) == (
        b'\xfe\xff' + message[:255] + b'\x4e' + message[255:] + b'\x00'
    )


def test_an_oci_login_request_is_thins_fields_at_fixed_width() -> None:
    # sqlplus 11.2's and 10.2's OSESSKEY and 11.2's AUTH: 8-byte pointers (10.2
    # writes addresses), ub4 lengths declared at three times the characters, a
    # ub8 pair count, the user as a value (#265, #1764).
    import sys

    sys.path.insert(0, 'tests')
    from test_server_auth import _OCI_AUTH_SEEDED, _OCI_OSESSKEY_10_2

    head = tns.decode_auth_oci_head(_OCI_OSESSKEY_10_2)
    assert (head['subtype'], head['user'], head['user_length']) == (0x76, b'pyo', 9)
    assert all(head[f'pointer_{n}'] for n in (1, 2, 3, 4))
    fields = tns.decode_auth_oci(_OCI_AUTH_SEEDED)
    assert (fields['subtype'], fields['user'], fields['pair_count']) == (
        0x73,
        b'pyo',
        len(fields['pairs']),
    )
    keys = {pair.get('key'): pair for pair in fields['pairs']}
    assert keys[b'AUTH_SESSKEY']['key_length'] == 3 * len(b'AUTH_SESSKEY')
    assert len(keys[b'AUTH_SESSKEY']['value']) == 96  # 48 bytes as hex


@pytest.mark.parametrize('codec', CODECS)
def test_pad_derive_and_n1_decode_back(codec: wire_schema.Codec) -> None:
    # Zeros the other side ignores, a flag worked out from a field read before
    # it, and a byte that thin writes as a universal number.
    schema: wire_schema.Schema = (
        ('u8', 'kind'),
        ('derive', 'big', lambda v: v['kind'] > 1),
        ('when', 'big', (('pad', 3),)),
        ('n1', 'scale'),
    )
    encode = wire_schema.compile_encoder(schema, codec)
    decode = wire_schema.compile_decoder(schema, codec)
    for kind, scale in ((1, 0), (2, 127)):
        wire = encode({'kind': kind, 'big': kind > 1, 'scale': scale})
        assert wire.count(b'\x00') >= (3 if kind > 1 else 0)
        (fields, rest) = decode(wire + b'tail')
        assert (fields['kind'], fields['big'], fields['scale'], rest) == (
            kind,
            kind > 1,
            scale,
            b'tail',
        )
    with pytest.raises(IndexError):
        decode(bytes([2, 0]))


@pytest.mark.parametrize(
    ('name', 'version', 'size'), (('23_26', 11, 49), ('11_2', 6, 41))
)
def test_an_oci_bind_descriptor_is_thins_fields_at_fixed_width(
    name: str, version: int, size: int
) -> None:
    # sqlplus 23.26 and 11.2 binding six variables: 41 bytes each before 12c,
    # 49 from it; the declared length is the buffer, three bytes a character
    # (two for NCHAR), and the form tells the national pair; NUMBER has none
    # (#2064).
    import sys

    sys.path.insert(0, 'tests')
    import test_server_query

    request = getattr(test_server_query, f'_OCI_SIX_BINDS_{name}')
    row = request.index(b'\x07\x03abc')
    rest = request[row - 6 * size : row]
    found = []
    while rest:
        (oac, rest) = tns._OAC_FROM_OCI(rest, {'oci_12c': version >= 7})
        found.append((oac['data_type'], oac['max_length'], oac['csfrm']))
        assert oac['lead'] == 1
    assert found == [
        (1, 21, 1),
        (1, 12000, 1),
        (96, 39, 1),
        (96, 10, 2),
        (1, 18, 2),
        (2, 22, 0),
    ]


@pytest.mark.parametrize('version', (4, 6, 7, 11, 24))  # 10.2 to 23ai
def test_an_oci_describe_reads_back_by_its_own_schema(version: int) -> None:
    # Every column of sqlplus's describe, an XMLTYPE among them, decodes back
    # at each field version the Mirror speaks to sqlplus in (#265, #1764, #2050).
    columns = [
        tns.ColumnMeta(
            name=b'DUMMY',
            data_type=tns.TNS_TYPE_VARCHAR,
            data_length=1,
            max_size=1,
            charset=873,
            csfrm=1,
        ),
        tns.ColumnMeta(
            name=b'DOC',
            data_type=tns.TNS_TYPE_ADT,
            data_length=0,
            max_size=0,
            type_schema=b'SYS',
            type_name=b'XMLTYPE',
        ),
        tns.ColumnMeta(
            name=b'N',
            data_type=tns.TNS_TYPE_NUMBER,
            data_length=22,
            max_size=22,
            precision=5,
            scale=-127,
        ),
    ]
    with _field_version(version):
        back = tns._decode_describe_oci(tns.encode_describe_oci(columns))
    assert [c['name'] for c in back] == [b'DUMMY', b'DOC', b'N']
    assert [c['lead'] for c in back] == [1, 0, 1]
    assert back[0]['charset'] == 873
    assert back[1]['type_name'] == b'XMLTYPE'
    assert (back[2]['precision'], back[2]['scale']) == (5, -127)


@pytest.mark.parametrize('version', (6, 7, 24))
def test_an_oci_oer_decodes_back_at_each_width(version: int) -> None:
    # The OCI OER every status ends on: 136 bytes to 11g, 144 from 12.1, which
    # repeats the error number and adds the row count (#1282, #2064).
    with _field_version(version):
        oer = tns.encode_oci_oer(5, sequence=0x1234, error_code=942, rowcount=9)
    wide = version >= 7
    assert len(oer) == (144 if wide else 136)
    (fields, rest) = tns._OCI_OER_FROM_OCI(
        oer, {'oci_12c': wide, 'oci_pre12c': not wide}
    )
    assert rest == b''
    assert (fields['status'], fields['sequence'], fields['error_code']) == (
        5,
        0x1234,
        942,
    )
    assert fields['marker'] == bytes.fromhex('20f6310a')
    if wide:
        assert (fields['ext_error_code'], fields['rowcount']) == (942, 9)


def test_cstr_and_le2_round_trip_in_both_dialects() -> None:
    # The two codec-independent kinds the TTI_PRO reply needs (_PRO): a
    # NUL-terminated string and a little-endian ub2, both the same bytes
    # whatever the dialect.
    schema: wire_schema.Schema = (('cstr', 'banner'), ('le2', 'charset'))
    for codec in CODECS:
        encode = wire_schema.compile_encoder(schema, codec)
        decode = wire_schema.compile_decoder(schema, codec)
        wire = encode({'banner': b'x86_64/Linux', 'charset': 873})
        assert wire == b'x86_64/Linux\x00\x69\x03'  # 873 == 0x0369, little-endian
        assert decode(wire + b'rest') == (
            {'banner': b'x86_64/Linux', 'charset': 873},
            b'rest',
        )


def test_fixed_size_is_what_both_dialects_write() -> None:
    # Every kind with one width in every dialect, counted, and checked against
    # what each codec actually writes.
    schema: wire_schema.Schema = (
        ('const', b'\x01\x02'),
        ('u8', 'a'),
        ('be2', 'b'),
        ('be4', 'c'),
        ('le2', 'd'),
        ('pad', 3),
        ('bytes', 'e', 5),
        ('derive', 'f', lambda values: values['a']),
    )
    assert wire_schema.fixed_size(schema) == 2 + 1 + 2 + 4 + 2 + 3 + 5
    for codec in CODECS:
        wire = wire_schema.compile_encoder(schema, codec)(
            {'a': 1, 'b': 2, 'c': 3, 'd': 4, 'e': b'12345'}
        )
        assert len(wire) == wire_schema.fixed_size(schema)


@pytest.mark.parametrize(
    'field',
    [
        ('n4', 'x'),
        ('value', 'x'),
        ('bytes', 'x', 'length'),
        ('cstr', 'x'),
        ('raw', 'x'),
        ('when', 'x', (('u8', 'y'),)),
        ('each', 'x', 'count', (('u8', 'y'),)),
        ('only', 'thin', (('u8', 'y'),)),
    ],
)
def test_fixed_size_refuses_a_field_whose_size_varies(field: tuple) -> None:
    with pytest.raises(ValueError, match=repr(field[0])):
        wire_schema.fixed_size((('u8', 'a'), field))


_COUNTED: wire_schema.Schema = (
    ('const', b'\x03\x60'),
    ('ptr', 'p'),
    ('n4', 'a'),
    ('wn4', 'b'),
    ('n8', 'c'),
    ('when', 'p', (('n4', 'x'),)),
    ('bytes', 'd', 'a'),
)


def test_fixed_size_in_a_codec_counts_its_one_width_primitives() -> None:
    # OCI writes its pointers and counts at one width, the wide codec its wn4
    # as a ub8; thin its pointers as one byte but its counts in any width
    # (#3023).
    head = _COUNTED[:5]
    assert wire_schema.fixed_size(head, tns._OCI) == 2 + 8 + 4 + 4 + 8
    assert wire_schema.fixed_size(head, tns._OCI_WIDE) == 2 + 8 + 4 + 8 + 8
    for codec in (tns._OCI, tns._OCI_WIDE):
        wire = wire_schema.compile_encoder(head, codec)(
            {'p': True, 'a': 7, 'b': 2**31, 'c': 2**63}
        )
        assert len(wire) == wire_schema.fixed_size(head, codec)
    with pytest.raises(ValueError, match="'n4'"):
        wire_schema.fixed_size(head, tns._THIN)


def test_offset_is_the_size_of_the_fields_before() -> None:
    assert wire_schema.offset(_COUNTED, 'c', tns._OCI) == 2 + 8 + 4 + 4
    assert wire_schema.offset(_COUNTED, 'c', tns._OCI_WIDE) == 2 + 8 + 4 + 8
    # The `when` that tests `p` doesn't stand for it, and has no fixed size.
    assert wire_schema.offset(_COUNTED, 'p', tns._THIN) == 2
    with pytest.raises(ValueError, match="'when'"):
        wire_schema.offset(_COUNTED, 'd', tns._OCI)
    with pytest.raises(ValueError, match="no field 'z'"):
        wire_schema.offset(_COUNTED, 'z')


def test_n8_rest_is_what_a_codecs_ub8_has_past_its_low_ub4() -> None:
    # A count a 64-bit OCI client writes as a ub8 and 8i or 11.1 reads as a
    # ub4 (#3027): 4 unset bytes in OCI's codec, none in theirs. Read, the
    # bytes are passed over whatever they hold, as sqlplus 9.2 leaves them.
    from seerdb.common.tns import _O8I, _O111, _OCI

    schema: wire_schema.Schema = (('n4', 'count'), ('n8_rest',), ('u8', 'next'))
    for codec, rest in ((_OCI, 4), (_O8I, 0), (_O111, 0)):
        wire = wire_schema.compile_encoder(schema, codec)({'count': 5, 'next': 7})
        assert wire == bytes([5, 0, 0, 0]) + bytes(rest) + b'\x07'
        assert wire_schema.fixed_size(schema, codec) == 4 + rest + 1
        assert wire_schema.offset(schema, 'next', codec) == 4 + rest
    decode = wire_schema.compile_decoder(schema, _OCI)
    assert decode(bytes([5, 0, 0, 0]) + b'\xde\xad\xbe\xef' + b'\x07') == (
        {'count': 5, 'next': 7},
        b'',
    )
    with pytest.raises(ValueError, match='n8_rest'):
        wire_schema.fixed_size((('n8_rest',),))
