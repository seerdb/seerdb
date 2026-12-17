# SPDX-FileCopyrightText: 2019 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""Offline tests for the OSON (native JSON) decoder.

Each fixture is a real OSON image captured from a live Oracle 21c server for a
known JSON document (see docs/PROTOCOL.md §15). No server is needed to run
these — they pin the decoder against the actual wire format.
"""

import array
import datetime
import json
import unittest
from decimal import Decimal

from seerdb.common.datatypes import IntervalYM
from seerdb.common.oson import OsonError, decode_oson, encode_oson, json_to_text
from seerdb.common.vector import SparseVector

# (label, JSON document, captured OSON image as hex)
FIXTURES = [
    ('null', 'null', 'ff4a5a010016000130'),
    ('true', 'true', 'ff4a5a010016000131'),
    ('false', 'false', 'ff4a5a010016000132'),
    ('num_small', '1', 'ff4a5a010016000321c102'),
    ('num_42', '42', 'ff4a5a010016000321c12b'),
    ('num_neg', '-7', 'ff4a5a0100160004223e5e66'),
    ('num_frac', '3.14', 'ff4a5a010016000422c1040f'),
    ('float_e', '1.5e10', 'ff4a5a010016000422c60233'),
    ('zero', '0', 'ff4a5a01001600022080'),
    ('bigint', '123456789012345', 'ff4a5a010016000b3409c802182e445a02182e'),
    ('str_short', '"hi"', 'ff4a5a0100160003026869'),
    ('str_world', '"world"', 'ff4a5a010016000605776f726c64'),
    ('str_long', '"' + 'x' * 50 + '"', 'ff4a5a01001600343332' + '78' * 50),
    ('str_unicode', '"café—€"', 'ff4a5a010016000c0b636166c3a9e28094e282ac'),
    ('arr_empty', '[]', 'ff4a5a01200600000000020001c000'),
    ('obj_empty', '{}', 'ff4a5a012006000000000200018400'),
    ('obj_one', '{"a":1}', 'ff4a5a012106010002000800002c00000161840101000521c102'),
    (
        'arr_ints',
        '[1,2,3]',
        'ff4a5a01200600000000110000c0030008000b000e21c10221c10321c104',
    ),
    (
        'two_keys',
        '{"k1":10,"k2":20}',
        'ff4a5a012106020006000e000008c100030000026b31026b32840202010008'
        '000b21c10b21c115',
    ),
    (
        'obj_mix',
        '{"hello":"world","n":42,"arr":[1,2,3]}',
        'ff4a5a01210603000c002500001831ab0008000600000568656c6c6f016e03'
        '6172728403030201000b0011001405776f726c6421c12bc003001c001f0022'
        '21c10221c10321c104',
    ),
    (
        'nested',
        '{"a":{"b":[true,null,"x"]}}',
        'ff4a5a012106020004001600002ce500000002016101628401010005840102'
        '000ac00300120013001431300178',
    ),
    (
        'deep_str',
        '{"msg":"the quick brown fox jumps over"}',
        'ff4a5a01210601000400240000020000036d736784010100051e7468652071'
        '7569636b2062726f776e20666f78206a756d7073206f766572',
    ),
    (
        'big_arr',
        json.dumps(list(range(40))),
        'ff4a5a01200600000000c90000c028005200540057005a005d006000630066'
        '0069006c006f007200750078007b007e008100840087008a008d0090009300'
        '960099009c009f00a200a500a800ab00ae00b100b400b700ba00bd00c000c3'
        '00c6208021c10221c10321c10421c10521c10621c10721c10821c10921c10a'
        '21c10b21c10c21c10d21c10e21c10f21c11021c11121c11221c11321c11421'
        'c11521c11621c11721c11821c11921c11a21c11b21c11c21c11d21c11e21c1'
        '1f21c12021c12121c12221c12321c12421c12521c12621c12721c128',
    ),
]


def _norm(value):
    # Oracle NUMBER decodes to Decimal for fidelity; normalise to int/float so
    # the captured docs compare equal to json.loads of the source text.
    if isinstance(value, Decimal):
        i = int(value)
        return i if value == i else float(value)
    if isinstance(value, dict):
        return {k: _norm(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_norm(v) for v in value]
    return value


class TestOsonDecode(unittest.TestCase):
    def test_fixtures(self):
        for label, doc, hexstr in FIXTURES:
            with self.subTest(label=label):
                got = _norm(decode_oson(bytes.fromhex(hexstr)))
                self.assertEqual(got, json.loads(doc))

    def test_a_tree_without_the_0x2000_flag(self):
        # Captured from 23ai 23.26.4 (gvenzl/oracle-free:23-slim), which
        # writes an array or object that JSON_QUERY or dot notation takes out
        # of a JSON column with flags 0x1106, without 0x2000, and keeps the
        # document's field names. A scalar image is the one with 0x0010; these
        # were read as scalars and refused.
        for select, hexstr, expected in (
            (
                "json_query(doc, '$.employees')",
                'ff4a5a01110601000a0000001b000016000009656d706c6f79656573c003'
                '0008000d0015044a6f686e074d617474686577054a616d6573',
                ['John', 'Matthew', 'James'],
            ),
            (
                "json_query(doc, '$.employees')",
                'ff4a5a0111060500280000003a0000163042e6e90000000a00190014001e'
                '09656d706c6f7965657309656d706c6f79656531046e616d650463697479'
                '09656d706c6f79656532c0020006001e840102000b8402040300130018044a'
                '6f686e0544656c6869840105002384020403002b0033074d617474686577'
                '064d756d626169',
                [
                    {'employee1': {'name': 'John', 'city': 'Delhi'}},
                    {'employee2': {'name': 'Matthew', 'city': 'Mumbai'}},
                ],
            ),
            (
                't.doc.employee',
                'ff4a5a01110602000e0000000a000021e60000000908656d706c6f796565'
                '046e616d658401020005044a6f686e',
                {'name': 'John'},
            ),
        ):
            with self.subTest(select=select, expected=expected):
                self.assertEqual(decode_oson(bytes.fromhex(hexstr)), expected)

    def test_bad_magic_raises(self):
        with self.assertRaises(OsonError):
            decode_oson(b'\x00\x01\x02\x03\x04\x05')

    def test_truncated_image_raises_osonerror(self):
        # A structurally short image must raise OsonError, not leak the raw
        # IndexError of an out-of-range read (the SeerODBC fuzzer found the C
        # analog of this as a header overread). Each case is valid magic
        # followed by a header/body cut short at a different point.
        MAGIC = 'ff4a5a01'
        cases = {
            'magic only': MAGIC,
            'tree flag, no header body': MAGIC + '2004',
            'ub4-tree-size flag, header cut short': MAGIC + '3004' + '010005',
            'num_fnames=255, body truncated': MAGIC + '2004' + 'ff' + '000000000000',
            'bare scalar, size overruns': MAGIC + '0000' + '00ff',
        }
        for label, hexstr in cases.items():
            with self.subTest(label=label):
                with self.assertRaises(OsonError):
                    decode_oson(bytes.fromhex(hexstr))

    def test_value_types(self):
        # Spot-check the concrete Python types, not just equality.
        d = decode_oson(
            bytes.fromhex(
                'ff4a5a01210603000c002500001831ab0008000600000568656c6c6f016e03'
                '6172728403030201000b0011001405776f726c6421c12bc003001c001f0022'
                '21c10221c10321c104'
            )
        )
        self.assertEqual(d['hello'], 'world')
        self.assertEqual(d['arr'], [1, 2, 3])
        self.assertIsInstance(d['arr'], list)
        self.assertIsInstance(d, dict)


class TestOsonBoundedDecode(unittest.TestCase):
    # A malformed OSON image must never hang the client (#165). Two unbounded
    # vectors are guarded: an out-of-range container count (a crafted ub4 count
    # would otherwise spin building a multi-billion-entry offset list) and a
    # cyclic / shared node offset (which would otherwise recurse forever or
    # blow up exponentially). Both must raise OsonError promptly.

    def test_oversized_container_count_raises(self):
        # Array nodes with a ub4 count of 0xffffffff, from SeerODBC's fuzz
        # corpus -- these spun decode_oson for >30s before the count bound.
        for hx in (
            'ff4a5a0092fff140ffffffffa5000000250000002500000025000000250000'
            '002500000025000000257fffffda00000025400000250000002500000000000'
            '025b500a9ff',
            'ff4a5a0004a50031ffffffffa5000000250000002500002500004000000460fa'
            '00315e2400ff4a5a5b00c93e3e3e9b9b9b9aa2259b77fe9b9b',
        ):
            with self.subTest(hx=hx[:16]):
                with self.assertRaises(OsonError):
                    decode_oson(bytes.fromhex(hx))

    def test_cyclic_node_offset_raises(self):
        # A tree image whose root array's sole element offset points back to the
        # array itself (offset 0) -- the cycle guard must reject it.
        with self.assertRaises(OsonError):
            decode_oson(bytes.fromhex('ff4a5a01200400000000040000c4010000'))

    def test_invalid_utf8_string_raises_osonerror(self):
        # Bare-scalar image with a 2-byte inline string node of invalid UTF-8
        # (0xff 0xff) -- must raise OsonError, not a raw UnicodeDecodeError (#230).
        with self.assertRaises(OsonError):
            decode_oson(bytes.fromhex('ff4a5a010016000302ffff'))

    def test_object_node_in_scalar_image_raises_osonerror(self):
        # Bare-scalar image whose node is an object container: there is no
        # field-name table, so resolving keys would call None(...) -> TypeError;
        # must raise OsonError instead (#230).
        with self.assertRaises(OsonError):
            decode_oson(bytes.fromhex('ff4a5a01001600058401010000'))


class TestOsonExtendedScalars(unittest.TestCase):
    # Native extended scalar nodes (#69), captured from JSON_SCALAR(<native>)
    # images on 21c. Each is a bare-scalar OSON image (flags 0x0016): a tag byte
    # then a fixed-width Oracle binary value.
    def test_binary_double(self):
        self.assertEqual(
            decode_oson(bytes.fromhex('ff4a5a010016000936bff8000000000000')), 1.5
        )

    def test_binary_float(self):
        self.assertEqual(decode_oson(bytes.fromhex('ff4a5a01001600057fc0200000')), 2.5)

    def test_date(self):
        self.assertEqual(
            decode_oson(bytes.fromhex('ff4a5a01001600083c787c060f010101')),
            datetime.datetime(2024, 6, 15, 0, 0, 0),
        )

    def test_timestamp(self):
        self.assertEqual(
            decode_oson(bytes.fromhex('ff4a5a010016000c39787e060f0d340f2faabe58')),
            datetime.datetime(2026, 6, 15, 12, 51, 14, 799719),
        )

    def test_timestamp_tz(self):
        got = decode_oson(bytes.fromhex('ff4a5a010016000e7c787e060f0d323135cad020143c'))
        self.assertEqual(
            got,
            datetime.datetime(
                2026, 6, 15, 12, 49, 48, 902484, tzinfo=datetime.timezone.utc
            ),
        )

    def test_interval_ds(self):
        self.assertEqual(
            decode_oson(bytes.fromhex('ff4a5a010016000c3e800000023c3c3c80000000')),
            datetime.timedelta(days=2),
        )

    def test_interval_ym(self):
        self.assertEqual(
            decode_oson(bytes.fromhex('ff4a5a01001600063d800000033e')), IntervalYM(3, 2)
        )


class TestOsonBinaryVectorInteger(unittest.TestCase):
    # OSON node tags seerdb did not decode, which crashed the session decoding a
    # real 23ai reply (#826). RAW (binary), the EXTENDED/VECTOR wrapper, and the
    # in-tag integer/number families -- all transcribed from the reference
    # client's own decoder. The 0x3a and 0x7b fixtures are live images captured
    # from 23ai (JSON_SCALAR / JSON_OBJECT), verified against the reference
    # client's decoded value.
    def test_raw_binary_ub2(self):
        # JSON_SCALAR(HEXTORAW('DEADBEEF')): tag 0x3a, ub2 length, then the bytes.
        self.assertEqual(
            decode_oson(bytes.fromhex('ff4a5a01001600073a0004deadbeef')),
            b'\xde\xad\xbe\xef',
        )

    def test_raw_binary_ub4(self):
        # tag 0x3b: RAW with a ub4 length (bare-scalar frame, exercises the path).
        self.assertEqual(
            decode_oson(bytes.fromhex('ff4a5a01001600073b00000002aabb')), b'\xaa\xbb'
        )

    def test_vector_extended(self):
        # JSON_SCALAR(TO_VECTOR('[1.5, 2.5, 3.5]')): tag 0x7b, sub-tag 0x01
        # (VECTOR), ub4 length, then a bare vector image.
        self.assertEqual(
            decode_oson(
                bytes.fromhex(
                    'ff4a5a01001600237b010000001ddb0000160200000003c012388a'
                    'c0059c28bfc00000c0200000c0600000'
                )
            ),
            array.array('f', [1.5, 2.5, 3.5]),
        )

    def test_object_with_raw_int_number(self):
        # JSON_OBJECT('r' VALUE HEXTORAW('AABB'), 'i' VALUE 7, 'n' VALUE 3.14):
        # an object mixing a RAW (0x3a) with integer/number scalars.
        self.assertEqual(
            decode_oson(
                bytes.fromhex(
                    'ff4a5a0131060300060000001700001531c400000004000201720169'
                    '016e8403010302000b001000133a0002aabb21c10822c1040f'
                )
            ),
            {'r': b'\xaa\xbb', 'i': 7, 'n': Decimal('3.14')},
        )

    def test_integer_low_nibble_length(self):
        # tag 0x40-0x5F: integer whose byte length is the low nibble (here 2),
        # then an Oracle number (c1 02 = 1). The server emits this form for some
        # integers; JSON_SCALAR uses the 0x2x form, so this is a hand-framed image
        # exercising the branch as the reference decoder reads it.
        self.assertEqual(decode_oson(bytes.fromhex('ff4a5a010016000342c102')), 1)

    def test_number_low_nibble_length(self):
        # tag 0x60-0x6F: number whose length is (low nibble + 1) bytes (here 2),
        # then an Oracle number (c1 08 = 7).
        self.assertEqual(decode_oson(bytes.fromhex('ff4a5a010016000361c108')), 7)


class TestOsonUb4Offsets(unittest.TestCase):
    # ub4 container value-offsets (#69): oracledb-produced images clear the
    # compact-offset flag (flags 0x2102) and use 4-byte offsets; the ub2 reader
    # used to mis-read them and recurse. Fixtures captured from oracledb native
    # JSON binds on 21c.
    def test_ub4_object(self):
        self.assertEqual(
            decode_oson(
                bytes.fromhex(
                    'ff4a5a012102020004001400002ce50000000201610162a40201020000000c'
                    '000000103402c1023402c103'
                )
            ),
            {'a': 1, 'b': 2},
        )

    def test_ub4_array(self):
        self.assertEqual(
            decode_oson(
                bytes.fromhex(
                    'ff4a5a01210200000000260000e005000000160000001a0000001e0000002200'
                    '0000253402c1023402c1033402c10433017831'
                )
            ),
            [1, 2, 3, 'x', True],
        )

    def test_ub4_object_with_date_and_extended(self):
        # ub4 offsets + the 0x7D DATE tag variant + mixed scalars.
        got = decode_oson(
            bytes.fromhex(
                'ff4a5a01210204000a002b0000133170820000000600030008026264027473'
                '016e0173a40401030204000000160000001b00000023000000273403c10233'
                '7d787c060f0d01013402c10833026869'
            )
        )
        self.assertEqual(
            got,
            {
                'bd': Decimal('1.5'),
                'ts': datetime.datetime(2024, 6, 15, 12, 0, 0),
                'n': 7,
                's': 'hi',
            },
        )


class TestJsonToText(unittest.TestCase):
    # json_to_text serialises a JSON bind value (#50) to text for a string bind.

    def test_basic_types(self):
        self.assertEqual(
            json_to_text({'a': 1, 'b': [True, None]}), '{"a": 1, "b": [true, null]}'
        )

    def test_decimal_integral_and_fractional(self):
        # Integral Decimal stays an exact int; fractional goes through float.
        self.assertEqual(json_to_text({'q': Decimal('3')}), '{"q": 3}')
        self.assertEqual(json_to_text(Decimal('19.99')), '19.99')

    def test_non_ascii_kept_utf8(self):
        # ensure_ascii=False keeps the emoji as UTF-8, not a \\u escape.
        self.assertEqual(json_to_text({'x': 'héllo😀'}), '{"x": "héllo😀"}')

    def test_unserialisable_raises(self):
        with self.assertRaises(TypeError):
            json_to_text({'d': object()})


class TestEncodeOson(unittest.TestCase):
    # encode_oson builds the OSON image for a native JSON bind (#70). It is the
    # inverse of decode_oson, so every encodable value must round-trip through
    # the existing decoder (which is itself pinned to captured server images).

    def _roundtrip(self, value):
        self.assertEqual(decode_oson(encode_oson(value)), value)

    def test_scalars(self):
        for v in (
            None,
            True,
            False,
            42,
            -7,
            1.5,
            'x',
            'scalar',
            Decimal('19.99'),
            'x' * 0x1F,
            'y' * 0x20,
        ):
            with self.subTest(v=v):
                self._roundtrip(v)

    def test_binary_datetime_interval_scalars(self):
        # RAW, datetime, and the two interval types (#826): the OSON re-encoder
        # inverts the decoder so the Mirror round-trips a JSON value from a real
        # server back to a thin client.
        for v in (
            b'\xde\xad\xbe\xef',
            b'',
            datetime.datetime(2026, 6, 15, 12, 30, 45),  # 7-byte (no micro)
            datetime.datetime(2026, 6, 15, 12, 30, 45, 123456),  # 11-byte
            datetime.datetime(  # 13-byte (with zone)
                2026, 6, 15, 12, 30, 45, tzinfo=datetime.timezone.utc
            ),
            datetime.timedelta(days=2, seconds=3661),
            IntervalYM(3, 2),
        ):
            with self.subTest(v=v):
                self._roundtrip(v)
        # A bare date has no JSON type of its own; it decodes back as a datetime.
        self.assertEqual(
            decode_oson(encode_oson(datetime.date(2026, 6, 15))),
            datetime.datetime(2026, 6, 15, 0, 0),
        )
        # A RAW past the 255-byte bare-scalar limit still round-trips inside a
        # container, whose value-offsets are ub2 / ub4.
        self.assertEqual(
            decode_oson(encode_oson({'r': b'\x02' * 300}, allow_wide=True)),
            {'r': b'\x02' * 300},
        )

    def test_vector_scalars(self):
        # A VECTOR inside a JSON document rides the EXTENDED wrapper, and the
        # Mirror re-encodes whatever its own decoder produced: a dense vector as
        # an array.array, a sparse one as a SparseVector (#1114). Both must go
        # back out, or a JSON document holding a sparse vector cannot be served.
        # A SparseVector stores its indices as passed, and the decoder hands
        # back an array('I'), so build the expected values that way.
        for v in (
            array.array('f', [1.5, 2.5, 3.5]),
            array.array('d', [1.5, 2.5]),
            SparseVector(
                16, array.array('I', [1, 3, 5]), array.array('d', [1.5, 0.25, 0.5])
            ),
            SparseVector(8, array.array('I', [0, 7]), array.array('f', [1.0, 2.0])),
        ):
            with self.subTest(v=v):
                self._roundtrip(v)
        # ...and nested in a document, which is the shape a JSON_OBJECT query
        # with a sparse VECTOR column returns.
        self._roundtrip(
            {
                'id': 7732,
                'vector': SparseVector(
                    16,
                    array.array('I', [1, 3, 5]),
                    array.array('d', [1.5, 0.25, 0.5]),
                ),
            }
        )

    def test_bare_scalar_over_255_raises(self):
        # A top-level scalar over 255 bytes cannot ride the bare-scalar image
        # (its value_size is a single byte); the caller falls back to the text cast.
        with self.assertRaises(OsonError):
            encode_oson(b'\x00' * 256)

    def test_objects(self):
        self._roundtrip({'a': 1, 'b': 'hi'})
        self._roundtrip({'price': Decimal('19.99')})
        self._roundtrip({'on': True, 'off': False, 'nil': None})

    def test_arrays(self):
        self._roundtrip([1, 2, 'x', True, None])
        self._roundtrip([])

    def test_nested(self):
        self._roundtrip({'k': [1, {'m': 2}]})
        self._roundtrip([{'a': 1}, {'a': 2}])

    def test_wide_object_roundtrips_via_decode(self):
        # 200 keys still fits the ub1 count; verify both encode and decode.
        self._roundtrip({f'k{i:03d}': i for i in range(200)})

    def test_oversized_falls_back_with_osonerror(self):
        # The bind path relies on these raising so it can use the text cast.
        with self.assertRaises(OsonError):
            encode_oson('x' * 256)  # string past ub1 length
        with self.assertRaises(OsonError):
            encode_oson({f'k{i}': i for i in range(256)})  # > 255 keys
        with self.assertRaises(OsonError):
            encode_oson(list(range(256)))  # > 255 array entries

    def _roundtrip_wide(self, value):
        # allow_wide unlocks the large-document forms the decoder already reads;
        # the encoder is still the exact inverse of decode_oson.
        self.assertEqual(decode_oson(encode_oson(value, allow_wide=True)), value)

    def test_wide_allows_over_255_keys(self):
        # > 255 field names -> ub2 num_fnames + ub2 object count / field-ids.
        self._roundtrip_wide({f'key{i:03d}': i for i in range(300)})

    def test_wide_allows_long_strings(self):
        self._roundtrip_wide({'s': 'x' * 500})  # ub2 string (0x37)
        self._roundtrip_wide({'big': 'y' * 70000})  # ub4 string (0x38) + ub4 tree

    def test_wide_allows_large_arrays(self):
        self._roundtrip_wide(list(range(30000)))  # ub2 count, ub4 tree/offsets
        self._roundtrip_wide(list(range(70000)))  # ub4 count (> 65535 entries)

    def test_wide_allows_mixed_large_document(self):
        self._roundtrip_wide(
            {'a': {'b': {'c': 'z' * 1000}}, 'l': ['s' * 400, 't' * 60000]}
        )

    def test_wide_default_still_byte_identical_for_compact(self):
        # allow_wide must not change the compact form the server sends: a small
        # document encodes byte-for-byte the same with the flag on or off.
        for v in ({'a': 1, 'b': [1, 2, 3]}, [1, 'two', None], 'scalar'):
            with self.subTest(v=v):
                self.assertEqual(encode_oson(v), encode_oson(v, allow_wide=True))

    def test_non_string_key_raises(self):
        with self.assertRaises(OsonError):
            encode_oson({1: 'a'})


class TestDecodeOsonLarge(unittest.TestCase):
    # Large-document decode (#88): strings >255 B and trees >64 KiB. The ub2/ub4
    # string nodes are pinned against a real 10.2-style image captured from 21c;
    # the ub4 tree/count/offset header bytes are written explicitly per the
    # format reverse-engineered from live 21c images (the real ones are >64 KiB,
    # too large to embed — JSONIntegration exercises those against the server).

    def test_ub2_string_node_0x37(self):
        # Captured 21c image for {"s": "x"*500}: object node, value is a 0x37
        # string with a ub2 length (0x01f4 = 500). Prefix is the real captured
        # header/nodes; the 500-byte body is the known 'x' run.
        Resp = (
            bytes.fromhex('ff4a5a01210601000201fc0000820000017384010100053701f4')
            + b'x' * 500
        )
        self.assertEqual(decode_oson(Resp), {'s': 'x' * 500})

    def test_ub4_string_node_0x38(self):
        # 0x38 = string with a ub4 length prefix (used for values >64 KiB);
        # exercised here as a bare scalar with a short body, under the flags
        # every scalar image a server or python-oracledb writes has, 0x0016.
        Resp = bytes.fromhex('ff4a5a010016000a380000000568656c6c6f')
        self.assertEqual(decode_oson(Resp), 'hello')

    def test_ub4_tree_size_count_and_offsets(self):
        # flag 0x1000 -> ub4 tree_size; array node tag 0xf0 -> ub4 count (0x10)
        # + ub4 value-offsets (0x20). A 2-element array [null, null].
        Resp = bytes.fromhex(
            'ff4a5a0130060000000000000f0000'  # hdr: flags 3006, ub4 tree_size=15
            'f0000000020000000d0000000e3030'
        )  # array: 0xf0, count4=2, offs4 13/14, 30 30
        self.assertEqual(decode_oson(Resp), [None, None])


if __name__ == '__main__':
    unittest.main()


class TestOsonVersionThree(unittest.TestCase):
    """Field names longer than 255 bytes ride a second segment (#826).

    Both images are captured from a live 23ai, from a document inserted as JSON
    *text* so the server encoded it. That is the only way version 3 turns up: an
    image the client encoded stays version 1, and a server image whose field
    names are all short does too.
    """

    # {"A" * 256: 6700}
    ONE_LONG = bytes.fromhex(
        'ff4a5a0320060000000100000000010000010200080000c56200000100414141'
        '4141414141414141414141414141414141414141414141414141414141414141'
        '4141414141414141414141414141414141414141414141414141414141414141'
        '4141414141414141414141414141414141414141414141414141414141414141'
        '4141414141414141414141414141414141414141414141414141414141414141'
        '4141414141414141414141414141414141414141414141414141414141414141'
        '4141414141414141414141414141414141414141414141414141414141414141'
        '4141414141414141414141414141414141414141414141414141414141414141'
        '4141414141414141414141414141414141414141414141414141414141840101'
        '000521c244'
    )

    # {"short_name": "Short name", "A" * 256: 6701}
    SHORT_AND_LONG = bytes.fromhex(
        'ff4a5a03210601000b01000000000100000102001700009d00000a73686f7274'
        '5f6e616d65c56200000100414141414141414141414141414141414141414141'
        '4141414141414141414141414141414141414141414141414141414141414141'
        '4141414141414141414141414141414141414141414141414141414141414141'
        '4141414141414141414141414141414141414141414141414141414141414141'
        '4141414141414141414141414141414141414141414141414141414141414141'
        '4141414141414141414141414141414141414141414141414141414141414141'
        '4141414141414141414141414141414141414141414141414141414141414141'
        '4141414141414141414141414141414141414141414141414141414141414141'
        '414141414141414141414184020102000800130a53686f7274206e616d6522c2'
        '4402'
    )

    def test_a_single_long_field_name(self):
        self.assertEqual(self.ONE_LONG[3], 3)  # the version byte, not flags
        self.assertEqual(decode_oson(self.ONE_LONG), {'A' * 256: 6700})

    def test_short_and_long_names_share_one_field_id_space(self):
        # ids 1..num_short index the short segment, the rest the long one. Read
        # as one segment the long name came back as garbage or an IndexError.
        self.assertEqual(
            decode_oson(self.SHORT_AND_LONG),
            {'short_name': 'Short name', 'A' * 256: 6701},
        )

    def test_an_unknown_version_is_refused_not_misread(self):
        # Version 2 is not a format we have seen; decoding it as version 1 walks
        # off into the tree segment and reports a nonsense node tag, which is how
        # version 3 first surfaced (`unsupported OSON node tag 0x73 at offset 0`).
        image = bytearray(self.ONE_LONG)
        image[3] = 2
        with self.assertRaises(OsonError) as caught:
            decode_oson(bytes(image))
        self.assertIn('version 2', str(caught.exception))

    def test_the_encoder_emits_version_3_for_a_long_name(self):
        # Round-trip through our own decoder: the image has to say version 3 and
        # come back equal. The encoder used to raise a bare ValueError from
        # bytes([len(b)]) here, which reached the Mirror as a non-ORA fault and
        # dropped the connection.
        doc = {'A' * 256: 6700}
        image = encode_oson(doc, allow_wide=True)
        self.assertEqual(image[3], 3)
        self.assertEqual(decode_oson(image), doc)

    def test_the_encoder_keeps_version_1_when_every_name_is_short(self):
        # Version 3 costs bytes, so it is used only when a long name is present;
        # a live server makes the same choice.
        image = encode_oson({'a': 1, 'b': 'x'}, allow_wide=True)
        self.assertEqual(image[3], 1)

    def test_short_names_keep_the_low_field_ids(self):
        # The two segments share one id space with every short name first, so the
        # ids assigned while walking the document have to be renumbered. Getting
        # this wrong swaps values between keys rather than failing outright.
        doc = {'z_short': 1, 'A' * 300: 2, 'a_short': 3, 'B' * 300: 4}
        self.assertEqual(decode_oson(encode_oson(doc, allow_wide=True)), doc)

    def test_the_field_id_width_follows_the_total_name_count(self):
        # 676 long names and no short ones: the header's count is the SHORT
        # names' (zero), but the flag sizing it also sizes every field id in the
        # tree, so it has to follow the total or the ids are read one byte wide.
        doc = {
            chr(i + 65) + chr(j + 65) + 'X' * 254: 12.25
            for i in range(26)
            for j in range(26)
        }
        image = encode_oson(doc, allow_wide=True)
        self.assertEqual(image[3], 3)
        self.assertEqual(decode_oson(image), doc)

    def test_a_long_name_nested_inside_the_document(self):
        doc = {'A' * 300: {'B' * 280: [1, 2, {'c': 3}]}}
        self.assertEqual(decode_oson(encode_oson(doc, allow_wide=True)), doc)


class TestOsonRelativeOffsetsAndSharedFields(unittest.TestCase):
    """A `store as (compress high)` JSON column writes two things extra (#826).

    Both are in the image below, captured from a live 23ai for
    ``[{"a": 1, "b": "x"}, {"a": 2, "b": "y"}]`` in a compressed column, and
    hand-decoded byte by byte:

    * **relative offsets** (image flag `0x01`): a container's child value-offsets
      count from the container's own offset, not from the start of the tree
      segment. The first object sits at tree offset 6 and stores 8 / 11 for
      children that really live at 14 / 17.
    * **shared field ids** (container tag count-bits `0x18`): the second object
      stores no field-id array at all, only an offset to the first object's.
    """

    SHARED = bytes.fromhex(
        'ff4a5a012107020004001f00012ce50000000201610162'  # header + field names
        'c00200060013'  # root array: 2 children, at tree offsets 6 and 19
        '860201020008000b'  # object @6: field ids a,b; children at +8, +11
        '21c102'  # the number 1, at 14
        '0178'  # the string "x", at 17
        '9c00060007000a'  # object @19: SHARES @6's field ids; children at +7, +10
        '21c103'  # the number 2, at 26
        '0179'  # the string "y", at 29
    )

    def test_relative_offsets_and_shared_field_ids(self):
        self.assertEqual(
            decode_oson(self.SHARED), [{'a': 1, 'b': 'x'}, {'a': 2, 'b': 'y'}]
        )

    def test_the_shared_pointer_is_absolute_even_in_relative_mode(self):
        # The donor offset is NOT rebased -- only the value offsets are. Rebasing
        # it too sent the second object's lookup to 6 + 19 = 25, mid-value.
        image = bytearray(self.SHARED)
        tree = 23  # where the tree segment starts in this image
        self.assertEqual(image[tree + 19], 0x9C)  # the sharing node
        self.assertEqual(int.from_bytes(image[tree + 20 : tree + 22], 'big'), 6)

    def test_an_extended_scalar_is_not_mistaken_for_a_shared_container(self):
        # DATE (0x3C), TIMESTAMP (0x39), TIMESTAMP WITH TZ (0x7C) and the two
        # intervals all carry BOTH count bits, so the shared-container test has to
        # require a container tag as well. Without that every bare-scalar temporal
        # image raised "object node in a scalar-only OSON image" -- eight fixtures
        # went red at once.
        for tag in (0x3C, 0x39, 0x7C, 0x3D, 0x3E, 0x7D):
            self.assertEqual(tag & 0x18, 0x18, f'0x{tag:02x} carries both bits')
        for image in (
            'ff4a5a01001600083c787c060f010101',  # DATE
            'ff4a5a010016000c39787e060f0d340f2faabe58',  # TIMESTAMP
            'ff4a5a010016000e7c787e060f0d323135cad020143c',  # TIMESTAMP WITH TZ
            'ff4a5a01001600063d800000033e',  # INTERVAL YEAR TO MONTH
            'ff4a5a010016000c3e800000023c3c3c80000000',  # INTERVAL DAY TO SECOND
        ):
            decode_oson(bytes.fromhex(image))  # must not raise


class TestOsonFieldNameHashAndOrder(unittest.TestCase):
    """Field names are hashed and ORDERED BY THAT HASH, and both matter (#826).

    The server indexes a document's field names by an FNV-1a hash and looks them
    up through that array. seerdb wrote a zero hash for every name and left the
    names in encounter order, which cost nothing visible -- the image stored,
    fetched and `json_serialize`'d correctly -- but made every JSON path silently
    match NOTHING. `json_exists` returned false, `json_query` and `json_value`
    returned NULL, and a `where json_...` predicate found no rows.
    """

    # {"outer": {"inner": {"deep": "v"}}, "arr": [{"k": 1}]}, captured from a
    # live 23ai. Its five names are stored as arr, inner, deep, outer, k --
    # hashes 0x18, 0x27, 0x6f, 0x74, 0xea, ascending.
    NESTED = bytes.fromhex(
        'ff4a5a0121060500170020000118276f74ea00110006000c00000015056f7574'
        '657205696e6e6572046465657003617272016b8402040100080014840102000d'
        '84010300120176c0010018840105001d21c102'
    )

    def test_the_hash_is_fnv_1a(self):
        from seerdb.common.oson import _fname_hash

        # Each pinned against a captured server image's hash array.
        self.assertEqual(_fname_hash(b'a') & 0xFF, 0x2C)
        self.assertEqual(_fname_hash(b'b') & 0xFF, 0xE5)
        self.assertEqual(_fname_hash(b'short_name') & 0xFF, 0x9D)
        self.assertEqual(_fname_hash(b'outer') & 0xFF, 0x74)
        self.assertEqual(_fname_hash(b'arr') & 0xFF, 0x18)
        # A long name stores sixteen bits of it, little-endian.
        self.assertEqual(
            (_fname_hash(b'A' * 256) & 0xFFFF).to_bytes(2, 'little'), b'\xc5\x62'
        )
        self.assertEqual(
            (_fname_hash(b'B' * 256) & 0xFFFF).to_bytes(2, 'little'), b'\xc5\xdd'
        )

    def test_seerdb_builds_the_same_image_the_server_does(self):
        # Not just an equal document -- the same field-name order and the same
        # hash array, which is what the server searches.
        doc = {'outer': {'inner': {'deep': 'v'}}, 'arr': [{'k': 1}]}
        mine = encode_oson(doc, allow_wide=True)
        self.assertEqual(decode_oson(self.NESTED), doc)
        self.assertEqual(decode_oson(mine), doc)
        self.assertEqual(_names_and_hashes(mine), _names_and_hashes(self.NESTED))

    def test_names_are_sorted_by_hash_then_length_then_bytes(self):
        # The tiebreak matters once two names collide in the low byte, which is
        # likely well before a hundred keys.
        from seerdb.common.oson import _fname_hash

        doc = {f'k{i:03}': i for i in range(60)}
        names, hashes = _names_and_hashes(encode_oson(doc, allow_wide=True))
        self.assertEqual(list(hashes), sorted(hashes))
        keys = [(h, len(n.encode()), n.encode()) for n, h in zip(names, hashes)]
        self.assertEqual(keys, sorted(keys))
        for name, hashed in zip(names, hashes):
            self.assertEqual(_fname_hash(name.encode()) & 0xFF, hashed)


def _names_and_hashes(image: bytes) -> tuple[list[str], bytes]:
    """The field names of a tree image, in stored order, with their hash array."""
    flags = int.from_bytes(image[4:6], 'big')
    pos = 6
    count = (
        int.from_bytes(image[pos : pos + 2], 'big') if flags & 0x0400 else image[pos]
    )
    pos += 2 if flags & 0x0400 else 1
    size = int.from_bytes(image[pos : pos + 2], 'big')
    pos += 2
    if image[3] == 3:
        pos += 10  # secondary flags + the two long-segment sizes
    pos += 4 if flags & 0x1000 else 2  # tree size
    pos += 2  # tiny-node count
    hashes = image[pos : pos + count]
    pos += count
    offsets = [
        int.from_bytes(image[pos + 2 * i : pos + 2 * i + 2], 'big')
        for i in range(count)
    ]
    pos += 2 * count
    seg = image[pos : pos + size]
    names = [seg[o + 1 : o + 1 + seg[o]].decode() for o in offsets]
    return names, hashes
