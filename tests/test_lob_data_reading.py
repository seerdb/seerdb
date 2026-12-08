# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""LOB_DATA read with its schema (#2996). The Mirror writes TTI_LOB from
_LOB_DATA; the client's readers now decode it with _LOB_DATA's compiled decoder,
and the codecs read a chunked value with one chunk reader, which a LOB read
reply streaming in packet by packet shares. A value cut short raises, so a
reader knows to wait for the next packet, where a slice past the end returned
fewer bytes and no error."""

import unittest

from seerdb.common import tns
from seerdb.common.tns_consts import TTI_LOB


class TestACutValueRaises(unittest.TestCase):
    def test_a_cut_plain_value(self) -> None:
        # `05 abc`: two of the five bytes missing.
        for codec in (tns._THIN, tns._OCI, tns._O8I):
            with self.subTest(codec.name), self.assertRaises(IndexError):
                codec.read_value(b'\x05abc')

    def test_a_cut_chunk(self) -> None:
        # `fe 05 abc`: a chunk of five, three of them here.
        for codec in (tns._THIN, tns._OCI, tns._O8I):
            with self.subTest(codec.name), self.assertRaises(IndexError):
                codec.read_value(b'\xfe\x05abc')

    def test_a_whole_value_and_what_follows(self) -> None:
        for codec in (tns._THIN, tns._OCI, tns._O8I):
            with self.subTest(codec.name):
                self.assertEqual(codec.read_value(b'\x03abcZ'), (b'abc', b'Z'))
                self.assertEqual(
                    codec.read_value(b'\xfe\x02ab\x01c\x00Z'), (b'abc', b'Z')
                )


class TestThe9iReader(unittest.TestCase):
    CONTENT = bytes(range(256)) * 2

    def test_chunks_cut_anywhere_wait_for_the_rest(self) -> None:
        reply = tns._oci_lob_data(self.CONTENT)
        for cut in range(len(reply)):
            self.assertEqual(tns.decode_fv2_lob_chunks(reply[:cut]), (b'', False), cut)
        self.assertEqual(tns.decode_fv2_lob_chunks(reply), (self.CONTENT, True))

    def test_a_plain_value_is_whole(self) -> None:
        # `0e 05 hello` is the whole LOB_DATA. It was read as a run's first
        # chunk, and the reader waited for a terminator that never came.
        self.assertEqual(
            tns.decode_fv2_lob_chunks(bytes([TTI_LOB, 5]) + b'hello'),
            (b'hello', True),
        )


if __name__ == '__main__':
    unittest.main()
