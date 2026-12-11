# SPDX-FileCopyrightText: 2019 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""A LOB's units, as the Mirror serves its reads, lengths and trims (#3004).

A CLOB's offset, amount and length count characters, and the Mirror holds and
sends its content as UTF-16BE, two bytes each; a BLOB's count bytes. A slice
that cut a character in half was refused by the client's UTF-16BE decoder.
"""

from seerdb.common.lob import lob_bytes, lob_length, lob_slice

# Four characters, one of them outside the BMP: a surrogate pair, two units,
# as Oracle counts a CLOB's characters in UTF-16 code units.
_TEXT = 'aé€😀'
_CLOB = _TEXT.encode('utf-16-be')


def test_a_clobs_length_counts_utf16_units_and_a_blobs_bytes() -> None:
    assert lob_length(_CLOB, True) == 5
    assert lob_length(b'\x00\x01\x02', False) == 3
    assert lob_length(b'', True) == 0
    assert lob_bytes(3, True) == 6
    assert lob_bytes(3, False) == 3


def test_a_clob_slice_never_cuts_a_unit_in_half() -> None:
    # Every slice decodes, and carries the units the reply reports.
    for offset in range(1, 8):
        for amount in (None, 0, 1, 2, 3, 10):
            (part, count) = lob_slice(_CLOB, True, offset, amount)
            assert len(part) == 2 * count, (offset, amount)
            assert part == _CLOB[2 * (offset - 1) :][: len(part)]


def test_a_slice_takes_what_the_read_asks_for() -> None:
    assert lob_slice(_CLOB, True, 1, 2) == ('aé'.encode('utf-16-be'), 2)
    assert lob_slice(_CLOB, True, 3, None) == ('€😀'.encode('utf-16-be'), 3)
    assert lob_slice(b'abcdef', False, 2, 3) == (b'bcd', 3)
    # The rest, past the end and none at all.
    assert lob_slice(b'abcdef', False, 5, None) == (b'ef', 2)
    assert lob_slice(b'abcdef', False, 5, 10) == (b'ef', 2)
    assert lob_slice(b'abcdef', False, 7, 2) == (b'', 0)
    assert lob_slice(b'abcdef', False, 9, None) == (b'', 0)
    assert lob_slice(b'abcdef', False, 1, 0) == (b'', 0)
    # An offset below 1 reads from the start.
    assert lob_slice(b'abcdef', False, 0, 2) == (b'ab', 2)
