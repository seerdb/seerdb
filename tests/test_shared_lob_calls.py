# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT
"""The 10g+ TTI_LOBOPS calls, shared by the sync and async connections (#2919).

Each call runs through both connections against the same scripted replies, so
these check that the two send the same packets and return the same values: a
READ, a WRITE, a temporary LOB's write, a value-returning operation and a
BFILE's open, read and close, its close sent even when the read fails.
"""

import asyncio
import unittest
from unittest.mock import patch

from seerdb.client.aconnection import AsyncOracleConnect
from seerdb.client.connection import OracleConnect
from seerdb.common.exceptions import NotSupportedError
from seerdb.common.tns_consts import (
    FIELD_VERSION_10_2,
    FIELD_VERSION_12_1,
    TNS_DATA,
    TNS_TYPE_BLOB,
    TNS_TYPE_CLOB,
    TTI_LOB,
    TTI_OER,
    TTI_RPA,
)


def _status(Locator: bytes, Value: int | None = None) -> bytes:
    # A content-free LOBOPS reply: the updated locator, ub2-prefixed, and the
    # ub4 a value-returning call carries; no OER, so no error.
    Reply = bytes([TTI_RPA]) + len(Locator).to_bytes(2, 'big') + Locator
    if Value is not None:
        Reply += bytes([1, Value])
    return Reply


def _content(Data: bytes, LocatorLen: int) -> bytes:
    # A READ's reply: the content, the return parameters echoing the locator
    # at the length the READ declared and the amount read, then the OER.
    return (
        bytes([TTI_LOB, len(Data)])
        + Data
        + bytes([TTI_RPA])
        + b'L' * LocatorLen
        + bytes([1, len(Data)])
        + bytes([TTI_OER])
    )


def _both(call, replies, field_version=FIELD_VERSION_12_1):
    """Run `call(conn)` on a sync and an async connection, each answered with
    `replies` in turn (an exception is raised where it stands). Returns
    [(result or the exception, the packets sent)] for each."""
    out = []

    def answers():
        queue = list(replies)

        def next_packet(*a):
            Reply = queue.pop(0)
            if isinstance(Reply, BaseException):
                raise Reply
            return (TNS_DATA, Reply)

        return next_packet

    sync = OracleConnect()
    sync.field_version = field_version
    sent: list = []
    with (
        patch.object(sync, 'send', lambda Type, Data: sent.append(Data)),
        patch.object(sync, '_next_data_packet', answers()),
    ):
        try:
            result = call(sync)
        except Exception as Failure:
            result = Failure
    out.append((result, sent))

    asyn = AsyncOracleConnect()
    asyn.field_version = field_version
    asent: list = []
    next_packet = answers()

    async def send(Type, Data):
        asent.append(Data)

    async def anext_packet(*a):
        return next_packet(*a)

    async def run():
        with (
            patch.object(asyn, 'send', send),
            patch.object(asyn, '_next_data_packet', anext_packet),
        ):
            try:
                return await call(asyn)
            except Exception as Failure:
                return Failure

    out.append((asyncio.run(run()), asent))
    return out


class TestBothConnectionsRunALobCall(unittest.TestCase):
    def assertAlike(self, results, expected, sends):
        ((value, sent), (avalue, asent)) = results
        if isinstance(expected, type):
            self.assertIsInstance(value, expected)
            self.assertIsInstance(avalue, expected)
        else:
            self.assertEqual(value, expected)
            self.assertEqual(avalue, expected)
        self.assertEqual(len(sent), sends)
        self.assertEqual(sent, asent)

    def test_a_blob_read(self):
        results = _both(
            lambda c: c.lob_read(b'LOC', TNS_TYPE_BLOB, offset=3, amount=5),
            [_content(b'hello', 3)],
        )
        self.assertAlike(results, b'hello', 1)

    def test_a_clob_read_is_decoded(self):
        Text = 'hé'.encode('utf-16-be')
        results = _both(
            lambda c: c.lob_read(b'LOC', TNS_TYPE_CLOB, prefixed=True),
            [_content(Text, 5)],
        )
        self.assertAlike(results, 'hé', 1)

    def test_a_write_answers_the_updated_locator(self):
        results = _both(
            lambda c: c.lob_write(b'LOC', 'text', offset=2), [_status(b'NEW')]
        )
        self.assertAlike(results, b'NEW', 1)

    def test_a_write_below_12_1(self):
        results = _both(
            lambda c: c.lob_write(b'LOC', b'\x01\x02', is_blob=True),
            [_status(b'NEW', 2)],
            field_version=FIELD_VERSION_10_2,
        )
        self.assertAlike(results, b'NEW', 1)

    def test_a_temp_lobs_write(self):
        results = _both(
            lambda c: c.write_temp_lob(b'TMP', b'\x00' * 300, is_blob=True),
            [_status(b'TMP')],
        )
        self.assertAlike(results, None, 1)

    def test_a_value_returning_operation(self):
        results = _both(lambda c: c.lob_operation(b'LOC', 1), [_status(b'LOC', 11)])
        self.assertAlike(results, (11, b'LOC'), 1)

    def test_an_operation_below_10g_is_refused_before_sending(self):
        results = _both(
            lambda c: c.lob_operation(b'LOC', 1),
            [],
            field_version=FIELD_VERSION_10_2 - 1,
        )
        self.assertAlike(results, NotSupportedError, 0)

    def test_a_bfile_is_opened_read_and_closed(self):
        replies = [_status(b'OPN'), _content(b'file', 5), _status(b'OPN')]
        results = _both(lambda c: c.bfile_read_native(b'\x00\x03BFL'), replies)
        self.assertAlike(results, b'file', 3)
        # Opened with the fetched locator's body, as a bare one is; read and
        # closed with the updated one.
        sent = results[0][1]
        bare = _both(lambda c: c.bfile_read_native(b'BFL'), replies)
        self.assertEqual(bare[0][1], sent)
        self.assertIn(b'BFL', sent[0])
        self.assertIn(b'OPN', sent[1])
        self.assertIn(b'OPN', sent[2])

    def test_a_bfile_is_closed_when_its_read_fails(self):
        results = _both(
            lambda c: c.bfile_read_native(b'BFL'),
            [_status(b'OPN'), OSError('the line dropped'), _status(b'OPN')],
        )
        self.assertAlike(results, OSError, 3)
        self.assertIn(b'OPN', results[0][1][2])


if __name__ == '__main__':
    unittest.main()
