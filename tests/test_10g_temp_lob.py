# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""A temporary LOB on a thin session below 12.1 (#2803): the CREATE_TEMP in
JDBC thin 11.2's form, which 10.2 and 11.2 take where they refuse
python-oracledb's 12.1 one, and its reply, which carries the charset, an SCN
slot and an amount behind the locator. Checked against JDBC thin 11.2
(ojdbc6) making a temporary CLOB and BLOB on 10.2.0.5 and 11.2.0.2, captured
through tools/capture_proxy.py. And the reply from 12.1 on, read alike
(#2960)."""

import os
import sys
import unittest
from types import SimpleNamespace

from seerdb.client._conn_logic import temp_lobs_available
from seerdb.client.connection import OracleConnect
from seerdb.common.exceptions import DatabaseError, Truncated
from seerdb.common.tns import (
    _ENCODE_FIELD_VERSION,
    _encode_oer,
    decode_create_temp_reply,
    decode_create_temp_response,
    decode_lobops_oer,
    encode_dictionary_lobops,
)
from seerdb.common.tns_consts import (
    FIELD_VERSION_10_2,
    FIELD_VERSION_11_2,
    FIELD_VERSION_12_1,
    FIELD_VERSION_18_1_EXT_1,
    FIELD_VERSION_21_1,
    FIELD_VERSION_23_4,
)

sys.path.insert(0, os.path.dirname(__file__))
from replay import load_capture  # noqa: E402


def _create_temp(theirs: bytes, is_blob: bool, field_version: int) -> bytes:
    return encode_dictionary_lobops(
        {
            'seq': theirs[2],
            'field_version': field_version,
            'create_temp': True,
            'is_blob': is_blob,
        }
    )


class TestTheCreateTempBelow121(unittest.TestCase):
    def test_a_clob_and_a_blob_are_jdbc_thins(self):
        for capture, is_blob in (
            ('jdbc6_create_temp_clob_10g.hexdump', False),
            ('jdbc6_create_temp_blob_10g.hexdump', True),
        ):
            for fv in (FIELD_VERSION_10_2, FIELD_VERSION_11_2):
                with self.subTest(capture=capture, fv=fv):
                    theirs = load_capture(capture)
                    self.assertEqual(_create_temp(theirs, is_blob, fv), theirs)

    def test_12c_keeps_python_oracledbs_create_temp(self):
        # No SCN slot, no amount, a zero locator (test_temp_lob pins its bytes).
        theirs = load_capture('jdbc6_create_temp_clob_10g.hexdump')
        ours = _create_temp(theirs, False, FIELD_VERSION_12_1)
        self.assertNotIn(b'\x00\x54', ours)
        self.assertTrue(ours.endswith(bytes(38) + b'\x02\x03\x69'))


class TestTheCreateTempsReplyBelow121(unittest.TestCase):
    def test_the_locator_and_the_status_behind_its_fields(self):
        # The SCN slot is negative in both of 10.2's replies (`81 02`, `81 4d`).
        for capture in (
            'oracle10g_create_temp_clob_reply.hexdump',
            'oracle10g_create_temp_blob_reply.hexdump',
            'oracle11g_create_temp_clob_reply.hexdump',
        ):
            with self.subTest(capture=capture):
                reply = load_capture(capture)
                (locator, status) = decode_create_temp_reply(reply)
                self.assertEqual(locator, reply[3 : 3 + reply[2]])
                self.assertEqual(status[:1], b'\x04')
                self.assertEqual(
                    decode_lobops_oer(status, FIELD_VERSION_10_2), (0, None)
                )

    def test_a_failed_call_is_its_status_alone(self):
        status = b'\x04\x01\x01\x00'
        self.assertEqual(decode_create_temp_reply(status), (None, status))


# CREATE_TEMP's replies from 18c (a CLOB), 21c (a BLOB) and 23ai (an NCLOB),
# captured 2026-12-06 at each session's field version: the locator, the
# charset and the flags byte, which each release sets its own way (0x9d, 0x00,
# 0x70), then the status.
_REPLIES_FROM_121 = (
    (
        FIELD_VERSION_18_1_EXT_1,
        '0800260001820880030002d5260000012c000000010369000a000000010000f0bc50a7'
        '0000000000000203699d04010102d6c40000000000000000000000000000000000000007'
        '0000000000000000',
    ),
    (
        FIELD_VERSION_21_1,
        '0800260001810800010001126800000128000000020000000a000000010000a62b6539'
        '00000001000002036900040101027b4f0000000000000000000000000000000000000008'
        '00000000000000000000',
    ),
    (
        FIELD_VERSION_23_4,
        '080026000184480003000216a6000000f10000000307d0000a0000000100001aab82f1'
        '0000000100000207d0700401010242990000000000000000000000000000000000000009'
        '000000000000000000001d',
    ),
)


class TestTheCreateTempsReplyFrom121(unittest.TestCase):
    def test_the_locator_and_the_status_behind_its_charset_and_flags(self):
        # _CREATE_TEMP_RESPONSE, the Mirror's (#2960).
        for fv, reply_hex in _REPLIES_FROM_121:
            with self.subTest(fv=fv):
                reply = bytes.fromhex(reply_hex)
                (locator, status) = decode_create_temp_response(reply)
                self.assertEqual(locator, reply[3:41])
                self.assertEqual(status, reply[45:])
                self.assertEqual(decode_lobops_oer(status, fv), (0, None))

    def test_a_failed_call_is_its_status_alone(self):
        status = b'\x04\x01\x01\x00'
        self.assertEqual(decode_create_temp_response(status), (None, status))

    def test_a_reply_cut_short_is_truncated(self):
        reply = bytes.fromhex(_REPLIES_FROM_121[0][1])
        for cut in (2, 20, 41, 44):
            with self.subTest(cut=cut), self.assertRaises(Truncated):
                decode_create_temp_response(reply[:cut])

    def test_the_client_raises_the_servers_error(self):
        # From 12.1 the client read the locator alone, so a failed call was
        # InternalError, its ORA code lost; it reads the status as below 12.1.
        Conn = OracleConnect()
        Conn.field_version = FIELD_VERSION_23_4
        # The status as a 23.4 server writes it, with the 12.1 fields.
        Token = _ENCODE_FIELD_VERSION.set(FIELD_VERSION_23_4)
        try:
            Failed = _encode_oer(1, 1652, 0, b'ORA-01652: no temp')
        finally:
            _ENCODE_FIELD_VERSION.reset(Token)
        with self.assertRaises(DatabaseError) as Ctx:
            Conn._created_temp_lob(Failed)
        self.assertEqual(Ctx.exception.code, 1652)
        reply = bytes.fromhex(_REPLIES_FROM_121[2][1])
        self.assertEqual(Conn._created_temp_lob(reply), reply[3:41])


def _conn(field_version, dialect=None, below_10_2=False):
    return SimpleNamespace(
        field_version=field_version,
        _dialect=dialect,
        _server_below_10_2=lambda: below_10_2,
    )


class TestWhereATemporaryLobIsMade(unittest.TestCase):
    def test_a_thin_session_to_10g_or_11g_makes_one(self):
        self.assertTrue(temp_lobs_available(_conn(FIELD_VERSION_10_2)))
        self.assertTrue(temp_lobs_available(_conn(FIELD_VERSION_11_2)))

    def test_a_thin_oall8_session_to_9i_does_not(self):
        # It runs at 10.2, but its server is 9.2 (#2768).
        self.assertFalse(
            temp_lobs_available(_conn(FIELD_VERSION_10_2, below_10_2=True))
        )

    def test_below_10_2_none_is_made(self):
        self.assertFalse(temp_lobs_available(_conn(2)))


if __name__ == '__main__':
    unittest.main()
