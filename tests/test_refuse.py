# SPDX-FileCopyrightText: 2019 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""TNS_REFUSE handling: connect() must surface the listener's ORA error.

Before this, a refused login (e.g. ORA-12514 when the requested service is not
registered — as happens briefly after a listener restart) left a half-open
connection whose failure only showed up, opaquely, as "connection is closed" on
the next call. handle_login now raises the refusal's ORA error at connect time.
The refuse body below is a real capture from an Oracle 23.x listener.
"""

import asyncio
import unittest

from seerdb.client.aconnection import AsyncOracleConnect
from seerdb.client.connection import OracleConnect
from seerdb.common.exceptions import DatabaseError, OperationalError
from seerdb.common.tns import (
    decode_refuse,
    decode_refuse_code,
    encode_refuse_body,
    encode_refuse_descriptor,
)
from seerdb.common.tns_consts import TNS_REFUSE

# Real TNS_REFUSE body: 1-byte user reason, 1-byte system reason, ub2 length,
# then the ASCII descriptor carrying ERR=/CODE=.
REFUSE_12514 = (
    b'\x22\x00\x00\x53'
    b'(DESCRIPTION=(TMP=)(VSNNUM=0)(ERR=12514)'
    b'(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))'
)


class TestParseRefuseCode(unittest.TestCase):
    def test_extracts_code(self):
        self.assertEqual(decode_refuse_code(REFUSE_12514), 12514)

    def test_prefers_first_nonzero(self):
        # ERR=0 with the real code later in CODE= must not resolve to 0.
        Body = b'(DESCRIPTION=(ERR=0)(ERROR_STACK=(ERROR=(CODE=12520))))'
        self.assertEqual(decode_refuse_code(Body), 12520)

    def test_no_code_returns_none(self):
        self.assertIsNone(decode_refuse_code(b'(DESCRIPTION=(TMP=))'))

    def test_reads_what_the_mirror_writes(self):
        # One codec both ways (#2917): the 23ai capture above, byte for byte,
        # and the unparsable-descriptor refusal's code, not its cause.
        self.assertEqual(encode_refuse_descriptor(12514, 0), REFUSE_12514[4:])
        Unparsed = encode_refuse_descriptor(1153, 0x0B000000, Cause=303)
        self.assertEqual(decode_refuse_code(Unparsed), 1153)

    def test_reads_the_body(self):
        # The client reads the body by its schema (_REFUSE, #2960): the
        # descriptor its length gives, and that descriptor's code.
        self.assertEqual(decode_refuse(REFUSE_12514), 12514)
        self.assertEqual(
            decode_refuse(encode_refuse_body(4, 0, REFUSE_12514[4:])), 12514
        )
        self.assertIsNone(
            decode_refuse(encode_refuse_body(4, 0, b'(DESCRIPTION=(TMP=))'))
        )

    def test_a_body_short_of_its_head_carries_no_code(self):
        for Short in (b'', b'\x22', b'\x22\x00\x00'):
            with self.subTest(Short.hex()):
                self.assertIsNone(decode_refuse(Short))


class TestRefuseRaises(unittest.TestCase):
    def _conn(self, packet):
        Conn = OracleConnect()
        Conn.recv = lambda a, b: (TNS_REFUSE, packet)
        Conn.disconnect = lambda: None
        return Conn

    def test_refuse_raises_ora_code(self):
        with self.assertRaises(DatabaseError) as Ctx:
            self._conn(REFUSE_12514).handle_login()
        self.assertEqual(Ctx.exception.code, 12514)
        self.assertIn('12514', str(Ctx.exception))

    def test_refuse_without_code_raises_operational(self):
        with self.assertRaises(OperationalError):
            self._conn(b'(DESCRIPTION=(TMP=))').handle_login()

    def test_async_refuse_raises_ora_code(self):
        async def run():
            Conn = AsyncOracleConnect()

            async def _recv(a, b):
                return (TNS_REFUSE, REFUSE_12514)

            async def _disc():
                return None

            Conn.recv = _recv
            Conn.disconnect = _disc
            await Conn.handle_login()

        with self.assertRaises(DatabaseError) as Ctx:
            asyncio.run(run())
        self.assertEqual(Ctx.exception.code, 12514)


if __name__ == '__main__':
    unittest.main()
