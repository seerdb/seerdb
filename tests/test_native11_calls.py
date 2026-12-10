# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""A pooled 11g session's calls in the native form (#2466), offline.

The requests are checked against sqlplus 11.2's own, captured running
statements through 11g XE's pool; the replies are 11g's, read by the codec
and by the dialect, which is driven here without a socket: its sends are
collected and its receives answered with the captured replies.
"""

import datetime
import os
import sys
import unittest

import seerdb
from seerdb.client.dialect import RECV, Oci11Dialect, Send
from seerdb.common import oci
from seerdb.common.exceptions import DatabaseError, DataError, NotSupportedError
from seerdb.common.tns import (
    O8I_STMT_SELECT,
    OCI11_STMT_COMMIT,
    OCI11_STMT_ROLLBACK,
    decode_oci11_block,
    decode_oci11_describe,
    decode_oci11_lob_read,
    decode_oci11_piggybacks,
    decode_oci11_returning,
    decode_oci11_rows,
    decode_oci11_status,
    encode_oci11_close_cursors,
    encode_oci11_execute,
    encode_oci11_fetch,
    encode_oci11_lob_read,
    oci11_stmt_type,
    set_decode_field_versions,
)
from seerdb.common.tns_consts import FIELD_VERSION_11_1, FIELD_VERSION_11_2

# Where sqlplus 11.2 leaves its own address in a pointer field of the execute
# (al8txn); seerdb sends the indicator there.
_LEAKED_POINTER = slice(131, 139)


def _capture(name):
    # tests/replay.py, which CI's unittest step, importing this module as
    # tests.test_native11_calls, does not have on its path.
    sys.path.insert(0, os.path.dirname(__file__))
    from replay import load_capture

    return load_capture(name)


def _drive(gen, replies):
    """Run a dialect call: collect what it sends, answer each receive with the
    next of ``replies`` (TTC payloads). Returns (sends, result)."""
    sends = []
    replies = list(replies)
    to_send = None
    try:
        while True:
            intent = gen.send(to_send)
            if intent is RECV:
                to_send = (6, replies.pop(0))
            else:
                assert isinstance(intent, Send)
                sends.append(intent.data)
                to_send = None
    except StopIteration as done:
        return (sends, done.value)


class _At11g(unittest.TestCase):
    def setUp(self):
        set_decode_field_versions(FIELD_VERSION_11_2, FIELD_VERSION_11_2)
        self.addCleanup(set_decode_field_versions, 6, 6)


class Native11RequestTest(_At11g):
    """The requests, against sqlplus 11.2's."""

    def test_the_execute_is_sqlplus_11_2s(self):
        Captured = _capture('oci11_execute_query.hexdump')
        Mine = encode_oci11_execute(
            Captured[2], b'select level from dual connect by level <= 12', 1, 1
        )
        self.assertEqual(len(Mine), len(Captured))
        self.assertTrue(oci.pointer_present(Captured[_LEAKED_POINTER]))
        self.assertEqual(Mine[_LEAKED_POINTER], oci.OCI_INDICATOR)
        Pointer = _LEAKED_POINTER
        self.assertEqual(Mine[: Pointer.start], Captured[: Pointer.start])
        self.assertEqual(Mine[Pointer.stop :], Captured[Pointer.stop :])

    def test_the_fetch_is_sqlplus_11_2s(self):
        Captured = _capture('oci11_fetch.hexdump')
        self.assertEqual(encode_oci11_fetch(Captured[2], 1, 5), Captured)

    def test_the_close_is_sqlplus_11_2s(self):
        Captured = _capture('oci11_close_cursors.hexdump')
        self.assertEqual(encode_oci11_close_cursors(Captured[2], [1]), Captured)

    def test_the_statement_types_are_sqlplus_11_2s(self):
        # al8i4[7], as sqlplus 11.2 sent them through the pool.
        for Statement, Type in (
            ('SELECT LEVEL FROM DUAL', O8I_STMT_SELECT),
            ('UPDATE T SET N = 1', 2),
            ('DELETE FROM T', 3),
            ('INSERT INTO T VALUES (1)', 4),
            ('CREATE TABLE T (N NUMBER)', 5),
            ('DROP TABLE T PURGE', 6),
            ('ROLLBACK', OCI11_STMT_ROLLBACK),
            ('COMMIT', OCI11_STMT_COMMIT),
        ):
            with self.subTest(Statement):
                self.assertEqual(oci11_stmt_type(Statement), Type)

    def test_commit_and_rollback_are_plsql_free(self):
        # Every statement but COMMIT and ROLLBACK carries NOT_PLSQL (0x8000), as
        # sqlplus 11.2's do; a query also fetches.
        def options(Type):
            return int.from_bytes(encode_oci11_execute(1, b'x', Type)[3:7], 'little')

        self.assertEqual(options(O8I_STMT_SELECT), 0x8061)
        self.assertEqual(options(4), 0x8021)
        self.assertEqual(options(OCI11_STMT_COMMIT), 0x21)
        self.assertEqual(options(OCI11_STMT_ROLLBACK), 0x21)


class Native11BindRequestTest(_At11g):
    """Executes carrying binds, against sqlplus 11.2's."""

    @staticmethod
    def _sql_of(Captured):
        # The captured execute's own SQL text, as sqlplus sent it.
        from seerdb.common.tns import _OCI, _oci_all8_head

        (_, LengthAt, _) = _oci_all8_head(Captured)
        return bytes(_OCI.read_chr(Captured[LengthAt:])[0])

    def _same_but_the_pointer(self, Mine, Captured):
        self.assertEqual(len(Mine), len(Captured))
        Pointer = _LEAKED_POINTER
        self.assertEqual(Mine[: Pointer.start], Captured[: Pointer.start])
        self.assertEqual(Mine[Pointer.stop :], Captured[Pointer.stop :])

    def test_a_block_without_binds(self):
        Captured = _capture('oci11_execute_block.hexdump')
        Mine = encode_oci11_execute(Captured[2], self._sql_of(Captured), 8, 1)
        self._same_but_the_pointer(Mine, Captured)

    def test_a_block_with_an_out_bind(self):
        from seerdb import DB_TYPE_NUMBER
        from seerdb.common.datatypes import Var

        Captured = _capture('oci11_execute_block_out_bind.hexdump')
        Mine = encode_oci11_execute(
            Captured[2], self._sql_of(Captured), 8, 1, [Var(DB_TYPE_NUMBER, 22)]
        )
        self._same_but_the_pointer(Mine, Captured)

    def test_a_character_var_is_declared_at_three_bytes_a_character(self):
        # As sqlplus 11.2 declares a VARCHAR2(20) variable: 60 bytes, the
        # session's charset (873) and form 1.
        from seerdb import DB_TYPE_VARCHAR
        from seerdb.common.datatypes import Var
        from seerdb.common.tns import _OAC_FROM_OCI, _encode_oci11_bind_oac

        (Oac, _) = _OAC_FROM_OCI(
            _encode_oci11_bind_oac(Var(DB_TYPE_VARCHAR, 20)), {'oci_12c': False}
        )
        self.assertEqual(
            (Oac['flags'], Oac['max_length'], Oac['charset'], Oac['csfrm']),
            (3, 60, 873, 1),
        )


class Native11WideBindTest(_At11g):
    """A value past the SQL inline limits, and a LONG or LONG RAW bind, against
    an OCI 11.2 program's own executes."""

    @staticmethod
    def _bind(Message):
        # An execute's one descriptor, and its value behind TTI_RXD: after the
        # SQL text come the 13 al8i4 ub4s, then the descriptor.
        from seerdb.common.tns import _OAC_FROM_OCI, _OCI, _oci_all8_head

        (_, LengthAt, _) = _oci_all8_head(Message)
        (_, Rest) = _OCI.read_chr(Message[LengthAt:])
        (Oac, Rest) = _OAC_FROM_OCI(bytes(Rest)[52:], {'oci_12c': False})
        Rest = bytes(Rest)
        assert Rest[0] == 7, Rest[:4].hex()  # TTI_RXD
        return (Oac, bytes(_OCI.read_value(Rest[1:])[0]))

    def test_a_wide_value_is_declared_as_oci_declares_it(self):
        # Its own type and its byte size, the charset and form a character
        # one's, and the value inline; the server takes it into a CLOB or a
        # BLOB column as it is.
        for Name, Value in (
            ('oci11_execute_wide_varchar_bind.hexdump', 'a' * 7000),
            ('oci11_execute_wide_raw_bind.hexdump', bytes(range(256)) * 12),
        ):
            with self.subTest(Name):
                Captured = _capture(Name)
                Mine = encode_oci11_execute(
                    Captured[2],
                    Native11BindRequestTest._sql_of(Captured),
                    2,
                    1,
                    [Value],
                )
                (Theirs, TheirValue) = self._bind(Captured)
                (Ours, OurValue) = self._bind(Mine)
                Fields = ('data_type', 'max_length', 'charset', 'csfrm')
                self.assertEqual([Ours[F] for F in Fields], [Theirs[F] for F in Fields])
                self.assertEqual(OurValue, TheirValue)

    def test_a_long_var_goes_as_a_varchar_and_a_long_raw_one_as_a_raw(self):
        from seerdb import DB_TYPE_LONG, DB_TYPE_LONG_RAW
        from seerdb.common.datatypes import Var
        from seerdb.common.tns import _OAC_FROM_OCI, _encode_oci11_bind_oac

        for DbType, Value, Type in (
            (DB_TYPE_LONG, 'c' * 9000, 1),
            (DB_TYPE_LONG_RAW, b'\x01' * 9000, 23),
        ):
            with self.subTest(Type):
                V = Var(DbType, 100)
                V.setvalue(0, Value)
                (Oac, _) = _OAC_FROM_OCI(_encode_oci11_bind_oac(V), {'oci_12c': False})
                self.assertEqual(Oac['data_type'], Type)
                self.assertGreaterEqual(Oac['max_length'], 9000)

    def test_neither_is_refused(self):
        from seerdb import DB_TYPE_CLOB, DB_TYPE_LONG, DB_TYPE_LONG_RAW
        from seerdb.client.dialect import CAP_WIDE_BINDS
        from seerdb.common.datatypes import Var

        self.assertIn(CAP_WIDE_BINDS, Oci11Dialect(lambda: 1).capabilities())
        Oci11Dialect._check_binds([Var(DB_TYPE_LONG), Var(DB_TYPE_LONG_RAW)])
        with self.assertRaises(NotSupportedError):
            Oci11Dialect._check_binds([Var(DB_TYPE_CLOB)])


class Native11BlockReplyTest(_At11g):
    """A block's reply: its prompt, its OUT values, its status."""

    def test_the_out_values_and_their_directions(self):
        from seerdb.common.tns import decode_oci11_block

        (Directions, Values, Rest, Session) = decode_oci11_block(
            _capture('oci11_block_out_reply.hexdump'), 3
        )
        self.assertEqual(Directions, [0x30, 0x30, 0x10])
        self.assertEqual(
            Values, [b'\xc1U', b'HELLO', bytes.fromhex('bff8000000000000')]
        )
        self.assertIsNone(Session)
        self.assertEqual(decode_oci11_status(Rest)['error_code'], 0)

    def test_a_returning_that_matched_no_row_is_null(self):
        from seerdb.common.tns import decode_oci11_block

        (Directions, Values, Rest, _) = decode_oci11_block(
            _capture('oci11_block_null_returning_reply.hexdump'), 3
        )
        self.assertEqual(Directions, [0x20, 0x20, 0x10])
        self.assertEqual(Values, [None])
        self.assertEqual(decode_oci11_status(Rest)['error_code'], 0)

    def test_a_first_call_has_its_session_return_after_the_prompt(self):
        from seerdb.common.tns import decode_oci11_block

        (Directions, Values, Rest, Session) = decode_oci11_block(
            _capture('oci11_block_first_reply.hexdump'), 4
        )
        self.assertEqual(Directions, [0x10, 0x30, 0x10, 0x10])
        self.assertEqual(Values[:2], [b'\xc1+', b'HELLO'])
        self.assertIsNone(Values[3])  # a NULL, its indicator 0xFFFF
        self.assertIsNotNone(Session)
        self.assertEqual(decode_oci11_status(Rest)['error_code'], 0)


class Native11BindTypeTest(unittest.TestCase):
    """A bind's descriptor says the type its value goes as."""

    def _type(self, Value):
        from seerdb.common.tns import _OAC_FROM_OCI, _encode_oci11_bind_oac

        (Oac, _) = _OAC_FROM_OCI(_encode_oci11_bind_oac(Value), {'oci_12c': False})
        return (Oac['data_type'], Oac['max_length'])

    def test_binary_floats_and_non_finite_floats(self):
        from seerdb import BinaryDouble, BinaryFloat

        self.assertEqual(self._type(BinaryDouble(1234.5678)), (101, 8))
        self.assertEqual(self._type(BinaryFloat(1.5)), (100, 4))
        self.assertEqual(self._type(float('inf')), (101, 8))
        self.assertEqual(self._type(1.5), (2, 22))  # a finite float, a NUMBER

    def test_a_bc_date(self):
        from seerdb.common.datatypes import BcDate

        self.assertEqual(self._type(BcDate(-44, 3, 15, 12, 30, 45)), (12, 7))


class Native11ArrayDmlTest(_At11g):
    """executemany: its rows in one execute, and what the status says."""

    def test_each_row_rides_its_own_rxd(self):
        from seerdb.common.tns import _ALL8_HEAD, _OCI_WIDE, wire_schema

        Message = encode_oci11_execute(
            5, b'insert into t values (:1)', 4, 1, [1], [[2], [3]]
        )
        (Head, _) = wire_schema.compile_decoder(_ALL8_HEAD, _OCI_WIDE)(Message)
        self.assertEqual(Head['bind_count'], 1)
        # al8i4[1], the execute flag, counts the rows; three rows behind TTI_RXD.
        Sql = b'insert into t values (:1)'
        At = Message.index(Sql) + len(Sql)
        self.assertEqual(int.from_bytes(Message[At + 4 : At + 8], 'little'), 3)
        self.assertTrue(
            Message.endswith(b'\x07\x02\xc1\x02\x07\x02\xc1\x03\x07\x02\xc1\x04')
        )

    def test_batch_errors_are_asked_for(self):
        Options = int.from_bytes(
            encode_oci11_execute(
                5, b'insert into t values (:1)', 4, 1, [1], [[2]], True
            )[3:7],
            'little',
        )
        self.assertTrue(Options & 0x80000)

    def test_a_batch_counts_its_rows(self):
        Status = decode_oci11_status(_capture('oci11_array_dml_reply.hexdump'))
        self.assertEqual((Status['row_kind'], Status['error_code']), (3, 0))

    def test_batch_errors_name_their_rows(self):
        Status = decode_oci11_status(_capture('oci11_batch_errors_reply.hexdump'))
        self.assertEqual((Status['error_code'], Status['row_kind']), (24381, 2))
        [Error] = Status['batch_errors']
        self.assertEqual((Error['offset'], Error['code']), (1, 1))
        self.assertTrue(Error['message'].startswith('ORA-00001'))
        self.assertTrue(Status['message'].startswith('ORA-24381'))

    def test_a_failing_batch_reports_the_row_it_stopped_at(self):
        Seq = iter(range(10, 99))
        Dialect = Oci11Dialect(lambda: next(Seq))
        (_, Result) = _drive(
            Dialect.execute_dml('insert into t values (:1)', [6], [[1], [7]]),
            [_capture('oci11_array_dml_error_reply.hexdump')],
        )
        self.assertEqual(Result[1], 1)  # ORA-00001
        self.assertEqual(Result[3][0], 1)  # one row applied
        self.assertEqual(Result[9], 1)  # at row 1


class Native11LobTest(_At11g):
    """CLOB and BLOB columns: their locators in the rows, their content read."""

    def _query(self):
        # The describe (no rows with the execute), then the fetch's rows.
        from seerdb.common.tns import decode_oci11_rows

        (Columns, _) = decode_oci11_describe(
            _capture('oci11_lob_describe_reply.hexdump')
        )
        (Rows, Terminal, _) = decode_oci11_rows(
            _capture('oci11_lob_fetch_reply.hexdump'), Columns, None
        )
        return (Columns, Rows, Terminal)

    def test_the_rows_carry_locators(self):
        from seerdb.common.lob import LOB

        (Columns, Rows, Terminal) = self._query()
        self.assertEqual([C['column_name'] for C in Columns], ['ID', 'C', 'B'])
        self.assertEqual(Rows[0][0], 1)
        self.assertIsInstance(Rows[0][1], LOB)
        self.assertEqual(len(Rows[0][1].raw), 122)
        self.assertEqual(len(Rows), 1)  # the next fetch brings (2, NULL, NULL)

    def test_the_read_is_sqlplus_11_2s(self):
        from seerdb.common.tns import encode_oci11_lob_read

        (_, Rows, _) = self._query()
        Captured = _capture('oci11_lob_read.hexdump')
        self.assertEqual(
            encode_oci11_lob_read(Captured[2], Rows[0][1].raw, 1, 100000), Captured
        )

    def test_the_read_replies(self):
        from seerdb.common.tns import decode_oci11_lob_read

        (_, Rows, _) = self._query()
        for Name, Locator, Content in (
            (
                'oci11_lob_read_clob_reply.hexdump',
                Rows[0][1].raw,
                'hello clob'.encode('utf-16-be'),
            ),
            (
                'oci11_lob_read_blob_reply.hexdump',
                Rows[0][2].raw,
                bytes.fromhex('deadbeef'),
            ),
        ):
            with self.subTest(Name):
                (Got, Rest) = decode_oci11_lob_read(_capture(Name), len(Locator))
                self.assertEqual(Got, Content)
                self.assertEqual(decode_oci11_status(Rest)['error_code'], 0)

    def test_the_dialect_reads_a_clob_as_utf_16(self):
        from seerdb.common.types import decode_fv2_lob

        (Columns, Rows, _) = self._query()
        Seq = iter(range(10, 99))
        Dialect = Oci11Dialect(lambda: next(Seq))
        (_, Content) = _drive(
            Dialect.lob_read(Rows[0][1].raw),
            [_capture('oci11_lob_read_clob_reply.hexdump')],
        )
        self.assertEqual(
            decode_fv2_lob(112, Content, Dialect._clob_charset(Columns[1])),
            'hello clob',
        )


class Native11LobCallTest(_At11g):
    """A LOB object's other calls, against an OCI 11.2 program's own."""

    @staticmethod
    def _locator(Captured):
        # The locator the captured call was made on, as it was fetched.
        from seerdb.common.tns import _LOBOPS_READ_FROM_OCI_WIDE

        return bytes(_LOBOPS_READ_FROM_OCI_WIDE(Captured)[0]['locator'])

    def test_the_calls_are_oci_11_2s(self):
        from seerdb.common.tns import encode_oci11_lobop
        from seerdb.common.tns_consts import (
            TNS_LOB_OP_CLOSE,
            TNS_LOB_OP_GET_LENGTH,
            TNS_LOB_OP_IS_OPEN,
            TNS_LOB_OP_OPEN,
            TNS_LOB_OP_TRIM,
            TNS_LOB_OP_WRITE,
        )

        for Name, Operation, Offset, Amount, Data in (
            ('oci11_lobop_get_length.hexdump', TNS_LOB_OP_GET_LENGTH, 0, 0, None),
            ('oci11_lobop_is_open.hexdump', TNS_LOB_OP_IS_OPEN, 0, 0, None),
            ('oci11_lobop_open.hexdump', TNS_LOB_OP_OPEN, 0, 2, None),
            (
                'oci11_lobop_write.hexdump',
                TNS_LOB_OP_WRITE,
                1,
                5,
                'HELLO'.encode('utf-16-be'),
            ),
            ('oci11_lobop_close.hexdump', TNS_LOB_OP_CLOSE, 0, 0, None),
            ('oci11_lobop_trim.hexdump', TNS_LOB_OP_TRIM, 0, 3, None),
        ):
            with self.subTest(Name):
                Captured = _capture(Name)
                self.assertEqual(
                    encode_oci11_lobop(
                        Captured[2],
                        self._locator(Captured),
                        Operation,
                        Offset,
                        Amount,
                        Data,
                    ),
                    Captured,
                )

    def test_the_replies(self):
        from seerdb.common.tns import decode_oci11_lobop
        from seerdb.common.tns_consts import (
            TNS_LOB_OP_CLOSE,
            TNS_LOB_OP_GET_LENGTH,
            TNS_LOB_OP_IS_OPEN,
            TNS_LOB_OP_WRITE,
        )

        Sent = self._locator(_capture('oci11_lobop_write.hexdump'))
        for Name, Operation, Value in (
            ('oci11_lobop_get_length_reply.hexdump', TNS_LOB_OP_GET_LENGTH, 10),
            ('oci11_lobop_is_open_reply.hexdump', TNS_LOB_OP_IS_OPEN, 1),
            ('oci11_lobop_write_reply.hexdump', TNS_LOB_OP_WRITE, 5),
            ('oci11_lobop_close_reply.hexdump', TNS_LOB_OP_CLOSE, None),
        ):
            with self.subTest(Name):
                (Got, Locator, Rest) = decode_oci11_lobop(_capture(Name), Operation)
                self.assertEqual(Got, Value)
                self.assertEqual(len(Locator), len(Sent) - 2)
                self.assertEqual(decode_oci11_status(Rest)['error_code'], 0)
        (_, Written, _) = decode_oci11_lobop(
            _capture('oci11_lobop_write_reply.hexdump'), TNS_LOB_OP_WRITE
        )
        self.assertNotEqual(Written, Sent[2:])  # the write changed it

    def test_the_dialect_returns_the_value_and_the_locator(self):
        from seerdb.common.tns_consts import TNS_LOB_OP_GET_LENGTH

        Locator = self._locator(_capture('oci11_lobop_get_length.hexdump'))
        (Sends, Result) = _drive(
            Oci11Dialect(lambda: 7).lob_operation(Locator, TNS_LOB_OP_GET_LENGTH),
            [_capture('oci11_lobop_get_length_reply.hexdump')],
        )
        self.assertEqual(len(Sends), 1)
        self.assertEqual(Result, (10, Locator[2:]))

    def test_a_failed_call_raises(self):
        from seerdb.common.tns_consts import TNS_LOB_OP_WRITE

        with self.assertRaises(DatabaseError) as Raised:
            _drive(
                Oci11Dialect(lambda: 7).lob_operation(
                    b'\x00\x02ab', TNS_LOB_OP_WRITE, 1, 1, b'\x00x'
                ),
                [_capture('oci11_lobop_not_locked_reply.hexdump')],
            )
        self.assertEqual(Raised.exception.code, 22920)

    def test_an_unmeasured_call_is_refused(self):
        # A call on an array of locators, which no capture holds.
        from seerdb.common.tns_consts import TNS_LOB_OP_ARRAY, TNS_LOB_OP_GET_LENGTH

        Dialect = Oci11Dialect(lambda: 1)
        with self.assertRaises(NotSupportedError):
            _drive(
                Dialect.lob_operation(b'x', TNS_LOB_OP_ARRAY | TNS_LOB_OP_GET_LENGTH),
                [],
            )

    def test_a_write_counts_utf_16_code_units(self):
        # A character past the BMP is two of them; counted as one, the pooled
        # server process died (ORA-03137).
        from seerdb.common.tns_consts import AL16UTF16_CHARSET
        from seerdb.common.types import fv2_lob_payload

        self.assertEqual(
            fv2_lob_payload('\U0001f600!', False, AL16UTF16_CHARSET),
            ('\U0001f600!'.encode('utf-16-be'), 3),
        )


class Native11TempLobTest(_At11g):
    """Temporary LOBs and LOBs bound by their locators, against an OCI 11.2
    program's own calls."""

    def test_the_creation_is_oci_11_2s(self):
        from seerdb.common.tns import encode_oci11_create_temp

        for Name, LobType, Csfrm in (
            ('oci11_create_temp_clob.hexdump', 112, 1),
            ('oci11_create_temp_nclob.hexdump', 112, 2),
            ('oci11_create_temp_blob.hexdump', 113, 0),
        ):
            with self.subTest(Name):
                Captured = _capture(Name)
                self.assertEqual(
                    encode_oci11_create_temp(Captured[2], LobType, Csfrm), Captured
                )

    def test_the_dialect_returns_the_new_locator(self):
        from seerdb.common.tns import encode_oci11_create_temp

        (Sends, Locator) = _drive(
            Oci11Dialect(lambda: 7).create_temp_lob(False),
            [_capture('oci11_create_temp_reply.hexdump')],
        )
        self.assertEqual(Sends, [encode_oci11_create_temp(7, 112, 1)])
        # Bare, as every LOB call's reply answers with one: the reply's 40
        # bytes are a ub2 of 38 and the locator.
        self.assertEqual(len(Locator), 38)

    @staticmethod
    def _binds(Message, Count):
        # An execute's descriptors and what follows them: TTI_RXD and the
        # values. After the SQL text come the 13 al8i4 ub4s.
        from seerdb.common.tns import _OAC_FROM_OCI, _OCI, _oci_all8_head

        (_, LengthAt, _) = _oci_all8_head(Message)
        (_, Rest) = _OCI.read_chr(Message[LengthAt:])
        Rest = bytes(Rest)[52:]
        Oacs = []
        for _ in range(Count):
            (Oac, Rest) = _OAC_FROM_OCI(Rest, {'oci_12c': False})
            Oacs.append(Oac)
        return (Oacs, bytes(Rest))

    @staticmethod
    def _locators(Values, Count):
        # The locators a TTI_RXD of LOB binds carries: each a ub4 length and
        # the locator as a value.
        from seerdb.common.tns import _OCI

        Rest = Values[1:]
        Out = []
        for _ in range(Count):
            (_, Rest) = _OCI.read_n4(Rest)
            (Locator, Rest) = _OCI.read_value(Rest)
            Out.append(bytes(Locator))
        return Out

    def _same_binds(self, Name, Count, Make):
        Captured = _capture(Name)
        (Theirs, TheirValues) = self._binds(Captured, Count)
        Mine = encode_oci11_execute(
            Captured[2],
            Native11BindRequestTest._sql_of(Captured),
            2,
            1,
            Make(self._locators(TheirValues, Count)),
        )
        (Ours, OurValues) = self._binds(Mine, Count)
        Fields = ('data_type', 'max_length', 'charset', 'csfrm')
        self.assertEqual(
            [[O[F] for F in Fields] for O in Ours],
            [[T[F] for F in Fields] for T in Theirs],
        )
        self.assertEqual(OurValues, TheirValues)

    def test_temporary_lobs_bind_as_oci_binds_them(self):
        from seerdb.common.datatypes import TempLob

        self._same_binds(
            'oci11_execute_lob_binds.hexdump',
            3,
            lambda Locators: [
                TempLob(Locators[0][2:], False),
                TempLob(Locators[1][2:], False, csfrm=2),
                TempLob(Locators[2][2:], True),
            ],
        )

    def test_a_fetched_lob_binds_as_oci_binds_it(self):
        from seerdb.common.lob import LOB

        self._same_binds(
            'oci11_execute_lob_bind_fetched.hexdump',
            1,
            lambda Locators: [LOB(112, Locators[0])],
        )

    def test_a_null_lob_binds_as_oci_binds_it(self):
        # OCI 11.2's array insert with a NULL CLOB and BLOB in every row: the
        # descriptors a locator bind's, and each NULL a ub4 of 0 with no
        # locator (NullLobBind). seerdb's descriptor flags are sqlplus 11.2's,
        # as on every bind, where this program sent 1.
        from seerdb.common.tns import NullLobBind

        Captured = _capture('oci11_execute_array_null_lobs.hexdump')
        Rows = [[N, NullLobBind(False), NullLobBind(True)] for N in (1, 2, 3)]
        Mine = encode_oci11_execute(
            Captured[2],
            Native11BindRequestTest._sql_of(Captured),
            2,
            1,
            Rows[0],
            Rows[1:],
        )
        (Theirs, TheirValues) = self._binds(Captured, 3)
        (Ours, OurValues) = self._binds(Mine, 3)
        Fields = ('data_type', 'max_length', 'charset', 'csfrm')
        self.assertEqual(
            [[O[F] for F in Fields] for O in Ours],
            [[T[F] for F in Fields] for T in Theirs],
        )
        self.assertEqual(OurValues, TheirValues)

    def test_an_open_cursor_binds_in_as_oci_binds_it(self):
        # OCI 11.2's SQLT_RSET bind of an open statement handle IN: the OUT
        # form's descriptor, a REF CURSOR (102) of one byte, and the cursor's id
        # as a 4-byte value where the OUT form sends 0. The block's NUMBER OUT
        # bind follows, its descriptor NUMBER's.
        from seerdb.client.cursor import cursor as CursorBind
        from seerdb.common.tns import (
            _OAC_FROM_OCI,
            _encode_oci11_bind_oac,
            _encode_oci11_bind_value,
        )

        Captured = _capture('oci11_execute_refcursor_in.hexdump')
        ([Theirs, _], Rest) = self._binds(Captured, 2)
        self.assertEqual(Rest[:1], b'\x07')
        Bind = CursorBind()
        Bind.id = int.from_bytes(Rest[2:6], 'little')
        self.assertEqual(Bind.id, 3)
        (Ours, _) = _OAC_FROM_OCI(_encode_oci11_bind_oac(Bind), {'oci_12c': False})
        Fields = ('data_type', 'max_length', 'charset', 'csfrm')
        self.assertEqual([Ours[F] for F in Fields], [Theirs[F] for F in Fields])
        self.assertEqual(_encode_oci11_bind_value(Bind), bytes(Rest[1:6]))

    def test_the_dialect_takes_an_open_cursor_in_a_block_only(self):
        # Measured in a block; anywhere else it is refused before anything is
        # sent. Bound to an IN OUT parameter the cursor comes back, so its
        # position reads as a cursor cell.
        from seerdb.client.cursor import cursor as CursorBind

        Bind = CursorBind()
        Bind.id = 3
        self.assertEqual(Oci11Dialect._cursor_outs([1, Bind]), frozenset({1}))
        Gen = Oci11Dialect(lambda: 7).execute_query('select :1 from dual', [Bind])
        with self.assertRaises(NotSupportedError):
            Gen.send(None)

    def test_an_object_comes_back_in_its_cell(self):
        # A block's object OUT value is the native object cell it went out in,
        # with no indicator behind it: its image, the status after it (#2463).
        from seerdb.common.tns import decode_oci11_block

        (Directions, Values, Rest, _) = decode_oci11_block(
            _capture('oci11_object_out_reply.hexdump'), 1, Objects=frozenset({0})
        )
        self.assertEqual(Directions, [0x10])
        self.assertEqual(Values, [bytes.fromhex('84010c02c12b0568656c6c6f')])
        self.assertEqual(decode_oci11_status(Rest)['error_code'], 0)

    def test_an_object_var_binds_out_as_a_null_object(self):
        # An unset object Var -- the OUT bind -- goes as OCI 11.2's atomically
        # NULL instance: the toid, an image length of 0 and no image (#2463).
        from seerdb.common.datatypes import Var
        from seerdb.common.dbobject import DbObjectType
        from seerdb.common.tns import _encode_oci11_bind_value

        Captured = _capture('oci11_execute_object_null_out.hexdump')
        ([Theirs], Values) = self._binds(Captured, 1)
        Typ = DbObjectType('PYO', 'PYO_OBJ_T', Theirs['toid'], 1, [])
        Cell = _encode_oci11_bind_value(Var(Typ))
        self.assertEqual(bytes(Values[1 : 1 + len(Cell)]), Cell)

    def test_the_dialect_reads_an_object_out_as_its_image(self):
        # The block wraps the image in an ObjectImage of the bind's type, which
        # the cursor turns into a DbObject (#2463).
        from seerdb.common.datatypes import Var
        from seerdb.common.dbobject import DbObjectType, ObjectImage

        Typ = DbObjectType('PYO', 'PYO_OBJ_T', bytes(16), 1, [])
        Dialect = Oci11Dialect(lambda: 7)
        self.assertEqual(
            Dialect._object_outs([1, Var(Typ), Typ.newobject()]), frozenset({1, 2})
        )
        Image = Dialect._object_out_value(Var(Typ), b'\x84\x01')
        self.assertIsInstance(Image, ObjectImage)
        self.assertEqual((Image.type_name, Image.image), ('PYO_OBJ_T', b'\x84\x01'))
        self.assertIsNone(Dialect._object_out_value(Var(Typ), None))

    def test_a_binary_integer_binds_out_as_oci_binds_it(self):
        # OCI 11.2's SQLT_INT bind on 11g declares a NUMBER of 22 bytes, not the
        # integer type: before 12.1 the integer is the client's alone (#2463).
        from seerdb import DB_TYPE_BINARY_INTEGER
        from seerdb.common.datatypes import Var
        from seerdb.common.tns import _OAC_FROM_OCI, _encode_oci11_bind_oac

        Captured = _capture('oci11_execute_binary_integer_out.hexdump')
        ([Theirs], _) = self._binds(Captured, 1)
        (Ours, _) = _OAC_FROM_OCI(
            _encode_oci11_bind_oac(Var(DB_TYPE_BINARY_INTEGER)), {'oci_12c': False}
        )
        for Field in ('data_type', 'max_length', 'charset', 'csfrm'):
            self.assertEqual(Ours[Field], Theirs[Field], Field)
        self.assertEqual(Theirs['data_type'], 2)

    def test_a_binary_integer_comes_back_a_number_and_truncates(self):
        # 11g returns the NUMBER 2.9; the declared BINARY_INTEGER makes it 2.
        from seerdb.common.tns import decode_oci11_block
        from seerdb.common.tns_consts import TNS_TYPE_INT
        from seerdb.common.types import decode_value

        (_, Values, Rest, _) = decode_oci11_block(
            _capture('oci11_binary_integer_out_reply.hexdump'), 1
        )
        self.assertEqual(Values, [bytes.fromhex('c1035b')])
        self.assertEqual(decode_value({'data_type': TNS_TYPE_INT}, Values[0]), 2)
        self.assertEqual(decode_oci11_status(Rest)['error_code'], 0)

    def test_before_12_1_the_thin_bind_declares_a_number(self):
        # The converted form, and every pre-12.1 thin session, declares a
        # BINARY_INTEGER Var as OCI 11.2 does; from 12.1 on, as the integer.
        from seerdb import DB_TYPE_BINARY_INTEGER, DB_TYPE_NUMBER
        from seerdb.common.datatypes import Var
        from seerdb.common.tns import _ENCODE_FIELD_VERSION, encode_token_oac
        from seerdb.common.tns_consts import FIELD_VERSION_11_2, FIELD_VERSION_12_1

        for Version, Same in ((FIELD_VERSION_11_2, True), (FIELD_VERSION_12_1, False)):
            Token = _ENCODE_FIELD_VERSION.set(Version)
            try:
                Int = encode_token_oac(Var(DB_TYPE_BINARY_INTEGER))
                Number = encode_token_oac(Var(DB_TYPE_NUMBER))
            finally:
                _ENCODE_FIELD_VERSION.reset(Token)
            self.assertEqual(Int == Number, Same, Version)

    def test_an_object_binds_in_as_oci_binds_it(self):
        # OCI 11.2's SQLT_NTY bind (OCIBindObject) of PYO_OBJ_T (42, 'hello'),
        # on a dedicated 11g session (#2463): the descriptor an ADT of 2000
        # bytes with the type's OID and version, flags 0; the value the native
        # object cell, the constructed toid and the packed image. Both byte for
        # byte from the type's OID and layout alone.
        from seerdb.common.dbobject import DbObjectType
        from seerdb.common.tns import (
            _OAC_FROM_OCI,
            _encode_oci11_bind_oac,
            _encode_oci11_bind_value,
        )

        Captured = _capture('oci11_execute_object_bind.hexdump')
        ([Theirs, _], Values) = self._binds(Captured, 2)
        Typ = DbObjectType(
            'PYO',
            'PYO_OBJ_T',
            bytes.fromhex('5fb718dacaedebe5e060a8c096004fdb'),
            1,
            [
                {'name': 'N', 'data_type': 2},
                {'name': 'S', 'data_type': 1, 'charset': None},
            ],
        )
        Obj = Typ.newobject()
        Obj.N = 42
        Obj.S = 'hello'
        (Ours, _) = _OAC_FROM_OCI(_encode_oci11_bind_oac(Obj), {'oci_12c': False})
        self.assertEqual(Ours, Theirs)
        self.assertEqual(Values[:1], b'\x07')
        Cell = _encode_oci11_bind_value(Obj)
        self.assertEqual(bytes(Values[1 : 1 + len(Cell)]), Cell)

    def test_a_fetched_bfile_binds_as_oci_binds_it(self):
        # OCI 11.2's SQLT_BFILE bind of a fetched locator: the descriptor a
        # BFILE (114) of the LOB bind's 72 bytes, no charset; the value a ub4
        # length and the locator, its ub2 length in front, as fetched. OCI
        # follows its bind's descriptor with the select item's define, which
        # seerdb does not send.
        from seerdb.common.datatypes import BfileBind
        from seerdb.common.lob import LOB
        from seerdb.common.tns import (
            _OAC_FROM_OCI,
            _encode_oci11_bind_oac,
            _encode_oci11_bind_value,
        )

        Captured = _capture('oci11_execute_bfile_bind.hexdump')
        ([Theirs], Rest) = self._binds(Captured, 1)
        (_, Rest) = _OAC_FROM_OCI(Rest, {'oci_12c': False})  # the define
        self.assertEqual(Rest[:1], b'\x07')
        Value = bytes(Rest[1:])
        Locator = Value[5:]
        self.assertEqual(int.from_bytes(Locator[:2], 'big'), len(Locator) - 2)
        Fields = ('data_type', 'max_length', 'charset', 'csfrm')
        for Bind in (BfileBind(Locator), LOB(114, Locator)):
            with self.subTest(type(Bind).__name__):
                (Ours, _) = _OAC_FROM_OCI(
                    _encode_oci11_bind_oac(Bind), {'oci_12c': False}
                )
                self.assertEqual([Ours[F] for F in Fields], [Theirs[F] for F in Fields])
                self.assertEqual(_encode_oci11_bind_value(Bind), Value)

    def test_the_dialect_binds_an_unset_lob_var_in_a_dml_as_a_null(self):
        # In a DML an unset LOB Var is a NULL bound IN; in a block, an OUT bind.
        from seerdb.common.datatypes import DB_TYPE_BLOB, DB_TYPE_CLOB, Var
        from seerdb.common.tns import O8I_STMT_BEGIN, NullLobBind

        Bind = [1, Var(DB_TYPE_CLOB), Var(DB_TYPE_BLOB), 'x']
        self.assertEqual(
            Oci11Dialect._null_lobs(Bind),
            [1, NullLobBind(False), NullLobBind(True), 'x'],
        )
        Dialect = Oci11Dialect(lambda: 7)
        (BlockSql, DmlSql) = (b'begin :1 := null; end;', b'insert into t values (:1)')
        self.assertEqual(
            Dialect._encode_dml(DmlSql, 2, [Var(DB_TYPE_CLOB)]),
            encode_oci11_execute(7, DmlSql, 2, 1, [NullLobBind(False)]),
        )
        self.assertEqual(
            Dialect._encode_dml(BlockSql, O8I_STMT_BEGIN, [Var(DB_TYPE_CLOB)]),
            encode_oci11_execute(7, BlockSql, O8I_STMT_BEGIN, 1, [Var(DB_TYPE_CLOB)]),
        )

    def test_a_temporary_lob_can_be_made(self):
        from seerdb.client._conn_logic import temp_lobs_available

        class _Pooled11g:
            field_version = 6
            _dialect = Oci11Dialect(lambda: 1)

        class _Dedicated11g:
            field_version = 6
            _dialect = None

        self.assertTrue(temp_lobs_available(_Pooled11g()))
        self.assertFalse(temp_lobs_available(_Dedicated11g()))


class Native11LobOutTest(_At11g):
    """LOB OUT binds in a block, against an OCI 11.2 program's own."""

    def test_an_unset_lob_var_sends_the_empty_locator(self):
        from seerdb import DB_TYPE_CLOB
        from seerdb.common.datatypes import Var

        Captured = _capture('oci11_execute_lob_out.hexdump')
        Mine = encode_oci11_execute(
            Captured[2],
            Native11BindRequestTest._sql_of(Captured),
            8,
            1,
            [Var(DB_TYPE_CLOB)],
        )
        (Theirs, TheirValues) = Native11TempLobTest._binds(Captured, 1)
        (Ours, OurValues) = Native11TempLobTest._binds(Mine, 1)
        Fields = ('data_type', 'max_length', 'charset', 'csfrm')
        self.assertEqual([Ours[0][F] for F in Fields], [Theirs[0][F] for F in Fields])
        self.assertEqual(OurValues, TheirValues)

    def test_the_values_carry_the_locators(self):
        from seerdb.common.tns import decode_oci11_block

        (_, Values, Rest, _) = decode_oci11_block(
            _capture('oci11_block_lob_out_mixed_reply.hexdump'), 3, frozenset({1})
        )
        self.assertEqual(Values[0], bytes.fromhex('c12b'))  # 42
        self.assertEqual(len(Values[1]), 40)
        self.assertEqual(int.from_bytes(Values[1][:2], 'big'), 38)
        self.assertEqual(Values[2], b'abc')
        self.assertEqual(decode_oci11_status(Rest)['error_code'], 0)
        (_, Values, _, _) = decode_oci11_block(
            _capture('oci11_block_lob_out_null_reply.hexdump'), 1, frozenset({0})
        )
        self.assertEqual(Values, [None])

    def test_the_dialect_returns_a_lob_object(self):
        from seerdb import DB_TYPE_BLOB, DB_TYPE_CLOB
        from seerdb.common.datatypes import Var
        from seerdb.common.lob import LOB

        (_, Result) = _drive(
            Oci11Dialect(lambda: 7).execute_block(
                "begin :1 := to_blob(hextoraw('0102ff')); end;", [Var(DB_TYPE_BLOB)]
            ),
            [_capture('oci11_block_lob_out_reply.hexdump')],
        )
        (Value,) = Result[4][0]['out_values']
        self.assertIsInstance(Value, LOB)
        self.assertEqual((Value.data_type, len(Value.raw)), (113, 40))
        (_, Result) = _drive(
            Oci11Dialect(lambda: 7).execute_block(
                'begin :1 := null; end;', [Var(DB_TYPE_CLOB)]
            ),
            [_capture('oci11_block_lob_out_null_reply.hexdump')],
        )
        self.assertEqual(Result[4][0]['out_values'], [None])

    def test_an_unset_lob_var_outside_a_block_is_refused(self):
        from seerdb import DB_TYPE_CLOB
        from seerdb.common.datatypes import Var

        with self.assertRaises(NotSupportedError):
            Oci11Dialect._check_binds([Var(DB_TYPE_CLOB)])
        Oci11Dialect._check_binds([Var(DB_TYPE_CLOB)], block=True)


class Native11LongTest(_At11g):
    """LONG columns, against sqlplus 11.2's own query of one."""

    _REPLIES = (
        'oci11_long_describe_reply.hexdump',
        'oci11_long_row_reply.hexdump',
        'oci11_long_null_row_reply.hexdump',
        'oci11_long_wide_row_reply.hexdump',
        'oci11_long_end_reply.hexdump',
    )

    def test_the_fetch_is_sqlplus_11_2s(self):
        from seerdb.common.tns import encode_oci11_long_fetch

        Captured = _capture('oci11_long_fetch.hexdump')
        Native11BindRequestTest._same_but_the_pointer(
            self, encode_oci11_long_fetch(Captured[2], 3, 100000), Captured
        )

    def test_the_dialect_reads_each_row_with_it(self):
        # The execute brings the describe alone; each row then comes with the
        # LONG fetch, the whole value asked for, until ORA-01403.
        from seerdb.client.dialect import _LONG_WHOLE
        from seerdb.common.tns import encode_oci11_long_fetch

        Seq = iter(range(10, 99))
        (Sends, Result) = _drive(
            Oci11Dialect(lambda: next(Seq)).execute_query(
                'select id, l, n from pyo_drcp_lg order by id', None, 15
            ),
            [_capture(Name) for Name in self._REPLIES],
        )
        self.assertEqual(
            Result[4], [[1, 'abc', 10], [2, None, 20], [3, 'x' * 30000, 30]]
        )
        self.assertEqual(
            Sends[1:],
            [encode_oci11_long_fetch(S, 3, _LONG_WHOLE) for S in (11, 12, 13, 14)],
        )

    def test_any_other_fetch_is_the_plain_one(self):
        from seerdb.common.tns import encode_oci11_fetch

        self.assertEqual(
            Oci11Dialect(lambda: 7)._encode_fetch(3, 15, 4001),
            encode_oci11_fetch(7, 3, 15),
        )


class Native11RefCursorTest(_At11g):
    """REF CURSOR OUT binds and CURSOR(...) columns, against sqlplus 11.2's."""

    _BLOCK = (
        "BEGIN open :rc for select level n, 'r' || level s from dual connect by "
        'level <= 3; END;'
    )

    def test_the_bind_is_sqlplus_11_2s(self):
        from seerdb import DB_TYPE_CURSOR
        from seerdb.common.datatypes import Var

        Captured = _capture('oci11_execute_refcursor_out.hexdump')
        Mine = encode_oci11_execute(
            Captured[2],
            Native11BindRequestTest._sql_of(Captured),
            8,
            1,
            [Var(DB_TYPE_CURSOR)],
        )
        (Theirs, TheirValues) = Native11TempLobTest._binds(Captured, 1)
        (Ours, OurValues) = Native11TempLobTest._binds(Mine, 1)
        Fields = ('data_type', 'max_length', 'charset', 'csfrm')
        self.assertEqual([Ours[0][F] for F in Fields], [Theirs[0][F] for F in Fields])
        self.assertEqual(OurValues, TheirValues)

    def test_the_fetch_is_sqlplus_11_2s(self):
        from seerdb.common.tns import encode_oci11_cursor_fetch

        Captured = _capture('oci11_cursor_fetch.hexdump')
        Native11BindRequestTest._same_but_the_pointer(
            self, encode_oci11_cursor_fetch(Captured[2], 3, 15, 42), Captured
        )

    def test_the_dialect_reads_the_cursor_it_opened(self):
        # The block's OUT value is the opened cursor; its rows come with the
        # cursor's fetch, as wide as its widest column, then it is closed.
        from seerdb import DB_TYPE_CURSOR
        from seerdb.common.datatypes import Var
        from seerdb.common.tns import encode_oci11_cursor_fetch

        Seq = iter(range(10, 99))
        Dialect = Oci11Dialect(lambda: next(Seq))
        (Sends, Result) = _drive(
            Dialect.execute_block(self._BLOCK, [Var(DB_TYPE_CURSOR)]),
            [
                _capture('oci11_block_refcursor_reply.hexdump'),
                _capture('oci11_cursor_rows_reply.hexdump'),
            ],
        )
        (Marker,) = Result[4][0]['out_values']
        self.assertEqual(Marker['cursor_id'], 3)
        self.assertEqual([C['column_name'] for C in Marker['row_format']], ['N', 'S'])
        self.assertEqual(Marker['rows'], [[1, 'r1'], [2, 'r2'], [3, 'r3']])
        self.assertEqual(Sends[1], encode_oci11_cursor_fetch(11, 3, 15, 42))
        self.assertIn(3, Dialect._to_close)  # with the block's own

    def test_an_unopened_cursor_is_none(self):
        from seerdb.common.tns import decode_oci11_block

        (_, Values, Rest, _) = decode_oci11_block(
            _capture('oci11_block_refcursor_unopened_reply.hexdump'),
            1,
            Cursors=frozenset({0}),
        )
        self.assertEqual(Values, [None])
        self.assertEqual(decode_oci11_status(Rest)['error_code'], 0)

    def test_a_cursor_column_carries_its_cursor(self):
        from seerdb.common.tns import decode_oci11_rows

        (Columns, Rest) = decode_oci11_describe(
            _capture('oci11_cursor_column_reply.hexdump')
        )
        (Rows, _, _) = decode_oci11_rows(Rest, Columns, None)
        ((K, (Cursor, Nested)),) = Rows
        self.assertEqual((K, Cursor), ('x', 1))
        self.assertEqual([C['column_name'] for C in Nested], ['M'])

    def test_what_is_still_refused(self):
        # A REF CURSOR, OUT or bound IN, outside a block; in a block, both go.
        from seerdb import DB_TYPE_CURSOR
        from seerdb.common.datatypes import RefCursorBind, Var

        with self.assertRaises(NotSupportedError):
            Oci11Dialect._check_binds([Var(DB_TYPE_CURSOR)])  # outside a block
        with self.assertRaises(NotSupportedError):
            Oci11Dialect._check_binds([RefCursorBind()])  # IN, outside a block
        Oci11Dialect._check_binds([Var(DB_TYPE_CURSOR)], block=True)
        Oci11Dialect._check_binds([RefCursorBind()], block=True)


class Native11PingAndParseTest(_At11g):
    """ping() and parse(), against an OCI 11.2 program's OCIPing and its
    describe-only execute."""

    def test_the_ping_is_oci_11_2s(self):
        from seerdb.common.tns import decode_oci11_ping, encode_oci11_ping

        Captured = _capture('oci11_ping.hexdump')
        self.assertEqual(encode_oci11_ping(Captured[2]), Captured)
        self.assertEqual(
            decode_oci11_ping(_capture('oci11_ping_reply.hexdump'))['call_status'], 1
        )

    def test_the_dialect_pings(self):
        # A first call's reply has the session return ahead of the TTI_STA.
        Sessions = []
        for Name in ('oci11_ping_reply.hexdump', 'oci11_ping_first_reply.hexdump'):
            with self.subTest(Name):
                Dialect = Oci11Dialect(lambda: 7, lambda S, N: Sessions.append(S))
                (Sends, _) = _drive(Dialect.ping(), [_capture(Name)])
                self.assertEqual(len(Sends), 1)
        self.assertEqual(len(Sessions), 1)

    def test_a_parsed_query_is_described_as_oci_describes_it(self):
        # OCI's OCI_DESCRIBE_ONLY execute: PARSE | DESCRIBE | NOT_PLSQL, nothing
        # to run; the SQL's length the one difference, which seerdb declares at
        # three times, as sqlplus 11.2 does.
        from seerdb.common.tns import _ALL8_HEAD_FROM_OCI_WIDE

        Captured = _capture('oci11_execute_describe_only.hexdump')
        Sql = Native11BindRequestTest._sql_of(Captured)
        Mine = encode_oci11_execute(
            Captured[2], Sql, O8I_STMT_SELECT, 1, ParseOnly=True
        )
        (Ours, _) = _ALL8_HEAD_FROM_OCI_WIDE(Mine)
        (Theirs, _) = _ALL8_HEAD_FROM_OCI_WIDE(Captured)
        self.assertEqual(
            {K: V for K, V in Ours.items() if Ours[K] != Theirs[K]},
            {'sql_length': 3 * len(Sql)},
        )
        self.assertEqual(Mine[-52:], Captured[-52:])  # the al8i4
        (_, Result) = _drive(
            Oci11Dialect(lambda: 7).parse(Sql.decode()),
            [_capture('oci11_describe_only_reply.hexdump')],
        )
        self.assertEqual([C['column_name'] for C in Result[3][1]], ['A', 'B'])
        self.assertEqual(Result[4], [])

    def test_a_parsed_dml_ran_nothing(self):
        # Its status has an INSERT's command type and no rowid behind it: read
        # as an executed one's, the rowid that is not there ran off the end.
        from seerdb.common.exceptions import Truncated

        Reply = _capture('oci11_parse_dml_reply.hexdump')
        with self.assertRaises(Truncated):
            decode_oci11_status(Reply)
        self.assertIsNone(decode_oci11_status(Reply, Executed=False)['rowid'])
        (_, Result) = _drive(
            Oci11Dialect(lambda: 7).parse('insert into pyo_drcp_pz values (1)'),
            [Reply],
        )
        self.assertEqual(Result[3], (None, None))


class Native11BfileTest(_At11g):
    """BFILE columns and their calls, against an OCI 11.2 program's own."""

    @staticmethod
    def _bfile():
        # The BFILE the captured query returned, as the dialect reads its row.
        from seerdb.common.tns import decode_oci11_rows

        (Columns, Rest) = decode_oci11_describe(
            _capture('oci11_bfile_query_reply.hexdump')
        )
        ((Lob,),) = decode_oci11_rows(Rest, Columns, None)[0]
        return Lob

    def test_the_row_carries_the_locator(self):
        Lob = self._bfile()
        self.assertEqual((Lob.data_type, len(Lob.raw)), (114, 59))

    def test_the_calls_are_oci_11_2s(self):
        from seerdb.common.tns import encode_oci11_lobop
        from seerdb.common.tns_consts import (
            TNS_LOB_FILE_READONLY,
            TNS_LOB_OP_FILE_CLOSE,
            TNS_LOB_OP_FILE_EXISTS,
            TNS_LOB_OP_FILE_OPEN,
        )

        for Name, Operation, Amount in (
            ('oci11_lobop_file_exists.hexdump', TNS_LOB_OP_FILE_EXISTS, 0),
            (
                'oci11_lobop_file_open.hexdump',
                TNS_LOB_OP_FILE_OPEN,
                TNS_LOB_FILE_READONLY,
            ),
            ('oci11_lobop_file_close.hexdump', TNS_LOB_OP_FILE_CLOSE, 0),
        ):
            with self.subTest(Name):
                Captured = _capture(Name)
                self.assertEqual(
                    encode_oci11_lobop(
                        Captured[2],
                        Native11LobCallTest._locator(Captured),
                        Operation,
                        0,
                        Amount,
                    ),
                    Captured,
                )

    def test_the_dialect_reads_the_file(self):
        # FILE_OPEN, then GET_LENGTH and READ on the locator it opened, then
        # FILE_CLOSE on it too.
        from seerdb.common.tns import encode_oci11_lobop
        from seerdb.common.tns_consts import (
            TNS_LOB_OP_FILE_CLOSE,
            TNS_LOB_OP_FILE_OPEN,
            TNS_LOB_OP_GET_LENGTH,
        )

        Locator = self._bfile().raw
        Seq = iter(range(10, 99))
        (Sends, Content) = _drive(
            Oci11Dialect(lambda: next(Seq)).bfile_read(Locator),
            [
                _capture(Name)
                for Name in (
                    'oci11_lobop_file_open_reply.hexdump',
                    'oci11_lobop_file_length_reply.hexdump',
                    'oci11_lob_read_bfile_reply.hexdump',
                    'oci11_lobop_file_close_reply.hexdump',
                )
            ],
        )
        self.assertEqual(Content, b'hello bfile from disk')
        self.assertEqual(
            Sends[0], encode_oci11_lobop(10, Locator, TNS_LOB_OP_FILE_OPEN, 0, 11)
        )
        Opened = Native11LobCallTest._locator(Sends[1])
        self.assertNotEqual(Opened, Locator)
        self.assertEqual(
            Sends[1], encode_oci11_lobop(11, Opened, TNS_LOB_OP_GET_LENGTH)
        )
        self.assertEqual(
            Sends[3], encode_oci11_lobop(13, Opened, TNS_LOB_OP_FILE_CLOSE)
        )

    def test_exists_is_a_flag(self):
        from seerdb.common.tns import decode_oci11_lobop
        from seerdb.common.tns_consts import TNS_LOB_OP_FILE_EXISTS

        (Value, _, Rest) = decode_oci11_lobop(
            _capture('oci11_lobop_file_exists_reply.hexdump'), TNS_LOB_OP_FILE_EXISTS
        )
        self.assertEqual(Value, 1)
        self.assertEqual(decode_oci11_status(Rest)['error_code'], 0)


class Native11ObjectTest(_At11g):
    """Object and collection columns, against 11g's reply to a pooled session."""

    _SQL = 'select id, p, ns from pyo_drcp_ot order by id'

    def test_the_cells_are_the_types_images(self):
        # Each an image for the cursor to decode against its type, as on the
        # native 9i dialect; a NULL none.
        from seerdb.common.dbobject import ObjectImage

        (_, Result) = _drive(
            Oci11Dialect(lambda: 7).execute_query(self._SQL, None, 15),
            [_capture('oci11_object_query_reply.hexdump')],
        )
        (Columns, Rows) = (Result[3][1], Result[4])
        self.assertEqual(
            [(C['column_name'], C.get('type_name')) for C in Columns],
            [('ID', None), ('P', 'PYO_DRCP_PT'), ('NS', 'PYO_DRCP_NUMS')],
        )
        ((One, Point, Numbers), (Two, NoPoint, NoNumbers)) = Rows
        self.assertEqual((One, Two), (1, 2))
        for Cell, Name in ((Point, 'PYO_DRCP_PT'), (Numbers, 'PYO_DRCP_NUMS')):
            self.assertIsInstance(Cell, ObjectImage)
            self.assertEqual(Cell.type_name, Name)
        self.assertEqual((NoPoint, NoNumbers), (None, None))


class Native11ScrollTest(_At11g):
    """Scrollable cursors, against an OCI 11.2 program's own."""

    _SQL = 'select level n from dual connect by level <= 10'

    @staticmethod
    def _al8i4(Message):
        # An execute's 13 al8i4 ub4s, after its SQL text.
        from seerdb.common.tns import _OCI, _oci_all8_head

        (_, LengthAt, _) = _oci_all8_head(Message)
        (_, Rest) = _OCI.read_chr(Message[LengthAt:])
        Rest = bytes(Rest)
        return [int.from_bytes(Rest[K : K + 4], 'little') for K in range(0, 52, 4)]

    def test_the_open_asks_for_a_scrollable_cursor(self):
        # OCI's al8i4: SCROLLABLE | NO_CANCEL_ON_EOF, CURRENT, row 1.
        Captured = _capture('oci11_execute_scrollable.hexdump')
        Mine = encode_oci11_execute(
            Captured[2], self._SQL.encode(), O8I_STMT_SELECT, 1, Scrollable=True
        )
        self.assertEqual(self._al8i4(Mine), self._al8i4(Captured))

    def test_the_fetches_are_oci_11_2s(self):
        from seerdb.common.tns import encode_oci11_scroll_fetch

        for Name, Last, Position in (
            ('oci11_scroll_fetch_next.hexdump', False, 2),
            ('oci11_scroll_fetch_last.hexdump', True, 0),
        ):
            with self.subTest(Name):
                Captured = _capture(Name)
                Native11BindRequestTest._same_but_the_pointer(
                    self,
                    encode_oci11_scroll_fetch(Captured[2], 1, 1, 4, Last, Position),
                    Captured,
                )

    def test_the_dialect_opens_and_scrolls(self):
        # The open brings the first row and keeps the cursor; a scroll brings
        # its rows and the cursor's position; past the end, none, at the end.
        from seerdb.common.tns_consts import (
            TNS_FETCH_ORIENTATION_ABSOLUTE,
            TNS_FETCH_ORIENTATION_LAST,
        )

        Dialect = Oci11Dialect(lambda: 7)
        (_, Result) = _drive(
            Dialect.execute_scrollable(self._SQL, None, 1),
            [_capture('oci11_scrollable_reply.hexdump')],
        )
        (Code, Cursor, (Position, Columns), Rows) = (
            Result[1],
            Result[2],
            Result[3],
            Result[4],
        )
        self.assertEqual((Code, Cursor, Position, Rows), (0, 1, 1, [[1]]))
        self.assertEqual(Dialect._to_close, [])  # kept open
        (_, Scrolled) = _drive(
            Dialect.scroll_fetch(1, TNS_FETCH_ORIENTATION_LAST, 0, Columns, 1, None),
            [_capture('oci11_scroll_last_reply.hexdump')],
        )
        self.assertEqual(Scrolled, ([[10]], False, 10))
        (_, Past) = _drive(
            Dialect.scroll_fetch(
                1, TNS_FETCH_ORIENTATION_ABSOLUTE, 20, Columns, 1, None
            ),
            [_capture('oci11_scroll_past_end_reply.hexdump')],
        )
        self.assertEqual(Past[:2], ([], True))


class Native11ReturningTest(_At11g):
    """A DML's RETURNING ... INTO, an array DML's too, against an OCI 11.2
    program's own."""

    _SQL = 'update pyo_drcp_ar set g = g + 10 where g = :1 returning id, s into :2, :3'

    @staticmethod
    def _binds(Message, Count):
        # An execute's options, al8i4, descriptors and the values after them.
        from seerdb.common.tns import (
            _ALL8_HEAD_FROM_OCI_WIDE,
            _OAC_FROM_OCI,
            _OCI,
            _oci_all8_head,
        )

        (Head, _) = _ALL8_HEAD_FROM_OCI_WIDE(Message)
        (_, LengthAt, _) = _oci_all8_head(Message)
        (_, Rest) = _OCI.read_chr(Message[LengthAt:])
        Rest = bytes(Rest)
        Al8i4 = Rest[:52]
        Rest = Rest[52:]
        Oacs = []
        for _ in range(Count):
            (Oac, Rest) = _OAC_FROM_OCI(Rest, {'oci_12c': False})
            Oacs.append(Oac)
        return (Head['options'], Al8i4, Oacs, bytes(Rest))

    def test_the_execute_is_oci_11_2s(self):
        # Its options, al8i4 and values are OCI's, and its targets' descriptors
        # carry OCI's flags 5. (seerdb's IN descriptors carry sqlplus's flags,
        # and a VARCHAR2's size three bytes a character, as everywhere else.)
        from seerdb import DB_TYPE_NUMBER, DB_TYPE_VARCHAR
        from seerdb.common.datatypes import Var

        Captured = _capture('oci11_execute_array_returning.hexdump')
        Out = [Var(DB_TYPE_NUMBER, 22), Var(DB_TYPE_VARCHAR, 10)]
        Mine = encode_oci11_execute(
            Captured[2],
            self._SQL.encode(),
            oci11_stmt_type(self._SQL.upper()),
            1,
            [1, *Out],
            [[2, *Out], [7, *Out]],
            Returning=frozenset({1, 2}),
        )
        (OurOptions, OurAl8i4, Ours, OurValues) = self._binds(Mine, 3)
        (TheirOptions, TheirAl8i4, Theirs, TheirValues) = self._binds(Captured, 3)
        self.assertEqual((OurOptions, OurAl8i4), (TheirOptions, TheirAl8i4))
        self.assertEqual(OurValues, TheirValues)
        self.assertEqual(
            [(O['data_type'], O['flags']) for O in Ours[1:]],
            [(T['data_type'], T['flags']) for T in Theirs[1:]],
        )

    def test_each_iteration_brings_its_rows(self):
        from seerdb.common.tns import decode_oci11_returning

        (Records, Rest, _) = decode_oci11_returning(
            _capture('oci11_array_returning_reply.hexdump'), 3, [1, 2], 3
        )
        self.assertEqual(
            [R['return_values'] for R in Records],
            [
                [
                    [bytes.fromhex('c202'), bytes.fromhex('c20202')],
                    [b'abcdef', None],
                ],
                [[bytes.fromhex('c203')], [b'x']],
                [[], []],
            ],
        )
        self.assertEqual(Records[0]['return_lengths'], [[0, 0], [0, -1]])
        self.assertEqual(decode_oci11_status(Rest)['row_kind'], 3)

    def test_a_cut_value_says_its_length(self):
        from seerdb.common.tns import decode_oci11_returning

        ((Record,), _, _) = decode_oci11_returning(
            _capture('oci11_returning_cut_reply.hexdump'), 2, [1], 1
        )
        self.assertEqual(Record['return_values'], [[b'ab', None]])
        self.assertEqual(Record['return_lengths'], [[6, -1]])

    def test_a_failing_one_has_its_binds_flushed_first(self):
        # Asked to flush out its binds, the dialect echoes TTI_FOB, then reads
        # the error; unanswered, the server took the next call for a protocol
        # violation and the pooled server process died.
        from seerdb import DB_TYPE_NUMBER
        from seerdb.common.datatypes import Var

        (Sends, Result) = _drive(
            Oci11Dialect(lambda: 7).execute_returning(
                'insert into pyo_drcp_rf (v) values (:1) returning id into :2',
                [1.5, Var(DB_TYPE_NUMBER, 22)],
                None,
                frozenset({1}),
            ),
            [
                _capture('oci11_returning_flush_request.hexdump'),
                _capture('oci11_returning_error_reply.hexdump'),
            ],
        )
        self.assertEqual(Sends[1], bytes([0x13]))
        self.assertEqual(Result[1], 1400)


class Native11ReplyTest(_At11g):
    """11g's replies, read by the codec."""

    def test_a_query_reply_is_read(self):
        (Columns, Rest) = decode_oci11_describe(_capture('oci11_query_reply.hexdump'))
        self.assertEqual([C['column_name'] for C in Columns], ['N', 'S', 'D', 'Z'])
        from seerdb.common.tns import decode_9i_oall8_exec_response

        (Rows, Terminal, _) = decode_9i_oall8_exec_response(Rest, Columns, None)
        self.assertEqual(Rows, [[1, 'abc', datetime.datetime(2026, 11, 5), None]])
        Status = decode_oci11_status(Terminal)
        self.assertEqual((Status['cursor'], Status['error_code']), (1, 0))

    def test_a_dml_reply_is_read(self):
        Status = decode_oci11_status(_capture('oci11_dml_reply.hexdump'))
        self.assertEqual((Status['cursor'], Status['row_kind']), (3, 1))
        self.assertEqual(Status['error_code'], 0)

    def test_an_error_reply_is_read(self):
        Status = decode_oci11_status(_capture('oci11_error_reply.hexdump'))
        self.assertEqual((Status['cursor'], Status['error_code']), (4, 942))
        self.assertEqual(Status['error_pos'], 14)
        self.assertEqual(Status['message'], 'ORA-00942: table or view does not exist')

    def test_the_first_reply_carries_the_pooled_session(self):
        (Session, Rest) = decode_oci11_piggybacks(_capture('oci11_first_reply.hexdump'))
        self.assertEqual((Session['session_id'], Session['serial']), (67, 4155))
        self.assertEqual(Rest[0], 0x10)  # the describe follows

    def test_an_unknown_token_is_an_error_not_a_wait(self):
        # Where the OER should be, anything else fails at once: read as "not
        # here yet", it left the dialect waiting for bytes that never came.
        from seerdb.common.exceptions import DataError, Truncated

        with self.assertRaises(DataError):
            decode_oci11_status(b'\x07\x00')
        with self.assertRaises(Truncated):
            decode_oci11_status(b'')


class Native11RowImageTest(_At11g):
    """Rows sent as row images: a row header's byte 2 with 0x08 says so."""

    def _rows(self, name, columns=None, last=None):
        from seerdb.common.tns import decode_oci11_rows

        Data = _capture(name)
        if columns is None:
            (columns, Data) = decode_oci11_describe(Data)
        (Rows, Terminal, Last) = decode_oci11_rows(Data, columns, last)
        return (columns, Rows, decode_oci11_status(Terminal), Last)

    def test_a_long_cell_and_a_trailing_null(self):
        (Columns, Rows, Status, _) = self._rows('oci11_row_image_reply.hexdump')
        self.assertEqual([C['column_name'] for C in Columns], ['N', 'S', 'Z'])
        self.assertEqual(Rows, [[1, 'x' * 300, None]])
        self.assertEqual(Status['error_code'], 0)

    def test_the_fetch_after_it(self):
        (Columns, _, _, Last) = self._rows('oci11_row_image_reply.hexdump')
        (_, Rows, Status, _) = self._rows(
            'oci11_row_image_fetch_reply.hexdump', Columns, Last
        )
        self.assertEqual(Rows, [[2, 'short', 'zz'], [3, None, None]])
        self.assertEqual(Status['error_code'], 1403)

    def test_a_cell_past_the_row_is_an_error(self):
        from seerdb.common.exceptions import DataError
        from seerdb.common.tns import _oci11_row_image

        with self.assertRaises(DataError):
            _oci11_row_image(bytes([0x2C, 1, 1, 5, 0xC1]), [{'data_type': 2}])


class Native11StatusTest(_At11g):
    """What a status carries besides its OER."""

    def test_an_alter_session_returns_its_settings(self):
        Reply = _capture('oci11_alter_session_reply.hexdump')
        (Session, Rest) = decode_oci11_piggybacks(Reply)
        self.assertIsNone(Session)  # behind the return parameters, not ahead
        Status = decode_oci11_status(Rest)
        self.assertEqual(Status['error_code'], 0)
        Values = {bytes(P.get('value') or b'') for P in Status['keywords']}
        self.assertEqual(len(Status['keywords']), 18)
        self.assertIn(b'YYYY-MM-DD', Values)

    def test_a_dml_reports_the_row_it_touched(self):
        Status = decode_oci11_status(_capture('oci11_dml_reply.hexdump'))
        self.assertEqual(len(Status['rowid']), 18)  # a heap table's, extended

    def test_an_index_organized_tables_rowid_is_logical(self):
        Status = decode_oci11_status(_capture('oci11_iot_insert_reply.hexdump'))
        self.assertEqual(Status['rowid'], '*BAEAJrMCwQL+')

    def test_a_query_carries_no_rowid(self):
        (Columns, Rest) = decode_oci11_describe(_capture('oci11_query_reply.hexdump'))
        from seerdb.common.tns import decode_oci11_rows

        (_, Terminal, _) = decode_oci11_rows(Rest, Columns, None)
        self.assertIsNone(decode_oci11_status(Terminal)['rowid'])


class Native11DialectTest(_At11g):
    """The dialect's calls, driven with 11g's captured replies."""

    def setUp(self):
        super().setUp()
        self.seq = iter(range(10, 100))
        self.sessions = []
        self.dialect = Oci11Dialect(
            lambda: next(self.seq), lambda *s: self.sessions.append(s)
        )

    def test_a_query_reads_its_row_and_fetches_to_the_end(self):
        (Sends, Result) = _drive(
            self.dialect.execute_query('select 1 from dual', None, 15),
            [
                _capture('oci11_query_reply.hexdump'),
                _capture('oci11_fetch_end_reply.hexdump'),
            ],
        )
        self.assertEqual(Result[4], [[1, 'abc', datetime.datetime(2026, 11, 5), None]])
        self.assertEqual(len(Sends), 2)  # the execute, then a fetch from cursor 1
        self.assertEqual(Sends[1], encode_oci11_fetch(11, 1, 15))
        # The cursor is closed with the next call.
        (Sends, _) = _drive(
            self.dialect.execute_dml('commit'), [_capture('oci11_dml_reply.hexdump')]
        )
        self.assertTrue(Sends[0].startswith(encode_oci11_close_cursors(12, [1])))

    def test_the_first_reply_tells_the_pooled_session(self):
        (_, Result) = _drive(
            self.dialect.execute_query('select 1 from dual', None, 15),
            [_capture('oci11_first_reply.hexdump')],
        )
        self.assertEqual(Result[4], [['POOLED', '67']])
        self.assertIn((67, 4155), self.sessions)

    def test_a_dml_counts_its_rows(self):
        (_, Result) = _drive(
            self.dialect.execute_dml("insert into t values (1, 'one')"),
            [_capture('oci11_dml_reply.hexdump')],
        )
        self.assertEqual((Result[1], Result[3][0]), (0, 1))
        self.assertEqual(len(Result[6]), 18)  # the touched row, lastrowid

    def test_each_reply_tells_its_call_status(self):
        # The call status (transaction_in_progress reads it) and the error code
        # (is_healthy reads it: a dedicated server answers a killed session with
        # ORA-00028, #2463).
        Statuses = []
        Dialect = Oci11Dialect(
            lambda: next(self.seq), None, lambda S, C: Statuses.append((S, C))
        )
        _drive(
            Dialect.execute_dml("insert into t values (1, 'one')"),
            [_capture('oci11_dml_reply.hexdump')],
        )
        (Status, Code) = Statuses[-1]
        self.assertTrue(Status & 0x02)  # TXN_IN_PROGRESS, a row inserted
        self.assertEqual(Code, 0)

    def test_a_failed_query_raises_with_its_position(self):
        with self.assertRaises(DatabaseError) as Raised:
            _drive(
                self.dialect.execute_query('select * from no_such_table', None, 15),
                [_capture('oci11_error_reply.hexdump')],
            )
        self.assertEqual(Raised.exception.code, 942)
        self.assertEqual(Raised.exception.offset, 14)

    def test_what_is_not_built_is_refused_before_it_is_sent(self):
        from seerdb import DB_TYPE_CLOB, DB_TYPE_CURSOR
        from seerdb.common.datatypes import Var

        for Call in (
            lambda: self.dialect.execute_query(
                'select :1 from dual', [Var(DB_TYPE_CURSOR)], 15
            ),
            lambda: self.dialect.execute_query(
                'select :1 from dual', [Var(DB_TYPE_CLOB)], 15
            ),
        ):
            with self.assertRaises(NotSupportedError):
                _drive(Call(), [])

    def test_a_block_reads_its_out_values(self):
        from seerdb import DB_TYPE_BINARY_DOUBLE, DB_TYPE_NUMBER, DB_TYPE_VARCHAR
        from seerdb.common.datatypes import Var

        Binds = [Var(DB_TYPE_NUMBER, 22), Var(DB_TYPE_VARCHAR, 20)]
        Binds[0].setvalue(0, 42)
        Binds[1].setvalue(0, 'hello')
        Binds.append(Var(DB_TYPE_BINARY_DOUBLE, 8))
        (_, Result) = _drive(
            self.dialect.execute_block(
                'begin :n := :n * 2; :s := upper(:s); :d := 1.5; end;', Binds
            ),
            [_capture('oci11_block_out_reply.hexdump')],
        )
        Record = Result[4][0]
        self.assertEqual(Record['directions'], [0x30, 0x30, 0x10])
        self.assertEqual(Record['out_positions'], [0, 1, 2])
        self.assertEqual(Record['out_values'][1], b'HELLO')

    def test_a_first_block_tells_the_pooled_session(self):
        (_, Result) = _drive(
            self.dialect.execute_block('begin :n := 42; end;', [None] * 4),
            [_capture('oci11_block_first_reply.hexdump')],
        )
        self.assertEqual(len(self.sessions), 1)
        self.assertIsNone(Result[4][0]['out_values'][3])  # the NULL

    def test_it_serves_queries_dml_and_its_own_transactions(self):
        from seerdb.client.dialect import (
            CAP_ARRAY_DML,
            CAP_BLOCK,
            CAP_DML,
            CAP_OWN_TXN,
            CAP_QUERY,
        )

        Caps = self.dialect.capabilities()
        self.assertEqual(
            Caps & {CAP_QUERY, CAP_DML, CAP_OWN_TXN}, {CAP_QUERY, CAP_DML, CAP_OWN_TXN}
        )
        self.assertIn(CAP_BLOCK, Caps)
        self.assertIn(CAP_ARRAY_DML, Caps)


class Native11AppContextTest(_At11g):
    """An application context's change, against an OCI 11.2 program's
    OCIAppCtxSet, OCIAppCtxClearAll and OCIPing through the pool."""

    def test_a_set_and_a_clear_are_oci_11_2s(self):
        from seerdb.common.tns import (
            decode_oci11_app_context,
            encode_oci11_app_context,
        )

        for Name, Entries in (
            ('oci11_app_context_set.hexdump', {'ATTR1': 'VALUE1', 'ATTR2': 'VALUE2'}),
            ('oci11_app_context_clear.hexdump', {}),
        ):
            with self.subTest(Name):
                Captured = _capture(Name)
                self.assertEqual(
                    encode_oci11_app_context(Captured[2], 'CLIENTCONTEXT', Entries),
                    Captured,
                )
                (Fields, Rest) = decode_oci11_app_context(Captured)
                self.assertEqual(Rest, b'')
                self.assertEqual(Fields['namespace'], b'CLIENTCONTEXT')
                self.assertEqual(
                    {E['key']: E['value'] for E in Fields['entries']},
                    {K.encode(): V.encode() for K, V in Entries.items()},
                )

    def test_a_ping_carries_the_context_ahead_of_the_close(self):
        # As OCIPing's: the context's piggyback, the close of the cursor the
        # last query left, then the ping, each its sequence number in order;
        # the change sent once.
        from seerdb.common.tns_consts import TNS_FUNC_APP_CONTEXT

        Changed = [{'CLIENTCONTEXT': {'ATTR1': 'PING'}}]
        Seq = iter(range(20, 30))
        Dialect = Oci11Dialect(
            lambda: next(Seq),
            take_app_context=lambda: Changed.pop() if Changed else {},
        )
        Dialect.close_cursor(1)
        (Sends, _) = _drive(Dialect.ping(), [_capture('oci11_ping_reply.hexdump')])
        self.assertEqual(Sends, [_capture('oci11_ping_with_piggybacks.hexdump')])
        (Sends, _) = _drive(Dialect.ping(), [_capture('oci11_ping_reply.hexdump')])
        self.assertNotIn(bytes([0x11, TNS_FUNC_APP_CONTEXT]), Sends[0])

    def test_the_dialect_takes_application_context(self):
        from seerdb.client.dialect import CAP_APP_CONTEXT

        self.assertIn(CAP_APP_CONTEXT, Oci11Dialect(lambda: 7).capabilities())


class Native11EndToEndTest(_At11g):
    # Where a captured piggyback holds what the server ignores: the client heap
    # addresses of the attributes the call didn't change, and OCI's execution
    # context sequence.
    POINTERS = (
        (27, 'client_identifier'),
        (43, 'module'),
        (59, 'action'),
        (91, 'client_info'),
    )
    SEQUENCE = range(89, 91)

    def _normalized(self, Name, Attrs):
        Captured = bytearray(_capture(Name))
        Captured[self.SEQUENCE.start : self.SEQUENCE.stop] = bytes(2)
        for At, Attr in self.POINTERS:
            if Attr not in Attrs:
                Captured[At : At + 8] = bytes(8)
        return bytes(Captured)

    def test_each_attribute_is_oci_11_2s(self):
        from seerdb.common.tns import encode_oci11_end_to_end

        for Name, Attrs in (
            ('oci11_end_to_end_module.hexdump', {'module': 'SOLOMOD', 'action': None}),
            ('oci11_end_to_end_action.hexdump', {'action': 'ACT1'}),
            ('oci11_end_to_end_client_info.hexdump', {'client_info': 'INFO1'}),
            (
                'oci11_end_to_end_client_identifier.hexdump',
                {'client_identifier': 'CID1'},
            ),
        ):
            with self.subTest(Name):
                Captured = self._normalized(Name, Attrs)
                self.assertEqual(encode_oci11_end_to_end(Captured[2], Attrs), Captured)

    def test_the_attributes_ride_behind_the_close(self):
        # OCI 11.2's order: the close of the last cursor, then the attributes,
        # each its sequence number; the change sent once.
        from seerdb.common.tns import (
            encode_oci11_close_cursors,
            encode_oci11_end_to_end,
        )

        Changed = [{'client_identifier': 'CID1'}]
        Seq = iter(range(20, 30))
        Dialect = Oci11Dialect(
            lambda: next(Seq),
            take_end_to_end=lambda: Changed.pop() if Changed else {},
        )
        Dialect.close_cursor(1)
        self.assertEqual(
            Dialect._closing(),
            encode_oci11_close_cursors(20, [1])
            + encode_oci11_end_to_end(21, {'client_identifier': 'CID1'}),
        )
        self.assertEqual(Dialect._closing(), b'')

    def _session(self, Native):
        from seerdb.client._conn_logic import _ConnectionLogic

        class Session(_ConnectionLogic):
            pass

        Conn = Session.__new__(Session)
        Conn.field_version = FIELD_VERSION_11_2
        Conn._native11 = Native
        Conn._e2e_values = {}
        Conn._e2e_pending = {}
        return Conn

    def test_a_module_change_takes_the_action_along_once(self):
        Conn = self._session(True)
        Conn.module = 'M'
        self.assertEqual(Conn._take_end_to_end(), {'module': 'M', 'action': None})
        self.assertEqual(Conn._take_end_to_end(), {})

    def test_the_thin_form_serves_them_from_10_2_without_dbop(self):
        # Thin's form before 12.1, as JDBC thin 11.2 sends it (#2810).
        from seerdb.common.tns_consts import FIELD_VERSION_9_2

        Conn = self._session(False)
        Conn.module = 'M'
        self.assertEqual(Conn._take_end_to_end(), {'module': 'M', 'action': None})
        with self.assertRaises(NotSupportedError):
            Conn.dbop = 'OP'
        Conn.field_version = FIELD_VERSION_9_2
        with self.assertRaises(NotSupportedError):
            Conn.module = 'M'

    def test_dbop_has_no_field_in_oci_11_2s_form(self):
        Conn = self._session(True)
        with self.assertRaises(NotSupportedError):
            Conn.dbop = 'OP'


class Native11AssocArrayTest(_At11g):
    # OCI 11.2's own bind of :s, a VARCHAR2 array: its descriptor is the second
    # of three, 41 bytes each, and its value follows the first array's.
    DESCRIPTORS = 310

    def _array(self):
        from seerdb.common.datatypes import Var

        Bind = Var(seerdb.DB_TYPE_VARCHAR, 11, is_array=True, num_elements=4)
        Bind._value = ['ab', 'cde']
        return Bind

    def test_the_descriptor_is_oci_11_2s(self):
        from seerdb.common.tns import _encode_oci11_bind_oac

        Captured = _capture('oci11_assoc_array_execute.hexdump')
        self.assertEqual(
            _encode_oci11_bind_oac(self._array()),
            Captured[self.DESCRIPTORS + 41 : self.DESCRIPTORS + 82],
        )

    def test_the_value_is_oci_11_2s(self):
        from seerdb.common.tns import _encode_oci11_bind_value

        Captured = _capture('oci11_assoc_array_execute.hexdump')
        Value = _encode_oci11_bind_value(self._array())
        self.assertEqual(Value, bytes.fromhex('02000000') + b'\x02ab\x03cde')
        self.assertIn(Value, Captured)

    def test_a_pure_out_array_sends_its_zero_count(self):
        from seerdb.common.datatypes import Var
        from seerdb.common.tns import _encode_oci11_bind_value

        Bind = Var(seerdb.DB_TYPE_VARCHAR, 11, is_array=True, num_elements=4)
        self.assertEqual(_encode_oci11_bind_value(Bind), bytes(4))

    def test_the_reply_is_read(self):
        from seerdb.common.tns import decode_oci11_block

        Reply = _capture('oci11_assoc_array_reply.hexdump')
        # The scalar was bound without an indicator variable, which seerdb's
        # binds always have: give it the indicator they'd bring back.
        Value = bytes.fromhex('02c13d')
        Reply = Reply.replace(Value, Value + bytes(2), 1)
        (Directions, Values, _, _) = decode_oci11_block(Reply, 3, Arrays=frozenset({1}))
        self.assertEqual(Directions, [0x20, 0x30, 0x10])
        self.assertEqual(
            Values,
            [{'_array': True, 'values': [b'abZ', b'cdeZ', b'new']}, Value[1:]],
        )

    def test_outside_a_block_is_refused(self):
        with self.assertRaises(NotSupportedError):
            Oci11Dialect._check_binds([self._array()])


class Native11TpcTest(_At11g):
    XID = (1001, b'1tr', b'bql')

    def _context(self):
        from seerdb.common.tns import decode_oci11_tpc_context

        return decode_oci11_tpc_context(_capture('oci11_tpc_start_reply.hexdump'))[0]

    def test_a_start_is_oci_11_2s(self):
        from seerdb.common.tns import encode_oci11_tpc_switch

        Captured = _capture('oci11_tpc_start.hexdump')
        self.assertEqual(
            encode_oci11_tpc_switch(Captured[2], 1, self.XID, 1, 60, None), Captured
        )

    def test_a_start_with_names_counts_them_as_oci_11_2_does(self):
        # Even to 11.2, where thin sends the names' bytes as they are, OCI
        # counts each; 11.2 never answers them raw (#3019).
        from seerdb.common.tns import encode_oci11_tpc_switch

        Captured = _capture('oci11_tpc_start_names.hexdump')
        self.assertTrue(Captured.endswith(b'\x09INTNAME_I\x09EXTNAME_E'))
        self.assertEqual(
            encode_oci11_tpc_switch(
                Captured[2],
                1,
                (1518, b'tpcnames-gtrid', b'bq'),
                1,
                60,
                None,
                InternalName=b'INTNAME_I',
                ExternalName=b'EXTNAME_E',
            ),
            Captured,
        )

    def test_a_detach_carries_the_context(self):
        from seerdb.common.tns import encode_oci11_tpc_switch

        Captured = _capture('oci11_tpc_detach.hexdump')
        Context = bytes(Captured[115:283])
        self.assertEqual(len(Context), 168)
        self.assertEqual(
            encode_oci11_tpc_switch(
                Captured[2], 2, (1003, b'3tr', b'bql'), 0, 0, Context
            ),
            Captured,
        )

    def test_a_prepare_and_a_commit_are_oci_11_2s(self):
        from seerdb.common.tns import encode_oci11_tpc_change_state

        Context = self._context()
        for Name, Operation, State in (
            ('oci11_tpc_prepare.hexdump', 3, 0),
            ('oci11_tpc_commit.hexdump', 1, 2),
        ):
            with self.subTest(Name):
                Captured = _capture(Name)
                self.assertEqual(
                    encode_oci11_tpc_change_state(
                        Captured[2], Operation, State, self.XID, Context
                    ),
                    Captured,
                )

    def test_10g_is_narrower(self):
        from seerdb.common.tns import (
            encode_oci11_tpc_change_state,
            encode_oci11_tpc_switch,
        )
        from seerdb.common.tns_consts import FIELD_VERSION_10_2

        Start = _capture('oci10_tpc_start.hexdump')
        self.assertEqual(
            encode_oci11_tpc_switch(
                Start[2], 1, self.XID, 1, 60, None, FIELD_VERSION_10_2
            ),
            Start,
        )
        Prepare = _capture('oci10_tpc_prepare.hexdump')
        Context = bytes(Prepare[63:231])
        self.assertEqual(
            encode_oci11_tpc_change_state(
                Prepare[2], 3, 0, self.XID, Context, FIELD_VERSION_10_2
            ),
            Prepare,
        )

    def test_the_replies_are_read(self):
        from seerdb.common.tns import decode_oci11_tpc_context, decode_oci11_tpc_state

        (Context, Rest) = decode_oci11_tpc_context(
            _capture('oci11_tpc_start_reply.hexdump')
        )
        self.assertEqual(len(Context), 168)
        self.assertEqual(Rest[:1], b'\x09')
        (State, Rest) = decode_oci11_tpc_state(
            _capture('oci11_tpc_prepare_reply.hexdump')
        )
        self.assertEqual(State, 1)
        self.assertEqual(Rest[:1], b'\x09')

    def test_a_read_only_prepare_is_a_state_not_an_error(self):
        from seerdb.common.tns_consts import TNS_TPC_TXN_STATE_READ_ONLY

        (_, State) = _drive(
            Oci11Dialect(lambda: 5).tpc_change_state(3, 0, self.XID, self._context()),
            [_capture('oci11_tpc_read_only_reply.hexdump')],
        )
        self.assertEqual(State, TNS_TPC_TXN_STATE_READ_ONLY)

    def test_a_failure_is_raised(self):
        with self.assertRaises(DatabaseError) as Caught:
            _drive(
                Oci11Dialect(lambda: 5).tpc_change_state(
                    2, 3, self.XID, self._context()
                ),
                [_capture('oci11_tpc_no_transaction_reply.hexdump')],
            )
        self.assertEqual(Caught.exception.code, 24756)

    def test_the_dialect_takes_two_phase_commit(self):
        from seerdb.client.dialect import CAP_TPC

        self.assertIn(CAP_TPC, Oci11Dialect(lambda: 7).capabilities())


class Native11RefBindTest(_At11g):
    def _parts(self, Name):
        # The descriptor, from its REF type byte to the next bind's, and the
        # value: the whole message's tail behind TTI_RXD.
        Captured = _capture(Name)
        Start = Captured.index(bytes.fromhex('006f000000d0070000'))
        Toid = Captured[Start + 22 : Start + 38]
        Value = Captured[Captured.rindex(b'\x07\x2a') + 1 :]
        return (Captured[Start : Start + 47], Toid, Value)

    def test_the_bind_is_oci_11_2s(self):
        from seerdb.common.dbobject import DbRef
        from seerdb.common.tns import _encode_oci11_bind_oac, _encode_oci11_bind_value

        for Name in ('oci11_ref_bind.hexdump', 'oci10_ref_bind.hexdump'):
            with self.subTest(Name):
                (Descriptor, Toid, Value) = self._parts(Name)
                Ref = DbRef(Value[1:], type_oid=Toid)
                self.assertEqual(_encode_oci11_bind_oac(Ref), Descriptor)
                self.assertEqual(_encode_oci11_bind_value(Ref), Value)

    def test_an_execute_carries_the_bind(self):
        # The execute reads each descriptor's declared size, for its wide
        # binds; a REF's descriptor, an object's in all but its type, is read
        # as well as a scalar's.
        from seerdb.common.dbobject import DbRef

        Captured = _capture('oci11_ref_bind.hexdump')
        (Descriptor, Toid, Value) = self._parts('oci11_ref_bind.hexdump')
        Message = encode_oci11_execute(
            Captured[2],
            Native11BindRequestTest._sql_of(Captured),
            3,
            1,
            [DbRef(Value[1:], type_oid=Toid)],
        )
        self.assertIn(Descriptor, Message)
        self.assertTrue(Message.endswith(Value))

    def test_a_ref_column_keeps_its_type_identity(self):
        from seerdb.common.tns import _o9i_oall8_columns
        from seerdb.common.tns_consts import TNS_TYPE_REF

        Column = {
            'data_type': TNS_TYPE_REF,
            'buffer_size': 2000,
            'scale': 0,
            'precision': 0,
            'max_size': 2000,
            'charset': 0,
            'csfrm': 0,
            'null_ok': 1,
            'name': b'R',
            'toid': b'0' * 16,
            'type_schema': b'PYO',
            'type_name': b'T',
        }
        (Shaped,) = _o9i_oall8_columns([Column])
        self.assertEqual(Shaped['data_type'], TNS_TYPE_REF)
        self.assertEqual(Shaped['type_oid'], b'0' * 16)
        self.assertEqual(Shaped['type_name'], 'T')

    def test_a_ref_without_its_type_is_refused(self):
        from seerdb.common.dbobject import DbRef
        from seerdb.common.tns import _encode_oci11_bind_oac

        with self.assertRaises(NotSupportedError):
            _encode_oci11_bind_oac(DbRef(b'x'))


class Native111LoginTest(unittest.TestCase):
    # Oracle 11.1's native login (#3027), against sqlplus 11.2's to 11.1.0.6.

    def test_the_data_type_request_carries_the_type_table(self):
        # 11.1 waits for the type table the request to 11.2 leaves out. Past
        # the flag byte, which seerdb sends as 2 and sqlplus as 0x83 (11.1 and
        # 11.2 take either), the request is sqlplus's, table and all.
        from seerdb.common.tns import AL32UTF8_CHARSET, encode_dty_oci11

        Ours = encode_dty_oci11(AL32UTF8_CHARSET, FIELD_VERSION_11_1)
        Captured = _capture('oci111_dty_request.hexdump')
        self.assertEqual(Ours[:5] + Ours[6:], Captured[:5] + Captured[6:])

    def test_the_osesskey_is_at_11_1_widths(self):
        # After the table, a pointer is one byte and the pair count four: the
        # 11.1 codec reads sqlplus's OSESSKEY whole, and seerdb's back the same.
        from seerdb.common import tns, wire_schema
        from seerdb.common.schemas import _AUTH_HEAD, _KEY_VALUE_PAIR

        Decode = wire_schema.compile_decoder(
            (*_AUTH_HEAD, ('each', 'pairs', 'pair_count', _KEY_VALUE_PAIR)), tns._O111
        )
        Given = {'user_prefixed': True, 'user_raw': False}
        (Theirs, Rest) = Decode(_capture('oci111_osesskey_request.hexdump'), Given)
        self.assertEqual(Rest, b'')
        self.assertEqual(Theirs['user'], b'pyo')
        Pairs = [(P['key'], P.get('value', b'')) for P in Theirs['pairs']]
        self.assertEqual(
            [K for K, _ in Pairs],
            [
                b'AUTH_TERMINAL',
                b'AUTH_PROGRAM_NM',
                b'AUTH_MACHINE',
                b'AUTH_PID',
                b'AUTH_SID',
            ],
        )
        Ours = tns.encode_osesskey_oci11(
            Theirs['seq'], b'pyo', Theirs['mode'], Pairs, FIELD_VERSION_11_1
        )
        (Back, Rest) = Decode(Ours, Given)
        self.assertEqual(Rest, b'')
        self.assertEqual(
            [(P['key'], P.get('value', b'')) for P in Back['pairs']], Pairs
        )
        # And 11.2's widths are not 11.1's: at them the OSESSKEY is longer.
        Wide = tns.encode_osesskey_oci11(Theirs['seq'], b'pyo', Theirs['mode'], Pairs)
        self.assertEqual(len(Wide) - len(Ours), 4 * 7 + 4)


class Native111ChangePasswordTest(unittest.TestCase):
    # A password change on an open session to Oracle 11.1 (#3027), as OCI
    # 11.2's OCIPasswordChange sends it to 11.1.0.6: the login's AUTH at 11.1's
    # widths. Sent at 11.2's, 11.1 refused it with ORA-01075.
    @staticmethod
    def _read(Message):
        from seerdb.common import wire_schema
        from seerdb.common.schemas import _AUTH_HEAD, _KEY_VALUE_PAIR
        from seerdb.common.tns import _O111

        Read = wire_schema.compile_decoder(
            (*_AUTH_HEAD, ('each', 'pairs', 'pair_count', _KEY_VALUE_PAIR)), _O111
        )
        (Fields, Rest) = Read(Message, {'user_prefixed': True, 'user_raw': False})
        return (Fields, bytes(Rest))

    def test_the_change_is_ocis_at_11_1s_widths(self):
        from seerdb.common.tns import encode_chgpwd_oci11

        (Theirs, _) = self._read(_capture('oci111_change_password.hexdump'))
        Message = encode_chgpwd_oci11(
            Theirs['seq'], b'pyo', bytes(32), 'pyo456', 'pyo123', [], FIELD_VERSION_11_1
        )
        (Ours, Rest) = self._read(Message)
        self.assertEqual(Rest, b'')
        Head = ('subtype', 'seq', 'mode', 'user_length', 'user')
        self.assertEqual([Ours[F] for F in Head], [Theirs[F] for F in Head])
        Keys = [bytes(P['key']) for P in Ours['pairs']]
        self.assertEqual(Keys, [b'AUTH_SESSKEY', b'AUTH_PASSWORD', b'AUTH_NEWPASSWORD'])
        self.assertEqual(Keys, [bytes(P['key']) for P in Theirs['pairs']][:3])


class Native111ObjectBindTest(unittest.TestCase):
    # An object's and a REF's bind descriptor to Oracle 11.1 (#3027): 11.1's
    # (_OAC_111), OCI 11.2's without its lead byte, which a descriptor of
    # either kind carries no padding behind. Sent OCI's, 11.1 read every field
    # a byte late and refused the bind (ORA-03115); sent so, it binds them.

    def setUp(self):
        from seerdb.common.tns import _ENCODE_FIELD_VERSION

        Token = _ENCODE_FIELD_VERSION.set(FIELD_VERSION_11_1)
        self.addCleanup(_ENCODE_FIELD_VERSION.reset, Token)

    def test_an_object_binds_with_11_1s_descriptor(self):
        from seerdb.common.datatypes import Var
        from seerdb.common.dbobject import DbObjectType
        from seerdb.common.tns import _encode_oci11_bind_oac

        Captured = _capture('oci11_execute_object_null_out.hexdump')
        Start = Captured.index(bytes.fromhex('006d000000d0070000'))
        Theirs = Captured[Start : Start + 47]
        Typ = DbObjectType('PYO', 'PYO_OBJ_T', Theirs[22:38], 1, [])
        self.assertEqual(_encode_oci11_bind_oac(Var(Typ)), Theirs[1:])

    def test_a_ref_binds_with_11_1s_descriptor(self):
        from seerdb.common.dbobject import DbRef
        from seerdb.common.tns import _encode_oci11_bind_oac

        Captured = _capture('oci11_ref_bind.hexdump')
        Start = Captured.index(bytes.fromhex('006f000000d0070000'))
        Theirs = Captured[Start : Start + 47]
        Ref = DbRef(b'', type_oid=Theirs[22:38])
        self.assertEqual(_encode_oci11_bind_oac(Ref), Theirs[1:])


class Native111RefCursorTest(unittest.TestCase):
    # A REF CURSOR bind to Oracle 11.1 (#3027). Its value is TTC's ub4, where
    # 11.2 and 10g take four bytes: sqlplus 11.2's REFCURSOR variable is
    # `07 01 00`, and four zeros there are refused (ORA-01460). The cursor comes
    # back in 11.1's describe columns, behind a lead byte of 0x30.

    def setUp(self):
        from seerdb.common.tns import _DECODE_FIELD_VERSION, _ENCODE_FIELD_VERSION

        Encode = _ENCODE_FIELD_VERSION.set(FIELD_VERSION_11_1)
        self.addCleanup(_ENCODE_FIELD_VERSION.reset, Encode)
        Decode = _DECODE_FIELD_VERSION.set(FIELD_VERSION_11_1)
        self.addCleanup(_DECODE_FIELD_VERSION.reset, Decode)

    def test_a_cursor_var_binds_as_sqlplus_binds_it(self):
        from seerdb import DB_TYPE_CURSOR
        from seerdb.common.datatypes import Var
        from seerdb.common.tns import _encode_oci11_bind_value

        Captured = _capture('oci111_refcursor_out_request.hexdump')
        Value = _encode_oci11_bind_value(Var(DB_TYPE_CURSOR))
        self.assertEqual(Value, b'\x01\x00')
        self.assertTrue(Captured.endswith(b'\x07' + Value))

    def test_the_opened_cursor_reads_in_11_1s_columns(self):
        (Directions, Values, Rest, _) = decode_oci11_block(
            _capture('oci111_refcursor_out_reply.hexdump'), 1, Cursors=frozenset({0})
        )
        self.assertEqual(Directions, [0x30])
        (Cursor, Columns) = Values[0]
        self.assertGreater(Cursor, 0)
        self.assertEqual([C['column_name'] for C in Columns], ['N', 'S'])
        self.assertEqual(decode_oci11_status(Rest)['error_code'], 0)


class Native111AppContextTest(unittest.TestCase):
    # An application context's change to Oracle 11.1 (#3027), as OCI 11.2's
    # OCIAppCtxSet sends it to 11.1.0.6: 11.2's fields at 11.1's widths, each
    # pointer a byte and the lengths ub4s, the flags a ub2, and one zero byte
    # where 11.2 sends eight. Sent in 11.2's form, 11.1 refused the call it
    # rode on (ORA-03146).

    def _theirs(self):
        Captured = _capture('oci111_app_context_request.hexdump')
        Start = Captured.index(b'\x11\x9a')
        return Captured[Start : Captured.index(b'\x03\x5e', Start)]

    def test_ocis_piggyback_reads_at_11_1(self):
        from seerdb.common.tns import _DECODE_FIELD_VERSION, decode_oci11_app_context

        Token = _DECODE_FIELD_VERSION.set(FIELD_VERSION_11_1)
        self.addCleanup(_DECODE_FIELD_VERSION.reset, Token)
        (Fields, Rest) = decode_oci11_app_context(self._theirs())
        self.assertEqual(bytes(Rest), b'')
        self.assertEqual((Fields['namespace'], Fields['flags']), (b'CLIENTCONTEXT', 9))
        self.assertEqual(
            [(E['key'], E['value']) for E in Fields['entries']],
            [(b'ATTR1', b'VALUE1'), (b'ATTR2', b'VALUE2')],
        )

    def test_seerdb_writes_ocis_piggyback(self):
        # OCI gives each length as its buffer's, three bytes a character; 11.1
        # takes the bytes' too, as 11.2 does, and seerdb sends those.
        from seerdb.common.tns import encode_oci11_app_context

        Theirs = (
            self._theirs()
            .replace(b'\x27\x00\x00\x00', b'\x0d\x00\x00\x00')
            .replace(b'\x0f\x00\x00\x00\x05', b'\x05\x00\x00\x00\x05')
            .replace(b'\x12\x00\x00\x00\x06', b'\x06\x00\x00\x00\x06')
        )
        Ours = encode_oci11_app_context(
            5,
            'CLIENTCONTEXT',
            {'ATTR1': 'VALUE1', 'ATTR2': 'VALUE2'},
            FIELD_VERSION_11_1,
        )
        self.assertEqual(Ours, Theirs)


class Native111EndToEndTest(unittest.TestCase):
    # The end-to-end tracing attributes to Oracle 11.1 (#3027), as OCI 11.2
    # sends them to 11.1.0.6: 11.2's fields at 11.1's widths, each pointer a
    # byte and each length and the flags a ub4. Sent in 11.2's form, 11.1
    # failed the call it rode on or closed the connection.

    def test_the_piggyback_is_ocis(self):
        from seerdb.common.tns import encode_oci11_end_to_end

        Captured = _capture('oci111_end_to_end_request.hexdump')
        Start = Captured.index(b'\x11\x87')
        Theirs = Captured[Start : Captured.index(b'\x03\x5e', Start)]
        Ours = encode_oci11_end_to_end(
            Theirs[2],
            {
                'client_identifier': 'CID1',
                'module': 'MOD1',
                'action': 'ACT1',
                'client_info': 'INFO1',
            },
            FIELD_VERSION_11_1,
        )
        self.assertEqual(Ours, Theirs)


class Native111QueryTest(unittest.TestCase):
    # Oracle 11.1's native queries and DML (#3027), against sqlplus 11.2's
    # dedicated session with 11.1.0.6.

    def setUp(self):
        set_decode_field_versions(FIELD_VERSION_11_1, FIELD_VERSION_11_1)
        self.addCleanup(set_decode_field_versions, 6, 6)

    def _execute(self, Captured, Sql, Binds=None):
        Type = oci11_stmt_type(Sql.decode().upper())
        return encode_oci11_execute(
            Captured[2], Sql, Type, 1, Binds, FieldVersion=FIELD_VERSION_11_1
        )

    def test_the_execute_is_sqlplus_11_2s_to_11_1(self):
        Captured = _capture('oci111_query_request.hexdump')
        Sql = b"select 1, 'abc', sysdate from dual"
        self.assertEqual(self._execute(Captured, Sql), Captured)

    def test_the_close_and_the_binds_are_sqlplus_11_2s_to_11_1(self):
        # A finished cursor's close ahead of the execute, then 29-byte bind
        # descriptors without a lead byte. sqlplus declares the VARCHAR2 the
        # size of its VARIABLE (30), seerdb the value's (5).
        Captured = _capture('oci111_bound_query_request.hexdump')
        Close = encode_oci11_close_cursors(Captured[2], [4], FIELD_VERSION_11_1)
        self.assertEqual(Captured[: len(Close)], Close)
        Rest = Captured[len(Close) :]
        Sql = b'select :n * 2, upper(:s) from dual'
        Mine = self._execute(Rest, Sql, [42, 'bound'])
        Size = Mine.index(b'\x01\x03\x00\x00\x05') + 4
        self.assertEqual(Rest[Size], 30)
        self.assertEqual(Mine[:Size] + Mine[Size + 1 :], Rest[:Size] + Rest[Size + 1 :])

    def test_a_query_reply_reads_its_columns_row_and_status(self):
        Columns, Rest = decode_oci11_describe(_capture('oci111_query_reply.hexdump'))
        self.assertEqual([C['column_name'] for C in Columns], ['1', "'ABC'", 'SYSDATE'])
        Rows, Terminal, _ = decode_oci11_rows(Rest, Columns)
        self.assertEqual(Rows, [[1, 'abc', datetime.datetime(2026, 12, 10, 5, 50, 22)]])
        # sqlplus asked for one row, so the end of the rows comes with a fetch.
        Status = decode_oci11_status(Terminal)
        self.assertEqual(
            (Status['error_code'], Status['command_type'], Status['cursor']), (0, 3, 3)
        )
        self.assertIsNone(Status['message'])

    def test_the_fetches_read_their_rows_behind_11_1s_row_header(self):
        # Each row behind 11.1's header and its bit vector: the 30 rows of a
        # query fetched 1, 15 and 14 at a time.
        Columns, Rest = decode_oci11_describe(
            _capture('oci111_rows_query_reply.hexdump')
        )
        (All, _, Last) = decode_oci11_rows(Rest, Columns)
        for Name in (
            'oci111_rows_fetch1_reply.hexdump',
            'oci111_rows_fetch2_reply.hexdump',
        ):
            (Rows, Terminal, Last) = decode_oci11_rows(_capture(Name), Columns, Last)
            All += Rows
        self.assertEqual(All, [[N, 'r'.ljust(N)] for N in range(1, 31)])
        self.assertEqual(decode_oci11_status(Terminal)['error_code'], 1403)

    def test_an_insert_status_carries_its_rowid(self):
        # 8i's status at fixed widths, behind 11.2's return parameters; its
        # oerrdd is the row's universal rowid, which 11.2 sends behind its OER.
        Status = decode_oci11_status(_capture('oci111_insert_reply.hexdump'))
        self.assertEqual(Status['error_code'], 0)
        self.assertEqual(Status['command_type'], 2)
        self.assertEqual(Status['row_kind'], 1)
        self.assertEqual(Status['cursor'], 7)
        self.assertEqual(Status['rowid'], 'AAAVqRAAEAAAACAAAA')
        # The same row as the status's own fields name it.
        self.assertEqual(
            (Status['rowid_object'], Status['rowid_file'], Status['rowid_block']),
            (0x15A91, 4, 0x80),
        )

    def test_a_block_reply_reads_its_prompt_and_out_values(self):
        # 11.1's bind prompt is thin's at its widths, 22 bytes where 11.2's is
        # 50, then a direction a bind (two OUTs), the values and the status.
        Directions, Values, Rest, _ = decode_oci11_block(
            _capture('oci111_block_reply.hexdump'), 2
        )
        self.assertEqual(Directions, [0x10, 0x10])
        self.assertEqual(Values, [b'\xc1+', b'bound'])
        self.assertEqual(decode_oci11_status(Rest)['error_code'], 0)


class Native111TpcTest(unittest.TestCase):
    # Two-phase commit to Oracle 11.1 (#3027), as OCI 11.2 sends it to
    # 11.1.0.6: 11.2's switch and change of state at 11.1's widths, each pointer
    # a byte and the operation a ub4, with no four bytes behind the switch's
    # timeout. Sent in 11.2's form, 11.1 closed the connection.
    XID = (1234, b'GTID', b'BQ')
    NAMES = {'InternalName': b'inamecap', 'ExternalName': b'enamecap1'}

    def setUp(self):
        from seerdb.common.tns import _DECODE_FIELD_VERSION

        Token = _DECODE_FIELD_VERSION.set(FIELD_VERSION_11_1)
        self.addCleanup(_DECODE_FIELD_VERSION.reset, Token)

    def _call(self, Name, Function):
        Captured = _capture(Name)
        return Captured[Captured.index(Function) :]

    def _context(self):
        from seerdb.common.tns import decode_oci11_tpc_context

        return decode_oci11_tpc_context(_capture('oci111_tpc_start_reply.hexdump'))[0]

    def test_a_start_is_ocis(self):
        from seerdb.common.tns import encode_oci11_tpc_switch

        Theirs = self._call('oci111_tpc_start.hexdump', b'\x03\x67')
        Ours = encode_oci11_tpc_switch(
            Theirs[2], 1, self.XID, 0x20001, 60, None, FIELD_VERSION_11_1, **self.NAMES
        )
        self.assertEqual(Ours, Theirs)

    def test_a_detach_carries_the_context(self):
        from seerdb.common.tns import encode_oci11_tpc_switch

        Theirs = self._call('oci111_tpc_detach.hexdump', b'\x03\x67')
        Context = self._context()
        self.assertEqual(len(Context), 152)
        Ours = encode_oci11_tpc_switch(
            Theirs[2], 2, self.XID, 0, 0, Context, FIELD_VERSION_11_1, **self.NAMES
        )
        self.assertEqual(Ours, Theirs)

    def test_a_prepare_and_a_commit_are_ocis(self):
        from seerdb.common.tns import encode_oci11_tpc_change_state

        for Name, Operation, State in (
            ('oci111_tpc_prepare.hexdump', 3, 0),
            ('oci111_tpc_commit.hexdump', 1, 2),
        ):
            with self.subTest(Name):
                Theirs = _capture(Name)
                Ours = encode_oci11_tpc_change_state(
                    Theirs[2],
                    Operation,
                    State,
                    self.XID,
                    self._context(),
                    FIELD_VERSION_11_1,
                )
                self.assertEqual(Ours, Theirs)


class Native111ReturningTest(unittest.TestCase):
    # A DML RETURNING's reply and a ROWID column at 11.1 (#3027), against
    # sqlplus 11.2's dedicated session with 11.1.0.6.

    def setUp(self):
        set_decode_field_versions(FIELD_VERSION_11_1, FIELD_VERSION_11_1)
        self.addCleanup(set_decode_field_versions, 6, 6)

    def test_a_returning_reply_reads_behind_11_1s_bind_prompt(self):
        # The 22-byte prompt and its OUT direction, then the returned 'two'.
        Records, Rest, _ = decode_oci11_returning(
            _capture('oci111_returning_reply.hexdump'), 1, [0], 1
        )
        self.assertEqual([R['return_values'] for R in Records], [[[b'two']]])
        Status = decode_oci11_status(Rest)
        self.assertEqual((Status['error_code'], Status['command_type']), (0, 2))

    def test_a_rowid_column_is_8is_cell(self):
        # 13 bytes unaligned, where 9.2's are 16.
        Columns, Rest = decode_oci11_describe(
            _capture('oci111_rowid_query_reply.hexdump')
        )
        Rows, Terminal, _ = decode_oci11_rows(Rest, Columns)
        self.assertEqual(Rows, [['AAAXpPAAEAAAAGQAAA', 1]])
        self.assertEqual(decode_oci11_status(Terminal)['error_code'], 0)


class Native111WideBindTest(unittest.TestCase):
    # A bind declared wider than 4000 bytes goes behind the row's others, at
    # 11.1 as at 11.2 (#3027). 11.1's descriptor has no lead byte, so its
    # declared size sits a byte earlier than in OCI's; read at OCI's offset, a
    # declared VARCHAR Var stayed in place and swapped columns with the next
    # bind.
    def test_a_declared_var_goes_behind_a_plain_bind(self):
        from seerdb.common.datatypes import Var

        for FieldVersion in (FIELD_VERSION_11_1, FIELD_VERSION_11_2):
            with self.subTest(FieldVersion):
                Wide = Var(str)
                Wide.setvalue(0, 'first')
                Message = encode_oci11_execute(
                    3,
                    b'INSERT INTO t VALUES (:1, :2, :3)',
                    3,
                    1,
                    [1, Wide, 'second'],
                    FieldVersion=FieldVersion,
                )
                self.assertLess(Message.index(b'second'), Message.index(b'first'))


class Native111RowImageTest(unittest.TestCase):
    # A SELECT of a table's whole row comes as row images at 11.1
    # (#3027), against sqlplus 11.2's dedicated session with 11.1.0.6.

    def setUp(self):
        set_decode_field_versions(FIELD_VERSION_11_1, FIELD_VERSION_11_1)
        self.addCleanup(set_decode_field_versions, 6, 6)

    def _query(self, Reply, *Fetches):
        Columns, Rest = decode_oci11_describe(_capture(Reply))
        (All, Terminal, Last) = decode_oci11_rows(Rest, Columns)
        for Name in Fetches:
            (Rows, Terminal, Last) = decode_oci11_rows(_capture(Name), Columns, Last)
            All += Rows
        return All, decode_oci11_status(Terminal)

    def test_an_image_leaves_its_trailing_nulls_out(self):
        # ('hello world', 7, NULL) holds two columns; (NULL, NULL, 'x') writes
        # its NULLs as 0xFF.
        Rows, Status = self._query(
            'oci111_image_query_reply.hexdump', 'oci111_image_fetch_reply.hexdump'
        )
        self.assertEqual(Rows, [['hello world', 7, None], [None, None, 'x']])
        self.assertEqual(Status['error_code'], 1403)

    def test_an_image_holds_each_type_at_its_block_length(self):
        # A 300-character VARCHAR2's length is 0xFE and two bytes.
        Rows, Status = self._query('oci111_image_wide_query_reply.hexdump')
        self.assertEqual(
            Rows,
            [
                [
                    'a' + 'b' * 299,
                    1,
                    datetime.datetime(2026, 12, 10),
                    b'\x01\x02',
                    'x  ',
                    1.5,
                    datetime.datetime(2026, 12, 10, 1, 2, 3, 500000),
                    'ny',
                ]
            ],
        )
        self.assertEqual(Status['error_code'], 0)

    def test_a_fetch_reads_a_chunked_image_and_the_rows_behind_it(self):
        # A 3000-character image comes in chunks, then 14 rows of two columns.
        Rows, _ = self._query(
            'oci111_image_wide_query_reply.hexdump',
            'oci111_image_wide_fetch_reply.hexdump',
        )
        self.assertEqual(len(Rows), 16)
        self.assertEqual(Rows[1], ['a' + 'c' * 2999] + [None] * 7)
        self.assertEqual(
            [R[:2] for R in Rows[2:]], [['r'.ljust(N), N] for N in range(1, 15)]
        )
        self.assertEqual(Rows[15][2:], [None] * 6)

    def test_an_image_that_is_not_the_whole_row_is_refused(self):
        # A chained row's pieces (no first or last flag) are not measured.
        Columns, Rest = decode_oci11_describe(
            _capture('oci111_image_query_reply.hexdump')
        )
        At = bytes(Rest).index(b'\x07\x12\x2c')
        Cut = bytes(Rest[: At + 2]) + b'\x20' + bytes(Rest[At + 3 :])
        with self.assertRaisesRegex(DataError, 'not a whole row'):
            decode_oci11_rows(Cut, Columns)


class Native111BatchErrorsTest(unittest.TestCase):
    # 11.1's status after an array DML in batch-errors mode (#3027), as 11.1.0.6
    # answers OCI 11.2's own inserts: each of the three arrays follows its own
    # count inside the status, the codes and the offsets each packed into one
    # value. Read at 11.2's layout, the status ran past its end and the reader
    # waited for bytes that never came.
    def setUp(self):
        from seerdb.common.tns import _DECODE_FIELD_VERSION

        Token = _DECODE_FIELD_VERSION.set(FIELD_VERSION_11_1)
        self.addCleanup(_DECODE_FIELD_VERSION.reset, Token)

    def _errors(self, Name):
        Status = decode_oci11_status(_capture(Name))
        self.assertEqual(
            (Status['error_code'], Status['message']),
            (24381, 'ORA-24381: error(s) in array DML'),
        )
        return Status['batch_errors']

    def test_one_failed_row(self):
        Errors = self._errors('oci111_batch_errors_1_reply.hexdump')
        self.assertEqual([(E['offset'], E['code']) for E in Errors], [(1, 1)])
        self.assertTrue(Errors[0]['message'].startswith('ORA-00001: unique constraint'))

    def test_two_failed_rows(self):
        Errors = self._errors('oci111_batch_errors_2_reply.hexdump')
        self.assertEqual([(E['offset'], E['code']) for E in Errors], [(1, 1), (3, 1)])

    def test_a_hundred_failed_rows_chunk_their_offsets(self):
        # 400 bytes of offsets go in chunks, the 200 of codes in one piece.
        Errors = self._errors('oci111_batch_errors_100_reply.hexdump')
        self.assertEqual([E['offset'] for E in Errors], list(range(1, 101)))
        self.assertEqual({E['code'] for E in Errors}, {1})


class Native111LobTest(unittest.TestCase):
    # A LOB's calls to Oracle 11.1 (#3027), against sqlplus 11.2's dedicated
    # session with 11.1.0.6: the offsets and amounts are TTC's ub8s.

    def setUp(self):
        set_decode_field_versions(FIELD_VERSION_11_1, FIELD_VERSION_11_1)
        self.addCleanup(set_decode_field_versions, 6, 6)

    def test_a_lob_read_is_sqlplus_11_2s_to_11_1(self):
        # Its two reads of 20 characters, from offsets 1 and 13: the locator
        # (126 bytes) sits ahead of the amount, `01 14`.
        for Name, Offset in (
            ('oci111_lob_read_request.hexdump', 1),
            ('oci111_lob_read_next_request.hexdump', 13),
        ):
            Captured = _capture(Name)
            Locator = Captured[-128:-2]
            self.assertEqual(
                encode_oci11_lob_read(
                    Captured[2], Locator, Offset, 20, FIELD_VERSION_11_1
                ),
                Captured,
            )

    def test_a_lob_read_reply_reads_its_content_and_status(self):
        # The content, then the locator and the amount read, `01 0c`.
        Content, Rest = decode_oci11_lob_read(
            _capture('oci111_lob_read_reply.hexdump'), 126
        )
        self.assertEqual(Content, 'a clob value'.encode('utf-16-be'))
        self.assertEqual(decode_oci11_status(Rest)['error_code'], 0)


class Native111PooledTest(unittest.TestCase):
    # A DRCP-pooled native session to Oracle 11.1 (#3027). 11.1's pool hands
    # the session over between the first query's describe and its rows, where
    # 11.2's leads the reply; read as the end of the rows, the query failed
    # with "token 6 where the OER is" and left its pooled session unreleased.

    def setUp(self):
        set_decode_field_versions(FIELD_VERSION_11_1, FIELD_VERSION_11_1)
        self.addCleanup(set_decode_field_versions, 6, 6)

    def test_the_first_query_reads_its_row_and_tells_the_session(self):
        Sessions = []
        Dialect = Oci11Dialect(
            lambda: 4,
            lambda *S: Sessions.append(S),
            field_version=FIELD_VERSION_11_1,
        )
        (Sends, Result) = _drive(
            Dialect.execute_query('select 1 from dual', None, 100),
            [_capture('oci111_pooled_query_reply.hexdump')],
        )
        self.assertEqual(Result[4], [[1]])
        self.assertEqual(len(Sends), 1)  # ORA-01403 came with the rows
        self.assertIn((139, 32), Sessions)

    def test_the_session_ends_with_sqlplus_11_2s_release_to_11_1(self):
        # The tag pointer a byte, at 11.1's widths. 11.1 left 11.2's (the
        # pointer 8 bytes) unanswered and kept the pooled server busy, until a
        # run's sessions filled the pool and the instance stopped answering.
        import types

        from seerdb.client._conn_logic import _ConnectionLogic
        from seerdb.common.tns import encode_session_release_oci

        Captured = _capture('oci111_session_release.hexdump')
        self.assertEqual(
            encode_session_release_oci(Captured[2], FieldVersion=FIELD_VERSION_11_1),
            Captured,
        )
        Conn = types.SimpleNamespace(
            server_type='pooled',
            field_version=FIELD_VERSION_11_1,
            _next_seq=lambda: Captured[2],
        )
        self.assertEqual(_ConnectionLogic._native11_close_call(Conn), Captured)


if __name__ == '__main__':
    unittest.main()
