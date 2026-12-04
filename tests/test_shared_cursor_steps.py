# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT
"""The decisions around a server-side scroll, a LOB Var's temp-LOB promotion
and a collection describe, shared by the sync and async clients (#2919).

Each client keeps only its own I/O around them, so these run offline: the
scroll through both cursors with a stand-in for the connection's re-execute.
"""

import asyncio
import unittest

from seerdb.client._conn_logic import _collection_layout, _plsql_collection_layout
from seerdb.client._cursor_logic import _lob_var_payload
from seerdb.client.acursor import AsyncCursor
from seerdb.client.cursor import Cursor
from seerdb.common.datatypes import DB_TYPE_CLOB, Var
from seerdb.common.dbobject import (
    COLLECTION_NESTED_TABLE,
    COLLECTION_PLSQL_INDEX_TABLE,
    COLLECTION_VARRAY,
)
from seerdb.common.tns_consts import (
    TNS_FETCH_ORIENTATION_ABSOLUTE,
    TNS_FETCH_ORIENTATION_CURRENT,
    TNS_FETCH_ORIENTATION_FIRST,
    TNS_FETCH_ORIENTATION_LAST,
    TNS_FETCH_ORIENTATION_RELATIVE,
)


def _scrolled(cls, batch, eof=False, server_rowcount=None):
    """A cursor in an open scroll window holding rows 11 to 20 of which 12 were
    returned, whose connection answers a re-execute with `batch`."""
    calls = []

    class _Conn:
        def scroll_fetch(self, *a, **k):
            calls.append((a[1], a[2], k['Fetch']))
            return (batch, eof, server_rowcount)

    class _AsyncConn:
        async def scroll_fetch(self, *a, **k):
            return _Conn().scroll_fetch(*a, **k)

    cur = cls.__new__(cls)
    if cls is AsyncCursor:
        cur._connection = _AsyncConn()

        async def resolved(rows):
            # The rows are plain values: no LOB or object to resolve.
            return rows

        cur._resolve_rows = resolved
    else:
        cur._connection = _Conn()
    cur.arraysize = 5
    cur._scroll_cursor_id = 3
    cur._scroll_rowformat = None
    cur._rows = [(n,) for n in range(11, 21)]
    cur._scroll_last_row = cur._rows[-1]
    cur._scroll_buf_min = 11
    cur._scroll_buf_max = 21
    cur._scroll_consumed = 12
    cur._row_index = 2
    cur._scroll_eof = False
    return cur, calls


def _scroll(cur, value, mode):
    if isinstance(cur, AsyncCursor):
        return asyncio.run(cur._scroll_server(value, mode))
    return cur._scroll_server(value, mode)


class TestTheScrollTarget(unittest.TestCase):
    def _target(self, value, mode):
        cur, _calls = _scrolled(Cursor, [])
        return cur._scroll_target(value, mode), cur

    def test_each_mode_names_its_orientation_and_row(self):
        self.assertEqual(
            self._target(20, 'relative')[0], (TNS_FETCH_ORIENTATION_RELATIVE, 32)
        )
        self.assertEqual(
            self._target(40, 'absolute')[0], (TNS_FETCH_ORIENTATION_ABSOLUTE, 40)
        )
        self.assertEqual(self._target(0, 'last')[0], (TNS_FETCH_ORIENTATION_LAST, 0))

    def test_first_is_a_round_trip_only_off_the_window(self):
        self.assertEqual(self._target(0, 'first')[0], (TNS_FETCH_ORIENTATION_FIRST, 1))

    def test_a_row_in_the_window_moves_the_index_alone(self):
        (target, cur) = self._target(3, 'relative')
        self.assertIsNone(target)
        self.assertEqual((cur._row_index, cur._scroll_consumed), (4, 14))

    def test_a_row_before_the_first_leaves_the_result_set(self):
        with self.assertRaises(IndexError):
            self._target(-12, 'relative')
        with self.assertRaises(IndexError):
            self._target(0, 'absolute')

    def test_an_unknown_mode_is_refused(self):
        from seerdb.common.exceptions import ProgrammingError

        with self.assertRaises(ProgrammingError):
            self._target(1, 'sideways')


class TestBothCursorsScroll(unittest.TestCase):
    def test_a_scroll_off_the_window_takes_the_new_batch(self):
        for cls in (Cursor, AsyncCursor):
            with self.subTest(cls.__name__):
                cur, calls = _scrolled(cls, [[40], [41]], server_rowcount=41)
                _scroll(cur, 40, 'absolute')
                self.assertEqual(calls, [(TNS_FETCH_ORIENTATION_ABSOLUTE, 40, 5)])
                self.assertEqual(cur._rows, [[40], [41]])
                self.assertEqual((cur._scroll_buf_min, cur._scroll_buf_max), (40, 42))
                self.assertEqual((cur._scroll_consumed, cur._row_index), (39, 0))
                self.assertFalse(cur._scroll_eof)
                self.assertEqual(cur._scroll_last_row, [41])

    def test_a_scroll_past_the_end_empties_the_window(self):
        for cls in (Cursor, AsyncCursor):
            with self.subTest(cls.__name__):
                cur, _calls = _scrolled(cls, [])
                _scroll(cur, 99, 'absolute')
                self.assertEqual(cur._rows, [])
                self.assertEqual((cur._scroll_buf_min, cur._scroll_buf_max), (0, 0))
                self.assertEqual((cur._scroll_consumed, cur._row_index), (0, 0))
                self.assertTrue(cur._scroll_eof)
                # The last row the server sent stays, for the next re-execute's
                # first row to repeat (#2809).
                self.assertEqual(cur._scroll_last_row, (20,))

    def test_a_scroll_in_the_window_makes_no_round_trip(self):
        for cls in (Cursor, AsyncCursor):
            with self.subTest(cls.__name__):
                cur, calls = _scrolled(cls, [(1,)])
                _scroll(cur, 15, 'absolute')
                self.assertEqual(calls, [])
                self.assertEqual(cur._row_index, 4)

    def test_a_refill_continues_at_the_next_row(self):
        for cls in (Cursor, AsyncCursor):
            with self.subTest(cls.__name__):
                cur, calls = _scrolled(cls, [[13]], eof=True, server_rowcount=13)
                if cls is AsyncCursor:
                    asyncio.run(cur._scroll_refill())
                else:
                    cur._scroll_refill()
                self.assertEqual(calls, [(TNS_FETCH_ORIENTATION_CURRENT, 13, 5)])
                self.assertEqual(cur._rows, [[13]])
                self.assertTrue(cur._scroll_eof)


class TestALobVarsPromotion(unittest.TestCase):
    def test_a_clob_var_with_a_value_is_promoted(self):
        v = Var(DB_TYPE_CLOB)
        v.setvalue(0, 'text')
        self.assertEqual(_lob_var_payload(v), (False, 'text'))

    def test_a_null_var_and_a_plain_value_are_not(self):
        self.assertIsNone(_lob_var_payload(Var(DB_TYPE_CLOB)))
        self.assertIsNone(_lob_var_payload('text'))
        self.assertIsNone(_lob_var_payload(Var(str)))


class TestTheCollectionLayouts(unittest.TestCase):
    def test_a_varray_of_numbers(self):
        layout = _collection_layout(
            ('VARYING ARRAY', 'NUMBER', None, 22, None, None, 10, None)
        )
        self.assertEqual(layout['collection_type'], COLLECTION_VARRAY)
        self.assertEqual(layout['max_elements'], 10)
        self.assertEqual(layout['element']['type_name'], 'NUMBER')
        self.assertNotIn('object_type', layout['element'])

    def test_a_nested_table_has_no_bound(self):
        layout = _collection_layout(
            ('TABLE', 'VARCHAR2', None, 30, None, None, None, 'CHAR_CS')
        )
        self.assertEqual(layout['collection_type'], COLLECTION_NESTED_TABLE)
        self.assertEqual(layout['max_elements'], 0)

    def test_a_plsql_index_table(self):
        layout = _plsql_collection_layout(
            ('PL/SQL INDEX TABLE', 'NUMBER', None, None, None, None)
        )
        self.assertEqual(layout['collection_type'], COLLECTION_PLSQL_INDEX_TABLE)
        self.assertTrue(layout['is_collection'])
