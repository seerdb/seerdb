# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT
"""A type's describe from the data dictionary, shared by the sync and async
connections (#2919).

`gettype` runs through both connections against the same scripted dictionary,
so these check that the two ask the same queries and build the same type: a
schema-level object with a nested object and a collection attribute, a
collection of objects, a package record and collection, a table's
`%ROWTYPE`, a server without CHAR_USED, a type that references itself, and a
name the dictionary doesn't know.
"""

import asyncio
import unittest

from seerdb.client.aconnection import AsyncOracleConnect
from seerdb.client.connection import OracleConnect
from seerdb.common.exceptions import DatabaseError

_OID = bytes(range(16))


class _Dictionary:
    """Answers a describe's queries from tables keyed by their binds."""

    def __init__(self, char_used=True, raise_904=False):
        self.char_used = char_used
        self.raise_904 = raise_904
        self.types = {
            ('PYO', 'ADDR_T'): (_OID, 'OBJECT'),
            ('PYO', 'CITY_T'): (_OID, 'OBJECT'),
            ('PYO', 'LIST_T'): (_OID, 'COLLECTION'),
            ('PYO', 'NODE_T'): (_OID, 'OBJECT'),
        }
        self.attrs = {
            ('PYO', 'ADDR_T'): [
                ['STREET', 'VARCHAR2', None, 40, None, None, 'CHAR_CS', 'C'],
                ['CITY', 'CITY_T', 'PYO', None, None, None, None, None],
                ['TAGS', 'LIST_T', 'PYO', None, None, None, None, None],
            ],
            ('PYO', 'CITY_T'): [
                ['NAME', 'VARCHAR2', None, 30, None, None, 'CHAR_CS', 'B'],
            ],
            ('PYO', 'NODE_T'): [
                ['VALUE', 'NUMBER', None, 22, 10, 2, None, None],
                ['NEXT', 'NODE_T', 'PYO', None, None, None, None, None],
            ],
        }
        self.colls = {
            ('PYO', 'LIST_T'): [
                ['VARYING ARRAY', 'CITY_T', 'PYO', None, None, None, 10, None]
            ],
        }
        self.plsql = {
            ('PYO', 'PKG', 'REC_T'): (_OID, 'RECORD'),
            ('PYO', 'PKG', 'TAB_T'): (_OID, 'COLLECTION'),
        }
        self.plsql_attrs = {
            ('PYO', 'PKG', 'REC_T'): [
                ['ID', 'NUMBER', None, None, None],
                ['HOME', 'ADDR_T', 'PYO', None, None],
            ],
        }
        self.plsql_colls = {
            ('PYO', 'PKG', 'TAB_T'): [['TABLE', 'REC_T', 'PYO', 'PKG', None, None]],
        }
        self.columns = {
            ('PYO', 'EMP'): [
                ['ID', 'NUMBER', None, 22, 10, 0],
                ['HOME', 'ADDR_T', 'PYO', 1, None, None],
            ],
        }
        self.asked = []

    def execute(self, SQL, Bind=None):
        self.asked.append((SQL, Bind))
        key = tuple(Bind or ())
        if 'CURRENT_SCHEMA' in SQL:
            rows = [['PYO']]
        elif 'FROM all_types' in SQL:
            rows = [list(self.types[key])] if key in self.types else []
        elif 'FROM all_type_attrs' in SQL:
            if 'char_used' in SQL and not self.char_used:
                if self.raise_904:
                    error = DatabaseError('ORA-00904: "CHAR_USED": invalid identifier')
                    error.code = 904
                    raise error
                return (0, 904, 0, 0, [])
            rows = self.attrs.get(key, [])
            if 'char_used' not in SQL:
                rows = [row[:7] for row in rows]
        elif 'FROM all_coll_types' in SQL:
            rows = self.colls.get(key, [])
        elif 'FROM all_plsql_types' in SQL:
            rows = [list(self.plsql[key])] if key in self.plsql else []
        elif 'FROM all_plsql_type_attrs' in SQL:
            rows = self.plsql_attrs.get(key, [])
        elif 'FROM all_plsql_coll_types' in SQL:
            rows = self.plsql_colls.get(key, [])
        elif 'FROM all_tab_columns' in SQL:
            rows = self.columns.get(key, [])
        else:
            raise AssertionError(f'unexpected query: {SQL}')
        return (0, 0, 0, 0, rows)


def _summary(typ, seen=()):
    # What a described type holds, nested types included, as plain data.
    if typ is None:
        return None
    if typ.full_name in seen:
        return typ.full_name
    seen = (*seen, typ.full_name)

    def layout(attr):
        return (
            attr.get('name'),
            attr.get('type_name'),
            attr.get('data_type'),
            attr.get('max_size'),
            _summary(attr.get('object_type'), seen),
        )

    return (
        typ.full_name,
        typ.oid,
        typ.is_collection,
        typ.collection_type,
        typ.max_elements,
        [layout(A) for A in typ.attrs],
        layout(typ.element) if typ.element else None,
    )


def _both(name, **dictionary):
    """gettype(name) on a sync and an async connection, each answered by its
    own copy of the dictionary. [(summary or the exception, queries asked,
    whether CHAR_USED is still asked for)] for each."""
    out = []
    sync = OracleConnect()
    data = _Dictionary(**dictionary)
    sync.execute = data.execute
    sync._rowtype_oid = lambda full_name: b'rowtype-oid:' + full_name.encode()
    try:
        result = _summary(sync.gettype(name))
    except DatabaseError as Failure:
        result = str(Failure)
    out.append((result, data.asked, getattr(sync, '_type_attrs_char_used', True)))

    asyn = AsyncOracleConnect()
    adata = _Dictionary(**dictionary)

    async def execute(SQL, Bind=None):
        return adata.execute(SQL, Bind)

    async def rowtype_oid(full_name):
        return b'rowtype-oid:' + full_name.encode()

    asyn.execute = execute
    asyn._rowtype_oid = rowtype_oid

    async def run():
        try:
            return _summary(await asyn.gettype(name))
        except DatabaseError as Failure:
            return str(Failure)

    out.append(
        (asyncio.run(run()), adata.asked, getattr(asyn, '_type_attrs_char_used', True))
    )
    return out


class TestBothConnectionsDescribeAType(unittest.TestCase):
    def described(self, name, **dictionary):
        ((value, asked, char_used), (avalue, aasked, achar_used)) = _both(
            name, **dictionary
        )
        self.assertEqual(value, avalue)
        self.assertEqual(asked, aasked)
        self.assertEqual(char_used, achar_used)
        return (value, asked, char_used)

    def test_an_object_with_nested_types_in_the_current_schema(self):
        (typ, asked, _) = self.described('addr_t')
        self.assertEqual(typ[0], 'PYO.ADDR_T')
        self.assertEqual([A[0] for A in typ[5]], ['STREET', 'CITY', 'TAGS'])
        self.assertEqual(typ[5][1][4][0], 'PYO.CITY_T')
        # The collection attribute's element is the object type it holds.
        self.assertEqual(typ[5][2][4][6][4][0], 'PYO.CITY_T')
        self.assertIn('CURRENT_SCHEMA', asked[0][0])

    def test_a_collection_of_objects(self):
        (typ, asked, _) = self.described('PYO.LIST_T')
        self.assertTrue(typ[2])
        self.assertEqual(typ[4], 10)
        self.assertEqual(typ[6][4][0], 'PYO.CITY_T')
        self.assertNotIn('CURRENT_SCHEMA', asked[0][0])

    def test_a_package_record_falls_back_from_a_schema_level_reading(self):
        (typ, asked, _) = self.described('PKG.REC_T')
        self.assertEqual(typ[0], 'PYO.PKG.REC_T')
        self.assertEqual(typ[5][1][4][0], 'PYO.ADDR_T')
        self.assertTrue(any('all_types' in SQL for (SQL, _) in asked))

    def test_a_package_collection_of_records(self):
        (typ, _, _) = self.described('PYO.PKG.TAB_T')
        self.assertEqual(typ[6][4][0], 'PYO.PKG.REC_T')

    def test_a_tables_rowtype(self):
        (typ, _, _) = self.described('emp%rowtype')
        self.assertEqual(typ[0], 'PYO.EMP%ROWTYPE')
        self.assertEqual(typ[1], b'rowtype-oid:PYO.EMP%ROWTYPE')
        self.assertEqual(typ[5][1][4][0], 'PYO.ADDR_T')

    def test_a_server_without_char_used_answering_904(self):
        (typ, asked, char_used) = self.described('PYO.CITY_T', char_used=False)
        self.assertEqual(typ[5][0][0], 'NAME')
        self.assertFalse(char_used)
        self.assertEqual(sum('char_used' in SQL for (SQL, _) in asked), 1)

    def test_a_server_without_char_used_raising_904(self):
        (typ, _, char_used) = self.described(
            'PYO.CITY_T', char_used=False, raise_904=True
        )
        self.assertEqual(typ[5][0][0], 'NAME')
        self.assertFalse(char_used)

    def test_a_type_that_references_itself(self):
        (typ, _, _) = self.described('PYO.NODE_T')
        # The guard leaves the inner reference undescribed, not looping.
        self.assertIsNone(typ[5][1][4])

    def test_an_unknown_name(self):
        (message, _, _) = self.described('PYO.NO_SUCH_T')
        self.assertIn('not found', message)


if __name__ == '__main__':
    unittest.main()
