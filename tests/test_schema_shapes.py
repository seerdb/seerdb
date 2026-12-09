# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""No two schemas in seerdb.common.schemas describe one message (#3039).

One message has one schema (#2970). Two schemas that are equal once their
names are set aside -- the field names and the flags and counts they refer to,
each replaced by a placeholder in order of first use, with the kinds, widths,
constants and nesting kept -- are one message twice, or the same layout by
chance. The second kind is listed below with what each is. A schema bound to
two names is reported at any size."""

import collections
import unittest

from seerdb.common import schemas

# Schemas with fewer fields than this match by chance too often to tell.
_MIN_FIELDS = 3

# Different messages that happen to share a layout, by name.
_COINCIDENCES = {
    # An 8i LOB column's cell (a ub4 locator length, the locator, the
    # indicator and the return code) and an AQ array dequeue's tail (the
    # message id as a counted string, then the extensions' length and the
    # acknowledgement).
    frozenset({'_O8I_LOB_CELL', '_AQ_ARRAY_TAIL'}),
}


def _schema(value: object) -> bool:
    return (
        isinstance(value, tuple)
        and bool(value)
        and all(isinstance(f, tuple) and f and isinstance(f[0], str) for f in value)
    )


def _nested(part: object) -> bool:
    return (
        isinstance(part, tuple)
        and bool(part)
        and all(isinstance(f, tuple) for f in part)
    )


def _shape(schema: tuple, names: dict[str, str]) -> tuple:
    out = []
    for kind, *rest in schema:
        items: list[object] = [kind]
        for part in rest:
            if isinstance(part, str):
                items.append(names.setdefault(part, f'n{len(names)}'))
            elif _nested(part):
                items.append(_shape(part, names))
            elif callable(part):
                items.append('derived')
            else:
                items.append(part)
        out.append(tuple(items))
    return tuple(out)


def _fields(schema: tuple) -> int:
    count = 0
    for field in schema:
        nested = [p for p in field[1:] if _nested(p)]
        count += sum(_fields(p) for p in nested) if nested else 1
    return count


def _named() -> dict[str, tuple]:
    return {
        name: value
        for name, value in vars(schemas).items()
        if name.startswith('_') and name.isupper() and _schema(value)
    }


class TestSchemaShapes(unittest.TestCase):
    def test_no_schema_has_two_names(self):
        by_object = collections.defaultdict(list)
        for name, value in _named().items():
            by_object[id(value)].append(name)
        self.assertEqual([n for n in by_object.values() if len(n) > 1], [])

    def test_no_two_schemas_share_a_shape(self):
        by_shape = collections.defaultdict(set)
        for name, value in _named().items():
            if _fields(value) >= _MIN_FIELDS:
                by_shape[_shape(value, {})].add(name)
        shared = {frozenset(n) for n in by_shape.values() if len(n) > 1}
        self.assertEqual(sorted(map(sorted, shared - _COINCIDENCES)), [])
        # A coincidence that no longer holds is taken off the list.
        self.assertEqual(sorted(map(sorted, _COINCIDENCES - shared)), [])

    def test_the_shape_sets_names_aside_and_keeps_the_rest(self):
        one = (('n2', 'length'), ('bytes', 'data', 'length'), ('u8', 'flag'))
        renamed = (('n2', 'size'), ('bytes', 'body', 'size'), ('u8', 'mark'))
        wider = (('n4', 'size'), ('bytes', 'body', 'size'), ('u8', 'mark'))
        crossed = (('n2', 'size'), ('bytes', 'body', 'mark'), ('u8', 'mark'))
        self.assertEqual(_shape(one, {}), _shape(renamed, {}))
        self.assertNotEqual(_shape(one, {}), _shape(wider, {}))
        self.assertNotEqual(_shape(one, {}), _shape(crossed, {}))
        nested = (('u8', 'n'), ('when', 'n', (('u8', 'a'), ('u8', 'b'))))
        self.assertEqual(_fields(nested), 3)
