# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""Offline tests of tools/clones.py, the structural duplicate finder (#3039),
on small modules written for each test."""

import importlib.util
import io
import os
import tempfile
import textwrap
import unittest
from contextlib import redirect_stdout

_PATH = os.path.join(os.path.dirname(__file__), '..', 'tools', 'clones.py')
_spec = importlib.util.spec_from_file_location('seerdb_clones_tool', _PATH)
assert _spec is not None and _spec.loader is not None
clones = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(clones)

# Big enough to pass the default thresholds.
_FUNCTION = """
def {name}(data, size):
    total = 0
    for item in data[:size]:
        if item > {limit}:
            total += helper(item, 'x')
        else:
            total -= helper(item * 2, 'y')
    result = [total, size, len(data)]
    return tuple(result) + (other(total),)
"""

_BLOCK = """
    first = compute(source, 1)
    second = compute(first, 'a') + compute(source, 2)
    third = [compute(x, 3) for x in (first, second) if x]
    store(first, second, third, compute(third, 4))
    store(third, second, first, compute(second, 5))
"""


class _Modules:
    def __init__(self, files: dict[str, str]) -> None:
        self.dir = tempfile.TemporaryDirectory()
        for name, text in files.items():
            path = os.path.join(self.dir.name, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'w') as f:
                f.write(textwrap.dedent(text))

    def __enter__(self) -> str:
        return self.dir.name

    def __exit__(self, *exc: object) -> None:
        self.dir.cleanup()


def _names(groups: list) -> list[list[str | None]]:
    return [[place.name for place in group.places] for group in groups]


class TestFunctions(unittest.TestCase):
    def test_a_renamed_copy_with_other_literals_is_found(self):
        text = _FUNCTION.format(name='one', limit=1) + _FUNCTION.format(
            name='two', limit=7
        ).replace('total', 'acc').replace('data', 'rows')
        with _Modules({'m.py': text}) as root:
            self.assertEqual(_names(clones.find([root], blocks=0)), [['one', 'two']])
            # Asked to, the literals keep them apart.
            self.assertEqual(clones.find([root], blocks=0, literals=True), [])

    def test_a_copy_calling_another_function_is_not_one(self):
        text = _FUNCTION.format(name='one', limit=1) + _FUNCTION.format(
            name='two', limit=1
        ).replace('helper', 'different')
        with _Modules({'m.py': text}) as root:
            self.assertEqual(clones.find([root], blocks=0), [])

    def test_a_small_function_is_left_alone(self):
        text = 'def a(x):\n    return f(x)\n\ndef b(y):\n    return f(y)\n'
        with _Modules({'m.py': text}) as root:
            self.assertEqual(clones.find([root], blocks=0), [])

    def test_sync_and_async_twins_are_not_reported(self):
        one = _FUNCTION.format(name='one', limit=1)
        with _Modules({'pkg/pool.py': one, 'pkg/apool.py': one}) as root:
            self.assertEqual(clones.find([root], blocks=0), [])
        # The same pair under other names is a copy.
        with _Modules({'pkg/pool.py': one, 'pkg/bpool.py': one}) as root:
            self.assertEqual(len(clones.find([root], blocks=0)), 1)

    def test_excluded_files_are_not_read(self):
        one = _FUNCTION.format(name='one', limit=1)
        with _Modules({'a.py': one, 'b.py': one}) as root:
            self.assertEqual(clones.find([root], blocks=0, exclude=['*/b.py']), [])


class TestBlocks(unittest.TestCase):
    def test_a_copied_run_is_one_group_with_its_whole_range(self):
        # Five statements copied, each copy inside a different function: the
        # two overlapping 4-statement windows read as one run of five.
        text = (
            'def one(source):\n    start(source)'
            + _BLOCK
            + '    finish(1)\n\n'
            + 'def two(source):\n    begin(source, 2)'
            + _BLOCK.replace('first', 'p').replace('second', 'q')
            + '    end()\n'
        )
        with _Modules({'m.py': text}) as root:
            groups = clones.find([root], min_nodes=10_000, block_min_nodes=40)
            self.assertEqual(len(groups), 1)
            first, second = groups[0].places
            self.assertEqual((first.first, first.last), (3, 7))
            self.assertEqual((second.first, second.last), (12, 16))
            self.assertEqual((first.name, second.name), (None, None))

    def test_a_block_inside_a_reported_function_is_not_repeated(self):
        text = _FUNCTION.format(name='one', limit=1) + _FUNCTION.format(
            name='two', limit=1
        )
        with _Modules({'m.py': text}) as root:
            groups = clones.find([root], block_min_nodes=10, blocks=2)
            self.assertEqual(_names(groups), [['one', 'two']])


class TestTheCommand(unittest.TestCase):
    def test_it_reports_and_fails_on_request(self):
        one = _FUNCTION.format(name='one', limit=1)
        with _Modules({'a.py': one, 'b.py': one}) as root:
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(clones.main([root]), 0)
                self.assertEqual(clones.main([root, '--fail']), 1)
                self.assertEqual(
                    clones.main([root, '--fail', '--exclude', '*/b.py']), 0
                )
            self.assertIn('1 groups, 1 extra copies', out.getvalue())
            self.assertIn('a.py:2-10 one', out.getvalue())


class TestTheLibraryHasNoCopies(unittest.TestCase):
    # seerdb/common and seerdb/client at zero (#3039): a copy there is folded,
    # not let in. Tests and tools are left to judgement; seerdb/server isn't
    # measured yet. Sync and async twins are exempt, as the tool has it.
    def test_common_and_client(self):
        root = os.path.normpath(os.path.join(os.path.dirname(__file__), '..'))
        paths = [os.path.join(root, 'seerdb', part) for part in ('common', 'client')]
        groups = clones.find(paths)
        self.assertEqual(
            [[str(place) for place in group.places] for group in groups], []
        )
