#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""Find code that is a copy of other code, up to renamed names and literals (#3039).

    python3 tools/clones.py seerdb/common seerdb/client
    python3 tools/clones.py --blocks 0 tests          # whole functions only
    python3 tools/clones.py --exclude tests/test_x.py tests

Each function is parsed, and its arguments, local names and literals become
placeholders, numbered in order of first use; its name, docstring, annotations
and decorators go. Global and attribute names stay, so two functions match only
when they call the same things. Functions of one shape form a group.

With ``--blocks N`` (4 by default) every run of N consecutive statements in any
body is compared the same way, which finds a block copied inside larger
functions. The overlapping windows of one copied run are reported as one, with
its whole line range, and a block inside a function already reported whole is
left out.

A pair of sync and async twins -- ``x.py`` and ``ax.py`` side by side, as
``connection.py`` and ``aconnection.py`` -- is not reported:
tests/test_sync_async_pairs.py keeps those in step on purpose.

``--fail`` exits 1 when anything is found, for a gate.
"""

from __future__ import annotations

import argparse
import ast
import collections
import fnmatch
import hashlib
import os
import sys
from collections.abc import Iterable, Iterator, Sequence
from typing import NamedTuple

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_DEFINITIONS = (*_FUNCTIONS, ast.ClassDef)


class Place(NamedTuple):
    """Where one copy is: the file, its first and last line, and the
    function's name (or None for a block)."""

    path: str
    first: int
    last: int
    name: str | None

    def __str__(self) -> str:
        what = self.name or 'block'
        return f'{self.path}:{self.first}-{self.last} {what}'


class Group(NamedTuple):
    """Copies of one shape: its size in AST nodes, and where each copy is."""

    size: int
    places: tuple[Place, ...]


class _Normalise(ast.NodeTransformer):
    def __init__(
        self, keep_literals: bool, local: frozenset[str] = frozenset()
    ) -> None:
        self.names: dict[str, str] = {}
        self.keep_literals = keep_literals
        # Names local to the code around a block: its function's arguments
        # and what it assigns, though assigned outside the block.
        self.local = local

    def _local(self, name: str) -> str:
        return self.names.setdefault(name, f'v{len(self.names)}')

    def visit_arg(self, node: ast.arg) -> ast.arg:
        node.arg = self._local(node.arg)
        node.annotation = None
        return node

    def visit_Name(self, node: ast.Name) -> ast.Name:
        # A name assigned, or an argument, is local; a global keeps its name.
        if (
            isinstance(node.ctx, ast.Store)
            or node.id in self.names
            or node.id in self.local
        ):
            node.id = self._local(node.id)
        return node

    def visit_Constant(self, node: ast.Constant) -> ast.Constant:
        if not self.keep_literals and not isinstance(node.value, (bool, type(None))):
            node.value = type(node.value).__name__
        return node

    def _function(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef
    ) -> ast.FunctionDef | ast.AsyncFunctionDef:
        node.name = 'f'
        node.returns = None
        node.decorator_list = []
        if _docstring(node.body):
            node.body = node.body[1:] or [ast.Pass()]
        self.generic_visit(node)
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.FunctionDef:
        result = self._function(node)
        assert isinstance(result, ast.FunctionDef)
        return result

    def visit_AsyncFunctionDef(
        self, node: ast.AsyncFunctionDef
    ) -> ast.AsyncFunctionDef:
        result = self._function(node)
        assert isinstance(result, ast.AsyncFunctionDef)
        return result


def _docstring(body: list[ast.stmt]) -> bool:
    return bool(
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    )


def _shape(
    nodes: Sequence[ast.stmt], keep_literals: bool, local: frozenset[str] = frozenset()
) -> tuple[str, int]:
    # A fresh copy, so normalising leaves the parsed tree as it was.
    copy = ast.parse('\n'.join(ast.unparse(n) for n in nodes)).body
    tree = _Normalise(keep_literals, local).visit(
        ast.Module(body=copy, type_ignores=[])
    )
    dump = ast.dump(tree, annotate_fields=False)
    return hashlib.sha1(dump.encode()).hexdigest(), sum(1 for _ in ast.walk(tree))


def _files(paths: Iterable[str], exclude: Sequence[str]) -> Iterator[str]:
    for path in paths:
        found = (
            [path]
            if os.path.isfile(path)
            else sorted(
                os.path.join(root, name)
                for root, _, names in os.walk(path)
                for name in names
                if name.endswith('.py')
            )
        )
        for name in found:
            if not any(fnmatch.fnmatch(name, pattern) for pattern in exclude):
                yield name


def _twins(places: Sequence[Place]) -> bool:
    # x.py and ax.py side by side: a sync module and its async twin.
    if len(places) != 2:
        return False
    a, b = sorted(places, key=lambda p: len(os.path.basename(p.path)))
    directory, name = os.path.split(a.path)
    return b.path == os.path.join(directory, 'a' + name)


def _locals(function: ast.AST) -> frozenset[str]:
    # A function's arguments and every name it assigns; none for a module.
    if not isinstance(function, _FUNCTIONS):
        return frozenset()
    names = {a.arg for a in ast.walk(function.args) if isinstance(a, ast.arg)}
    names |= {
        n.id
        for n in ast.walk(function)
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)
    }
    return frozenset(names)


def _bodies(tree: ast.AST) -> Iterator[tuple[ast.AST, list[ast.stmt]]]:
    # Every statement list, with the function it sits in (or the module).
    def walk(
        node: ast.AST, inside: ast.AST
    ) -> Iterator[tuple[ast.AST, list[ast.stmt]]]:
        here = node if isinstance(node, _FUNCTIONS) else inside
        for field in ('body', 'orelse', 'finalbody'):
            body = getattr(node, field, None)
            if (
                isinstance(body, list)
                and body
                and all(isinstance(s, ast.stmt) for s in body)
            ):
                yield here, body
        for child in ast.iter_child_nodes(node):
            yield from walk(child, here)

    yield from walk(tree, tree)


def find(
    paths: Iterable[str],
    *,
    min_nodes: int = 60,
    blocks: int = 4,
    block_min_nodes: int = 80,
    literals: bool = False,
    exclude: Sequence[str] = (),
) -> list[Group]:
    """The groups of copies under ``paths``, largest first; see the module's
    docstring for what counts as a copy."""
    trees = {
        path: ast.parse(open(path).read(), path) for path in _files(paths, exclude)
    }

    functions: dict[str, list[tuple[Place, ast.AST]]] = collections.defaultdict(list)
    sizes: dict[str, int] = {}
    for path, tree in trees.items():
        for node in ast.walk(tree):
            if isinstance(node, _FUNCTIONS):
                key, size = _shape([node], literals)
                if size >= min_nodes:
                    last = node.end_lineno or node.lineno
                    functions[key].append(
                        (Place(path, node.lineno, last, node.name), node)
                    )
                    sizes[key] = size
    groups = [
        Group(sizes[key], tuple(place for place, _ in members))
        for key, members in functions.items()
        if len(members) > 1
    ]
    reported = {
        id(node)
        for members in functions.values()
        if len(members) > 1
        for _, node in members
    }
    if blocks:
        groups += _block_groups(trees, blocks, block_min_nodes, literals, reported)
    groups = [g for g in groups if not _twins(g.places)]
    return sorted(groups, key=lambda g: (-g.size * len(g.places), g.places))


def _block_groups(
    trees: dict[str, ast.Module],
    width: int,
    min_nodes: int,
    literals: bool,
    reported: set[int],
) -> list[Group]:
    # Each window is (path, which body, where in it); windows of one shape
    # group. A group whose every copy starts one statement after a copy of
    # another group continues that one's copied run, and is merged into it.
    windows: dict[str, list[tuple[str, int, int]]] = collections.defaultdict(list)
    sizes: dict[str, int] = {}
    statements: dict[tuple[str, int], list[ast.stmt]] = {}
    for path, tree in trees.items():
        for inside, body in _bodies(tree):
            if id(inside) in reported or len(body) < width:
                continue
            statements[(path, id(body))] = body
            local = _locals(inside)
            for i in range(len(body) - width + 1):
                window = body[i : i + width]
                if any(isinstance(s, _DEFINITIONS) for s in window):
                    continue
                key, size = _shape(window, literals, local)
                if size >= min_nodes:
                    windows[key].append((path, id(body), i))
                    sizes[key] = size
    copied = {
        frozenset(members): key for key, members in windows.items() if len(members) > 1
    }
    groups = []
    for members, key in copied.items():
        if frozenset((p, b, i - 1) for (p, b, i) in members) in copied:
            continue  # the middle of a run, reported from its start
        ends = dict.fromkeys(members, 0)
        size = sizes[key]
        step = 1
        while (
            following := frozenset((p, b, i + step) for (p, b, i) in members)
        ) in copied:
            size += sizes[copied[following]] // width
            for start in ends:
                ends[start] = step
            step += 1
        places = []
        for path, body_id, i in sorted(members):
            body = statements[(path, body_id)]
            last = body[i + ends[(path, body_id, i)] + width - 1]
            places.append(
                Place(path, body[i].lineno, last.end_lineno or last.lineno, None)
            )
        groups.append(Group(size, tuple(sorted(places))))
    return groups


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('paths', nargs='+', help='files or directories')
    parser.add_argument(
        '--min-nodes', type=int, default=60, help='smallest function, in AST nodes'
    )
    parser.add_argument(
        '--blocks', type=int, default=4, help='statements a block spans; 0: none'
    )
    parser.add_argument(
        '--block-min-nodes', type=int, default=80, help='smallest block, in AST nodes'
    )
    parser.add_argument(
        '--literals', action='store_true', help='literals must match too'
    )
    parser.add_argument(
        '--exclude',
        action='append',
        default=[],
        metavar='GLOB',
        help='skip these files',
    )
    parser.add_argument('--fail', action='store_true', help='exit 1 on any copy')
    args = parser.parse_args(argv)
    groups = find(
        args.paths,
        min_nodes=args.min_nodes,
        blocks=args.blocks,
        block_min_nodes=args.block_min_nodes,
        literals=args.literals,
        exclude=args.exclude,
    )
    print(
        f'{len(groups)} groups, {sum(len(g.places) - 1 for g in groups)} extra copies'
    )
    for group in groups:
        print(f'\n{group.size} nodes x{len(group.places)}')
        for place in group.places:
            print(f'    {place}')
    return 1 if args.fail and groups else 0


if __name__ == '__main__':
    sys.exit(main())
