# SPDX-FileCopyrightText: 2019 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""Oracle Net's name-value syntax: connect descriptors, ``tnsnames.ora`` and
``sqlnet.ora`` entries (#2916).

The client reads a ``dsn`` descriptor and its configuration files with it, and
the Mirror the descriptor a CONNECT carries. Pure functions over ``str``, with
no third-party imports.

The syntax is the nested one Oracle Net uses everywhere::

    (DESCRIPTION = (ADDRESS = (PROTOCOL = tcps)(HOST = h)(PORT = 1522))
                   (CONNECT_DATA = (SERVICE_NAME = svc)))

A parameter is ``(NAME = VALUE)``, where VALUE is either a run of child
parameters or a single atom: a bareword or a double-quoted string (a server
certificate's DN arrives quoted, because it is full of spaces and commas).
"""

from __future__ import annotations

from typing import TypeAlias

# A parsed node is either a leaf string or a *branch*: a list of ``(key, node)``
# pairs. Keys are lower-cased; the list keeps order and duplicates (an
# ADDRESS_LIST may repeat ADDRESS), which a plain dict could not.
Node: TypeAlias = 'str | list[tuple[str, Node]]'
Token: TypeAlias = tuple[str, str]


class NVPairError(ValueError):
    """Name-value text that does not parse. The client raises it as its
    ``NetConfigError``; the Mirror refuses the CONNECT that carried it."""


def tokenize(Text: str) -> list[Token]:
    """Split name-value text into ``(kind, value)`` tokens.

    ``kind`` is one of ``lparen`` / ``rparen`` / ``eq`` / ``comma`` / ``atom``.
    ``#`` starts a comment to end-of-line; whitespace is insignificant.
    """
    Tokens: list[Token] = []
    i = 0
    N = len(Text)
    Punct = {'(': 'lparen', ')': 'rparen', '=': 'eq', ',': 'comma'}
    while i < N:
        Ch = Text[i]
        if Ch.isspace():
            i += 1
            continue
        if Ch == '#':
            # Comment: skip to (and including) the newline.
            End = Text.find('\n', i)
            i = N if End < 0 else End + 1
            continue
        if Ch in Punct:
            Tokens.append((Punct[Ch], Ch))
            i += 1
            continue
        if Ch == '"':
            End = Text.find('"', i + 1)
            if End < 0:
                raise NVPairError('unterminated quoted string in descriptor')
            Tokens.append(('atom', Text[i + 1 : End]))
            i = End + 1
            continue
        # Bareword: everything up to a structural character or the end of the
        # line, its inner spaces kept: JDBC thin sends (PROGRAM=JDBC Thin
        # Client), and a listener reads SERVICE_NAME=X E as the service "X E"
        # (#2916). Ending at the line keeps sqlnet.ora's one setting per line.
        # A value, after its '=', may hold '=' and ',' too: python-oracledb
        # sends (CONNECTION_ID=<base64>), padding and all.
        Stops = '()#"\r\n' if Tokens and Tokens[-1][0] == 'eq' else '()=,#"\r\n'
        Start = i
        while i < N and Text[i] not in Stops:
            i += 1
        Tokens.append(('atom', Text[Start:i].rstrip()))
    return Tokens


def parse_value(Tokens: list[Token], i: int) -> tuple[Node, int]:
    """Parse the VALUE that follows an ``=`` at ``Tokens[i]``.

    A value is either a sequence of child parameters (when it opens with
    ``(``) or a single atom. Returns ``(node, next_index)``.
    """
    if i < len(Tokens) and Tokens[i][0] == 'lparen':
        Children: list[tuple[str, Node]] = []
        while i < len(Tokens) and Tokens[i][0] == 'lparen':
            (Param, i) = parse_param(Tokens, i)
            Children.append(Param)
        return (Children, i)
    if i < len(Tokens) and Tokens[i][0] == 'atom':
        return (Tokens[i][1], i + 1)
    if i < len(Tokens) and Tokens[i][0] == 'rparen':
        # An empty value, ``(USER=)``: JDBC thin sends its CID so, and the 11g
        # and 23ai listeners accept it (#2916).
        return ('', i)
    raise NVPairError('expected a value in descriptor')


def parse_param(Tokens: list[Token], i: int) -> tuple[tuple[str, Node], int]:
    """Parse one ``(NAME = VALUE)`` parameter. Returns ``((name, node), next)``."""
    if i >= len(Tokens) or Tokens[i][0] != 'lparen':
        raise NVPairError("expected '(' in descriptor")
    i += 1
    if i >= len(Tokens) or Tokens[i][0] != 'atom':
        raise NVPairError('expected a parameter name in descriptor')
    Name = Tokens[i][1].lower()
    i += 1
    if i >= len(Tokens) or Tokens[i][0] != 'eq':
        raise NVPairError(f"expected '=' after {Name!r} in descriptor")
    i += 1
    (Value, i) = parse_value(Tokens, i)
    if i >= len(Tokens) or Tokens[i][0] != 'rparen':
        raise NVPairError(f"expected ')' closing {Name!r} in descriptor")
    return ((Name, Value), i + 1)


def parse_descriptor_text(Text: str) -> tuple[str, Node]:
    """One whole ``(NAME = VALUE)`` parameter, such as a connect descriptor,
    and nothing after it. Returns ``(name, node)``."""
    Tokens = tokenize(Text)
    (Param, End) = parse_param(Tokens, 0)
    if End != len(Tokens):
        raise NVPairError('text follows the connect descriptor')
    return Param


def find_all(Node_: Node, Key: str) -> list[Node]:
    """Every value bound to ``Key`` anywhere in the subtree, in document order."""
    Found: list[Node] = []
    if isinstance(Node_, list):
        for K, V in Node_:
            if K == Key:
                Found.append(V)
            Found.extend(find_all(V, Key))
    return Found


def find_first(Node_: Node, Key: str) -> Node | None:
    """The first value bound to ``Key`` in the subtree, or ``None``."""
    Matches = find_all(Node_, Key)
    return Matches[0] if Matches else None
