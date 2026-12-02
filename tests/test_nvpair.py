# SPDX-FileCopyrightText: 2019 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""Oracle Net's name-value syntax, which the client and the Mirror share
(#2916)."""

import unittest

from seerdb.common.nvpair import (
    NVPairError,
    find_all,
    find_first,
    parse_descriptor_text,
    tokenize,
)


class TestValues(unittest.TestCase):
    def test_a_value_keeps_its_inner_spaces(self):
        # JDBC thin's program; a listener reads SERVICE_NAME=X E as "X E".
        self.assertEqual(
            parse_descriptor_text('(PROGRAM = JDBC Thin Client )'),
            ('program', 'JDBC Thin Client'),
        )

    def test_a_value_may_hold_equals_and_commas(self):
        # python-oracledb's CONNECTION_ID is base64, padding and all.
        self.assertEqual(
            parse_descriptor_text('(CONNECTION_ID=rdgEdqyMBTQnKx0GDFcXFw==)'),
            ('connection_id', 'rdgEdqyMBTQnKx0GDFcXFw=='),
        )
        self.assertEqual(parse_descriptor_text('(X=a,b)'), ('x', 'a,b'))

    def test_a_value_may_be_empty(self):
        # JDBC thin sends (USER=) in its CID.
        self.assertEqual(
            parse_descriptor_text('(CID=(USER=)(HOST=h))'),
            ('cid', [('user', ''), ('host', 'h')]),
        )

    def test_a_quoted_value_is_unquoted(self):
        self.assertEqual(
            parse_descriptor_text('(SERVICE_NAME="XE")'), ('service_name', 'XE')
        )

    def test_a_bare_value_ends_with_its_line(self):
        # sqlnet.ora holds one setting per line.
        self.assertEqual(
            tokenize('A = yes\nB = no'),
            [
                ('atom', 'A'),
                ('eq', '='),
                ('atom', 'yes'),
                ('atom', 'B'),
                ('eq', '='),
                ('atom', 'no'),
            ],
        )

    def test_a_name_still_ends_at_a_comma(self):
        # tnsnames.ora's alias lists, a, b = (...).
        self.assertEqual(
            tokenize('a, b ='),
            [('atom', 'a'), ('comma', ','), ('atom', 'b'), ('eq', '=')],
        )


class TestErrors(unittest.TestCase):
    def test_what_a_listener_refuses_does_not_parse(self):
        for text in (
            '(A=(B=c)',
            '(A=(B=c)))',
            '(A=(B=c))junk',
            '(A(B=c))',
            'hello',
            '(A=(B',
            '',
        ):
            with self.subTest(text=text), self.assertRaises(NVPairError):
                parse_descriptor_text(text)

    def test_the_error_is_a_value_error(self):
        # Common's own, so the client can raise it as NetConfigError.
        self.assertTrue(issubclass(NVPairError, ValueError))


class TestFind(unittest.TestCase):
    def test_it_finds_in_document_order(self):
        (_, tree) = parse_descriptor_text('(D=(A=(H=1))(B=(A=(H=2))))')
        self.assertEqual(find_all(tree, 'h'), ['1', '2'])
        self.assertEqual(find_first(tree, 'a'), [('h', '1')])
        self.assertIsNone(find_first(tree, 'z'))


if __name__ == '__main__':
    unittest.main()
