# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT
"""The state a connection starts with, shared by the sync and async
connections (#2919).

Both take the same arguments, and the state they make of them is one
initialiser's, _ConnectionLogic._set_up; each adds only its transport's own.
"""

import inspect
import unittest

from seerdb.client._conn_logic import _ConnectionLogic
from seerdb.client.aconnection import AsyncOracleConnect
from seerdb.client.connection import OracleConnect
from seerdb.common.exceptions import InterfaceError, ProgrammingError

# What each side keeps of its own: its transport, its timer, and the sync
# connection's subscription state.
_SYNC_ONLY = {
    '_connect_arguments',
    'sock',
    '_registration_id',
    '_server_type_override',
    '_break_deadline',
}
_ASYNC_ONLY = {
    '_connecting',
    '_reader',
    '_writer',
    '_raw_transport',
    '_stream_protocol',
    '_break_deadline',
}


class TestBothConnectionsStartAlike(unittest.TestCase):
    def test_they_take_the_same_arguments(self):
        sync = inspect.signature(OracleConnect.__init__)
        asyn = inspect.signature(AsyncOracleConnect.__init__)
        self.assertEqual(sync, asyn)
        # And the shared initialiser takes each of them, by name.
        set_up = inspect.signature(_ConnectionLogic._set_up)
        self.assertEqual(
            [P for P in sync.parameters if P != 'self'],
            [P for P in set_up.parameters if P != 'self'],
        )

    def test_the_same_arguments_make_the_same_state(self):
        for arguments in (
            {},
            {
                'host': 'db.example',
                'port': 1522,
                'user': 'scott[hr]',
                'password': 'tiger',
                'service_name': 'orcl',
                'cclass': 'APP',
                'server_type': 'pooled',
                'fetch_lobs': False,
                'oall8': True,
                'transaction_priority': 'high',
                'program': 'prog',
                'instance_name': 'inst1',
            },
            {'dsn': 'db.example:1523/pdb1', 'thin_oall8': False},
        ):
            with self.subTest(arguments=arguments):
                sync = vars(OracleConnect(**arguments))
                asyn = vars(AsyncOracleConnect(**arguments))
                self.assertEqual(set(sync) - _SYNC_ONLY, set(asyn) - _ASYNC_ONLY)
                for name in set(sync) - _SYNC_ONLY:
                    self.assertEqual(sync[name], asyn[name], name)

    def test_both_refuse_alike(self):
        for arguments, error in (
            ({'oall8': True, 'thin_oall8': True}, ProgrammingError),
            ({'externalauth': True, 'password': 'x'}, InterfaceError),
        ):
            with self.subTest(arguments=arguments):
                self.assertRaises(error, OracleConnect, **arguments)
                self.assertRaises(error, AsyncOracleConnect, **arguments)


if __name__ == '__main__':
    unittest.main()
