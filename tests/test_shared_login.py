# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT
"""The login's state machine, shared by the sync and async connections (#2919).

`handle_login` runs through both connections against the same scripted
packets, its I/O stood in for, so these check that the two make the same calls
in the same order and end the same way: a 10g+ login through PRO, DTY and the
session key, native encryption, the negotiation cache, a break during login, a
redirect, a RESEND asking for TLS again, a refusal, and the server closing or
sending what a login can't take.
"""

import asyncio
import unittest
from unittest.mock import patch

from seerdb.client.aconnection import AsyncOracleConnect
from seerdb.client.connection import OracleConnect
from seerdb.common.exceptions import Error
from seerdb.common.tns_consts import (
    FIELD_VERSION_12_1,
    FIELD_VERSION_23_1_EXT_1,
    TNS_ACCEPT,
    TNS_DATA,
    TNS_MARKER,
    TNS_PACKET_FLAG_TLS_RENEGOTIATE,
    TNS_REDIRECT,
    TNS_REFUSE,
    TNS_RESEND,
    TTI_DTY,
    TTI_PRO,
    TTI_RPA,
)

# A 23ai ACCEPT body (tests/test_handshake319.py): version 319, SDU 8192.
_ACCEPT = bytes.fromhex(
    '013f00010000000001000000003dc500000000000000000000'
    '00200000002000001a000000f0ac1eea6c5151fdc20891823652b87b'
)
# The same, its connect flags asking for native encryption (41 41).
_ACCEPT_ANO = _ACCEPT[:14] + b'\x41\x41' + _ACCEPT[16:]
# A 23.x listener's refusal (tests/test_refuse.py): ORA-12514.
_REFUSE = (
    b'\x22\x00\x00\x53'
    b'(DESCRIPTION=(TMP=)(VSNNUM=0)(ERR=12514)'
    b'(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))'
)
_REDIRECT = b'(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=db2.example)(PORT=1530)))'

# The I/O the login reaches, each stood in for and recorded: what it answers.
_CALLS = {
    '_negotiate_ano': None,
    '_fast_auth_login': 'fast-auth',
    '_send_external_auth': None,
    '_send_token_auth': None,
    '_handle_rpa': 'rpa',
    'disconnect': None,
    '_open_transport': None,
    '_renegotiate_tls': None,
    '_send_connect': None,
}


def _negotiated(conn, field_version):
    # _negotiate_capabilities' effect, the server's PRO read.
    def negotiate(Packet):
        conn.calls.append(('_negotiate_capabilities', Packet))
        conn.field_version = field_version

    return negotiate


def _both(packets, field_version=FIELD_VERSION_12_1, flags=0, **arguments):
    """handle_login on a sync and an async connection made with `arguments`,
    each read `packets` in turn (False: the server closed), the last packet's
    header flags `flags`. [(the result or the exception's type and text, the
    calls made, the connection)] for each."""
    out = []
    for cls in (OracleConnect, AsyncOracleConnect):
        conn = cls(**arguments)
        conn.calls = []
        queue = list(packets)

        def answer(name, value, conn=conn):
            def call(*args):
                conn.calls.append((name, *args))
                return value

            return call

        def recv(*args, queue=queue):
            return queue.pop(0)

        def send(Type, Data, conn=conn):
            conn.calls.append(('send', Type, Data))

        if cls is OracleConnect:
            stand_ins = {name: answer(name, value) for name, value in _CALLS.items()}
            stand_ins['recv'] = recv
            stand_ins['send'] = send
        else:

            def awaited(function):
                async def call(*args):
                    return function(*args)

                return call

            stand_ins = {
                name: awaited(answer(name, value)) for name, value in _CALLS.items()
            }
            stand_ins['recv'] = awaited(recv)
            stand_ins['send'] = awaited(send)
        stand_ins['_negotiate_capabilities'] = _negotiated(conn, field_version)
        for name, value in stand_ins.items():
            setattr(conn, name, value)
        conn._packet_flags = flags
        try:
            if cls is OracleConnect:
                result = conn.handle_login()
            else:
                result = asyncio.run(conn.handle_login())
        except Error as failure:
            result = (type(failure).__name__, str(failure))
        out.append((result, conn.calls, conn))
    return out


class TestBothConnectionsLogIn(unittest.TestCase):
    def logged_in(self, packets, **arguments):
        ((result, calls, conn), (aresult, acalls, aconn)) = _both(packets, **arguments)
        self.assertEqual(result, aresult)
        self.assertEqual(calls, acalls)
        for name in ('sdu', '_large_packets', '_supports_eor', 'conn_state'):
            self.assertEqual(getattr(conn, name), getattr(aconn, name), name)
        return (result, calls)

    def test_a_10g_login_through_pro_dty_and_the_session_key(self):
        (result, calls) = self.logged_in(
            [
                (TNS_ACCEPT, _ACCEPT),
                (TNS_DATA, bytes([TTI_PRO]) + b'server-pro'),
                (TNS_DATA, bytes([TTI_DTY]) + b'server-dty'),
                (TNS_DATA, bytes([TTI_RPA]) + b'session-key'),
            ],
            user='scott',
            password='tiger',
        )
        self.assertEqual(result, 'rpa')
        self.assertEqual(
            [C[0] for C in calls],
            ['send', '_negotiate_capabilities', 'send', 'send', '_handle_rpa'],
        )
        self.assertEqual(calls[-1][1], b'session-key')

    def test_a_23ai_pro_goes_to_the_fast_auth_bundle(self):
        (result, _) = self.logged_in(
            [(TNS_ACCEPT, _ACCEPT), (TNS_DATA, bytes([TTI_PRO]) + b'server-pro')],
            field_version=FIELD_VERSION_23_1_EXT_1,
        )
        self.assertEqual(result, 'fast-auth')

    def test_a_token_login(self):
        (_, calls) = self.logged_in(
            [
                (TNS_ACCEPT, _ACCEPT),
                (TNS_DATA, bytes([TTI_PRO]) + b'server-pro'),
                (TNS_DATA, bytes([TTI_DTY]) + b'server-dty'),
                (TNS_DATA, bytes([TTI_RPA]) + b'auth-reply'),
            ],
            access_token='header.payload.signature',
        )
        self.assertIn(('_send_token_auth',), calls)

    def test_native_encryption_is_negotiated_first(self):
        (_, calls) = self.logged_in(
            [(TNS_ACCEPT, _ACCEPT_ANO), (TNS_REFUSE, _REFUSE)],
        )
        self.assertEqual(calls[0], ('_negotiate_ano',))

    def test_externalauth_without_native_encryption_is_refused(self):
        (result, _) = self.logged_in([(TNS_ACCEPT, _ACCEPT)], externalauth=True)
        self.assertEqual(result[0], 'OperationalError')

    def test_a_negotiation_cache_hit_skips_the_probe(self):
        with patch(
            'seerdb.client.connection._nego_cache_get',
            lambda key: FIELD_VERSION_23_1_EXT_1,
        ):
            (result, calls) = self.logged_in(
                [(TNS_ACCEPT, _ACCEPT)], negotiation_cache=True
            )
        self.assertEqual(result, 'fast-auth')
        self.assertEqual(calls, [('_fast_auth_login',)])

    def test_a_break_is_answered_with_one_reset(self):
        (result, calls) = self.logged_in(
            [(TNS_MARKER, b'\x01\x00\x01'), (TNS_MARKER, b'\x01\x00\x02'), False]
        )
        self.assertEqual([C[1] for C in calls if C[0] == 'send'], [TNS_MARKER])
        self.assertEqual(result[0], 'OperationalError')

    def test_a_redirect_reconnects(self):
        ((_, calls, conn), (_, _, aconn)) = _both(
            [(TNS_REDIRECT, _REDIRECT), (TNS_REFUSE, _REFUSE)]
        )
        self.assertEqual(calls[:2], [('disconnect',), ('_open_transport',)])
        self.assertEqual((conn.host, conn.port), ('db2.example', 1530))
        self.assertEqual((aconn.host, aconn.port), ('db2.example', 1530))

    def test_a_resend_asking_for_tls_again(self):
        for flags, renegotiates in (
            (0, False),
            (TNS_PACKET_FLAG_TLS_RENEGOTIATE, True),
        ):
            with self.subTest(flags=flags):
                (_, calls) = self.logged_in(
                    [(TNS_RESEND, b''), (TNS_REFUSE, _REFUSE)], flags=flags
                )
                self.assertEqual(('_renegotiate_tls',) in calls, renegotiates)
                self.assertIn(('_send_connect',), calls)

    def test_a_refusal_raises_the_listeners_code(self):
        (result, calls) = self.logged_in([(TNS_REFUSE, _REFUSE)])
        self.assertIn('ORA-12514', result[1])
        self.assertEqual(calls, [('disconnect',)])

    def test_the_server_closing(self):
        (result, _) = self.logged_in([False])
        self.assertEqual(result[0], 'OperationalError')

    def test_a_packet_a_login_cant_take(self):
        (result, _) = self.logged_in([(99, b'')])
        self.assertEqual(result[0], 'OperationalError')
