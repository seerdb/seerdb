# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""A pre-10g thin client's login, refused as 18c refuses it (#2770).

JDBC thin 9.2 (ojdbc14) names no field version in its DTY and logs in with
O3LOGON. 18c and later answer its DTY in full, read its first login call, and
refuse it with ORA-28040 after a break and a reset, in the short status that
client reads. The Mirror sent it a modern DTY, then dropped the connection at
its login call, and the client reported only "Protocol violation". Captured
from ojdbc14 against 11.2.0.2 and 18c on 2026-11-29.
"""

from __future__ import annotations

import socket
import threading

import pytest

from seerdb.common.exceptions import InterfaceError
from seerdb.common.tns import (
    _O7_STATUS_HEAD_FROM_THIN,
    _O7_STATUS_SHORT_TAIL_FROM_THIN,
    decode_marker_type,
    encode_fv2_dty_reply,
    encode_fv2_error,
    encode_marker_body,
)
from seerdb.common.tns_consts import (
    ORA_NO_MATCHING_AUTH_PROTOCOL,
    TNS_ACCEPT,
    TNS_DATA,
    TNS_MARKER,
    TNS_MARKER_TYPE_BREAK,
    TNS_MARKER_TYPE_RESET,
)
from seerdb.server.framing import PacketStream
from seerdb.server.handshake import is_pre10g_thin_dty
from seerdb.server.session import handle_login
from tests.replay import load_capture

_CONNECT = load_capture('jdbc14_connect_11g.hexdump')
_DTY_REQUEST = load_capture('jdbc14_dty_request_11g.hexdump')
_DTY_REPLY_11G = load_capture('oracle11g_dty_reply_jdbc14.hexdump')
_REFUSAL_18C = load_capture('oracle18c_o3logon_refusal_jdbc14.hexdump')
_MESSAGE = 'ORA-28040: No matching authentication protocol\n'
# ojdbc14's PRO request: its versions and its banner.
_PRO = bytes.fromhex('0106050403020100') + b'Java_TTC-8.2.0\x00'
# The head of ojdbc14's O3LOGON call (TTI_FUN, TTI_3LOGA): the refusal reads it
# and nothing of what follows.
_O3LOGON_CALL = bytes.fromhex('03520001010300000000000001')


def test_the_refusal_is_the_one_18c_sends() -> None:
    assert encode_fv2_error(ORA_NO_MATCHING_AUTH_PROTOCOL, _MESSAGE) == _REFUSAL_18C


def test_the_short_status_reads_18cs_refusal_whole() -> None:
    head, rest = _O7_STATUS_HEAD_FROM_THIN(_REFUSAL_18C)
    tail, left = _O7_STATUS_SHORT_TAIL_FROM_THIN(rest, head)
    assert head['code'] == ORA_NO_MATCHING_AUTH_PROTOCOL
    assert bytes(tail['message']).decode() == _MESSAGE
    assert not left


def test_the_dty_reply_is_the_one_11_2_sends() -> None:
    assert encode_fv2_dty_reply() == _DTY_REPLY_11G


def test_ojdbc14s_dty_is_a_pre10g_clients() -> None:
    assert is_pre10g_thin_dty(_DTY_REQUEST)


def test_a_later_clients_dty_is_not() -> None:
    # Every client from 10g on names its field version: JDBC thin 11.2 its own.
    assert not is_pre10g_thin_dty(load_capture('jdbc6_dty_request_11g.hexdump'))


def _read(stream: PacketStream) -> tuple[int, bytes]:
    packet = stream.read_packet()
    assert packet is not None, 'the Mirror closed the connection'
    return packet


def test_the_mirror_refuses_ojdbc14s_login_as_18c_does() -> None:
    left, right = socket.socketpair()
    failure: list[BaseException] = []

    def serve() -> None:
        try:
            handle_login(PacketStream(right, sdu=8192), object())  # type: ignore[arg-type]
        except BaseException as exc:  # checked below
            failure.append(exc)

    thread = threading.Thread(target=serve)
    thread.start()
    try:
        left.sendall(_CONNECT)
        client = PacketStream(left, sdu=8192)
        assert _read(client)[0] == TNS_ACCEPT
        # The stream adds a DATA packet's flags as it writes and drops them as
        # it reads.
        client.write_packet(TNS_DATA, _PRO)
        _read(client)  # the PRO reply
        client.write_packet(TNS_DATA, _DTY_REQUEST)
        assert _read(client) == (TNS_DATA, _DTY_REPLY_11G)
        client.write_packet(TNS_DATA, _O3LOGON_CALL)
        markers = [_read(client), _read(client)]
        assert [(k, decode_marker_type(b)) for k, b in markers] == [
            (TNS_MARKER, TNS_MARKER_TYPE_BREAK),
            (TNS_MARKER, TNS_MARKER_TYPE_RESET),
        ]
        client.write_packet(TNS_MARKER, encode_marker_body(TNS_MARKER_TYPE_RESET))
        assert _read(client) == (TNS_DATA, _REFUSAL_18C)
        thread.join(10)
    finally:
        left.close()
        right.close()
    assert len(failure) == 1 and isinstance(failure[0], InterfaceError)
    with pytest.raises(InterfaceError, match='ORA-28040'):
        raise failure[0]
