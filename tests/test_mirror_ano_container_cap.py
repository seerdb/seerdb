# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""An oversized ANO negotiation container is refused before it is decoded.

`_negotiate_ano_server` decodes the client's round-1 (and round-2) container with
`ano.decode_container` before the client has authenticated, whenever the stance
is `requested` (the launcher default) or `required`. The decode cost grows faster
than linearly with the container's size (~8 s at the 1 MiB pre-login cap)
(GHSA-3hf4-wcmp-p94w). The negotiation now refuses a container past a tight cap;
a real one is under a kilobyte.
"""

from __future__ import annotations

import unittest
from typing import cast

from seerdb.common.exceptions import InterfaceError
from seerdb.server.framing import PacketStream
from seerdb.server.session import (
    _ANO_CONTAINER_LIMIT,
    _check_ano_container_size,
    _negotiate_ano_server,
)


class _DummyStream:
    # The size check runs before any stream I/O, so the stream is never touched
    # on the oversized path.
    sdu = 8192


class TestAnoContainerCap(unittest.TestCase):
    def test_within_limit_passes(self) -> None:
        _check_ano_container_size(b'\x00' * _ANO_CONTAINER_LIMIT)  # no raise

    def test_oversized_container_is_refused(self) -> None:
        with self.assertRaises(InterfaceError) as caught:
            _check_ano_container_size(b'\x00' * (_ANO_CONTAINER_LIMIT + 1))
        self.assertIn('ANO negotiation of', str(caught.exception))

    def test_negotiation_refuses_oversized_container_before_decode(self) -> None:
        # The round-1 container is checked before `decode_container`, so an
        # oversized one is refused by size, not scanned.
        oversized = b'\x00' * (_ANO_CONTAINER_LIMIT + 1)
        with self.assertRaises(InterfaceError) as caught:
            _negotiate_ano_server(
                cast(PacketStream, _DummyStream()), oversized, 'required'
            )
        self.assertIn('ANO negotiation of', str(caught.exception))


if __name__ == '__main__':
    unittest.main()
