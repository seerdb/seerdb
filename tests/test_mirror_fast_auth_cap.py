# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""An oversized FAST_AUTH bundle is refused before it is decoded.

`decode_fast_auth` scans the bundle for every ``03 76`` marker and decodes an
auth message at each, so an unauthenticated 23ai fast-auth bundle grown to the
pre-login cap (1 MiB) costs the server CPU in the square of its size
(GHSA-wj3q-2526-crc7). `find_fast_auth_osesskey` now refuses a bundle past a
tight cap, as the OCI AUTH path does (GHSA-jhv3). A real bundle (PRO + the
DATA_TYPES table + OSESSKEY) is a few KiB, well under the cap.
"""

from __future__ import annotations

import unittest

from seerdb.common.exceptions import InterfaceError
from seerdb.server.auth import _FAST_AUTH_LIMIT, find_fast_auth_osesskey

# The head of a real fast-auth bundle (tests/test_server_handshake.py): the
# FAST_AUTH header, the PRO message, six bytes, and the DTY up to its capability
# block; the OSESSKEY that follows is cut, so it decodes to "no OSESSKEY" (-1).
_FAST_AUTH_HEAD = bytes.fromhex(
    '220101000106050403020100736565726462207838365f36342f4c696e75780000000000'
    '000d0269036903033506000000ea180012010100000000002990030703000100cf000004'
    '010000001000000c2000b80008640005003e0300000000000003'
)


class TestFastAuthCap(unittest.TestCase):
    def test_within_limit_bundle_is_decoded(self) -> None:
        # A within-limit bundle is decoded as before (this cut head has no whole
        # OSESSKEY, so -1 -- the point is that it is not refused for its size).
        self.assertLessEqual(len(_FAST_AUTH_HEAD), _FAST_AUTH_LIMIT)
        self.assertEqual(find_fast_auth_osesskey(_FAST_AUTH_HEAD, 18), -1)

    def test_oversized_bundle_is_refused_before_decode(self) -> None:
        # A well-formed FAST_AUTH header padded past the cap: refused by size,
        # not scanned. Without the cap this returns -1 after decoding instead.
        oversized = _FAST_AUTH_HEAD + b'\x00' * (_FAST_AUTH_LIMIT + 1)
        self.assertGreater(len(oversized), _FAST_AUTH_LIMIT)
        with self.assertRaises(InterfaceError) as caught:
            find_fast_auth_osesskey(oversized, 18)
        self.assertIn('fast-auth bundle', str(caught.exception))


if __name__ == '__main__':
    unittest.main()
