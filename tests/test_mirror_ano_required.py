# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""`--encryption required` must refuse a client that runs no ANO negotiation.

The only enforcer of the Mirror's encryption stance is `_negotiate_ano_server`,
and `handle_login` reaches it only when the client opens with an ANO negotiation
(`is_ano_negotiation`). A thin client that skips ANO (native encryption off on
its side), and every sqlplus / thick-OCI client (whose `deadbeef` ANO the Mirror
never encrypts), bypassed it and was served in the clear under `required`
(GHSA-xpjj-mgc6-mv69). These drive a real Mirror over loopback and check that
such a client is now refused, while an ANO-negotiating client still logs in and
the weaker `requested` stance is unchanged.
"""

from __future__ import annotations

import threading
import unittest

import seerdb
import seerdb.client.connection as cc
from seerdb.common.exceptions import Error
from seerdb.server.backend import Capability
from seerdb.server.service import Server


class _StubBackend:
    """Authenticates SCOTT/tiger; runs no statements (the tests only log in)."""

    capabilities: frozenset[Capability] = frozenset()

    def authenticate(self, user: str) -> str | None:
        return 'tiger' if user.upper() == 'SCOTT' else None

    def execute(self, sql, binds=()):  # pragma: no cover - never reached
        raise RuntimeError('stub backend: no statements')

    def commit(self) -> None:
        pass

    def rollback(self) -> None:
        pass

    def close(self) -> None:
        pass


class _Mirror:
    """A Mirror on an ephemeral loopback port, served on a daemon thread."""

    def __init__(self, **kw) -> None:
        self._server = Server('127.0.0.1', 0, backend_factory=_StubBackend, **kw)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _Mirror:
        self._thread.start()
        return self

    def __exit__(self, *_exc) -> None:
        self._server.close()
        self._thread.join(timeout=5)

    @property
    def port(self) -> int:
        return self._server.port


def _connect(port: int):
    return seerdb.connect(user='scott', password='tiger', dsn=f'127.0.0.1:{port}/X')


class _NoAnoClient:
    """Make the client send no ANO negotiation, as a client with native
    encryption turned off does: `accept_wants_ano` then reads the ACCEPT as
    not asking for one, so the client goes straight to PRO."""

    def __enter__(self) -> _NoAnoClient:
        self._original = cc.accept_wants_ano
        cc.accept_wants_ano = lambda *a, **k: False
        return self

    def __exit__(self, *_exc) -> None:
        cc.accept_wants_ano = self._original


class TestEncryptionRequired(unittest.TestCase):
    def test_ano_client_is_served(self) -> None:
        # Control: a client that negotiates ANO logs in under `required`.
        with _Mirror(encryption='required') as mirror:
            conn = _connect(mirror.port)
            conn.close()

    def test_non_ano_client_is_refused(self) -> None:
        # The fix: a client that skips ANO is refused under `required`, not
        # served in the clear.
        with _NoAnoClient(), _Mirror(encryption='required') as mirror:
            with self.assertRaises(Error):
                _connect(mirror.port)

    def test_non_ano_client_is_served_when_requested(self) -> None:
        # `requested` (the launcher default) still serves a non-ANO client in
        # the clear by design; the fix is specific to `required`.
        with _NoAnoClient(), _Mirror(encryption='requested') as mirror:
            conn = _connect(mirror.port)
            conn.close()


if __name__ == '__main__':
    unittest.main()
