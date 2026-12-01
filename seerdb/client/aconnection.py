# SPDX-FileCopyrightText: 2019 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""Async-native counterpart to `seerdb.client.connection.OracleConnect`.

Shares the pure protocol code in `seerdb.common.tns` (encode_packet,
assemble_packet, decode_packet, the encoders/decoders for every
TTI token) — those are byte-in / decoded-out and don't care which
transport drives them. The duplication here is just the I/O layer
and the connection-level state machine: TCP/TLS via
`asyncio.open_connection`, and `async def` versions of `send`,
`recv`, `handle_login`, `execute`, `fetch_more`.

Why not a thin sync wrapper around this async code: see the
discussion in the README on architecture choices. Calling
`asyncio.run()` from a sync API explodes inside any context that
already has a running event loop (web frameworks, Jupyter), and
the `nest_asyncio` workarounds are fragile. Two native paths are
cleaner.
"""

import asyncio
import logging
import socket
from collections.abc import Callable
from typing import TYPE_CHECKING, Literal, cast

if TYPE_CHECKING:
    from seerdb.common.ano_session import AnoChannel
    from seerdb.common.dbobject import DbObjectType

from seerdb.client._conn_logic import (
    _O7_XA_NAMES,
    SESSION_SHUTDOWN_MESSAGE,
    _ConnectionLogic,
    _pre10_tier_name_for,
    _transaction_priority,
    dialect_lob_objects,
    dialect_parses,
    dialect_pings,
    dialect_scrolls,
    dialect_temp_lobs,
    dialect_tpc,
    native_returning,
    pre10_dml_applied,
    refuse_pre10_batch,
    returning_block_error,
    returning_block_request,
    returning_block_result,
)
from seerdb.client.connection import (
    _CONTINUATION_SECONDS,
    _CURRENT_SCHEMA_SQL,
    _MAX_REDIRECTS,
    _PROXY_REPLY_LIMIT,
    _REDIRECT_CONNECT_ATTEMPTS,
    _REDIRECT_CONNECT_DELAY,
    _TPC_RECOVER_SQL,
    Xid,
    _abandoned_call_message,
    _check_tpc_reply,
    _decode_tpc_context,
    _decode_tpc_state,
    _Decoded,
    _error_code,
    _normalize_sessionless_txn_id,
    _parse_accept,
    _type_attr,
)
from seerdb.client.defaults import defaults
from seerdb.client.dialect import (
    CAP_OWN_TXN,
    CAP_WIDE_BINDS,
    Dialect,
    Fv2Dialect,
    O8iDialect,
)
from seerdb.client.dsn import ConnectArguments, resolve_dsn_arguments
from seerdb.client.enums import TransactionPriority
from seerdb.client.netconfig import (
    Address,
    Route,
    check_proxy_reply,
    holds_wallet,
    pool_boundary_value,
    proxy_connect_request,
    server_type_value,
)
from seerdb.common.crypto import validate
from seerdb.common.exceptions import (
    DatabaseError,
    InterfaceError,
    InternalError,
    NotSupportedError,
    OperationalError,
    ProgrammingError,
    Truncated,
    connection_closed,
)
from seerdb.common.sqltext import (
    is_plsql,
    is_query,
    is_reusable_dml,
    statement_head,
)
from seerdb.common.tns import (
    _DECODE_RPA_PARAMS,
    _DTY_8I,
    FLUSH_OUT_BINDS,
    MAX_FLUSH_OUT_BINDS,
    assemble_packet,
    decode_8i_server_version,
    decode_lobops_locator,
    decode_packet,
    decode_token_pro,
    decode_token_rpa,
    decode_token_rpa_oci,
    encode_data_packet,
    encode_dictionary,
    encode_dictionary_auth,
    encode_fast_auth,
    encode_flush_echo,
    encode_marker_body,
    encode_packet,
    encode_pipeline_begin,
    encode_pipeline_end,
    encode_tpc_change_state,
    encode_tpc_switch,
    ends_response,
    ends_session,
    exec_oac_signature,
    find_fast_auth_rpa,
    has_long_class_bind,
    is_prefixed_locator,
    max_string_size,
    prefixed_locator,
    recording_session_keywords,
    return_bind_types,
    set_decode_dml_rowcounts,
    set_decode_field_versions,
    set_decode_prev_row,
    set_decode_return_binds,
    split_connect,
)
from seerdb.common.tns_consts import (
    CCAP_FIELD_VERSION,
    CONN_STATE_AUTH_NEGOTIATE,
    CONN_STATE_AUTHENTICATED,
    CONN_STATE_CONNECTED,
    CONN_STATE_DISCONNECTED,
    DEFAULT_SDU,
    FIELD_VERSION_10_2,
    FIELD_VERSION_12_1,
    FIELD_VERSION_23_1_EXT_1,
    FIELD_VERSION_23_4,
    ORA_ARRAY_DML_ERRORS,
    ORA_NO_DATA_FOUND,
    ORA_USER_REQUESTED_CANCEL,
    PURITY_DEFAULT,
    TNS_ACCEPT,
    TNS_CONNECT,
    TNS_DATA,
    TNS_DATA_FLAGS_BEGIN_PIPELINE,
    TNS_DATA_FLAGS_END_OF_REQUEST,
    TNS_DATA_FLAGS_EOF,
    TNS_DATA_FLAGS_MORE,
    TNS_FETCH_ORIENTATION_CURRENT,
    TNS_GSO_CAN_RECV_ATTENTION,
    TNS_MARKER,
    TNS_MARKER_TYPE_INTERRUPT,
    TNS_MARKER_TYPE_RESET,
    TNS_PACKET_FLAG_TLS_RENEGOTIATE,
    TNS_PIPELINE_MODE_CONTINUE_ON_ERROR,
    TNS_REDIRECT,
    TNS_REFUSE,
    TNS_RESEND,
    TNS_SESSION_STATE_REQUEST_END,
    TNS_TPC_SESSIONLESS_FORMAT_ID,
    TNS_TPC_TXN_ABORT,
    TNS_TPC_TXN_COMMIT,
    TNS_TPC_TXN_DETACH,
    TNS_TPC_TXN_PREPARE,
    TNS_TPC_TXN_START,
    TNS_TPC_TXN_STATE_ABORTED,
    TNS_TPC_TXN_STATE_COMMITTED,
    TNS_TPC_TXN_STATE_FORGOTTEN,
    TNS_TPC_TXN_STATE_READ_ONLY,
    TNS_TPC_TXN_STATE_REQUIRES_COMMIT,
    TNS_VERSION_MIN_LARGE_SDU,
    TPC_BEGIN_NEW,
    TPC_BEGIN_RESUME,
    TPC_END_NORMAL,
    TPC_TXN_FLAGS_SESSIONLESS,
    TTI_DTY,
    TTI_FOB,
    TTI_OER,
    TTI_PRO,
    TTI_RPA,
    TTI_SESS,
    TTI_WRN,
    DictionaryType,
)

logger = logging.getLogger(__name__)


class AsyncOracleConnect(_ConnectionLogic):
    """Async equivalent of `OracleConnect`. Same constructor surface so
    pool / cursor / app code can swap one for the other given an
    appropriate sync vs async caller."""

    def __init__(
        self,
        host: str = 'localhost',
        port: int = 1521,
        user: str = '',
        password: str = '',
        sid: str = '',
        service_name: str = '',
        ssl: object = None,
        socket_options: object = None,
        timeout: int = 15000,
        autocommit: bool = False,
        fetch: int = 100,
        role: int = 0,
        prelim: int = 0,
        sdu: int = DEFAULT_SDU,
        charset: str = 'utf-8',
        app_name: str = 'seerdb',
        program: str | None = None,
        machine: str | None = None,
        terminal: str | None = None,
        osuser: str | None = None,
        fetch_lobs: bool | None = None,
        driver_name: str | None = None,
        edition: str | None = None,
        transaction_priority: str | TransactionPriority | None = None,
        field_version: int = FIELD_VERSION_23_4,
        cclass: str | None = None,
        purity: int = PURITY_DEFAULT,
        server_type: str | None = None,
        https_proxy: str | None = None,
        https_proxy_port: int = 0,
        instance_name: str | None = None,
        expire_time: int = 0,
        pool_boundary: str | None = None,
        use_sni: bool = False,
        wallet_location: str | None = None,
        wallet_password: str | None = None,
        config_dir: str | None = None,
        dsn: str | None = None,
        negotiation_cache: bool = False,
        oall8: bool = False,
        thin_oall8: bool | None = None,
        xa: bool = False,
        access_token: object = None,
        externalauth: bool = False,
        shardingkey: object = None,
        supershardingkey: object = None,
    ):
        # Sharding keys are an OCI-only routing capability (#164); accept the
        # oracledb-compatible parameters but reject them with NotSupportedError.
        from seerdb.client.connection import _reject_sharding

        _reject_sharding(shardingkey, supershardingkey)
        # seerdb.defaults stands in for what is not passed (#2458).
        if config_dir is None:
            config_dir = defaults.config_dir
        # Without a wallet, dsn names the address -- an Easy Connect string, a
        # descriptor or a tnsnames alias -- and wins over host / port /
        # service_name passed beside it, as in python-oracledb (#1972, #1976).
        # config_dir is a wallet location only when it holds a client identity.
        use_wallet = wallet_location is not None or (
            config_dir is not None and holds_wallet(config_dir)
        )
        # The addresses to try and how (#1983): None for the one address host /
        # port name. The ssl given is kept apart, so an address's own protocol
        # can turn TLS on for it alone.
        route: Route | None = None
        # The transport the dsn named (#1988): 'tcp'/'tcps' or the WebSocket
        # extension 'ws'/'wss'. Only a dsn can select it.
        protocol = 'tcp'
        self._ssl_given = ssl
        if dsn is not None and not use_wallet:
            given = ConnectArguments(
                host,
                port,
                service_name,
                sid,
                user,
                password,
                ssl,
                server_type,
                sdu,
                cclass,
                purity,
                timeout,
                None,
                https_proxy,
                https_proxy_port,
                instance_name=instance_name or '',
                expire_time=expire_time,
                pool_boundary=pool_boundary,
                use_sni=use_sni,
            )
            (
                host,
                port,
                service_name,
                sid,
                user,
                password,
                ssl,
                server_type,
                sdu,
                cclass,
                purity,
                timeout,
                route,
                https_proxy,
                https_proxy_port,
                protocol,
                instance_name,
                expire_time,
                pool_boundary,
                use_sni,
            ) = resolve_dsn_arguments(dsn, given, config_dir).as_tuple()
        # The transport in force (#1988); a route address can repoint it.
        self.protocol = protocol
        # Negotiation cache (#438): opt-in reconnect optimization, sharing the
        # process-level cache with the sync connection.
        self.negotiation_cache = negotiation_cache
        # Experimental 9i OALL8 opt-in (#716, #798).
        self._oall8 = oall8
        # 9.2 over thin OALL8 (#2768): 9i's default form, unless oall8=True
        # asks for the native one or thin_oall8=False for the compact one;
        # ignored on other tiers.
        if thin_oall8 and oall8:
            raise ProgrammingError('thin_oall8 and oall8 are two forms: choose one')
        self._thin_oall8 = (not oall8) if thin_oall8 is None else thin_oall8
        self._o3_oall8 = False
        # A pooled 11g session speaks the native form (#2466); set at the ACCEPT.
        self._native11 = False
        self._native11_sending = False
        self._used_nego_cache = False
        self._skip_nego_cache = False
        self.host = host
        self.port = port
        # Proxy auth (#126): split proxy_user[schema] (see OracleConnect).
        from seerdb.client.connection import _split_proxy_user

        (self.user, self.proxy_user) = _split_proxy_user(user)
        self.cclass = cclass  # DRCP (#130)
        self.purity = purity
        # dedicated / shared / pooled, written into (SERVER=...); pooled also asks
        # for DRCP, as in python-oracledb (#1977).
        self.server_type = server_type_value(server_type)
        # The instance to reach, written into CONNECT_DATA, and the minutes
        # between TCP keepalive probes, 0 for none (#2456). The instance the
        # server reports at login is `instance_name`, set from its reply.
        self._instance_name_requested = instance_name or ''
        self.expire_time = expire_time
        # Over TCPS, send the service as the TLS server name, which a listener
        # can route on before the CONNECT (#2467).
        self.use_sni = bool(use_sni)
        # Whether an 8i or 9i login gives the XA names two-phase commit needs
        # there (#2691, #2807): 8.1.7 and 9.2 answer ORA-02048 to a session
        # without them.
        self.xa = bool(xa)
        # The DRCP implicit pooling boundary, written into (POOL_BOUNDARY=...)
        # after (SERVER=...); the server does the pooling (#2542).
        self.pool_boundary = pool_boundary_value(pool_boundary)
        self.password = password
        self.sid = sid
        self.service_name = service_name
        self.ssl = ssl
        self._route = route
        # The HTTPS proxy a TCPS address is reached through, as python-oracledb's
        # https_proxy / https_proxy_port; ignored for plain TCP (#1993).
        self.https_proxy = https_proxy or ''
        self.https_proxy_port = https_proxy_port
        # Set when a listener refused the connect, which a route fails over on.
        self._listener_refused = False
        self.socket_options = socket_options
        self.conn_state = CONN_STATE_DISCONNECTED
        self.timeout = timeout
        # Whether connect() is running, the only time `timeout` bounds a read
        # (#1568).
        self._connecting = False
        self.autocommit = autocommit
        self.fetch = fetch
        self.role = role
        self.sdu = sdu
        self.charset = charset
        self.prelim = prelim
        self.app_name = app_name
        # Session identity recorded in v$session (#826) -- the same four the
        # sync connection takes, so the two stay in step.
        self.program = program if program is not None else defaults.program
        self.machine = machine if machine is not None else defaults.machine
        self.terminal = terminal if terminal is not None else defaults.terminal
        self.osuser = osuser if osuser is not None else defaults.osuser
        # Whether a fetched CLOB / BLOB comes back as a LOB object (the default,
        # matching python-oracledb) or is materialised into str / bytes. The LOB
        # object is what makes size() / read(offset, amount) / write() / trim()
        # reachable at all; set False for the value-only behaviour (#964).
        self.fetch_lobs = (
            defaults.fetch_lobs if fetch_lobs is None else bool(fetch_lobs)
        )
        # The type handlers every cursor without its own uses (#2458).
        self.outputtypehandler = None
        self.inputtypehandler = None
        # What this session reports as its client_driver. python-oracledb lets an
        # application set it so it can identify itself in
        # v$session_connect_info; unset, seerdb reports its own banner (#826).
        self.driver_name = (
            driver_name if driver_name is not None else defaults.driver_name
        )
        # The edition this session runs in. A LOGIN-time choice: it rides in the
        # AUTH, not in a later ALTER SESSION (#826).
        self.edition = edition
        # The transaction priority to log in at (#1776), and the one the server
        # last reported; a change waits in _txn_priority_pending for the next call.
        self._txn_priority_requested = _transaction_priority(transaction_priority).value
        self._txn_priority: str | None = None
        self._txn_priority_pending: str | None = None
        self._session_keywords: dict[int, str | bytes | None] = {}
        # The logical transaction id the server last reported (#2650).
        self._ltxid = b''
        # Whether a DRCP pooled server has answered (#2544), which a release
        # is sent only to.
        self._pooled_server = False
        # Token auth (#125), resolved at connect time.
        self.access_token = access_token
        # Kerberos (#2378): the server knows the user from the ticket the
        # ANO exchange carries, so a login with it names none.
        self.externalauth = bool(externalauth)
        if self.externalauth and password:
            raise InterfaceError('externalauth=True takes no password')
        self._token_auth = False

        # Wallet-based mutual TLS (#127); see OracleConnect for the full note.
        # The DN check runs in _open_transport once the TLS handshake completes.
        self._wallet_server_dn: str | None = None
        if use_wallet:
            self._apply_wallet(wallet_location, wallet_password, config_dir, dsn)

        # asyncio StreamReader / StreamWriter pair, set by `connect()`.
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self.seq = 1
        # Break/reset state, mirrors OracleConnect (#45): bytes held past a
        # marker for the next recv(), and a latch so we answer a server break
        # with exactly one reset then drain the rest silently (2:1 ratio).
        self._pending = b''
        self._in_break = False
        # The header flags of the last packet recv() assembled, and, over TLS,
        # the TCP transport and stream protocol under it, which a renegotiation
        # runs its new handshake on (#2645).
        self._packet_flags = 0
        self._raw_transport: asyncio.BaseTransport | None = None
        self._stream_protocol: asyncio.BaseProtocol | None = None
        # Query cancellation / call_timeout (#123), mirrors OracleConnect.
        self._break_in_progress = False
        self._call_timeout = 0
        self._timed_out = False
        # The break's deadline, as the sync twin's (#1570).
        self._break_deadline: asyncio.TimerHandle | None = None
        self._call_in_progress = False
        self._call_abandoned = False
        self._supports_oob = False  # set from the accept (#144)
        self._supports_eor = False  # end-of-response (#155/#132)
        # As OracleConnect._replies_marked (#1845).
        self._replies_marked = False
        self._large_packets = False  # 4-byte framing (#155, >=315)
        # Pre-10g wire dialect selected after login (sans-io, driven by _drive),
        # or None for the modern path (#369).
        self._dialect: Dialect | None = None
        self._e2e_values: dict = {}  # end-to-end tracing (#183)
        self._e2e_pending: dict = {}
        # End-user security context (#460): OSON image once set, re-sent as a
        # func-205 piggyback on every call; server caps kept to gate the feature.
        self._end_user_sec_context: bytes | None = None
        # Application context changes waiting for the next call (#1775), by
        # namespace; an empty dict clears its namespace.
        self._app_context: dict[str, dict[str, str]] = {}
        self._server_compile_caps: bytes = b''
        self._server_runtime_caps: bytes = b''
        # Request boundaries (#464): pooled session-state marker + in-request flag.
        self._session_state_desired: int = 0
        self._in_request: bool = False
        # See OracleConnect._drcp_released (#2544).
        self._drcp_released: bool = False
        self._transaction_context: bytes | None = None  # two-phase commit (#131)
        self._sessionless_txn_active = False  # sessionless txns (#133)
        # Native network encryption / data integrity (#437). Set by the ANO
        # negotiation after the accept; once active each TNS_DATA payload is
        # encrypted + MAC'd on the wire. None (the common case) means plaintext.
        self._ano: AnoChannel | None = None
        self.conn_key: bytes | None = None
        self.server_version = 0
        # The session's SID and SERIAL#, from the login reply; None before 10g,
        # whose reply carries neither (#1218).
        self.session_id: int | None = None
        self.serial_num: int | None = None
        # SYS_CONTEXT('USERENV', 'DB_UNIQUE_NAME'), from the login reply; None
        # before 10g, whose reply does not carry it (#1774).
        self.db_unique_name: str | None = None
        # From the login reply too (#2456): the longest identifier the server
        # takes (None before 12.2, which doesn't say) and the instance's name.
        self.max_identifier_length: int | None = None
        self.instance_name: str | None = None
        # The last reply's call status and error code, recorded as it decodes
        # (#2456): transaction_in_progress and is_healthy read them.
        self._call_status: list[int] = []
        # Set when the server ended the session with an EOF DATA packet (a
        # killed pooled 11g session's, #2466): is_healthy reads it.
        self._session_shutdown = False
        # Negotiated TTC field version; see OracleConnect for the full note.
        self.field_version = field_version
        self._field_version_requested = field_version  # for the nego-cache retry
        self.cursors: dict[int, int] = {}
        # Cursor cache — same shape as the sync `OracleConnect`. DML only.
        # Keyed on (SQL, bind OAC signature); see OracleConnect for why the
        # bind signature has to be part of the key.
        self._cursor_cache: dict[tuple[str, bytes], int] = {}
        self._cursor_cache_max = max(0, int(defaults.stmtcachesize))
        self._cursors_to_close: list[int] = []  # drained cursors to free (#191)
        # Ordered attribute layout per SQL object type (#115), keyed by
        # (owner, type_name); see OracleConnect._object_type_layout.
        self._object_type_cache: dict[tuple[str, ...], 'DbObjectType'] = {}
        # In-flight describes, so a PL/SQL type that references itself through
        # an attribute or element does not recurse forever (#1030); the sync
        # class guards its schema-level describe the same way.
        self._object_type_describing: set[tuple[str, ...]] = set()

    # ----- bookkeeping shared with the sync class -----
    # These are copy-pasted from connection.py rather than imported via a
    # mixin because the sync class also has them and any future divergence
    # (timeouts, async-only fields) should stay local to each side.

    def _next_seq(self) -> int:
        from seerdb.common.tns_consts import MAX_SEQ_NUM

        self._drcp_released = False  # a call brings a pooled server back
        seq = self.seq
        self.seq = self.seq % MAX_SEQ_NUM + 1
        return seq

    async def _send_external_auth(self) -> None:
        # Async port of OracleConnect._send_external_auth (#2378).
        from seerdb.common.tns import encode_dictionary_external_auth

        Dict = self._make_dict(DictionaryType.description)
        await self.send(TNS_DATA, encode_dictionary_external_auth(Dict))

    async def _kerberos_rounds(self, Response: dict) -> None:
        # Async port of OracleConnect._kerberos_rounds (#2378).
        from seerdb.client.kerberos import KerberosExchange, kerberos_selected
        from seerdb.common.ano import decode_container

        if not kerberos_selected(Response):
            raise OperationalError(
                'externalauth=True: the server did not select Kerberos (KERBEROS5)'
            )
        Exchange = KerberosExchange(self._wr.get_extra_info('sockname'))
        await self.send(TNS_DATA, Exchange.first(Response))
        while not Exchange.done:
            Received = await self.recv(b'', b'')
            if Received is False:
                raise OperationalError('Kerberos login: connection closed by server')
            Round = Exchange.next(decode_container(Received[1]))
            if Round is not None:
                await self.send(TNS_DATA, Round)

    async def _send_token_auth(self) -> None:
        # Async port of OracleConnect._send_token_auth (#125).
        from seerdb.common.tns import encode_dictionary_token_auth
        from seerdb.common.token_auth import (
            normalize_access_token,
            sign_token_header,
            token_auth_header,
        )

        (Token, PrivateKey) = normalize_access_token(self.access_token)
        Dict = self._make_dict(DictionaryType.description)
        Dict['token'] = Token
        if PrivateKey is not None:
            Service = self.service_name or self.sid or ''
            AuthHeader = token_auth_header(self.host, Service, self.port)
            Dict['token_header'] = AuthHeader
            Dict['token_signature'] = sign_token_header(AuthHeader, PrivateKey)
        await self.send(TNS_DATA, encode_dictionary_token_auth(Dict))

    # ----- I/O primitives -----

    async def _connect_socket(
        self, Loop: asyncio.AbstractEventLoop, Host: str | None = None, Port: int = 0
    ) -> socket.socket:
        # The sync connection's _connect_socket: the first address the host
        # resolves to that answers, in getaddrinfo's order, each in its own
        # family (#2000) -- the server's, or the HTTPS proxy's (#1993).
        (Host, Port) = (self.host, self.port) if Host is None else (Host, Port)
        Last: OSError = OSError(f'{Host!r} resolves to no address')
        for Family, Type, Proto, _, Sockaddr in await Loop.getaddrinfo(
            Host, Port, type=socket.SOCK_STREAM
        ):
            Sock = socket.socket(Family, Type, Proto)
            Sock.setblocking(False)
            try:
                await Loop.sock_connect(Sock, Sockaddr)
                self._apply_keepalive(Sock)
                return Sock
            except OSError as E:
                Sock.close()
                Last = E
        raise Last

    async def _open_transport(self) -> None:
        # Open the TCP (optionally TLS) socket to the current host/port and send
        # the initial CONNECT. Shared by connect() and the TNS_REDIRECT handler.
        # The seerdb WebSocket transport (#1988): ws / wss open a byte pipe that
        # presents as the asyncio reader/writer pair, and the CONNECT rides it.
        if self.protocol in ('ws', 'wss'):
            await self._open_ws_transport()
            await self._send_connect()
            return
        SslArg = self._ssl_kwarg()
        Loop = asyncio.get_running_loop()
        # Following a redirect (self._redirects > 0), retry a refused connect —
        # the dispatcher / dedicated server may still be binding its port (#399).
        Attempts = _REDIRECT_CONNECT_ATTEMPTS if getattr(self, '_redirects', 0) else 1
        # The sync connection's HTTPS-proxy tunnel for a TCPS address (#1993).
        Proxied = bool(SslArg is not None and self.https_proxy)
        for Attempt in range(Attempts):
            try:
                if Proxied:
                    Sock = await self._connect_socket(
                        Loop, self.https_proxy, self.https_proxy_port
                    )
                else:
                    Sock = await self._connect_socket(Loop)
                break
            except ConnectionRefusedError:
                if Attempt + 1 >= Attempts:
                    raise
                await asyncio.sleep(_REDIRECT_CONNECT_DELAY)
        if Proxied:
            try:
                await Loop.sock_sendall(
                    Sock, proxy_connect_request(self.host, self.port)
                )
                Head = bytearray()
                while b'\r\n\r\n' not in Head:
                    Chunk = await Loop.sock_recv(Sock, 4096)
                    if not Chunk or len(Head) > _PROXY_REPLY_LIMIT:
                        break
                    Head += Chunk
                check_proxy_reply(bytes(Head), self.https_proxy, self.https_proxy_port)
            except BaseException:
                Sock.close()
                raise
        self._reader, self._writer = await asyncio.open_connection(sock=Sock)
        self._raw_transport = self._stream_protocol = None
        if SslArg is not None:
            await self._start_tls(SslArg)
        await self._send_connect()

    async def _start_tls(self, SslArg) -> None:
        # TLS on the open connection, through the loop, keeping the TCP
        # transport under it. A listener that hands the connection to a
        # dedicated server asks for TLS again in its RESEND, and the new
        # handshake runs on that transport (#2645), as python-oracledb's does.
        # StreamWriter.start_tls, which would do the first, is 3.11+.
        import ssl as _ssl

        if SslArg is None or self._writer is None:
            return  # no TLS to renegotiate: a plain listener sets no such flag
        Loop = asyncio.get_running_loop()
        Context = _ssl.create_default_context() if SslArg is True else SslArg
        # use_sni (#2467): the TLS server name is the service, so a context
        # seerdb built checks the host itself instead, after the handshake; a
        # context it was given is not changed.
        (Server, CheckHost) = (self.host, False)
        Sni = self._sni()
        if Sni is not None:
            if isinstance(self.ssl, _ssl.SSLContext) and Context.check_hostname:
                raise ProgrammingError(
                    'use_sni sends the service as the TLS server name, so an '
                    'ssl context given with it must have check_hostname off; '
                    'seerdb does not change a context it is given'
                )
            (Server, CheckHost) = (Sni, Context.check_hostname)
            Context.check_hostname = False
        Writer = self._writer
        if self._raw_transport is None:
            self._raw_transport = Writer.transport
            self._stream_protocol = Writer.transport.get_protocol()
        assert self._stream_protocol is not None
        await Writer.drain()
        Previous = Writer.transport
        Tls = await Loop.start_tls(
            cast(asyncio.WriteTransport, self._raw_transport),
            self._stream_protocol,
            Context,
            server_hostname=Server,
        )
        if Tls is None:
            raise OperationalError('the TLS handshake did not complete')
        # The writer and the stream protocol go on over the TLS transport, as
        # StreamWriter.start_tls moves them; the writer is kept, not replaced,
        # since a dropped writer closes the transport it held.
        setattr(Writer, '_transport', Tls)
        if Previous is not self._raw_transport:
            # The session with the listener is over, but closing it would
            # close the TCP connection under it: it is only marked closed.
            setattr(Previous, '_closed', True)
        Replace = getattr(self._stream_protocol, '_replace_transport', None)
        if Replace is not None:  # 3.12+
            Replace(Tls)
        else:
            ReplaceWriter = getattr(self._stream_protocol, '_replace_writer', None)
            if ReplaceWriter is not None:  # 3.11
                ReplaceWriter(Writer)
        SslObj = Tls.get_extra_info('ssl_object')
        try:
            self._check_server_dn(SslObj.getpeercert() if SslObj else None)
            if CheckHost:
                self._check_server_host(SslObj.getpeercert() if SslObj else None)
        except BaseException:
            Writer.close()
            raise

    async def _open_ws_transport(self) -> None:
        # The seerdb WebSocket byte pipe (#1988), presented as the asyncio
        # reader/writer pair the rest of the connection holds. wss does TLS
        # inside websockets; ws is for local testing. The WebSocket resource
        # path is '/' (the service is named in the TNS descriptor).
        from seerdb.client._ws import connect_ws_async, ssl_context_for

        Context = ssl_context_for(self.ssl) if self.protocol == 'wss' else None
        OpenTimeout = self.timeout / 1000 if self.timeout else None
        (Reader, Writer) = await connect_ws_async(
            self.protocol, self.host, self.port, '/', Context, OpenTimeout
        )
        # WsStreamReader / WsStreamWriter present the StreamReader / StreamWriter
        # surface the connection uses; they stand in for the asyncio pair.
        self._reader = cast(asyncio.StreamReader, Reader)
        self._writer = cast(asyncio.StreamWriter, Writer)

    async def _send_connect(self) -> None:
        # The CONNECT, then -- past 230 bytes -- the descriptor in a DATA packet
        # of its own: a server reads no more than that from the CONNECT (#1768).
        Connect, Descriptor = split_connect(
            encode_dictionary(self._make_dict(DictionaryType.login))
        )
        await self.send(TNS_CONNECT, Connect)
        if Descriptor is not None:
            await self.send(TNS_DATA, Descriptor)

    async def connect(self) -> bool:
        """Open the TCP (optionally TLS) connection and run the
        TNS / TTC / O5LOGON handshake."""
        # The timeout bounds the reads of connecting only, as the sync twin's
        # does (#1568).
        self._connecting = True
        try:
            await self._connect_and_login()
        finally:
            self._connecting = False
        if self._txn_priority_requested and not self._supports_txn_priority():
            # The login went without it; refuse rather than run at the default.
            await self.close()
            self._require_txn_priority()
        return True

    async def _connect_and_login(self) -> None:
        # One address, or each of a route's in turn (#1983): the next is tried
        # when the TCP connect fails or the listener refuses, as python-oracledb
        # does, and the whole list again RETRY_COUNT times. Anything else -- a
        # failed login, a protocol error -- is raised at once.
        route = self._route
        if route is None:
            await self._connect_once()
            return
        last: Exception = OperationalError('the connect descriptor names no address')
        for attempt in range(route.retry_count + 1):
            if attempt:
                await asyncio.sleep(route.retry_delay)
            for address in route.order():
                self._use_address(address)
                self._listener_refused = False
                try:
                    await self._connect_once()
                    return
                except OSError as e:
                    last = e
                except DatabaseError as e:
                    if not self._listener_refused:
                        raise
                    last = e
                await self.disconnect()  # what the attempt left open
        raise last

    def _use_address(self, address: Address) -> None:
        # Point the connection at one of its route's addresses: its host and
        # port, its connect data, and TLS when it is a TCPS address.
        (self.host, self.port) = (address.host, address.port)
        (self.service_name, self.sid) = (address.service_name, address.sid)
        if address.server_type is not None:
            self.server_type = address.server_type
        if address.instance_name:
            self._instance_name_requested = address.instance_name
        if address.pool_boundary:
            self.pool_boundary = address.pool_boundary
        if address.https_proxy:
            (self.https_proxy, self.https_proxy_port) = (
                address.https_proxy,
                address.https_proxy_port,
            )
        # ws / wss (#1988) do TLS at the WebSocket layer; they leave self.ssl as
        # given and carry the transport on self.protocol for _open_transport.
        self.protocol = address.protocol
        if address.protocol == 'tcps':
            self.ssl = self._ssl_given or True
        else:
            self.ssl = self._ssl_given

    async def _connect_once(self) -> None:
        self._redirects = 0
        await self._open_transport()
        try:
            result = await self.handle_login()
        except ConnectionError as Exc:
            # See the sync twin (#805).
            raise OperationalError(
                f'the server closed the connection during login ({Exc})'
            ) from Exc
        except OperationalError:
            # Stale negotiation cache (#438): invalidate and retry with a full
            # negotiation. Mirror of OracleConnect.connect.
            if self._used_nego_cache:
                await self._retry_without_negotiation_cache()
                return
            raise
        if result not in (0, None) and self._used_nego_cache:
            await self._retry_without_negotiation_cache()

    async def _retry_without_negotiation_cache(self) -> None:
        from seerdb.client.connection import _nego_cache_del

        _nego_cache_del(self._nego_cache_key())
        self._used_nego_cache = False
        self._skip_nego_cache = True
        await self.disconnect()
        self.seq = 1
        self._pending = b''
        self._in_break = False
        self.conn_state = CONN_STATE_DISCONNECTED
        self.field_version = self._field_version_requested
        self._dialect = None
        self._ano = None
        self.conn_key = None
        self._o3_phase = 0
        self._o3_sesskey: bytes | None = None
        self._o3_verifier: bytes | None = None
        self._o3_oall8 = False
        self._native11 = False
        self._native11_sending = False
        await self._open_transport()
        await self.handle_login()

    def _ssl_kwarg(self):
        """Resolve `self.ssl` into something `asyncio.open_connection`
        accepts (None / True / SSLContext)."""
        if not self.ssl:
            return None
        import ssl as _ssl

        if isinstance(self.ssl, _ssl.SSLContext):
            return self.ssl
        if isinstance(self.ssl, dict):
            Opts = dict(self.ssl)
            Opts.pop('server_hostname', None)  # not for asyncio kwarg
            Ctx = _ssl.create_default_context(cafile=Opts.pop('ca_certs', None))
            Ctx.minimum_version = _ssl.TLSVersion.TLSv1_2
            if 'check_hostname' in Opts:
                Ctx.check_hostname = bool(Opts.pop('check_hostname'))
            if 'verify_mode' in Opts:
                Ctx.verify_mode = Opts.pop('verify_mode')
            CertFile = Opts.pop('certfile', None)
            KeyFile = Opts.pop('keyfile', None)
            if CertFile:
                Ctx.load_cert_chain(CertFile, KeyFile)
            if Opts:
                raise ValueError(f'unknown ssl options: {sorted(Opts)}')
            return Ctx
        return True

    async def send(self, Type: int, Data: bytes | None) -> None:
        """Iterative split-and-send; mirrors `OracleConnect.send`."""
        if Type == TNS_DATA:
            self._native11_refuse()  # a pooled 11g session's calls (#2466)
        while Data is not None:
            if Type == TNS_DATA and self._ano is not None and self._ano.active:
                (Packet, Rest) = self._encode_ano_packet(Data)
            else:
                (Packet, Rest) = encode_packet(
                    Type, Data, self.sdu, self._large_packets
                )
            self._wr.write(Packet)
            Data = Rest
        await self._wr.drain()
        logger.debug('Send OK (async)')

    @property
    def _wr(self) -> asyncio.StreamWriter:
        if self._writer is None:
            raise InterfaceError('connection is not open')
        return self._writer

    @property
    def _rd(self) -> asyncio.StreamReader:
        if self._reader is None:
            raise InterfaceError('connection is not open')
        return self._reader

    async def recv(self, Acc: bytes, Data: bytes) -> tuple[int, bytes] | Literal[False]:
        """Same packet-reassembly state machine as `OracleConnect.recv`,
        but awaiting the StreamReader instead of `sock.recv`. Seeds from and
        preserves into self._pending so a coalesced break|reset|error is not
        dropped (#45)."""
        Acc = self._pending + Acc
        self._pending = b''
        while True:
            while len(Acc) >= 8:
                (Flag, Type, Body, Rest) = assemble_packet(
                    Acc, self.sdu, self._large_packets
                )
                if Flag is True:
                    # A full packet was assembled, so type/body/rest are set.
                    assert Type is not None and Body is not None and Rest is not None
                    self._packet_flags = Acc[5]
                    if Type == TNS_MARKER:
                        self._pending = Rest
                        return (TNS_MARKER, b'')
                    # Native network encryption (#437): each DATA packet's body is
                    # independently encrypted + MAC'd, so decrypt/verify per packet
                    # before reassembly concatenates the plaintext.
                    Ends = Type == TNS_DATA and ends_response(Acc)
                    if Type == TNS_DATA and ends_session(Acc):
                        self._session_shutdown = True
                    if Ends:
                        self._replies_marked = True
                    if Type == TNS_DATA and self._ano is not None and self._ano.active:
                        Body = self._ano.unwrap(Body)
                    if Rest == b'':
                        if (
                            Type == TNS_DATA
                            and self._replies_marked
                            and not Ends
                            and not Body.endswith(bytes([TTI_FOB]))
                        ):
                            # Not the reply's last packet, nor a flush-out-binds
                            # request: read on (#1845), as OracleConnect.recv does.
                            Acc = b''
                            Data = Data + Body
                            break
                        return (Type, Data + Body)
                    Acc = Rest
                    Data = Data + Body
                    continue
                if Body is not None:
                    if self._ano is not None and self._ano.active:
                        Body = self._ano.unwrap(Body)
                    Acc = Rest or b''
                    Data = Data + Body
                    continue
                break
            try:
                if self.timeout and self._connecting:
                    NetworkData = await asyncio.wait_for(
                        self._rd.read(self.sdu), self.timeout / 1000
                    )
                else:
                    NetworkData = await self._rd.read(self.sdu)
            except asyncio.IncompleteReadError:
                return False
            except (asyncio.TimeoutError, TimeoutError) as exc:
                from seerdb.common.exceptions import OperationalError

                raise OperationalError(
                    f'network read timed out after {self.timeout} ms '
                    f'(connection timeout)'
                ) from exc
            if not NetworkData:
                return False
            Acc = Acc + NetworkData

    async def _next_data_packet(
        self, Acc: bytes = b'', Data: bytes = b''
    ) -> tuple[int, bytes] | Literal[False]:
        """Async port of `OracleConnect._next_data_packet` (#45): receive the
        next DATA packet, answering a server break with a single reset and
        draining the rest (the server's terminal reset) silently."""
        set_decode_field_versions(self.field_version, self._server_field_version())
        while True:
            Received = await self.recv(Acc, Data)
            if Received is False:
                return False
            (Type, Packet) = Received
            if Type != TNS_MARKER:
                self._in_break = False
                return (Type, Packet)
            if not self._in_break:
                await self.send(TNS_MARKER, encode_marker_body(TNS_MARKER_TYPE_RESET))
                self._rederive_ano_after_reset()
                self._in_break = True

    # ----- login state machine -----

    async def handle_login(self) -> int | None:
        """Async port of `OracleConnect.handle_login`."""
        while True:
            Received = await self.recv(b'', b'')
            if Received is False:
                # See the sync twin: a dead socket used to leave connect() as a
                # live connection (#805).
                logger.debug('handle_login (async): peer closed')
                raise OperationalError(
                    'the server closed the connection during login (no reply to the last handshake packet)'
                )
            (Type, Packet) = Received
            if Type != TNS_MARKER:
                self._in_break = False
            match Type:
                case t if t == TNS_ACCEPT:
                    Accept = _parse_accept(Packet)
                    (Ver, Opts, Sdu) = (
                        Accept['version'],
                        Accept['options'],
                        Accept['sdu'],
                    )
                    # 319-era accept (#155): large SDU / 4-byte framing at
                    # version >= 315, end-of-response bit at >= 318.
                    self.sdu = Sdu
                    self._large_packets = Ver >= TNS_VERSION_MIN_LARGE_SDU
                    self._supports_eor = Accept['eor']
                    self._supports_oob = bool(  # OOB break (#144)
                        Opts & TNS_GSO_CAN_RECV_ATTENTION
                    )
                    # A pooled login to 11g speaks the native form (#2466).
                    self._native11_choose(Ver)
                    self.conn_state = CONN_STATE_CONNECTED
                    # Native network encryption (#437): negotiate ANO whenever the
                    # server advertises support (ACFL0 bit 0 set, bit 2 clear,
                    # ACFL1 bit 3 clear) — the CONNECT advertised ANO-capable, so a
                    # supporting server expects the negotiation before PRO. Mirror
                    # of OracleConnect.handle_login.
                    if Accept['ano']:
                        await self._negotiate_ano()
                    elif self.externalauth:
                        raise OperationalError(
                            'externalauth=True: the server offers no native authentication (ANO)'
                        )
                    # Negotiation cache (#438): skip the bare PRO probe on a
                    # reconnect to a target with a cached fast-auth field version.
                    if self.negotiation_cache and not self._skip_nego_cache:
                        from seerdb.client.connection import _nego_cache_get

                        Cached = _nego_cache_get(self._nego_cache_key())
                        if Cached is not None and Cached >= FIELD_VERSION_23_1_EXT_1:
                            self.field_version = Cached
                            self._used_nego_cache = True
                            return await self._fast_auth_login()
                    Data = encode_dictionary(self._make_dict(DictionaryType.pro))
                    await self.send(TNS_DATA, Data)
                    continue
                case t if t == TNS_DATA:
                    match Packet[0]:
                        case p if p == TTI_PRO:
                            self._negotiate_capabilities(Packet)
                            if self.field_version >= FIELD_VERSION_23_1_EXT_1:
                                # 23ai (#89): fv >= 23.1 EXT 1 needs the fast-auth bundle
                                # (the legacy OSESSKEY is rejected). See the sync
                                # OracleConnect._fast_auth_login.
                                return await self._fast_auth_login()
                            if self._native11:
                                # The native data-type request, no table (#2466).
                                Data = self._native11_dty()
                            elif isinstance(self._dialect, O8iDialect):
                                # 8i needs its own shorter DTY (§ _DTY_8I).
                                Data = _DTY_8I
                            else:
                                Data = encode_dictionary(self._dty_dict())
                            await self.send(TNS_DATA, Data)
                        case p if p == TTI_DTY:
                            if self._native11:
                                # The native OSESSKEY (#2466); its reply is read
                                # by _handle_rpa, as the converted one is.
                                await self.send(TNS_DATA, self._native11_osesskey())
                            elif isinstance(self._dialect, O8iDialect):
                                # Oracle 8i: O3LOGON via the OSESSKEY envelope.
                                self._o3_phase = 1
                                await self._send_8i_osesskey()
                            elif (
                                self.field_version < FIELD_VERSION_10_2 and self._oall8
                            ):
                                # Native OALL8 (#790): the OCI OSESSKEY.
                                await self.send(TNS_DATA, self._oall8_osesskey())
                            elif self.field_version < FIELD_VERSION_10_2:
                                # Pre-10g (9i): O3LOGON in the thin-coded
                                # OSESSKEY (#90, #2342). Async port of
                                # OracleConnect's branch.
                                from seerdb.common.tns import encode_o7_osesskey

                                self._o3_phase = 1
                                await self.send(
                                    TNS_DATA,
                                    encode_o7_osesskey(
                                        self._next_seq(),
                                        self.user.encode('utf-8'),
                                        self._o7_logon_mode(),
                                        self._o7_session_pairs(),
                                    ),
                                )
                            elif self.externalauth:
                                # Kerberos (#2378): the ANO exchange
                                # authenticated the user; one AUTH with
                                # no user and no proof, as token auth's.
                                self._token_auth = True
                                await self._send_external_auth()
                            elif self.access_token is not None:
                                # Token auth (#125): skip OSESSKEY, send the token
                                # AUTH; the reply is the auth result (no proof).
                                self._token_auth = True
                                await self._send_token_auth()
                            else:
                                Data = encode_dictionary(
                                    self._make_dict(DictionaryType.sess)
                                )
                                await self.send(TNS_DATA, Data)
                        case p if p == TTI_RPA:
                            if isinstance(self._dialect, O8iDialect):
                                # 8i O3LOGON: phase-1 RPA (AUTH_SESSKEY) -> send the
                                # proof; the phase-2 RPA means authenticated.
                                if self._o3_phase == 1:
                                    await self._send_8i_oauth_phase2(Packet)
                                    continue
                                if self._o3_wants_proxy():
                                    # A proxy login (#2818): the target's
                                    # session begins on the one just logged in.
                                    await self.send(
                                        TNS_DATA, self._o3_proxy_oauth(Packet, O8i=True)
                                    )
                                    continue
                                self.conn_state = CONN_STATE_AUTHENTICATED
                                self.server_version = decode_8i_server_version(Packet)
                                return 0
                            if getattr(self, '_o3_phase', 0) == 1:
                                if self._o3_oall8:
                                    await self.send(TNS_DATA, self._oall8_oauth(Packet))
                                else:
                                    await self._send_o3logon_phase2(Packet)
                                continue
                            if getattr(self, '_o3_phase', 0) and self._o3_wants_proxy():
                                # A proxy login (#126): the target's session
                                # begins on the one just logged in.
                                await self.send(TNS_DATA, self._o3_proxy_oauth(Packet))
                                continue
                            if self._o3_oall8 and self._o3_phase in (2, 3):
                                # Native OALL8 O3LOGON completion (#790): the
                                # AUTH_ success pairs, as 8i's; its
                                # AUTH_VERSION_NO in the 8i reply form (#798).
                                self.conn_state = CONN_STATE_AUTHENTICATED
                                self.server_version = decode_8i_server_version(Packet)
                                return 0
                            if getattr(self, '_o3_phase', 0) in (2, 3):
                                # 9i's OAUTH answered with its pairs (#2342);
                                # phase 3 is a proxy's target.
                                assert isinstance(self._dialect, Fv2Dialect)
                                self.conn_state = CONN_STATE_AUTHENTICATED
                                self.server_version = cast(
                                    int,
                                    await self._drive(self._dialect.server_version()),
                                )
                                self._thin92_begin()
                                return 0
                            return await self._handle_rpa(Packet[1:])
                        case p if p == TTI_WRN:
                            logger.debug('handle_login: recv WRN %s', Packet[1:])
                        case p if p == TTI_OER:
                            from seerdb.common.exceptions import (
                                DatabaseError,
                                from_ora_code,
                            )
                            from seerdb.common.tns import decode_packet

                            if getattr(self, '_o3_phase', 0) or self._native11:
                                # An 8i or 9i login, refused at either phase: its
                                # tier's status, not the 10g+ one (#2340).
                                (ErrCode, Message) = self._pre10_login_error(Packet)
                            else:
                                Result = cast(
                                    tuple,
                                    decode_packet(
                                        Packet, (None, None, []), self.field_version
                                    ),
                                )
                                ErrCode = Result[1]
                                Message = Result[5] if len(Result) > 5 else None
                            if ErrCode and ErrCode not in (0, ORA_NO_DATA_FOUND):
                                raise from_ora_code(ErrCode)(
                                    Message or f'ORA-{ErrCode:05d}', code=ErrCode
                                )
                            if getattr(self, '_o3_phase', 0) in (2, 3) and isinstance(
                                self._dialect, Fv2Dialect
                            ):
                                # 9i's answer; 8i's is an RPA (#2340).
                                if self._o3_wants_proxy():
                                    # No pairs, so no session to begin the
                                    # target's on.
                                    raise InterfaceError(
                                        'the 9i login reply carried no session '
                                        'for a proxy login'
                                    )
                                self.conn_state = CONN_STATE_AUTHENTICATED
                                self.server_version = cast(
                                    int,
                                    await self._drive(self._dialect.server_version()),
                                )
                                self._thin92_begin()
                                return 0
                            raise DatabaseError('authentication failed')
                        case _:
                            logger.debug('handle_login: unknown token %s', Packet[0])
                    continue
                case t if t == TNS_MARKER:
                    # Single reset per break episode, then drain (#45).
                    if not self._in_break:
                        await self.send(
                            TNS_MARKER, encode_marker_body(TNS_MARKER_TYPE_RESET)
                        )
                        self._rederive_ano_after_reset()
                        self._in_break = True
                    continue
                case t if t == TNS_REDIRECT:
                    from seerdb.common.tns import parse_redirect_address

                    (NewHost, NewPort) = parse_redirect_address(Packet)
                    if NewHost is None or NewPort is None:
                        raise OperationalError(
                            'the server sent a redirect this client could not parse'
                        )
                    self._redirects = getattr(self, '_redirects', 0) + 1
                    if self._redirects > _MAX_REDIRECTS:
                        raise OperationalError(
                            f'too many TNS redirects (> {_MAX_REDIRECTS})'
                        )
                    self.host, self.port = NewHost, NewPort
                    await self.disconnect()
                    await self._open_transport()
                    continue
                case t if t == TNS_REFUSE:
                    # Mirror OracleConnect: a refusal is terminal, so raise the
                    # listener's ORA error rather than return a half-open
                    # connection. See connection.py for the full note.
                    from seerdb.client.connection import _parse_refuse_code

                    Code = _parse_refuse_code(Packet)
                    self._listener_refused = True
                    await self.disconnect()
                    if Code:
                        from seerdb.common.exceptions import from_ora_code

                        raise from_ora_code(Code)(
                            f'ORA-{Code:05d}: connection refused by the listener',
                            code=Code,
                        )
                    raise OperationalError(
                        'connection refused by the listener during login'
                    )
                case t if t == TNS_RESEND:
                    if self._packet_flags & TNS_PACKET_FLAG_TLS_RENEGOTIATE:
                        await self._start_tls(self._ssl_kwarg())
                    self.conn_state = CONN_STATE_AUTH_NEGOTIATE
                    await self._send_connect()
                    continue
                case _:
                    logger.debug('handle_login (async): unexpected %s', Type)
                    raise OperationalError(
                        f'the server sent an unexpected packet type {Type} during login'
                    )

    async def _negotiate_ano(self) -> None:
        # Async port of OracleConnect._negotiate_ano (#437): run the plaintext ANO
        # negotiation after the accept, then activate the per-packet cipher + MAC.
        from seerdb.common import ano
        from seerdb.common.ano_session import AnoChannel

        Request = ano.encode_ano(
            [
                ano.supervisor_service(),
                ano.auth_service(kerberos=self.externalauth),
                ano.encryption_service(
                    [
                        'RC4_40',
                        'RC4_56',
                        'RC4_128',
                        'RC4_256',
                        'DES56C',
                        'AES128',
                        'AES192',
                        'AES256',
                    ]
                ),
                ano.data_integrity_service(
                    ['MD5', 'SHA1', 'SHA512', 'SHA256', 'SHA384']
                ),
            ]
        )
        await self.send(TNS_DATA, Request)
        Received = await self.recv(b'', b'')
        if Received is False:
            raise OperationalError('ANO negotiation: connection closed by server')
        (_Type, Payload) = Received
        Response = ano.decode_container(Payload)
        if self.externalauth:
            await self._kerberos_rounds(Response)
        ByType = {S['type']: S for S in Response['services']}
        EncId = ByType[ano.SERVICE_ENCRYPTION]['subpackets'][1][1]
        IntId = ByType[ano.SERVICE_DATA_INTEGRITY]['subpackets'][1][1]
        Integrity = ByType[ano.SERVICE_DATA_INTEGRITY]
        # A server that only *supports* ANO (encryption not required) selects the
        # null algorithm and carries no DH — negotiation done, session plaintext.
        if EncId == 0 or len(Integrity['subpackets']) < 8:
            logger.debug(
                'handle_login (async): ANO negotiated, no encryption selected (enc=%d)',
                EncId,
            )
            return
        (Gen, Prime, ServerPub, ServerIv) = ano.extract_dh_params(Integrity)
        Dh = ano.compute_dh(Gen, Prime, ServerPub)
        await self.send(TNS_DATA, ano.dh_public_key_round(Dh.public_key))
        self._ano = AnoChannel(EncId, IntId, Dh.session_key, ServerIv)
        logger.debug(
            'handle_login (async): ANO active (enc=%d integrity=%d)', EncId, IntId
        )

    async def _fast_auth_login(self) -> int | None:
        # Async port of OracleConnect._fast_auth_login (23ai fast-auth, #89):
        # send PRO + DTY + OSESSKEY bundled in one FAST_AUTH packet, then hand the
        # auth-challenge RPA out of the bundled reply to the phase-two path.
        Pro = encode_dictionary(self._make_dict(DictionaryType.pro))
        Dty = encode_dictionary(self._make_dict(DictionaryType.dty))
        if self.externalauth:
            # Kerberos (#2378): the userless AUTH where the OSESSKEY goes.
            from seerdb.common.tns import encode_dictionary_external_auth

            Sess = encode_dictionary_external_auth(
                self._make_dict(DictionaryType.description)
            )
            self._token_auth = True
        else:
            Sess = encode_dictionary(self._make_dict(DictionaryType.sess))
        await self.send(TNS_DATA, encode_fast_auth(Pro, Dty, Sess))
        Received = await self._next_data_packet()
        if Received is False:
            logger.debug('fast_auth (async): connection closed by peer')
            return 1
        (Type, Packet) = Received
        Off = find_fast_auth_rpa(Packet, self.externalauth) if Type == TNS_DATA else -1
        if Off < 0:
            from seerdb.common.exceptions import OperationalError

            logger.error('fast_auth (async): no auth challenge in bundled reply')
            raise OperationalError('fast-auth handshake failed')
        return await self._handle_rpa(Packet[Off + 1 :])

    def _negotiate_capabilities(self, Packet: bytes) -> None:
        # Parse the server's PRO response and lower the field version to the
        # server's if older — min(client, server). See OracleConnect for the
        # full rationale. Best-effort: keep the default on any parse error.
        import re

        from seerdb.common.tns_consts import FIELD_VERSION_9_2

        try:
            Pro = decode_token_pro(Packet)
            # The database's charsets, for a native 9i session's temporary LOBs (#2537).
            self._server_charset = Pro.get('charset_id')
            self._server_ncharset = Pro.get('ncharset_id')
            Caps = Pro['compile_caps']
            self._server_compile_caps = Caps
            self._server_runtime_caps = Pro.get('runtime_caps') or b''
            if len(Caps) > CCAP_FIELD_VERSION:
                self.field_version = min(self.field_version, Caps[CCAP_FIELD_VERSION])
            # Oracle 8i carries no caps in its PRO: pin the field version to 2 and
            # flag 8i so the OSESSKEY-envelope O3LOGON path runs (see the sync
            # OracleConnect._negotiate_capabilities).
            Banner = Pro.get('banner') or b''
            VerMatch = re.search(rb'(\d+)\.\d+\.\d+', Banner)
            is_8i = bool(VerMatch and VerMatch.group(1) == b'8')
            if is_8i:
                self.field_version = FIELD_VERSION_9_2
            logger.debug(
                'handle_login: PRO server_version=%s banner=%r field_version=%s',
                Pro['server_version'],
                Pro['banner'],
                self.field_version,
            )
            self._select_dialect(is_8i)
        except Exception:
            logger.debug('handle_login: could not parse PRO caps', exc_info=True)

    async def _drive(self, gen: object) -> object:
        # Async twin of OracleConnect._drive (#369): run a sans-io dialect
        # generator, awaiting the real send / receive. Send(data) -> a TNS_DATA
        # packet; RECV -> the next data packet; return value is the result.
        from seerdb.client.dialect import RECV, Send

        # call_timeout bounds a dialect's call, as the sync twin's does.
        Timer = None
        if self._call_timeout and not self._call_in_progress:
            self._timed_out = False
            self._call_in_progress = True
            Timer = asyncio.get_running_loop().call_later(
                self._call_timeout / 1000.0, self._on_call_timeout
            )
        # A thin OALL8 session to 9.2 drives the compact dialect for its LOB
        # calls, whose statuses 9.2 leads with the call status (#2768).
        from seerdb.common.tns import _O7_STATUS_LEADS

        Leads = _O7_STATUS_LEADS.set(self._thin92)
        to_send: object = None
        try:
            while True:
                # The dialect decodes its replies here, as the sync twin's does.
                with recording_session_keywords(
                    self._session_keywords, self._call_status
                ):
                    intent = gen.send(to_send)  # type: ignore[attr-defined]
                if intent is RECV:
                    to_send = await self._next_data_packet()
                    if self._session_shutdown:
                        # The server ended the session (a killed pooled 11g
                        # one answers so, #2466): no reply comes for the
                        # dialect to read.
                        await self.disconnect()
                        raise OperationalError(SESSION_SHUTDOWN_MESSAGE)
                elif isinstance(intent, Send):
                    # The dialect's own call: a pooled 11g session sends it (#2466).
                    self._native11_sending = True
                    try:
                        await self.send(TNS_DATA, intent.data)
                    finally:
                        self._native11_sending = False
                    to_send = None
                else:  # pragma: no cover - defensive
                    raise TypeError(f'unknown dialect intent: {intent!r}')
        except StopIteration as done:
            # A DML's ORA-01013 comes back as its status, not raised: the
            # answered break is the timeout all the same.
            if (
                Timer is not None
                and self._timed_out
                and _error_code(done.value) == ORA_USER_REQUESTED_CANCEL
            ):
                raise OperationalError(
                    f'call timeout of {self._call_timeout} ms exceeded (ORA-03136)'
                ) from None
            return done.value
        except Exception as exc:
            if Timer is None:
                raise
            if self._call_abandoned:
                await self.disconnect()
                raise OperationalError(
                    _abandoned_call_message(self._call_timeout)
                ) from exc
            if self._timed_out:
                raise OperationalError(
                    f'call timeout of {self._call_timeout} ms exceeded (ORA-03136)'
                ) from exc
            raise
        finally:
            _O7_STATUS_LEADS.reset(Leads)
            if Timer is not None:
                Timer.cancel()
                if self._break_deadline is not None:
                    self._break_deadline.cancel()
                    self._break_deadline = None
                self._call_in_progress = False
                self._break_in_progress = False
                self._timed_out = False
                self._call_abandoned = False

    async def _handle_rpa(self, Data: bytes) -> int | None:
        from seerdb.common.tns_consts import TTI_AUTH

        with recording_session_keywords(self._session_keywords, self._call_status):
            if self._native11:
                # The native login's replies, the same pairs at OCI's widths.
                Result = decode_token_rpa_oci(bytes([TTI_RPA]) + Data)
            else:
                Result = decode_token_rpa(Data, ())
        self._absorb_session_keywords()
        if Result[0] == TTI_SESS:
            # First RPA: auth challenge from the server.
            (_, SessKey, Salt, DerivedSalt, VgenCount, SderCount, VerifierType) = Result
            self.conn_state = CONN_STATE_AUTH_NEGOTIATE
            Auth = {
                'sess': bytes.fromhex(SessKey.decode('utf-8')) if SessKey else None,
                'salt': bytes.fromhex(Salt.decode('utf-8')) if Salt else None,
                'derived_salt': bytes.fromhex(DerivedSalt.decode('utf-8'))
                if DerivedSalt
                else None,
                # Server PBKDF2 iteration counts (256-bit scheme), so the key
                # derivation matches a server with non-default counts (#309).
                'vgen_count': VgenCount,
                'sder_count': SderCount,
                # Verifier type (AUTH_VFR_DATA flag) — picks the key schedule for
                # a pre-SHA-2 account on a modern server (#311).
                'verifier_type': VerifierType,
            }
            if self._native11:
                (Data2, ConnKey) = self._native11_auth(Auth)
            else:
                (Data2, ConnKey) = encode_dictionary_auth(
                    self._make_dict(DictionaryType.auth, auth=Auth)
                )
            self.conn_key = ConnKey
            await self.send(TNS_DATA, Data2)
            # Server's second RPA carries the auth result — re-enter the
            # login loop so it gets routed through the right state.
            return await self.handle_login()
        elif Result[0] == TTI_AUTH:
            # Second RPA: auth result.
            (_, Resp, Ver, SessId, SerialNum, DbUniqueName, Identity) = Result
            if self._token_auth:
                # Token auth (#125): no server proof / ConnKey; accept directly.
                self.server_version = Ver
                self.session_id = SessId
                self.serial_num = SerialNum
                self.db_unique_name = DbUniqueName
                self._absorb_identity(Identity)
                self.conn_state = CONN_STATE_AUTHENTICATED
                return 0
            assert self.conn_key is not None
            if validate(bytes.fromhex(Resp.decode('utf-8')), self.conn_key):
                self.server_version = Ver
                self.session_id = SessId
                self.serial_num = SerialNum
                self.db_unique_name = DbUniqueName
                self._absorb_identity(Identity)
                self.conn_state = CONN_STATE_AUTHENTICATED
                if (
                    self.negotiation_cache
                    and self.field_version >= FIELD_VERSION_23_1_EXT_1
                ):
                    from seerdb.client.connection import _nego_cache_put

                    _nego_cache_put(self._nego_cache_key(), self.field_version)
                return 0
            await self.disconnect()
            return 1
        return 1

    # ----- response handling -----

    async def _read_continuation(self, Short: Exception) -> bytes:
        # The next DATA packet of a reply that ran past the bytes read so far,
        # waited on for at most _CONTINUATION_SECONDS (#1845), as
        # OracleConnect._read_continuation.
        try:
            Received = await asyncio.wait_for(
                self._next_data_packet(b'', b''), _CONTINUATION_SECONDS
            )
        except (asyncio.TimeoutError, TimeoutError):
            raise Short from None
        if Received is False or Received[0] != TNS_DATA:
            raise Short
        return Received[1]

    async def _handle_response(self, Acc: tuple | None = None) -> object:
        if Acc is None:
            Acc = (None, None, [])
        for _ in range(MAX_FLUSH_OUT_BINDS + 1):
            Received = await self._next_data_packet(b'', b'')
            if Received is False:
                raise connection_closed('the call')
            (Type, Packet) = Received
            if Type != TNS_DATA:
                raise InternalError(f'unexpected response type: {Type!r}')
            # As OracleConnect._handle_response: a decode that runs past the
            # bytes read so far is retried on the reply's next packet (#1845).
            Rows = Acc[2] if len(Acc) > 2 and isinstance(Acc[2], list) else None
            Kept = len(Rows) if Rows is not None else 0
            while True:
                try:
                    with recording_session_keywords(
                        self._session_keywords, self._call_status
                    ):
                        Result = decode_packet(
                            Packet,
                            Acc,
                            self.field_version,
                            self._server_field_version(),
                        )
                    break
                except (Truncated, IndexError) as Short:
                    # IndexError too: a token decoder that indexes past the end
                    # rather than saying Truncated; the wait is bounded, so a
                    # real decode fault still surfaces.
                    if Rows is not None:
                        del Rows[Kept:]
                    Packet += await self._read_continuation(Short)
            self._absorb_session_keywords()
            if Result != FLUSH_OUT_BINDS:
                return Result
            # A flush-out-binds request, not a result: echo the token back and
            # read on for the response it is standing in front of (§6.9, #697).
            await self.send(TNS_DATA, encode_flush_echo())
        raise InterfaceError('server kept asking to flush out binds')

    # ----- execute / fetch (kept minimal for the first cut) -----

    async def execute(
        self,
        Query: str,
        Bind: list | None = None,
        Def: list | None = None,
        Batch: list | None = None,
        BatchErrors: bool = False,
        ArrayDmlRowCounts: bool = False,
        ReturnBinds=None,
        scrollable: bool = False,
        Prefetch: int | None = None,
        ParseOnly: bool = False,
    ) -> object:
        """Same shape as `OracleConnect.execute` but async.

        Cursor caching for DML works the same way as in the sync path —
        the cache is on `self`, keyed by SQL text."""
        if Bind is None:
            Bind = []
        if Def is None:
            Def = []
        if Batch is None:
            Batch = []
        Head = statement_head(Query)
        if self._thin92 and ReturnBinds and not Batch:
            # A thin OALL8 session to 9.2 runs RETURNING as a PL/SQL block, as
            # the compact form does (#801): 9.2's native RETURNING takes a too
            # small variable for an internal error (ORA-00600 [17172]), after
            # which the transaction is unusable (#2768).
            Wrapped, BlockBind = returning_block_request(Query, Bind)
            try:
                Raw = await self.execute(Wrapped, BlockBind)
            except DatabaseError as Exc:
                raise returning_block_error(Exc) from None
            return returning_block_result(Raw, len(Bind))
        # A pre-10g dialect (9i / fv2 or 8i) runs as sans-io generators driven by
        # the async _drive; the connection is a thin orchestrator (#369). Neither
        # tier carries an autocommit bit, so commit is explicit.
        if self._thin92:
            # 9.2 over thin OALL8 sets a changed client identifier as the
            # compact form does, by a call ahead of this one (#2768).
            Call = self._fv2_client_identifier_call()
            if Call is not None:
                await self.execute(*Call)
        if self._dialect is not None:
            from seerdb.client.connection import _check_fv2_bind_sizes

            Call = self._fv2_client_identifier_call()
            if Call is not None:
                await self.execute(*Call)
            # Whether the fetch keeps LOB objects or reads their content (#2259).
            self._dialect.keep_lobs = self.fetch_lobs
            if ParseOnly and dialect_parses(self._dialect):
                # Parsed in the dialect's own form (a pooled 11g session's).
                return await self._drive(self._dialect.parse(Query))
            if scrollable and is_query(Query) and dialect_scrolls(self._dialect):
                # Opened scrollable in the dialect's own form, its cursor kept
                # open for scroll_fetch (a pooled 11g session's, #2466).
                return await self._drive(
                    self._dialect.execute_scrollable(
                        Query, Bind, self.fetch if Prefetch is None else Prefetch
                    )
                )
            if ParseOnly:
                # No parse-without-execute shape exists on these tiers -- see
                # the sync twin.
                from seerdb.common.exceptions import NotSupportedError

                raise NotSupportedError(
                    'cursor.parse() is not supported on Oracle '
                    + _pre10_tier_name_for(self._dialect)
                )
            if CAP_WIDE_BINDS not in self._dialect.capabilities():
                _check_fv2_bind_sizes(
                    Bind, Batch, _pre10_tier_name_for(self._dialect), is_plsql(Query)
                )
            Native = bool(ReturnBinds) and native_returning(
                self._dialect, Bind, ReturnBinds
            )
            if Batch:
                refuse_pre10_batch(
                    self._dialect, Head, None if Native else ReturnBinds, BatchErrors
                )
            if is_query(Head):
                return await self._drain_cursor(
                    await self._drive(
                        self._dialect.execute_query(Query, Bind, self.fetch)
                    )
                )
            if Head.startswith('BEGIN') or Head.startswith('DECLARE'):
                # A block may invalidate the cached cursors, as DDL does (#720).
                await self._drive(self._dialect.flush_cursors(self._cursor_cache))
                Result = await self._drive(self._dialect.execute_block(Query, Bind))
            elif Native and native_returning(self._dialect, Bind, ReturnBinds):
                # The DML's RETURNING as itself, an array DML's too (a pooled 11g
                # session's, #2466).
                Result = await self._drive(
                    self._dialect.execute_returning(Query, Bind, Batch, ReturnBinds)
                )
            elif ReturnBinds:
                # Pre-10g DML ... RETURNING (#801) -- see the sync twin.
                Wrapped, BlockBind = returning_block_request(Query, Bind)
                try:
                    Raw = await self._drive(
                        self._dialect.execute_block(Wrapped, BlockBind)
                    )
                except DatabaseError as Exc:
                    raise returning_block_error(Exc) from None
                Result = returning_block_result(Raw, len(Bind))
            else:  # DML (INSERT/UPDATE/DELETE)
                Result = await self._drive(
                    self._dialect.execute_dml(
                        Query, Bind, Batch, BatchErrors, self._cursor_cache
                    )
                )
            if self.autocommit and pre10_dml_applied(Result, BatchErrors):
                await self.commit()
            return Result
        if is_query(Head):
            Type = 'select'
        elif Head.startswith('BEGIN') or Head.startswith('DECLARE'):
            # Anonymous PL/SQL block: dedicated 'block' exec option set, not the
            # DML 'change' path (else ORA-00600 [12259]). Mirrors the sync path.
            Type = 'block'
        else:
            Type = 'change'
        # Scrollable cursors only apply to queries (#181); never flag a non-SELECT.
        if Type != 'select':
            scrollable = False
            Prefetch = None
        CachedCursor = 0
        CacheKey = None
        # The cursor cache reuses a parsed handle and skips re-sending the
        # SQL/OAC — an 11g optimization that doesn't translate to 12c+, where a
        # cached re-execute fails (ORA-01009 / ORA-03115) because the server
        # expects the binds/OAC declared every execute. Disable on 12c+ (mirrors
        # the sync OracleConnect.execute guard).
        # DDL invalidates the server cursors this session holds, and so may a
        # PL/SQL block. A cached id re-executed afterwards made a pre-12c server
        # reuse the previous execution's value for a NULL LONG-class bind
        # (#720). Forget them all, closing them with the next call.
        if Type == 'block' or (Type == 'change' and not is_reusable_dml(Query)):
            self._cursors_to_close.extend(self._cursor_cache.values())
            self._cursor_cache.clear()
        if (
            Type == 'change'
            and not ParseOnly
            and is_reusable_dml(Query)
            and not Def
            and self.field_version < FIELD_VERSION_12_1
            # A statement with a LONG-class bind is never cached: DDL from
            # another session would leave the same stale buffer behind (#720).
            and not has_long_class_bind(
                Bind, Batch, max_string_size(self._server_runtime_caps)
            )
        ):
            CacheKey = (Query, exec_oac_signature(Bind, Batch))
            CachedCursor = self._cursor_cache.get(CacheKey, 0)
        SendQuery = '' if CachedCursor else Query
        QueryDict = {
            'type': Type,
            'auto': 1 if self.autocommit else 0,
            # Scrollable open prefetches only `Prefetch` rows so the cursor stays
            # mid-stream (#181), as in the sync path.
            'fetch': self.fetch if Prefetch is None else Prefetch,
            'server_version': self.server_version,
            'cursor': CachedCursor,
            'query': SendQuery,
            'bind': Bind,
            'batch': Batch,
            'def': Def,
            'batcherrors': BatchErrors,
            'arraydmlrowcounts': ArrayDmlRowCounts,
            'return_binds': ReturnBinds or None,
            # Server-side scrollable cursor open (#181): mark scrollable + open
            # at CURRENT (describe-only — rows come from scroll_fetch).
            'scrollable': scrollable,
            'scroll': (TNS_FETCH_ORIENTATION_CURRENT, 1) if scrollable else None,
            # `cursor.parse()` (#1018): parse the statement and stop there.
            'parse_only': ParseOnly,
        }
        Pre = (
            self._flush_cursor_closes_bytes()  # close drained cursors (#191)
            + self._flush_end_to_end_bytes()  # tracing piggyback (#183)
            + self._flush_end_user_sec_bytes()  # end-user security ctx (#460)
            + self._flush_app_context_bytes()  # application context (#1775)
            + self._flush_session_state_bytes()  # request boundary (#464)
            + self._flush_alter_session_bytes()  # transaction priority (#1776)
        )
        Data = encode_dictionary(self._make_dict(DictionaryType.exec, query=QueryDict))
        await self.send(TNS_DATA, Pre + Data)
        # Arm row-count extraction for this response only (#18).
        set_decode_dml_rowcounts(ArrayDmlRowCounts)
        # Arm RETURNING out-bind decoding for this response only (#120).
        set_decode_return_binds(ReturnBinds, return_bind_types(Bind, ReturnBinds))
        # call_timeout (#123): schedule a break if the call runs too long; the
        # read coroutine then receives the server's interrupt (ORA-01013), which
        # we remap to a call-timeout error.
        Timer = None
        if self._call_timeout:
            self._timed_out = False
            Timer = asyncio.get_running_loop().call_later(
                self._call_timeout / 1000.0, self._on_call_timeout
            )
        try:
            self._call_in_progress = True
            # Seed the decoder with the binds so the IOV decoder can tell a
            # REF CURSOR OUT bind from a scalar one.
            Result = await self._handle_response((None, None, [], Bind))
            self._call_in_progress = False
            # An answered call-timeout break, as the sync twin reports it (#1575).
            answered_timeout = (
                self._timed_out and _error_code(Result) == ORA_USER_REQUESTED_CANCEL
            )
        except Exception as exc:
            self._call_in_progress = False
            if CachedCursor and CacheKey is not None:
                self._cursor_cache.pop(CacheKey, None)
            if self._call_abandoned:
                await self.disconnect()
                raise OperationalError(
                    _abandoned_call_message(self._call_timeout)
                ) from exc
            if self._timed_out:
                raise OperationalError(
                    f'call timeout of {self._call_timeout} ms exceeded (ORA-03136)'
                ) from exc
            raise
        finally:
            if Timer is not None:
                Timer.cancel()
            if self._break_deadline is not None:
                self._break_deadline.cancel()
                self._break_deadline = None
            self._break_in_progress = False
            self._timed_out = False
            self._call_abandoned = False
        if answered_timeout:
            if CachedCursor and CacheKey is not None:
                self._cursor_cache.pop(CacheKey, None)
            raise OperationalError(
                f'call timeout of {self._call_timeout} ms exceeded (ORA-03136)'
            )
        # A cached cursor whose execute failed is gone on the server side: a
        # later re-execute of the same id answers ORA-01001 for the rest of the
        # connection, whatever the values (#709). Forget it, so the next execute
        # of this statement parses afresh. An Oracle error is an ordinary status
        # here, not an exception, so the except above never sees it. A batch
        # error (24381) leaves the cursor usable: the batch ran, some rows failed.
        if (
            CachedCursor
            and CacheKey is not None
            and isinstance(Result, tuple)
            and len(Result) >= 2
            and Result[1] not in (0, ORA_NO_DATA_FOUND, ORA_ARRAY_DML_ERRORS)
        ):
            self._cursor_cache.pop(CacheKey, None)
        Stored = False
        if (
            CacheKey is not None
            and Type == 'change'
            and not Def
            and isinstance(Result, tuple)
            and len(Result) >= 3
            and isinstance(Result[2], int)
            and Result[2] > 0
            # A batch error keeps the cursor: the batch ran, some rows failed.
            # Left out, a cached cursor stayed in the cache but was queued for
            # close below, and its next execute answered ORA-01001.
            and Result[1] in (0, ORA_NO_DATA_FOUND, ORA_ARRAY_DML_ERRORS)
        ):
            # Gate the write on CacheKey too so 12c+ (cache disabled) never
            # parks a stray {None: cursor_id} entry (#80); mirrors the sync fix.
            CursorId = Result[2]
            self._cursor_cache.pop(CacheKey, None)
            self._cursor_cache[CacheKey] = CursorId
            while len(self._cursor_cache) > self._cursor_cache_max:
                Oldest = next(iter(self._cursor_cache))
                self._cursor_cache.pop(Oldest, None)
            Stored = True
        if scrollable:
            # A scrollable open is describe-only: don't drain (rows come from
            # scroll_fetch) and don't queue the cursor for close — it must stay
            # open for the scroll re-executes (#181). The cursor frees it on
            # close / re-execute.
            return Result
        # A parse leaves a described cursor with no result set; draining it
        # fetches from a cursor the parse never positioned (ORA-01002, #1018).
        Drained = Result if ParseOnly else await self._drain_cursor(Result)
        # Queue the statement's own server cursor for close unless cached (#191).
        if (
            not Stored
            and isinstance(Drained, tuple)
            and len(Drained) >= 3
            and isinstance(Drained[2], int)
            and Drained[2] > 0
        ):
            self._cursors_to_close.append(Drained[2])
        return Drained

    async def _send_o3logon_phase2(self, Packet: bytes) -> None:
        # Async port of OracleConnect._send_o3logon_phase2 (#90, #2342): decrypt
        # the session key from the OSESSKEY reply's AUTH_SESSKEY with the account
        # DES verifier, DES-encrypt the zero-padded password, send the OAUTH.
        from binascii import hexlify

        from seerdb.common.crypto import des_verifier, o3logon
        from seerdb.common.tns import encode_o7_oauth, parse_8i_auth_sesskey

        SessKey = parse_8i_auth_sesskey(Packet, O8i=False)
        # Kept for a password change on this session, which wraps both
        # passwords under it (#2808).
        self._o3_sesskey = SessKey
        self._o3_verifier = des_verifier(
            self.user.encode('utf-8'), self.password.encode('utf-8')
        )
        UserB = self.user.encode('utf-8')
        PassB = self.password.encode('utf-8')
        Verifier = des_verifier(UserB, PassB)
        (AuthPass, _, _) = o3logon(SessKey, Verifier, PassB)
        PadCount = (8 - len(PassB) % 8) % 8
        PwdField = (hexlify(AuthPass).decode('ascii').upper() + str(PadCount)).encode(
            'ascii'
        )
        self._o3_phase = 2
        await self.send(
            TNS_DATA,
            encode_o7_oauth(
                self._next_seq(),
                UserB,
                self._o7_logon_mode() | 0x100,
                PwdField,
                self._o7_session_pairs()
                + (_O7_XA_NAMES if self.xa else [])
                + [(b'AUTH_ACL', b'8000')],
            ),
        )

    def _auth_info_pairs(self) -> list:
        # Async port of OracleConnect._auth_info_pairs (#244): informational
        # AUTH_ pairs the OSESSKEY / OAUTH calls carry (no I/O).
        import os
        import socket

        return [
            # The caller's program and machine, as a 9i and later login sends
            # them; 8.1.7 reports these, not phase two's (#2642).
            (b'AUTH_PROGRAM_NM', (self.program or self.app_name or 'seerdb').encode()),
            (b'AUTH_MACHINE', (self.machine or socket.gethostname()).encode()),
            (b'AUTH_PID', str(os.getpid()).encode('utf-8')),
        ]

    async def _send_8i_osesskey(self) -> None:
        # Async port of OracleConnect._send_8i_osesskey: O3LOGON phase one, the
        # OSESSKEY (0x76) call carrying the username + informational pairs.
        from seerdb.common.tns import encode_o3logon_osesskey_phase1

        await self.send(
            TNS_DATA,
            encode_o3logon_osesskey_phase1(
                self._next_seq(), self.user.encode('utf-8'), self._auth_info_pairs()
            ),
        )

    async def _send_8i_oauth_phase2(self, Packet: bytes) -> None:
        # Async port of OracleConnect._send_8i_oauth_phase2: recover AUTH_SESSKEY,
        # DES-encrypt the password (same crypto as 9i), send it as AUTH_PASSWORD
        # in the OAUTH (0x73) call.
        from binascii import hexlify

        from seerdb.common.crypto import des_verifier, o3logon
        from seerdb.common.tns import encode_o3logon_oauth_phase2, parse_8i_auth_sesskey

        SessKey = parse_8i_auth_sesskey(Packet)
        # Kept for a password change on this session, which wraps both
        # passwords under it (#2808).
        self._o3_sesskey = SessKey
        self._o3_verifier = des_verifier(
            self.user.encode('utf-8'), self.password.encode('utf-8')
        )
        UserB = self.user.encode('utf-8')
        PassB = self.password.encode('utf-8')
        Verifier = des_verifier(UserB, PassB)
        (AuthPass, _, _) = o3logon(SessKey, Verifier, PassB)
        PadCount = (8 - len(PassB) % 8) % 8
        PwdField = (hexlify(AuthPass).decode('ascii').upper() + str(PadCount)).encode(
            'ascii'
        )
        self._o3_phase = 2
        await self.send(
            TNS_DATA,
            encode_o3logon_oauth_phase2(
                self._next_seq(),
                UserB,
                PwdField,
                self._auth_info_pairs()
                + (_O7_XA_NAMES if self.xa else [])
                + [(b'AUTH_ACL', b'8000')],
            ),
        )

    async def _drain_cursor(self, Result: object) -> object:
        """Mirror of the sync drain loop: pulls follow-up FETCH packets
        when the server signals more rows pending."""
        if not isinstance(Result, tuple) or len(Result) < 6:
            return Result
        (CallStatus, OraCode, CursorId, RetFormat, Rows, *Tail) = Result
        AllRows = list(Rows or [])
        RowFormat = None
        if (
            isinstance(RetFormat, tuple)
            and len(RetFormat) > 1
            and isinstance(RetFormat[1], list)
        ):
            RowFormat = RetFormat[1]
        # Fetch whenever the server has not signalled end-of-fetch, whatever
        # the call status. call_status is NOT a "more rows" flag: it reads 2
        # while a transaction is open, for an ordinary row as much as a LOB one.
        # Requiring 1 here meant that with autocommit off -- which is what
        # SQLAlchemy and any explicit transaction ask for -- a SELECT of a LOB
        # column whose row was still uncommitted returned no rows at all: the
        # server defers those rows to a FETCH (call_status 2, no 1403, nothing
        # inline) and the client never asked for them (#712).
        if RowFormat and CursorId and OraCode != ORA_NO_DATA_FOUND:
            try:
                while True:
                    # Seed the last row so a BVC-reused column in the next
                    # continuation batch's first row copies the carried value
                    # rather than decoding as None (#326; sync parity).
                    set_decode_prev_row(AllRows[-1] if AllRows else None)
                    FetchResult = await self.fetch_more(
                        CursorId, self.fetch, RowFormat=RowFormat
                    )
                    if not isinstance(FetchResult, tuple) or len(FetchResult) < 6:
                        break
                    (CallStatus, OraCode, _, _, MoreRows, *_) = FetchResult
                    if MoreRows:
                        AllRows.extend(MoreRows)
                    # End of fetch, or a batch that brought nothing back --
                    # which also guarantees this loop terminates.
                    if OraCode == ORA_NO_DATA_FOUND or not MoreRows:
                        break
            finally:
                set_decode_prev_row(None)
        # Only a statement that FETCHES can be at the end of a fetch: in a
        # PL/SQL block ORA-01403 is a real error (#1039). See the sync twin.
        if OraCode == ORA_NO_DATA_FOUND and RowFormat:
            OraCode = 0
        return (CallStatus, OraCode, CursorId, RetFormat, AllRows) + tuple(Tail)

    async def fetch_more(
        self, CursorId: int, Rows: int | None = None, RowFormat: list | None = None
    ) -> object:
        if Rows is None:
            Rows = self.fetch
        Data = encode_dictionary(
            self._make_dict(DictionaryType.fetch, cursor=CursorId, fetch=Rows)
        )
        await self.send(TNS_DATA, Data)
        return await self._handle_response(Acc=(None, RowFormat, []))

    async def scroll_fetch(
        self,
        CursorId: int,
        Orientation: int,
        Position: int,
        RowFormat: list,
        Fetch: int | None = None,
        PrevRow: list | None = None,
    ) -> tuple:
        """Async twin of ``OracleConnect.scroll_fetch`` (#181): re-execute an
        open scrollable cursor with a fetch orientation + 1-based position,
        returning ``(rows, at_eof, server_rowcount)``."""
        if dialect_scrolls(self._dialect):
            # A pooled 11g session's own positioned fetch (#2466).
            return cast(
                tuple,
                await self._drive(
                    self._dialect.scroll_fetch(
                        CursorId,
                        Orientation,
                        Position,
                        RowFormat,
                        self.fetch if Fetch is None else Fetch,
                        PrevRow,
                    )
                ),
            )
        QueryDict = {
            'type': 'select',
            'auto': 0,
            'fetch': self._scroll_fetch_rows(
                Orientation, self.fetch if Fetch is None else Fetch
            ),
            'server_version': self.server_version,
            'cursor': CursorId,
            'query': '',
            'bind': [],
            'batch': [],
            'def': [],
            'batcherrors': None,
            'arraydmlrowcounts': None,
            'return_binds': None,
            'scrollable': True,
            'scroll': self._scroll_request(Orientation, Position),
        }
        Pre = (
            self._flush_cursor_closes_bytes()
            + self._flush_end_to_end_bytes()
            + self._flush_end_user_sec_bytes()
            + self._flush_app_context_bytes()
            + self._flush_session_state_bytes()
            + self._flush_alter_session_bytes()  # transaction priority (#1776)
        )
        Data = encode_dictionary(self._make_dict(DictionaryType.exec, query=QueryDict))
        await self.send(TNS_DATA, Pre + Data)
        set_decode_prev_row(PrevRow)  # reused-column fallback for row 1 (#181)
        Params: list[int] = []
        ParamsToken = _DECODE_RPA_PARAMS.set(Params)
        try:
            Result = await self._handle_response((None, RowFormat, []))
        finally:
            _DECODE_RPA_PARAMS.reset(ParamsToken)
            set_decode_prev_row(None)
        if not isinstance(Result, tuple) or len(Result) < 6:
            return ([], True, 0)
        (_, OraCode, _, RetFormat, Rows, *_) = Result
        AtEof = (OraCode == ORA_NO_DATA_FOUND) or not Rows
        ServerRowCount = self._scroll_row_count(
            Orientation,
            Position,
            list(Rows or []),
            RetFormat[0] if (isinstance(RetFormat, tuple) and RetFormat) else 0,
            Params,
        )
        return (list(Rows or []), AtEof, ServerRowCount)

    async def fetch_all_rows(self, CursorId: int, RowFormat: list) -> list:
        # Async drain of a server cursor -- a REF CURSOR, or a nested cursor a
        # row carried. Mirrors OracleConnect.fetch_all_rows.
        AllRows: list = []
        try:
            while True:
                # Seed the last row so a BVC-reused column in the next batch's
                # first row copies the carried value, not None (#326; sync parity).
                set_decode_prev_row(AllRows[-1] if AllRows else None)
                await self.send(TNS_DATA, self._fetch_by_execute_bytes(CursorId))
                Result = await self._handle_response(Acc=(None, RowFormat, []))
                if not isinstance(Result, tuple) or len(Result) < 6:
                    break
                (CallStatus, OraCode, _, _, MoreRows, *_) = Result
                if MoreRows:
                    AllRows.extend(MoreRows)
                if OraCode == ORA_NO_DATA_FOUND or not MoreRows:
                    break
        finally:
            set_decode_prev_row(None)
        # Its rows are all read: close the server cursor with the next call
        # (#2291). Left open, every REF CURSOR a session read held a cursor,
        # and the session ran out at open_cursors (ORA-01000).
        self._cursors_to_close.append(CursorId)
        return AllRows

    # ----- LOB read (async mirror of `OracleConnect.lob_read`) -----

    async def lob_read(
        self,
        Locator: bytes,
        DataType: int,
        prefixed: bool = False,
        offset: int = 1,
        amount: int | None = None,
        charset: int | None = None,
    ) -> str | bytes:
        """Async port of the sync `lob_read`. See its docstring for
        the wire format we walk through. `prefixed` opts into the
        ub2-length-prefixed locator form required for temp LOBs (#91);
        `offset` / `amount` select a slice (#964)."""
        if dialect_lob_objects(self._lob_dialect()):
            # 9i reads through its own LOBOPS form (#2259); see the sync twin.
            from seerdb.client.dialect import lob_object_charset
            from seerdb.common.types import decode_fv2_lob

            Content = await self._drive(
                self._lob_dialect().lob_read(Locator, offset, amount)
            )
            return decode_fv2_lob(
                DataType,
                cast(bytes, Content),
                lob_object_charset(self._lob_dialect(), charset),
            )
        from seerdb.common.tns_consts import TNS_TYPE_CLOB

        Extra: dict = {'source_offset': offset}
        if amount is not None:
            Extra['amount'] = amount
        Data = encode_dictionary(
            self._make_dict(
                DictionaryType.lobops,
                locator=Locator,
                locator_prefixed=prefixed,
                **Extra,
            )
        )
        await self.send(TNS_DATA, Data)
        Content = await self._read_lob_response(
            len(Locator) + 2 if prefixed else len(Locator)
        )
        if DataType == TNS_TYPE_CLOB:
            return Content.decode('utf-16-be', errors='replace')
        return Content

    async def gettype(self, name: str) -> 'DbObjectType':
        """Async port of `OracleConnect.gettype` (#116): look up a SQL object
        type by (optionally schema-qualified) name and return a DbObjectType."""
        from seerdb.client.connection import (
            _is_described,
            _normalise_type_part,
            _rowtype_name,
            _split_type_name,
        )

        RowType = _rowtype_name(name)
        Parts = [_normalise_type_part(P) for P in _split_type_name(name)]
        if RowType is not None:  # [SCHEMA.]TABLE%ROWTYPE (#1476)
            Typ = await self._describe_rowtype(*RowType)
        elif len(Parts) == 3:  # OWNER.PACKAGE.TYPE -- a PL/SQL package type
            Typ = await self._describe_plsql_type(*Parts)
        elif len(Parts) == 2:
            # SCHEMA.TYPE or PACKAGE.TYPE; the schema reading goes first so
            # every name that resolved before still resolves the same (#1030).
            Typ = await self._describe_object_type(Parts[0], Parts[1])
            if not _is_described(Typ):
                Typ = await self._describe_plsql_type(None, Parts[0], Parts[1])
        else:
            Typ = await self._describe_object_type(None, Parts[0])
        if not _is_described(Typ):
            from seerdb.common.exceptions import DatabaseError

            raise DatabaseError(f'object type {name!r} not found')
        return cast('DbObjectType', Typ)

    async def _type_attr_rows(self, owner: str, name: str) -> list:
        """Async port of `OracleConnect._type_attr_rows` (#1490)."""
        from seerdb.client.connection import (
            _ORA_INVALID_IDENTIFIER,
            _TYPE_ATTRS_SQL,
            _error_code,
        )
        from seerdb.common.exceptions import DatabaseError

        if getattr(self, '_type_attrs_char_used', True):
            try:
                Result = await self.execute(
                    _TYPE_ATTRS_SQL.format(', char_used'), Bind=[owner, name]
                )
            except DatabaseError as error:
                if getattr(error, 'code', None) != _ORA_INVALID_IDENTIFIER:
                    raise
                Result = None
            if Result is not None and _error_code(Result) != _ORA_INVALID_IDENTIFIER:
                return self._rows(Result)
            self._type_attrs_char_used = False
        return self._rows(
            await self.execute(_TYPE_ATTRS_SQL.format(''), Bind=[owner, name])
        )

    async def _describe_rowtype(
        self, schema: str | None, table: str
    ) -> 'DbObjectType | None':
        """Async port of `OracleConnect._describe_rowtype` (#1476): a table's
        `T%ROWTYPE` record type, its visible columns as the attributes."""
        from seerdb.client.connection import (
            _ROWTYPE_COLUMNS_SQL,
            _ROWTYPE_SUFFIX,
            _rowtype_attr,
        )
        from seerdb.common.dbobject import DbObjectType

        Owner = schema
        if Owner is None:
            Rows = self._rows(await self.execute(_CURRENT_SCHEMA_SQL))
            Owner = Rows[0][0] if Rows else None
        if not Owner or not table:
            return None
        Name = table + _ROWTYPE_SUFFIX
        Key = (Owner, Name)
        Cached = self._object_type_cache.get(Key)
        if Cached is not None:
            return Cached
        Rows = self._rows(await self.execute(_ROWTYPE_COLUMNS_SQL, Bind=[Owner, table]))
        if not Rows:
            return None
        Attrs = []
        for ColumnName, DataType, TypeOwner, Length, Precision, Scale in Rows:
            Attr = _rowtype_attr(ColumnName, DataType, Length, Precision, Scale)
            if TypeOwner:
                Attr['object_type'] = await self._describe_object_type(
                    TypeOwner, DataType
                )
            Attrs.append(Attr)
        Oid = await self._rowtype_oid(f'{Owner}.{Name}')
        Typ = DbObjectType(Owner, Name, Oid, 1, Attrs)
        self._object_type_cache[Key] = Typ
        return Typ

    async def _rowtype_oid(self, full_name: str) -> bytes:
        """Async port of `OracleConnect._rowtype_oid` (#1476)."""
        from seerdb.client.connection import _ROWTYPE_OID_SQL
        from seerdb.common.datatypes import DB_TYPE_BINARY_INTEGER, DB_TYPE_CURSOR
        from seerdb.common.exceptions import DatabaseError

        Cur = self.cursor()
        try:
            FullName = Cur.var(str)
            FullName.setvalue(0, full_name)
            Oid = Cur.var(bytes)
            await Cur.execute(
                _ROWTYPE_OID_SQL,
                {
                    'ret_val': Cur.var(DB_TYPE_BINARY_INTEGER),
                    'full_name': FullName,
                    'oid': Oid,
                    'version': Cur.var(DB_TYPE_BINARY_INTEGER),
                    'tds': Cur.var(bytes),
                    'attrs_rc': Cur.var(DB_TYPE_CURSOR),
                },
            )
            return bytes(Oid.getvalue() or b'')
        except DatabaseError:
            return b''
        finally:
            await Cur.close()

    async def _ltz_load(self) -> None:
        # The zones LTZ values are shifted between, read once (#2762).
        from seerdb.client._conn_logic import _LTZ_ZONES_SQL

        self._ltz_set_zones(self._rows(await self.execute(_LTZ_ZONES_SQL)))

    async def _describe_object_type(
        self, schema: str | None, name: str | None
    ) -> 'DbObjectType | None':
        """Async port of `OracleConnect._describe_object_type` (#115/#116):
        the type's 16-byte OID + version + ordered attribute layout, cached."""
        if not name:
            return None
        Owner = schema
        if Owner is None:
            Result = await self.execute(_CURRENT_SCHEMA_SQL)
            Rows = self._rows(Result)
            Owner = Rows[0][0] if Rows else None
        if not Owner:
            return None
        Key = (Owner, name)
        Cached = self._object_type_cache.get(Key)
        if Cached is not None:
            return Cached
        # Cycle guard for the nested-type recursion below, as in the sync
        # describe: a type that references itself would recurse forever.
        if Key in self._object_type_describing:
            return None
        self._object_type_describing.add(Key)
        try:
            Typ = await self._describe_object_type_uncached(Owner, name, Key)
        finally:
            self._object_type_describing.discard(Key)
        if Typ is not None:
            # Its images' text is in the database's charset.
            Typ.db_charset = getattr(self, '_server_charset', None)
        return Typ

    async def _describe_object_type_uncached(
        self, Owner: str, name: str, Key: tuple
    ) -> 'DbObjectType | None':
        from seerdb.common.dbobject import (
            DbObjectType,
        )

        OidRes = await self.execute(
            'SELECT type_oid, typecode FROM all_types '
            'WHERE owner = :1 AND type_name = :2',
            Bind=[Owner, name],
        )
        OidRows = self._rows(OidRes)
        Oid = bytes(OidRows[0][0]) if OidRows and OidRows[0][0] else b''
        TypeCode = OidRows[0][1] if OidRows else None
        Rows = await self._type_attr_rows(Owner, name)
        Attrs = []
        for Row in Rows:
            TypeName, TypeOwner = Row[1], Row[2]
            Attr: dict = _type_attr(Row)
            if TypeOwner:
                # A nested object / collection attribute (#1268): embed its own
                # layout so the image codec can recurse into it, as the sync
                # describe does.
                Attr['object_type'] = await self._describe_object_type(
                    TypeOwner, TypeName
                )
            Attrs.append(Attr)
        CollKW = await self._collection_describe(Owner, name, TypeCode)
        Typ = DbObjectType(Owner, name, Oid, 1, Attrs, **CollKW)
        self._object_type_cache[Key] = Typ
        return Typ

    async def _describe_plsql_type(
        self, schema: str | None, package: str, name: str
    ) -> 'DbObjectType | None':
        """Async port of `OracleConnect._describe_plsql_type` (#1030): a PL/SQL
        package-level type, read from the all_plsql_* dictionaries."""
        from seerdb.common.dbobject import (
            DbObjectType,
            national_charset,
            type_name_to_tns,
        )

        Owner = schema
        if Owner is None:
            Rows = self._rows(await self.execute(_CURRENT_SCHEMA_SQL))
            Owner = Rows[0][0] if Rows else None
        if not Owner or not package or not name:
            return None
        Key = (Owner, package, name)
        Cached = self._object_type_cache.get(Key)
        if Cached is not None:
            return Cached
        if Key in self._object_type_describing:
            return None  # cycle guard
        self._object_type_describing.add(Key)
        try:
            Rows = self._rows(
                await self.execute(
                    'SELECT type_oid, typecode FROM all_plsql_types '
                    'WHERE owner = :1 AND package_name = :2 AND type_name = :3',
                    Bind=[Owner, package, name],
                )
            )
            if not Rows:
                return None
            Oid = bytes(Rows[0][0]) if Rows[0][0] else b''
            Attrs: list = []
            Extra: dict = {}
            if Rows[0][1] == 'COLLECTION':
                Extra = await self._plsql_collection_describe(Owner, package, name)
            else:
                AttrRows = self._rows(
                    await self.execute(
                        'SELECT attr_name, attr_type_name, attr_type_owner, '
                        'attr_type_package, character_set_name FROM all_plsql_type_attrs '
                        'WHERE owner = :1 AND package_name = :2 AND type_name = :3 '
                        'ORDER BY attr_no',
                        Bind=[Owner, package, name],
                    )
                )
                for AttrName, TypeName, TypeOwner, TypePackage, CharsetName in AttrRows:
                    Attr: dict = {
                        'name': AttrName,
                        'type_name': TypeName,
                        'data_type': type_name_to_tns(TypeName),
                        'charset': national_charset(CharsetName),
                    }
                    if TypePackage:
                        Attr['object_type'] = await self._describe_plsql_type(
                            TypeOwner, TypePackage, TypeName
                        )
                    elif TypeOwner:
                        Attr['object_type'] = await self._describe_object_type(
                            TypeOwner, TypeName
                        )
                    Attrs.append(Attr)
            Typ = DbObjectType(
                Owner, name, Oid, 1, Attrs, package_name=package, **Extra
            )
            self._object_type_cache[Key] = Typ
            return Typ
        finally:
            self._object_type_describing.discard(Key)

    async def _plsql_collection_describe(
        self, owner: str, package: str, name: str
    ) -> dict:
        """Async port of `OracleConnect._plsql_collection_describe` (#1030)."""
        from seerdb.common.dbobject import (
            COLLECTION_NESTED_TABLE,
            COLLECTION_PLSQL_INDEX_TABLE,
            COLLECTION_VARRAY,
            national_charset,
            type_name_to_tns,
        )

        Rows = self._rows(
            await self.execute(
                'SELECT coll_type, elem_type_name, elem_type_owner, '
                'elem_type_package, upper_bound, character_set_name '
                'FROM all_plsql_coll_types '
                'WHERE owner = :1 AND package_name = :2 AND type_name = :3',
                Bind=[owner, package, name],
            )
        )
        if not Rows:
            return {'is_collection': True}
        (CollType, ElemName, ElemOwner, ElemPackage, Upper) = Rows[0][:5]
        Element: dict = {
            'name': 'element',
            'type_name': ElemName,
            'data_type': type_name_to_tns(ElemName),
            'charset': national_charset(Rows[0][5]),
        }
        if ElemPackage:
            Element['object_type'] = await self._describe_plsql_type(
                ElemOwner, ElemPackage, ElemName
            )
        elif ElemOwner:
            Element['object_type'] = await self._describe_object_type(
                ElemOwner, ElemName
            )
        return {
            'is_collection': True,
            'collection_type': {
                'PL/SQL INDEX TABLE': COLLECTION_PLSQL_INDEX_TABLE,
                'VARYING ARRAY': COLLECTION_VARRAY,
            }.get(CollType, COLLECTION_NESTED_TABLE),
            'element': Element,
            'max_elements': int(Upper) if Upper else 0,
        }

    async def _collection_describe(self, owner, name, typecode) -> dict:
        """Async port of `OracleConnect._collection_describe` (#117/#118)."""
        if typecode != 'COLLECTION':
            return {}
        from seerdb.common.dbobject import (
            COLLECTION_NESTED_TABLE,
            COLLECTION_VARRAY,
            national_charset,
            type_name_to_tns,
        )

        Res = await self.execute(
            'SELECT coll_type, elem_type_name, elem_type_owner, length, '
            'precision, scale, upper_bound, character_set_name '
            'FROM all_coll_types WHERE owner = :1 AND type_name = :2',
            Bind=[owner, name],
        )
        Rows = self._rows(Res)
        if not Rows:
            return {'is_collection': True}
        (CollType, ElemType, ElemOwner, _Len, _Prec, _Scale, Upper) = Rows[0][:7]
        Element: dict = {
            'name': 'element',
            'type_name': ElemType,
            'data_type': type_name_to_tns(ElemType),
            'charset': national_charset(Rows[0][7]),
        }
        if ElemOwner:
            # A collection of a UDT (#1254): embed the element type's layout so
            # the decoder can recurse per element, as the sync describe does.
            Element['object_type'] = await self._describe_object_type(
                ElemOwner, ElemType
            )
        return {
            'is_collection': True,
            'collection_type': (
                COLLECTION_VARRAY
                if CollType == 'VARYING ARRAY'
                else COLLECTION_NESTED_TABLE
            ),
            'element': Element,
            'max_elements': int(Upper) if Upper else 0,
        }

    async def _object_type_layout(self, schema: str | None, name: str | None) -> list:
        """The ordered attribute layout (#115 read path), via the type describe."""
        Typ = await self._describe_object_type(schema, name)
        return Typ.attrs if Typ is not None else []

    async def createlob(self, lob_type, data=None):
        """Async port of the sync ``createlob`` (#1066): a new temporary LOB of
        ``lob_type``, optionally holding ``data``. 12.1+, or thin from 10.2."""

        from seerdb.common.lob import LOB
        from seerdb.common.tns_consts import TNS_TYPE_BLOB

        (tns_type, csfrm) = self._createlob_form(lob_type)
        locator = await self.create_temp_lob(tns_type == TNS_TYPE_BLOB, csfrm=csfrm)
        lob = LOB(
            tns_type,
            prefixed_locator(locator),
            connection=self,
            temp=True,
            csfrm=csfrm,
        )
        if data is not None:
            await lob.awrite(data)
        return lob

    def _close_cursor_later(self, CursorId: int) -> None:
        # Close a cursor kept open past its statement (a scrollable one, #181)
        # with the next call: the #191 close-piggyback queue, or the dialect's
        # own on a native session (#2466).
        if dialect_scrolls(self._dialect):
            self._dialect.close_cursor(CursorId)
        else:
            self._cursors_to_close.append(CursorId)

    async def create_temp_lob(self, is_blob: bool = False, *, csfrm: int = 1) -> bytes:
        """Async port of the sync `create_temp_lob` (#91). Allocates a
        session-duration temporary LOB and returns its locator."""
        if dialect_temp_lobs(self._dialect):
            # A pooled 11g session makes its own (#2466).
            return cast(
                bytes, await self._drive(self._dialect.create_temp_lob(is_blob, csfrm))
            )

        await self.send(TNS_DATA, self._create_temp_request(is_blob, csfrm))
        Received = await self._next_data_packet(b'', b'')
        if Received is False:
            raise connection_closed('CREATE_TEMP')
        return self._created_temp_lob(Received[1])

    async def write_temp_lob(
        self, Locator: bytes, Data: str | bytes, is_blob: bool = False
    ) -> None:
        """Async port of the sync `write_temp_lob` (#91)."""
        if self._temp_lobs_by_lob_object():
            # Through the LOB object's write: a pooled 11g session's own form
            # (#2466), a thin OALL8 session's to 9.2 (#2803).
            await self.lob_write(prefixed_locator(Locator), Data, is_blob=is_blob)
            return
        from seerdb.common.tns_consts import TNS_LOB_OP_WRITE

        Payload = Data if is_blob else cast(str, Data).encode('utf-16-be')
        Dict = self._make_dict(
            DictionaryType.lobops,
            locator=Locator,
            data=Payload,
            # Its length in the LOB's units, which 10g needs (#2803).
            amount=len(Payload) if is_blob else len(Payload) // 2,
            operation=TNS_LOB_OP_WRITE,
        )
        await self.send(TNS_DATA, encode_dictionary(Dict))
        await self._confirm_lobops(Amount=self.field_version < FIELD_VERSION_12_1)

    async def _confirm_lobops(self, Amount: bool = False) -> None:
        """Async port of the sync `_confirm_lobops`: receive a content-free
        LOBOPS response (WRITE / temp / BFILE open-close) and raise on a
        non-zero OER."""
        Received = await self._next_data_packet(b'', b'')
        if Received is False:
            raise connection_closed('LOBOPS')
        self._raise_lobops_error(Received[1], Amount)

    async def lob_write(
        self,
        Locator: bytes,
        Data: str | bytes,
        is_blob: bool = False,
        offset: int = 1,
        charset: int | None = None,
    ) -> bytes | None:
        """Async port of the sync :meth:`lob_write` (#964)."""
        from typing import cast

        from seerdb.common.tns import decode_lobops_locator
        from seerdb.common.tns_consts import TNS_LOB_OP_WRITE

        if dialect_lob_objects(self._lob_dialect()):
            # In the charset the dialect reads the LOB's text in: UTF-16 on a
            # pooled 11g session (#2466), the 9i session's otherwise (#2383).
            from seerdb.client.dialect import lob_object_charset
            from seerdb.common.types import fv2_lob_payload

            (Bytes, Amount) = fv2_lob_payload(
                Data, is_blob, lob_object_charset(self._lob_dialect(), charset)
            )
            (_, Updated) = cast(
                tuple,
                await self._drive(
                    self._lob_dialect().lob_operation(
                        Locator, TNS_LOB_OP_WRITE, Amount, offset, Bytes
                    )
                ),
            )
            return cast('bytes | None', Updated)

        Payload = Data if is_blob else cast(str, Data).encode('utf-16-be')
        Dict = self._make_dict(
            DictionaryType.lobops,
            locator=Locator,
            data=Payload,
            # Its length in the LOB's units, which 10g needs (#2803).
            amount=len(Payload) if is_blob else len(Payload) // 2,
            operation=TNS_LOB_OP_WRITE,
            source_offset=offset,
            locator_prefixed=False,
        )
        await self.send(TNS_DATA, encode_dictionary(Dict))
        Received = await self._next_data_packet(b'', b'')
        if Received is False:
            raise connection_closed('LOBOPS')
        # Below 12.1 the reply echoes the amount the WRITE sent (#2803).
        self._raise_lobops_error(
            Received[1], Amount=self.field_version < FIELD_VERSION_12_1
        )
        return decode_lobops_locator(Received[1])

    async def lob_operation(
        self, Locator: bytes, Operation: int, Amount: int = 0
    ) -> tuple[int | None, bytes | None]:
        """Async port of the sync :meth:`lob_operation` (#964): one
        value-returning TTI_LOBOPS operation, returning its ``ub4``."""
        if dialect_lob_objects(self._lob_dialect()):
            # 9i's own LOBOPS form (#2259).
            return cast(
                'tuple[int | None, bytes | None]',
                await self._drive(
                    self._lob_dialect().lob_operation(Locator, Operation, Amount)
                ),
            )
        if self.field_version < FIELD_VERSION_10_2:
            # This is the 10g+ LOBOPS form, which 8i and 9i do not take; a BFILE
            # fetched there is a LOB now, so fileexists() reaches here (#1103).
            from seerdb.common.exceptions import NotSupportedError

            raise NotSupportedError('this LOB operation needs Oracle 10g or later')
        from seerdb.common.tns import decode_lobops_locator, decode_lobops_value

        Data = encode_dictionary(
            self._make_dict(
                DictionaryType.lobops,
                locator=Locator,
                operation=Operation,
                amount=Amount,
            )
        )
        await self.send(TNS_DATA, Data)
        Received = await self._next_data_packet(b'', b'')
        if Received is False:
            raise connection_closed('LOBOPS')
        self._raise_lobops_error(Received[1])
        return (
            decode_lobops_value(Received[1]),
            decode_lobops_locator(Received[1]),
        )

    async def bfile_read_native(self, Locator: bytes) -> bytes:
        """Async port of the sync `bfile_read_native` (#46): FILE_OPEN ->
        READ -> FILE_CLOSE over TTI_LOBOPS, using the open-flagged locator the
        server returns from FILE_OPEN."""
        if self._lob_dialect() is not None:
            # 8i and 9i read a BFILE through their own LOBOPS forms; the fetch
            # leaves it a locator for this read (#1103).
            return cast(
                bytes, await self._drive(self._lob_dialect().bfile_read(Locator))
            )
        from seerdb.common.tns_consts import (
            TNS_LOB_OP_FILE_CLOSE,
            TNS_LOB_OP_FILE_OPEN,
        )

        # See the sync bfile_read_native: strip LOB.raw's leading ub2
        # inner-length so the encoder's prefix isn't doubled.
        if is_prefixed_locator(Locator):
            Locator = Locator[2:]
        await self.send(
            TNS_DATA,
            encode_dictionary(
                self._make_dict(
                    DictionaryType.lobops,
                    locator=Locator,
                    operation=TNS_LOB_OP_FILE_OPEN,
                )
            ),
        )
        Received = await self._next_data_packet(b'', b'')
        if Received is False:
            raise connection_closed('BFILE FILE_OPEN')
        (_, Packet) = Received
        self._raise_lobops_error(Packet)
        Opened = decode_lobops_locator(Packet)
        if Opened is None:
            raise InternalError(
                f'unexpected FILE_OPEN response: {Packet[:8].hex() if Packet else None!r}'
            )
        try:
            await self.send(
                TNS_DATA,
                encode_dictionary(
                    self._make_dict(
                        DictionaryType.lobops, locator=Opened, locator_prefixed=True
                    )
                ),
            )
            Content = await self._read_lob_response(len(Opened) + 2)
        finally:
            await self.send(
                TNS_DATA,
                encode_dictionary(
                    self._make_dict(
                        DictionaryType.lobops,
                        locator=Opened,
                        operation=TNS_LOB_OP_FILE_CLOSE,
                    )
                ),
            )
            await self._confirm_lobops()
        return Content

    async def bfile_read(self, directory_name: str, file_name: str) -> bytes:
        """Read a BFILE by directory object + filename. Resolves the locator
        with a `SELECT BFILENAME` and reads it natively (#46); the cursor's LOB
        auto-resolve runs `bfile_read_native` under the hood."""
        Cur = self.cursor()
        await Cur.execute(
            'SELECT BFILENAME(:d, :f) FROM DUAL', {'d': directory_name, 'f': file_name}
        )
        Row = await Cur.fetchone()
        return Row[0]

    async def _read_lob_response(self, LocatorLen: int) -> bytes:
        """Async port of the sync `_read_lob_response`: the reply walked over
        the bytes received so far and carried on packet by packet (#1845)."""
        from seerdb.common.tns import lob_read_reply_step

        Out = bytearray()
        Data = b''
        Pos = 0
        Chunked = False
        while True:
            Received = await self._next_data_packet(b'', b'')
            if Received is False:
                raise connection_closed('LOBOPS response')
            (Type, Packet) = Received
            if Type != TNS_DATA:
                raise InternalError(f'unexpected LOBOPS response type: {Type!r}')
            Data = Data[Pos:] + Packet
            (Pos, Chunked, Done) = lob_read_reply_step(
                Data,
                0,
                Out,
                Chunked,
                self.field_version >= FIELD_VERSION_12_1,
                LocatorLen,
            )
            if Done:
                return bytes(Out)

    async def _raise_txn_reply_error(self) -> None:
        # Raise the error a commit's or rollback's reply carries (#1786). 9i
        # answers with its short status, whose code the 10g+ decoder reads
        # from the wrong field, so it goes through the 9i dialect's check.
        if self.field_version < FIELD_VERSION_10_2:
            from seerdb.client.dialect import fv2_raise_for_error

            Reply = await self._next_data_packet()
            if Reply is not False:
                fv2_raise_for_error(Reply[1], end_of_fetch_ok=False)
            return
        self._raise_reply_error(await self._handle_response())

    async def commit(self) -> None:
        if self._dialect is not None and CAP_OWN_TXN in self._dialect.capabilities():
            await self._drive(self._dialect.txn_control('COMMIT'))  # 8i: OALL8 stmt
            self._sessionless_txn_active = False
            return
        from seerdb.common.tns_consts import TTI_COMMIT

        Pre = (
            self._flush_app_context_bytes()  # application context (#1775)
            + self._flush_alter_session_bytes()  # transaction priority (#1776)
        )
        Data = encode_dictionary(self._make_dict(DictionaryType.tran, req=TTI_COMMIT))
        await self.send(TNS_DATA, Pre + Data)
        try:
            # A refused commit (a deferred constraint, ORA-02091) is rolled
            # back by the server, and says so only in this reply (#1786).
            await self._raise_txn_reply_error()
        finally:
            # An ordinary commit ends an active sessionless transaction (#133).
            self._sessionless_txn_active = False

    async def rollback(self) -> None:
        if self._dialect is not None and CAP_OWN_TXN in self._dialect.capabilities():
            await self._drive(self._dialect.txn_control('ROLLBACK'))
            self._sessionless_txn_active = False
            return
        from seerdb.common.tns_consts import TTI_ROLLBACK

        Pre = (
            self._flush_app_context_bytes()  # application context (#1775)
            + self._flush_alter_session_bytes()  # transaction priority (#1776)
        )
        Data = encode_dictionary(self._make_dict(DictionaryType.tran, req=TTI_ROLLBACK))
        await self.send(TNS_DATA, Pre + Data)
        try:
            await self._raise_txn_reply_error()
        finally:
            self._sessionless_txn_active = False

    async def ping(self) -> None:
        if dialect_pings(self._dialect):
            # A pooled 11g session's own ping (#2466).
            await self._drive(self._dialect.ping())
            return
        if self._server_below_10_2():
            # 9i lacks TTI_PING (func 147); use a trivial round trip (#168).
            await self.execute("SELECT 'X' FROM dual")
            return
        from seerdb.common.tns_consts import TTI_PING

        Pre = (
            self._flush_app_context_bytes()  # application context (#1775)
            + self._flush_alter_session_bytes()  # transaction priority (#1776)
        )
        Data = encode_dictionary(self._make_dict(DictionaryType.tran, req=TTI_PING))
        await self.send(TNS_DATA, Pre + Data)
        self._raise_reply_error(await self._handle_response())

    async def changepassword(self, old_password: str, new_password: str) -> None:
        """Change the connected user's password (#21). Async mirror of
        `OracleConnect.changepassword` — same single TTI_AUTH password-change
        call reusing the login session key, same error behaviour."""
        from seerdb.common.exceptions import from_ora_code

        if self._native11:
            # The server refuses a password change on a DRCP session (#2466).
            if self.server_type != 'pooled':
                # A dedicated session in the native form (#2463), as OCI 11.2's
                # OCIPasswordChange on an open session changes it.
                from seerdb.client.dialect import Oci11Dialect
                from seerdb.common.tns import encode_chgpwd_oci11

                if self.conn_key is None or not isinstance(self._dialect, Oci11Dialect):
                    raise InterfaceError(
                        'changepassword requires an authenticated connection'
                    )

                await self._drive(
                    self._dialect.change_password(
                        encode_chgpwd_oci11(
                            self._next_seq(),
                            self.user.encode('utf-8'),
                            self.conn_key,
                            old_password,
                            new_password,
                            self._o7_session_pairs(),
                        )
                    )
                )
                self.password = new_password
                return
            raise NotSupportedError(
                'changepassword is not supported on a pooled Oracle 11g '
                'connection: the server refuses a password change on a DRCP '
                'session (ORA-56609)'
            )
        if self._server_below_10_2():
            # 8i and 9i change a password in the O3LOGON exchange's form, under
            # the login's session key (#2808), as OracleConnect.changepassword.
            if self.conn_state != CONN_STATE_AUTHENTICATED:
                raise InterfaceError(
                    'changepassword requires an authenticated connection'
                )
            await self._drive(self._pre10_change_password(old_password, new_password))
            self.password = new_password
            return
        if self.conn_state != CONN_STATE_AUTHENTICATED or self.conn_key is None:
            raise InterfaceError('changepassword requires an authenticated connection')
        Auth = {
            'conn_key': self.conn_key,
            'old_password': old_password,
            'new_password': new_password,
        }
        Data = encode_dictionary(self._make_dict(DictionaryType.chgpwd, auth=Auth))
        await self.send(TNS_DATA, Data)
        Result = cast(tuple, await self._handle_response())
        ErrCode = Result[1] if isinstance(Result, tuple) and len(Result) > 1 else 0
        if ErrCode and ErrCode not in (0, ORA_NO_DATA_FOUND):
            Message = Result[5] if len(Result) > 5 else None
            raise from_ora_code(ErrCode)(Message or f'ORA-{ErrCode:05d}', code=ErrCode)
        self.password = new_password

    # ----- teardown -----

    def _arm_break_deadline(self) -> None:
        # Async port of `OracleConnect._arm_break_deadline` (#1570).
        self._break_deadline = asyncio.get_running_loop().call_later(
            self._call_timeout / 1000.0, self._abandon_call
        )

    def _abandon_call(self) -> None:
        # Async port of `OracleConnect._abandon_call` (#1570): abort the
        # transport, so the read awaiting the reply fails.
        if not self._call_in_progress or self._writer is None:
            return
        self._call_abandoned = True
        self._writer.transport.abort()

    def _send_break(self) -> None:
        # In-band INTERRUPT marker break (#144), the async port of OracleConnect.
        # Written straight to the StreamWriter's underlying socket so it flushes
        # immediately regardless of the event loop being parked in the call's
        # read; asyncio wraps it in a TransportSocket that forbids send(), so we
        # reach the real socket via its private _sock. Supersedes the OOB-only
        # break from #123 (see OracleConnect._send_break).
        if self._break_in_progress or self._writer is None:
            return
        self._break_in_progress = True
        Sock = self._writer.get_extra_info('socket')
        Raw = getattr(Sock, '_sock', None) if Sock is not None else None
        Target = Raw if Raw is not None and hasattr(Raw, 'send') else Sock
        if Target is not None and hasattr(Target, 'send'):
            try:
                if self._supports_oob:
                    Target.send(b'!', socket.MSG_OOB)
                else:
                    (Packet, _) = encode_packet(
                        TNS_MARKER,
                        encode_marker_body(TNS_MARKER_TYPE_INTERRUPT),
                        self.sdu,
                        self._large_packets,
                    )
                    Target.send(Packet)
            except OSError:
                # Best-effort interrupt (see sync OracleConnect): a dead socket
                # means the call being broken is already gone.
                pass

    # --- Two-phase commit / XA (#131), async port of OracleConnect ---

    async def _tpc_state(self, Operation: int, State: int, Branch) -> int | None:
        # The state a prepare, commit or rollback left the branch in.
        if dialect_tpc(self._dialect):
            return cast(
                'int | None',
                await self._drive(
                    self._dialect.tpc_change_state(
                        Operation, State, Branch, self._transaction_context
                    )
                ),
            )
        Data = encode_tpc_change_state(
            self._next_seq(),
            self._tpc_field_version(),
            Operation,
            State,
            Branch,
            0,
            self._transaction_context,
        )
        return _decode_tpc_state(await self._tpc_request(Data))

    async def _tpc_request(self, Data: bytes) -> bytes:
        await self.send(TNS_DATA, Data)
        Received = await self._next_data_packet(b'', b'')
        if Received is False:
            raise OperationalError('connection closed during TPC operation')
        (_, Packet) = Received
        return _check_tpc_reply(Packet)

    async def tpc_begin(
        self, xid: Xid, flags: int = TPC_BEGIN_NEW, timeout: int = 0
    ) -> None:
        if self._server_below_10_2() and not self.xa:
            # 8.1.7 and 9.2 begin a distributed transaction only on a session
            # that logged on with the XA names, ORA-02048 otherwise (#2691,
            # #2807).
            from seerdb.common.exceptions import NotSupportedError

            raise NotSupportedError(
                'two-phase commit on Oracle 8i and 9i needs a connection opened '
                'with xa=True'
            )
        if dialect_tpc(self._dialect):
            self._transaction_context = cast(
                'bytes | None',
                await self._drive(
                    self._dialect.tpc_switch(
                        TNS_TPC_TXN_START, xid, flags, timeout, None
                    )
                ),
            )
            return
        Data = encode_tpc_switch(
            self._next_seq(),
            self._tpc_field_version(),
            TNS_TPC_TXN_START,
            xid,
            flags,
            timeout,
            None,
        )
        self._transaction_context = _decode_tpc_context(await self._tpc_request(Data))

    async def tpc_end(self, xid: Xid, flags: int = TPC_END_NORMAL) -> None:
        if dialect_tpc(self._dialect):
            await self._drive(
                self._dialect.tpc_switch(
                    TNS_TPC_TXN_DETACH, xid, flags, 0, self._transaction_context
                )
            )
            self._transaction_context = None
            return
        Data = encode_tpc_switch(
            self._next_seq(),
            self._tpc_field_version(),
            TNS_TPC_TXN_DETACH,
            xid,
            flags,
            0,
            self._transaction_context,
        )
        await self._tpc_request(Data)
        self._transaction_context = None

    async def tpc_prepare(self, xid: Xid) -> bool:
        State = await self._tpc_state(TNS_TPC_TXN_PREPARE, 0, xid)
        if State == TNS_TPC_TXN_STATE_REQUIRES_COMMIT:
            return True
        if State == TNS_TPC_TXN_STATE_READ_ONLY:
            return False
        raise DatabaseError(f'unknown TPC transaction state {State}')

    async def tpc_commit(self, xid: Xid, one_phase: bool = False) -> None:
        State = (
            TNS_TPC_TXN_STATE_READ_ONLY if one_phase else TNS_TPC_TXN_STATE_COMMITTED
        )
        Result = await self._tpc_state(TNS_TPC_TXN_COMMIT, State, xid)
        self._transaction_context = None
        Ok = (
            Result in (TNS_TPC_TXN_STATE_READ_ONLY, TNS_TPC_TXN_STATE_COMMITTED)
            if one_phase
            else Result == TNS_TPC_TXN_STATE_FORGOTTEN
        )
        if not Ok:
            raise DatabaseError(f'unexpected TPC commit state {Result}')

    async def tpc_rollback(self, xid: Xid) -> None:
        Result = await self._tpc_state(
            TNS_TPC_TXN_ABORT, TNS_TPC_TXN_STATE_ABORTED, xid
        )
        self._transaction_context = None
        if Result != TNS_TPC_TXN_STATE_ABORTED:
            raise DatabaseError(f'unexpected TPC rollback state {Result}')

    def subscribe(self, *args: object, **kwargs: object) -> None:
        """Not on an asyncio connection: python-oracledb's has no
        subscriptions either. A sync connection subscribes (#2460)."""
        from seerdb.client.connection import _reject_cqn

        _reject_cqn()

    def unsubscribe(self, *args: object, **kwargs: object) -> None:
        """Not on an asyncio connection, as subscribe() is not (#2460)."""
        from seerdb.client.connection import _reject_cqn

        _reject_cqn()

    async def tpc_recover(self) -> list[Xid]:
        """Async port of `OracleConnect.tpc_recover` (#2457)."""
        Cursor = self.cursor()
        try:
            await Cursor.execute(_TPC_RECOVER_SQL)
            return [Xid(*Row) for Row in await Cursor.fetchall()]
        finally:
            await Cursor.close()

    # --- Direct path load (#2462), async port ---

    async def _direct_path_call(self, Data: bytes) -> bytes:
        await self.send(TNS_DATA, Data)
        Received = await self._next_data_packet(b'', b'')
        if Received is False:
            raise OperationalError('connection closed during a direct path load')
        return Received[1]

    async def direct_path_load(
        self,
        schema_name: str,
        table_name: str,
        column_names: list[str],
        data,
        *,
        batch_size: int = 2**32 - 1,
    ) -> None:
        """Async port of `OracleConnect.direct_path_load` (#2462)."""
        from seerdb.common.tns import (
            DIRECT_PATH_OP_ABORT,
            DIRECT_PATH_OP_FINISH,
            encode_direct_path_load_stream,
            encode_direct_path_op,
            encode_direct_path_pieces,
            encode_direct_path_prepare,
            encode_direct_path_rows,
        )

        self._direct_path_check()
        Batches = self._direct_path_batches(data, batch_size)
        (Columns, Cursor) = self._direct_path_reply(
            await self._direct_path_call(
                encode_direct_path_prepare(
                    self._next_seq(),
                    self.field_version,
                    schema_name,
                    table_name,
                    list(column_names),
                )
            ),
            Prepare=True,
        )
        try:
            for Rows in Batches:
                (Cells, Fast) = encode_direct_path_rows(
                    Rows, Columns, self._server_charset
                )
                (Pieces, Length) = encode_direct_path_pieces(Cells, Fast)
                self._direct_path_reply(
                    await self._direct_path_call(
                        encode_direct_path_load_stream(
                            self._next_seq(), self.field_version, Cursor, Pieces, Length
                        )
                    )
                )
        except BaseException:
            try:
                self._direct_path_reply(
                    await self._direct_path_call(
                        encode_direct_path_op(
                            self._next_seq(),
                            self.field_version,
                            Cursor,
                            DIRECT_PATH_OP_ABORT,
                        )
                    )
                )
            except (DatabaseError, OSError):
                pass  # the load's own failure is the one to report
            raise
        self._direct_path_reply(
            await self._direct_path_call(
                encode_direct_path_op(
                    self._next_seq(), self.field_version, Cursor, DIRECT_PATH_OP_FINISH
                )
            )
        )

    # --- Sessionless transactions (#133, 23ai), async port ---

    async def _sessionless_switch(
        self, operation: int, transaction_id, flags: int, timeout: int
    ):
        xid = None
        if transaction_id is not None:
            xid = Xid(TNS_TPC_SESSIONLESS_FORMAT_ID, transaction_id, b'')
        Data = encode_tpc_switch(
            self._next_seq(), self.field_version, operation, xid, flags, timeout, None
        )
        await self._tpc_request(Data)

    async def begin_sessionless_transaction(
        self, transaction_id=None, timeout: int = 60
    ) -> bytes:
        """Start a sessionless transaction. `transaction_id` (str/bytes, <=64
        bytes) defaults to a fresh uuid4; returns the id used. `timeout` is the
        seconds the server keeps the suspended transaction resumable."""
        self._check_sessionless_support()
        if self._sessionless_txn_active:
            raise DatabaseError('a sessionless transaction is already active')
        txnid = _normalize_sessionless_txn_id(transaction_id)
        await self._sessionless_switch(
            TNS_TPC_TXN_START, txnid, TPC_BEGIN_NEW | TPC_TXN_FLAGS_SESSIONLESS, timeout
        )
        self._sessionless_txn_active = True
        return txnid

    async def resume_sessionless_transaction(
        self, transaction_id, timeout: int = 60
    ) -> bytes:
        """Resume a previously suspended sessionless transaction (possibly on a
        different session). `transaction_id` is required; returns it."""
        self._check_sessionless_support()
        if self._sessionless_txn_active:
            raise DatabaseError('a sessionless transaction is already active')
        txnid = _normalize_sessionless_txn_id(transaction_id)
        await self._sessionless_switch(
            TNS_TPC_TXN_START,
            txnid,
            TPC_BEGIN_RESUME | TPC_TXN_FLAGS_SESSIONLESS,
            timeout,
        )
        self._sessionless_txn_active = True
        return txnid

    async def suspend_sessionless_transaction(self) -> None:
        """Suspend the active sessionless transaction so another session can
        resume it. The transaction's work is preserved (not committed)."""
        self._check_sessionless_support()
        if not self._sessionless_txn_active:
            raise DatabaseError('no sessionless transaction is active')
        await self._sessionless_switch(
            TNS_TPC_TXN_DETACH, None, TPC_TXN_FLAGS_SESSIONLESS, 0
        )
        self._sessionless_txn_active = False

    # --- Request pipelining (#132), async port ---

    def _encode_pipeline_op(self, Op, TokenNum: int):
        # Async copy of OracleConnect._encode_pipeline_op (#158).
        from seerdb.client.connection import _PIPELINE_FETCH_ALL_PREFETCH
        from seerdb.client.cursor import _resolve_parameters
        from seerdb.client.pipeline import PipelineOpType as T

        Bind = _resolve_parameters(Op.statement, Op.parameters)
        Batch = []
        if Op.op_type == T.EXECUTE_MANY:
            Rows = [_resolve_parameters(Op.statement, P) for P in (Op.parameters or [])]
            Bind = Rows[0] if Rows else []
            Batch = Rows[1:]
        Head = statement_head(Op.statement)
        if is_query(Head):
            Type = 'select'
        elif Head.startswith('BEGIN') or Head.startswith('DECLARE'):
            Type = 'block'
        else:
            Type = 'change'
        if Op.op_type == T.FETCH_ONE:
            Fetch = 1
        elif Op.op_type == T.FETCH_MANY:
            Fetch = Op.num_rows or self.fetch
        elif Op.op_type == T.FETCH_ALL:
            Fetch = _PIPELINE_FETCH_ALL_PREFETCH
        else:
            Fetch = self.fetch
        QueryDict = {
            'type': Type,
            'auto': 1 if self.autocommit else 0,
            'fetch': Fetch,
            'server_version': self.server_version,
            'cursor': 0,
            'query': Op.statement,
            'bind': Bind,
            'batch': Batch,
            'def': [],
            'batcherrors': False,
            'arraydmlrowcounts': False,
            'return_binds': None,
        }
        Data = encode_dictionary(
            self._make_dict(DictionaryType.exec, query=QueryDict, token_num=TokenNum)
        )
        return (Data, Bind)

    async def _pipeline_send_op(
        self, Data: bytes, FinalFlags: int, FirstFlags: int = 0
    ) -> None:
        # Async copy of OracleConnect._pipeline_send_op (#158), encryption
        # included (#1849).
        Ano = self._ano if self._ano is not None and self._ano.active else None
        BodyMax = self.sdu - 64 if Ano is not None else self.sdu - 10
        First = True
        while len(Data) > BodyMax:
            Flags = TNS_DATA_FLAGS_MORE | (FirstFlags if First else 0)
            Chunk = Data[:BodyMax] if Ano is None else Ano.wrap(Data[:BodyMax])
            self._wr.write(encode_data_packet(Chunk, Flags, self._large_packets))
            Data = Data[BodyMax:]
            First = False
        Flags = FinalFlags | (FirstFlags if First else 0)
        Chunk = Data if Ano is None else Ano.wrap(Data)
        self._wr.write(encode_data_packet(Chunk, Flags, self._large_packets))

    async def _pipeline_recv_response(self) -> bytes:
        # Async copy of OracleConnect._pipeline_recv_response (#158): read one
        # op's response (TOKEN + body + EOR) as a single response unit without
        # the coalescing recv() does, skipping any interjected break marker.
        Body = b''
        while True:
            if len(self._pending) >= 8:
                (Flag, Type, Chunk, Rest) = assemble_packet(
                    self._pending, self.sdu, self._large_packets
                )
                if Chunk is not None:
                    self._pending = Rest if Rest is not None else b''
                    if Type == TNS_MARKER:
                        continue
                    if self._ano is not None and self._ano.active:
                        # Decrypt per packet, as the sync reader does (#1849).
                        Chunk = self._ano.unwrap(Chunk)
                    Body += Chunk
                    if Flag:
                        return Body
                    continue
            More = await self._rd.read(self.sdu)
            if not More:
                from seerdb.common.exceptions import OperationalError

                raise OperationalError('connection closed during pipeline read')
            self._pending = self._pending + More

    async def _run_pipeline_pipelined(self, pipeline, continue_on_error: bool) -> list:
        # Async copy of OracleConnect._run_pipeline_pipelined (#158).
        from seerdb.client.connection import _apply_rowfactory
        from seerdb.client.pipeline import PipelineOpResult
        from seerdb.client.pipeline import PipelineOpType as T

        Ops = pipeline.operations
        BeginSeq = self._next_seq()
        Built = [self._encode_pipeline_op(Op, K) for K, Op in enumerate(Ops, start=1)]
        EndSeq = self._next_seq()
        Begin = encode_pipeline_begin(
            BeginSeq, self.field_version, 1, TNS_PIPELINE_MODE_CONTINUE_ON_ERROR
        )
        await self._pipeline_send_op(
            Begin + Built[0][0],
            TNS_DATA_FLAGS_END_OF_REQUEST,
            FirstFlags=TNS_DATA_FLAGS_BEGIN_PIPELINE,
        )
        for Data, _Bind in Built[1:]:
            await self._pipeline_send_op(Data, TNS_DATA_FLAGS_END_OF_REQUEST)
        await self.send(TNS_DATA, encode_pipeline_end(EndSeq, self.field_version))
        await self._wr.drain()
        Raw = []
        for _Data, Bind in Built:
            Body = await self._pipeline_recv_response()
            set_decode_dml_rowcounts(False)
            set_decode_return_binds(None)
            Raw.append(
                decode_packet(
                    Body,
                    (None, None, [], Bind),
                    self.field_version,
                    self._server_field_version(),
                )
            )
        # Discard the trailing end-pipeline (func 200) response.
        await self._pipeline_recv_response()
        Results = []
        FirstError = None
        Cur = self.cursor()
        for Op, (_Data, Bind), RawResult in zip(Ops, Built, Raw):
            Result = PipelineOpResult(Op)
            Results.append(Result)
            try:
                Drained = await self._drain_cursor(RawResult)
                await Cur._apply_result(Bind, Drained)
                if Op.op_type == T.FETCH_ONE:
                    Row = await Cur.fetchone()
                    Result.rows = _apply_rowfactory(
                        [] if Row is None else [Row], Op.rowfactory
                    )
                    Result.columns = Cur.description
                elif Op.op_type == T.FETCH_MANY:
                    Result.rows = _apply_rowfactory(
                        await Cur.fetchmany(Op.num_rows), Op.rowfactory
                    )
                    Result.columns = Cur.description
                elif Op.op_type == T.FETCH_ALL:
                    Result.rows = _apply_rowfactory(await Cur.fetchall(), Op.rowfactory)
                    Result.columns = Cur.description
            except DatabaseError as exc:
                Result.error = exc
                if FirstError is None:
                    FirstError = exc
        if FirstError is not None and not continue_on_error:
            raise FirstError
        return Results

    async def run_pipeline(self, pipeline, continue_on_error: bool = False) -> list:
        """Async port of OracleConnect.run_pipeline (#132/#158): run the queued
        operations in order and return a PipelineOpResult for each. On 23ai
        (EOR framing) the exec-family ops run as one token-tagged round trip;
        otherwise each op runs serially with identical results."""
        if self._pipeline_wire_eligible(pipeline):
            return await self._run_pipeline_pipelined(pipeline, continue_on_error)
        from seerdb.client.connection import _apply_rowfactory
        from seerdb.client.pipeline import PipelineOpResult
        from seerdb.client.pipeline import PipelineOpType as T

        results = []
        Cur = self.cursor()
        for Op in pipeline.operations:
            Result = PipelineOpResult(Op)
            results.append(Result)
            params = Op.parameters or []
            try:
                if Op.op_type == T.EXECUTE:
                    await Cur.execute(Op.statement, params)
                elif Op.op_type == T.EXECUTE_MANY:
                    await Cur.executemany(Op.statement, Op.parameters)
                elif Op.op_type == T.FETCH_ONE:
                    await Cur.execute(Op.statement, params)
                    row = await Cur.fetchone()
                    Result.rows = _apply_rowfactory(
                        [] if row is None else [row], Op.rowfactory
                    )
                    Result.columns = Cur.description
                elif Op.op_type == T.FETCH_MANY:
                    await Cur.execute(Op.statement, params)
                    Result.rows = _apply_rowfactory(
                        await Cur.fetchmany(Op.num_rows), Op.rowfactory
                    )
                    Result.columns = Cur.description
                elif Op.op_type == T.FETCH_ALL:
                    await Cur.execute(Op.statement, params)
                    Result.rows = _apply_rowfactory(await Cur.fetchall(), Op.rowfactory)
                    Result.columns = Cur.description
                elif Op.op_type == T.COMMIT:
                    await self.commit()
                elif Op.op_type == T.CALL_PROC:
                    await Cur.callproc(Op.name, params)
                elif Op.op_type == T.CALL_FUNC:
                    Result.return_value = await Cur.callfunc(
                        Op.name, Op.return_type, params
                    )
            except DatabaseError as exc:
                Result.error = exc
                if not continue_on_error:
                    raise
        return results

    # --- Advanced Queuing (#128), async port ---

    def queue(self, name: str, payload_type=None):
        from seerdb.client.aq import AsyncQueue
        from seerdb.common.datatypes import JSON as _JSON

        if self._aq_refused(payload_type):
            from seerdb.client._conn_logic import AQ_REFUSAL

            raise NotSupportedError(AQ_REFUSAL)
        if payload_type is _JSON:
            return AsyncQueue(self, name, payload_type=None, is_json=True)
        return AsyncQueue(self, name, payload_type=payload_type)

    async def _aq_request(
        self, Data: bytes, Decode: Callable[[bytes], _Decoded]
    ) -> _Decoded:
        # As OracleConnect._aq_request: decode the reply, reading on while the
        # decode runs past the bytes received (#1845).
        self._native11_sending = True  # built in the native form when native
        try:
            await self.send(TNS_DATA, Data)
        finally:
            self._native11_sending = False
        Received = await self._next_data_packet(b'', b'')
        if Received is False:
            raise OperationalError('connection closed during AQ operation')
        (_, Packet) = Received
        while True:
            try:
                return Decode(Packet)
            except Truncated as Short:
                Packet += await self._read_continuation(Short)

    async def _aq_enq_one(self, queue, props) -> None:
        from seerdb.client.connection import _decode_aq_enq
        from seerdb.common.tns import encode_aq_enq

        Data = encode_aq_enq(
            self._next_seq(),
            self.field_version,
            queue,
            props,
            self._server_below_10_2(),
            self._aq_form(),
        )
        props.msgid = await self._aq_request(
            Data, lambda Reply: _decode_aq_enq(Reply, self._aq_form())
        )

    async def _aq_deq_one(self, queue):
        from seerdb.client.connection import _decode_aq_deq
        from seerdb.common.tns import encode_aq_deq

        Data = encode_aq_deq(
            self._next_seq(), self.field_version, queue, self._aq_form()
        )
        return await self._aq_request(Data, lambda Reply: _decode_aq_deq(Reply, queue))

    async def _aq_enq_many(self, queue, props_list) -> None:
        from seerdb.client.connection import _decode_aq_array
        from seerdb.common.tns import encode_aq_array
        from seerdb.common.tns_consts import TNS_AQ_ARRAY_ENQ

        Data = encode_aq_array(
            self._next_seq(),
            self.field_version,
            queue,
            TNS_AQ_ARRAY_ENQ,
            props_list,
            len(props_list),
        )
        await self._aq_request(
            Data,
            lambda Reply: _decode_aq_array(Reply, queue, TNS_AQ_ARRAY_ENQ, props_list),
        )

    async def _aq_deq_many(self, queue, max_messages):
        from seerdb.client.aq import MessageProperties
        from seerdb.client.connection import _decode_aq_array
        from seerdb.common.tns import encode_aq_array
        from seerdb.common.tns_consts import TNS_AQ_ARRAY_DEQ

        Placeholders = [MessageProperties() for _ in range(max_messages)]
        Data = encode_aq_array(
            self._next_seq(),
            self.field_version,
            queue,
            TNS_AQ_ARRAY_DEQ,
            Placeholders,
            max_messages,
        )
        return await self._aq_request(
            Data,
            lambda Reply: _decode_aq_array(
                Reply, queue, TNS_AQ_ARRAY_DEQ, Placeholders
            ),
        )

    async def close(self) -> None:
        """Roll back, log off and release the session (§10), then close the writer."""
        # Best-effort orderly shutdown, then always disconnect so the socket
        # gets reclaimed even if the server-side handshake has gone sideways.
        if self.conn_state == CONN_STATE_DISCONNECTED or self._writer is None:
            return
        try:
            if self.conn_state == CONN_STATE_AUTHENTICATED and self._native11:
                # A pooled 11g session (#2466) ends as sqlplus ends it: the
                # native session release, answered with a bare status, then the
                # EOF packet; rolled back first, as every close. Mirrors
                # OracleConnect.close.
                if not self.autocommit:
                    await self.rollback()
                self._native11_sending = True
                try:
                    await self.send(TNS_DATA, self._native11_close_call())
                finally:
                    self._native11_sending = False
                await self._next_data_packet()
                self._wr.write(
                    encode_data_packet(b'', TNS_DATA_FLAGS_EOF, self._large_packets)
                )
                await self._wr.drain()
            elif self.conn_state == CONN_STATE_AUTHENTICATED and self._drcp_released:
                # A released pooled server (#2544): the EOF packet alone, as in
                # OracleConnect.close.
                self._wr.write(
                    encode_data_packet(b'', TNS_DATA_FLAGS_EOF, self._large_packets)
                )
                await self._wr.drain()
            elif self.conn_state == CONN_STATE_AUTHENTICATED:
                if not self.autocommit:
                    await self.rollback()
                # Logoff (the TTI_LOGOFF function call + its response).
                Data = encode_dictionary(self._make_dict(DictionaryType.close))
                await self.send(TNS_DATA, Data)
                await self._handle_response()
                # Final empty TNS_DATA packet with the EOF data flag, telling the
                # server to fully release the session (mirrors OracleConnect.close,
                # §10). Without it the session lingers server-side and accumulates
                # over rapid reconnect cycles. Format: 10-byte header (PacketSize,
                # PacketFlags, Type, Flags, DataFlags).
                self._wr.write(
                    encode_data_packet(b'', TNS_DATA_FLAGS_EOF, self._large_packets)
                )
                await self._wr.drain()
        except Exception:
            # Best-effort teardown: if the server already hung up or our state
            # is out of sync, we still want to release the local socket below.
            pass
        await self.disconnect()

    def _socket_open(self) -> bool:
        # Whether the server has left the stream open, without reading from it
        # (#2456): the reader has seen no end of file, and the transport is not
        # closing.
        if self._writer is None or self._reader is None:
            return False
        return not (self._reader.at_eof() or self._writer.is_closing())

    async def disconnect(self) -> None:
        if self._writer is not None:
            try:
                if self._writer.can_write_eof():
                    self._writer.write_eof()
            except (OSError, AttributeError):
                # The transport may not support EOF or may already be
                # closed; proceed straight to close() either way.
                pass
            try:
                self._writer.close()
                await self._writer.wait_closed()
            except OSError:
                # The socket may already be torn down by the peer; the
                # writer is being discarded regardless.
                pass
            self._writer = None
            self._reader = None

    # ----- factory (cursor created lazily in step 2) -----

    def cursor(self, scrollable: bool = False):
        """Returns an `AsyncCursor` bound to this connection. `scrollable`
        (oracledb parity, #161) is accepted and surfaced; scroll() works
        regardless since seerdb buffers the result set."""
        # Lazy import to avoid a circular dep with acursor importing us.
        from seerdb.client.acursor import AsyncCursor

        return AsyncCursor(self, scrollable=scrollable)

    def getSodaDatabase(self):
        """Return an `AsyncSodaDatabase` for document-store (SODA) access (#163).
        Raises NotSupportedError on a pre-18c server. The factory is synchronous
        (like oracledb); the collection/document operations are coroutines."""
        from seerdb.client.soda import AsyncSodaDatabase, _check_soda_supported

        _check_soda_supported(self)
        return AsyncSodaDatabase(self)

    # --- End-to-end application tracing (#183), async port ---

    async def _release_pooled_server(self) -> None:
        # Async port of OracleConnect._release_pooled_server (#2544).
        from seerdb.common.tns import encode_session_release

        # Only to a server that said it is one: 10g and a Mirror serve a
        # pooled request with a dedicated server, which a release resets.
        if (
            self.server_type != 'pooled'
            or self.conn_state != CONN_STATE_AUTHENTICATED
            or self._dialect is not None
            or self._native11
            or not self._pooled_server
        ):
            return

        await self.send(
            TNS_DATA, encode_session_release(self._next_seq(), self.field_version)
        )
        # The next call may be served by another session, whose cursors these
        # ids are not: what was queued for close went with the REQUEST_END,
        # and a cached cursor is parsed afresh.
        self._cursors_to_close = []
        self._cursor_cache.clear()
        self._drcp_released = True

    async def _end_request(self) -> None:
        # End a pooled logical request (#464): cancel an unflushed BEGIN, else
        # send REQUEST_END on a rollback. See OracleConnect._end_request.
        if not self._in_request:
            return
        if self._session_state_desired != 0:
            self._session_state_desired = 0
            self._in_request = False
            return
        self._session_state_desired = TNS_SESSION_STATE_REQUEST_END
        self._in_request = False
        from seerdb.common.tns_consts import TTI_ROLLBACK

        # The cursors still queued for close go with it, while the session is
        # attached: after a pooled server's release (#2544) the server refuses
        # a close of the old session's cursors (ORA-56600).
        Pre = self._flush_cursor_closes_bytes() + self._flush_session_state_bytes()
        Data = encode_dictionary(self._make_dict(DictionaryType.tran, req=TTI_ROLLBACK))
        await self.send(TNS_DATA, Pre + Data)
        await self._handle_response()

    # ----- async context manager -----

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        await self.close()
