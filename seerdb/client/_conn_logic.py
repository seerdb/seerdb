# SPDX-FileCopyrightText: 2019 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""Non-I/O connection logic shared by the sync and async connections (#553).

`OracleConnect` (sync) and `AsyncOracleConnect` (async) duplicate a large body
of methods whose logic contains no ``await`` and touches no socket — pure state
manipulation and wire-bytes assembly. The README's design intent is that "the
duplication is just the I/O layer", so those methods belong in one place.

`_ConnectionLogic` is a mixin holding that shared logic; both concrete
connection classes inherit it, so a single definition serves both and the
sync/async parity holds by construction. The mixin never does I/O itself: it
only reads the attributes the concrete ``__init__`` sets and calls the
concrete I/O methods, both declared below for the type checker.

This first slice covers the end-to-end tracing attributes (MODULE / ACTION /
CLIENT_IDENTIFIER / CLIENT_INFO / DBOP, #183/#184); further slices move more of
the pure methods here.
"""

from __future__ import annotations

import datetime
import logging
import re
import socket
import zoneinfo
from collections.abc import Callable, Generator
from typing import TYPE_CHECKING, Any, TypeGuard, cast

from seerdb.client.dialect import (
    Dialect,
    Fv2Dialect,
    Fv2Oall8Dialect,
    O8iDialect,
    Oall8Dialect,
    Oci11Dialect,
    Send,
)
from seerdb.client.enums import TransactionPriority
from seerdb.common.end_user_sec import EndUserSecurityContext
from seerdb.common.exceptions import (
    InterfaceError,
    InternalError,
    NotSupportedError,
    OperationalError,
    ProgrammingError,
    Truncated,
    connection_closed,
)
from seerdb.common.sqltext import is_query, statement_head
from seerdb.common.tns import (
    _DTY_8I,
    SESSION_KEYWORD_LTXID,
    SESSION_KEYWORD_POOLED_SERVER,
    assemble_packet,
    decode_8i_server_version,
    decode_packet,
    decode_refuse,
    encode_alter_session_piggyback,
    encode_ano_fragment,
    encode_app_context_piggyback,
    encode_close_cursors_piggyback,
    encode_data_packet,
    encode_dictionary,
    encode_end_to_end_piggyback,
    encode_end_user_sec_piggyback,
    encode_flush_echo,
    encode_marker_body,
    encode_pipeline_begin,
    encode_pipeline_end,
    encode_session_state_piggyback,
    format_release,
    max_string_size,
    recording_session_keywords,
    set_decode_dml_rowcounts,
    set_decode_prev_row,
    set_decode_return_binds,
)
from seerdb.common.tns_consts import (
    AL32UTF8_CHARSET,
    APP_CONTEXT_KEY_MAX_LEN,
    APP_CONTEXT_VALUE_MAX_LEN,
    CCAP_FEATURE_BACKPORT2,
    CCAP_FEATURE_BACKPORT2_END_USER_SEC,
    CCAP_FEATURE_BACKPORT2_TXN_PRIORITY,
    CCAP_FIELD_VERSION,
    CCAP_TTC4,
    CCAP_TTC4_EXPLICIT_BOUNDARY,
    CONN_STATE_AUTH_NEGOTIATE,
    CONN_STATE_AUTHENTICATED,
    CONN_STATE_CONNECTED,
    FIELD_VERSION_10_2,
    FIELD_VERSION_11_1,
    FIELD_VERSION_12_1,
    FIELD_VERSION_23_1,
    FIELD_VERSION_23_1_EXT_1,
    MAX_SEQ_NUM,
    ORA_ARRAY_DML_ERRORS,
    ORA_NO_DATA_FOUND,
    ORA_TOO_MANY_ROWS,
    RCAP_TTC,
    RCAP_TTC_SESSION_STATE_OPS,
    TNS_ACCEPT,
    TNS_DATA,
    TNS_DATA_FLAGS_MORE,
    TNS_EOCS_FLAGS_TXN_IN_PROGRESS,
    TNS_GSO_CAN_RECV_ATTENTION,
    TNS_KEYWORD_NUM_TXN_PRIORITY,
    TNS_MARKER,
    TNS_MARKER_TYPE_RESET,
    TNS_PACKET_FLAG_TLS_RENEGOTIATE,
    TNS_PIPELINE_MODE_CONTINUE_ON_ERROR,
    TNS_REDIRECT,
    TNS_REFUSE,
    TNS_RESEND,
    TNS_SESSION_STATE_REQUEST_BEGIN,
    TNS_VERSION_10_2,
    TNS_VERSION_11_2,
    TNS_VERSION_23_1,
    TNS_VERSION_MIN_LARGE_SDU,
    TTI_DTY,
    TTI_OER,
    TTI_PRO,
    TTI_RPA,
    TTI_WRN,
    DictionaryType,
)

# Errors after which the server has ended the session (#2456, #2657): the ones
# python-oracledb 26.1 maps to DPY-4011, a closed connection
# (ERR_ORACLE_ERROR_XREF in src/oracledb/errors.py). The messages are Oracle
# 23ai's.
_SESSION_ENDED = frozenset(
    {
        22,  # invalid session ID; access denied
        28,  # session has been terminated
        31,  # session marked for kill
        45,  # Your session has been terminated with no replay.
        378,  # buffer pools cannot be created as specified
        600,  # internal error code
        602,  # internal programming exception
        603,  # ORACLE server session terminated by irrecoverable error
        609,  # An Oracle process was unable to attach to incoming connection.
        1012,  # not logged on
        1041,  # internal error. hostdef extension doesn't exist
        1043,  # user side memory corruption
        1089,  # immediate shutdown or close in progress
        1092,  # ORACLE instance terminated. Disconnection forced
        2396,  # exceeded maximum idle time, please connect again
        3113,  # end-of-file on communication channel
        3114,  # not connected to ORACLE
        3122,  # attempt to close ORACLE-side window on user side
        3135,  # connection lost contact
        12153,  # TNS:not connected
        12537,  # TNS:connection closed
        12547,  # TNS:lost contact
        12570,  # TNS:packet reader failure
        12583,  # TNS:no reader
        27146,  # post/wait initialization failed
        28511,  # lost RPC connection to heterogeneous remote agent
        56600,  # DRCP: Illegal call
    }
)
# The error a call ends with when the server ended the session with an EOF
# DATA packet instead of a reply, as python-oracledb words its DPY-4011.
SESSION_SHUTDOWN_MESSAGE = (
    'the database or network closed the connection: the server ended the '
    'session (TNS-12572)'
)

if TYPE_CHECKING:
    from seerdb.client.connection import Xid
    from seerdb.common.ano_session import AnoChannel
    from seerdb.common.dbobject import DbObjectType

# A pipelined fetchall (#158) can't interleave follow-up TTI_FETCH calls inside
# the burst, so its execute asks for a large prefetch to pull the whole result
# set inline; any overflow is drained serially once the burst is read.
_PIPELINE_FETCH_ALL_PREFETCH = 32760

# The intents a reply generator (_reply) yields, which each connection's
# _run_io answers with its own I/O (#2919): READ with the next data packet,
# `(type, packet)` or False; ReadOn with the bytes a short reply runs on in;
# the dialects' Send, by writing its data as a TNS_DATA packet; and RECV_RAW
# with the next bytes off the transport, for a reader that assembles packets
# itself (a pipeline's), empty once the peer closed; and Call with what the
# connection's own method returns, called or awaited -- a whole call such as
# `execute`, for a step made of calls (a type describe's queries). Kept apart
# from the dialects' RECV, so neither driver runs the other's generators.
_READ = object()
_RECV_RAW = object()


class _ReadOn:
    __slots__ = ('short',)

    def __init__(self, short: Exception) -> None:
        self.short = short


class _Call:
    __slots__ = ('args', 'kwargs', 'method')

    def __init__(self, method: str, *args: object, **kwargs: object) -> None:
        self.method = method
        self.args = args
        self.kwargs = kwargs


def certificate_names_host(PeerCert: dict | None, Host: str) -> bool:
    """Whether a certificate, as getpeercert() gives it, names ``Host`` (#2467):
    an IP address among its subjectAltName addresses, else a name among its
    DNS names, a leading ``*.`` matching one label, else, with no DNS name at
    all, its subject's common name -- the stdlib's own rule."""
    import ipaddress

    if not PeerCert:
        return False
    Names = PeerCert.get('subjectAltName', ())
    try:
        Address = ipaddress.ip_address(Host)
    except ValueError:
        Address = None
    if Address is not None:
        return any(
            Kind == 'IP Address' and ipaddress.ip_address(Value.strip()) == Address
            for (Kind, Value) in Names
        )
    Wanted = Host.lower().rstrip('.')
    Dns = [Value.lower().rstrip('.') for (Kind, Value) in Names if Kind == 'DNS']
    if not Dns:
        Dns = [
            Value.lower()
            for Rdn in PeerCert.get('subject', ())
            for (Key, Value) in Rdn
            if Key == 'commonName'
        ]
    for Name in Dns:
        if Name == Wanted:
            return True
        if Name.startswith('*.') and '.' in Wanted:
            if Wanted.split('.', 1)[1] == Name[2:]:
                return True
    return False


# The XA names an 8i or 9i login gives with xa=True (#2691, #2807): 8.1.7 and
# 9.2 begin a distributed transaction only on a session that logged on with
# them, ORA-02048 otherwise. The keys carry their NUL, as JDBC thin's XA
# connection and OCI 9.2 send them; 10g and later take the names in the
# transaction switch instead (PROTOCOL.md §28). A
# session that gave them keeps answering ORA-02091 after a refused commit until
# it rolls back, so a plain session doesn't give them.
_O7_XA_NAMES: list[tuple[bytes, bytes]] = [
    (b'AUTH_INTERNALNAME\x00', b'seerdb'),
    (b'AUTH_EXTERNALNAME\x00', b'seerdb_1'),
]


# The two zones a TIMESTAMP WITH LOCAL TIME ZONE value is shifted between (#2762):
# it arrives in DBTIMEZONE and is handed out in SESSIONTIMEZONE, as OCI does.
_LTZ_ZONES_SQL = 'SELECT DBTIMEZONE, SESSIONTIMEZONE FROM DUAL'

# A collection type's element type and kind (#117/#118), and a package
# collection's (#1030); read into a layout by _collection_layout and
# _plsql_collection_layout.
_COLL_TYPES_SQL = (
    'SELECT coll_type, elem_type_name, elem_type_owner, length, '
    'precision, scale, upper_bound, character_set_name '
    'FROM all_coll_types WHERE owner = :1 AND type_name = :2'
)
_PLSQL_COLL_TYPES_SQL = (
    'SELECT coll_type, elem_type_name, elem_type_owner, '
    'elem_type_package, upper_bound, character_set_name '
    'FROM all_plsql_coll_types '
    'WHERE owner = :1 AND package_name = :2 AND type_name = :3'
)


def _collection_layout(Row) -> dict:
    # The DbObjectType collection kwargs from an _COLL_TYPES_SQL row. A
    # collection of a UDT (#118) also needs its element type's layout embedded,
    # so the decoder can recurse per element without a connection: the caller
    # describes it (elem_type_owner set) and sets element['object_type'].
    from seerdb.common.dbobject import (
        COLLECTION_NESTED_TABLE,
        COLLECTION_VARRAY,
        national_charset,
        type_name_to_tns,
    )

    (CollType, ElemType, _Owner, _Len, _Prec, _Scale, Upper, Charset) = Row[:8]
    return {
        'is_collection': True,
        'collection_type': (
            COLLECTION_VARRAY
            if CollType == 'VARYING ARRAY'
            else COLLECTION_NESTED_TABLE
        ),
        'element': {
            'name': 'element',
            'type_name': ElemType,
            'data_type': type_name_to_tns(ElemType),
            'charset': national_charset(Charset),
        },
        'max_elements': int(Upper) if Upper else 0,
    }


def _plsql_collection_layout(Row) -> dict:
    # A package COLLECTION's kwargs from a _PLSQL_COLL_TYPES_SQL row. A PL/SQL
    # index table prefixes each image element with its int32 key, which the
    # object-image codec switches on off collection_type -- so the kind is not
    # cosmetic. An element of a package type (elem_type_package) or a schema
    # UDT (elem_type_owner) is described by the caller, as _collection_layout's.
    from seerdb.common.dbobject import (
        COLLECTION_NESTED_TABLE,
        COLLECTION_PLSQL_INDEX_TABLE,
        COLLECTION_VARRAY,
        national_charset,
        type_name_to_tns,
    )

    (CollType, ElemName, _Owner, _Package, Upper, Charset) = Row[:6]
    return {
        'is_collection': True,
        'collection_type': {
            'PL/SQL INDEX TABLE': COLLECTION_PLSQL_INDEX_TABLE,
            'VARYING ARRAY': COLLECTION_VARRAY,
        }.get(CollType, COLLECTION_NESTED_TABLE),
        'element': {
            'name': 'element',
            'type_name': ElemName,
            'data_type': type_name_to_tns(ElemName),
            'charset': national_charset(Charset),
        },
        'max_elements': int(Upper) if Upper else 0,
    }


# What connection.queue() says when it refuses a queue (_aq_refused).
AQ_REFUSAL = (
    'Advanced Queuing below Oracle 12.1 takes a RAW or an object queue, and on '
    "9i not in the compact form (thin_oall8=False): connect in 9i's default "
    'form or with oall8=True, or call DBMS_AQ from PL/SQL'
)
# A statement that may change the session's zone, after which it is read again.
_SETS_TIME_ZONE = re.compile(r'\bALTER\s+SESSION\b.*\bTIME_ZONE\b', re.I | re.S)
_ZONE_OFFSET = re.compile(r'([+-]?)(\d{1,2}):(\d{2})')


def _zone_tzinfo(Name: object) -> datetime.tzinfo | None:
    """The tzinfo of a zone as SESSIONTIMEZONE or DBTIMEZONE reports it.

    An offset is fixed; a region goes through ``zoneinfo``, so DST follows the
    date. 9.2 pads a region with a trailing space. None for a name the tz
    database lacks: the value then stays unshifted.
    """
    Zone = (Name if isinstance(Name, str) else '').strip()
    Offset = _ZONE_OFFSET.fullmatch(Zone)
    if Offset:
        Minutes = int(Offset.group(2)) * 60 + int(Offset.group(3))
        Sign = -1 if Offset.group(1) == '-' else 1
        return datetime.timezone(datetime.timedelta(minutes=Sign * Minutes))
    if not Zone:
        return None
    try:
        return zoneinfo.ZoneInfo(Zone)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
        pass
    # Oracle reports a region in the case the session set it; the tz database
    # is case-sensitive.
    from seerdb.common._tzregions import TZ_REGIONS

    for Region in TZ_REGIONS.values():
        if Region.lower() == Zone.lower():
            try:
                return zoneinfo.ZoneInfo(Region)
            except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
                return None
    return None


class _ConnectionLogic:
    """Shared non-I/O logic for `OracleConnect` / `AsyncOracleConnect` (#553)."""

    # --- Provided by the concrete connection's __init__ / I/O layer. Declared
    # here (no runtime assignment) so the type checker resolves the references
    # in the pure methods below; the concrete classes own the real values.
    field_version: int
    ssl: object
    host: str
    port: int
    sid: str
    service_name: str
    user: str
    proxy_user: str | None
    password: str
    # An 8i or 9i login's O3LOGON session key and its password's verifier, which
    # a password change on the session wraps both passwords under (#2808); None
    # after any other login.
    _o3_sesskey: bytes | None
    _o3_verifier: bytes | None
    cclass: str | None
    purity: int
    server_type: str | None
    session_id: int | None
    serial_num: int | None
    _instance_name_requested: str
    expire_time: int
    use_sni: bool
    pool_boundary: str | None
    socket_options: object
    conn_state: int
    timeout: int
    autocommit: bool
    fetch: int
    role: int
    charset: str
    prelim: int
    app_name: str
    program: str | None
    machine: str | None
    terminal: str | None
    osuser: str | None
    xa: bool
    driver_name: str | None
    edition: str | None
    sdu: int
    _e2e_values: dict
    _e2e_pending: dict
    _cursors_to_close: list[int]
    _server_compile_caps: bytes
    _server_runtime_caps: bytes
    _end_user_sec_context: bytes | None
    _app_context: dict[str, dict[str, str]]
    _txn_priority_requested: str
    _txn_priority: str | None
    _txn_priority_pending: str | None
    _session_keywords: dict[int, str | bytes | None]
    _pooled_server: bool
    _ltxid: bytes
    _session_state_desired: int
    _in_request: bool
    _supports_eor: bool
    _timed_out: bool
    _dialect: Dialect | None
    _wallet_server_dn: str | None
    _large_packets: bool
    _ano: AnoChannel | None
    _pending: bytes
    _call_timeout: int
    _cursor_cache: dict[tuple[str, bytes], int]
    _cursor_cache_max: int
    server_version: int
    max_identifier_length: int | None
    instance_name: str | None
    _call_status: list[int]
    seq: int
    _drcp_released: bool
    _o3_phase: int
    _object_type_cache: dict[tuple[str, ...], DbObjectType]
    _object_type_describing: set[tuple[str, ...]]

    if TYPE_CHECKING:

        def _socket_open(self) -> bool: ...

        def _send_break(self) -> None: ...

        def _arm_break_deadline(self) -> None: ...

        def _negotiate_capabilities(self, Packet: bytes) -> None: ...

    def _set_up(
        self,
        *,
        host: str,
        port: int,
        user: str,
        password: str,
        sid: str,
        service_name: str,
        ssl: object,
        socket_options: object,
        timeout: int,
        autocommit: bool,
        fetch: int,
        role: int,
        prelim: int,
        sdu: int,
        charset: str,
        app_name: str,
        program: str | None,
        machine: str | None,
        terminal: str | None,
        osuser: str | None,
        fetch_lobs: bool | None,
        driver_name: str | None,
        edition: str | None,
        transaction_priority: str | TransactionPriority | None,
        field_version: int,
        cclass: str | None,
        purity: int,
        server_type: str | None,
        https_proxy: str | None,
        https_proxy_port: int,
        instance_name: str | None,
        expire_time: int,
        pool_boundary: str | None,
        use_sni: bool,
        wallet_location: str | None,
        wallet_password: str | None,
        config_dir: str | None,
        dsn: str | None,
        negotiation_cache: bool,
        oall8: bool,
        thin_oall8: bool | None,
        xa: bool,
        access_token: object,
        externalauth: bool,
        shardingkey: object,
        supershardingkey: object,
    ) -> None:
        # The state both connections start with, from the arguments their
        # __init__ takes (#2919); each then adds its transport's own.
        from seerdb.client.connection import _reject_sharding, _split_proxy_user
        from seerdb.client.defaults import defaults
        from seerdb.client.dsn import ConnectArguments, resolve_dsn_arguments
        from seerdb.client.netconfig import (
            Route,
            holds_wallet,
            pool_boundary_value,
            server_type_value,
        )
        from seerdb.common.tns_consts import CONN_STATE_DISCONNECTED

        # Sharding keys are an OCI-only routing capability (#164); accept the
        # oracledb-compatible parameters but reject them with NotSupportedError.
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
        # The transport the dsn named (#1988): 'tcp'/'tcps', or the WebSocket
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
        # field_version is the highest TTC field version seerdb advertises;
        # the server negotiates it down (min(client, server)). The default is the
        # 23ai max (24), reached via fast-auth (#89) — older servers settle at
        # their own version and take the legacy handshake unchanged.
        # The transport in force (#1988); a route address can repoint it.
        self.protocol = protocol
        self.host = host
        self.port = port
        # Proxy authentication (#126): a `proxy_user[schema]` user name means
        # authenticate as proxy_user but operate in `schema`'s context. Split it
        # here so the whole auth flow uses the real (proxy) user and the bracketed
        # schema is sent as the PROXY_CLIENT_NAME auth pair.
        (self.user, self.proxy_user) = _split_proxy_user(user)
        # DRCP (#130): a connection class + session purity request a pooled
        # server (the connect descriptor gains SERVER=POOLED and the auth carries
        # the AUTH_KPPL_* pairs).
        self.cclass = cclass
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
        self.autocommit = autocommit
        # Rows requested per fetch round-trip. 100 matches oracledb's effective
        # batch (its arraysize default), so a large fetchall drains in ~n/100
        # round-trips instead of n/15. Bounded well below the row decoder's
        # per-row recursion ceiling (a single batch of a few hundred rows would
        # overflow it), so it is not raised further here.
        self.fetch = fetch
        self.role = role
        self.sdu = sdu
        self.charset = charset
        self.prelim = prelim
        self.app_name = app_name
        # Session identity the server records in v$session (#826). Named as
        # python-oracledb names them; each defaults to what this process is
        # (program falls back to app_name, osuser to the database user).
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
        # The names a two-phase commit branch is logged with (#3019).
        self._tpc_names: dict[str, str | None] = {
            'internal_name': None,
            'external_name': None,
        }
        # Whether a DRCP pooled server has answered (#2544), which a release
        # is sent only to.
        self._pooled_server = False
        # Token-based auth (#125): a JWT str (OAuth2) or (token, private_key)
        # (OCI IAM), resolved at connect time into the token + optional PEM key.
        self.access_token = access_token
        # Kerberos (#2378): the server knows the user from the ticket the
        # ANO exchange carries, so a login with it names none.
        self.externalauth = bool(externalauth)
        if self.externalauth and password:
            raise InterfaceError('externalauth=True takes no password')
        self._token_auth = False  # set once the token AUTH is sent

        # Wallet-based mutual TLS (#127). When a wallet is given, resolve the
        # DSN (if any) into host/port/service and build the client SSLContext
        # from the wallet identity; the expected server certificate DN is kept
        # for the post-handshake SSL_SERVER_DN_MATCH check in _wrap_socket_tls.
        self._wallet_server_dn: str | None = None
        if use_wallet:
            self._apply_wallet(wallet_location, wallet_password, config_dir, dsn)

        self.seq = 1
        # Bytes received past a marker packet, held for the next recv() so a
        # coalesced break|reset|error is not lost (#45). Empty between calls.
        self._pending = b''
        # The header flags of the last packet recv() assembled (#2645).
        self._packet_flags = 0
        # True while a server break/reset handshake is in progress: we answer a
        # server break with exactly ONE reset, then drain the server's terminal
        # reset (and any straggler markers) WITHOUT replying, matching
        # python-oracledb's 2:1 server:client marker ratio. Replying to every
        # marker — the old behaviour — ping-pongs into a reset storm that
        # discards real data (#45). Cleared when a real DATA packet arrives.
        self._in_break = False
        # Query cancellation / call_timeout (#123). _break_in_progress latches
        # while a client-initiated break (cancel/timeout) is outstanding so the
        # reader drains the server's interrupt response exactly once.
        self._break_in_progress = False
        self._call_timeout = 0  # ms; 0 = no timeout
        self._timed_out = False
        # After a call timeout's break, the deadline for the server's answer,
        # whether the call is still reading its reply, and whether the deadline
        # passed with it unanswered (#1570).
        self._call_in_progress = False
        self._call_abandoned = False
        self._supports_oob = False  # set from the accept (#144)
        self._supports_eor = False  # end-of-response framing (#155/#132)
        # Set once a reply arrived with its last packet marked END_OF_RESPONSE;
        # from then on recv() reads every reply to that mark (#1845).
        self._replies_marked = False
        self._large_packets = False  # 4-byte packet length (#155, ver >= 315)
        # The pre-10g wire dialect selected after login (sans-io generators driven
        # by _drive), or None for the modern 10g→23ai path (#369).
        self._dialect: Dialect | None = None
        # End-to-end application tracing (#183): current module / action /
        # client_identifier values, and the subset changed since the last flush
        # (sent as a SET_END_TO_END_ATTR piggyback in front of the next execute).
        self._e2e_values: dict = {}
        self._e2e_pending: dict = {}
        # End-user security context (#460): the OSON image once a context is set
        # (None otherwise), re-sent as a func-205 piggyback on every subsequent
        # call. The server's compile-cap array, kept to gate the feature.
        self._end_user_sec_context: bytes | None = None
        # Application context changes waiting for the next call (#1775), by
        # namespace; an empty dict clears its namespace.
        self._app_context: dict[str, dict[str, str]] = {}
        self._server_compile_caps: bytes = b''
        self._server_runtime_caps: bytes = b''
        # Request boundaries (#464): for pooled connections, the desired
        # session-state marker (REQUEST_BEGIN / _END, or 0 = none) sent as a
        # func-176 piggyback, and whether a logical request is currently open.
        self._session_state_desired: int = 0
        self._in_request: bool = False
        # Whether the pooled server was released and no call has gone since
        # (#2544): then a close needs no logoff, only the EOF packet.
        self._drcp_released: bool = False
        # Two-phase commit (#131): the opaque transaction context the server
        # returns from tpc_begin, replayed on prepare/commit/rollback/end.
        self._transaction_context: bytes | None = None
        # Sessionless transactions (#133): True between begin/resume and
        # suspend/commit/rollback. Tracked client-side; the server confirms via
        # a keyword-201 sync pair piggybacked on subsequent call responses.
        self._sessionless_txn_active = False
        self.conn_key: bytes | None = None
        # Native network encryption / data integrity (#437). Set by the ANO
        # negotiation after the accept when the server requires it; once active,
        # each TNS_DATA payload is encrypted + MAC'd on the way out and verified
        # on the way in. None (the common case) means plaintext TTC.
        self._ano: AnoChannel | None = None
        # Negotiation cache (#438): opt-in reconnect optimization; _used_nego_cache
        # records whether the current login took the cached (bare-PRO-skipping)
        # path, so connect() knows to invalidate + retry on a stale-cache failure.
        self.negotiation_cache = negotiation_cache
        # Experimental 9i OALL8 opt-in (#716); ignored on non-9i tiers.
        self._oall8 = oall8
        # 9.2 over thin OALL8 (#2768): 9i's default form, unless oall8=True
        # asks for the native one or thin_oall8=False for the compact one;
        # ignored on other tiers.
        if thin_oall8 and oall8:
            raise ProgrammingError('thin_oall8 and oall8 are two forms: choose one')
        self._thin_oall8 = (not oall8) if thin_oall8 is None else thin_oall8
        # A pooled 11g session speaks the native form (#2466); set at the ACCEPT.
        self._o3_oall8 = False
        self._native11 = False
        self._native11_sending = False
        self._used_nego_cache = False
        self._skip_nego_cache = False  # forced true on the invalidate-and-retry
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
        # Negotiated TTC field version. Starts at the client's advertised max
        # (the field_version arg; 21.1 by default) and is lowered to the
        # server's during the PRO handshake — min(client, server), see
        # handle_login. Decoders use this to pick version-gated wire formats
        # (issue #27). Against 11g it negotiates back down to 6 (=11.2), so the
        # high default is transparent; pass field_version=FIELD_VERSION_11_2 to
        # force the legacy vector.
        self.field_version = field_version
        # The client's requested field version, kept so the negotiation-cache
        # retry can restore it before a full re-negotiation (#438).
        self._field_version_requested = field_version
        self.cursors: dict[int, int] = {}
        # Cursor cache: (SQL text, bind OAC signature) → server-side cursor
        # handle. Lets repeat `execute()` of the same SQL skip the parse step
        # on the server. The bind signature is part of the key because a cached
        # re-execute does not re-send the OAC, so the cursor may only be reused
        # for binds matching the size/type it was parsed with (see
        # exec_oac_signature). Capped to keep memory predictable; LRU eviction
        # via insertion order (Python's regular dict).
        self._cursor_cache: dict[tuple[str, bytes], int] = {}
        self._cursor_cache_max = max(0, int(defaults.stmtcachesize))
        # Server cursors awaiting close (#191). On 12c+ the cache is off so every
        # execute opens a fresh server cursor; once a call is fully drained that
        # cursor is dead weight, and never closing them trips ORA-01000. We batch
        # their handles here and close them with an OCCA piggyback in front of
        # the next call (so at most one such cursor is open at a time).
        self._cursors_to_close: list[int] = []
        # Ordered attribute layout per SQL object type (#115), keyed by
        # (owner, type_name). Populated on demand from ALL_TYPE_ATTRS the first
        # time an object of that type is fetched.
        # Keyed by (owner, name), or (owner, package, name) for a PL/SQL
        # package-level type -- the package is part of the identity (#1030).
        self._object_type_cache: dict[tuple[str, ...], 'DbObjectType'] = {}
        # (owner, name) currently being described, to break nested-type cycles.
        self._object_type_describing: set[tuple[str, ...]] = set()

    # --- Ping (#1095) -------------------------------------------------------

    @staticmethod
    def _raise_reply_error(Result: object) -> None:
        """Raise the ORA error a call's reply carries, if it carries one.

        A ping on a session the server has killed is answered with ORA-00028
        "session has been terminated" IN the reply; ping used to read the reply
        and drop it, so a killed session pinged healthy and a pool handed it out
        (python-oracledb raises there). Shared by the sync and async ping."""
        from seerdb.common.exceptions import ora_error

        # Only a decoded status carries an int code in slot 1. A clean reply can
        # come back in the (done, accumulator) shape instead, whose slot 1 is the
        # accumulator tuple -- not a code, and not an error.
        Code = Result[1] if isinstance(Result, tuple) and len(Result) > 1 else 0
        if isinstance(Code, int) and Code:
            Msg = Result[5] if isinstance(Result, tuple) and len(Result) > 5 else None
            raise ora_error(Code, Msg)

    def _pre10_login_error(self, Packet: bytes) -> tuple[int, str | None]:
        """The ORA code and message of the status refusing an 8i or 9i login,
        at either phase, read as that tier's status is (#2340): 8i's
        (`decode_8i_terminal_error`) or 9i's short one (`decode_fv2_oer_error`).
        Read in the 10g+ order -- call status, sequence, row count, code -- the
        code fell in a skipped field, a wrong password read as authenticated,
        and the next call drew ORA-01012 (9i) or an AssertionError (8i)."""
        from seerdb.common.tns import decode_8i_terminal_error, decode_fv2_oer_error

        if getattr(self, '_o3_oall8', False) or getattr(self, '_native11', False):
            # The native form's refusal, 9.2's or 11g's (#2466): an OCI OER
            # with the ORA message as text.
            return self._oall8_login_error(Packet)
        if isinstance(self._dialect, O8iDialect):
            return decode_8i_terminal_error(Packet)
        if self._thin92_wanted():
            # Asked with ojdbc6's caps, 9.2 leads the status with the call
            # status (#2768); read as the compact one is, the code fell in the
            # row count and a wrong password logged in.
            from seerdb.common.tns import _O7_STATUS_LEADS

            Token = _O7_STATUS_LEADS.set(True)
            try:
                return decode_fv2_oer_error(Packet)
            finally:
                _O7_STATUS_LEADS.reset(Token)
        return decode_fv2_oer_error(Packet)

    @staticmethod
    def _oall8_login_error(Packet: bytes) -> tuple[int, str | None]:
        # The native 9i OALL8 login's OER (9.2 OCI path) uses neither the 9i-short
        # nor the 11g+ layout decode_packet knows, at either phase: an unknown
        # user is refused at the OSESSKEY, a wrong password at the OAUTH (#798;
        # the first read "authentication failed" with no code). Its ORA message
        # travels verbatim in the packet, so recover the code from the embedded
        # "ORA-NNNNN" text (a bad password surfaces ORA-01017); an OER with no
        # such text is a clean completion.
        Marker = Packet.find(b'ORA-')
        if Marker < 0:
            return (0, None)
        Digits = Packet[Marker + 4 : Marker + 9]
        ErrCode = int(Digits.decode('ascii', 'ignore') or 0)
        return (ErrCode, Packet[Marker:].split(b'\n')[0].decode('ascii', 'ignore'))

    def _oall8_osesskey(self) -> bytes:
        # Native 9i OALL8 O3LOGON phase one (#790): once the native data-type
        # negotiation has run, the 9.2 server expects the OCI OSESSKEY (0x76)
        # call frame; it answers with an AUTH_SESSKEY RPA in the native DALC
        # coding and drives the 8-byte O3LOGON proof (CCAP_LOGON_TYPES 0).
        # Shared by the sync and async logins.
        from seerdb.common.tns import encode_oall8_osesskey_phase1

        self._o3_oall8 = True
        self._o3_phase = 1
        return encode_oall8_osesskey_phase1(
            self._next_seq(), self.user.encode('utf-8'), self._auth_info_pairs()
        )

    def _pre10_change_password(self, old_password: str, new_password: str):
        # A password change on an 8i or 9i session (#2808), as OCI 9.2's
        # OCIPasswordChange makes one (encode_pre10_chgpwd): one OAUTH on the
        # live session, both passwords under the login's session key. A sans-io
        # generator, driven as a dialect's calls are; its refusal is raised as
        # the login's would be.
        from seerdb.client.dialect import RECV, Send
        from seerdb.common.exceptions import InterfaceError, ora_error
        from seerdb.common.tns import (
            PRE10_PASSWORD_MAX,
            encode_pre10_chgpwd,
            pre10_chgpwd_status,
        )

        if self._o3_sesskey is None or self._o3_verifier is None:
            raise InterfaceError('changepassword requires an authenticated connection')
        if len(new_password) > PRE10_PASSWORD_MAX:
            # OCI 9.2 refuses a longer new password itself, with this code, and
            # sends nothing. Sent, a 1500-character one made 8.1.7 end the
            # session (TNS-12572), where 9.2 refuses it.
            raise ora_error(988, 'ORA-00988: missing or invalid password(s)')
        if isinstance(self._dialect, O8iDialect):
            (Form, Pairs) = ('o8i', self._auth_info_pairs())
        elif getattr(self, '_o3_oall8', False):
            (Form, Pairs) = ('oall8', self._auth_info_pairs())
        else:
            (Form, Pairs) = ('thin', self._o7_session_pairs())
        yield Send(
            encode_pre10_chgpwd(
                self._next_seq(),
                self.user.encode('utf-8'),
                self._o3_sesskey,
                self._o3_verifier,
                old_password,
                new_password,
                Pairs,
                Form,
            )
        )
        received = yield RECV
        if received is False:
            raise InterfaceError(
                'the server closed the connection on a password change'
            )
        (Code, Message) = self._pre10_login_error(
            pre10_chgpwd_status(received[1], Thin=Form == 'thin')
        )
        if Code:
            raise ora_error(Code, Message)

    def _next_seq(self) -> int:
        # The next call's sequence number, 1 to MAX_SEQ_NUM and round again.
        self._drcp_released = False  # a call brings a pooled server back
        seq = self.seq
        self.seq = self.seq % MAX_SEQ_NUM + 1
        return seq

    def _auth_info_pairs(self) -> list:
        # Informational AUTH_ pairs the OSESSKEY/OAUTH calls carry — session
        # metadata (program/machine/pid) the server stores in v$session but does
        # not authenticate on.
        import os

        return [
            # The caller's program and machine, as a 9i and later login sends
            # them; 8.1.7 reports these, not phase two's (#2642).
            (b'AUTH_PROGRAM_NM', (self.program or self.app_name or 'seerdb').encode()),
            (b'AUTH_MACHINE', (self.machine or socket.gethostname()).encode()),
            (b'AUTH_PID', str(os.getpid()).encode('utf-8')),
        ]

    def _o3logon_password(self, SessKey: bytes) -> bytes:
        # O3LOGON phase two's AUTH_PASSWORD, as 8i, thin 9i and native 9i send
        # it (#90, #790, #2342): the password DES-encrypted under the session
        # key the server sent, as upper-hex(cipher) + decimal(pad count). Moves
        # the login to phase two.
        from binascii import hexlify

        from seerdb.common.crypto import des_verifier, o3logon

        UserB = self.user.encode('utf-8')
        PassB = self.password.encode('utf-8')
        # Kept for a password change on this session, which wraps both
        # passwords under it (#2808).
        self._o3_sesskey = SessKey
        self._o3_verifier = des_verifier(UserB, PassB)
        (AuthPass, _, _) = o3logon(SessKey, self._o3_verifier, PassB)
        PadCount = (8 - len(PassB) % 8) % 8
        self._o3_phase = 2
        return (hexlify(AuthPass).decode('ascii').upper() + str(PadCount)).encode(
            'ascii'
        )

    def _o3logon_pairs(self, Pairs: list) -> list:
        # Phase two's pairs: the informational ones given, the XA names when
        # asked for, and AUTH_ACL.
        return Pairs + (_O7_XA_NAMES if self.xa else []) + [(b'AUTH_ACL', b'8000')]

    def _o8i_osesskey(self) -> bytes:
        # Oracle 8i O3LOGON phase one: OSESSKEY (0x76) with the username and the
        # informational pairs; the server replies with an AUTH_SESSKEY RPA.
        from seerdb.common.tns import encode_o3logon_osesskey_phase1

        return encode_o3logon_osesskey_phase1(
            self._next_seq(), self.user.encode('utf-8'), self._auth_info_pairs()
        )

    def _o8i_oauth(self, Packet: bytes) -> bytes:
        # Oracle 8i O3LOGON phase two: the OAUTH (0x73) call with the password
        # under the session key the OSESSKEY reply (`Packet`) carries.
        from seerdb.common.tns import encode_o3logon_oauth_phase2, parse_8i_auth_sesskey

        PwdField = self._o3logon_password(parse_8i_auth_sesskey(Packet))
        return encode_o3logon_oauth_phase2(
            self._next_seq(),
            self.user.encode('utf-8'),
            PwdField,
            self._o3logon_pairs(self._auth_info_pairs()),
        )

    def _o9i_oauth(self, Packet: bytes) -> bytes:
        # 9i's thin O3LOGON phase two (#90, #2342): the OSESSKEY reply's
        # AUTH_SESSKEY is the session key's ASCII hex; the thin-coded OAUTH
        # carries the password under it.
        from seerdb.common.tns import encode_o7_oauth, parse_8i_auth_sesskey

        PwdField = self._o3logon_password(parse_8i_auth_sesskey(Packet, O8i=False))
        return encode_o7_oauth(
            self._next_seq(),
            self.user.encode('utf-8'),
            self._o7_logon_mode() | 0x100,
            PwdField,
            self._o3logon_pairs(self._o7_session_pairs()),
        )

    def _oall8_oauth(self, Packet: bytes) -> bytes:
        # Native 9i OALL8 O3LOGON phase two: the OAUTH (0x73) call with the
        # password under the session key. With CCAP_LOGON_TYPES forced to 0
        # (_O3_OALL8_COMPILE_CAPS) the 9.2 server issues an 8-byte DES session
        # key, so AUTH_PASSWORD is the proof the thin TTI_3LOGON / 8i paths send
        # (#790).
        from seerdb.common.tns import (
            encode_oall8_oauth_phase2,
            parse_oall8_auth_sesskey,
        )

        PwdField = self._o3logon_password(parse_oall8_auth_sesskey(Packet))
        return encode_oall8_oauth_phase2(
            self._next_seq(),
            self.user.encode('utf-8'),
            PwdField,
            self._o3logon_pairs(self._auth_info_pairs()),
        )

    def _o3_wants_proxy(self) -> bool:
        # A `user[target]` login on 8i or 9i whose own login just succeeded
        # (#126, #2818): the target's session is still to begin
        # (_o3_proxy_oauth).
        return bool(self.proxy_user) and self._o3_phase == 2

    def _o3_proxy_oauth(self, Packet: bytes, O8i: bool = False) -> bytes:
        # The second OAUTH of an 8i or 9i proxy login (encode_o7_proxy_oauth), on
        # the session the proxy user's login reply (`Packet`) names. Phase 3 is
        # the target's login; its reply completes the connect as phase 2's would.
        from seerdb.common.tns import (
            encode_o3logon_proxy_oauth,
            encode_o7_proxy_oauth,
            encode_oall8_proxy_oauth,
            parse_pre10_auth_session,
        )

        assert self.proxy_user
        Oall8 = bool(getattr(self, '_o3_oall8', False))
        (SessionId, SerialNum) = parse_pre10_auth_session(Packet, O8i=O8i or Oall8)
        Target = self.proxy_user.encode('utf-8')
        self._o3_phase = 3
        if O8i:
            return encode_o3logon_proxy_oauth(
                self._next_seq(),
                Target,
                self._auth_info_pairs() + [(b'AUTH_ACL', b'8000')],
                SessionId,
                SerialNum,
            )
        if Oall8:
            return encode_oall8_proxy_oauth(
                self._next_seq(),
                Target,
                self._auth_info_pairs() + [(b'AUTH_ACL', b'8000')],
                SessionId,
                SerialNum,
            )
        return encode_o7_proxy_oauth(
            self._next_seq(),
            Target,
            self._o7_session_pairs() + [(b'AUTH_ACL', b'8000')],
            SessionId,
            SerialNum,
        )

    # --- The 11g native login, for a pooled 11g session (#2466) -----------
    # 11g's DRCP serves a pooled session only to a client speaking the native
    # form (seerdb.common.tns, "The 11g native login"). The converted form logs
    # in but crashes the pooled server process on its second call, so a pooled
    # login to an 11g server speaks the native form throughout, and every call
    # not built in that form yet is refused before it is sent (_native11_refuse).

    def _native11_choose(self, AcceptVersion: int) -> None:
        # Decided at the ACCEPT, before the PRO, whose banner already differs:
        # a login to a server answering 11g's protocol version, pooled -- the
        # pool serves no other form -- or dedicated and opted in by `oall8`,
        # which asks for the native OALL8 form on 9i too (#2463). A 10g server
        # has no pool, and takes the form, at 10.2's widths, by `oall8` alone
        # (#2518). The native form is the client machine's own, which seerdb
        # takes to be little-endian; refuse rather than send a big-endian one.
        import sys

        Oall8 = bool(getattr(self, '_oall8', False))
        self._native11 = (
            AcceptVersion == TNS_VERSION_11_2
            and (self.server_type == 'pooled' or Oall8)
        ) or (AcceptVersion == TNS_VERSION_10_2 and Oall8)
        if self._native11 and sys.byteorder != 'little':
            raise NotSupportedError(
                "Oracle 11g's native form needs a little-endian client"
            )

    def _native11_check_release(self) -> None:
        # Once the PRO tells the release apart: 11.1 (field version 5) waits
        # for a data-type table the native form doesn't send, and an OCI client
        # that sends one encodes every message after it differently; that form
        # isn't built (#3020). Refuse it here, before the DTY, rather than let
        # the login time out. The thin form serves 11.1, but a pooled session
        # takes the native form only.
        if self._native11 and self.field_version == FIELD_VERSION_11_1:
            raise NotSupportedError(
                "Oracle 11.1's native form isn't supported: connect without "
                'oall8=True, and to a dedicated server, not a pooled one'
            )

    def _native11_dty(self) -> bytes:
        from seerdb.common.tns import CharsetDict, encode_dty_oci11

        return encode_dty_oci11(
            CharsetDict.get(self.charset, AL32UTF8_CHARSET), self.field_version
        )

    def _native11_osesskey(self) -> bytes:
        from seerdb.common.tns import encode_osesskey_oci11

        return encode_osesskey_oci11(
            self._next_seq(),
            self.user.encode('utf-8'),
            self._o7_logon_mode(),
            self._o7_session_pairs(),
            self.field_version,
        )

    def _native11_auth(self, Auth: dict) -> tuple[bytes, bytes]:
        # The second phase: the O5LOGON proof and the DRCP pairs, as the
        # converted AUTH sends them below 12.1. Returns (message, ConnKey).
        from seerdb.common.tns import encode_auth_oci11

        return encode_auth_oci11(
            self._make_dict(DictionaryType.auth, auth=Auth), [], self.field_version
        )

    def _native11_session(self, SessionId: int, Serial: int) -> None:
        # The pooled session the server handed over: its own SID and SERIAL#,
        # as python-oracledb takes them from the session return.
        self.session_id = SessionId
        self.serial_num = Serial

    def _native11_call_status(self, Status: int, Code: int = 0) -> None:
        # A native 11g reply's call status, which transaction_in_progress reads,
        # and its error code, which is_healthy reads: a dedicated server answers
        # a killed session with ORA-00028 (#2463).
        self._call_status[:] = [Status, Code]

    def _native11_close_call(self) -> bytes:
        # How a native 11g session ends, as sqlplus 11.2 ends it: a pooled one
        # with the DRCP session release; a dedicated one with the plain logoff
        # -- the release there aborts the call (ORA-03137 [DRCP:kpplsSessRls_1]).
        from seerdb.common.tns import encode_logoff_oci, encode_session_release_oci

        if self.server_type == 'pooled':
            return encode_session_release_oci(
                self._next_seq(), FieldVersion=self.field_version
            )
        return encode_logoff_oci(self._next_seq())

    def _native11_refuse(self) -> None:
        # Called by send() for every DATA packet: once a native session has
        # logged in, only what is built in the native form may go out -- the
        # dialect's calls (_drive marks them) and the session release. The
        # converted form would reach the pooled server, which aborts on it.
        if (
            getattr(self, '_native11', False)
            and self.conn_state == CONN_STATE_AUTHENTICATED
            and not getattr(self, '_native11_sending', False)
        ):
            raise NotSupportedError(
                'this call is not supported on a pooled Oracle 11g connection yet'
            )

    def _o7_logon_mode(self) -> int:
        # The logon mode a 9i OSESSKEY carries (#2342), as 10g+'s: the role's
        # and the preliminary connection's bits on the logon bit.
        return ((self.role or 0) * 32) | ((self.prelim or 0) * 128) | 1

    def _o7_session_pairs(self) -> list[tuple[bytes, bytes]]:
        # The session pairs a 9i login sends (#2342), those of a 10g+ login below
        # 12.1 and from the same settings: program, machine, pid and osuser
        # (AUTH_SID, which servers report as v$session.osuser).
        import os
        import socket

        return [
            (b'AUTH_PROGRAM_NM', (self.program or self.app_name or 'seerdb').encode()),
            (b'AUTH_MACHINE', (self.machine or socket.gethostname()).encode()),
            (b'AUTH_PID', str(os.getpid()).encode()),
            (b'AUTH_SID', (self.osuser or self.user).encode()),
        ]

    # --- Temporary LOBs (#1066) ----------------------------------------------

    def _createlob_form(self, lob_type) -> tuple[int, int]:
        """The (TNS type, charset form) a ``createlob(lob_type)`` builds, after
        checking the server can make one at all. Shared by the sync and async
        ``createlob`` so the two cannot disagree about what is allowed.

        CLOB, NCLOB and BLOB only -- the three a temp LOB can be. An NCLOB is a
        CLOB (type 112) with charset form 2, so the form has to come from the
        requested type: taking the TNS type alone would quietly make a CLOB."""
        from seerdb.common.tns_consts import TNS_TYPE_BLOB, TNS_TYPE_CLOB

        tns_type = getattr(lob_type, 'tns_type', None)
        if tns_type not in (TNS_TYPE_CLOB, TNS_TYPE_BLOB):
            raise ProgrammingError(
                f'createlob() needs DB_TYPE_CLOB, DB_TYPE_NCLOB or DB_TYPE_BLOB, '
                f'not {lob_type!r}'
            )
        if not temp_lobs_available(self):
            # The temp LOB it sits on is a CREATE_TEMP: thin from 10.2 (#2803),
            # and a pooled 11g session makes its own (#2466).
            raise NotSupportedError(
                'createlob() requires an Oracle 10.2+ server (it makes a server '
                'temporary LOB, which older servers refuse)'
            )
        return (tns_type, lob_type.csfrm)

    # --- End-to-end tracing attributes (#183/#184) -------------------------

    def _set_e2e(self, name: str, value) -> None:
        # Record a new end-to-end attribute value and mark it to flush before
        # the next execute (oracledb sends only what changed), in the
        # SET_END_TO_END_ATTR piggyback (func 135, #183). From 10.2 the thin
        # form has no dbop slot below 12.1, as JDBC thin 11.2 sends it (#2810),
        # and a native 10g or 11g session sends OCI's form, which has none
        # either. 9.2 has the client identifier alone, which each 9i form sends
        # as its reference client does: OCI 9.2's piggyback on the native form,
        # ojdbc14's dbms_session call on the compact one (#2810). JDBC thin
        # 11.2, which the thin OALL8 form follows, sends 9.2 none; that form
        # makes ojdbc14's call too, since it is 9i's default (#2768). 8.1.7 has
        # none.
        if self.field_version < FIELD_VERSION_12_1:
            if not getattr(self, '_native11', False) and self._server_below_10_2():
                if name != 'client_identifier' or not (
                    isinstance(self._dialect, (Fv2Dialect, Fv2Oall8Dialect))
                    or self._thin92
                ):
                    raise NotSupportedError(
                        'end-to-end tracing attributes require an Oracle 10.2+ '
                        'server; on 9i, client_identifier alone'
                    )
            if name == 'dbop':
                raise NotSupportedError('dbop requires an Oracle 12.1+ server')
        self._e2e_values[name] = value
        self._e2e_pending[name] = value

    def _fv2_client_identifier_call(self) -> tuple[str, list] | None:
        # The call that sets a changed client identifier on a compact or thin
        # OALL8 9i session, run ahead of the next statement, as ojdbc14's
        # setClientIdentifier runs it (#2810, #2768). A NULL clears it on 9.2.
        # None when there is nothing to send. Taking it here leaves nothing for
        # the thin path's end-to-end piggyback, which 9.2 does not read.
        wanted = isinstance(self._dialect, Fv2Dialect) or self._thin92
        if not wanted or not self._e2e_pending:
            return None
        Value = self._take_end_to_end().get('client_identifier')
        return ('begin dbms_session.set_identifier(:1); end;', [Value])

    def _pending_e2e_with_module_action(self) -> dict:
        # The server rejects a module update that does not also carry action
        # (Oracle's SET_MODULE always sets both — a module-only piggyback is
        # ORA-03137). So when module flushes, send action too, at its current
        # value (None -> empty), matching oracledb. #184.
        Pending = dict(self._e2e_pending)
        if 'module' in Pending and 'action' not in Pending:
            Pending['action'] = self._e2e_values.get('action')
        return Pending

    def _take_end_to_end(self) -> dict:
        # What changed since the last call, for a dialect that sends it itself,
        # and forgotten as it is sent.
        if not self._e2e_pending:
            return {}
        Pending = self._pending_e2e_with_module_action()
        self._e2e_pending = {}
        return Pending

    def _flush_end_to_end_bytes(self) -> bytes:
        # Build the SET_END_TO_END_ATTR piggyback for the attributes changed
        # since the last flush, then clear the pending set. Empty when nothing
        # changed. Allocate the piggyback's seq here so it precedes the execute.
        if not self._e2e_pending:
            return b''
        Pending = self._pending_e2e_with_module_action()
        Seq = self._next_seq()
        Bytes = encode_end_to_end_piggyback(Seq, self.field_version, Pending)
        self._e2e_pending = {}
        return Bytes

    @property
    def module(self):
        """The session's MODULE for end-to-end tracing (V$SESSION.MODULE /
        SYS_CONTEXT('USERENV','MODULE')). Set it before running a statement;
        the change is sent with the next execute. oracledb-compatible (#183)."""
        return self._e2e_values.get('module')

    @module.setter
    def module(self, value) -> None:
        self._set_e2e('module', value)

    @property
    def action(self):
        """The session's ACTION for end-to-end tracing (#183)."""
        return self._e2e_values.get('action')

    @action.setter
    def action(self, value) -> None:
        self._set_e2e('action', value)

    @property
    def client_identifier(self):
        """The session's CLIENT_IDENTIFIER for end-to-end tracing (#183)."""
        return self._e2e_values.get('client_identifier')

    @client_identifier.setter
    def client_identifier(self, value) -> None:
        self._set_e2e('client_identifier', value)

    @property
    def clientinfo(self):
        """The session's CLIENT_INFO for end-to-end tracing
        (SYS_CONTEXT('USERENV','CLIENT_INFO')); oracledb-compatible (#184)."""
        return self._e2e_values.get('client_info')

    @clientinfo.setter
    def clientinfo(self, value) -> None:
        self._set_e2e('client_info', value)

    @property
    def dbop(self):
        """The session's database operation for monitoring (DBMS_SQL_MONITOR /
        SYS_CONTEXT('USERENV','DBOP')); oracledb-compatible (#184)."""
        return self._e2e_values.get('dbop')

    @dbop.setter
    def dbop(self, value) -> None:
        self._set_e2e('dbop', value)

    # --- Session-state piggybacks (#191/#460/#464) -------------------------
    # Each rides in front of the next call; its seq is allocated here so it
    # precedes the call's. All are pure builders — the concrete class does the
    # actual send.

    def _flush_cursor_closes_bytes(self) -> bytes:
        # Build an OCCA (close-cursors) piggyback for the server cursors queued
        # for close (#191), then clear the queue. Empty when nothing is queued.
        if not self._cursors_to_close:
            return b''
        Seq = self._next_seq()
        Data = encode_close_cursors_piggyback(
            Seq, self.field_version, self._cursors_to_close
        )
        self._cursors_to_close = []
        return Data

    def _server_field_version(self) -> int:
        # The field version the SERVER advertised, before negotiating down.
        # Some reply fields follow the server's own release, not the version
        # the session agreed on: a 20.1+ server ends every OER with a SQL type
        # and a checksum even when a client negotiated 12.1 (#1145). Every
        # request reads it (_make_dict), before the server's caps are in too.
        Caps = getattr(self, '_server_compile_caps', b'')
        if len(Caps) > CCAP_FIELD_VERSION:
            return Caps[CCAP_FIELD_VERSION]
        return self.field_version

    def _supports_end_user_sec(self) -> bool:
        # The server advertises end-user security context via a compile-cap bit
        # (#460).
        Caps = self._server_compile_caps
        return len(Caps) > CCAP_FEATURE_BACKPORT2 and bool(
            Caps[CCAP_FEATURE_BACKPORT2] & CCAP_FEATURE_BACKPORT2_END_USER_SEC
        )

    def _supports_txn_priority(self) -> bool:
        # The server advertises transaction priority via a compile-cap bit, 23ai
        # and later (#1776).
        Caps = self._server_compile_caps
        return len(Caps) > CCAP_FEATURE_BACKPORT2 and bool(
            Caps[CCAP_FEATURE_BACKPORT2] & CCAP_FEATURE_BACKPORT2_TXN_PRIORITY
        )

    def _login_txn_priority(self) -> str:
        # The priority the login's ALTER SESSION asks for (#1776). Only for a
        # server with the feature -- another rejects the whole statement, and so
        # the login; connect() refuses that case once logged in. Before the
        # server's capabilities are known (the 23ai fast-auth login) it goes.
        if self._server_compile_caps and not self._supports_txn_priority():
            return ''
        return self._txn_priority_requested

    def _apply_keepalive(self, Sock: socket.socket) -> None:
        # expire_time (#2456): TCP keepalive, the first probe after that many
        # minutes of quiet, as python-oracledb enables it; the probes' spacing
        # and count stay the system's. A platform without the idle option still
        # gets keepalive at its own default.
        if self.expire_time <= 0:
            return
        Sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        Idle = getattr(socket, 'TCP_KEEPIDLE', None) or getattr(
            socket, 'TCP_KEEPALIVE', None
        )
        if Idle is not None:
            Sock.setsockopt(socket.IPPROTO_TCP, Idle, self.expire_time * 60)

    def tpc_forget(self, xid: Xid) -> None:
        """Not supported: python-oracledb's thin mode refuses it too (DPY-3001,
        thick mode only), so there is no thin form to follow (#2457). A server
        sent the forget operation the way the other state changes go refuses it
        as a malformed packet (ORA-03137). Forget a heuristically completed
        branch with DBMS_TRANSACTION.PURGE_LOST_DB_ENTRY instead."""
        raise NotSupportedError(
            'tpc_forget is not supported: python-oracledb supports it only in '
            'thick mode, and the thin protocol form is not known'
        )

    # --- Direct path load (#2462) -------------------------------------------

    def _direct_path_check(self) -> None:
        # The load's three calls are python-oracledb thin's, which it sends to
        # a 12.1 server and later; a dialect session speaks no thin calls.
        if self._dialect is not None or self.field_version < FIELD_VERSION_12_1:
            raise NotSupportedError('direct_path_load requires an Oracle 12.1+ server')

    @staticmethod
    def _direct_path_batches(data, batch_size: int) -> list[list]:
        # The rows to load, in batches of at most batch_size, each one LOAD
        # STREAM call: a sequence of rows, or a DataFrame -- any object with the
        # Arrow PyCapsule stream interface -- as executemany takes it (#2461).
        if batch_size < 1:
            raise ProgrammingError('batch_size must be at least 1')
        if hasattr(data, '__arrow_c_stream__'):
            from seerdb.client.dataframe import arrow_batches

            Rows = [Row for _, Batch in arrow_batches(data) for Row in Batch]
        else:
            Rows = list(data)
        return [Rows[At : At + batch_size] for At in range(0, len(Rows), batch_size)]

    @staticmethod
    def _direct_path_reply(Packet: bytes, Prepare: bool = False) -> tuple[list, int]:
        # A direct path call's reply: its return parameters, then the status.
        # A failure the server reports comes as the status alone, its ORA code
        # raised here. A PREPARE's reply gives the columns and the load's cursor.
        from seerdb.common.exceptions import DatabaseError, ora_error
        from seerdb.common.tns import (
            decode_direct_path_prepare_reply,
            decode_direct_path_reply,
            decode_error_reply,
        )
        from seerdb.common.tns_consts import TTI_RPA

        Columns: list = []
        (Cursor, Rest) = (0, Packet)
        Returned = bool(Packet) and Packet[0] == TTI_RPA
        if Returned and Prepare:
            (Columns, Cursor, Rest) = decode_direct_path_prepare_reply(Packet[1:])
        elif Returned:
            Rest = decode_direct_path_reply(Packet[1:])
        (Code, Message) = decode_error_reply(Rest)
        if Code:
            raise ora_error(Code, Message)
        if Prepare and not Returned:
            raise DatabaseError(
                f'unexpected direct path PREPARE reply 0x{Packet[:1].hex()}'
            )
        return (Columns, Cursor)

    def _absorb_identity(self, Identity: dict) -> None:
        # What the login reply says about the server (#2456): the longest
        # identifier it takes (None where it doesn't say, as before 12.2) and
        # its instance's name.
        self.max_identifier_length = Identity.get('max_identifier_length')
        self.instance_name = Identity.get('instance_name')

    @property
    def transaction_in_progress(self) -> bool:
        """Whether the session has a transaction open, as the server said in
        its last reply (the TXN_IN_PROGRESS bit of the call status, #2456).
        On 8i, the status's no-transaction flag says it, and on a 9i session
        with ``oall8=True`` the native form's call status does (PROTOCOL.md
        §19.12), as thin OALL8's does in 9i's default form. 9i's compact form
        (``thin_oall8=False``) carries neither, so there it is not
        available."""
        if self.field_version < FIELD_VERSION_10_2 and not isinstance(
            self._dialect, (O8iDialect, Fv2Oall8Dialect)
        ):
            raise NotSupportedError(
                'transaction_in_progress is not available on Oracle 9i '
                'without oall8=True'
            )
        return bool(
            self._call_status and self._call_status[0] & TNS_EOCS_FLAGS_TXN_IN_PROGRESS
        )

    def is_healthy(self) -> bool:
        """Whether the connection is usable, without a round trip (#2456).

        False once it is closed, its socket has failed or the server closed
        it, or the server's last reply ended the session (a killed session,
        an instance shutting down, a lost connection). A session ended
        server-side without a word, by a firewall or a kill not yet reported,
        only shows on the next call: use ``ping()`` to find out for sure."""
        if self.conn_state != CONN_STATE_AUTHENTICATED:
            return False
        if getattr(self, '_session_shutdown', False):
            return False
        if self._call_status[1:2] and self._call_status[1] in _SESSION_ENDED:
            return False
        return self._socket_open()

    def _absorb_session_keywords(self) -> None:
        # Take the session state the last reply reported (#1776).
        Keywords = self._session_keywords
        if TNS_KEYWORD_NUM_TXN_PRIORITY in Keywords:
            Priority = Keywords[TNS_KEYWORD_NUM_TXN_PRIORITY]
            self._txn_priority = None if isinstance(Priority, bytes) else Priority
        if SESSION_KEYWORD_POOLED_SERVER in Keywords:
            # A DRCP pooled server answered (#2544): a session return came.
            self._pooled_server = True
        Ltxid = Keywords.get(SESSION_KEYWORD_LTXID)
        if isinstance(Ltxid, bytes):
            # A service with COMMIT_OUTCOME on reported the logical
            # transaction id (#2650).
            self._ltxid = Ltxid
        Keywords.clear()

    @property
    def ltxid(self) -> bytes:
        """The session's logical transaction id, for Transaction Guard (#2650):
        the latest one the server reported, at login and after each call that
        starts or ends a transaction. Pass it to
        ``DBMS_APP_CONT.GET_LTXID_OUTCOME`` from another session to learn
        whether the transaction committed. ``b''`` when the service doesn't
        have COMMIT_OUTCOME on, and before Oracle 12.1. InterfaceError on a
        connection that isn't open."""
        if self.conn_state != CONN_STATE_AUTHENTICATED:
            raise InterfaceError('ltxid needs an open connection')
        return self._ltxid

    @property
    def internal_name(self) -> str | None:
        """The internal database name a two-phase commit branch is logged
        with, sent with each switch of a branch from Oracle 11.1 on; ``None``
        until set. As python-oracledb's (#3019). InterfaceError on a connection
        that isn't open."""
        return self._tpc_name('internal_name')

    @internal_name.setter
    def internal_name(self, value: str | None) -> None:
        self._set_tpc_name('internal_name', value)

    @property
    def external_name(self) -> str | None:
        """The external database id a two-phase commit branch is logged with,
        sent with each switch of a branch from Oracle 11.1 on; ``None`` until
        set. As python-oracledb's (#3019). InterfaceError on a connection that
        isn't open."""
        return self._tpc_name('external_name')

    @external_name.setter
    def external_name(self, value: str | None) -> None:
        self._set_tpc_name('external_name', value)

    def _tpc_name(self, attribute: str) -> str | None:
        if self.conn_state != CONN_STATE_AUTHENTICATED:
            raise InterfaceError(f'{attribute} needs an open connection')
        return self._tpc_names[attribute]

    def _set_tpc_name(self, attribute: str, value: str | None) -> None:
        # Their lengths are the server's to check: 11.1 refuses an internal
        # name past 16 bytes at the switch (ORA-00162, which calls it the
        # external dbid, to OCI too), 11.2 to 23ai take any.
        if self.conn_state != CONN_STATE_AUTHENTICATED:
            raise InterfaceError(f'{attribute} needs an open connection')
        if value is not None and not isinstance(value, str):
            raise TypeError(f'{attribute} must be a str or None')
        self._tpc_names[attribute] = value

    def _tpc_switch_names(self) -> tuple[bytes | None, bytes | None]:
        # The names a branch switch carries, as python-oracledb encodes them.
        Internal = self._tpc_names['internal_name']
        External = self._tpc_names['external_name']
        return (
            None if Internal is None else Internal.encode(),
            None if External is None else External.encode(),
        )

    def _require_txn_priority(self) -> None:
        if not self._supports_txn_priority():
            raise NotSupportedError(
                'the database does not support transaction priority '
                '(requires Oracle 23ai or later)'
            )

    @property
    def transaction_priority(self) -> TransactionPriority | None:
        """The session's priority for 23ai's priority transactions (#1776), as
        the server last reported it: at login, after a change, and after an
        ``ALTER SESSION SET TXN_PRIORITY``. Setting it sends the change with the
        next call; ``''``, ``None`` or ``TransactionPriority.DEFAULT`` restores the
        database's default. NotSupportedError before 23ai."""
        self._require_txn_priority()
        if not self._txn_priority:
            return None
        return TransactionPriority[self._txn_priority.upper()]

    @transaction_priority.setter
    def transaction_priority(self, value: str | TransactionPriority | None) -> None:
        Priority = _transaction_priority(value)
        self._require_txn_priority()
        self._txn_priority = Priority.value
        self._txn_priority_pending = Priority.value

    def _flush_alter_session_bytes(self) -> bytes:
        # One-shot ALTER SESSION piggyback for a changed priority (#1776).
        if self._txn_priority_pending is None:
            return b''
        Bytes = encode_alter_session_piggyback(
            self._next_seq(), self.field_version, self._txn_priority_pending
        )
        self._txn_priority_pending = None
        return Bytes

    def _flush_end_user_sec_bytes(self) -> bytes:
        # func-205 piggyback re-sent in front of every call while a context is
        # set (#460). Empty when none is set.
        if self._end_user_sec_context is None:
            return b''
        Seq = self._next_seq()
        return encode_end_user_sec_piggyback(
            Seq, self.field_version, self._end_user_sec_context
        )

    def set_end_user_security_context(self, context: EndUserSecurityContext) -> None:
        """Attach an end-user security context to the connection (#460).

        Once set, the context is sent (as a func-205 piggyback) in front of every
        subsequent database operation until :meth:`clear_end_user_security_context`
        is called. Build ``context`` with
        :func:`seerdb.create_end_user_security_context`.

        The reference thin client restricts this feature to TLS (tcps)
        transports and to servers that advertise it (Oracle 26ai and later), and
        seerdb mirrors both guards.
        """
        if not isinstance(context, EndUserSecurityContext):
            raise TypeError('expecting an EndUserSecurityContext instance')
        if not self.ssl:
            raise ProgrammingError(
                'end_user_security_context requires use of the tcps protocol'
            )
        if not self._supports_end_user_sec():
            raise NotSupportedError(
                'the database does not support end-user security context '
                '(requires Oracle 26ai or later)'
            )
        self._end_user_sec_context = context.oson_bytes

    def clear_end_user_security_context(self) -> None:
        """Clear any end-user security context previously set on the connection
        (#460), reverting to operations without an attached context."""
        self._end_user_sec_context = None

    def _take_app_context(self) -> dict:
        # What changed since the last call, for a dialect that sends it itself
        # (a pooled 11g session's, #2466), and forgotten as it is sent.
        (Changed, self._app_context) = (self._app_context, {})
        return Changed

    def _flush_app_context_bytes(self) -> bytes:
        # One func-154 piggyback per namespace changed since the last call
        # (#1775), each sent once. Empty when nothing changed.
        Out = b''
        for Namespace, Entries in self._app_context.items():
            Out += encode_app_context_piggyback(
                self._next_seq(),
                self.field_version,
                Namespace.encode('utf-8'),
                [(K.encode('utf-8'), V.encode('utf-8')) for K, V in Entries.items()],
            )
        self._app_context = {}
        return Out

    def _check_app_context(self, namespace: str) -> None:
        if not isinstance(namespace, str) or not namespace:
            raise ValueError('application context namespace must be a non-empty string')
        # 8i and 9i accept the piggyback and ignore it, so a context set there
        # would silently never take effect (#1775).
        if self._server_below_10_2():
            raise NotSupportedError('application context requires Oracle 10g or later')

    def set_app_context(self, namespace: str, **values: str) -> None:
        """Set attributes of an application context namespace (#1775), as
        ``DBMS_SESSION.SET_CONTEXT`` would, without a round trip of its own: the
        change is sent with the next call. Repeated calls before that call
        accumulate. ``CLIENTCONTEXT`` is the namespace any session may set;
        another needs a context created for it, and the next call fails with
        ORA-28267 when the session may not set it."""
        self._check_app_context(namespace)
        if not values:
            raise ValueError(
                'application context must contain at least one key/value pair'
            )
        for Key, Value in values.items():
            if not isinstance(Value, str):
                raise TypeError('application context values must be strings')
            for What, Text, Limit in (
                ('key', Key, APP_CONTEXT_KEY_MAX_LEN),
                ('value', Value, APP_CONTEXT_VALUE_MAX_LEN),
            ):
                Length = len(Text.encode('utf-8'))
                if Length > Limit:
                    raise ValueError(
                        f'application context {What} length ({Length} bytes) '
                        f'exceeds the maximum allowed ({Limit} bytes)'
                    )
        self._app_context.setdefault(namespace, {}).update(values)

    def clear_app_context(self, namespace: str) -> None:
        """Clear every attribute of an application context namespace (#1775), as
        ``DBMS_SESSION.CLEAR_CONTEXT`` would; sent with the next call, and
        replacing any attributes set for it since the last one."""
        self._check_app_context(namespace)
        self._app_context[namespace] = {}

    def _supports_request_boundaries(self) -> bool:
        # Explicit request boundaries need a compile-cap bit AND a runtime-cap
        # bit (#464).
        Cc = self._server_compile_caps
        Rc = self._server_runtime_caps
        return (
            len(Cc) > CCAP_TTC4
            and bool(Cc[CCAP_TTC4] & CCAP_TTC4_EXPLICIT_BOUNDARY)
            and len(Rc) > RCAP_TTC
            and bool(Rc[RCAP_TTC] & RCAP_TTC_SESSION_STATE_OPS)
        )

    def _flush_session_state_bytes(self) -> bytes:
        # One-shot request-boundary piggyback (#464). Empty when nothing armed.
        if self._session_state_desired == 0:
            return b''
        Seq = self._next_seq()
        Data = encode_session_state_piggyback(
            Seq, self.field_version, self._session_state_desired
        )
        self._session_state_desired = 0
        return Data

    def _begin_request(self) -> None:
        # Arm a REQUEST_BEGIN marker for a pooled logical request (#464).
        if self._supports_request_boundaries():
            self._session_state_desired = TNS_SESSION_STATE_REQUEST_BEGIN
            self._in_request = True

    def _fetch_by_execute_bytes(self, CursorId: int) -> bytes:
        # One batch from a cursor the client holds no SQL for -- a nested
        # cursor's or a REF CURSOR's -- as a FETCH-only OALL8 on its id, which
        # is how oracledb-thin and OCI fetch one. A TTI_FETCH works on 23ai, but
        # 10g-21c answer it with each CURSOR column of the rows cut to its id,
        # with no inline describe, so a cursor nested in one is unreadable
        # (#1462). No piggybacks, as a TTI_FETCH carries none: the cursor-close
        # queue may hold this cursor's parent, and closing the parent first
        # closes this one too.
        Query = {
            'type': 'select',
            'auto': 0,
            'fetch': self.fetch,
            'server_version': self.server_version,
            'cursor': CursorId,
            'query': '',
            'bind': [],
            'batch': [],
            'def': [],
            'batcherrors': None,
            'arraydmlrowcounts': None,
            'return_binds': None,
            'fetch_only': True,
        }
        return encode_dictionary(self._make_dict(DictionaryType.exec, query=Query))

    # --- Reading a reply -----------------------------------------------------

    def _reply(self, Acc: tuple | None = None) -> Generator[object, Any, object]:
        # A call's reply, as a generator each connection's _run_io drives
        # (#2919). Acc seeds the decoder context (Cursor, RowFormat, Rows). The
        # default `(None, None, [])` is right for any response that starts
        # with a DCB (which sets RowFormat for the subsequent RXDs). FETCH
        # responses skip the DCB and need the prior RowFormat passed in.
        from seerdb.common.tns import (
            FLUSH_OUT_BINDS,
            MAX_FLUSH_OUT_BINDS,
            decode_packet,
        )

        if Acc is None:
            Acc = (None, None, [])
        for _ in range(MAX_FLUSH_OUT_BINDS + 1):
            # Receive the next DATA packet, transparently completing any server
            # break/reset handshake (#45). _next_data_packet sends a single reset
            # per break episode and drains the rest, so a cancelled/errored call
            # no longer storms the line or discards the trailing error/result.
            Received = yield _READ
            if Received is False:
                raise connection_closed('the call')
            (Type, Packet) = Received
            if Type != TNS_DATA:
                raise InternalError(f'unexpected response type: {Type!r}')
            # Rows decode into the caller's list in place; a decode retried on
            # more bytes starts from the rows it began with.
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
                    # The reply runs on in a packet not read yet: recv() cannot
                    # tell where a reply ends on a server that does not flag it,
                    # and an encrypting one writes packet by packet (#1845).
                    if Rows is not None:
                        del Rows[Kept:]
                    Packet += yield _ReadOn(Short)
            self._absorb_session_keywords()
            if Result != FLUSH_OUT_BINDS:
                return Result
            # A flush-out-binds request, not a result: echo the token back and
            # read on for the response it is standing in front of (§6.9, #697).
            yield Send(encode_flush_echo())
        raise InterfaceError('server kept asking to flush out binds')

    def _fetch_rows(
        self, CursorId: int, Rows: int | None = None, RowFormat: list | None = None
    ) -> Generator[object, Any, object]:
        # A TTI_FETCH call and its reply, for _run_io (#2919). FETCH responses
        # carry RXH / RXD / OER but no DCB — the column metadata was already
        # established during the original EXEC. Seed the decoder Acc with the
        # prior RowFormat so the per-row DALC parser knows how many columns to
        # read.
        if Rows is None:
            Rows = self.fetch
        yield Send(
            encode_dictionary(
                self._make_dict(DictionaryType.fetch, cursor=CursorId, fetch=Rows)
            )
        )
        return (yield from self._reply(Acc=(None, RowFormat, [])))

    def _drain_rows(self, Result: object) -> Generator[object, Any, object]:
        # An execute's result with the rest of its rows fetched, for _run_io
        # (#2919). The EXEC response either bundles all rows inline (small
        # SELECTs, all DDL/DML) or only returns column metadata and signals
        # "more on this cursor" via OER.call_status == 1. In the latter case
        # the client is expected to issue follow-up TTI_FETCH calls until the
        # server returns ORA-01403 (end-of-fetch). This applies to any large
        # result set and to *every* SELECT that touches a LOB column,
        # regardless of size — see docs/PROTOCOL.md §5.2.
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
        # No row format means there's nothing further to fetch (DDL / DML
        # responses), and CursorId == 0 means no cursor to fetch from.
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
                    # Bit-vector (BVC) duplicate-column detection is per fetch
                    # response, and each continuation batch decodes with an empty
                    # row list — so seed the last row fetched so far. Without it,
                    # a column the server elides as "same as previous row" in the
                    # first row of a continuation batch decodes as None instead of
                    # the carried value (#326).
                    set_decode_prev_row(AllRows[-1] if AllRows else None)
                    FetchResult = yield from self._fetch_rows(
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
        # Hide the ORA-01403 sentinel from callers; it was an internal protocol
        # marker, not a user-visible error -- but ONLY for a statement that
        # fetches. A `SELECT ... INTO` inside a PL/SQL block that matches no row
        # raises ORA-01403 as a real error, and this mask swallowed it: the
        # block came back a silent success and the caller's OUT variable simply
        # stayed None, with the reason sitting unread in the message field
        # (#1039). A result set is what makes the code a sentinel, so RowFormat
        # is the test -- nothing can be at the end of a fetch that never had
        # rows to fetch.
        if OraCode == ORA_NO_DATA_FOUND and RowFormat:
            OraCode = 0
        return (CallStatus, OraCode, CursorId, RetFormat, AllRows) + tuple(Tail)

    # --- Pipelining (#158) ---------------------------------------------------

    def _encode_pipeline_op(self, Op, TokenNum: int) -> tuple[bytes, list]:
        # Build one pipelined op's exec request (token-tagged, no cursor cache)
        # and return (Data, Bind). FETCH ops set a prefetch large enough to pull
        # their rows inline in the execute response (the pipelined burst can't
        # interleave follow-up TTI_FETCH calls); any overflow is drained
        # serially after the burst.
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

    def _pipeline_burst(self, Ops) -> tuple[bytes, list[tuple[bytes, list]], bytes]:
        # A pipeline's burst (#158): the begin-pipeline piggyback, each op's
        # (Data, Bind) with tokens 1..N, and the end-pipeline message. The
        # begin piggyback takes the first seq and shares op 1's token; each op
        # then claims its own seq via _make_dict. The wire always runs in
        # CONTINUE_ON_ERROR mode so the server returns a response for every op
        # (no partial-burst desync); the caller enforces its abort semantics.
        BeginSeq = self._next_seq()
        Built = [self._encode_pipeline_op(Op, K) for K, Op in enumerate(Ops, start=1)]
        EndSeq = self._next_seq()
        Begin = encode_pipeline_begin(
            BeginSeq, self.field_version, 1, TNS_PIPELINE_MODE_CONTINUE_ON_ERROR
        )
        return (Begin, Built, encode_pipeline_end(EndSeq, self.field_version))

    def _decode_pipeline_reply(self, Body: bytes, Bind: list) -> object:
        # One op's response, read whole by _pipeline_recv_response.
        set_decode_dml_rowcounts(False)
        set_decode_return_binds(None)
        return decode_packet(
            Body,
            (None, None, [], Bind),
            self.field_version,
            self._server_field_version(),
        )

    def _pipeline_op_packets(
        self, Data: bytes, FinalFlags: int, FirstFlags: int = 0
    ) -> list[bytes]:
        # One pipelined op's request as DATA packet(s): an oversized op
        # fragments at the SDU with the 0x0020 "more" flag, the final fragment
        # carries FinalFlags (END_OF_REQUEST), and the very first packet of the
        # whole burst additionally carries FirstFlags (BEGIN_PIPELINE).
        # Under native encryption each fragment is encrypted + MAC'd, so it takes
        # the plaintext the cipher's padding and MAC leave room for (#1849).
        Ano = self._ano if self._ano is not None and self._ano.active else None
        BodyMax = self.sdu - 64 if Ano is not None else self.sdu - 10
        Packets = []
        First = True
        while len(Data) > BodyMax:
            Flags = TNS_DATA_FLAGS_MORE | (FirstFlags if First else 0)
            Chunk = Data[:BodyMax] if Ano is None else Ano.wrap(Data[:BodyMax])
            Packets.append(encode_data_packet(Chunk, Flags, self._large_packets))
            Data = Data[BodyMax:]
            First = False
        Flags = FinalFlags | (FirstFlags if First else 0)
        Chunk = Data if Ano is None else Ano.wrap(Data)
        Packets.append(encode_data_packet(Chunk, Flags, self._large_packets))
        return Packets

    def _pipeline_reply(self) -> Generator[object, Any, bytes]:
        # Read exactly one op's response (TOKEN + body + EOR) as a single
        # response unit, buffering any following op responses in self._pending.
        # The connection's normal recv() coalesces consecutive complete packets
        # into one blob -- fatal here, since each op response must be decoded on
        # its own -- so the pipelined read assembles packets directly and stops
        # at the first response-final packet.
        Body = b''
        while True:
            if len(self._pending) >= 8:
                (Flag, Type, Chunk, Rest) = assemble_packet(
                    self._pending, self.sdu, self._large_packets
                )
                if Chunk is not None:
                    self._pending = Rest if Rest is not None else b''
                    if Type == TNS_MARKER:
                        # A pipelined op that errors makes the server interject a
                        # bare break marker (01 00 01) between op responses -- but
                        # it does NOT wait for a reset and keeps streaming the
                        # remaining responses, so (unlike #45) skip the marker
                        # silently and read on to the erroring op's real response.
                        continue
                    if self._ano is not None and self._ano.active:
                        # Each DATA packet is its own encrypt + MAC unit (#437);
                        # this reader assembles packets itself, so it decrypts
                        # them itself (#1849).
                        Chunk = self._ano.unwrap(Chunk)
                    Body += Chunk
                    if Flag:
                        return Body
                    continue
            More = yield _RECV_RAW
            if not More:
                raise OperationalError('connection closed during pipeline read')
            self._pending = self._pending + More

    def _pipeline_replies(
        self, Built: list[tuple[bytes, list]]
    ) -> Generator[object, Any, list]:
        # Read every op's response before any draining, so no follow-up
        # TTI_FETCH is interleaved with the queued responses. The end-pipeline
        # message (func 200) draws its own terminating response after the N op
        # responses; read and discard it so the next call on this connection is
        # not left reading a stale packet.
        Raw = []
        for _Data, Bind in Built:
            Body = yield from self._pipeline_reply()
            Raw.append(self._decode_pipeline_reply(Body, Bind))
        yield from self._pipeline_reply()
        return Raw

    # --- Request-dictionary builder ----------------------------------------

    def _make_dict(self, Type: DictionaryType, **extra) -> dict:
        d = {
            'env': {
                'host': self.host,
                'port': self.port,
                'user': self.user,
                'proxy_user': self.proxy_user,
                'cclass': self.cclass,
                'purity': self.purity,
                'server_type': self.server_type,
                'instance_name': self._instance_name_requested,
                'expire_time': self.expire_time,
                'use_sni': self.use_sni,
                'pool_boundary': self.pool_boundary,
                'password': self.password,
                'sid': self.sid,
                'service_name': self.service_name,
                'ssl': self.ssl,
                'socket_options': self.socket_options,
                'conn_state': self.conn_state,
                'timeout': self.timeout,
                'autocommit': self.autocommit,
                'fetch': self.fetch,
                'role': self.role,
                'charset': self.charset,
                'prelim': self.prelim,
                'app_name': self.app_name,
                # The banner reported as v$session_connect_info.client_driver.
                # None keeps seerdb's own (#826).
                'driver_name': self.driver_name,
                'edition': self.edition,
                # Session identity recorded in v$session (#826). Each is
                # None unless the caller set it, and encode_dictionary_sess
                # falls back to what this process actually is.
                'program': self.program,
                'machine': self.machine,
                'terminal': self.terminal,
                'osuser': self.osuser,
            },
            'sdu': self.sdu,
            'type': Type,
            'req': self.charset,
            'seq': self._next_seq(),
            'field_version': self.field_version,
            'oall8': getattr(self, '_oall8', False),
            # A thin OALL8 session to 9.2 writes 9.2's OALL8 (#2768).
            'server_field_version': self._server_field_version(),
            # The native 11g login (#2466) sends the OCI banner in its PRO.
            'oci_banner': getattr(self, '_native11', False),
            'max_string_size': max_string_size(self._server_runtime_caps),
            'supports_eor': self._supports_eor,
            # The priority the login's ALTER SESSION asks for (#1776).
            'txn_priority': self._login_txn_priority(),
        }
        d.update(extra)
        return d

    # --- TLS wallet / ANO encryption helpers -------------------------------

    def _apply_wallet(
        self,
        WalletLocation: str | None,
        WalletPassword: str | None,
        ConfigDir: str | None,
        Dsn: str | None,
    ) -> None:
        # Resolve an Oracle wallet into connect parameters + a client SSLContext
        # (#127). Imported lazily so the `cryptography` dependency is only needed
        # when a wallet connection is actually requested.
        from seerdb.client import wallet as _wallet

        Location = WalletLocation or ConfigDir
        if not Location:
            raise _wallet.WalletError('wallet_location or config_dir is required')
        Wal = _wallet.open_wallet(Location, WalletPassword, Dsn)
        Info = Wal.connect
        if Info is not None:
            # What the alias names wins over host / port / service_name passed
            # beside it, as in python-oracledb and as an Easy Connect dsn does
            # (#1975, #1972).
            self.host = Info.host
            self.port = Info.port
            if Info.service_name:
                (self.service_name, self.sid) = (Info.service_name, '')
            elif Info.sid:
                (self.service_name, self.sid) = ('', Info.sid)
            if Info.dn_match and Info.server_dn:
                self._wallet_server_dn = Info.server_dn
        self.ssl = _wallet.build_client_context(Wal)

    def _sni(self) -> str | None:
        # The TLS server name use_sni sends (#2467), as python-oracledb writes
        # it: S, the service's length and name, the server type's initial after
        # T1 when one is asked for, then V3 and the TNS version. None without
        # use_sni or a service name, when the host goes as usual.
        if not self.use_sni or not self.service_name:
            return None
        Kind = f'.T1.{self.server_type[0]}' if self.server_type else ''
        return (
            f'S{len(self.service_name)}.{self.service_name}{Kind}.V3.{TNS_VERSION_23_1}'
        )

    def _check_server_host(self, PeerCert: dict | None) -> None:
        # With use_sni the TLS server name is not the host, so the stdlib's
        # hostname check is off for it and the host is matched here, against
        # the certificate's names (#2467).
        import ssl as _ssl

        if not certificate_names_host(PeerCert, self.host):
            raise _ssl.SSLCertVerificationError(
                f'the server certificate does not name the host {self.host!r}'
            )

    def _check_server_dn(self, PeerCert: dict | None) -> None:
        # Oracle SSL_SERVER_DN_MATCH (#127): the server is authenticated by its
        # certificate subject DN, not its hostname. The chain was already
        # verified by the TLS stack against the wallet CA; here we assert the DN.
        if self._wallet_server_dn is None:
            return
        import ssl as _ssl

        from seerdb.client import wallet as _wallet

        if not _wallet.server_dn_matches(self._wallet_server_dn, PeerCert):
            raise _ssl.SSLError(
                f'server certificate DN does not match {self._wallet_server_dn!r}'
            )

    def _encode_ano_packet(self, Data: bytes) -> tuple[bytes, bytes | None]:
        # One encrypted TNS_DATA fragment (#437); shared with the Mirror's
        # PacketStream._write_data_ano via encode_ano_fragment.
        assert self._ano is not None  # only called while the ANO cipher is active
        return encode_ano_fragment(Data, self.sdu, self._ano, self._large_packets)

    def _rederive_ano_after_reset(self) -> None:
        # The client answered the server's break with its reset marker: an
        # in-band error report. The server re-derives its data-integrity
        # keystreams at this point and so must we, before the error that follows
        # is unwrapped; otherwise that packet fails its MAC and the session is
        # lost at its first error (#1345, PROTOCOL.md 33.6).
        if self._ano is not None:
            self._ano.rederive()

    # --- Capability / dialect / misc pure helpers --------------------------

    def _nego_cache_key(self) -> tuple[str, int, str]:
        # Identify the connection target for the negotiation cache (#438).
        return (self.host, self.port, self.service_name or self.sid or '')

    # --- 9.2 over thin OALL8 (#2768) --------------------------------------
    # By default (unless `thin_oall8=False` or `oall8=True`, #2768) a 9.2
    # session logs in as the compact one does, then
    # speaks 10g's thin path: ojdbc6 11.2 does so, and 9.2 answers it with the
    # call status (transaction state) and binds PL/SQL index-by tables. The
    # session runs at field version 10.2, so the client takes 10g's paths; the
    # decoders tell 9.2's replies by the server's field version, which stays 2.
    _thin_oall8: bool = False
    _thin92: bool = False
    # Its LOB calls go in 9.2's own LOBOPS, the compact dialect's (#2768).
    _thin92_lobs: object = None

    def _server_below_10_2(self) -> bool:
        # Whether the SERVER predates 10.2, for what 9.2 itself lacks: its own
        # field version, which a thin OALL8 session to 9.2 runs above (#2768).
        return self._server_field_version() < FIELD_VERSION_10_2

    def _aq_refused(self, payload_type) -> bool:
        # Whether connection.queue() refuses a queue below 12.1. A 10g or 11g
        # session takes a RAW or an object queue, thin (#2697, #2702, #2708) or
        # in OCI 11.2's native form, dedicated or pooled (#2805); so do a thin
        # OALL8 one to 9.2, in the form JDBC thin 11.2 sends 9.2, a native one
        # to 9.2 (`oall8`) and an 8i one, in OCI 9.2's (#2805). A JSON payload
        # is measured from 12.1 only. On 9i's compact form, DBMS_AQ from PL/SQL
        # is the route.
        from seerdb.common.datatypes import JSON

        Native = bool(self._aq_form())
        return self.field_version < FIELD_VERSION_12_1 and (
            payload_type is JSON
            or (getattr(self, '_dialect', None) is not None and not Native)
            or (self._server_below_10_2() and not self._thin92 and not Native)
        )

    def _aq_form(self) -> str:
        # The native form a session's AQ calls take (encode_aq_enq's `Form`):
        # OCI 11.2's on a native 10g or 11g session, at 11.1's widths to 11.1
        # (#3027), OCI 9.2's on a native 9.2 one and on 8i; none on a thin
        # session, whose calls are thin's.
        if getattr(self, '_native11', False):
            return 'o111' if self.field_version == FIELD_VERSION_11_1 else 'oci'
        Dialect = getattr(self, '_dialect', None)
        if isinstance(Dialect, O8iDialect):
            return 'o8i'
        if isinstance(Dialect, Fv2Oall8Dialect):
            return 'o9i'
        return ''

    def _scrolls_server_side(self) -> bool:
        # Whether a scrollable cursor scrolls on the server (#181): on a session
        # at 10.2 or later, a thin OALL8 one to 9.2 included, or in a dialect's
        # own form, 9.2's native OALL8 one's (#2809). 9i's ALL7 form keeps the
        # buffered scroll (#161).
        return self.field_version >= FIELD_VERSION_10_2 or dialect_scrolls(
            self._dialect
        )

    def _scroll_request(self, Orientation: int, Position: int) -> tuple[int, int]:
        # A scroll re-execute's orientation and position (#181), as the server
        # reads them: 9.2 as OCI 9.2 sends them (oci92_scroll, #2809).
        from seerdb.common.tns import oci92_scroll

        if self._server_below_10_2():
            return oci92_scroll(Orientation, Position)
        return (Orientation, Position)

    def _scroll_fetch_rows(self, Orientation: int, Fetch: int) -> int:
        # The rows a scroll re-execute asks for. 9.2 reports the last row's
        # number only when LAST asks for one row: asked for more, it sends the
        # row and ORA-01403, with no return parameters (#2809).
        from seerdb.common.tns_consts import TNS_FETCH_ORIENTATION_LAST

        if self._server_below_10_2() and Orientation == TNS_FETCH_ORIENTATION_LAST:
            return 1
        return Fetch

    def _scroll_row_count(
        self,
        Orientation: int,
        Position: int,
        Rows: list,
        ServerRowCount: int,
        Params: list[int],
    ) -> int:
        # The absolute number of the batch's last row, which places the scroll
        # window (#181). 10.2 and later report it in the status. 9.2 reports the
        # rows fetched so far on the cursor there instead, so the window is
        # placed from the row asked for, and LAST's from its return parameters
        # (#2809).
        from seerdb.common.tns_consts import TNS_FETCH_ORIENTATION_LAST

        if not self._server_below_10_2():
            return ServerRowCount
        if Orientation == TNS_FETCH_ORIENTATION_LAST:
            return Params[4] if len(Params) > 4 and Params[4] > 0 else ServerRowCount
        return Position + len(Rows) - 1 if Rows else 0

    def _tpc_field_version(self) -> int:
        # The field version a transaction switch goes at: the server's own when
        # it is below the session's, as a thin OALL8 session's to 9.2 is, whose
        # switch has no 10g fields (#2768).
        return min(self.field_version, self._server_field_version())

    def _lob_dialect(self):
        # The dialect that serves a LOB object's calls: the session's own, or a
        # thin OALL8 session's compact one, which 9.2 answers with the call
        # status in front of each status.
        return self._dialect if self._dialect is not None else self._thin92_lobs

    def _thin92_wanted(self) -> bool:
        # Asked for, and the server is a 9.2 the compact dialect would serve.
        from seerdb.client.dialect import Fv2Dialect

        return (
            self._thin_oall8
            and self.field_version < FIELD_VERSION_10_2
            and isinstance(self._dialect, Fv2Dialect)
        )

    def _dty_dict(self) -> dict:
        # The DTY's dictionary: a thin OALL8 session to 9.2 sends 10g's type
        # table with ojdbc6's caps.
        Dictionary = self._make_dict(DictionaryType.dty)
        if self._thin92_wanted():
            Dictionary['field_version'] = FIELD_VERSION_10_2
            Dictionary['thin92_dty'] = True
        return Dictionary

    def _thin92_begin(self) -> None:
        # Logged in: from here a thin OALL8 session to 9.2 takes 10g's path.
        if self._thin92_wanted():
            self._thin92_lobs = self._dialect
            self.field_version = FIELD_VERSION_10_2
            self._dialect = None
            self._thin92 = True

    def _select_dialect(self, is_8i: bool = False) -> None:
        # Pick the wire dialect once the negotiated version is final — the single
        # discriminator the rest of the driver reads (#369). 8i and 9i both
        # advertise fv2, so the 8i banner (passed in) is what tells them apart;
        # modern (10g->23ai) keeps _dialect None and takes the TTI_ALL8 path.
        if is_8i:
            self._dialect = O8iDialect(self._next_seq)
            # A temporary LOB is made in the database's charset (#2803).
            self._dialect._db_charset = getattr(self, '_server_charset', None)
            self._dialect._db_ncharset = getattr(self, '_server_ncharset', None)
        elif getattr(self, '_native11', False):
            # A pooled 11g session speaks the native form throughout (#2466),
            # as a dedicated 11g or 10g one does with `oall8` (#2463, #2518).
            self._dialect = Oci11Dialect(
                self._next_seq,
                self._native11_session,
                self._native11_call_status,
                self._take_app_context,
                self.field_version,
                self._take_end_to_end,
                getattr(self, 'server_type', None) != 'pooled',
            )
        elif self.field_version < FIELD_VERSION_10_2:
            # The 9i OALL8 opt-in (#716) speaks the native 64-bit request form;
            # the default 9i path speaks the compact TTI_ALL7.
            self._dialect = (
                Fv2Oall8Dialect(
                    self._next_seq,
                    getattr(self, '_server_charset', None),
                    getattr(self, '_server_ncharset', None),
                    self._take_end_to_end,
                )
                if getattr(self, '_oall8', False)
                else Fv2Dialect()
            )
            if isinstance(self._dialect, Fv2Dialect):
                self._dialect._db_charset = getattr(self, '_server_charset', None)
                self._dialect._db_ncharset = getattr(self, '_server_ncharset', None)
        else:
            self._dialect = None

    def _fv2_raise_for_error(self, Packet: bytes) -> None:
        # Thin delegate to the shared colorless helper — still used by the inline
        # 8i methods until they migrate to a dialect (#369).
        from seerdb.client.dialect import fv2_raise_for_error

        fv2_raise_for_error(Packet)

    def _check_sessionless_support(self) -> None:
        if self.field_version < FIELD_VERSION_23_1:
            raise NotSupportedError(
                'sessionless transactions require an Oracle 23ai+ server'
            )

    def _pipeline_wire_eligible(self, pipeline) -> bool:
        # The single-round-trip wire path (#158) needs end-of-response framing
        # (23ai) and covers only the exec-family ops, whose token framing is
        # verified against a capture. A pipeline with a commit / callproc /
        # callfunc op runs serially instead (correct results, no optimisation).
        from seerdb.client.pipeline import PipelineOpType as T

        WireOps = (T.EXECUTE, T.EXECUTE_MANY, T.FETCH_ONE, T.FETCH_MANY, T.FETCH_ALL)
        if not self._supports_eor or not pipeline.operations:
            return False
        return all(Op.op_type in WireOps for Op in pipeline.operations)

    def _on_call_timeout(self) -> None:
        # call_timeout timer callback: flag the timeout and break the call. A
        # server that does not answer the break within call_timeout again has
        # the connection dropped, as python-oracledb drops it (#1570).
        self._timed_out = True
        self._send_break()
        self._arm_break_deadline()

    # --- Statement cache / call-timeout / cancel ---------------------------

    @property
    def stmtcachesize(self) -> int:
        """Number of server-side cursors kept in the statement cache (PEP 249
        extension / oracledb-compatible). Setting it smaller evicts the oldest
        entries immediately; 0 disables caching."""
        return self._cursor_cache_max

    @stmtcachesize.setter
    def stmtcachesize(self, value: int) -> None:
        self._cursor_cache_max = max(0, int(value))
        while len(self._cursor_cache) > self._cursor_cache_max:
            Oldest = next(iter(self._cursor_cache))
            self._cursor_cache.pop(Oldest, None)

    @property
    def call_timeout(self) -> int:
        """Per-call timeout in milliseconds (0 = none). A call that runs longer
        is interrupted with an in-band break and raises a timeout error
        (#123/#144, oracledb-compatible)."""
        return self._call_timeout

    @call_timeout.setter
    def call_timeout(self, value: int) -> None:
        self._call_timeout = max(0, int(value or 0))

    def cancel(self) -> None:
        """Interrupt the call currently executing on this connection (#123/#144).

        Sends a break (an out-of-band urgent byte when the server advertised
        attention support, otherwise an in-band INTERRUPT marker); the thread
        blocked in the call drains the server's interrupt response and raises
        ORA-01013. Safe to call from another thread (e.g. a timer/signal)."""
        self._send_break()

    @property
    def version(self) -> str | None:
        """Server version as a dotted release string (e.g. '11.2.0.2.0'), or
        None before authentication. Decoded from the packed AUTH_VERSION_NO the
        server returns at logon; oracledb-compatible."""
        return format_release(self.server_version)

    def xid(self, format_id: int, global_transaction_id, branch_qualifier) -> Xid:
        """Build a global transaction id (Xid) for the TPC methods."""
        from seerdb.client.connection import Xid

        return Xid(format_id, global_transaction_id, branch_qualifier)

    # --- TIMESTAMP WITH LOCAL TIME ZONE, as OCI hands it out (#2762) -------
    # Whether this session's LTZ values are shifted into the session's zone. The
    # passthrough Mirror's upstream sessions don't: their clients shift.
    _ltz_shift: bool = True
    # (DBTIMEZONE, SESSIONTIMEZONE) as tzinfos, read once and again after the
    # session's zone may have changed; None until then.
    _ltz_zones: tuple[datetime.tzinfo | None, datetime.tzinfo | None] | None = None

    def _ltz_needs_zones(self) -> bool:
        return self._ltz_shift and self._ltz_zones is None

    def _ltz_set_zones(self, Rows: list) -> None:
        (Db, Session) = Rows[0] if Rows else (None, None)
        self._ltz_zones = (_zone_tzinfo(Db), _zone_tzinfo(Session))

    def _ltz_note_statement(self, Sql: object) -> None:
        # An ALTER SESSION that sets the zone: read the zones again when next
        # needed. A logon trigger or PL/SQL that changes it goes unseen.
        if self._ltz_zones is not None and isinstance(Sql, str):
            if _SETS_TIME_ZONE.search(Sql):
                self._ltz_zones = None

    def _ltz_value(self, Value: object) -> object:
        """*Value* with every LTZ value in it as the session's wall clock.

        Rows (lists, tuples), objects and collections are walked; an object is
        updated in place. The zones must have been read, unless shifting is off.
        """
        from seerdb.common.dbobject import DbObject
        from seerdb.common.types import DbZoneDatetime

        if isinstance(Value, DbZoneDatetime):
            Plain = Value.plain()
            if not self._ltz_shift or self._ltz_zones is None:
                return Plain
            (Db, Session) = self._ltz_zones
            if Db is None or Session is None:
                return Plain
            try:
                return Plain.replace(tzinfo=Db).astimezone(Session).replace(tzinfo=None)
            except OverflowError:
                # Past year 9999 or before year 1 once shifted.
                return Plain
        if isinstance(Value, list):
            return [self._ltz_value(V) for V in Value]
        if isinstance(Value, tuple):
            return tuple(self._ltz_value(V) for V in Value)
        if isinstance(Value, DbObject):
            if Value._is_collection:
                Value._elements[:] = [self._ltz_value(V) for V in Value._elements]
            else:
                for Key, Attr in list(Value._attrs.items()):
                    Value._attrs[Key] = self._ltz_value(Attr)
        return Value

    def _ltz_vars(self, Bind: object) -> list:
        # The Vars of a bind whose values an OUT bind may have filled.
        from seerdb.common.datatypes import Var

        Values = Bind.values() if isinstance(Bind, dict) else Bind
        if not isinstance(Values, (list, tuple)):
            Values = list(Values) if hasattr(Values, '__iter__') else []
        return [V for V in Values if isinstance(V, Var)]

    def _ltz_present(self, Value: object) -> bool:
        # Whether a row, a value or a Var's value holds an LTZ value to shift:
        # top level, or anywhere in an object or a collection.
        from seerdb.common.dbobject import DbObject
        from seerdb.common.types import DbZoneDatetime

        if isinstance(Value, DbZoneDatetime):
            return True
        if isinstance(Value, (list, tuple)):
            return any(self._ltz_present(V) for V in Value)
        if isinstance(Value, DbObject):
            Inner = Value._elements if Value._is_collection else Value._attrs.values()
            return any(self._ltz_present(V) for V in Inner)
        return False

    def _rows(self, result: object) -> list:
        # The row block of an execute() result (execute is typed `object`); [] if
        # the result carries no rows.
        return (
            result[4]
            if isinstance(result, tuple) and len(result) > 4 and result[4]
            else []
        )

    def msgproperties(
        self,
        payload=None,
        correlation=None,
        delay=0,
        expiration=-1,
        priority=0,
        exceptionq=None,
        recipients=None,
    ):
        """Build a MessageProperties for enqueue."""
        from seerdb.client.aq import MessageProperties

        return MessageProperties(
            payload=payload,
            correlation=correlation,
            delay=delay,
            expiration=expiration,
            priority=priority,
            exceptionq=exceptionq,
            recipients=recipients,
        )

    def dialect_serves_lobs(self) -> bool:
        """Whether this session's pre-10g dialect serves a LOB object's calls
        itself -- 9i's LOBOPS form, persistent-LOB writes included (#2259)."""
        return dialect_lob_objects(self._lob_dialect())

    def _create_temp_request(self, is_blob: bool, csfrm: int) -> bytes:
        # A CREATE_TEMP: on a thin OALL8 session to 9.2, JDBC thin 11.2's form
        # there, in the database's charset -- its national one for an NCLOB
        # (#2803); else the thin form for the session's field version.
        from seerdb.common.tns import encode_dictionary, encode_thin92_create_temp
        from seerdb.common.tns_consts import AL32UTF8_CHARSET

        if self._thin92:
            Lobs = self._thin92_lobs
            Charset = getattr(
                Lobs, '_db_ncharset' if csfrm == 2 else '_db_charset', None
            )
            return encode_thin92_create_temp(
                self._next_seq(), is_blob, csfrm, Charset or AL32UTF8_CHARSET
            )
        return encode_dictionary(
            self._make_dict(
                DictionaryType.lobops, create_temp=True, is_blob=is_blob, csfrm=csfrm
            )
        )

    def _temp_lobs_by_lob_object(self) -> bool:
        # Whether a temporary LOB is written through the LOB object's write:
        # on a pooled 11g session, in its own form (#2466), and on a thin OALL8
        # session to 9.2, in 9.2's (#2803).
        return dialect_temp_lobs(self._dialect) or self._thin92

    def _created_temp_lob(self, Packet: bytes) -> bytes:
        # The new temporary LOB's locator from a CREATE_TEMP's reply, raising
        # the server's error: 9.2's, 10.2's and 11.2's form below 12.1 (#2803),
        # the Mirror's _CREATE_TEMP_RESPONSE from it (#2960), the status after
        # each checked. An empty locator is no LOB.
        from seerdb.common.exceptions import InternalError
        from seerdb.common.tns import (
            decode_create_temp_reply,
            decode_create_temp_response,
            decode_thin92_create_temp,
        )
        from seerdb.common.tns_consts import FIELD_VERSION_12_1

        Decode: Callable[[bytes], tuple[bytes | None, bytes]]
        if self._thin92:
            Decode = decode_thin92_create_temp
        elif self.field_version >= FIELD_VERSION_12_1:
            Decode = decode_create_temp_response
        else:
            Decode = decode_create_temp_reply
        (Locator, Status) = Decode(Packet)
        self._raise_lobops_error(Status)
        if not Locator:
            raise InternalError(
                f'unexpected CREATE_TEMP response: {Packet[:8].hex() if Packet else None!r}'
            )
        return Locator

    def _raise_lobops_error(self, Packet: bytes, Amount: bool = False) -> None:
        # Decode the OER trailing a content-free LOBOPS response and raise on a
        # real ORA error. decode_lobops_oer skips the RPA's binary locator and
        # matches the OER regardless of call status (which is 5, not 1,
        # immediately after a PL/SQL execute — the case that desynced the temp
        # LOB write following a temp-LOB-bind exec). `Amount`: the request sent
        # one, which the reply echoes after the locator (#2803).
        from seerdb.common.exceptions import ora_error
        from seerdb.common.tns import decode_lobops_oer

        (ErrCode, Message) = decode_lobops_oer(Packet, self.field_version, Amount)
        if ErrCode and ErrCode not in (0, ORA_NO_DATA_FOUND):
            raise ora_error(ErrCode, Message)

    # The 10g+ TTI_LOBOPS calls, as generators each connection's _run_io
    # answers (#2919). The 8i / 9i forms are the dialect's own, through _drive.

    def _lobops_reply(self, What: str) -> Generator[object, Any, bytes]:
        # One LOBOPS reply packet, or the connection closed as `What`.
        Received = yield _READ
        if Received is False:
            raise connection_closed(What)
        return Received[1]

    def _lobops_confirm(self, Amount: bool = False) -> Generator[object, Any, None]:
        # Drain a TTI_LOBOPS response that carries no content (WRITE / temp /
        # BFILE open-close ops): receive the RPA + OER packet and raise on a
        # non-zero ORA error. `Amount`: the request sent one, which the reply
        # echoes (#2803).
        Packet = yield from self._lobops_reply('LOBOPS')
        self._raise_lobops_error(Packet, Amount)

    def _lob_content(self, LocatorLen: int) -> Generator[object, Any, bytes]:
        # A LOBOPS READ reply: TTI_LOB content, return parameters, the closing
        # TTI_OER (see lob_read_reply_step). It spans packets, so it is walked over
        # the bytes received so far and carried on as each packet comes (#1845),
        # through the same break/reset-aware receive as any response (#45).
        from seerdb.common.tns import lob_read_reply_step

        Out = bytearray()
        Data = b''
        Pos = 0
        Chunked = False
        while True:
            Received = yield _READ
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

    def _lobops_read(
        self,
        Locator: bytes,
        DataType: int,
        prefixed: bool,
        offset: int,
        amount: int | None,
    ) -> Generator[object, Any, str | bytes]:
        # A READ of `amount` from `offset`. CLOB / NCLOB content is sent as
        # UTF-16BE on the wire, decoded to `str`; BLOB / BFILE is raw bytes.
        from seerdb.common.tns_consts import TNS_TYPE_CLOB

        Extra: dict = {'source_offset': offset}
        if amount is not None:
            Extra['amount'] = amount
        yield Send(
            encode_dictionary(
                self._make_dict(
                    DictionaryType.lobops,
                    locator=Locator,
                    locator_prefixed=prefixed,
                    **Extra,
                )
            )
        )
        Content = yield from self._lob_content(
            len(Locator) + 2 if prefixed else len(Locator)
        )
        if DataType == TNS_TYPE_CLOB:
            return Content.decode('utf-16-be', errors='replace')
        return Content

    def _lobops_write(
        self, Locator: bytes, Data: str | bytes, is_blob: bool, offset: int
    ) -> Generator[object, Any, bytes | None]:
        # A WRITE at `offset` into a persistent LOB, returning the updated
        # locator.
        from seerdb.common.tns import decode_lobops_locator
        from seerdb.common.tns_consts import TNS_LOB_OP_WRITE

        Payload = Data if is_blob else cast(str, Data).encode('utf-16-be')
        yield Send(
            encode_dictionary(
                self._make_dict(
                    DictionaryType.lobops,
                    locator=Locator,
                    data=Payload,
                    # Its length in the LOB's units, which 10g needs (#2803).
                    amount=len(Payload) if is_blob else len(Payload) // 2,
                    operation=TNS_LOB_OP_WRITE,
                    source_offset=offset,
                    locator_prefixed=False,
                )
            )
        )
        Packet = yield from self._lobops_reply('LOBOPS')
        # Below 12.1 the reply echoes the amount the WRITE sent (#2803).
        self._raise_lobops_error(Packet, Amount=self.field_version < FIELD_VERSION_12_1)
        return decode_lobops_locator(Packet)

    def _lobops_write_temp(
        self, Locator: bytes, Data: str | bytes, is_blob: bool
    ) -> Generator[object, Any, None]:
        # A WRITE into a temporary LOB from offset 1 (#91): the server answers
        # with TTI_RPA (updated locator + bytes written) and TTI_OER, walked to
        # the OER. The encoder chunks payloads > 0xFC bytes itself.
        from seerdb.common.tns_consts import TNS_LOB_OP_WRITE

        Payload = Data if is_blob else cast(str, Data).encode('utf-16-be')
        yield Send(
            encode_dictionary(
                self._make_dict(
                    DictionaryType.lobops,
                    locator=Locator,
                    data=Payload,
                    # Its length in the LOB's units, which 10g needs (#2803).
                    amount=len(Payload) if is_blob else len(Payload) // 2,
                    operation=TNS_LOB_OP_WRITE,
                )
            )
        )
        yield from self._lobops_confirm(Amount=self.field_version < FIELD_VERSION_12_1)

    def _lobops_value(
        self, Locator: bytes, Operation: int, Amount: int
    ) -> Generator[object, Any, tuple[int | None, bytes | None]]:
        # One value-returning operation: its ub4 and the updated locator.
        from seerdb.common.tns import decode_lobops_locator, decode_lobops_value

        if self.field_version < FIELD_VERSION_10_2:
            # This is the 10g+ LOBOPS form, which 8i and 9i do not take; a BFILE
            # fetched there is a LOB now, so fileexists() reaches here (#1103).
            raise NotSupportedError('this LOB operation needs Oracle 10g or later')
        yield Send(
            encode_dictionary(
                self._make_dict(
                    DictionaryType.lobops,
                    locator=Locator,
                    operation=Operation,
                    amount=Amount,
                )
            )
        )
        Packet = yield from self._lobops_reply('LOBOPS')
        self._raise_lobops_error(Packet)
        return (decode_lobops_value(Packet), decode_lobops_locator(Packet))

    def _lobops_bfile(self, Locator: bytes) -> Generator[object, Any, bytes]:
        # A BFILE's content (#46): FILE_OPEN -> READ -> FILE_CLOSE, no PL/SQL
        # helper. FILE_OPEN returns an *updated* locator in its RPA (with the
        # open flag set); READ / CLOSE must use that one -- a READ against the
        # original locator returns empty bytes (the symptom that originally
        # blocked native BFILE support). The READ's locator goes on the wire
        # ub2-length-prefixed (locator_prefixed), as for temp LOBs.
        from seerdb.common.tns import decode_lobops_locator, is_prefixed_locator
        from seerdb.common.tns_consts import (
            TNS_LOB_OP_FILE_CLOSE,
            TNS_LOB_OP_FILE_OPEN,
        )

        # A BFILE locator as fetched (LOB.raw) leads with its own ub2
        # inner-length; the encoder re-adds that prefix, so pass the body. The
        # FILE_OPEN response RPA already hands back the body form.
        if is_prefixed_locator(Locator):
            Locator = Locator[2:]
        yield Send(
            encode_dictionary(
                self._make_dict(
                    DictionaryType.lobops,
                    locator=Locator,
                    operation=TNS_LOB_OP_FILE_OPEN,
                )
            )
        )
        Packet = yield from self._lobops_reply('BFILE FILE_OPEN')
        self._raise_lobops_error(Packet)
        Opened = decode_lobops_locator(Packet)
        if Opened is None:
            raise InternalError(
                f'unexpected FILE_OPEN response: {Packet[:8].hex() if Packet else None!r}'
            )
        try:
            yield Send(
                encode_dictionary(
                    self._make_dict(
                        DictionaryType.lobops, locator=Opened, locator_prefixed=True
                    )
                )
            )
            Content = yield from self._lob_content(len(Opened) + 2)
        finally:
            yield Send(
                encode_dictionary(
                    self._make_dict(
                        DictionaryType.lobops,
                        locator=Opened,
                        operation=TNS_LOB_OP_FILE_CLOSE,
                    )
                )
            )
            yield from self._lobops_confirm()
        return Content

    # A type's describe from the data dictionary (#115/#116, #1030, #1476), as
    # generators each connection's _run_io answers: each query is the
    # connection's own execute (Call), and a nested type recurses through
    # `yield from`.

    def _dictionary_rows(
        self, SQL: str, Bind: list | None = None
    ) -> Generator[object, Any, list]:
        # A data-dictionary query's rows.
        if Bind is None:
            Result = yield _Call('execute', SQL)
        else:
            Result = yield _Call('execute', SQL, Bind=Bind)
        return self._rows(Result)

    def _schema_owner(self) -> Generator[object, Any, str | None]:
        # The schema a type name that named no owner resolves in.
        from seerdb.client.connection import _CURRENT_SCHEMA_SQL

        Rows = yield from self._dictionary_rows(_CURRENT_SCHEMA_SQL)
        return Rows[0][0] if Rows else None

    def _type_named(self, name: str) -> Generator[object, Any, DbObjectType]:
        # gettype's lookup: a table's record type, a package type or a
        # schema-level one, as the name's form says.
        from seerdb.client.connection import (
            _is_described,
            _normalise_type_part,
            _rowtype_name,
            _split_type_name,
        )

        RowType = _rowtype_name(name)
        Parts = [_normalise_type_part(P) for P in _split_type_name(name)]
        Typ = None
        if RowType is not None:
            Typ = yield from self._rowtype(*RowType)
        elif len(Parts) == 3:
            # OWNER.PACKAGE.TYPE — only a PL/SQL package type has three parts.
            Typ = yield from self._plsql_type(*Parts)
        elif len(Parts) == 2:
            # Ambiguous: SCHEMA.TYPE or PACKAGE.TYPE in the current schema.
            # The schema-level reading is tried first, so every name that
            # resolved before still resolves to the same type.
            Typ = yield from self._object_type(Parts[0], Parts[1])
            if not _is_described(Typ):
                Typ = yield from self._plsql_type(None, Parts[0], Parts[1])
        else:
            Typ = yield from self._object_type(None, Parts[0])
        if not _is_described(Typ):
            from seerdb.common.exceptions import DatabaseError

            raise DatabaseError(f'object type {name!r} not found')
        return cast('DbObjectType', Typ)

    def _object_type(
        self, schema: str | None, name: str | None
    ) -> Generator[object, Any, DbObjectType | None]:
        # Fetch a SQL object type's identity (16-byte OID + version) and ordered
        # attribute layout from the data dictionary, cached per connection keyed
        # by (owner, name). Used both by the row decoder (#115) and gettype() /
        # bind (#116). When `schema` is None the type resolves in the current
        # schema (USER). A type the session can't see yields a handle with an
        # empty layout (the #115 read path tolerates that).
        if not name:
            return None
        Owner = schema if schema is not None else (yield from self._schema_owner())
        if not Owner:
            return None
        Key = (Owner, name)
        Cached = self._object_type_cache.get(Key)
        if Cached is not None:
            return Cached
        # Cycle guard for the nested-type recursion below: a type that references
        # itself (directly or through a collection) would recurse forever.
        if Key in self._object_type_describing:
            return None
        self._object_type_describing.add(Key)
        try:
            Typ = yield from self._object_type_uncached(Owner, name, Key)
        finally:
            self._object_type_describing.discard(Key)
        # Its images' text is in the database's charset.
        Typ.db_charset = getattr(self, '_server_charset', None)
        return Typ

    def _object_type_uncached(
        self, Owner: str, name: str, Key: tuple
    ) -> Generator[object, Any, DbObjectType]:
        from seerdb.client.connection import _type_attr
        from seerdb.common.dbobject import DbObjectType

        OidRows = yield from self._dictionary_rows(
            'SELECT type_oid, typecode FROM all_types '
            'WHERE owner = :1 AND type_name = :2',
            [Owner, name],
        )
        Oid = bytes(OidRows[0][0]) if OidRows and OidRows[0][0] else b''
        TypeCode = OidRows[0][1] if OidRows else None
        Rows = yield from self._type_attrs(Owner, name)
        Attrs = []
        for Row in Rows:
            TypeName, TypeOwner = Row[1], Row[2]
            Attr: dict = _type_attr(Row)
            if TypeOwner:
                # A nested object / collection attribute (#117/#118): embed its
                # own layout so the pure image decoder can recurse into it
                # without a connection. Cached + cycle-guarded above.
                Attr['object_type'] = yield from self._object_type(TypeOwner, TypeName)
            Attrs.append(Attr)
        CollKW = yield from self._collection(Owner, name, TypeCode)
        # The OAC type version: the freshly-created/common case is 1; the server
        # validated this across 10g..23ai in the round-trip tests.
        Typ = DbObjectType(Owner, name, Oid, 1, Attrs, **CollKW)
        self._object_type_cache[Key] = Typ
        return Typ

    def _type_attrs(self, owner: str, name: str) -> Generator[object, Any, list]:
        # ALL_TYPE_ATTRS' rows for a type, CHAR_USED last where the server has
        # it. One that has not -- 10g and earlier, or a view without it -- answers
        # ORA-00904, which the result carries (or, on the 9i path, raises); it
        # is asked without it from then on (#1490).
        from seerdb.client.connection import (
            _ORA_INVALID_IDENTIFIER,
            _TYPE_ATTRS_SQL,
            _error_code,
        )
        from seerdb.common.exceptions import DatabaseError

        if getattr(self, '_type_attrs_char_used', True):
            try:
                Result = yield _Call(
                    'execute', _TYPE_ATTRS_SQL.format(', char_used'), Bind=[owner, name]
                )
            except DatabaseError as error:
                if getattr(error, 'code', None) != _ORA_INVALID_IDENTIFIER:
                    raise
                Result = None
            if Result is not None and _error_code(Result) != _ORA_INVALID_IDENTIFIER:
                return self._rows(Result)
            self._type_attrs_char_used = False
        return (
            yield from self._dictionary_rows(_TYPE_ATTRS_SQL.format(''), [owner, name])
        )

    def _rowtype(
        self, schema: str | None, table: str
    ) -> Generator[object, Any, DbObjectType | None]:
        # A table's `T%ROWTYPE` record type (#1476): its visible columns, in
        # order, as the attributes; an object or collection column describes
        # through the ordinary path. None for a table the session cannot see.
        from seerdb.client.connection import (
            _ROWTYPE_COLUMNS_SQL,
            _ROWTYPE_SUFFIX,
            _rowtype_attr,
        )
        from seerdb.common.dbobject import DbObjectType

        Owner = schema or (yield from self._schema_owner())
        if not Owner or not table:
            return None
        Name = table + _ROWTYPE_SUFFIX
        Key = (Owner, Name)
        Cached = self._object_type_cache.get(Key)
        if Cached is not None:
            return Cached
        Rows = yield from self._dictionary_rows(_ROWTYPE_COLUMNS_SQL, [Owner, table])
        if not Rows:
            return None
        Attrs = []
        for ColumnName, DataType, TypeOwner, Length, Precision, Scale in Rows:
            Attr = _rowtype_attr(ColumnName, DataType, Length, Precision, Scale)
            if TypeOwner:
                Attr['object_type'] = yield from self._object_type(TypeOwner, DataType)
            Attrs.append(Attr)
        # The record type's OID, which only DBMS_PICKLER reports: a cursor's
        # call, each connection's own.
        Oid = yield _Call('_rowtype_oid', f'{Owner}.{Name}')
        Typ = DbObjectType(Owner, Name, Oid, 1, Attrs)
        self._object_type_cache[Key] = Typ
        return Typ

    def _plsql_type(
        self, schema: str | None, package: str, name: str
    ) -> Generator[object, Any, DbObjectType | None]:
        # A PL/SQL **package-level** type's identity and layout (#1030). These
        # live in their own dictionaries -- all_plsql_types for the OID and
        # typecode, all_plsql_type_attrs for a record's attributes,
        # all_plsql_coll_types for a collection's element -- and are invisible
        # to the all_types / all_type_attrs pair a schema-level type is read
        # from, which is why gettype could not see one at all.
        from seerdb.common.dbobject import DbObjectType

        Owner = schema or (yield from self._schema_owner())
        if not Owner or not package or not name:
            return None
        Key = (Owner, package, name)
        Cached = self._object_type_cache.get(Key)
        if Cached is not None:
            return Cached
        if Key in self._object_type_describing:
            return None  # cycle guard, as for a schema-level type
        self._object_type_describing.add(Key)
        try:
            Rows = yield from self._dictionary_rows(
                'SELECT type_oid, typecode FROM all_plsql_types '
                'WHERE owner = :1 AND package_name = :2 AND type_name = :3',
                [Owner, package, name],
            )
            if not Rows:
                return None
            Oid = bytes(Rows[0][0]) if Rows[0][0] else b''
            TypeCode = Rows[0][1]
            if TypeCode == 'COLLECTION':
                Extra = yield from self._plsql_collection(Owner, package, name)
                Attrs: list = []
            else:
                Extra = {}
                Attrs = yield from self._plsql_attrs(Owner, package, name)
            Typ = DbObjectType(
                Owner, name, Oid, 1, Attrs, package_name=package, **Extra
            )
            self._object_type_cache[Key] = Typ
            return Typ
        finally:
            self._object_type_describing.discard(Key)

    def _plsql_attrs(
        self, owner: str, package: str, name: str
    ) -> Generator[object, Any, list]:
        # A package RECORD's ordered attributes. An attribute that is itself a
        # package type recurses; one that is a schema-level object type goes
        # through the ordinary describe.
        from seerdb.common.dbobject import national_charset, type_name_to_tns

        Rows = yield from self._dictionary_rows(
            'SELECT attr_name, attr_type_name, attr_type_owner, '
            'attr_type_package, character_set_name FROM all_plsql_type_attrs '
            'WHERE owner = :1 AND package_name = :2 AND type_name = :3 '
            'ORDER BY attr_no',
            [owner, package, name],
        )
        Attrs = []
        for AttrName, TypeName, TypeOwner, TypePackage, CharsetName in Rows:
            Attr: dict = {
                'name': AttrName,
                'type_name': TypeName,
                'data_type': type_name_to_tns(TypeName),
                'charset': national_charset(CharsetName),
            }
            if TypePackage:
                Attr['object_type'] = yield from self._plsql_type(
                    TypeOwner, TypePackage, TypeName
                )
            elif TypeOwner:
                Attr['object_type'] = yield from self._object_type(TypeOwner, TypeName)
            Attrs.append(Attr)
        return Attrs

    def _plsql_collection(
        self, owner: str, package: str, name: str
    ) -> Generator[object, Any, dict]:
        # A package COLLECTION's element type and kind (#1030).
        Rows = yield from self._dictionary_rows(
            _PLSQL_COLL_TYPES_SQL, [owner, package, name]
        )
        if not Rows:
            return {'is_collection': True}
        Layout = _plsql_collection_layout(Rows[0])
        (_CollType, ElemName, ElemOwner, ElemPackage) = Rows[0][:4]
        if ElemPackage:
            Layout['element']['object_type'] = yield from self._plsql_type(
                ElemOwner, ElemPackage, ElemName
            )
        elif ElemOwner:
            Layout['element']['object_type'] = yield from self._object_type(
                ElemOwner, ElemName
            )
        return Layout

    def _collection(
        self, owner: str, name: str, typecode: str | None
    ) -> Generator[object, Any, dict]:
        # For a collection type (#117/#118) read the single element type + kind
        # from ALL_COLL_TYPES. Returns the DbObjectType collection kwargs (empty
        # for a non-collection object type).
        if typecode != 'COLLECTION':
            return {}
        Rows = yield from self._dictionary_rows(_COLL_TYPES_SQL, [owner, name])
        if not Rows:
            return {'is_collection': True}
        Layout = _collection_layout(Rows[0])
        (_CollType, ElemType, ElemOwner) = Rows[0][:3]
        if ElemOwner:
            # A collection of a UDT (#118, #1254): embed the element type's
            # layout so the decoder can recurse per element without a connection.
            Layout['element']['object_type'] = yield from self._object_type(
                ElemOwner, ElemType
            )
        return Layout

    def _login(self) -> Generator[object, Any, int | None]:
        # Iterative login state machine. Each round either: completes the
        # handshake (TTI_RPA → _handle_rpa), terminates (TNS_REFUSE /
        # unexpected / EOF), or sends the next request and loops to read
        # the server's reply. Was previously recursive — a few-round
        # handshake could approach Python's default recursion limit, and
        # an EOF during the handshake crashed unpacking `recv() → False`.
        # handle_login's, as a generator each connection's _run_io answers
        # (#2919); its log lines go under that connection's module.
        from seerdb.client.connection import (
            _MAX_REDIRECTS,
            _nego_cache_get,
            _parse_accept,
        )

        Log = logging.getLogger(type(self).__module__)
        while True:
            Received = yield _Call('recv', b'', b'')
            if Received is False:
                # Peer closed mid-handshake. Raise: returning a code here let a
                # dead socket out of connect() as a live connection, and the
                # failure only surfaced on the first statement, pointing at that
                # statement rather than at the login that actually failed (#805).
                Log.debug('handle_login: connection closed by peer')
                raise OperationalError(
                    'the server closed the connection during login (no reply to the last handshake packet)'
                )
            (Type, Packet) = Received
            if Type != TNS_MARKER:
                # A real packet ends any in-flight break/reset episode (#45).
                self._in_break = False
            match Type:
                case t if t == TNS_ACCEPT:
                    Log.debug('handle_login: accept')
                    # Extract negotiated SDU from the accept body
                    Accept = _parse_accept(Packet)
                    (Ver, Opts, Sdu) = (
                        Accept['version'],
                        Accept['options'],
                        Accept['sdu'],
                    )
                    # 319-era accept (#155): a >= 315 server negotiates the
                    # large (32-bit) SDU and switches to 4-byte packet framing;
                    # a >= 318 server's flags2 carries the end-of-response bit.
                    self.sdu = Sdu
                    self._large_packets = Ver >= TNS_VERSION_MIN_LARGE_SDU
                    self._supports_eor = Accept['eor']
                    # OOB break support (#144): the accept's global service
                    # options carry CAN_RECV_ATTENTION when the server can
                    # receive an out-of-band break. When set we prefer the OOB
                    # urgent byte (it interrupts a compute-bound server faster);
                    # otherwise we use the in-band INTERRUPT marker.
                    self._supports_oob = bool(Opts & TNS_GSO_CAN_RECV_ATTENTION)
                    # A pooled login to 11g speaks the native form (#2466).
                    self._native11_choose(Ver)
                    self.conn_state = CONN_STATE_CONNECTED
                    Log.debug('handle_login: Ver=%s, Opts=%s, Sdu=%s', Ver, Opts, Sdu)
                    # Native network encryption (#437): once the CONNECT
                    # advertised ANO-capable, a server that supports ANO expects
                    # the negotiation as the first post-accept packet — skipping
                    # it makes the server close on our PRO. Gate on the accept's
                    # ANO-supported flag exactly as a real client does: ACFL0
                    # (body offset 14) bit 0 set, bit 2 clear, ACFL1 bit 3 clear.
                    # The negotiation is plaintext and only activates the cipher
                    # if the server actually selects an encryption algorithm.
                    if Accept['ano']:
                        yield _Call('_negotiate_ano')
                    elif self.externalauth:
                        raise OperationalError(
                            'externalauth=True: the server offers no native authentication (ANO)'
                        )
                    # Negotiation cache (#438): a prior login on this target
                    # recorded a fast-auth field version — skip the bare PRO probe
                    # (it exists only to learn that) and go straight to the bundle.
                    if self.negotiation_cache and not self._skip_nego_cache:
                        Cached = _nego_cache_get(self._nego_cache_key())
                        if Cached is not None and Cached >= FIELD_VERSION_23_1_EXT_1:
                            self.field_version = Cached
                            self._used_nego_cache = True
                            Log.debug('handle_login: negotiation cache hit')
                            return (yield _Call('_fast_auth_login'))
                    Data = encode_dictionary(self._make_dict(DictionaryType.pro))
                    yield Send(Data)
                    continue
                case t if t == TNS_DATA:
                    match Packet[0]:
                        case p if p == TTI_PRO:
                            Log.debug('handle_login: recv PRO')
                            self._negotiate_capabilities(Packet)
                            self._native11_check_release()
                            if self.field_version >= FIELD_VERSION_23_1_EXT_1:
                                # 23ai (#89): the negotiated field version is
                                # >= 18, where the legacy OSESSKEY is rejected
                                # (ORA-03146). Switch to the fast-auth bundle —
                                # the only path to fv >= 23.1 EXT 1, which is in turn the
                                # prerequisite for column annotations. The PRO
                                # exchange just done is harmlessly repeated inside
                                # the bundle. Only reached when the caller opts in
                                # with field_version >= 23.1 EXT 1 (default stays 21.1).
                                return (yield _Call('_fast_auth_login'))
                            if self._native11:
                                # The native data-type request, no table (#2466).
                                Data = self._native11_dty()
                            elif isinstance(self._dialect, O8iDialect):
                                # 8i has no Unicode charset and predates ~37 data
                                # types, so it needs its own shorter DTY — the
                                # modern one draws ORA-03120 (§ _DTY_8I).
                                Data = _DTY_8I
                            else:
                                Data = encode_dictionary(self._dty_dict())
                            yield Send(Data)
                        case p if p == TTI_DTY:
                            Log.debug('handle_login: recv DTY')
                            if self._native11:
                                # The native OSESSKEY (#2466); its reply is read
                                # by _handle_rpa, as the converted one is.
                                yield Send(self._native11_osesskey())
                            elif isinstance(self._dialect, O8iDialect):
                                # Oracle 8i: O3LOGON via the OSESSKEY envelope.
                                self._o3_phase = 1
                                yield Send(self._o8i_osesskey())
                            elif self.field_version < FIELD_VERSION_10_2:
                                self._o3_phase = 1
                                if self._oall8:
                                    # Native OALL8 (#790): the OCI OSESSKEY.
                                    yield Send(self._oall8_osesskey())
                                else:
                                    # Pre-10g (9i, field version 2): O3LOGON in the
                                    # thin-coded OSESSKEY, which fetches the session
                                    # key (#90, #2342).
                                    from seerdb.common.tns import encode_o7_osesskey

                                    yield Send(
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
                                yield _Call('_send_external_auth')
                            elif self.access_token is not None:
                                # Token auth (#125): skip OSESSKEY entirely and
                                # send the single token AUTH message; the reply is
                                # the auth result (no challenge, no proof).
                                self._token_auth = True
                                yield _Call('_send_token_auth')
                            else:
                                Data = encode_dictionary(
                                    self._make_dict(DictionaryType.sess)
                                )
                                yield Send(Data)
                        case p if p == TTI_RPA:
                            Log.debug('handle_login: recv RPA')
                            if isinstance(self._dialect, O8iDialect):
                                # 8i O3LOGON: phase-1 RPA carries AUTH_SESSKEY ->
                                # send the proof; the phase-2 RPA (AUTH_VERSION_
                                # STRING) means authenticated (no server proof to
                                # validate on the pre-10g path).
                                if self._o3_phase == 1:
                                    yield Send(self._o8i_oauth(Packet))
                                    continue
                                if self._o3_wants_proxy():
                                    # A proxy login (#2818): the target's
                                    # session begins on the one just logged in.
                                    yield Send(self._o3_proxy_oauth(Packet, O8i=True))
                                    continue
                                self.conn_state = CONN_STATE_AUTHENTICATED
                                self.server_version = decode_8i_server_version(Packet)
                                Log.debug('handle_login: authenticated (8i O3LOGON)')
                                return 0
                            if getattr(self, '_o3_phase', 0) == 1:
                                if getattr(self, '_o3_oall8', False):
                                    yield Send(self._oall8_oauth(Packet))
                                else:
                                    yield Send(self._o9i_oauth(Packet))
                                continue
                            if getattr(self, '_o3_phase', 0) and self._o3_wants_proxy():
                                # A proxy login (#126): the target's session
                                # begins on the one just logged in.
                                yield Send(self._o3_proxy_oauth(Packet))
                                continue
                            if getattr(self, '_o3_oall8', False) and (
                                getattr(self, '_o3_phase', 0) in (2, 3)
                            ):
                                # Native OALL8 O3LOGON completion (#790): the 9.2
                                # server accepts the OAUTH proof and answers with
                                # an RPA carrying the AUTH_ success params (version
                                # string, session id, ...), exactly as the 8i
                                # O3LOGON path does. There is no O5LOGON server
                                # proof to validate on the pre-10g path, so this
                                # RPA means authenticated. Its AUTH_VERSION_NO is
                                # the release, in the 8i reply form (#798; 9.2.0.4
                                # sends 153093120).
                                self.conn_state = CONN_STATE_AUTHENTICATED
                                self.server_version = decode_8i_server_version(Packet)
                                Log.debug(
                                    'handle_login: authenticated (9i OALL8 O3LOGON)'
                                )
                                return 0
                            if getattr(self, '_o3_phase', 0) in (2, 3):
                                # 9i's OAUTH answered with its pairs (#2342):
                                # authenticated, no server proof to check on the
                                # pre-10g path. Phase 3 is a proxy's target.
                                assert isinstance(self._dialect, Fv2Dialect)
                                self.conn_state = CONN_STATE_AUTHENTICATED
                                Log.debug('handle_login: authenticated (O3LOGON)')
                                self.server_version = cast(
                                    int,
                                    (
                                        yield _Call(
                                            '_drive', self._dialect.server_version()
                                        )
                                    ),
                                )
                                self._thin92_begin()
                                return 0
                            return (yield _Call('_handle_rpa', Packet[1:]))
                        case p if p == TTI_WRN:
                            Log.debug('handle_login: recv WRN %s', Packet[1:])
                        case p if p == TTI_OER:
                            # The server reports an auth-time failure (bad
                            # password, rejected password change, ...) as an OER
                            # token, sometimes preceded by a break marker.
                            # Decode it and raise rather than looping forever on
                            # an empty socket.
                            Log.debug('handle_login: recv OER')
                            from seerdb.common.exceptions import (
                                DatabaseError,
                                ora_error,
                            )
                            from seerdb.common.tns import decode_packet

                            if getattr(self, '_o3_phase', 0) or self._native11:
                                # An 8i or 9i login, refused at either phase: its
                                # tier's status, not the 10g+ one (#2340), the
                                # native OALL8 one's included (#798).
                                (ErrCode, Message) = self._pre10_login_error(Packet)
                            else:
                                # Via decode_packet so the negotiated field
                                # version is published for the version-gated
                                # OER decode.
                                Result = cast(
                                    tuple,
                                    decode_packet(
                                        Packet, (None, None, []), self.field_version
                                    ),
                                )
                                ErrCode = Result[1]
                                Message = Result[5] if len(Result) > 5 else None
                            if ErrCode and ErrCode not in (0, ORA_NO_DATA_FOUND):
                                raise ora_error(ErrCode, Message)
                            if getattr(self, '_o3_phase', 0) in (2, 3) and isinstance(
                                self._dialect, Fv2Dialect
                            ):
                                if self._o3_wants_proxy():
                                    # No pairs, so no session to begin the
                                    # target's on.
                                    raise InterfaceError(
                                        'the 9i login reply carried no session '
                                        'for a proxy login'
                                    )
                                # 9i's O3LOGON phase two answered with a clean OER
                                # = authenticated (#90). No AUTH_SVR_RESPONSE to
                                # validate on the pre-10g path; 8i's answer is an
                                # RPA, so a clean OER there is no login.
                                self.conn_state = CONN_STATE_AUTHENTICATED
                                Log.debug('handle_login: authenticated (O3LOGON)')
                                self.server_version = cast(
                                    int,
                                    (
                                        yield _Call(
                                            '_drive', self._dialect.server_version()
                                        )
                                    ),
                                )
                                self._thin92_begin()
                                return 0
                            raise DatabaseError('authentication failed')
                        case _:
                            Log.debug('handle_login: unknown token %s', Packet[0])
                    continue
                case t if t == TNS_MARKER:
                    Log.debug('handle_login: marker')
                    # Single reset per break episode, then drain (#45) — never
                    # echo every marker, which storms the line.
                    if not self._in_break:
                        yield _Call(
                            'send',
                            TNS_MARKER,
                            encode_marker_body(TNS_MARKER_TYPE_RESET),
                        )
                        self._rederive_ano_after_reset()
                        self._in_break = True
                    continue
                case t if t == TNS_REDIRECT:
                    from seerdb.common.tns import parse_redirect_address

                    (NewHost, NewPort) = parse_redirect_address(Packet)
                    if NewHost is None or NewPort is None:
                        Log.debug('handle_login: unparseable redirect %r', Packet)
                        raise OperationalError(
                            'the server sent a redirect this client could not parse'
                        )
                    self._redirects = getattr(self, '_redirects', 0) + 1
                    if self._redirects > _MAX_REDIRECTS:
                        raise OperationalError(
                            f'too many TNS redirects (> {_MAX_REDIRECTS})'
                        )
                    Log.debug('handle_login: redirect -> %s:%s', NewHost, NewPort)
                    # Reconnect to the address the server handed back and start
                    # the handshake over against it.
                    self.host, self.port = NewHost, NewPort
                    yield _Call('disconnect')
                    yield _Call('_open_transport')
                    continue
                case t if t == TNS_REFUSE:
                    Log.debug('handle_login: refuse')
                    Code = decode_refuse(Packet)
                    self._listener_refused = True
                    yield _Call('disconnect')
                    # A refusal is terminal — surface it instead of returning a
                    # half-open connection (sock=None) that only fails, opaquely,
                    # on the next call. The listener's ORA code (e.g. 12514, the
                    # service is not registered) is in the refuse body.
                    if Code:
                        from seerdb.common.exceptions import ora_error

                        raise ora_error(
                            Code, f'ORA-{Code:05d}: connection refused by the listener'
                        )
                    raise OperationalError(
                        'connection refused by the listener during login'
                    )
                case t if t == TNS_RESEND:
                    Log.debug('handle_login: resend')
                    if self._packet_flags & TNS_PACKET_FLAG_TLS_RENEGOTIATE:
                        yield _Call('_renegotiate_tls')
                    self.conn_state = CONN_STATE_AUTH_NEGOTIATE
                    yield _Call('_send_connect')
                    continue
                case _:
                    Log.debug('handle_login: unexpected %s', Type)
                    raise OperationalError(
                        f'the server sent an unexpected packet type {Type} during login'
                    )


def _pre10_tier_name_for(Dialect) -> str:
    """``8i`` or ``9i`` for a pre-10g dialect, so a refusal names the real server.

    Both tiers negotiate TTC field version 2, so the version alone cannot tell
    them apart and a hard-coded "Oracle 9i" in a message is wrong half the time.
    """
    from seerdb.client.dialect import O8iDialect, Oci11Dialect

    if isinstance(Dialect, Oci11Dialect):
        return '11g (a pooled connection)'
    return '8i' if isinstance(Dialect, O8iDialect) else '9i'


def dialect_lob_objects(Dialect) -> 'TypeGuard[Fv2Dialect]':
    """Whether a pre-10g dialect serves a LOB object's calls itself (9i, #2259)."""
    from seerdb.client.dialect import CAP_LOB_OBJECT

    return Dialect is not None and CAP_LOB_OBJECT in Dialect.capabilities()


def dialect_temp_lobs(Dialect) -> 'TypeGuard[Oci11Dialect]':
    """Whether a pre-12c dialect makes a temporary LOB itself (a pooled 11g
    session, #2466), so a LOB Var's value binds through one as on 12c+."""
    from seerdb.client.dialect import CAP_TEMP_LOB

    return Dialect is not None and CAP_TEMP_LOB in Dialect.capabilities()


def dialect_parses(Dialect) -> 'TypeGuard[Oci11Dialect]':
    """Whether a pre-10g dialect serves cursor.parse() in its own form (a
    pooled 11g session, #2466)."""
    from seerdb.client.dialect import CAP_PARSE

    return Dialect is not None and CAP_PARSE in Dialect.capabilities()


def dialect_tpc(Dialect) -> 'TypeGuard[Oall8Dialect]':
    """Whether a pre-12c dialect serves two-phase commit in its own form (the
    native form on 10g and 11g, #131; 8i's and 9.2's native one, #2807)."""
    from seerdb.client.dialect import CAP_TPC

    return Dialect is not None and CAP_TPC in Dialect.capabilities()


def dialect_pings(Dialect) -> 'TypeGuard[Oci11Dialect]':
    """Whether a pre-10g dialect serves connection.ping() in its own form (a
    pooled 11g session, #2466)."""
    from seerdb.client.dialect import CAP_PING

    return Dialect is not None and CAP_PING in Dialect.capabilities()


def native_returning(Dialect, Bind, ReturnBinds) -> 'TypeGuard[Oci11Dialect]':
    """Whether a pre-10g dialect runs this DML's RETURNING ... INTO as itself (a
    pooled 11g session, #2466) rather than as the PL/SQL block 8i and 9i take.
    A LOB or an object target keeps the block, which serves it as an OUT bind;
    its native form is not measured. Sent natively, an object target's
    placeholder ended the server process (ORA-03137 [3146], #2463)."""
    from seerdb.client.dialect import CAP_RETURNING
    from seerdb.common.datatypes import Var
    from seerdb.common.dbobject import DbObjectType
    from seerdb.common.tns_consts import TNS_TYPE_BLOB, TNS_TYPE_CLOB

    if Dialect is None or CAP_RETURNING not in Dialect.capabilities():
        return False
    return not any(
        isinstance(Bind[Pos], Var)
        and (
            Bind[Pos].dbtype.tns_type in (TNS_TYPE_CLOB, TNS_TYPE_BLOB)
            or isinstance(Bind[Pos].dbtype, DbObjectType)
        )
        for Pos in ReturnBinds
        if Pos < len(Bind)
    )


def dialect_scrolls(Dialect) -> 'TypeGuard[Oci11Dialect | Fv2Oall8Dialect]':
    """Whether a pre-10g dialect serves a server-side scrollable cursor in its
    own form (a pooled 11g session, #2466; a native 9.2 session, #2809)."""
    from seerdb.client.dialect import CAP_SCROLL

    return Dialect is not None and CAP_SCROLL in Dialect.capabilities()


def plsql_inline_limit(Conn) -> int:
    """The most bytes of a str or bytes bound into PL/SQL as itself; past it a
    session that can make one binds a temporary LOB (#91). 9i binds 4000."""
    from seerdb.client.connection import _FV2_MAX_BLOCK_BIND
    from seerdb.client.dialect import Fv2Dialect
    from seerdb.common.tns_consts import FIELD_VERSION_10_2

    if isinstance(getattr(Conn, '_dialect', None), Fv2Dialect):
        # 9i's compact form takes a block's value up to 32512 bytes itself
        # (#2637), so only a longer one goes as a temporary LOB (SeerODBC #169).
        return _FV2_MAX_BLOCK_BIND
    return 4000 if getattr(Conn, 'field_version', 0) < FIELD_VERSION_10_2 else 32767


def temp_lobs_available(Conn) -> bool:
    """Whether the connection can make a temporary LOB to bind: 12c+, a thin
    session to a 10.2+ server, or a thin OALL8 one to 9.2, each in JDBC thin
    11.2's form there (#2803), or a dialect that makes one itself."""
    from seerdb.common.tns_consts import FIELD_VERSION_10_2, FIELD_VERSION_12_1

    Dialect = getattr(Conn, '_dialect', None)
    FieldVersion = getattr(Conn, 'field_version', 0)
    if FieldVersion >= FIELD_VERSION_12_1 or dialect_temp_lobs(Dialect):
        return True
    if getattr(Conn, '_thin92', False):
        return True
    Below = getattr(Conn, '_server_below_10_2', None)
    return (
        Dialect is None
        and FieldVersion >= FIELD_VERSION_10_2
        and Below is not None
        and not Below()
    )


def pre10_dml_applied(Result: object, BatchErrors: bool) -> bool:
    """Whether a pre-10g DML's result is one autocommit commits.

    Its error comes back in the result for the cursor to raise, and then there
    is nothing to commit -- except in `batcherrors` mode, where ORA-24381 says
    the good rows were applied and the failures are listed (#2247), and they
    commit as on 10g+.
    """
    Code = Result[1] if isinstance(Result, tuple) else 0
    return not Code or (BatchErrors and Code == ORA_ARRAY_DML_ERRORS)


def refuse_pre10_cursor_in_bind(Connection) -> None:
    """Refuse an open cursor bound IN when the server predates 10.2 (#2806).

    8.1.7 and 9.2 answer OCI 9.2's own bind of one ORA-01001, whether the
    client or a block opened the cursor, and seerdb's 9i forms each fail in
    their own way. From 10.2 the bind is served.
    """
    if Connection is not None and Connection._server_below_10_2():
        raise NotSupportedError(
            'binding a cursor IN to a REF CURSOR parameter needs an Oracle 10.2+ '
            'server: 8i and 9i answer it ORA-01001'
        )


def refuse_pre10_batch(Dialect, Head: str, ReturnBinds, BatchErrors: bool) -> None:
    """Refuse an executemany a pre-10g tier cannot run as array DML.

    9i takes a plain INSERT / UPDATE / DELETE batch in one TTI_ALL7 call
    (#2245), batch errors included (#2247); 8i takes none. Anything else would
    apply only the first row and silently drop the rest (#168), so it is
    refused: an array RETURNING, and a batch of a query or a PL/SQL block.
    """
    from seerdb.client.dialect import CAP_ARRAY_DML
    from seerdb.common.sqltext import is_plsql, is_query

    Tier = 'Oracle ' + _pre10_tier_name_for(Dialect)
    if CAP_ARRAY_DML not in Dialect.capabilities():
        raise NotSupportedError(f'executemany (array DML) is not supported on {Tier}')
    if ReturnBinds:
        raise NotSupportedError(f'an array DML RETURNING is not supported on {Tier}')
    if is_query(Head) or is_plsql(Head):
        raise NotSupportedError(
            f'executemany of a query or PL/SQL block is not supported on {Tier}'
        )


def returning_block_request(Query: str, Bind: list) -> tuple[str, list]:
    """A pre-10g ``DML ... RETURNING ... INTO`` rewritten as a block request (#801).

    Returns the wrapped SQL and the bind list with one appended OUT bind that
    receives ``SQL%ROWCOUNT``; :func:`returning_block_result` takes it back out.

    Each INTO target goes in as an empty copy of its variable. It only
    receives, but the block's binds say IN OUT for a variable that holds a
    value -- and one that received from an earlier RETURNING holds the LIST of
    returned values, which 8i then tried to send as its input and could not
    encode (#1390). The values still land in the caller's variable: they are
    assigned through the caller's own bind list.
    """
    import copy

    from seerdb.common.datatypes import Var
    from seerdb.common.sqltext import returning_bind_positions, wrap_returning_in_block

    Wrapped, _Name = wrap_returning_in_block(Query)
    Targets = returning_bind_positions(Query, len(Bind))
    Block = []
    for Pos, Value in enumerate(Bind):
        if Pos in Targets and isinstance(Value, Var):
            Value = copy.copy(Value)
            Value._value = [] if Value.is_array else None
            Value.has_value = False
            Value._iteration_values = None
        Block.append(Value)
    return Wrapped, Block + [Var(int)]


def returning_block_result(Result, NumBinds: int):
    """Make the block's reply look like a native DML RETURNING reply.

    Two things have to be corrected before the cursor sees it.

    The row count: a PL/SQL block reports its own execution -- measured as 1
    however many rows the DML touched -- so the real figure rides in the extra
    bind :func:`returning_block_request` appended, and is lifted into the slot
    every other statement's row count lives in.

    The shape: a native RETURNING bind hands back **a list, one entry per
    affected row** (``[2]``, ``[None]`` when the row's value is NULL, or ``[]``
    when nothing matched), which is what python-oracledb does and what callers
    on 10g+ already see. Read as a PL/SQL OUT bind it would arrive as a bare
    scalar instead, so the same code would need writing twice to be portable
    across tiers. Re-label the record as the
    return record the cursor's native path decodes, and the tiers agree.

    The block form binds at most one row -- Oracle raises ORA-01422 for more, as
    it does anywhere else -- so each list holds one value or none.
    """
    from decimal import Decimal

    from seerdb.common.types import TNS_TYPE_NUMBER, decode_value

    if not isinstance(Result, tuple) or len(Result) < 5:
        return Result
    Rows = Result[4]
    if not Rows or not isinstance(Rows[0], dict) or 'out_positions' not in Rows[0]:
        return Result
    Record = Rows[0]
    RowCount = None
    ReturnPositions: list = []
    Raws: list = []
    for Pos, Raw in zip(
        Record.get('out_positions') or [], Record.get('out_values') or []
    ):
        if Pos == NumBinds:  # the appended SQL%ROWCOUNT bind
            Decoded = decode_value({'data_type': TNS_TYPE_NUMBER}, Raw or None)
            if isinstance(Decoded, (int, float, Decimal)):
                RowCount = int(Decoded)
            continue
        ReturnPositions.append(Pos)
        Raws.append(Raw)
    # An empty OUT value means one of two things, and they are not the same
    # answer: the statement matched no row, or it matched one whose returned
    # value is NULL. Collapsing both into [] reported a NULL RETURNING as "no
    # rows returned", where 10g+ gives [None] (#1022). The rowcount the rewrite
    # already appends tells them apart -- which is why the values are built
    # after the loop, since that bind comes last.
    Matched = bool(RowCount)
    ReturnValues = [[Raw] if Raw else ([None] if Matched else []) for Raw in Raws]
    NewRecord = {'return_positions': ReturnPositions, 'return_values': ReturnValues}
    Meta = Result[3][1] if isinstance(Result[3], tuple) and len(Result[3]) > 1 else None
    return Result[:3] + ((RowCount, Meta), [NewRecord]) + Result[5:]


def returning_block_error(Error):
    """Explain a pre-10g RETURNING failure that is really a shape limitation.

    A statement matching several rows is the one case where the block rewrite
    and the native path genuinely differ: 10g+ hands back every returned row,
    while the block binds scalars and Oracle answers ORA-01422. Left alone that
    surfaces as a bare "ORA-01422" with nothing to connect it to the tier, so
    translate it; any other error is returned untouched for the caller to raise.
    """
    from seerdb.common.exceptions import NotSupportedError

    if getattr(Error, 'code', None) != ORA_TOO_MANY_ROWS:
        return Error
    return NotSupportedError(
        'a DML ... RETURNING ... INTO that affects more than one row needs an '
        'Oracle 10g+ server: below 10g the statement runs as a PL/SQL block, '
        'whose scalar INTO targets can take a single row (ORA-01422). Restrict '
        'the statement to one row, or read the rows back with a SELECT.'
    )


def _transaction_priority(value: object) -> TransactionPriority:
    """A transaction priority given as a TransactionPriority, its name in any
    case, ``''`` or ``None`` (the default), as python-oracledb accepts it (#1776)."""
    if isinstance(value, TransactionPriority):
        return value
    if value is None or value == '':
        return TransactionPriority.DEFAULT
    if isinstance(value, str):
        try:
            return TransactionPriority[value.upper()]
        except KeyError:
            pass
        raise ValueError(f'invalid transaction priority: {value!r}')
    raise TypeError('value must be from the enumeration seerdb.TransactionPriority')
