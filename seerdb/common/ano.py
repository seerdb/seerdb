# SPDX-FileCopyrightText: 2019 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""Oracle Advanced Networking (ANO) negotiation codec (#437).

Oracle negotiates *native network encryption* and *data integrity* (the
"Advanced Security" / ANO options) right after the protocol accept and before
the PRO / DTY / auth exchange, using a self-contained packet format that is
distinct from the rest of TTC.

This module is the **sans-io codec** only: pure encode/decode of the negotiation
container, its four services, and their typed sub-packets, plus the algorithm-ID
tables. The Diffie-Hellman key exchange, the ciphers / MACs, and the wiring into
the connection handshake are separate, later phases.

Wire layout
-----------
A negotiation packet is a *container* followed by N *services*::

    container: magic(0xDEADBEEF, 4) | length(2) | version(4) | count(2) | err(1)
    service:   type(2) | subpacket_count(2) | err(4) | subpacket*

``length`` is the whole packet (``13`` container bytes + every service). Each
sub-packet is ``length(2) | type(2) | payload``; the type tags are:

    0 string   1 bytes   2 UB1   3 UB2   4 UB4   5 version   6 status

with a special UB2-array riding on the ``bytes`` tag (a ``0xDEADBEEF|3|count``
prefix). All integers are big-endian.

The layouts are protocol facts the Oracle server enforces on the wire.
"""

from dataclasses import dataclass
from secrets import token_bytes

from seerdb.common.exceptions import Truncated
from seerdb.common.tns import (
    ANO_HEADER_LEN,
    ANO_INT_SIZES,
    decode_ano_header,
    decode_ano_int,
    decode_ano_service_header,
    decode_ano_subpacket,
    decode_ano_ub2_array,
    encode_ano_header,
    encode_ano_int,
    encode_ano_service,
    encode_ano_subpacket,
    encode_ano_ub2_array,
)
from seerdb.common.tns_consts import (
    ANO_SP_BYTES,
    ANO_SP_STATUS,
    ANO_SP_STRING,
    ANO_SP_UB1,
    ANO_SP_UB2,
    ANO_SP_UB4,
    ANO_SP_VERSION,
    VERSION_11_2_0_2,
    VERSION_23_26_2_0,
)

ANO_MAGIC = 0xDEADBEEF
# The ANO protocol version advertised in the container header and echoed per
# service. The server keys its data-packet wire format off this value: it must
# match what a real client sends (0x0B200200) byte-for-byte, or the server
# completes the negotiation but then closes the connection when it decodes the
# first encrypted packet with a different (unexpected) format. Verified against
# a live 26ai server requiring AES256 (#437).

# The big-endian wire forms of the two values above. The magic and the modern
# version both appear as raw byte prefixes on the wire (a negotiation container
# leads with the magic; a modern thin client's container carries the version at
# body offset 6), so a client or server that only needs to *recognise* them wants
# the bytes, not the ints.
ANO_MAGIC_BYTES = ANO_MAGIC.to_bytes(4, 'big')  # b'\xde\xad\xbe\xef'
VERSION_BYTES = VERSION_11_2_0_2.to_bytes(4, 'big')  # b'\x0b\x20\x02\x00'

# Service types.
SERVICE_AUTH = 1
SERVICE_ENCRYPTION = 2
SERVICE_DATA_INTEGRITY = 3
SERVICE_SUPERVISOR = 4

# Sub-packet type tags, declared in tns_consts so the codec can key the integer
# payloads' schemas by them (#3015).
SP_STRING = ANO_SP_STRING
SP_BYTES = ANO_SP_BYTES
SP_UB1 = ANO_SP_UB1
SP_UB2 = ANO_SP_UB2
SP_UB4 = ANO_SP_UB4
SP_VERSION = ANO_SP_VERSION
SP_STATUS = ANO_SP_STATUS

# Supervisor service payload.
SUPERVISOR_CID = bytes([0, 0, 16, 28, 102, 236, 40, 234])
SUPERVISOR_SERVICE_LIST = [
    SERVICE_SUPERVISOR,
    SERVICE_AUTH,
    SERVICE_ENCRYPTION,
    SERVICE_DATA_INTEGRITY,
]  # the {4, 1, 2, 3} the supervisor announces
SUPERVISOR_STATUS_OK = 31

# Encryption algorithm name -> wire ID.
ENCRYPTION_ALGO_IDS = {
    'RC4_40': 1,
    'RC4_56': 8,
    'RC4_128': 10,
    'RC4_256': 6,
    'DES40C': 3,
    'DES56C': 2,
    '3DES112': 11,
    '3DES168': 12,
    'AES128': 15,
    'AES192': 16,
    'AES256': 17,
}

# Data-integrity algorithm name -> wire ID.
INTEGRITY_ALGO_IDS = {
    'MD5': 1,
    'SHA1': 3,
    'SHA512': 4,
    'SHA256': 5,
    'SHA384': 6,
}

# The container, its services and their subpackets are read and written with
# the _ANO_* schemas in seerdb.common.schemas (#2998), an integer payload by
# its subpacket's type (#3015).


class AnoError(Exception):
    """A malformed ANO packet, or a server-signalled negotiation error."""


# --------------------------------------------------------------------------- #
# Sub-packet encoders — each is length(2) | type(2) | payload.
# --------------------------------------------------------------------------- #


def _subpacket(Type: int, Payload: bytes) -> bytes:
    return encode_ano_subpacket(Type, Payload)


def sp_string(Value: bytes) -> bytes:
    return _subpacket(SP_STRING, Value)


def sp_bytes(Value: bytes) -> bytes:
    return _subpacket(SP_BYTES, Value)


def sp_ub1(Value: int) -> bytes:
    return _subpacket(SP_UB1, encode_ano_int(SP_UB1, Value & 0xFF))


def sp_ub2(Value: int) -> bytes:
    return _subpacket(SP_UB2, encode_ano_int(SP_UB2, Value))


def sp_ub4(Value: int) -> bytes:
    return _subpacket(SP_UB4, encode_ano_int(SP_UB4, Value))


def sp_version(Value: int = VERSION_11_2_0_2) -> bytes:
    return _subpacket(SP_VERSION, encode_ano_int(SP_VERSION, Value))


def sp_status(Value: int) -> bytes:
    return _subpacket(SP_STATUS, encode_ano_int(SP_STATUS, Value))


def sp_ub2_array(Values: list[int]) -> bytes:
    # A UB2 array rides on the `bytes` tag: a 0xDEADBEEF | 3 | count prefix, then
    # each element as a UB2. The header length is 10 + 2*count.
    return _subpacket(SP_BYTES, encode_ano_ub2_array(Values, ANO_MAGIC))


def parse_ub2_array(Payload: bytes) -> list[int]:
    """Decode the payload of a UB2-array sub-packet (see :func:`sp_ub2_array`)."""
    try:
        (Magic, Tag, Ints) = decode_ano_ub2_array(Payload)
    except IndexError as Exc:
        raise AnoError('malformed ANO UB2 array') from Exc
    if Magic != ANO_MAGIC or Tag != 3:
        raise AnoError('malformed ANO UB2 array')
    return Ints


# --------------------------------------------------------------------------- #
# Service + container assembly.
# --------------------------------------------------------------------------- #


def encode_service(ServiceType: int, SubPackets: list[bytes]) -> bytes:
    """A service header (type | count | err=0) followed by its sub-packets."""
    return encode_ano_service(ServiceType, SubPackets)


def encode_ano(
    Services: list[bytes], ContainerVersion: int = VERSION_11_2_0_2
) -> bytes:
    """Wrap already-encoded services (in wire order) in a container header.

    ``ContainerVersion`` is the version stamped in the container header; it
    defaults to :data:`VERSION_11_2_0_2` (what a modern thin client sends). The classic
    sqlplus / thick-OCI null-negotiation reply stamps ``0x00000000`` here instead
    (its per-service versions stay :data:`VERSION_11_2_0_2`) — see the Mirror's
    ``build_ano_null_reply``.
    """
    Body = b''.join(Services)
    Total = ANO_HEADER_LEN + len(Body)
    Head = encode_ano_header(Total, ContainerVersion, len(Services), ANO_MAGIC)
    return Head + Body


# --------------------------------------------------------------------------- #
# Standard client services.
# --------------------------------------------------------------------------- #


def supervisor_service() -> bytes:
    """The supervisor service: version, control-ID, and the announced services."""
    return encode_service(
        SERVICE_SUPERVISOR,
        [
            sp_version(),
            sp_bytes(SUPERVISOR_CID),
            sp_ub2_array(SUPERVISOR_SERVICE_LIST),
        ],
    )


def encryption_service(AlgoNames: list[str]) -> bytes:
    """The encryption service: version, offered algorithm IDs, and a driver flag.

    The offered list is prefixed with the null algorithm (ID 0) — the "no
    service" fallback the server expects at the head of the list.
    """
    Ids = bytes([0]) + bytes(ENCRYPTION_ALGO_IDS[Name] for Name in AlgoNames)
    return encode_service(
        SERVICE_ENCRYPTION,
        [sp_version(), sp_bytes(Ids), sp_ub1(1)],
    )


def data_integrity_service(AlgoNames: list[str]) -> bytes:
    """The data-integrity service: version and the offered checksum algorithm IDs."""
    Ids = bytes([0]) + bytes(INTEGRITY_ALGO_IDS[Name] for Name in AlgoNames)
    return encode_service(
        SERVICE_DATA_INTEGRITY,
        [sp_version(), sp_bytes(Ids)],
    )


# Authentication service markers (no NTS/Kerberos selected by a thin client).
AUTH_MARKER = 0xE0E1
AUTH_STATUS_NONE = 0xFCFF
# The auth-service status a server answers with when no method is selected: in
# the classic sqlplus / thick-OCI (deadbeef) null-negotiation reply, and in the
# reply to a thin client's offer, where the client itself sends AUTH_STATUS_NONE
# (#2858).
AUTH_STATUS_DEADBEEF = 0xFBFF
AUTH_STATUS_SERVER_NONE = AUTH_STATUS_DEADBEEF
# The status a server answers with when it selected an offered method (#2378),
# and the Kerberos one: offered as its number and name, as sqlplus offers it.
AUTH_STATUS_SELECTED = 0xFAFF
AUTH_KERBEROS5 = 1
AUTH_KERBEROS5_NAME = b'KERBEROS5'
# A Kerberos address's type in the AP-REQ round: Kerberos's own numbers
# (RFC 4120), an IPv4 address 2 and an IPv6 one 24.
KRB5_ADDRESS_INET = 2
KRB5_ADDRESS_INET6 = 24


def auth_service(kerberos: bool = False) -> bytes:
    """The authentication service: no method offered, or with ``kerberos``
    the KERBEROS5 method (#2378)."""
    SubPackets = [sp_version(), sp_ub2(AUTH_MARKER), sp_status(AUTH_STATUS_NONE)]
    if kerberos:
        SubPackets += [sp_ub1(AUTH_KERBEROS5), sp_string(AUTH_KERBEROS5_NAME)]
    return encode_service(SERVICE_AUTH, SubPackets)


def auth_round(SubPackets: list[bytes]) -> bytes:
    """One round of an authentication method's own exchange: a container with
    the authentication service alone (#2378)."""
    return encode_ano([encode_service(SERVICE_AUTH, SubPackets)])


def dh_public_key_round(PublicKey: bytes) -> bytes:
    """The second negotiation round: the client's DH public key.

    A one-service container (data-integrity, a single ``bytes`` sub-packet) that
    the client sends after the server's response supplies the DH parameters.
    """
    return encode_ano([encode_service(SERVICE_DATA_INTEGRITY, [sp_bytes(PublicKey)])])


# --------------------------------------------------------------------------- #
# Parsing a negotiation response.
# --------------------------------------------------------------------------- #


def read_subpacket(Data: bytes, Offset: int) -> tuple[int, object, int]:
    """Read one sub-packet at ``Offset``; return ``(type, value, next_offset)``.

    Integer tags decode to ``int``; string/bytes (and the UB2-array) return the
    raw payload ``bytes`` — use :func:`parse_ub2_array` for the latter.
    """
    try:
        (Type, Payload, Rest) = decode_ano_subpacket(Data[Offset:])
    except Truncated as Exc:
        raise AnoError('truncated ANO sub-packet') from Exc
    Offset = len(Data) - len(Rest)
    Size = ANO_INT_SIZES.get(Type)
    if Size is None:
        return (Type, Payload, Offset)
    if len(Payload) != Size:
        raise AnoError(f'an ANO type-{Type} sub-packet of {len(Payload)} bytes')
    return (Type, decode_ano_int(Type, Payload), Offset)


def decode_ano(Data: bytes) -> dict:
    """Parse a negotiation container into ``{version, services}``.

    ``services`` is a list of ``{type, error, subpackets}`` where ``subpackets``
    is a list of ``(type, value)`` from :func:`read_subpacket`. Raises
    :class:`AnoError` on a bad magic or a non-zero error flag.
    """
    try:
        (Header, Rest) = decode_ano_header(Data)
    except IndexError as Exc:
        raise AnoError('ANO packet shorter than its header') from Exc
    if Header['magic'] != ANO_MAGIC:
        raise AnoError(f'bad ANO magic 0x{Header["magic"]:08x}')
    if Header['error'] != 0:
        raise AnoError(f'ANO negotiation error flag {Header["error"]}')
    (Version, Count) = (Header['version'], Header['service_count'])
    Offset = len(Data) - len(Rest)
    Services = []
    for _ in range(Count):
        try:
            (Service, Rest) = decode_ano_service_header(Data[Offset:])
        except IndexError as Exc:
            raise AnoError('truncated ANO service header') from Exc
        (SType, SubCount, SErr) = (
            Service['service_type'],
            Service['subpacket_count'],
            Service['error'],
        )
        Offset = len(Data) - len(Rest)
        SubPackets = []
        for _ in range(SubCount):
            (Type, Value, Offset) = read_subpacket(Data, Offset)
            SubPackets.append((Type, Value))
        Services.append({'type': SType, 'error': SErr, 'subpackets': SubPackets})
    return {'version': Version, 'services': Services}


def container_version(Data: bytes) -> int | None:
    """The version stamped on the negotiation container ``Data`` opens with,
    from its header (_ANO_HEADER), or None when ``Data`` opens with no whole
    header of one (#3003)."""
    if not Data.startswith(ANO_MAGIC_BYTES):
        return None
    try:
        (Header, _) = decode_ano_header(Data)
    except IndexError:
        return None
    return Header['version']


def decode_container(Payload: bytes) -> dict:
    """Locate the ANO negotiation container inside ``Payload`` and decode it.

    A negotiation packet arrives behind a leading header (the TNS/TTC bytes the
    magic follows), so seek to the :data:`ANO_MAGIC_BYTES` prefix before handing
    the container to :func:`decode_ano`. Raises :class:`ValueError` if the magic
    is absent."""
    return decode_ano(Payload[Payload.index(ANO_MAGIC_BYTES) :])


# --------------------------------------------------------------------------- #
# Diffie-Hellman key exchange (carried in the data-integrity service).
# --------------------------------------------------------------------------- #
#
# When the server's data-integrity service reply has 8 sub-packets, the tail
# carries a DH exchange: after (version, algo-id) come the generator bit-length
# and prime bit-length (UB2), then the generator, the prime, the server's public
# key, and the old IV (all `bytes`). The client picks a random private key of the
# same byte length, and computes:
#
#     public_key = generator ** private       (mod prime)   -> sent back
#     session_key = server_public ** private   (mod prime)   -> the shared secret
#     iv = session_key[32:64]
#
# The session key then folds into the crypto/MAC key (a later phase).


@dataclass
class DiffieHellman:
    """The result of the client-side DH computation."""

    # The client public key to send back, left-padded to the prime's byte length.
    public_key: bytes
    # The shared secret — the negotiation session key.
    session_key: bytes
    # The initial IV: bytes 32..64 of the session key.
    iv: bytes


def extract_dh_params(Service: dict) -> tuple[bytes, bytes, bytes, bytes]:
    """Pull ``(generator, prime, server_public, old_iv)`` from a decoded
    data-integrity service that carried a DH exchange (8 sub-packets)."""
    Sub = Service['subpackets']
    if len(Sub) < 8:
        raise AnoError('data-integrity service carries no DH exchange')
    # Sub = version, algo-id, gen-bitlen, prime-bitlen, gen, prime, server-pub, iv.
    return (Sub[4][1], Sub[5][1], Sub[6][1], Sub[7][1])


# The algorithms the seerdb client offers, in the order it offers them (#437).
CLIENT_ENCRYPTION_OFFER = (
    'RC4_40',
    'RC4_56',
    'RC4_128',
    'RC4_256',
    'DES56C',
    'AES128',
    'AES192',
    'AES256',
)
CLIENT_INTEGRITY_OFFER = ('MD5', 'SHA1', 'SHA512', 'SHA256', 'SHA384')


def client_request(kerberos: bool = False) -> bytes:
    """The client's ANO request: the supervisor, authentication (Kerberos's
    when ``kerberos``), encryption and data-integrity services, offering
    :data:`CLIENT_ENCRYPTION_OFFER` and :data:`CLIENT_INTEGRITY_OFFER` (#437,
    #2914). The sync and async connections each wrote it out."""
    return encode_ano(
        [
            supervisor_service(),
            auth_service(kerberos=kerberos),
            encryption_service(list(CLIENT_ENCRYPTION_OFFER)),
            data_integrity_service(list(CLIENT_INTEGRITY_OFFER)),
        ]
    )


@dataclass(frozen=True)
class ClientSelection:
    """What the server chose from the client's ANO request
    (:func:`client_selection`): the encryption and data-integrity algorithm
    ids, and the Diffie-Hellman exchange ``(generator, prime, server_public,
    iv)``, None when the server chose no encryption."""

    encryption: int
    integrity: int
    dh: tuple[bytes, bytes, bytes, bytes] | None


def client_selection(Response: dict) -> ClientSelection:
    """The server's choice in its ANO reply, decoded (:func:`decode_container`),
    as the client acts on it (#2914). A server that only *supports* ANO --
    encryption neither required nor configured -- selects the null algorithm
    and sends no Diffie-Hellman exchange: the session stays in plain text."""
    ByType = {S['type']: S for S in Response['services']}
    Encryption = ByType[SERVICE_ENCRYPTION]['subpackets'][1][1]
    Integrity = ByType[SERVICE_DATA_INTEGRITY]
    IntegrityId = Integrity['subpackets'][1][1]
    if Encryption == 0 or len(Integrity['subpackets']) < 8:
        return ClientSelection(Encryption, IntegrityId, None)
    return ClientSelection(Encryption, IntegrityId, extract_dh_params(Integrity))


def compute_dh(
    Generator: bytes,
    Prime: bytes,
    ServerPublic: bytes,
    Private: bytes | None = None,
) -> DiffieHellman:
    """Run the client half of the DH exchange.

    ``Private`` (the client's random secret, one prime-length block) is generated
    when omitted; pass it only for deterministic tests. Keys are left-padded to
    the prime's byte length, matching what the server expects on the wire.
    """
    ByteLen = len(Prime)
    if ByteLen == 0:
        raise AnoError('empty DH prime')
    G = int.from_bytes(Generator, 'big')
    P = int.from_bytes(Prime, 'big')
    if Private is None:
        Private = token_bytes(ByteLen)
    Priv = int.from_bytes(Private, 'big')
    ServerPub = int.from_bytes(ServerPublic, 'big')
    Public = pow(G, Priv, P)
    Shared = pow(ServerPub, Priv, P)
    SessionKey = Shared.to_bytes(ByteLen, 'big')
    return DiffieHellman(
        public_key=Public.to_bytes(ByteLen, 'big'),
        session_key=SessionKey,
        iv=SessionKey[0x20:0x40],
    )


# --------------------------------------------------------------------------- #
# Server side — the DH group + negotiation response (the Mirror, #448).
# --------------------------------------------------------------------------- #
#
# A server that offers encryption emits the group (generator 2, the RFC 3526
# 2048-bit MODP prime), its own public key, and the fixed IV constant; the client
# replies with its public key and both derive the same shared secret. This is the
# inverse of the client half above.

# The 2048-bit MODP prime (RFC 3526 group 14) a real Oracle server sends.
DH_PRIME = bytes.fromhex(
    'ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74'
    '020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437'
    '4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed'
    'ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05'
    '98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb'
    '9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b'
    'e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf695581718'
    '3995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff'
)
DH_GROUP_BITS = len(DH_PRIME) * 8  # 2048; both bit-length fields carry this
DH_GENERATOR = (2).to_bytes(len(DH_PRIME), 'big')  # generator 2, prime-padded

# The 1024-bit group the 26ai bed sends JDBC thin 11.2 (ojdbc6), whose request
# is stamped 0x0A200000 and which fails on the 2048-bit group (#2858). Oracle's
# own: neither the generator nor the prime is a published group.
DH_LEGACY_GENERATOR = bytes.fromhex(
    '9fa2293098fd74b8d1b4cbf404dbf01c3f18e37445572a0d807fc21c54c0628d'
    'd3ad3349d1545b03e1c3c63dfbcf7aada4de2cd56767b24ca6bab01f2244f2e5'
    '7b43a3158b6ab16749a94103d55362fcf64d029b9a9996a55689783a808f1872'
    '3c387b9e438f90010d3ea44aae8724fec40f0bb15e87e32757c7a25f456c1085'
)
DH_LEGACY_PRIME = bytes.fromhex(
    'd6d02f85b511111bcfd2bdb90b697b83fc3c90a7e12f80503968fdcfb3b92e41'
    'f008276127be8f87eaf90cde605feea3743c9470d03ef15f1cdcb933a79eeab9'
    '5ed0f2e4c4ff53869c71b74376726a4c1d944922bd6151cbdbdb042a82551865'
    'c3f6ddc5fb3b1a2ade7bc92f1e1f1ac2d16fbb4ba5b9f5310e8aa6bff873ef13'
)


@dataclass(frozen=True)
class DhGroup:
    """A Diffie-Hellman group as the server sends it: generator and prime, each
    one prime-length block."""

    generator: bytes
    prime: bytes

    @property
    def bits(self) -> int:
        return len(self.prime) * 8


DH_GROUP_14 = DhGroup(DH_GENERATOR, DH_PRIME)
DH_GROUP_LEGACY = DhGroup(DH_LEGACY_GENERATOR, DH_LEGACY_PRIME)


def dh_group_for(RequestVersion: int) -> DhGroup:
    """The group a real server sends for the version a client's ANO request is
    stamped with: the 2048-bit one from 11.2.0.2 (``0x0B200200``, seerdb and
    python-oracledb), the 1024-bit one below it (JDBC thin 11.2's ``0x0A200000``).

    The checksums don't decide it: 26ai sends seerdb the 2048-bit group with its
    offer narrowed to SHA1 (#2865), which #2858 took for the rule."""
    if RequestVersion >= VERSION_11_2_0_2:
        return DH_GROUP_14
    return DH_GROUP_LEGACY


# The constant IV a real server supplies as the 8th data-integrity sub-packet;
# it keys the data-integrity MAC (not the cipher). ASCII, 20 bytes.
DH_SERVER_IV = b'foo bar baz bat quux'

# The per-service version a real server echoes in its negotiation response: the
# 26ai testbed's release. The client ignores it, but a faithful Mirror sends what
# the wire showed.
_RESPONSE_VERSION = VERSION_23_26_2_0


@dataclass
class ServerDiffieHellman:
    """The server-side DH result: the public key to advertise + the shared key
    once the client's public key arrives."""

    private: int
    public_key: bytes  # sent to the client in the round-1 response
    session_key: bytes | None = None  # filled by :meth:`derive` at round 2
    group: DhGroup = DH_GROUP_14

    def derive(self, ClientPublic: bytes) -> bytes:
        """Compute the shared secret from the client's public key (round 2)."""
        P = int.from_bytes(self.group.prime, 'big')
        Shared = pow(int.from_bytes(ClientPublic, 'big'), self.private, P)
        self.session_key = Shared.to_bytes(len(self.group.prime), 'big')
        return self.session_key


def server_dh_keypair(
    Private: bytes | None = None, Group: DhGroup = DH_GROUP_14
) -> ServerDiffieHellman:
    """Generate the server's DH keypair over ``Group`` (:func:`dh_group_for`).

    ``Private`` (one prime-length block) is random when omitted; pass it only for
    deterministic tests. The shared key is derived later via
    :meth:`ServerDiffieHellman.derive` once the client's public key arrives.
    """
    ByteLen = len(Group.prime)
    if Private is None:
        Private = token_bytes(ByteLen)
    Priv = int.from_bytes(Private, 'big')
    Public = pow(
        int.from_bytes(Group.generator, 'big'), Priv, int.from_bytes(Group.prime, 'big')
    )
    return ServerDiffieHellman(
        private=Priv, public_key=Public.to_bytes(ByteLen, 'big'), group=Group
    )


def encryption_service_response(AlgoId: int) -> bytes:
    """The server's encryption-service reply: version + the selected algorithm."""
    return encode_service(
        SERVICE_ENCRYPTION, [sp_version(_RESPONSE_VERSION), sp_ub1(AlgoId)]
    )


def data_integrity_service_response(
    AlgoId: int, ServerPublic: bytes, Group: DhGroup = DH_GROUP_14
) -> bytes:
    """The server's data-integrity reply carrying the DH exchange (8 sub-packets):
    version, selected algorithm, the two bit-length fields, then generator, prime,
    the server public key, and the IV constant."""
    return encode_service(
        SERVICE_DATA_INTEGRITY,
        [
            sp_version(_RESPONSE_VERSION),
            sp_ub1(AlgoId),
            sp_ub2(Group.bits),
            sp_ub2(Group.bits),
            sp_bytes(Group.generator),
            sp_bytes(Group.prime),
            sp_bytes(ServerPublic),
            sp_bytes(DH_SERVER_IV),
        ],
    )


def supervisor_service_response() -> bytes:
    """The server's supervisor reply: version, an OK status, and the service
    list (mirrors what a real 11g/26ai server sends)."""
    return encode_service(
        SERVICE_SUPERVISOR,
        [
            sp_version(_RESPONSE_VERSION),
            sp_status(SUPERVISOR_STATUS_OK),
            sp_ub2_array([SERVICE_SUPERVISOR, SERVICE_AUTH]),
        ],
    )


def auth_service_response() -> bytes:
    """The server's authentication reply: version + the no-method status.

    The status is 0xFBFF, as the 26ai bed answers both seerdb and JDBC thin 11.2.
    seerdb's client also takes the 0xFCFF a client sends, but JDBC thin 11.2
    reads that as "Authentication service received status failure" (#2858)."""
    return encode_service(
        SERVICE_AUTH,
        [sp_version(_RESPONSE_VERSION), sp_status(AUTH_STATUS_SERVER_NONE)],
    )


def encode_ano_response(
    EncId: int, IntId: int, ServerPublic: bytes, Group: DhGroup = DH_GROUP_14
) -> bytes:
    """Assemble the full server negotiation response advertising the selected
    encryption + data-integrity algorithms and the DH exchange (#448) over
    ``Group``, the one the server keypair was made in."""
    return encode_ano(
        [
            supervisor_service_response(),
            auth_service_response(),
            encryption_service_response(EncId),
            data_integrity_service_response(IntId, ServerPublic, Group),
        ]
    )


def offered_algorithm_ids(Request: dict, ServiceType: int) -> list[int]:
    """The algorithm IDs a client offered for a service in its round-1 request
    (the service's second sub-packet is the id list, null-prefixed)."""
    ByType = {S['type']: S for S in Request['services']}
    Service = ByType.get(ServiceType)
    if Service is None or len(Service['subpackets']) < 2:
        return []
    (_Type, Ids) = Service['subpackets'][1]
    return list(Ids) if isinstance(Ids, bytes | bytearray) else []


def client_public_key(Round2: dict) -> bytes:
    """Pull the client's DH public key from a decoded round-2 container (a lone
    data-integrity service whose first sub-packet is the key bytes)."""
    ByType = {S['type']: S for S in Round2['services']}
    Service = ByType.get(SERVICE_DATA_INTEGRITY)
    if Service is None or not Service['subpackets']:
        raise AnoError('round-2 container carries no client public key')
    (_Type, Key) = Service['subpackets'][0]
    if not isinstance(Key, bytes | bytearray):
        raise AnoError('client public key is not a byte string')
    return bytes(Key)
