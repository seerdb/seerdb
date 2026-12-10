# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""Every TTC message schema, each in one place (#2970).

A schema says what a message carries; :mod:`seerdb.common.wire_schema`
compiles it, per dialect, into an encoder and a decoder. The client and the
Mirror use the same compiled codecs, which :mod:`seerdb.common.tns` builds
from the schemas here and keeps under the names callers know."""

from seerdb.common import wire_schema
from seerdb.common.tns_consts import (
    TNS_AQ_MESSAGE_ID_LENGTH,
    TNS_FUNC_APP_CONTEXT,
    TNS_FUNC_DIRECT_PATH_LOAD_STREAM,
    TNS_FUNC_DIRECT_PATH_OP,
    TNS_FUNC_DIRECT_PATH_PREPARE,
    TNS_FUNC_NOTIFY,
    TNS_FUNC_SESSION_RELEASE,
    TNS_FUNC_SET_END_TO_END_ATTR,
    TNS_FUNC_TPC_TXN_CHANGE_STATE,
    TNS_FUNC_TPC_TXN_SWITCH,
    TNS_MAX_SHORT_LENGTH,
    TNS_MSG_TYPE_ONEWAY_FN,
    TNS_SERVER_PIGGYBACK_AC_REPLAY_CONTEXT,
    TNS_SERVER_PIGGYBACK_EXT_SYNC,
    TNS_SERVER_PIGGYBACK_LTXID,
    TNS_SERVER_PIGGYBACK_OS_PID_MTS,
    TNS_SERVER_PIGGYBACK_SESS_RET,
    TNS_SERVER_PIGGYBACK_SESS_SIGNATURE,
    TNS_SERVER_PIGGYBACK_SYNC,
    TNS_SUBSCR_STOP_NOTIF,
    TNS_TYPE_ADT,
    TTI_ALL7,
    TTI_ALL8,
    TTI_CLOSE,
    TTI_DCB,
    TTI_DNY,
    TTI_DTY,
    TTI_END_OF_RESPONSE,
    TTI_EXEC,
    TTI_FETCH,
    TTI_FUN,
    TTI_IOV,
    TTI_IRD,
    TTI_KOD,
    TTI_KPN,
    TTI_LOB,
    TTI_LOBOPS,
    TTI_LOGOFF,
    TTI_MSG_TYPE_PIGGYBACK,
    TTI_OCCA,
    TTI_OER,
    TTI_PARSE,
    TTI_PING,
    TTI_PRO,
    TTI_RPA,
    TTI_RXD,
    TTI_RXH,
    TTI_STA,
    TTI_SVR_PIGGYBACK,
    TTI_TOKEN,
    TTI_VERSION,
)
from seerdb.common.vector import VECTOR_BIND_DESCRIPTOR

# The messages both dialects write with the same fields (#2064), one schema
# each, compiled for each dialect once (seerdb.common.wire_schema).
# TTI_STA: the OER call status and the end-to-end sequence.
_STA: wire_schema.Schema = (
    ('const', bytes([TTI_STA])),
    ('n4', 'call_status'),
    # 10g's: 9.2 ends at the call status, `09 01 05` (#2768).
    ('when', 'has_sequence', (('n2', 'sequence'),)),
)


# The end-of-response marker a server that negotiated it ends a response with
# (#155/#132): a logoff's reply is a TTI_STA and this.
_END_OF_RESPONSE: wire_schema.Schema = (('const', bytes([TTI_END_OF_RESPONSE])),)


# TTI_LOB: LOB_DATA.
_LOB_DATA: wire_schema.Schema = (('const', bytes([TTI_LOB])), ('lob', 'content'))


# The SYNC server piggyback (#1776, #2020): its DTYs, then keyword-value pairs,
# each a text value and a binary value, either of them empty, and its flags.
# 8i's RPA (_O8I_RPA) and a queue message's extensions (_AQ_MSG_PROPS) carry
# the same pairs.
_KEYWORD_VALUE_PAIR: wire_schema.Schema = (
    ('n4', 'text_length'),
    ('when', 'text_length', (('value', 'text'),)),
    ('n4', 'binary_length'),
    ('when', 'binary_length', (('value', 'binary'),)),
    ('n2', 'keyword'),
)


_SYNC: wire_schema.Schema = (
    ('const', bytes([TTI_SVR_PIGGYBACK, TNS_SERVER_PIGGYBACK_SYNC])),
    ('n2', 'dty_count'),
    ('u8', 'dty_length'),
    ('n4', 'pair_count'),
    ('u8', 'pairs_length'),
    ('each', 'pairs', 'pair_count', _KEYWORD_VALUE_PAIR),
    ('n4', 'flags'),
)


# The LTXID server piggyback (#2654): the logical transaction id a service with
# COMMIT_OUTCOME on reports in the login reply and after each call that starts
# or ends a transaction, as a ub4 length, then the value with its own length.
_LTXID: wire_schema.Schema = (
    ('const', bytes([TTI_SVR_PIGGYBACK, TNS_SERVER_PIGGYBACK_LTXID])),
    ('n4', 'length'),
    ('when', 'length', (('value', 'ltxid'),)),
)


# The piggybacks an Application Continuity service adds (#2654), read as
# python-oracledb reads them and not kept: the replay context
# (AC_REPLAY_CONTEXT), EXT_SYNC, and the session signature (SESS_SIGNATURE).
_AC_REPLAY_CONTEXT: wire_schema.Schema = (
    ('const', bytes([TTI_SVR_PIGGYBACK, TNS_SERVER_PIGGYBACK_AC_REPLAY_CONTEXT])),
    ('n2', 'dty_count'),
    ('u8', 'dty_length'),
    ('n4', 'flags'),
    ('n4', 'error_code'),
    ('u8', 'queue'),
    ('n4', 'length'),
    ('when', 'length', (('value', 'context'),)),
)


_EXT_SYNC: wire_schema.Schema = (
    ('const', bytes([TTI_SVR_PIGGYBACK, TNS_SERVER_PIGGYBACK_EXT_SYNC])),
    ('n2', 'dty_count'),
    ('u8', 'dty_length'),
)


_SESS_SIGNATURE: wire_schema.Schema = (
    ('const', bytes([TTI_SVR_PIGGYBACK, TNS_SERVER_PIGGYBACK_SESS_SIGNATURE])),
    ('n2', 'dty_count'),
    ('u8', 'dty_length'),
    ('n8', 'flags'),
    ('n8', 'client_signature'),
    ('n8', 'server_signature'),
)


# The session a DRCP broker hands out (SESS_RET, #130): the DTYs, the session's
# state as key-value pairs behind a byte no field is known for, then its flags,
# id and serial number. Read past, as python-oracledb reads it; that one came
# makes the session a pooled server's.
_SESS_RET: wire_schema.Schema = (
    ('const', bytes([TTI_SVR_PIGGYBACK, TNS_SERVER_PIGGYBACK_SESS_RET])),
    ('n2', 'dty_count'),
    ('u8', 'dty_length'),
    ('n2', 'count'),
    (
        'when',
        'count',
        (
            ('pad', 1),
            (
                'each',
                'pairs',
                'count',
                (
                    ('n4', 'key_length'),
                    ('when', 'key_length', (('value', 'key'),)),
                    ('n4', 'value_length'),
                    ('when', 'value_length', (('value', 'value'),)),
                    ('n2', 'pair_flags'),
                ),
            ),
        ),
    ),
    ('n4', 'session_flags'),
    ('n4', 'session_id'),
    ('n2', 'serial'),
)


# The shared server's process id (OS_PID_MTS), read past.
_OS_PID_MTS: wire_schema.Schema = (
    ('const', bytes([TTI_SVR_PIGGYBACK, TNS_SERVER_PIGGYBACK_OS_PID_MTS])),
    ('n2', 'pid_length'),
    ('value', 'pid'),
)


# A key-value pair written with two lengths each (python-oracledb's
# write_bytes_with_two_lengths: a ub4 count, then the bytes with their own
# length when there are any), and a ub4 of flags. The client's piggybacks
# carry them, and so do the server's session-state pairs (`_RPA_TAIL`), where
# the flags are the keyword, a 23ai column's annotations
# (`_DCB_ANNOTATIONS`), and a login's OSESSKEY and AUTH and their pre-10g
# replies (`_AUTH_HEAD`, `_PRE10_AUTH_REPLY`).
_KEY_VALUE_PAIR: wire_schema.Schema = (
    ('n4', 'key_length'),
    ('when', 'key_length', (('value', 'key'),)),
    ('n4', 'value_length'),
    ('when', 'value_length', (('value', 'value'),)),
    ('n4', 'flags'),
)


# The return-parameters block's (TTI_RPA) three fields after its al8o4l words
# (#1141): the transaction id (al8txl), raw bytes behind their length; the
# session-state pairs, a count and `_KEY_VALUE_PAIR`s -- 11g reports a
# CURRENT_SCHEMA change as two, the name under keyword 168 and its id under
# 169; and 10g's change-notification registration, raw bytes behind their
# length, which 9.2 predates and doesn't send (#2768). The caller passes
# `has_registration`.
_RPA_TAIL: wire_schema.Schema = (
    ('n4', 'transaction_length'),
    ('bytes', 'transaction', 'transaction_length'),
    ('n4', 'pair_count'),
    ('each', 'pairs', 'pair_count', _KEY_VALUE_PAIR),
    (
        'when',
        'has_registration',
        (
            ('n4', 'registration_length'),
            ('bytes', 'registration', 'registration_length'),
        ),
    ),
)


# The return-parameters block itself (#859, #2960): the al8o4l count, its
# words, then `_RPA_TAIL`. What follows depends on the call: the status, or a
# server piggyback first -- a session-state change reports its new value in a
# SYNC piggyback after an empty tail (`encode_session_state_response`).
_RPA_BLOCK: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    ('n4', 'al8o4l'),
    ('each', 'words', 'al8o4l', (('n4', 'word'),)),
    *_RPA_TAIL,
)


# The per-iteration affected-row counts an array DML answers when the client
# asked for arraydmlrowcounts (#18/#859): the execute's return-parameters
# block, all empty here, then the count and one ub4 per iteration. A prefix:
# the OER that ends the response follows separately.
_ROWCOUNTS_BLOCK: wire_schema.Schema = (
    *_RPA_BLOCK,
    ('n4', 'count'),
    ('each', 'counts', 'count', (('n4', 'value'),)),
)


# The CREATE_TEMP reply (#412/#846): the minted locator (a ub2 length then its
# bytes), the character set and a flags byte. A prefix -- the status OER that
# ends the response follows separately.
_CREATE_TEMP_RESPONSE: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    ('be2', 'locator_length'),
    ('bytes', 'locator', 'locator_length'),
    ('n4', 'charset'),
    ('u8', 'flags'),
)


# The TTI_PRO protocol-negotiation reply (PROTOCOL.md 4.1): the server's TTC
# version byte and a trailing zero, the NUL-terminated banner, the charset id
# and a flags byte, the charset-element array (a count then five bytes each),
# the FDO blob (a big-endian length then its bytes), and the two length-prefixed
# capability arrays. Its integers are fixed-width, not the codec's variable
# form, so every field is dialect-independent.
_PRO: wire_schema.Schema = (
    ('const', bytes([TTI_PRO])),
    ('u8', 'server_version'),
    ('pad', 1),
    ('cstr', 'banner'),
    ('le2', 'charset_id'),
    ('u8', 'server_flags'),
    ('le2', 'charset_count'),
    ('each', 'charset_elements', 'charset_count', (('bytes', 'element', 5),)),
    ('be2', 'fdo_length'),
    ('bytes', 'fdo', 'fdo_length'),
    ('u8', 'compile_caps_length'),
    ('bytes', 'compile_caps', 'compile_caps_length'),
    ('u8', 'runtime_caps_length'),
    ('bytes', 'runtime_caps', 'runtime_caps_length'),
)


# TTI_FETCH: the cursor and the rows the client has room for.
_FETCH: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TTI_FETCH])),
    ('u8', 'seq'),
    ('token', 'token_number'),
    ('n4', 'cursor'),
    ('n4', 'rows'),
)


# An execute by cursor id, TTI_EXEC (function 4), and the fetch-carrying form
# (78): the cursor, the iterations, the options and a second option word, then
# -- with binds -- an RXD row of values, which each dialect reads its own way.
# The client re-executes a cached cursor on the native form with it (#2535),
# and the Mirror reads it, thin and OCI (#2991). Thin and OCI 11.2 send the
# second option word, to 10g as to 11g; OCI 9.2 sends none.
_EXEC_BY_CURSOR: wire_schema.Schema = (
    ('const', bytes([TTI_FUN])),
    ('u8', 'function'),
    ('u8', 'seq'),
    ('token', 'token_number'),
    ('n4', 'cursor'),
    ('n4', 'iterations'),
    ('n4', 'options'),
    ('when', 'has_options_2', (('n4', 'options_2'),)),
)


# OALL8, the execute, through its define count (#2064): the same fields in
# both dialects, as python-oracledb writes them, measured against sqlplus 10.2,
# 11g, 18c and 23.26 captures. What follows the define count differs by form.
# In a wide OCI preamble one of prefetch_rows and max_long is the ub8; every
# sqlplus capture has 1 and 0 there, which can't tell which, and nothing reads
# them. A native 9.2 client's fetch tells (#798): its LONG cap, 23, is the ub8
# after a zero prefetch_rows, so max_long is the ub8, as the cap is 8i's
# max_long; the execute's 1 and 0 read the same either way.
_ALL8_HEAD: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TTI_ALL8])),
    ('u8', 'seq'),
    ('token', 'token_number'),
    ('n4', 'options'),
    ('n4', 'cursor'),
    ('ptr', 'sql_present'),
    ('wn4', 'sql_length'),
    ('ptr', 'al8i4_present'),
    ('wn4', 'al8i4_length'),
    ('ptr', 'al8o4'),
    ('ptr', 'al8o4l'),
    ('n4', 'prefetch_size'),
    ('n4', 'prefetch_rows'),
    ('wn4', 'max_long'),
    ('ptr', 'binds_present'),
    ('wn4', 'bind_count'),
    ('ptr', 'al8app'),
    ('ptr', 'al8txn'),
    ('ptr', 'al8txl'),
    ('ptr', 'al8kv'),
    ('ptr', 'al8kvl'),
    ('ptr', 'defines_present'),
    ('wn4', 'define_count'),
)


# A thin OALL8 whole: the head above, then the fields python-oracledb names
# (execute.pyx), the SQL and the al8i4 array; the OAC and RXD tokens follow it.
# Each block comes in by the field version, or by the server's version:
# - has_objects: the registration id's low word and the al8objlist / al8objlen
#   pointers, the `00 00 01` all but 9.2 read (#2768);
# - has_blv: al8blv to al8regid_msb, which 11g reads and a 10.x server does not;
# - has_al8pidmlrc: 12.1's array-DML row-count pointers and iteration count
#   (#18), which a 12.1 server refuses the call without (#1144);
# - has_sql_signature: 12.2's SQL signature and SQL id;
# - has_chunk_ids: 12.2 EXT 1's chunk ids.
# The SQL, when there is one, is length-framed from 12.1 (framed_sql) and bare
# before (bare_sql), after a sql_length that 9.2 counts in characters
# (_o7_sql_length). A message has the one or the other.
_ALL8: wire_schema.Schema = (
    *_ALL8_HEAD,
    (
        'when',
        'has_objects',
        (
            ('n4', 'registration_id'),
            ('ptr', 'al8objlist'),
            ('ptr', 'al8objlen'),
        ),
    ),
    (
        'when',
        'has_blv',
        (
            ('ptr', 'al8blv'),
            ('n4', 'al8blvl'),
            ('ptr', 'al8dnam'),
            ('n4', 'al8dnaml'),
            ('n4', 'registration_id_msb'),
        ),
    ),
    (
        'when',
        'has_al8pidmlrc',
        (
            ('ptr', 'al8pidmlrc'),
            ('n4', 'al8pidmlrcbl'),
            ('ptr', 'al8pidmlrcl'),
        ),
    ),
    (
        'when',
        'has_sql_signature',
        (
            ('ptr', 'al8sqlsig'),
            ('n4', 'sql_signature_length'),
            ('ptr', 'sql_id'),
            ('n4', 'sql_id_size'),
            ('ptr', 'sql_id_length'),
        ),
    ),
    ('when', 'has_chunk_ids', (('ptr', 'chunk_ids'), ('n4', 'chunk_id_count'))),
    ('when', 'framed_sql', (('when', 'sql_present', (('value', 'sql'),)),)),
    ('when', 'bare_sql', (('when', 'sql_present', (('bytes', 'sql', 'sql_length'),)),)),
    ('each', 'al8i4', 'al8i4_length', (('n4', 'word'),)),
)


# Oracle 8i's OALL8 (#2284): the execute a 9.2 OCI client sends, as 8.1.7 reads
# it. The OALL8 head above through al8kvl -- 9.2 has no defines -- then the SQL
# text when there is one, then the al8i4 array of twelve ub4s. What the
# 9.2-client capture and every 8i request seerdb sends carry in it: [0] 1 for
# an execute and 0 for a fetch, [1] the execute flag for a statement (0 for a
# query, whose execute waits for its fetch) or the rows a fetch asks for, and
# [7] the statement type (O8I_STMT_*); the rest are 0.
#
# The same execute at a 9.2 server's 64-bit widths (_O9I, #798) carries the
# defines' pointer and count, which an 8.1.7 server does not read.
_O8I_ALL8: wire_schema.Schema = (
    *_ALL8_HEAD[:-2],
    ('only', 'o9i', _ALL8_HEAD[-2:]),
    ('when', 'sql_present', (('chr', 'sql'),)),
    *(('n4', f'al8i4_{i}') for i in range(12)),
)


# The end of a describe (TTI_DCB), and of a REF CURSOR's inline one: the
# describe time, four flags (dcbflag, dcbmdbz, dcbmnpr, dcbmxpr) and, from
# 11.2, the result cache's query key. The date and the key are each a ub4
# length then, in thin when there is one, the value, as python-oracledb skips
# them; the Mirror sends both empty in thin. OCI has a lead byte, a 7-byte
# date (zero, as the Mirror leaves it) and the key's length alone. A LOB
# describe sets dcbmdbz (#405). 9.2's describe ends at the date (has_flags,
# #2768).
_DESCRIBE_TRAILER: wire_schema.Schema = (
    ('only', 'oci', (('u8', 'date_lead'),)),
    ('n4', 'date_length'),
    ('only', 'oci', (('value', 'date'),)),
    ('only', 'thin', (('when', 'date_length', (('value', 'date'),)),)),
    (
        'when',
        'has_flags',
        (
            ('n4', 'dcbflag'),
            ('n4', 'dcbmdbz'),
            ('n4', 'dcbmnpr'),
            ('n4', 'dcbmxpr'),
            (
                'when',
                'has_query_key',
                (
                    ('n4', 'query_key_length'),
                    (
                        'only',
                        'thin',
                        (('when', 'query_key_length', (('value', 'query_key'),)),),
                    ),
                ),
            ),
        ),
    ),
)


# A LONG / LONG RAW cell: the content, then its trailing indicators -- the
# actual length and, in thin only, the return code -- zero for an ordinary
# value (#407, #484).
_LONG_CELL: wire_schema.Schema = (
    ('long', 'content'),
    ('n4', 'actual_length'),
    ('only', 'thin', (('n4', 'return_code'),)),
)


# A 23ai column's annotation map (fv >= 23.1 EXT 3, #89, #1082): a ub4 that
# is 1 when the column has annotations and 0 when it has none, which ends the
# map; then a byte, the number of pairs, a byte, each pair as a `_KEY_VALUE_PAIR`
# (the key, the value, a ub4 of flags), and a trailing ub4 of flags. 23ai
# sends 01, 0x10, the count and 0x16 for one, two and three pairs alike
# (captured); what the two bytes mean is not known, and python-oracledb skips
# them, as it skips the flags.
_DCB_ANNOTATIONS: wire_schema.Schema = (
    ('n4', 'annotations_present'),
    (
        'when',
        'annotations_present',
        (
            ('u8', 'annotations_lead'),
            ('n4', 'annotation_count'),
            ('u8', 'annotation_pairs_lead'),
            ('each', 'annotations', 'annotation_count', _KEY_VALUE_PAIR),
            ('n4', 'annotation_flags'),
        ),
    ),
)


# A describe column (TTI_DCB), in thin's field order, which OCI keeps (#2064).
# OCI's own parts, measured against live 11g and 18c describes (#265, #1282,
# #2050):
# - a first-column marker and a lead byte (0x00 for a typed column, as in a
#   bind descriptor);
# - from the 12c band, two inserted 4-byte slots, ahead of the continuation
#   flags and of the character set;
# - in a plain column, zero runs a typed one lacks: six bytes behind the
#   version, one behind the form, and the oaccolid slot, which thin carries
#   from 12.2 and 18c fills on a character column;
# - one byte at the end.
# Thin's own: the column position, which OCI doesn't carry, and 23ai's domain,
# annotations and vector descriptor.
_DCB_COLUMN: wire_schema.Schema = (
    (
        'only',
        'oci',
        (
            ('u8', 'marker'),
            ('u8', 'lead'),
            # A typed column (XMLTYPE) leads 00, and has neither OCI's padding
            # nor the column id.
            ('derive', 'oci_plain', lambda v: v['lead'] == 1),
            ('derive', 'has_oaccolid', lambda v: v['lead'] == 1),
        ),
    ),
    ('u8', 'data_type'),
    ('u8', 'flags'),
    ('u8', 'precision'),
    ('scale', 'scale'),
    ('n4', 'buffer_size'),
    ('n4', 'max_array'),
    ('only', 'oci', (('when', 'oci_12c', (('const', bytes(4)),)),)),
    ('n4', 'cont_flags'),
    ('n4', 'toid_length'),
    ('when', 'toid_length', (('value', 'toid'),)),
    ('n2', 'version'),
    ('only', 'oci', (('when', 'oci_plain', (('const', bytes(6)),)),)),
    ('only', 'oci', (('when', 'oci_12c', (('const', bytes(4)),)),)),
    ('n2', 'charset'),
    ('u8', 'csfrm'),
    ('only', 'oci', (('when', 'oci_plain', (('const', bytes(1)),)),)),
    ('n4', 'max_size'),
    ('when', 'has_oaccolid', (('n4', 'oaccolid'),)),
    ('u8', 'null_ok'),
    ('u8', 'v7_name_length'),
    ('n4', 'name_length'),
    ('only', 'thin', (('when', 'name_length', (('value', 'name'),)),)),
    ('only', 'oci', (('value', 'name'),)),
    ('n4', 'type_schema_length'),
    ('when', 'type_schema_length', (('value', 'type_schema'),)),
    ('n4', 'type_name_length'),
    ('when', 'type_name_length', (('value', 'type_name'),)),
    # 10g's: 9.2's column ends at the type name (#2768).
    ('only', 'thin', (('when', 'has_position', (('n4', 'position'),)),)),
    ('when', 'has_uds', (('n4', 'uds_flags'),)),
    ('only', 'oci', (('u8', 'reserved'),)),
    (
        'only',
        'thin',
        (
            (
                'when',
                'has_domain',
                (
                    ('n4', 'domain_schema_length'),
                    ('when', 'domain_schema_length', (('value', 'domain_schema'),)),
                    ('n4', 'domain_name_length'),
                    ('when', 'domain_name_length', (('value', 'domain_name'),)),
                ),
            ),
            ('when', 'has_annotations', _DCB_ANNOTATIONS),
            (
                'when',
                'has_vector',
                (
                    ('n4', 'vector_dimensions'),
                    ('u8', 'vector_format'),
                    ('u8', 'vector_flags'),
                ),
            ),
        ),
    ),
)


# A describe from its max row size on, ahead of its trailer: what a query's
# TTI_DCB carries after its preamble, an implicit result's describe and a REF
# CURSOR's value inline. The max row size, the column count, in thin a byte
# when there are columns, and the columns.
_DESCRIBE_COLUMNS: wire_schema.Schema = (
    ('n4', 'max_row_size'),
    ('n4', 'count'),
    ('only', 'thin', (('when', 'count', (('u8', 'reserved'),)),)),
    ('each', 'columns', 'count', _DCB_COLUMN),
)


_DESCRIBE_BODY: wire_schema.Schema = (*_DESCRIBE_COLUMNS, *_DESCRIBE_TRAILER)


# A REF CURSOR OUT value (#483, #2014): a lead byte -- 0x01 in thin, 0x4c in
# OCI -- the cursor's describe, its id and the return code every OUT value
# ends on. A CURSOR(...) column's cell in thin is the same without the return
# code (#826).
_REFCURSOR_OUT: wire_schema.Schema = (
    ('u8', 'lead'),
    *_DESCRIBE_BODY,
    ('n4', 'cursor'),
    ('when', 'has_return_code', (('n2', 'return_code'),)),
)


# The TTI_IRD block a PL/SQL DBMS_SQL.RETURN_RESULT answers with (#121/#826): a
# count, then per result a preamble the client skips (a ub1 length and that
# many bytes), the column describe body and the server cursor id. OCI puts a
# zero byte before the describe, where a REF CURSOR OUT value has its lead
# byte, then the describe and trailer as that value carries them (21c to
# sqlplus 23.26, with one result and with two, #2431).
_IMPLICIT_RESULTS: wire_schema.Schema = (
    ('const', bytes([TTI_IRD])),
    ('n4', 'count'),
    (
        'each',
        'results',
        'count',
        (
            ('u8', 'preamble_length'),
            ('bytes', 'preamble', 'preamble_length'),
            ('only', 'oci', (('u8', 'lead'),)),
            *_DESCRIBE_BODY,
            ('n4', 'cursor_id'),
        ),
    ),
)


# A physical ROWID cell (#484, #2017): a lead byte -- thin's present
# indicator, OCI's length -- then the data object, relative file, block and
# row numbers, with an unused field behind the file in thin only.
_ROWID_CELL: wire_schema.Schema = (
    ('u8', 'lead'),
    ('n4', 'object'),
    ('n4', 'file'),
    ('only', 'thin', (('n4', 'unused'),)),
    ('n4', 'block'),
    ('n4', 'row'),
)


# A LOB column's cell (#405, #413, #853, #1287): the locator's length, then --
# for a client that reads them -- the LOB's size and chunk size, then the
# locator. NULL to OCI is the length at zero and nothing more.
_LOB_CELL: wire_schema.Schema = (
    ('n4', 'locator_length'),
    (
        'when',
        'locator_length',
        (
            ('when', 'has_metadata', (('n8', 'size'), ('n4', 'chunk_size'))),
            ('value', 'locator'),
        ),
    ),
)


# The cell for a define that asks for the data with the locator
# (TNS_LOB_PREFETCH_FLAG, #2859), as 11.2.0.2 sends it JDBC thin 11.2: the
# data between the chunk size and the locator. A CLOB or NCLOB has a flag
# saying a charset follows (1 for a CLOB, which names AL16UTF16; 0 for an
# NCLOB) and its charset form ahead of it, the data UTF-16 for both; a BLOB
# has its bytes alone. A NULL is the plain cell's.
_LOB_CELL_PREFETCH: wire_schema.Schema = (
    ('n4', 'locator_length'),
    ('n8', 'size'),
    ('n4', 'chunk_size'),
    (
        'when',
        'prefetch_text',
        (
            ('u8', 'has_charset'),
            ('when', 'has_charset', (('n2', 'charset'),)),
            ('u8', 'prefetch_csfrm'),
        ),
    ),
    ('value', 'data'),
    ('value', 'locator'),
)


# An object (ADT) value, a row cell's and an OUT bind's (#116, §40.4): a head
# each dialect writes its own way, then the image's length, the TOP_LEVEL flags
# and -- unless the value is NULL -- the image. Thin's head is the type id, an
# empty object OID, the snapshot and the version; OCI's is the type's REF and a
# lead of `01` and zeros (ten from a live 11g, eight from a live 18c).
_OBJECT_FRAME: wire_schema.Schema = (
    (
        'only',
        'thin',
        (
            ('n4', 'toid_length'),
            ('when', 'toid_length', (('value', 'toid'),)),
            ('n4', 'oid_length'),
            ('n4', 'snapshot'),
            ('n4', 'version'),
        ),
    ),
    ('only', 'oci', (('raw', 'type_ref'), ('raw', 'lead'))),
    ('n4', 'image_length'),
    ('n2', 'flags'),
    ('when', 'has_image', (('value', 'image'),)),
)


# The CLOSE_CURSORS (OCCA) piggyback (#191, #1517): the cursors a client
# frees, in front of its next call. Live 11g, sqlplus closing cursors 3 and 1:
# `11 69 11 | fe ff..ff | 02 00 00 00 00 00 00 00 | 03 00 00 00 01 00 00 00`.
_CLOSE_CURSORS: wire_schema.Schema = (
    ('const', bytes([TTI_MSG_TYPE_PIGGYBACK, TTI_OCCA])),
    ('u8', 'seq'),
    ('token', 'token_number'),
    ('ptr', 'cursors_present'),
    ('n8', 'count'),
    ('each', 'cursors', 'count', (('n4', 'cursor'),)),
)


# The head every piggyback message shares: the piggyback marker, the function
# code, the sequence, and -- from 23ai (fv >= 23.1 EXT 1) -- the ub8 request
# token (`_fun_header`'s, for piggybacks). The token is 0 for an ordinary
# piggyback and the call's own number in a pipelined burst (#132). The bespoke
# body of each piggyback follows; CLOSE_CURSORS bakes its own function into the
# const above and carries its cursor list, so it keeps its own schema.
_PIGGYBACK_HEAD: wire_schema.Schema = (
    ('const', bytes([TTI_MSG_TYPE_PIGGYBACK])),
    ('u8', 'func'),
    ('u8', 'seq'),
    ('token', 'token_number'),
)


# The bodies that follow _PIGGYBACK_HEAD, one per function (#2773). The client
# writes them and the Mirror reads them (decode_client_piggyback). The head
# stays out of them: its token is read by the field version, which the value
# kind's chunking would then follow too, and the encoders write values past 252
# bytes at the default. Their key-value pairs are `_KEY_VALUE_PAIR`.
# SET_END_TO_END_ATTR (135, #183): two pointers no field is sent for, the flags
# naming the attributes this flush changes, a (changed, length) header per
# attribute slot, then the value of each one set. The execution context id and
# sequence and the Kerberos forwarded ticket's key and target have slots and
# are never sent.
# Before 12.1 (_PIG_END_TO_END_10), as JDBC thin 11.2 sends it to 10.2 (#2810),
# there is no dbop slot, and each value is its bytes alone, its length in its
# header; 12.1's frames each one as text.
_E2E_SLOTS = (
    'client_identifier',
    'module',
    'action',
    'cideci',
    'cidcct',
    'client_info',
    'cidkstk',
    'cidktgt',
    'dbop',
)


_E2E_ATTRS = ('client_identifier', 'module', 'action', 'client_info', 'dbop')


def _pig_end_to_end(v12: bool) -> wire_schema.Schema:
    slots = _E2E_SLOTS if v12 else _E2E_SLOTS[:-1]
    names = _E2E_ATTRS if v12 else _E2E_ATTRS[:-1]
    return (
        ('ptr', 'cidnam_present'),
        ('ptr', 'cidser_present'),
        ('n4', 'flags'),
        *(
            field
            for slot in slots
            for field in (('ptr', f'{slot}_changed'), ('n4', f'{slot}_length'))
        ),
        *(
            (
                'when',
                f'{name}_length',
                (('value', name),) if v12 else (('bytes', name, f'{name}_length'),),
            )
            for name in names
        ),
    )


_PIG_END_TO_END: wire_schema.Schema = _pig_end_to_end(True)


_PIG_END_TO_END_10: wire_schema.Schema = _pig_end_to_end(False)


# The application context (154, #1775): one namespace's entries set, or the
# namespace cleared when there are none. The zero byte before the namespace
# exists from field version 12.1; a server reading at 11.2 rejects it
# (ORA-03120).
_PIG_APP_CONTEXT: wire_schema.Schema = (
    ('ptr', 'namespace_present'),
    ('n4', 'namespace_length'),
    ('ptr', 'entries_present'),
    ('n4', 'count'),
    ('n4', 'flags'),
    ('when', 'has_namespace_pad', (('pad', 1),)),
    ('value', 'namespace'),
    ('each', 'entries', 'count', _KEY_VALUE_PAIR),
)


# ALTER SESSION (204, #1776): key-value pairs, of which TXN_PRIORITY is the one
# a client sends; its pair flags are 1 for an empty value.
_PIG_ALTER_SESSION: wire_schema.Schema = (
    ('n4', 'flags'),
    ('ptr', 'pairs_present'),
    ('n4', 'count'),
    ('each', 'pairs', 'count', _KEY_VALUE_PAIR),
)


# The session state (176, #464): a request boundary, as a ub8.
_PIG_SESSION_STATE: wire_schema.Schema = (('n8', 'state'),)


# The end-user security context (205, #460): an attach flag and keyword-value
# pairs, each its flags, then keyword, text and value with two lengths each.
_PIG_END_USER_SEC: wire_schema.Schema = (
    ('n4', 'attach_flag'),
    ('ptr', 'pairs_present'),
    ('n4', 'count'),
    (
        'each',
        'pairs',
        'count',
        (
            ('n4', 'pair_flags'),
            ('n4', 'keyword_length'),
            ('when', 'keyword_length', (('value', 'keyword'),)),
            ('n4', 'text_length'),
            ('when', 'text_length', (('value', 'text'),)),
            ('n4', 'value_length'),
            ('when', 'value_length', (('value', 'value'),)),
        ),
    ),
)


# The close of temp LOBs (TTI_LOBOPS, 96, #852): FREE_TEMP's fixed block with
# the ARRAY bit on the operation, then the locators, `locators_length` bytes of
# them, each with a big-endian ub2 length. No count is sent. Every other field
# is zero. The source locator's pointer is a ub4 here, and the SCN's length a
# ub8 written as two ub4s.
_PIG_FREE_TEMP_LOBS: wire_schema.Schema = (
    ('ptr', 'locators_present'),
    ('n4', 'locators_length'),
    ('ptr', 'dest_present'),
    ('n4', 'dest_length'),
    ('n4', 'source_pointer'),
    ('n4', 'source_length'),
    ('u8', 'source_offset'),
    ('u8', 'dest_offset'),
    ('ptr', 'charset_present'),
    ('n4', 'operation'),
    ('ptr', 'scn_present'),
    ('n4', 'lobscn'),
    ('n4', 'lobscnl_high'),
    ('n4', 'lobscnl_low'),
    ('u8', 'flag'),
    ('ptr', 'array_lob_1_present'),
    ('n4', 'array_lob_1_length'),
    ('ptr', 'array_lob_2_present'),
    ('n4', 'array_lob_2_length'),
    ('ptr', 'array_lob_3_present'),
    ('n4', 'array_lob_3_length'),
    ('bytes', 'locators', 'locators_length'),
)


# SET_SCHEMA (152, #837): `connection.current_schema = x` in python-oracledb.
# Read off a live 23ai, varying the name to separate the fields: a constant
# flag byte, the length as a ub4, then the name with its length again. Both
# lengths scale -- a 299-character name sends `02 01 2b` and then a chunked
# (0xFE) value -- so neither can be assumed single-byte.
_PIG_SET_SCHEMA: wire_schema.Schema = (
    ('ptr', 'schema_present'),
    ('n4', 'schema_length'),
    ('value', 'schema'),
)


# The pipeline's begin (199, #132): a reserved sb4, a byte no field is known
# for, and the error mode.
_PIG_PIPELINE_BEGIN: wire_schema.Schema = (
    ('n4', 'reserved'),
    ('pad', 1),
    ('u8', 'mode'),
)


# TTI_LOBOPS (96), the head every operation shares (#412, #2064): the source
# and destination locators' pointers and lengths, the short offsets, three
# pointer flags, the operation. OCI sends thin's fields with 8-byte pointers
# and ub4 counts, measured against sqlplus 10.2, 11g and 23.26 READs; sqlplus
# 11.2 writes the wide counts (wn4) as ub8, as it does in its OALL8 (#866,
# #2251). Two of the head's four are wide: the operation sits eight bytes later
# than in the narrow form, not sixteen. The source length is one, the only one
# those captures carry a value in. The other was taken for the destination
# length until a native 9.2 client's WRITE at offset 3 (#798) put the source
# offset straight after a ub4 destination length; so it is the destination
# offset, the one field left -- the earlier captures carry zero in both.
_LOBOPS_HEAD: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TTI_LOBOPS])),
    ('u8', 'seq'),
    ('token', 'token_number'),
    ('ptr', 'source_present'),
    ('wn4', 'source_length'),
    ('ptr', 'dest_present'),
    ('n4', 'dest_length'),
    ('n4', 'short_source_offset'),
    ('wn4', 'short_dest_offset'),
    ('ptr', 'charset_present'),
    ('ptr', 'short_amount_present'),
    ('ptr', 'null_lob_present'),
    ('wn4', 'operation'),
)


# A READ, after the head: the SCN array's pointer and length, the source and
# destination offsets, the amount's pointer, three array-LOB slots, then the
# source locator and -- if its pointer said so -- the amount.
_LOBOPS_READ: wire_schema.Schema = (
    *_LOBOPS_HEAD,
    ('ptr', 'scn_present'),
    ('wn4', 'scn_length'),
    ('n8', 'source_offset'),
    ('n8', 'dest_offset'),
    ('ptr', 'amount_present'),
    ('ptr', 'array_slot_1'),
    ('wn4', 'array_length_1'),
    ('ptr', 'array_slot_2'),
    ('wn4', 'array_length_2'),
    ('ptr', 'array_slot_3'),
    ('wn4', 'array_length_3'),
    ('bytes', 'locator', 'source_length'),
    ('when', 'amount_present', (('n8', 'amount'),)),
)


# Every request a thin client makes (#2773): a READ's fields, with the charset
# the head's pointer announces behind the locator, ahead of the amount.
# python-oracledb's CREATE_TEMP is the one that sets it: a 40-byte zero
# locator, the session duration (10) in the destination length, the charset
# form in the source offset (1 a CLOB, 2 an NCLOB, 0 a BLOB), the LOB type in
# the destination offset, then the charset and no amount (#1066). A WRITE has
# an amount below 12.1 only (#2803); its data follows as a LOB_DATA message of
# its own (_lobops_write_data), not a field here. The locator
# is the field as sent: a temp LOB's with its ub2 length, counted in the
# source length, a column LOB's raw.
_LOBOPS_REQUEST: wire_schema.Schema = (
    *_LOBOPS_READ[:-1],
    ('when', 'charset_present', (('n2', 'charset'),)),
    _LOBOPS_READ[-1],
)


# A CREATE_TEMP below 12.1 (#2803), as JDBC thin 11.2 sends 10.2 and 11.2
# alike and OCI 11.2 sends in its own widths (#2466): a READ's fields with
# the SCN array's pointer and its one slot, and the amount's pointer, then the
# charset, the SCN slot and the duration (10) again as the amount.
_LOBOPS_CREATE_TEMP: wire_schema.Schema = (
    *_LOBOPS_READ[:-1],
    ('n2', 'charset'),
    ('n4', 'scn'),
    ('n8', 'amount'),
)


# What a temporary LOB's creation reply opens with before 12c, to 10g+ and to
# JDBC thin 9.2 alike (#2997): the RPA, the new locator with its ub2 length,
# the charset and the SCN slot.
_CREATE_TEMP_REPLY_HEAD: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    ('be2', 'locator_length'),
    ('bytes', 'locator', 'locator_length'),
    ('n2', 'charset'),
    ('n4', 'scn'),
)


# Its reply: the new locator, the charset, the SCN slot -- a value that varies
# from call to call, and is at times negative (`81 02`) -- and an amount of 1.
# A prefix: the status follows.
_CREATE_TEMP_REPLY_PRE12: wire_schema.Schema = (
    *_CREATE_TEMP_REPLY_HEAD,
    ('n8', 'amount'),
)


# Its reply: the content as LOB_DATA, then the return parameters -- the
# locator echoed and the amount read, in the LOB's own units (#405, #413,
# #903). The locator goes raw, at the length the READ declared, which the
# reader is given (`locator_length`), not length-prefixed. A prefix: the
# status follows. The thin client walks the content itself, to resume across
# packets (`lob_read_reply_step`), and decodes the rest (`[2:]`, #2960).
_LOB_READ_REPLY: wire_schema.Schema = (
    *_LOB_DATA,
    ('const', bytes([TTI_RPA])),
    ('bytes', 'locator', 'locator_length'),
    ('n8', 'amount'),
)


# A login's OSESSKEY or AUTH request (TTI_SESS 118 / TTI_AUTH 115, #2064): a
# pointer, the user's length, the mode, a pointer, the pair count, two
# pointers, the user, then the key-value pairs. sqlplus 10.2 and 11.2 send
# thin's fields with 8-byte pointers and ub4 lengths, declaring each length at
# three times the character count, a conversion buffer's worth; the value
# behind it carries the real one (#265, #1764). Their count is a ub4 in a ub8's
# slot, and its upper four bytes are left unset: 10.2 writes address bytes
# there and 11.2 whatever its buffer held, so they are skipped, never read as
# part of the count (#2249). Oracle 8i's OSESSKEY and OAUTH (#2284) are this
# head at the 8i codec's widths, the count a ub4 alone, and their pairs these;
# the replies an RPA, a ub2 pair count and the pairs (`_PRE10_AUTH_REPLY`).
# 9i's are this head thin-coded, the user raw (#2342). Each pair is a
# `_KEY_VALUE_PAIR`. Not on the wire, so given to the decoder: whether a
# 23ai OAUTH carries its has-user pointer (thin only, detected by its first
# byte), and whether the user is length-prefixed (thin from 12.1, OCI always)
# or raw.
_AUTH_HEAD: wire_schema.Schema = (
    ('const', bytes([TTI_FUN])),
    ('u8', 'subtype'),
    ('u8', 'seq'),
    ('only', 'thin', (('when', 'has_user_ptr', (('n4', 'has_user'),)),)),
    ('ptr', 'pointer_1'),
    ('n4', 'user_length'),
    ('n4', 'mode'),
    ('ptr', 'pointer_2'),
    ('only', 'thin', (('n8', 'pair_count'),)),
    # A 64-bit OCI client's count is a ub8 whose high half it leaves unset --
    # sqlplus 9.2 leaves what was in the buffer there -- and 11.1 reads it
    # in 4 bytes (#3027).
    ('only', 'oci', (('n4', 'pair_count'), ('n8_rest',))),
    ('only', 'o8i', (('n4', 'pair_count'),)),
    ('ptr', 'pointer_3'),
    ('ptr', 'pointer_4'),
    ('when', 'user_prefixed', (('value', 'user'),)),
    ('when', 'user_raw', (('bytes', 'user', 'user_length'),)),
)


# A bind's descriptor, its OAC (#116, #2064): thin's fields in thin's order.
# OCI's -- measured against sqlplus 10.2, 11.2 and 23.26 binding VARCHAR2,
# CHAR, NCHAR, NVARCHAR2, NUMBER, BINARY_FLOAT / DOUBLE, CLOB, NCLOB,
# REFCURSOR and GET_LINES' object -- are a describe column's without the column's
# own (_DCB_COLUMN): a lead byte (0x00 for a typed bind), the 12c band's two
# inserted slots, and in a plain bind the zero runs a typed one lacks and the
# oaccolid slot. 41 bytes for a plain bind before 12c, 49 from it; 47 and 55 for
# an object. OCI declares a character bind's length at its client buffer's
# size -- three bytes a character, two for NCHAR -- and its characters as max
# characters. Thin's oaccolid follows max_chars from 12.2 (has_oaccolid).
_OAC: wire_schema.Schema = (
    ('only', 'oci', (('u8', 'lead'),)),
    ('u8', 'data_type'),
    ('derive', 'oci_plain', lambda v: v['data_type'] != TNS_TYPE_ADT),
    ('u8', 'flags'),
    ('u8', 'precision'),
    ('n1', 'scale'),
    ('n4', 'max_length'),
    ('n4', 'max_array'),
    ('only', 'oci', (('when', 'oci_12c', (('pad', 4),)),)),
    ('n4', 'cont_flags'),
    ('n4', 'toid_length'),
    ('when', 'toid_length', (('value', 'toid'),)),
    ('n2', 'version'),
    ('only', 'oci', (('when', 'oci_plain', (('pad', 6),)),)),
    ('only', 'oci', (('when', 'oci_12c', (('pad', 4),)),)),
    ('n2', 'charset'),
    ('u8', 'csfrm'),
    ('only', 'oci', (('when', 'oci_plain', (('pad', 1),)),)),
    ('n4', 'max_chars'),
    ('only', 'oci', (('when', 'oci_plain', (('n4', 'oaccolid'),)),)),
    ('only', 'thin', (('when', 'has_oaccolid', (('n4', 'oaccolid'),)),)),
)

# Oracle 11.1's bind descriptor in the native form (#3027): `_OAC` without what
# OCI adds from 11.2 on, no lead byte, padding or column id, 29 bytes at fixed
# widths. Measured against sqlplus 11.2's binds to 11.1.0.6.
_OAC_111: wire_schema.Schema = tuple(
    _F for _F in _OAC if _F[:2] != ('only', 'oci') and _F[0] != 'derive'
)


# The values of the binds whose framing is not a plain DALC (#2773), each
# written by encode_token_rxd and read by the Mirror's _read_bind_value.
#
# A REF CURSOR bind (#1047, #1048): a count, then that many cursor ids. An IN
# bind hands the server an open cursor, a count of 1 and its id; the OUT form,
# "open one for me", is written by hand (_refcursor_bind_value).
_REFCURSOR_BIND: wire_schema.Schema = (
    ('n4', 'count'),
    ('each', 'ids', 'count', (('n4', 'id'),)),
)


# A CLOB / BLOB bound by its locator (#91, #412): python-oracledb's
# write_lob_with_length, a ub4 length and the locator, its own ub2 length in
# front, framed as text is -- in 64-byte chunks past 64 bytes before 12.1, as
# ojdbc14 sends 9.2 a temporary CLOB's 86-byte locator (SeerODBC #169). A
# BFILE's is the same with the locator a value whatever the version.
_LOB_BIND: wire_schema.Schema = (('n4', 'length'), ('chr', 'locator'))


_BFILE_BIND: wire_schema.Schema = (('n4', 'length'), ('value', 'locator'))


# A native JSON (#70) or VECTOR (#62) bind's value, inline: the fixed
# descriptor python-oracledb sends for a LOB-backed inline bind, the image's
# length as three big-endian bytes (#1008), 22 zero bytes, then the image as a
# RAW. The descriptor is not checked when read.
# A UROWID cell (#484, #904), the Mirror's to write and the client's to read: a
# ub4 byte count, then the rowid -- its tag and body -- as a value up to 252
# bytes, and past that in the 0xFE run of 252-byte chunks a LONG takes, as an
# index-organized table's long rowid comes. Either form is read by its marker.
# A zero count is NULL.
_UROWID_CELL: wire_schema.Schema = (
    ('n4', 'length'),
    ('derive', 'short_form', lambda v: 0 < v['length'] <= TNS_MAX_SHORT_LENGTH),
    ('derive', 'long_form', lambda v: v['length'] > TNS_MAX_SHORT_LENGTH),
    ('when', 'short_form', (('value', 'rowid'),)),
    ('when', 'long_form', (('long', 'rowid'),)),
)


_NATIVE_BIND: wire_schema.Schema = (
    ('bytes', 'descriptor', len(VECTOR_BIND_DESCRIPTOR) - 1),
    ('bytes', 'image_length', 3),
    ('pad', 22),
    ('chr', 'image'),
)


# Oracle 9i's bind descriptor and define entry (#2284): thin's OAC through its
# csfrm -- 9.2 has no max_chars -- at field version 2, without the fields only
# OCI writes. The four fields between the size and the charset are the array
# length, the continuation flags, the type's OID and its version: zeros but for
# an object, which names its type there as ojdbc14 does (#2258).
_O7_OAC: wire_schema.Schema = tuple(
    f for f in _OAC[: _OAC.index(('n4', 'max_chars'))] if f[0] not in ('only', 'derive')
)


# A 9i describe's column: the OAC above, then whether it takes NULLs (00 NOT
# NULL, 01 nullable), its name -- one byte of its length in bytes, which the
# server caps at 255, a ub4 of its length in characters, and the name -- and
# the schema and name of its type, each a ub4 length and the name when there is
# one. Only an object column has them, `01 03 03 PYO`, `01 06 06 TY2248` on
# 9.2.0.4 (#2258); every other column sends `00 00` there.
_O7_DESCRIBE_COLUMN: wire_schema.Schema = (
    *_O7_OAC,
    ('u8', 'null_ok'),
    ('u8', 'name_bytes'),
    ('n4', 'name_chars'),
    ('chr', 'name'),
    ('n4', 'type_schema_length'),
    ('when', 'type_schema_length', (('chr', 'type_schema'),)),
    ('n4', 'type_name_length'),
    ('when', 'type_name_length', (('chr', 'type_name'),)),
)


# The RPA answering the 0x62 describe call: a ub4 column count, `01 <n>` up
# to 255 and `02 01 2c` for 300 (#2306), then each column; the call's status
# follows.
_O7_DESCRIBE: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    ('n4', 'count'),
    ('each', 'columns', 'count', _O7_DESCRIBE_COLUMN),
)


# Oracle 8i's describe (#2284, PROTOCOL.md §19.10): the TTI_DCB 8.1.7 sends
# ahead of a query's rows. The head of 10g's (decode_token_dcb) -- the
# describe-info preamble, the max row size, the column count and, when there
# are columns, a byte (0x33) -- then 9i's columns at OCI's fixed widths, and
# the describe time, a ub4 length and the date; 10g's flags and query key
# are not there. Read from 14 describes of a live 8.1.7 with the rows next.
_O8I_DESCRIBE: wire_schema.Schema = (
    ('const', bytes([TTI_DCB])),
    ('value', 'preamble'),
    ('n4', 'max_row_size'),
    ('n4', 'count'),
    ('when', 'count', (('u8', 'reserved'),)),
    ('each', 'columns', 'count', _O7_DESCRIBE_COLUMN),
    ('n4', 'date_length'),
    ('when', 'date_length', (('value', 'date'),)),
)


# An 8i REF CURSOR OUT bind's cell in a block reply (#2710): the opened
# cursor's describe -- a query's TTI_DCB body with its first two fields the
# other way round, the row size before an empty preamble -- then its cursor
# id and a ub2. Read from sqlplus 9.2's `OPEN :c FOR` against 8.1.7 (two
# columns, cursor 2); sqlplus then fetches the rows by that id.
_O8I_REFCURSOR_OUT: wire_schema.Schema = (
    ('n4', 'max_row_size'),
    ('value', 'preamble'),
    ('n4', 'count'),
    ('when', 'count', (('u8', 'reserved'),)),
    ('each', 'columns', 'count', _O7_DESCRIBE_COLUMN),
    ('n4', 'date_length'),
    ('when', 'date_length', (('value', 'date'),)),
    ('n4', 'cursor'),
    ('n2', 'trailer'),
)


# 8i's rows (#2284, PROTOCOL.md §19.10) are 9i's row header (`_O7_RXH` and
# `_O7_VECTORS`) at the 8i codec's widths -- the bit vector a ub4 length and
# a value, set in a fetch whose row repeats columns -- and then each cell: the
# value and a 4-byte trailer, an sb2 indicator (-1 NULL) and a ub2 return
# code. A NULL is the trailer alone, `ff ff 00 00`; a value's length byte is
# never 0xff, longer text coming in chunks. A LONG or LONG RAW comes chunked
# however short, and a NULL one as a bare zero with return code 1405. A LOB is
# a ub4 length and the locator, 0 and no locator for NULL; a ROWID a byte,
# 0x0e (0 for NULL), and the rowid at fixed widths, as in the status; a
# UROWID a ub2 length and the logical rowid. Read from 47 row streams of a
# live 8.1.7.
_O8I_CELL: wire_schema.Schema = (
    ('chr', 'value'),
    ('n2', 'indicator'),
    ('n2', 'return_code'),
)


_O8I_NULL_CELL: wire_schema.Schema = (('n2', 'indicator'), ('n2', 'return_code'))


_O8I_LONG_CELL: wire_schema.Schema = (
    ('long', 'value'),
    ('n2', 'indicator'),
    ('n2', 'return_code'),
)


# A 9.2 server sends a 9.2 client 8i's LOB, UROWID and ROWID cells without their
# indicator and return code (#798): a LOB's ub4 length and, when it is not zero,
# the locator; a UROWID's ub2 length and the rowid. Read live on 9.2.
_O9I_LOB_CELL: wire_schema.Schema = (
    ('n4', 'length'),
    ('when', 'length', (('value', 'locator'),)),
)


_O8I_LOB_CELL: wire_schema.Schema = (
    *_O9I_LOB_CELL,
    ('n2', 'indicator'),
    ('n2', 'return_code'),
)


# An object or collection column's cell in a 9.2 OALL8 row (#798): thin's object
# framing (_read_object_column) at fixed widths -- the type reference (36 bytes),
# the object OID and the snapshot, each a ub4 length and its bytes; a ub2
# version; a ub4 image length, zero for a NULL value; ub2 flags; then the packed
# image. Read from native_9i_objects.pcap: `24000000 24 <ref> 00000000 00000000
# 0000 0a000000 0100 0a 84010a02c102036f6e65` for PYO_O798_PT(1, 'one').
#
# A queue's payload is the same image (#128): a RAW or JSON queue's, with the
# three ids empty and an image whose first four bytes are a header, in every
# form; an object queue's in a native form, as its object binds carry it
# (#2805).
_OBJECT_IMAGE: wire_schema.Schema = (
    ('n4', 'toid_length'),
    ('when', 'toid_length', (('value', 'toid'),)),
    ('n4', 'oid_length'),
    ('when', 'oid_length', (('value', 'oid'),)),
    ('n4', 'snapshot_length'),
    ('when', 'snapshot_length', (('value', 'snapshot'),)),
    ('n2', 'version'),
    ('n4', 'image_length'),
    ('n2', 'flags'),
    ('when', 'image_length', (('value', 'image'),)),
)


# An object or collection column's cell in an 8i row (SeerODBC #168): 9.2's
# native cell above at the 8i codec's widths, then a row cell's indicator and
# return code. A NULL keeps the framing, with no image and the -1 indicator.
# Read from sqlplus 9.2 against 8.1.7.
_O8I_OBJECT_CELL: wire_schema.Schema = (
    *_OBJECT_IMAGE,
    ('n2', 'indicator'),
    ('n2', 'return_code'),
)


# A rowid at fixed widths, as an 8i status and ROWID cell carry it (#1079): the
# data object, the file, a reserved byte, the block, the slot. A 9.2 server
# writes it to a 9.2 client aligned, the file and the slot each padded to four
# bytes (#798): a ROWID cell's 16 bytes, read live against ROWIDTOCHAR, and the
# status's.
_O8I_ROWID_FIELDS: wire_schema.Schema = (
    ('n4', 'rowid_object'),
    ('n2', 'rowid_file'),
    ('only', 'o8i', (('pad', 1),)),
    ('only', 'o9i', (('pad', 2),)),
    ('n4', 'rowid_block'),
    ('n2', 'rowid_slot'),
    ('only', 'o9i', (('pad', 2),)),
)


_O9I_ROWID_CELL: wire_schema.Schema = (
    ('u8', 'size'),
    ('when', 'size', _O8I_ROWID_FIELDS),
)


_O8I_ROWID_CELL: wire_schema.Schema = (
    *_O9I_ROWID_CELL,
    ('n2', 'indicator'),
    ('n2', 'return_code'),
)


_O9I_UROWID_CELL: wire_schema.Schema = (
    ('n2', 'length'),
    ('when', 'length', (('value', 'urowid'),)),
)


_O8I_UROWID_CELL: wire_schema.Schema = (
    *_O9I_UROWID_CELL,
    ('n2', 'indicator'),
    ('n2', 'return_code'),
)


# 8i's I/O vector, the "bind prompt" a PL/SQL block's reply opens with (#2284,
# PROTOCOL.md §19.14): 9i's (`_O7_IOV`) at the 8i codec's widths, but with its
# iterations a ub2 -- the binds are `iterations * 256 + requests`, 300 coming
# as `2c 00 01 00` (#2311) -- then the iterations this time, 1, and eight
# bytes zero in every reply measured, where the buffer length and the two
# vector lengths go; then one direction byte per bind, as on 9i. The values
# of the binds the block writes follow in a TTI_RXD, each a value and an sb2
# indicator (-1 for NULL), with no return code; an OUT bind the block never
# assigned is `ff` and the indicator 3105 (`ff 21 0c`), as 9i's is (#801).
# Read from 20 live 8.1.7 block replies with nothing left over.
_O8I_IOV: wire_schema.Schema = (
    ('const', bytes([TTI_IOV])),
    ('u8', 'flags'),
    ('n2', 'requests'),
    ('n2', 'iterations'),
    ('n4', 'iterations_this_time'),
    ('const', bytes(8)),
)


_O8I_OUT_CELL: wire_schema.Schema = (('chr', 'value'), ('n2', 'indicator'))


# An OUT bind the block never assigned, as 8i, 9i and a pooled 11g block
# write it: `ff` and the indicator, 3105 (`ff 21 0c`, #801). 11g writes it
# too for a RETURNING that matched no row (#2466).
_OUT_UNASSIGNED: wire_schema.Schema = (
    ('const', b'\xff'),
    ('n2', 'indicator'),
)


# Oracle 9i's short status (PROTOCOL.md §19.2, #2284): the 10g+ OER without its
# call status and sequence number. The head runs to the rowid of the row a DML
# touched (#1079): row count, ORA code, the two array-error fields, cursor id,
# the error's offset in the SQL (#2263), then the SQL type, fatal flag, flags --
# a ub2, `00` when zero, as at 10g and 11g (#1995) -- cursor options, a
# compressed integer, `01 08` on a session that logged on with the XA names
# (#2691) and `00` otherwise, UPI parameter and warning flags, 0x20 for an
# object that compiled with errors (#2262), and the rowid: data object, file,
# a reserved byte, block, slot.
_O7_STATUS_HEAD: wire_schema.Schema = (
    ('const', bytes([TTI_OER])),
    ('n4', 'rows'),
    ('n4', 'code'),
    ('n4', 'array_error'),
    ('n4', 'array_error_2'),
    ('n4', 'cursor'),
    ('n4', 'position'),
    ('u8', 'sql_type'),
    ('u8', 'fatal'),
    ('n2', 'flags'),
    ('n4', 'cursor_options'),
    ('u8', 'upi_param'),
    ('u8', 'warnings'),
    ('n4', 'rowid_object'),
    ('n4', 'rowid_file'),
    ('pad', 1),
    ('n4', 'rowid_block'),
    ('n4', 'rowid_slot'),
)


def _batch_array(name: str, count: str, element: str) -> wire_schema.Schema:
    # A batch-error code or offset array (#18, #2247), as every server from 9.2
    # to 23ai writes it (captured, #2793): the count, then
    # - one element as a value of its own, its length and the integer;
    # - from two elements, 0xFE, each element as a chunk of its own, and a 00.
    #   A chunk's length is a ub1 before 12.1 and a ub4 from it, as the value
    #   kind frames chunks; the caller passes `chunk_ub1` / `chunk_ub4`.
    # python-oracledb reads exactly that. The elements packed into one value
    # read the same up to 252 bytes, and past that its chunks split elements.
    one = f'{name}_one'
    chunked = f'{name}_chunked'
    chunk = (
        ('when', 'chunk_ub1', (('u8', 'size'),)),
        ('when', 'chunk_ub4', (('n4', 'size'),)),
        ('n4', element),
    )
    return (
        ('n4', count),
        ('derive', one, lambda values: values[count] == 1),
        ('derive', chunked, lambda values: values[count] > 1),
        ('when', one, (('each', name, count, (('u8', 'size'), ('n4', element))),)),
        (
            'when',
            chunked,
            (('const', b'\xfe'), ('each', name, count, chunk), ('const', b'\x00')),
        ),
    )


# ... and the rest: OS error, statement and call numbers, padding, the
# iterations, the oerrdd, the arrays a `batcherrors` call collects -- the codes
# and the offsets each a `_batch_array`, the messages a count, an indicator and
# each message's length, text and two bytes (#2247) -- and, when the code is
# set, the server's message, ORA-01403's too, which the server writes in chunks
# of 64 bytes past 64, as it writes text. Read from 57 live 9.2.0.4 statuses
# with nothing left over. The indicator is 0x16 from every server measured, 9.2
# to 23ai; no reader uses it. A message's text follows its length even when
# that is 0, as python-oracledb reads it.
_O7_STATUS_TAIL: wire_schema.Schema = (
    ('n4', 'os_error'),
    ('u8', 'statement'),
    ('u8', 'call'),
    ('n2', 'padding'),
    ('n4', 'iterations'),
    ('n4', 'oerrdd_length'),
    ('when', 'oerrdd_length', (('value', 'oerrdd'),)),
    *_batch_array('batch_codes', 'batch_code_count', 'code'),
    *_batch_array('batch_offsets', 'batch_offset_count', 'offset'),
    ('n4', 'batch_message_count'),
    ('when', 'batch_message_count', (('u8', 'batch_message_indicator'),)),
    (
        'each',
        'batch_messages',
        'batch_message_count',
        (('n4', 'length'), ('chr', 'text'), ('pad', 2)),
    ),
    ('when', 'code', (('chr', 'message'),)),
)


# ... or, to a client of TTC 8.2 such as JDBC thin 9.2 (ojdbc14), the short
# rest: OS error, statement and call numbers, padding and the iterations, then
# the message, with no oerrdd and no batch arrays (#2770). 9.2.0.4, 10.2.0.5,
# 11.2.0.2 and 18c all answer ojdbc14 so, and 9.2.0.4 answers seerdb's client
# with the long one above (captured).
_O7_STATUS_SHORT_TAIL: wire_schema.Schema = (
    ('n4', 'os_error'),
    ('u8', 'statement'),
    ('u8', 'call'),
    ('n2', 'padding'),
    ('n4', 'iterations'),
    ('when', 'code', (('chr', 'message'),)),
)


# 9i's row header (#2284): flags, the number of columns requested, the
# iteration, the iterations the fetch asked for (10), the buffer length, then
# (`_O7_VECTORS`, shared with the I/O vector) the column bit vector and the rowid, each a ub4 length
# and the bytes: the 10g+ RXH. 9.2.0.4 sends seerdb both lengths, zero in every
# reply, repeated values or not; it sends ojdbc14 neither, the header ending
# at the buffer length and the first row's 07 straight after it (captured).
# A ub4 never opens with 07, and a 04 would be a bit vector of 2**24 bytes,
# so a row or the status there says the short form.
_O7_RXH: wire_schema.Schema = (
    ('const', bytes([TTI_RXH])),
    ('u8', 'flags'),
    ('n2', 'requests'),
    ('n2', 'iteration'),
    ('n2', 'iterations'),
    ('n2', 'buffer_length'),
)


# Oracle 11.1's row header in the native form (#3027): 9i's, its iteration
# and the iterations asked for ub4s, as python-oracledb reads them, then
# `_O7_VECTORS`. Measured against sqlplus 11.2's session with 11.1.0.6: a
# three-column fetch of 15 rows leads `06 02 03 00 00 00 00 00 0f 00 00 00
# 00 00`, then the bit vector `01 00 00 00 01 07` and the rowid's `00 00 00 00`.
_O111_RXH: wire_schema.Schema = (
    ('const', bytes([TTI_RXH])),
    ('u8', 'flags'),
    ('n2', 'requests'),
    ('n4', 'iteration'),
    ('n4', 'iterations'),
    ('n2', 'buffer_length'),
)


_O7_VECTORS: wire_schema.Schema = (
    ('n4', 'bit_vector_length'),
    ('when', 'bit_vector_length', (('value', 'bit_vector'),)),
    ('n4', 'rowid_length'),
    ('when', 'rowid_length', (('value', 'rowid'),)),
)


# A 9i row's cell: the value, then its indicator, a signed ub4 -- 0 for a value,
# -1 (`81 01`) for NULL, which comes with an empty value; a long one comes in
# chunks of 64 bytes, as the server writes text. A LONG or LONG RAW comes
# chunked however short, and a NULL one is a bare zero (#102). A LOB's value is a
# ub4 length and, when it is not zero, the locator; a column described with no
# length sends the indicator alone (#1185).
_O7_CELL: wire_schema.Schema = (('chr', 'value'), ('n4', 'indicator'))


_O7_LOB_CELL: wire_schema.Schema = (
    ('n4', 'length'),
    ('when', 'length', (('value', 'locator'),)),
    ('n4', 'indicator'),
)


_O7_LONG_CELL: wire_schema.Schema = (('long', 'value'), ('n4', 'indicator'))


_O7_EMPTY_CELL: wire_schema.Schema = (('n4', 'indicator'),)


# The I/O vector (TTI_IOV) a 9i PL/SQL block's reply opens with, its "bind
# prompt" (#2284): python-oracledb's `_process_io_vector`, which 10g+ sends as
# well (PROTOCOL.md 6.5). Flags (5), the requests and the iterations, whose sum
# `iterations * 256 + requests` is the number of binds (#2311), the iterations
# this time (1), the buffer length, then `_O7_VECTORS` -- the lengths 9.2.0.4
# sends seerdb and not ojdbc14, as in the row header -- and one direction byte
# per bind, 0x10 OUT, 0x20 IN, 0x30 IN OUT, which `_o7_iov` reads.
_O7_IOV: wire_schema.Schema = (
    ('const', bytes([TTI_IOV])),
    ('u8', 'flags'),
    ('n2', 'requests'),
    ('n4', 'iterations'),
    ('n4', 'iterations_this_time'),
    ('n2', 'buffer_length'),
)


# The I/O vector 10g+ sends and the Mirror writes, the head of a PL/SQL
# block's reply: 9i's (`_O7_IOV`), then the fast-fetch bit vector and the
# rowid, each a ub4 length and that many bytes as they are -- python-oracledb's
# `_process_io_vector` skips them raw, where `_O7_VECTORS` frames them as
# values; no server has sent either non-empty. One direction byte per bind
# follows, `iterations * 256 + requests` of them, as after 9i's.
_IOV: wire_schema.Schema = (
    *_O7_IOV,
    ('n4', 'bit_vector_length'),
    ('bytes', 'bit_vector', 'bit_vector_length'),
    ('n4', 'rowid_length'),
    ('bytes', 'rowid', 'rowid_length'),
)


# A 9i TTI_LOBOPS request (#2284): the 10g+ head (`_LOBOPS_HEAD`) at field
# version 2, then the SCN array's pointer and length, the source locator
# whole -- a ub2 length and its body, the bytes `source_length` counts -- and
# the short amount when its pointer says so: a READ's or WRITE's count, TRIM's
# new length, OPEN's mode, FILE_OPEN's 0x0b, 0 for the sizes the reply fills
# in. 9i has no long offsets, no array slots and no amount pointer. Matches
# ojdbc14's GET_LENGTH, READ, WRITE, TRIM, OPEN, IS_OPEN, CLOSE and FILE_OPEN
# / FILE_CLOSE (#102, #2259). Read as an amount pointer and a value of the
# body, the locator's ub2 length looked the same up to a body of 252 bytes;
# past it, a BFILE's with a long file name, the value went out in chunks,
# and 9.2.0.4 refused the call with ORA-03120 (#2331). 8i's request is the
# same at the 8i codec's widths, byte for byte for every READ, FILE_OPEN,
# GET_LENGTH and FILE_CLOSE a live 8.1.7 session sends (#2284); in chunks, a
# long BFILE locator closed its session.
_O7_LOBOPS: wire_schema.Schema = (
    *_LOBOPS_HEAD,
    ('ptr', 'scn_present'),
    # A wide count, as in _LOBOPS_READ: a ub8 from a 64-bit 9.2 client (#798).
    ('wn4', 'scn_length'),
    ('bytes', 'locator', 'source_length'),
    # CREATE_TEMP's charset, which ojdbc14 sets, as `01 1f` (SeerODBC #169).
    ('when', 'charset_present', (('n2', 'charset'),)),
    ('when', 'short_amount_present', (('n4', 'short_amount'),)),
)


# Its reply, on 8i at the 8i codec's widths: the RPA, the locator as the
# server now has it (a ub2 length and
# the body; FILE_OPEN's has its open flag set, a WRITE's is updated), then the
# short amount if the request asked for one -- a GET_LENGTH's length, OPEN's
# mode -- and IS_OPEN's answer, 1 or 0, in the null-LOB field it set. CLOSE
# asks for neither and gets neither. The status follows. A 9.2 server answers a
# 9.2 client the same, but IS_OPEN in a single byte (#798, native_9i_lob_ops.pcap),
# as 8.1.7 answers OCI 9.2 (#2804, oci92_lob_is_open_reply_8i.hexdump).
_O7_LOBOPS_REPLY: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    ('be2', 'locator_length'),
    ('bytes', 'locator', 'locator_length'),
    ('when', 'short_amount_present', (('n4', 'short_amount'),)),
    (
        'when',
        'null_lob_present',
        (
            ('only', 'thin', (('n4', 'flag'),)),
            ('only', 'o8i', (('u8', 'flag'),)),
            ('only', 'o9i', (('u8', 'flag'),)),
        ),
    ),
)


# The RPA in front of an 8i call's status (#2284): a ub2 count, four, and that
# many ub4s, the third the statement's cursor, as its status has it. Then the
# words 10g's RPA has (`_ROWCOUNTS_BLOCK`) as ub2s: the transaction id's
# length, zero in every reply measured, and the count of keyword-value pairs,
# laid out as the SYNC piggyback's (#2687). A successful ALTER SESSION
# reports the session's NLS settings this way: 16 pairs on 8.1.7, 18 on 9.2
# (NLS_DATE_FORMAT under keyword 7). A failed one, and any other statement,
# sends none: 23 bytes on 8.1.7.
_O8I_RPA: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    ('n2', 'count'),
    ('each', 'parameters', 'count', (('n4', 'value'),)),
    ('n2', 'transaction_length'),
    ('bytes', 'transaction', 'transaction_length'),
    ('n2', 'pair_count'),
    ('each', 'pairs', 'pair_count', _KEYWORD_VALUE_PAIR),
)


# Oracle 8i's status (PROTOCOL.md §19.12, #2284): the fields of 9i's short
# status (`_O7_STATUS_HEAD`, `_O7_STATUS_TAIL`) at fixed widths, as 8.1.7
# writes them, little-endian. A ub4 row count, the ORA code and the other
# ub2s, then single bytes: the SQL type, which is the command code (2 an
# INSERT, 47 a PL/SQL block), the fatal flag, flags, cursor options, UPI
# parameter and warnings -- 0x10 an UPDATE or DELETE with no WHERE, 0x20 a
# compile error, with 0x01 when any is set. The rowid follows (#1079), then
# the OS error, statement, call number, padding and iterations; the oerrdd, a
# ub2 length and the 13-byte rowid again after a DML; the counts of the three
# batch-error arrays, which 8i never fills (it has no array DML); and, when
# the code is set, the message. Read from 311 statuses of a live 8.1.7 with
# nothing left over.
def _o111_batch_array(name: str, count: str) -> wire_schema.Schema:
    # A batch-error code or offset array as Oracle 11.1 writes it in the native
    # form (#3027): the count, then, when there are elements, one value of them
    # all at their fixed widths, framed as any value is: a length byte, or past
    # 252 bytes 0xFE, chunks and a zero. Measured with 1, 2 and 100 failed rows.
    return (('n4', count), ('when', count, (('value', name),)))


# Oracle 11.1's status in the native form (#3027): 8i's (_O8I_STATUS) behind
# a ub4 call status and the end-to-end sequence, its rowid without the pad 9i
# adds, at fixed widths. A DML's oerrdd is the touched row's universal rowid,
# where 11.2 sends it behind the OER. Measured against sqlplus 11.2's session
# with 11.1.0.6: a query's status is 66 bytes, an insert's 80, and an error's
# message follows the batch arrays. Each array follows its own count: the
# codes' and the offsets' (_o111_batch_array), then the messages', a count, an
# indicator (0x0e from 11.1.0.6) and each message's length, text and six bytes,
# as OCI 11.2 reads them from 11.1.0.6 with 1, 2 and 100 failed rows.
_O111_STATUS: wire_schema.Schema = (
    ('const', bytes([TTI_OER])),
    ('n4', 'status'),
    ('n2', 'sequence'),
    ('n4', 'rows'),
    ('n2', 'code'),
    ('n2', 'array_error'),
    ('n2', 'array_error_2'),
    ('n2', 'cursor'),
    ('n2', 'position'),
    ('u8', 'sql_type'),
    ('u8', 'fatal'),
    ('u8', 'flags'),
    ('u8', 'cursor_options'),
    ('u8', 'upi_param'),
    ('u8', 'warnings'),
    ('n4', 'rowid_object'),
    ('n2', 'rowid_file'),
    ('pad', 1),
    ('n4', 'rowid_block'),
    ('n2', 'rowid_slot'),
    ('n4', 'os_error'),
    ('u8', 'statement'),
    ('u8', 'call'),
    ('n2', 'padding'),
    ('n4', 'iterations'),
    ('n2', 'oerrdd_length'),
    ('when', 'oerrdd_length', (('value', 'oerrdd'),)),
    *_o111_batch_array('batch_codes', 'batch_code_count'),
    *_o111_batch_array('batch_offsets', 'batch_offset_count'),
    ('n4', 'batch_message_count'),
    ('when', 'batch_message_count', (('u8', 'batch_message_indicator'),)),
    (
        'each',
        'batch_messages',
        'batch_message_count',
        (('n4', 'length'), ('chr', 'text'), ('pad', 6)),
    ),
)


_O8I_STATUS: wire_schema.Schema = (
    ('const', bytes([TTI_OER])),
    ('n4', 'rows'),
    ('n2', 'code'),
    ('n2', 'array_error'),
    ('n2', 'array_error_2'),
    ('n2', 'cursor'),
    ('n2', 'position'),
    ('u8', 'sql_type'),
    ('u8', 'fatal'),
    ('u8', 'flags'),
    ('u8', 'cursor_options'),
    ('u8', 'upi_param'),
    ('u8', 'warnings'),
    *_O8I_ROWID_FIELDS,
    ('n4', 'os_error'),
    ('u8', 'statement'),
    ('u8', 'call'),
    ('n2', 'padding'),
    ('n4', 'iterations'),
    ('n2', 'oerrdd_length'),
    ('when', 'oerrdd_length', (('value', 'oerrdd'),)),
    ('n4', 'batch_code_count'),
    ('n4', 'batch_offset_count'),
    ('n4', 'batch_message_count'),
    ('when', 'code', (('chr', 'message'),)),
)


# The experimental 9i OALL8 describe (#792, #798): the OCI describe column
# (_DCB_COLUMN) without the byte 10g+ OCI has before each column and the one
# after it, behind the maximum row size, the column count and one byte (0x4b);
# then the start of the OCI trailer (_DESCRIBE_TRAILER) without its lead byte, a
# ub4 length (7) and the describe time, landing on the first row header or the
# status. A query's TTI_DCB carries it after a preamble; a REF CURSOR OUT bind
# carries it behind a lead byte (0x2c), with the cursor id, a ub2 indicator and a
# ub2 return code after it. Read from every live 9.2 describe the decode tests
# hold, and from native_9i_objects.pcap's typed columns: an object column's type
# name `0b 00 00 00 0b PYO_O798_PT` has a ub4 length, as on 10g, and the describe
# time follows it at once. Untyped columns alone also read as the type name's
# length a ub2 behind a reserved byte, which an object column disproved (#798).
_DCB_COLUMN_9I: wire_schema.Schema = tuple(
    (
        ('only', 'oci', tuple(_G for _G in _F[2] if _G != ('u8', 'marker')))
        if _F[:2] == ('only', 'oci') and ('u8', 'marker') in _F[2]
        else _F
    )
    for _F in _DCB_COLUMN
    if _F != ('only', 'oci', (('u8', 'reserved'),))
)


# Oracle 11.1's describe column in the native form (#3027): the OCI column
# with its first-column marker but no lead byte after it, and so none of a
# plain column's padding or its column id. Measured against sqlplus 11.2's
# session with 11.1.0.6, whose describe carries no uds_flags, as 10g's.
_DCB_COLUMN_111: wire_schema.Schema = (
    (
        'only',
        'oci',
        (
            ('u8', 'marker'),
            ('derive', 'oci_plain', lambda v: False),
            ('derive', 'has_oaccolid', lambda v: False),
        ),
    ),
    *_DCB_COLUMN[1:],
)
_DESCRIBE_COLUMNS_111: wire_schema.Schema = (
    ('n4', 'max_row_size'),
    ('n4', 'count'),
    ('each', 'columns', 'count', _DCB_COLUMN_111),
)


_O9I_DESCRIBE_BODY: wire_schema.Schema = (
    ('n4', 'max_row_size'),
    ('n4', 'count'),
    ('u8', 'columns_lead'),
    ('each', 'columns', 'count', _DCB_COLUMN_9I),
    ('n4', 'date_length'),
    ('value', 'date'),
)


_O9I_DESCRIBE: wire_schema.Schema = (
    ('const', bytes([TTI_DCB])),
    ('u8', 'preamble_length'),
    ('bytes', 'preamble', 'preamble_length'),
    *_O9I_DESCRIBE_BODY,
)


# A CURSOR(...) column's row cell is the same without the indicator and return
# code: `2c`, the describe, the cursor id, then the next cell or the RPA
# (native_9i_objects.pcap, #798).
_O9I_CURSOR_CELL: wire_schema.Schema = (
    ('u8', 'lead'),
    *_O9I_DESCRIBE_BODY,
    ('n4', 'cursor'),
)


_O9I_REFCURSOR_OUT: wire_schema.Schema = (
    *_O9I_CURSOR_CELL,
    ('n2', 'indicator'),
    ('n2', 'return_code'),
)


# The experimental 9i OALL8 bind prompt (#798): 8i's (_O8I_IOV) -- flags, the
# binds as a ub2 requests and a ub2 iterations (`iterations * 256 + requests`,
# 300 coming as `2c 00 01 00`, #2311), the iterations this time -- with a byte
# 8i lacks after the flags (5 for a block) and another, and 38 bytes where 8i
# has 8 (zero in a block's, not in a bound DML's), then one direction mask per
# bind. Read from every live 9.2 block reply the decode tests hold.
_O9I_IOV: wire_schema.Schema = (
    ('const', bytes([TTI_IOV])),
    ('u8', 'flags'),
    ('u8', 'kind'),
    ('bytes', 'opaque_3', 1),
    ('n2', 'requests'),
    ('n2', 'iterations'),
    ('n4', 'iterations_this_time'),
    ('bytes', 'opaque_12', 38),
    ('derive', 'binds', lambda v: v['iterations'] * 256 + v['requests']),
    ('bytes', 'directions', 'binds'),
)


# The experimental 9i OALL8 row header (#798), 50 bytes and two tails: the flags,
# the columns, the rows the call asked for, the length of the column bit vector
# that follows (a ub2 at 26 -- telling it from the byte after the header is not
# possible, three columns all sent being a vector of 0x07, the TTI_RXD token) and
# of the rowid after it (a ub2 at 42: SELECT ... FOR UPDATE sends the 13-byte
# rowid of the row it locks). Its other bytes are kept as they come: pointers and
# fields no capture has explained. Read from every live 9.2 row stream the decode
# tests hold. The 10g and 11g native form's rows, plain rows and row images alike
# (#2518, #2466), lead with the same header, the Mirror's to sqlplus too, but
# 8 is 0 there and a ub2 at 10, 0 from 9i, carries a value of its own: 100 when
# seerdb's native form asked for 100 rows, 1 to sqlplus's execute, 5 to a fetch;
# what it counts is unpinned (#2970).
_O9I_RXH: wire_schema.Schema = (
    ('const', bytes([TTI_RXH])),
    ('u8', 'flags'),
    ('bytes', 'opaque_2', 2),
    ('n4', 'columns'),
    ('n2', 'rows_asked'),
    ('n2', 'unpinned_10'),
    ('bytes', 'opaque_12', 14),
    ('n2', 'vector_length'),
    ('bytes', 'opaque_28', 14),
    ('n2', 'rowid_length'),
    ('bytes', 'opaque_44', 6),
    ('bytes', 'vector', 'vector_length'),
    ('bytes', 'rowid', 'rowid_length'),
)


# The experimental 9i OALL8 status (#798): 8i's (_O8I_STATUS) from its row count
# through its warnings, behind the call status (a ub4: 2 a DML, 4 a describe-only
# execute, 5 a bound one's first parse) and a one-byte sequence the 10g+ OER
# carries there too, the rowid at a 9.2 client's alignment (_O8I_ROWID_FIELDS).
# Then OCI's own tail: the OS error, statement and
# call numbers, padding and iterations as on 8i, a fixed 310 (the constant 11g's
# OCI status carries at 56), the oerrdd's pointer and ub4 length, and the three
# batch-error arrays' pointers and counts; after them the oerrdd itself (a ub2
# size and the 13-byte rowid, as a DML leaves it), the arrays' values -- codes as
# ub2s, row offsets as ub4s, messages each a ub4 length, the text and six bytes
# -- and, when the code is set, the message. Read whole, nothing left, from every
# live 9.2 status the decode tests hold and every status in the native captures;
# a DML's, committed or not, bound or not, is 150 bytes with the oerrdd at 134.
_O9I_STATUS_HEAD: wire_schema.Schema = (
    _O8I_STATUS[0],
    ('n4', 'call_status'),
    ('u8', 'sequence'),
    *_O8I_STATUS[1 : _O8I_STATUS.index(('n4', 'os_error'))],
)


_O9I_STATUS: wire_schema.Schema = (
    *_O9I_STATUS_HEAD,
    ('n4', 'os_error'),
    ('u8', 'statement'),
    ('u8', 'call'),
    ('n2', 'padding'),
    ('n4', 'iterations'),
    ('n4', 'constant_310'),
    ('pad', 12),
    ('ptr', 'oerrdd_present'),
    ('n4', 'oerrdd_length'),
    ('pad', 4),
    ('ptr', 'batch_codes_present'),
    ('n4', 'batch_code_count'),
    ('pad', 4),
    ('ptr', 'batch_offsets_present'),
    ('n4', 'batch_offset_count'),
    ('pad', 4),
    ('ptr', 'batch_messages_present'),
    ('n4', 'batch_message_count'),
    ('pad', 4),
    ('when', 'oerrdd_length', (('n2', 'oerrdd_size'), ('value', 'oerrdd'))),
    ('each', 'batch_codes', 'batch_code_count', (('n2', 'code'),)),
    ('each', 'batch_offsets', 'batch_offset_count', (('n4', 'offset'),)),
    (
        'each',
        'batch_messages',
        'batch_message_count',
        (('n4', 'length'), ('chr', 'text'), ('pad', 6)),
    ),
    ('when', 'code', (('chr', 'message'),)),
)


# The 10g+ OER (TTI_OER return-status token, decode_token_oer): 9i's short
# status (`_O7_STATUS_HEAD`, `_O7_STATUS_TAIL`) with its two missing leading
# fields -- the call status and the end-to-end sequence number -- and the
# version conditionals 9i never meets. `flags` is a ub2 at 10g and 11g (#1995)
# and one byte from 12.1; the tail gains the extended ub4 error number and ub8
# rowcount 12c+ adds, and the ub4 sql type + ub4 server checksum 20.1+ adds,
# both read by the SERVER's release, not the negotiated one (#1145). The caller
# passes `flags_ub2` / `flags_u8` and `ext_12c` / `ext_20_1` in `given`. The
# message DALC stays out of the schema: it is read best-effort (an imprecise
# walk of a terminator's padding may leave it short, #849), so the schema reads
# only the frame and decode_token_oer reads the message from what is left.
_OER_HEAD: wire_schema.Schema = (
    _O7_STATUS_HEAD[0],
    ('n4', 'call_status'),
    ('n4', 'sequence'),
    *_O7_STATUS_HEAD[1:9],
    # `flags`, consumed but unread: a ub2 at 10g and 11g (`01 20` for a warning,
    # two bytes), one byte from 12.1 -- distinct names so each width round-trips
    # on its own (the warning bit is read later, as `warnings`).
    ('when', 'flags_ub2', (('n2', 'flags_wide'),)),
    ('when', 'flags_u8', (('u8', 'flags_narrow'),)),
    # Cursor options: a compressed integer at 10g and 11g, as 9i's (#2691), and
    # one byte from 12.1, a capture's non-zero one included; each width under a
    # name of its own, as `flags`. A session that logged on with the XA names
    # gets `01 08` at 10g and 11g, and a single byte misread it there, every
    # field after it shifted (#3011).
    ('when', 'flags_ub2', (('n4', 'cursor_options'),)),
    ('when', 'flags_u8', (('u8', 'cursor_options_narrow'),)),
    *_O7_STATUS_HEAD[11:],
)


_OER_TAIL: wire_schema.Schema = (
    *_O7_STATUS_TAIL[:-1],
    ('when', 'ext_12c', (('n4', 'ext_error_code'), ('n8', 'ext_rowcount'))),
    ('when', 'ext_20_1', (('n4', 'ext_sql_type'), ('n4', 'ext_checksum'))),
)


# A pre-10g login reply (#2284, #2342): the RPA, a ub2 pair count --
# AUTH_SESSKEY alone at phase one, 22 pairs (8.1.7) or 23 (9.2.0.4) at phase
# two -- and the pairs; an empty value is a zero length and no value, as
# AUTH_CAPABILITY_TABLE's. The status follows. 8i's at the 8i codec's widths,
# 9i's thin-coded.
# What follows the RPA token: the count and the pairs. The native 10g/11g
# login's reply is read from here, as the thin one is (#2994).
_AUTH_REPLY_PAIRS: wire_schema.Schema = (
    ('n2', 'pair_count'),
    ('each', 'pairs', 'pair_count', _KEY_VALUE_PAIR),
)
_PRE10_AUTH_REPLY: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    *_AUTH_REPLY_PAIRS,
)


# A REF CURSOR as a 9i fetch's row or a block's OUT value gives it: the
# server cursor's id, a thin ub4 (#2994).
_FV2_CURSOR_ID: wire_schema.Schema = (('n4', 'cursor'),)


# The head every call opens with, as the call schemas spell it out (_FETCH,
# _EXEC_BY_CURSOR, _ALL8_HEAD, ...): TTI_FUN, the function and the sequence,
# then, from 23.1 in thin, the token number.
_CALL_HEAD: wire_schema.Schema = (
    ('u8', 'message_type'),
    ('u8', 'function'),
    ('u8', 'seq'),
)


# A WRITE's reply: the locator echoed as sent, then below 12.1 the amount
# written, as 10.2 and 11.2.0.2 answer JDBC thin 11.2 (`08 00 26 <locator>
# 01 0e 04 ...`, 14 characters written). Without it ojdbc6 read the status as
# the amount and failed with "Protocol violation: [0]" (#2847).
_LOBOPS_WRITE_ACK: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    ('raw', 'locator'),
    ('when', 'amount_present', (('n8', 'amount'),)),
)


# A locator after a big-endian ub2 of its length: a BFILE's locator field
# (§14.4d).
_LOB_LOCATOR_FIELD: wire_schema.Schema = (
    ('be2', 'locator_length'),
    ('bytes', 'locator', 'locator_length'),
)


# A BFILE locator's directory and file name, after its fixed head, each after
# a big-endian ub2 of its length (#2993). Both ends read and write them from
# here: the client when it points a BFILE elsewhere and reads one's names, the
# Mirror when it mints one and reads a FILE_* call's.
_BFILE_NAMES: wire_schema.Schema = (
    ('be2', 'directory_length'),
    ('bytes', 'directory', 'directory_length'),
    ('be2', 'file_length'),
    ('bytes', 'file', 'file_length'),
)


# A BFILE locator as fetched, up to its names (_BFILE_NAMES): a big-endian ub2
# of the length of everything after it, then the server's fixed head of 14
# bytes (#1102). The client keeps that head verbatim when it points the BFILE
# elsewhere, since a locator the server didn't mint is refused (#1109); the
# Mirror writes the head 23ai sends (#3023).
_BFILE_LOCATOR_PREFIX: wire_schema.Schema = (
    ('be2', 'locator_length'),
    ('bytes', 'head', 14),
)


# What a TTI_LOBOPS reply leads with: the RPA token, then the locator as the
# server now sees it, as a locator field (§14.4). The same in every dialect.
_LOB_LOCATOR_REPLY: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    *_LOB_LOCATOR_FIELD,
)


# The 8-byte TNS packet header (§1). Legacy: a ub2 length and a ub2 packet
# checksum. Large SDU (#155, protocol version >= 315): a ub4 length in their
# place. Both then carry the type, the flags and a ub2 header checksum, so the
# type sits at byte 4 in either. The checksums are written as zero.
_PACKET_HEADER_LEGACY: wire_schema.Schema = (
    ('be2', 'size'),
    ('be2', 'checksum'),
    ('u8', 'type'),
    ('u8', 'flags'),
    ('be2', 'header_checksum'),
)


_PACKET_HEADER_LARGE: wire_schema.Schema = (
    ('be4', 'size'),
    ('u8', 'type'),
    ('u8', 'flags'),
    ('be2', 'header_checksum'),
)


# A DATA packet's data flags, after its header in both layouts (§1.3).
_DATA_FLAGS: wire_schema.Schema = (('be2', 'data_flags'),)


# What a reply to a pipelined call leads with (#158, #1059): the token
# number of the call it answers.
_RESPONSE_TOKEN: wire_schema.Schema = (('const', bytes([TTI_TOKEN])), ('n4', 'token'))


_SUBSCRIBE: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TTI_KPN])),
    ('u8', 'seq'),
    ('token', 'token_number'),
    ('u8', 'operation'),
    ('n4', 'mode'),
    ('ptr', 'user_present'),
    ('n4', 'user_length'),
    ('ptr', 'client_id_present'),
    ('n4', 'client_id_length'),
    ('ptr', 'registrations_present'),
    ('n4', 'registration_count'),
    ('n2', 'presentation'),
    ('n2', 'notification_version'),
    ('ptr', 'namespace_out_present'),
    ('ptr', 'namespace_count_present'),
    ('ptr', 'generic_out_present'),
    ('ptr', 'generic_count_present'),
    ('ptr', 'instances_present'),
    ('ptr', 'instances_length_present'),
    ('ptr', 'client_ids_present'),
    ('ptr', 'client_ids_length_present'),
    ('ptr', 'client_id_out_present'),
    ('n4', 'client_id_out_length'),
    ('ptr', 'client_id_out_length_present'),
    ('when', 'user_present', (('value', 'user'),)),
    ('when', 'client_id_present', (('value', 'client_id'),)),
    ('n4', 'namespace'),
    ('n4', 'name_length'),
    ('when', 'name_length', (('value', 'name'),)),
    ('n4', 'context_length'),
    ('n4', 'payload_type'),
    ('n4', 'qos'),
    ('n4', 'payload_callback_length'),
    ('n4', 'timeout'),
    ('n4', 'kpdnsd'),
    ('n4', 'flags'),
    ('n4', 'change_lag'),
    ('n4', 'change_registration'),
    ('u8', 'grouping_class'),
    ('n4', 'grouping_value'),
    ('u8', 'grouping_type'),
    ('n4', 'grouping_start'),
    ('n4', 'grouping_repeat'),
    ('n8', 'registration_id'),
)


_NOTIFY: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TNS_FUNC_NOTIFY])),
    ('u8', 'seq'),
    ('token', 'token_number'),
    ('n4', 'client_id_length'),
    ('value', 'client_id'),
    ('u8', 'request'),
    ('n4', 'reserved'),
)


# A string as the subscription and AQ replies carry one (#128, #2460): a count,
# then, when it is not zero, the bytes with their own length.
def _aq_string(name: str) -> wire_schema.Schema:
    return (('n4', f'{name}_length'), ('when', f'{name}_length', (('value', name),)))


# The TTI_KPN reply's return parameters (#2460), as python-oracledb 26.1 reads
# them (subscribe.pyx): the kpnrl out parameters and then as many short
# registration ids; the kpngrl registrations, each its ub8 id and subscriber
# name; the database instances and listener addresses the server could be
# reached at, then the client id. A client-initiated subscription needs only
# the id and the client id. The instances onward are 12.1's, and the client
# subscribes from 12.1 only.
_SUBSCRIBE_REPLY: wire_schema.Schema = (
    ('n4', 'kpnrl_count'),
    ('each', 'kpnrl', 'kpnrl_count', (('n4', 'out'),)),
    ('each', 'short_ids', 'kpnrl_count', (('n4', 'short_id'),)),
    ('n4', 'kpngrl_count'),
    (
        'each',
        'registrations',
        'kpngrl_count',
        (('n8', 'registration_id'), *_aq_string('subscriber_name')),
    ),
    ('n4', 'instance_count'),
    ('each', 'instances', 'instance_count', _aq_string('instance')),
    ('n4', 'listener_count'),
    ('each', 'listeners', 'listener_count', _aq_string('address')),
    *_aq_string('client_id'),
)


# A database-change notification's payload (#2460), big-endian throughout, as
# python-oracledb 26.1 reads it: a version, the registration id, the event
# type, the database name, the transaction id and SCN (14 bytes, kept whole),
# then for an object change (6) its tables, and for a query change (7) its
# queries, each with its id's two words, its operation and its tables. A table
# is its operation, name and object number, then its rows unless the operation
# says all rows changed (OPCODE_ALLROWS, 0x01); a row, its operation and rowid.
_CQN_EVENT_OBJCHANGE = 6


_CQN_EVENT_QUERYCHANGE = 7


_CQN_OPCODE_ALLROWS = 0x01


_CQN_ROW: wire_schema.Schema = (
    ('be4', 'operation'),
    ('be2', 'rowid_length'),
    ('bytes', 'rowid', 'rowid_length'),
)


_CQN_TABLES: wire_schema.Schema = (
    ('be2', 'table_count'),
    (
        'each',
        'tables',
        'table_count',
        (
            ('be4', 'operation'),
            ('be2', 'name_length'),
            ('bytes', 'name', 'name_length'),
            ('be4', 'object_number'),
            ('derive', 'has_rows', lambda v: not v['operation'] & _CQN_OPCODE_ALLROWS),
            (
                'when',
                'has_rows',
                (('be2', 'row_count'), ('each', 'rows', 'row_count', _CQN_ROW)),
            ),
        ),
    ),
)


_CQN_PAYLOAD: wire_schema.Schema = (
    ('be2', 'version'),
    ('be4', 'registration_id'),
    ('be4', 'event_type'),
    ('be2', 'dbname_length'),
    ('bytes', 'dbname', 'dbname_length'),
    ('bytes', 'transaction_id_and_scn', 14),
    ('derive', 'is_object_change', lambda v: v['event_type'] == _CQN_EVENT_OBJCHANGE),
    ('derive', 'is_query_change', lambda v: v['event_type'] == _CQN_EVENT_QUERYCHANGE),
    ('when', 'is_object_change', _CQN_TABLES),
    (
        'when',
        'is_query_change',
        (
            ('be2', 'query_count'),
            (
                'each',
                'queries',
                'query_count',
                (
                    ('be4', 'query_id_lsb'),
                    ('be4', 'query_id_msb'),
                    ('be4', 'operation'),
                    *_CQN_TABLES,
                ),
            ),
        ),
    ),
)


_DIRECT_PATH_KEYWORD: wire_schema.Schema = (
    ('n2', 'text_length'),
    ('n2', 'name_length'),
    ('chr', 'name'),
    ('n2', 'index'),
)


_DIRECT_PATH_PREPARE: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TNS_FUNC_DIRECT_PATH_PREPARE])),
    ('u8', 'seq'),
    ('token', 'token_number'),
    ('n4', 'operation'),
    ('ptr', 'keywords_present'),
    ('n4', 'keyword_count'),
    ('ptr', 'inputs_present'),
    ('n2', 'input_count'),
    ('ptr', 'metadata_present'),
    ('ptr', 'metadata_length_present'),
    ('ptr', 'parameters_present'),
    ('ptr', 'parameters_length_present'),
    ('ptr', 'outputs_present'),
    ('ptr', 'outputs_length_present'),
    ('each', 'keywords', 'keyword_count', _DIRECT_PATH_KEYWORD),
    ('each', 'inputs', 'input_count', (('n4', 'value'),)),
)


_DIRECT_PATH_LOAD_STREAM: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TNS_FUNC_DIRECT_PATH_LOAD_STREAM])),
    ('u8', 'seq'),
    ('token', 'token_number'),
    ('n2', 'cursor'),
    ('ptr', 'buffer_present'),
    ('n4', 'buffer_length'),
    ('n4', 'stream_version'),
    ('ptr', 'inputs_present'),
    ('n4', 'input_count'),
    ('ptr', 'outputs_present'),
    ('ptr', 'outputs_length_present'),
    ('raw', 'pieces'),
)


_DIRECT_PATH_OP: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TNS_FUNC_DIRECT_PATH_OP])),
    ('u8', 'seq'),
    ('token', 'token_number'),
    ('n4', 'operation'),
    ('n2', 'cursor'),
    ('ptr', 'inputs_present'),
    ('n4', 'input_count'),
    ('ptr', 'outputs_present'),
    ('ptr', 'outputs_length_present'),
)


# A direct path call's output array, as its reply returns it after the RPA
# token: a ub2 count of ub4s (#2995).
_DIRECT_PATH_OUTPUTS: wire_schema.Schema = (
    ('n2', 'output_count'),
    ('each', 'outputs', 'output_count', (('n4', 'value'),)),
)


# The PREPARE reply's return parameters (#2462, #2995): the columns as a
# describe gives them, a ub2 count of parameters (none come back), then the
# output array, which holds the load's cursor.
_DIRECT_PATH_PREPARE_REPLY: wire_schema.Schema = (
    ('n4', 'column_count'),
    ('each', 'columns', 'column_count', _DCB_COLUMN),
    ('n2', 'parameter_count'),
    *_DIRECT_PATH_OUTPUTS,
)


# Oracle 8i (8.1.7) DTY (data-type negotiation), captured from a live
# 9.2-client -> 8.1.7 handshake. 8i predates ~37 later data types, so its
# identity map is shorter than the modern table (1019 B vs 1167 B), and it
# negotiates a single-byte charset (WE8ISO8859P1 = 31) — 8i has no Unicode
# charset, so the modern AL32UTF8 (873) DTY draws ORA-03120. Generated from the
# header + the conversion-entry list (below) via encode_dty_table; sent verbatim
# when the server is 8i (the negotiation does not vary with the workload).
#
# The DB session time-zone block: the same 4-byte pad at both ends with the biased
# h/m/s triplet spliced between. Oracle biases each of hours/min/sec by +60, so an
# all-zero (UTC) offset is stored as (60, 60, 60). The pad is a fixed 11.2 identity.
_DB_TZ_FRAME_PAD = bytes.fromhex('80000000')


# The server's thin DTY reply: TTI_DTY, then its type-conversion table, which
# encode_dty_table / _datatype_table_12c build (encodes only).
_DTY_REPLY: wire_schema.Schema = (
    ('const', bytes([TTI_DTY])),
    ('raw', 'table'),
)


# The type reply sqlplus / thick OCI's third negotiation round gets (§4.2):
# TTI_DTY, the DB session time-zone block (the pad, the biased h/m/s, the pad),
# then -- for a client whose own request carried one -- the timezone-file
# version as a big-endian ub4.
_OCI_DTY_TZ_REPLY: wire_schema.Schema = (
    ('const', bytes([TTI_DTY])),
    ('const', _DB_TZ_FRAME_PAD),
    ('u8', 'tz_hours'),
    ('u8', 'tz_minutes'),
    ('u8', 'tz_seconds'),
    ('const', _DB_TZ_FRAME_PAD),
    ('when', 'has_tz_file_version', (('be4', 'tz_file_version'),)),
)


# The OCI OER return-status token (§36), reverse-engineered against live 11g:
# 136 bytes to 11g, 144 from the 12c band, which repeats the error number at
# offset 132 and adds a ub8 row count -- the fields a 12.1+ thin OER adds too,
# captured from 18c for every reply kind (#1282). Every OCI status ends on one.
# Its fields are fixed-width; one whose meaning is unpinned is named for its
# offset and carries the value each reply was captured with (§36.1).
#
# Differential capture (sqlplus through tools/capture_proxy.py against 11g, 21c
# and 23ai, 2026-09-07) settled two of them: the offset-56 ub2 0x0136 (310) and
# the offset-72 `20 f6 31 0a` marker are fixed 11g OER constants, byte-identical
# across every 11g reply (SELECT / DML / DDL / fetch) and absent from 21c and
# 23ai, which replace the whole trailer with a different one. So 310 is not the
# negotiated TTC protocol version (the earlier guess) (§39.2). The end-of-fetch
# OER carries the marker without its 0x20, and the row statuses neither.
_OCI_OER: wire_schema.Schema = (
    ('const', b'\x04'),
    ('u8', 'status'),  # SUCCESS 0x01, ERROR 0x05; 2 on a DML
    ('pad', 3),
    ('n2', 'sequence'),  # the end-to-end sequence
    # 1, as the Mirror sends it; 0 in live 11g's array-DML batch-error status
    # (#2466).
    ('u8', 'unpinned_7'),
    # 1 on a LOB / LONG-row status, 2 on a LONG; a DML carries its row count.
    ('n4', 'row_kind'),
    ('n4', 'error_code'),
    # Zero from the Mirror and in most of live 11g's statuses; the error code
    # again, as a ub2, in the status that follows a failed DML RETURNING's
    # flush of its out binds (ORA-01400, measured through the pool, #2466).
    # Nothing reads it.
    ('n2', 'unpinned_16'),
    # 2 row/value-producing, 1 DDL, 0 none, as the Mirror writes it. Live 11g
    # sends the statement's cursor here (a ub2 with the pad after it; measured
    # through the pool, #2466), which sqlplus doesn't read from the Mirror.
    ('u8', 'category'),
    ('pad', 1),
    ('u8', 'error_pos'),  # the column sqlplus draws its caret under
    ('pad', 1),
    ('u8', 'command_type'),  # the V$SQL command type
    # Zero from the Mirror; live 11g sends a non-zero byte here (offset 24) on a
    # reply of row images (measured through the pool, #2466). Nothing reads it.
    ('n4', 'unpinned_23'),
    ('u8', 'warn_flags'),  # 0x21: a PL/SQL object compiled with errors
    ('bytes', 'rowid', 13),  # a DML's touched row
    ('pad', 8),
    ('n2', 'call_sequence'),  # the answered call's own sequence
    ('pad', 1),
    ('u8', 'unpinned_52'),
    ('pad', 3),
    ('n2', 'unpinned_56'),
    ('pad', 14),
    ('bytes', 'marker', 4),
    ('pad', 4),
    ('u8', 'unpinned_80'),
    ('pad', 7),
    # An array DML's batch errors (ORA-24381), as live 11g sends them (#2466):
    # the error codes', the rows' and the messages' arrays, each a pointer and a
    # count; the arrays follow the OER (decode_oci11_status). Absent and zero
    # from the Mirror. The native 9.2 status carries the same three.
    ('ptr', 'batch_codes_present'),
    ('n4', 'batch_code_count'),
    ('pad', 4),
    ('ptr', 'batch_offsets_present'),
    ('n4', 'batch_offset_count'),
    ('pad', 4),
    ('ptr', 'batch_messages_present'),
    ('n4', 'batch_message_count'),
    ('when', 'oci_12c', (('n4', 'ext_error_code'), ('n8', 'rowcount'))),
    ('when', 'oci_pre12c', (('pad', 4),)),
)


# The 35-byte `08 06` OCI exec-status frame preamble, shared by the describe /
# outbind / DDL / DML statuses and the row statuses. It is all zero (the Mirror
# has no live per-statement session counters) but for the header, a ub2-LE
# **cursor id** (the DDL / DML statuses carry a live cursor id here; the others
# none), and two small marker bytes whose values track the statement kind but
# whose exact meaning is unpinned, carried from the capture: offset 11 is `0x02`
# on a value/row-producing status (describe / outbind / DML / rows), `0x01` on
# the no-row status and `0` on DDL; offset 15 is `0x01` on the DML status and
# `0` otherwise. It ends as _OCI11_RPA does with no pairs: a ub2 count of the
# session's pairs, which a DDL status below 11.2 carries ahead of the ub4
# registration (#2020, #3023).
_OCI_STATUS_FRAME: wire_schema.Schema = (
    ('const', b'\x08\x06'),
    ('pad', 2),
    ('n2', 'cursor_id'),
    ('pad', 5),
    ('u8', 'statement_mark'),
    ('pad', 3),
    ('u8', 'dml_mark'),
    ('pad', 13),
    ('n2', 'pair_count'),
    ('n4', 'registration'),
)


# The 16-byte DML status trailer is NOT independent of the rowid: it carries two
# of the rowid's big-endian words as ub2s -- the first at offset 6 (7f b5 →
# b5 7f) and the fifth at offset 12 (b1 b4 → b4 b1) -- inside an otherwise fixed
# frame. Both come from the same captured row; the physical fields' meaning
# stays unpinned.
_OCI_DML_TRAILER: wire_schema.Schema = (
    ('const', bytes.fromhex('0d000d010001')),
    ('n2', 'rowid_word_0'),
    ('const', bytes.fromhex('00010000')),
    ('n2', 'rowid_word_4'),
    ('const', bytes(2)),
)


# The sqlplus / thick-OCI reply to a PL/SQL block that assigned OUT binds — the
# ``VARIABLE v NUMBER`` / ``EXEC :v := 42`` flow. The client parked bind buffers
# and expects their values back: a ttc=0b01 message whose body is a fixed header
# (bind count at offset 4), one 0x10 define-marker per bind, then an RXD row
# (``0x07`` + one DALC per OUT value, each followed by a 2-byte per-bind return
# code) and a fixed status/OER tail. Reduced to structure from live 11g replies
# (single NUMBER, two NUMBERs, VARCHAR): the server pointer (@18), SCN and an
# internal sequence counter are instance-specific and zeroed; everything else is
# computed from the OUT values (#347).
_OCI_OUTBIND_HEADER: wire_schema.Schema = (
    ('const', bytes.fromhex('0b0105cc')),  # the TTC out-bind opcode, two fixed
    ('u8', 'bind_count'),
    ('pad', 5),
    ('const', b'\x01'),  # a fixed 11.2 identity byte
    ('pad', 17),
    ('n2', 'row_buffer_size'),
    ('pad', 20),
)


# --- OCI LOB read round-trip (CLOB / BLOB SELECT, #405) ---
# STATUS: WORKING — sqlplus displays CLOB and BLOB values over the Mirror
# (single-packet and multi-packet content, session stays clean afterward). The
# load-bearing pieces, verified against live 11g out-of-line CLOB captures:
#   * the locator's size field is the content BYTE count (2× characters for a
#     CLOB, raw bytes for a BLOB), big-endian — NOT the character count the first
#     attempt used (the core unit bug);
#   * the LOB execute reply is a describe with a distinct 33-byte tail + LOB
#     status (encode_lob_describe_oci) and data_length 4000, NOT the ordinary
#     inline-row DCB tail — THE UNLOCK; with the wrong describe sqlplus rejects
#     even a byte-perfect locator row;
#   * the locator row is fetched (_oci_lob_rxh) and ends with a non-terminator
#     "more" OER (encode_lob_fetch_rows_oci); a following fetch draws the 1403;
#   * the READ reply's LOB_DATA uses 0xFF-byte chunks (matches 11g).
# The row value and the READ reply tail below share ONE generated locator
# (:func:`_oci_lob_locator`), so they stay mutually consistent. The reply shapes
# were reduced from a live 11g out-of-line CLOB read (2000 chars → 4000 bytes).
#
# KNOWN LIMITATION (follow-up): the read returns the WHOLE LOB regardless of the
# amount sqlplus requested in the TTI_LOBOPS call, so the client must read it in
# one go — works when SET LONGCHUNKSIZE covers the content, but a default-settings
# read (80-char chunks, looping) over-reads. Honoring the request's amount/offset
# for a proper read loop is the next step.
#
# A LOB column is not sent inline: the row carries an opaque locator, and sqlplus
# fetches the content with a separate TTI_LOBOPS READ (§14). The locator is opaque
# to sqlplus (it echoes it back verbatim in the READ), so the Mirror mints it from
# this one template, patching the content **byte** size (ub4 big-endian) that
# sqlplus reads to size its READ — a CLOB counts UTF-16 bytes (2× characters), a
# BLOB counts its raw bytes. The content never rides in the locator (out-of-line):
# it returns in the READ reply's LOB_DATA. A ub4-LE num_bytes frames the locator
# in the row; a NULL LOB is num_bytes 0, no READ.
# The persistent-LOB locator as a LOB cell carries it, 106 bytes: the ub2 BE
# length of what follows (104) -- whose high byte the cell writes as the zero
# ahead of the 105 bytes sqlplus echoes -- a version, the four flag bytes every
# locator has (the third's 0x80 the variable-width charset bit, as a thin
# client reads it), the LOB type, then the body. Its physical **LOB Locator ID**
# -- the object id, three segment DBAs and an SCN of a real LOB in the source
# database -- is opaque to the client, which only echoes the locator on each LOB
# op. The Mirror has no such segment, so it emits a **synthetic LID of zeros**:
# verified live against sqlplus 11.2 over the Mirror, which reads the CLOB and
# BLOB content back correctly with the physical fields zeroed (drivers such as
# go-ora only interpret the header flag bits, never the LID). With the physical
# LID gone the CLOB and BLOB bodies are identical bar the charset id, so one
# layout serves both. The LID's zero run carries the Mirror's own two names,
# which a client echoes without reading (§14.6): the LOB's row slot (#1430) and
# its sqlplus variable (#2015), each plus one so zero stays "none". The content
# byte size sqlplus sizes its READ by is a field too.
_OCI_LOB_LOCATOR: wire_schema.Schema = (
    ('be2', 'length'),
    ('be2', 'version'),
    ('u8', 'lob_kind'),  # 0x02 CLOB, 0x04 NCLOB, 0x01 BLOB
    ('u8', 'flags_2'),  # bit 0x40 = national form
    ('u8', 'flags_3'),  # bit 0x80 = variable-width charset (AL16UTF16 is fixed)
    ('u8', 'flags_4'),
    ('pad', 1),
    ('u8', 'lob_type'),
    ('const', bytes.fromhex('0000000100000056000000010000000100000002')),
    ('const', bytes.fromhex('0002')),
    ('be2', 'charset'),
    ('const', bytes.fromhex('0002')),
    ('pad', 5),
    ('be4', 'slot'),
    ('be4', 'lob_var'),
    ('pad', 25),
    ('const', bytes.fromhex('00000001')),
    ('pad', 9),
    ('const', bytes.fromhex('1405')),
    ('pad', 3),
    ('be4', 'byte_size'),
    ('pad', 5),
    ('const', b'\x02'),
    ('pad', 4),
)


# sqlplus 8.1.7's bind descriptor, 25 bytes, as seerdb writes one to an 8i
# server (_encode_8i_bind_oac) and sqlplus 8.1.7 to 11.2.0.2 (captured,
# #2770): the type, a flag, two zeros, the maximum size and the maximum array
# length as little-endian ub4s, seven zeros, the character set as a
# big-endian ub4, a zero and the form.
_O8I_BIND_OAC: wire_schema.Schema = (
    ('u8', 'data_type'),
    ('u8', 'flags'),
    ('bytes', 'pad_2', 2),
    ('n4', 'max_length'),
    ('n4', 'max_array'),
    ('bytes', 'pad_12', 7),
    ('be4', 'charset'),
    ('u8', 'pad_23'),
    ('u8', 'csfrm'),
)


# A DESCRIBE name (schema, table or column): a ub4 character length, a ub1 byte
# length, then the bytes.
def _oci_desc_name(field: str) -> wire_schema.Schema:
    return (
        ('n4', f'{field}_chars'),
        ('u8', f'{field}_length'),
        ('bytes', field, f'{field}_length'),
    )


# The describe-time entry: a `27 09` tag and the date as a describe-time DALC
# (`ub4 len 7 | ub1 len 7 | date`), then `02`.
_OCI_DESC_TS_ENTRY_PRE = bytes.fromhex('0100000027090700000007')


# The DESCRIBE reply's header: its fixed framing around three describe-time
# entries (`27 01` / `27 0b` / `27 00`), the schema and table names, the object
# numbers above and the column count plus one; the runs between are opaque
# object-metadata framing (differential-mapped). The 12c band inserts 8 zero
# bytes after the third entry's `02` (#1282).
_OCI_DESC_HEAD: wire_schema.Schema = (
    ('const', bytes.fromhex('0801000100000027010700000007')),
    ('bytes', 'time', 7),
    ('pad', 4),
    *_oci_desc_name('schema'),
    *_oci_desc_name('table'),
    ('n4', 'data_object_id'),
    ('const', bytes.fromhex('0000000000000000000100000072')),
    ('n4', 'data_object_id'),
    ('const', bytes.fromhex('0000000001000000')),
    ('n4', 'object_id'),
    ('const', bytes.fromhex('00270b0700000007')),
    ('bytes', 'time', 7),
    ('pad', 21),
    ('const', bytes.fromhex('010000000b01')),
    ('u8', 'column_count_plus_one'),
    ('pad', 3),
    ('n4', 'object_id'),
    ('const', bytes.fromhex('0027000700000007')),
    ('bytes', 'time', 7),
    ('const', b'\x02'),
    ('when', 'oci_12c', (('pad', 8),)),
    ('pad', 96),
    ('const', _OCI_DESC_TS_ENTRY_PRE),
    ('bytes', 'time', 7),
    ('const', b'\x02'),
    ('pad', 48),
    ('const', b'\x01'),
    ('pad', 2),
)


# One column's block: its length, type and name, then precision, scale,
# nullability, charset and form, a mark (0x24, 0x04 from 12c), and on every
# column but the last a describe-time entry and a `1` continuation flag 3
# bytes before its end. sqlplus hangs on a multi-column reply whose non-last
# blocks omit the entry. The lead byte reads 0x5c, 0x7a from 12c. sqlplus
# 10.2's block is a byte shorter, without the zero behind the mark, where the
# 12c form grows 20 zero bytes (#1282, #1764).
_OCI_DESC_BLOCK: wire_schema.Schema = (
    ('pad', 1),
    ('u8', 'lead'),
    ('u8', 'size'),  # the data length, a single byte
    ('pad', 1),
    ('u8', 'data_type'),
    ('pad', 1),
    *_oci_desc_name('name'),
    ('u8', 'precision'),
    ('u8', 'scale'),  # a NUMBER's scale, a char column's length
    ('u8', 'nullable'),
    ('pad', 12),
    ('n2', 'charset'),
    ('u8', 'csfrm'),
    ('pad', 16),
    ('u8', 'mark'),
    ('when', 'has_mark_zero', (('pad', 1),)),
    ('when', 'oci_12c', (('pad', 20),)),
    ('pad', 45),
    ('when', 'more', (('const', _OCI_DESC_TS_ENTRY_PRE), ('bytes', 'time', 7))),
    ('when', 'more', (('const', b'\x02'),)),
    ('when', 'last', (('pad', 19),)),
    ('pad', 48),
    ('u8', 'more'),
    ('pad', 2),
)


# The DESCRIBE reply's 257-byte trailer, decoded: a 121-byte describe-specific
# frame, then a standard OCI OER return status (the same envelope every other
# reply ends with, built by encode_oci_oer — its offset-56 `36 01` and offset-72
# `20 f6 31 0a` are the fixed 11g OER constants, §36). The frame is zero but for
# the column count, a type-dependent opaque byte and three carried values.
# sqlplus 10.2's is a byte shorter (#1764). From 12.1 it is 137 bytes: 8 zero
# bytes in front and 8 at the end, byte 4 reading 0x05 instead of 0x04 and the
# type-dependent bytes (8, 9, 11) left zero, as 18c leaves them (#1282).
_OCI_DESC_TRAILER_FRAME: wire_schema.Schema = (
    ('when', 'oci_12c', (('pad', 8),)),
    ('pad', 2),
    ('u8', 'column_count'),
    ('pad', 1),
    ('u8', 'unpinned_4'),
    ('pad', 3),
    ('u8', 'opaque'),
    ('u8', 'unpinned_9'),
    ('pad', 1),
    ('u8', 'unpinned_11'),
    ('pad', 4),
    ('const', b'\x09'),
    ('pad', 103),
    ('when', 'has_last_zero', (('pad', 1),)),
    ('when', 'oci_12c', (('pad', 8),)),
)


def _swapped(
    schema: wire_schema.Schema, swaps: dict[tuple, tuple]
) -> wire_schema.Schema:
    # `schema` with each of its fields `swaps` names replaced by the fields it
    # maps to, at the top level.
    out: list = []
    for item in schema:
        out.extend(swaps.get(item, (item,)))
    return tuple(out)


# The DESCRIBE reply to sqlplus 9.2, as 11.2.0.2 sends it (#2770): 10.2's with
# shorter zero runs -- 72 bytes in the header where 10.2 has 96, 36 in each
# column block behind the form where 10.2 has 16, the 0x24 mark and 45, and in
# the last block 43 where 10.2 has 19 and 48 -- and an 87-byte trailer frame, its
# run 70 where 10.2's is 103. Read from 11.2.0.2's reply and written back the
# same (captured 2026-11-30).
_O9I_DESC_HEAD = _swapped(_OCI_DESC_HEAD, {('pad', 96): (('pad', 72),)})


_O9I_DESC_BLOCK = _swapped(
    tuple(
        field
        for field in _OCI_DESC_BLOCK
        if field
        not in (
            ('u8', 'mark'),
            ('when', 'has_mark_zero', (('pad', 1),)),
            ('when', 'oci_12c', (('pad', 20),)),
            ('pad', 45),
        )
    ),
    {
        ('pad', 16): (('pad', 36),),
        ('when', 'last', (('pad', 19),)): (),
        ('pad', 48): (
            ('when', 'more', (('pad', 48),)),
            ('when', 'last', (('pad', 43),)),
        ),
    },
)


_O9I_DESC_TRAILER_FRAME = _swapped(
    _OCI_DESC_TRAILER_FRAME,
    {
        ('pad', 103): (('pad', 70),),
        ('when', 'has_last_zero', (('pad', 1),)): (),
    },
)


# And to sqlplus 8.1.7 (#2770): 9.2's with 16 fewer zeros behind each column's
# form, 20, and in the trailer frame, 54, at 8i's widths; the only lengths at
# which 11.2.0.2's reply reads (captured).
_O8I_DESC_BLOCK = _swapped(_O9I_DESC_BLOCK, {('pad', 36): (('pad', 20),)})


_O8I_DESC_TRAILER_FRAME = _swapped(
    _O9I_DESC_TRAILER_FRAME, {('pad', 70): (('pad', 54),)}
)


# The reply to a thin client's version call (TTI_VERSION, `03 3b`): the banner,
# the release packed in a ub4, then the call's status, as 11.2.0.2 answers JDBC
# thin 11.2, which asks once after its login (#2854). The client half reads
# 9i's same reply (decode_fv2_version).
_VERSION_REPLY: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    ('n2', 'banner_length'),
    ('bytes', 'banner', 'banner_length'),
    ('n4', 'version_no'),
    *_STA,
)


# The head of a client's TTI_DTY request, which every form of it opens with:
# the token, the charset and national charset as little-endian ub2s, an
# encoding flag, then the compile and runtime capabilities, each a length byte
# then the array. What follows differs by form (the type table, the native 9.2
# trailer, sqlplus's time-zone block).
_DTY_REQUEST_HEAD: wire_schema.Schema = (
    ('const', bytes([TTI_DTY])),
    ('le2', 'charset'),
    ('le2', 'ncharset'),
    ('u8', 'flag'),
    ('u8', 'compile_caps_length'),
    ('bytes', 'compile_caps', 'compile_caps_length'),
)


_DTY_REQUEST_RUNTIME: wire_schema.Schema = (
    ('u8', 'runtime_caps_length'),
    ('bytes', 'runtime_caps', 'runtime_caps_length'),
)


# Nine bytes every TTI_ALL7 call carries after the SQL's length, the same in a
# parse, a block and an execute. Their fields are not known: they are carried
# as captured ground truth, verified byte for byte against ojdbc14's 9i calls.
_O7_ALL7_MID = bytes([0, 0, 0x01, 0x01, 0x07, 0x01, 0x01, 0x02, 0])


# The TTI_ALL7 call head (#2284), one layout for a parse, a PL/SQL block and an
# execute: the option word, the cursor, the SQL's pointer and length, the nine
# bytes above, the defines' pointer and count (an execute's columns), the
# binds' pointer and count, the SQL, then `01 01`, a count -- 1, an array
# DML's rows (ojdbc14's batches of 3 and 300 send `01 03` and `02 01 2c`,
# #2245), or an execute's 10 rows a fetch -- and five zero bytes. The binds'
# descriptors and values, or an execute's defines, follow it. The SQL's length
# as seerdb's client writes it to 9.2.0.4 counts characters (#2275), not the
# bytes the text takes, so the text has no length to decode it by and the
# schema only encodes. ojdbc14 counts bytes, which decode_o7_all7 reads.
_O7_ALL7: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TTI_ALL7])),
    ('u8', 'seq'),
    ('n4', 'options'),
    ('n4', 'cursor'),
    ('ptr', 'sql_present'),
    ('n4', 'sql_length'),
    ('const', _O7_ALL7_MID),
    ('ptr', 'defines_present'),
    ('n4', 'define_count'),
    ('ptr', 'binds_present'),
    ('n4', 'bind_count'),
    ('raw', 'sql'),
    ('const', b'\x01\x01'),
    ('n4', 'rows'),
    ('pad', 5),
)


# A call on a cursor by its id (#2284): the close (03 14) and the free (03 08).
_O7_CURSOR_CALL: wire_schema.Schema = (
    ('const', bytes([TTI_FUN])),
    ('u8', 'function'),
    ('u8', 'seq'),
    ('n4', 'cursor'),
)


# A CREATE_TEMP on a thin OALL8 session to 9.2 (#2803). JDBC thin 11.2 sends
# 9.2.0.4 _O7_LOBOPS's fields with the SCN array's pointer and one slot set to
# 1 behind the duration; ojdbc14's form above, without them, makes 9.2 close
# the connection there. ojdbc6 offers the locator 40 bytes, 10.2's size, and
# 9.2 writes only 38 of its 84 into them, behind the length it was sent.
# Bound framed with its own length (`00 26`), that cut locator drops the
# connection on a block that copies it. So the space is ojdbc14's 86 bytes
# (_O7_EMPTY_LOCATOR), and the locator comes back whole, framed as any other.
# A BLOB's charset is 1, as ojdbc6 sends it.
_O7_LOBOPS_CREATE_TEMP: wire_schema.Schema = (*_O7_LOBOPS, ('n4', 'scn'))


# Its reply: the RPA, the new locator (a ub2 length and the body, 38 bytes of
# it set and the rest zero), then the charset, the SCN slot (1) and a word: 0,
# and 64 when ojdbc6's 40 bytes cut the locator short. A prefix: the status
# follows.
_THIN92_CREATE_TEMP_REPLY: wire_schema.Schema = (
    *_CREATE_TEMP_REPLY_HEAD,
    ('n4', 'flag'),
)


# A CLOB / BLOB bind's cell (SeerODBC #167): a ub4 length and, when it is not
# zero, the locator; then the indicator, -1 for NULL. The value sqlplus 9.2
# sends 8.1.7 for an OUT one is an empty 86-byte locator: its ub2 length and 84
# zero bytes, `56000000 56 0054 00...`.
#
# A LOB's OUT value is the same cell, on 8i, on a native 9i session and in a
# pooled 11g block (#2466): the locator's length as a ub4, the locator as a
# value (none for a NULL, its length 0), then the indicator, a ub2 and no
# return code. 9.2 sends `00 00` and the next bind's value straight after it
# (#2839). Read with a return code, the cell ran two bytes into whatever
# followed -- a NUMBER OUT read as `malformed Oracle NUMBER`, and a block's
# status was found by its fallback scan alone.
_LOB_OUT_CELL: wire_schema.Schema = (
    ('n4', 'length'),
    ('when', 'length', (('value', 'locator'),)),
    ('n2', 'indicator'),
)


# A temporary LOB's creation on a native 9i session, as OCI 9.2's
# OCILobCreateTemporary makes one: _O7_LOBOPS at 9.2's widths, the LOB's form and
# type where a read has its offsets, the 86-byte empty locator, then the charset,
# the duration and a count. Its reply is the new locator in those 86 bytes, the
# charset, a ub4 and the status.
_O9I_CREATE_TEMP: wire_schema.Schema = (
    *_O7_LOBOPS[: _O7_LOBOPS.index(('bytes', 'locator', 'source_length')) + 1],
    ('n2', 'charset'),
    ('n4', 'duration'),
    ('n4', 'count'),
)


# JDBC thin 9.2's two O3LOGON calls (#2770): TTI_3LOGA (0x52) asks for the
# session key, and TTI_3LOGON (0x51) answers it with the password. Each is a run
# of pointer and length fields, then the strings back to back: the user, the
# password (in 0x51 alone), the terminal, the machine, the OS user and the
# program (PROTOCOL.md §19.8, the 8i login). The fields named by number hold
# the same values in every call captured to 9.2.0.4 and 11.2.0.2, and their
# meaning is not known: `field_5` is 4096, and the tail's length is the
# program's.
_O3LOGON_CALL: wire_schema.Schema = (
    ('const', bytes([TTI_FUN])),
    ('u8', 'function'),
    ('u8', 'sequence'),
    ('ptr', 'has_user'),
    ('n4', 'user_length'),
    ('ptr', 'has_password'),
    ('n4', 'password_length'),
    ('n4', 'field_1'),
    ('n4', 'field_2'),
    ('n4', 'field_3'),
    ('n4', 'field_4'),
    ('ptr', 'has_terminal'),
    ('n4', 'terminal_length'),
    ('ptr', 'has_machine'),
    ('n4', 'machine_length'),
    ('ptr', 'has_osuser'),
    ('n4', 'osuser_length'),
    ('n4', 'field_5'),
    ('n4', 'field_6'),
    ('n4', 'field_7'),
    ('ptr', 'has_program'),
    ('n4', 'program_length'),
    ('n4', 'field_8'),
    ('n4', 'field_9'),
    ('n4', 'field_10'),
    ('n4', 'field_11'),
    ('ptr', 'has_tail'),
    ('n4', 'tail_length'),
    ('u8', 'tail_flag'),
    ('bytes', 'user', 'user_length'),
    ('bytes', 'password', 'password_length'),
    ('bytes', 'terminal', 'terminal_length'),
    ('bytes', 'machine', 'machine_length'),
    ('bytes', 'osuser', 'osuser_length'),
    ('bytes', 'program', 'program_length'),
)


# The reply to TTI_3LOGA: the session key, as the hex of its DES-encrypted
# bytes, then a success status (captured from 9.2.0.4 and 11.2.0.2).
_O3LOGON_SESSKEY_REPLY: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    ('n4', 'key_length'),
    ('bytes', 'key', 'key_length'),
)


# A call's end, as a server sends it to JDBC thin 9.2 after a call that returns
# nothing (COMON, COMOFF, LOGOFF): TTI_STA alone, without the call status that
# 9.2.0.4 sends seerdb's client (captured from 9.2.0.4 and 11.2.0.2).
FV2_CALL_END = bytes([TTI_STA])


# The reply to JDBC thin 9.2's version call: _VERSION_REPLY's banner and packed
# release, and the call's end (captured from 11.2.0.2).
_FV2_VERSION_REPLY: wire_schema.Schema = (
    *_VERSION_REPLY[:4],
    ('const', FV2_CALL_END),
)


# The describe call (TTI_DNY) on a cursor, as ojdbc14 sends it and seerdb's
# client does (`encode_o7_describe`): what to describe (7, the columns), the
# cursor, then six bytes the same in every call captured.
_O7_DESCRIBE_CALL: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TTI_DNY])),
    ('u8', 'seq'),
    ('u8', 'what'),
    ('n4', 'cursor'),
    ('const', bytes([0, 0, 0x01, 0x02, 0x01, 0x01])),
)


# TTI_OOPEN's reply: the RPA, the cursor's id and the call's end (`08 01 02
# 09`); the client reads it with decode_fv2_opened_cursor.
_O7_OPENED: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    ('n4', 'cursor'),
    ('const', bytes([TTI_STA])),
)


# The RPA an ALL7's reply opens with when it executed something, and a batch
# of rows that is not the last ends with: a count and that many ub4s, the
# statement's SCN and 0 (`08 01 02 03 f5 31 66 00` after an execute, `08 01 02
# 00 00` after rows), then the status.
_O7_EXEC_RPA: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    ('n4', 'count'),
    ('each', 'values', 'count', (('n4', 'value'),)),
)


# The CONNECT body (§2.1), after the 8-byte packet header. The head is what
# every version reads: the client's version and the lowest it accepts, the
# global service options, the 16-bit SDU / TDU, the NT characteristics, the
# max packets before an ACK (0), the byte order word (1 in the sender's
# hardware order, written big-endian), then the connect data's length and its
# offset from the packet's start. The rest is the max connect data the client
# can receive (0), its two ANO-capable flag bytes, 24 zero bytes, and the
# 319-era block of the ub4 SDU / TDU and two connect-flag words.
_CONNECT_HEAD: wire_schema.Schema = (
    ('be2', 'version'),
    ('be2', 'lowest_version'),
    ('be2', 'options'),
    ('be2', 'sdu16'),
    ('be2', 'tdu16'),
    ('be2', 'nt_chars'),
    ('pad', 2),
    ('be2', 'byte_order'),
    ('be2', 'data_length'),
    ('be2', 'data_offset'),
)


_CONNECT_REST: wire_schema.Schema = (
    ('pad', 4),
    ('u8', 'flags0'),
    ('u8', 'flags1'),
    ('pad', 24),
    ('be4', 'sdu'),
    ('be4', 'tdu'),
    ('be4', 'connect_flags1'),
    ('be4', 'connect_flags2'),
)


# A TNS_REFUSE body: the user and system reasons, then the descriptor that
# says why after a big-endian ub2 of its length (§2.3).
_REFUSE: wire_schema.Schema = (
    ('u8', 'user_reason'),
    ('u8', 'system_reason'),
    ('be2', 'data_length'),
    ('bytes', 'data', 'data_length'),
)


# A TNS_MARKER body: a ub1 1, a zero, then the marker's type
# (TNS_MARKER_TYPE_BREAK, _RESET or _INTERRUPT).
_MARKER: wire_schema.Schema = (
    ('u8', 'kind'),
    ('pad', 1),
    ('u8', 'marker_type'),
)


# Native network encryption and integrity (ANO, PROTOCOL.md §33), all big-endian
# whatever the dialect (#2998). A negotiation container opens with a 13-byte
# header: the 0xDEADBEEF magic, the container's whole length, the version
# stamped on it, the number of services and an error flag.
_ANO_HEADER: wire_schema.Schema = (
    ('be4', 'magic'),
    ('be2', 'length'),
    ('be4', 'version'),
    ('be2', 'service_count'),
    ('u8', 'error'),
)


# A service in it: its type, the number of its subpackets and an error word.
_ANO_SERVICE_HEADER: wire_schema.Schema = (
    ('be2', 'service_type'),
    ('be2', 'subpacket_count'),
    ('be4', 'error'),
)


# A subpacket: its payload's length, its type, then the payload.
_ANO_SUBPACKET: wire_schema.Schema = (
    ('be2', 'length'),
    ('be2', 'subpacket_type'),
    ('bytes', 'payload', 'length'),
)


# The integer payloads: a ub1, a ub2 (and a status), a ub4 (and a version).
_ANO_UB1: wire_schema.Schema = (('u8', 'value'),)
_ANO_UB2: wire_schema.Schema = (('be2', 'value'),)
_ANO_UB4: wire_schema.Schema = (('be4', 'value'),)


# An array of ub2s, as a bytes subpacket's payload carries the services the
# supervisor announces: the magic, a tag of 3, the count, then the ub2s.
_ANO_UB2_ARRAY: wire_schema.Schema = (
    ('be4', 'magic'),
    ('be2', 'tag'),
    ('be4', 'count'),
    ('each', 'values', 'count', (('be2', 'value'),)),
)


# The ACCEPT body (§2.2, §2.6), after the 8-byte packet header. Every version
# opens with the same sixteen bytes: the negotiated version and global service
# options, the 16-bit SDU / TDU (zero from 315 up), the NT characteristics, the
# accept data's length and offset (its offset from the packet's start, so 8 plus
# the body's length when there is none), and the two connect-flag bytes whose
# ANO bits a client gates its native-encryption negotiation on. Eight zero
# bytes follow. From 315 the real SDU and TDU follow as ub4s, then a byte and
# the flags2 word a client reads from 318 up; from 319 a sixteen-byte connection
# id ends it. Measured: 11.2 (24 bytes), 21c (37), 23ai / 26ai (53).
_ACCEPT_HEAD: wire_schema.Schema = (
    ('be2', 'version'),
    ('be2', 'options'),
    ('be2', 'sdu16'),
    ('be2', 'tdu16'),
    ('be2', 'nt_chars'),
    ('be2', 'data_length'),
    ('be2', 'data_offset'),
    ('u8', 'flags0'),
    ('u8', 'flags1'),
)


_ACCEPT_ZEROS: wire_schema.Schema = (('pad', 8),)


_ACCEPT_LARGE: wire_schema.Schema = (
    ('be4', 'sdu'),
    ('be4', 'tdu'),
)


_ACCEPT_FLAGS2: wire_schema.Schema = (
    ('pad', 1),
    ('be4', 'flags2'),
)


# The reply to 0x54, the call sqlplus 9.2 makes before and after VERSION:
# 11.2.0.2 answers both with the session's id and serial number and a zero,
# then the call's end (captured; what the call asks isn't known).
_O9I_SESSION_REPLY: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    ('n4', 'session_id'),
    ('n4', 'serial_num'),
    ('n2', 'field_3'),
)


# The VERSION call of sqlplus 9.2 and of OCI 8.1.7: whether it passes a
# buffer for the banner and the buffer's length, then pointers for the release
# (captured). sqlplus passes 1500 bytes at 9.2 and 500 at 8.1.7, the ODBC
# driver 8.1.7 64; the driver makes the call in a TTI_80SES piggyback (#2770).
_O9I_VERSION_CALL: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TTI_VERSION])),
    ('u8', 'seq'),
    ('ptr', 'banner_present'),
    ('n4', 'banner_length'),
)


# TTI_PARSE: the cursor, a ub4, the SQL's pointer, its length (three times the
# text's, a conversion buffer's worth), a ub4, then the SQL as a value,
# NUL-ended.
_O9I_PARSE: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TTI_PARSE])),
    ('u8', 'seq'),
    ('n4', 'cursor'),
    ('n4', 'field_7'),
    ('ptr', 'sql_present'),
    ('n4', 'sql_length'),
    ('n4', 'field_23'),
    ('chr', 'sql'),
)


# The ALL7 that executes it: its option word, then the cursor; the defines
# behind them are the columns' types, which the reply's rows carry anyway.
_O9I_ALL7_HEAD: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TTI_ALL7])),
    ('u8', 'seq'),
    ('n4', 'options'),
    ('n4', 'cursor'),
)


_O9I_CLOSE: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TTI_CLOSE])),
    ('u8', 'seq'),
    ('n4', 'cursor'),
)


# sqlplus 8.1.7's TTI_PARSE, at 8i's widths: the cursor, the SQL's pointer, its
# length (the text's with its NUL), then the SQL, framed as 8i frames text
# (captured against 11.2.0.2, #2770). The other startup calls carry no
# pointer, so 9.2's schemas read 8.1.7's too.
_O8I_PARSE: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TTI_PARSE])),
    ('u8', 'seq'),
    ('n4', 'cursor'),
    ('ptr', 'sql_present'),
    ('n4', 'sql_length'),
    ('chr', 'sql'),
)


# Return parameters that are one ub4: TTI_RPA (`08`) and the value. 9i's
# TTI_OPEN replies with the cursor and TTI_TXEN with 2, each before the
# call's end; a two-phase commit's change of state with the state the branch
# is left in (#131); an AQ array operation with its count of messages, the
# rest of its reply behind it (`_AQ_ARRAY_HEAD`).
_RPA_UB4: wire_schema.Schema = (('const', bytes([TTI_RPA])), ('n4', 'value'))


# The ALL7's RPA: a count, then that many ub4s, the SCN and 0.
_O9I_EXEC_RPA: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    ('n2', 'count'),
    ('each', 'values', 'count', (('n4', 'value'),)),
)


# sqlplus 8.1.7 runs a statement it parsed on a cursor with TTI_EXEC (its
# `commit` after the DECODE check): the cursor, the iterations, then a
# ub4. 11.2.0.2 answers with the status alone (captured, #2770).
_O8I_EXEC: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TTI_EXEC])),
    ('u8', 'seq'),
    ('n4', 'cursor'),
    ('n4', 'iterations'),
    ('n4', 'field_11'),
)


# sqlplus 8.1.7 runs DBMS_APPLICATION_INFO.SET_MODULE with an ALL7 that
# carries its SQL and a bind, on a cursor it opened (captured against
# 11.2.0.2, #2770): the option word, the cursor, the SQL's pointer and length,
# fixed fields, the defines' and the binds' pointers and counts, the SQL
# framed as 8i frames text, 28 bytes, then each bind's descriptor
# (_O8I_BIND_OAC). 11.2.0.2 asks for the values with an I/O vector, each
# bind marked IN (`20`), and sqlplus sends them as a row; the RPA and the
# status follow. sqlplus 8.1.7's other ALL7s, its startup queries' defines,
# lay their pointers out a byte differently, and the Mirror reads only their
# cursor (decode_o9i_all7_cursor).
_O8I_ALL7_BINDS: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TTI_ALL7])),
    ('u8', 'seq'),
    ('n4', 'options'),
    ('n4', 'cursor'),
    ('ptr', 'sql_present'),
    ('n4', 'sql_length'),
    ('n4', 'field_16'),
    ('ptr', 'field_20'),
    ('ptr', 'field_21'),
    ('n4', 'field_22'),
    ('ptr', 'field_26'),
    ('n4', 'field_27'),
    ('ptr', 'field_31'),
    ('ptr', 'defines_present'),
    ('n4', 'define_count'),
    ('ptr', 'binds_present'),
    ('n4', 'bind_count'),
    ('chr', 'sql'),
    ('bytes', 'tail', 28),
)


# The session release (TNS_FUNC_SESSION_RELEASE), sqlplus 11.2's at OCI's widths:
# the tag pointer, absent, the tag's length and the release mode. sqlplus sends
# mode 3 when it exits a pooled session, which ends it; the server answers with
# a bare TTI_STA.
_SESSION_RELEASE: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TNS_FUNC_SESSION_RELEASE])),
    ('u8', 'seq'),
    ('ptr', 'tag_pointer'),
    ('n4', 'tag_length'),
    ('n4', 'mode'),
)


# The thin form python-oracledb sends when its pool takes back a connection to
# a pooled (DRCP) server (#2544): a one-way call, which no reply answers, with
# the 23ai token after the sequence. Mode 0 hands the server back to the DRCP
# pool, keeping the session; captured from python-oracledb 26.1 against 23ai
# Free as `1a a3 <seq> 00 00 00 00`.
_SESSION_RELEASE_ONEWAY: wire_schema.Schema = (
    ('const', bytes([TNS_MSG_TYPE_ONEWAY_FN, TNS_FUNC_SESSION_RELEASE])),
    ('u8', 'seq'),
    ('token', 'token_number'),
    ('ptr', 'tag_pointer'),
    ('n4', 'tag_length'),
    ('n4', 'mode'),
)


# The logoff (TTI_LOGOFF), as sqlplus 11.2 ends a dedicated 11g session in the
# native form (#2463): the function and the sequence, no token, answered with a
# bare TTI_STA. A pooled session ends with the session release above instead.
_OCI_LOGOFF: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TTI_LOGOFF])),
    ('u8', 'seq'),
    ('token', 'token_number'),
)


# A ping, as OCI 11.2's OCIPing makes it through the pool (#2466): TTI_PING
# (147), the sequence, and no token; answered with a bare TTI_STA (call status
# 1 and the session's sequence), or an error's status.
_OCI11_PING: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TTI_PING])),
    ('u8', 'seq'),
    ('token', 'token_number'),
)


# What a two-phase commit call carries after its operation, the switch and the
# change of state alike (#2997): the transaction context's pointer and length,
# the XID's format id and its gtrid and bqual lengths, then the XID's pointer
# and length.
_XID_HEAD: wire_schema.Schema = (
    ('ptr', 'context_present'),
    ('n4', 'context_length'),
    ('n4', 'format_id'),
    ('n4', 'gtrid_length'),
    ('n4', 'bqual_length'),
    ('ptr', 'xid_present'),
    ('n4', 'xid_length'),
)


# Two-phase commit (#131): the switch (begin, resume, detach) and the change of
# state (prepare, commit, roll back, forget), one schema each for thin and for
# OCI 11.2's form to 10g and 11g, which has thin's fields at OCI's widths. The
# operation is a ub8 in OCI's wide form; the pointers are 8 bytes; the context
# the server returned rides ahead of the 128-byte XID. Measured against JDBC
# thin 11.2 on 10.2 and 9.2 (#2691, PROTOCOL.md §28) and OCI 11.2 on 10g and
# 11g:
# - the switch's internal and external names are 11g's, not 10.2's or 9.2's
#   (`has_names`). OCI's zero pointers and lengths are 32 bytes. Their bytes
#   go behind the app value: as they are at 11g (`names_raw`), and from 12.1
#   each that is present as a byte string, its length first (`names_counted`),
#   which 12.1 to 23ai wait for; sent raw, the switch stalls (#3019);
# - OCI writes four bytes no field is known for behind the switch's timeout,
#   and behind a wide change of state's state;
# - 9.2's change of state has no flags (`has_flags`).
_TPC_SWITCH: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TNS_FUNC_TPC_TXN_SWITCH])),
    ('u8', 'seq'),
    ('token', 'token_number'),
    ('wn4', 'operation'),
    *_XID_HEAD,
    ('n4', 'flags'),
    ('n4', 'timeout'),
    # Four bytes no field is known for, which OCI sends all but 11.1 (#3027).
    ('only', 'oci', (('when', 'has_timeout_pad', (('pad', 4),)),)),
    ('ptr', 'app_value_present'),
    ('ptr', 'return_context_present'),
    ('ptr', 'return_length_present'),
    (
        'when',
        'has_names',
        (
            ('ptr', 'internal_name_present'),
            ('wn4', 'internal_name_length'),
            ('ptr', 'external_name_present'),
            ('wn4', 'external_name_length'),
        ),
    ),
    ('bytes', 'context', 'context_length'),
    ('bytes', 'xid', 'xid_length'),
    ('n4', 'app_value'),
    (
        'when',
        'names_raw',
        (
            ('bytes', 'internal_name', 'internal_name_length'),
            ('bytes', 'external_name', 'external_name_length'),
        ),
    ),
    (
        'when',
        'names_counted',
        (
            ('when', 'internal_name_present', (('value', 'internal_name'),)),
            ('when', 'external_name_present', (('value', 'external_name'),)),
        ),
    ),
)


_TPC_CHANGE_STATE: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TNS_FUNC_TPC_TXN_CHANGE_STATE])),
    ('u8', 'seq'),
    ('token', 'token_number'),
    ('wn4', 'operation'),
    *_XID_HEAD,
    ('n4', 'timeout'),
    ('n4', 'state'),
    ('only', 'oci', (('when', 'wide', (('pad', 4),)),)),
    ('ptr', 'out_state_present'),
    ('when', 'has_flags', (('wn4', 'flags'),)),
    ('bytes', 'context', 'context_length'),
    ('bytes', 'xid', 'xid_length'),
)


# A two-phase commit call's return parameters (#131), one message in both
# dialects: a switch (begin, resume) returns an application value and the
# transaction context, which a later prepare or commit replays; a change of
# state returns the state the branch is left in. A failure sends no
# parameters, only its status.
_TPC_CONTEXT_REPLY: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    ('n4', 'app_value'),
    ('n2', 'context_length'),
    ('bytes', 'context', 'context_length'),
)


# An OCI client's object-type describe by name (TTI_KOD, PROTOCOL.md §40.1,
# #3016), as sqlplus 11g and 18c send it: the opcode, 92 zero bytes, a ub4
# whose meaning is not known (`field_1`, 2 in every capture), then the schema
# and the type's name, each behind its buffer's length (3 x its characters).
# The schema is absent when its buffer is empty, as for a type of the user's
# own; sqlplus names SYS for an XMLTYPE column's type (#2050).
_KOD_BY_NAME_REQUEST: wire_schema.Schema = (
    ('const', bytes([TTI_FUN, TTI_KOD])),
    ('u8', 'seq'),
    ('n4', 'opcode'),
    ('pad', 92),
    ('n4', 'field_1'),
    ('n4', 'schema_buffer_length'),
    (
        'when',
        'schema_buffer_length',
        (('u8', 'schema_length'), ('bytes', 'schema', 'schema_length')),
    ),
    ('pad', 4),
    ('n4', 'name_buffer_length'),
    ('u8', 'name_length'),
    ('bytes', 'name', 'name_length'),
)


_OCI11_APP_CONTEXT: wire_schema.Schema = (
    ('const', bytes([TTI_MSG_TYPE_PIGGYBACK, TNS_FUNC_APP_CONTEXT])),
    ('u8', 'seq'),
    ('token', 'token_number'),
    ('ptr', 'namespace_present'),
    ('wn4', 'namespace_length'),
    ('ptr', 'entries_present'),
    ('n4', 'count'),
    ('n4', 'flags'),
    ('pad', 8),
    ('value', 'namespace'),
    (
        'each',
        'entries',
        'count',
        (
            ('n4', 'key_length'),
            ('when', 'key_length', (('value', 'key'),)),
            ('n4', 'value_length'),
            ('when', 'value_length', (('value', 'value'),)),
            ('n4', 'unpinned_entry'),
        ),
    ),
)


# 11.1's (#3027), as OCI 11.2's OCIAppCtxSet sends it to 11.1.0.6: the same
# fields at 11.1's widths -- each pointer a byte, the namespace's length and the
# count ub4s -- but the flags a ub2, and one zero byte where 11.2 sends eight.
_OCI111_APP_CONTEXT: wire_schema.Schema = tuple(
    ('n2', 'flags') if F == ('n4', 'flags') else ('pad', 1) if F == ('pad', 8) else F
    for F in _OCI11_APP_CONTEXT
)

# A change to the end-to-end tracing attributes (func 135, #183), as OCI 11.2
# sends one to 10g and 11g, piggybacked ahead of the next call and behind the
# cursors' close: thin's fields at OCI's widths -- each attribute's pointer and
# its length a ub8, the flags a ub8 -- then each changed value with its length.
# OCI's length is the value's in the worst case, three bytes a byte. 11.2 has no
# dbop field. The pads are fields seerdb doesn't set: the two ahead of the flags,
# the execution context id and its sequence, the key and target of a Kerberos
# forwarded ticket.
_OCI11_END_TO_END: wire_schema.Schema = (
    ('const', bytes([TTI_MSG_TYPE_PIGGYBACK, TNS_FUNC_SET_END_TO_END_ATTR])),
    ('u8', 'seq'),
    ('token', 'token_number'),
    ('pad', 16),
    ('wn4', 'flags'),
    ('ptr', 'client_identifier_present'),
    ('wn4', 'client_identifier_length'),
    ('ptr', 'module_present'),
    ('wn4', 'module_length'),
    ('ptr', 'action_present'),
    ('wn4', 'action_length'),
    ('pad', 16),
    ('ptr', 'client_info_present'),
    ('wn4', 'client_info_length'),
    ('pad', 32),
    ('when', 'client_identifier_present', (('value', 'client_identifier'),)),
    ('when', 'module_present', (('value', 'module'),)),
    ('when', 'action_present', (('value', 'action'),)),
    ('when', 'client_info_present', (('value', 'client_info'),)),
)


# 11.1's (#3027), as OCI 11.2 sends it to 11.1.0.6: the same fields at 11.1's
# widths, each pointer a byte and each length and the flags a ub4. The pads
# are the same fields so: two pointers ahead of the flags, the execution
# context id's two ub4s, and the Kerberos key's and target's pointers and
# lengths.
_OCI111_END_TO_END: wire_schema.Schema = (
    ('const', bytes([TTI_MSG_TYPE_PIGGYBACK, TNS_FUNC_SET_END_TO_END_ATTR])),
    ('u8', 'seq'),
    ('token', 'token_number'),
    ('pad', 2),
    ('n4', 'flags'),
    ('ptr', 'client_identifier_present'),
    ('n4', 'client_identifier_length'),
    ('ptr', 'module_present'),
    ('n4', 'module_length'),
    ('ptr', 'action_present'),
    ('n4', 'action_length'),
    ('pad', 8),
    ('ptr', 'client_info_present'),
    ('n4', 'client_info_length'),
    ('pad', 10),
    ('when', 'client_identifier_present', (('value', 'client_identifier'),)),
    ('when', 'module_present', (('value', 'module'),)),
    ('when', 'action_present', (('value', 'action'),)),
    ('when', 'client_info_present', (('value', 'client_info'),)),
)


# The client identifier on a native 9.2 session (#2810), as OCI 9.2 sends
# OCI_ATTR_CLIENT_IDENTIFIER to 9.2.0.4: piggybacked behind the cursors' close,
# ahead of the next call. 9.2 has no other attribute of the set. A pointer, the
# flags (the client identifier's alone), then the identifier's length and its
# value, set or cleared by a zero length. OCI sends the pointer, writing its
# heap address, whether it sets or clears. No field is known for the twelve
# bytes behind the flags, the four behind the value, or the closing `16 01`,
# which OCI sends each time.
_O9I_END_TO_END: wire_schema.Schema = (
    ('const', bytes([TTI_MSG_TYPE_PIGGYBACK, TNS_FUNC_SET_END_TO_END_ATTR])),
    ('u8', 'seq'),
    ('ptr', 'attributes_present'),
    ('n4', 'flags'),
    ('pad', 12),
    ('n4', 'client_identifier_length'),
    ('when', 'client_identifier_length', (('value', 'client_identifier'),)),
    ('pad', 4),
    ('const', b'\x16\x01'),
)


# The session return a pooled server sends ahead of the first reply once it
# has the session (TNS_SERVER_PIGGYBACK_SESS_RET), python-oracledb's layout at
# OCI's widths: a ub2, a ub1, the session state's pair count, the flags, and the
# pooled session's id and serial, which are not the login's (measured: 0 pairs,
# flags 2). Pairs are not measured, so a reply carrying them is refused.
_OCI11_SESS_RET: wire_schema.Schema = (
    ('const', bytes([TTI_SVR_PIGGYBACK, TNS_SERVER_PIGGYBACK_SESS_RET])),
    ('n2', 'unpinned_2'),
    ('u8', 'unpinned_4'),
    ('n4', 'pair_count'),
    ('n4', 'flags'),
    ('n4', 'session_id'),
    ('n2', 'serial'),
)


# A cursor the server opened, as 11g hands it to a pooled session (#2466): a
# REF CURSOR OUT bind's value and a CURSOR(...) column's cell, measured against
# sqlplus 11.2. A lead byte (0x4c, as the Mirror's _REFCURSOR_OUT has it), the
# describe's body as a query's TTI_DCB carries it (decode_oci11_describe), and
# the cursor's id; an OUT bind's then its indicator.
_OCI11_CURSOR_CELL: wire_schema.Schema = (
    ('u8', 'lead'),
    ('n4', 'max_row_size'),
    ('n4', 'count'),
    ('each', 'columns', 'count', _DCB_COLUMN),
    *_DESCRIBE_TRAILER,
    ('n4', 'cursor'),
)


# 11.1's (#3027): the same around 11.1's columns (_DESCRIBE_COLUMNS_111),
# behind a lead byte of 0x30. sqlplus 11.2's REFCURSOR variable opened by a
# block on 11.1.0.6 comes back `30 3f000000 02000000`, two columns, the
# trailer and the cursor's id.
_OCI111_CURSOR_CELL: wire_schema.Schema = (
    ('u8', 'lead'),
    *_DESCRIBE_COLUMNS_111,
    *_DESCRIBE_TRAILER,
    ('n4', 'cursor'),
)


# A REF CURSOR the block left unopened, or closed, has no columns, and then the
# byte the trailer opens with in OCI's form (date_lead) is not sent either: it
# is the column array's own lead, as 9.2's describe has it (columns_lead).
# Measured on `begin if 1 = 0 then open :1 for ... end if; end;` and on a
# cursor opened and closed in the block.
_OCI11_UNOPENED_CURSOR_CELL: wire_schema.Schema = (
    ('u8', 'lead'),
    ('n4', 'max_row_size'),
    ('const', bytes(4)),  # no columns
    ('n4', 'date_length'),
    ('value', 'date'),
    ('n4', 'dcbflag'),
    ('n4', 'dcbmdbz'),
    ('n4', 'dcbmnpr'),
    ('n4', 'dcbmxpr'),
    ('n4', 'query_key_length'),
    ('n4', 'cursor'),
)


# The return parameters ahead of an execute's OER: thin's RPA at OCI's widths --
# a count of ub4 values (6: the third the statement's cursor), the transaction
# id's length and bytes, the session's changed settings as keyword pairs (an
# ALTER SESSION's NLS values: a key, a value and the keyword's number), and the
# registration. 35 bytes with no pairs, which is all the Mirror sends (it reads
# them as _OCI_STATUS_FRAME). Measured through the pool, #2466.
_OCI11_RPA: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    ('n2', 'value_count'),
    ('each', 'values', 'value_count', (('n4', 'value'),)),
    ('n2', 'txn_length'),
    ('bytes', 'txn', 'txn_length'),
    ('n2', 'pair_count'),
    (
        'each',
        'pairs',
        'pair_count',
        (
            ('n4', 'key_length'),
            ('when', 'key_length', (('value', 'key'),)),
            ('n4', 'value_length'),
            ('when', 'value_length', (('value', 'value'),)),
            ('n2', 'keyword'),
        ),
    ),
    ('n4', 'registration'),
)


_OCI11_LOBOPS_WRITE: wire_schema.Schema = (
    *_LOBOPS_READ,
    ('const', bytes([TTI_LOB])),
    ('value', 'data'),
)


# The reply to a LOB call other than READ: TTI_RPA, the locator as the server
# now sees it (a WRITE or TRIM changes it), then the call's value -- a ub8 when
# the request carried an amount (the size, the chunk size, OPEN's mode, TRIM's
# new length, the amount a WRITE wrote), IS_OPEN's one byte -- then the status.
# A call that fails answers with the status alone.
_OCI11_LOBOPS_REPLY: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    ('be2', 'locator_length'),
    ('bytes', 'locator', 'locator_length'),
    ('when', 'amount_present', (('n8', 'amount'),)),
    ('when', 'null_lob_present', (('u8', 'flag'),)),
)


# Its reply: TTI_RPA, the new locator (a ub2 length and the body, 40 bytes in
# all) in the 86 bytes the request's took, the rest zero, the charset again
# and a ub8 of 1, then the status.
_OCI11_CREATE_TEMP_REPLY: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    ('bytes', 'locator', 'locator_space'),
    ('n2', 'charset'),
    ('n8', 'amount'),
)


# A pooled 11g block's OUT value, each behind TTI_RXD in bind order (#2466): a
# value and a ub2 indicator or return code; a NULL as an unassigned OUT bind
# (_OUT_UNASSIGNED, a RETURNING that matched no row: `ff 21 0c`) where a NULL
# assigned is an empty value; a LOB's its locator as a bound one goes
# (_LOB_OUT_CELL); a REF CURSOR's the cursor the block opened
# (_OCI11_CURSOR_CELL), then its indicator.
_OCI11_OUT_VALUE: wire_schema.Schema = (
    ('value', 'value'),
    ('n2', 'indicator'),
)


_OCI11_INDICATOR: wire_schema.Schema = (('n2', 'indicator'),)


# A pooled 11g DML RETURNING's iteration (#2466): TTI_RXD and, for each target
# in bind order (``target_count``, given), a ub4 row count and the rows, each
# the value (an empty one for a NULL), a ub2 indicator and a ub2 return code.
_OCI11_RETURN_ITERATION: wire_schema.Schema = (
    ('const', bytes([TTI_RXD])),
    (
        'each',
        'targets',
        'target_count',
        (
            ('n4', 'row_count'),
            (
                'each',
                'rows',
                'row_count',
                (('value', 'value'), ('n2', 'indicator'), ('n2', 'code')),
            ),
        ),
    ),
)


def _aq_10_2_only(Name: str) -> wire_schema.Schema:
    # A `when` key that is true unless the message is 9.2's (_aq_pre_10_2).
    return (('derive', Name, lambda v: not v.get('pre_10_2', False)),)


def _aq_9_only(Name: str) -> wire_schema.Schema:
    # A `when` key that is true unless the message is 8.1.7's (_aq_pre_9).
    return (('derive', Name, lambda v: not v.get('pre_9', False)),)


def _aq_11_2_only(Name: str) -> wire_schema.Schema:
    # A `when` key that is true unless the message is 11.1's (_aq_pre_11_2).
    return (('derive', Name, lambda v: not v.get('pre_11_2', False)),)


# A message's properties, as a dequeue, an array operation and a notification
# return them (#128), python-oracledb's AqBaseMessage order. The enqueue time
# is there when its flag is set. The extensions are each a text, a binary
# value and a keyword, behind a byte python-oracledb passes over (0x16 in a
# live 21c dequeue). The shard id is 21c's. A 9.2 server (a thin OALL8
# session, #2805) has no enqueue transaction id and none of the four fields
# after the extensions, as JDBC thin 11.2 writes them to 9.2 and 9.2 returns
# them; its enqueue time is a longer value whose first 7 bytes are the DATE.
# The native form (OCI 11.2 to 10g and 11g, #2805) writes the keyword a ub2.
_AQ_MSG_PROPS: wire_schema.Schema = (
    ('n4', 'priority'),
    ('n4', 'delay'),
    ('n4', 'expiration'),
    *_aq_string('correlation'),
    ('n4', 'num_attempts'),
    *_aq_string('exceptionq'),
    ('n4', 'state'),
    ('n4', 'has_enq_time'),
    ('when', 'has_enq_time', (('value', 'enq_time'),)),
    *_aq_10_2_only('has_txn_id'),
    ('when', 'has_txn_id', _aq_string('enq_txn_id')),
    ('n4', 'num_extensions'),
    (
        'when',
        'num_extensions',
        (
            ('u8', 'extensions_byte'),
            (
                'each',
                'extensions',
                'num_extensions',
                _KEYWORD_VALUE_PAIR,
            ),
        ),
    ),
    *_aq_10_2_only('has_props_tail'),
    (
        'when',
        'has_props_tail',
        (('n4', 'user_properties'), ('n4', 'csn'), ('n4', 'dsn'), ('n4', 'flags')),
    ),
    ('when', 'has_shard', (('n4', 'shard'),)),
)


# One record of a subscription's NOTIFY stream (#2460), past the stream's
# leading TTI_OAC, as python-oracledb 26.1 reads it (notification.pyx): the
# message type, and unless that is a STOP, which ends the stream, the error
# code, the registration id, the queue's and consumer's names, the message id,
# and the message's properties (_AQ_MSG_PROPS) behind a length byte that is
# never valid, when there are any. Then the JMS properties, and for a
# database-change subscription (is_change) the payload's type, flags and chunk
# number, the payload decode_cqn_payload reads, and an object payload.
_NOTIFICATION: wire_schema.Schema = (
    ('n4', 'message_type'),
    ('derive', 'is_record', lambda v: v['message_type'] != TNS_SUBSCR_STOP_NOTIF),
    (
        'when',
        'is_record',
        (
            ('n4', 'error_code'),
            ('n4', 'registration_id'),
            *_aq_string('queue_name'),
            *_aq_string('consumer_name'),
            *_aq_string('msgid'),
            ('n4', 'num_props'),
            ('when', 'num_props', (('u8', 'props_length'), *_AQ_MSG_PROPS)),
            *_aq_string('jms'),
            (
                'when',
                'is_change',
                (
                    ('n4', 'payload_type'),
                    ('n4', 'payload_flags'),
                    ('n4', 'chunk_number'),
                    *_aq_string('payload'),
                    *_aq_string('object_payload'),
                ),
            ),
        ),
    ),
)


# An enqueue's return: the message id the server gave it.
_AQ_ENQ_REPLY: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    ('bytes', 'msgid', TNS_AQ_MESSAGE_ID_LENGTH),
)


# A dequeue's return: whether a message came, then its properties and
# recipients; the payload, then its message id. The native form writes the
# first and the recipients' count each a ub2 (#2805).
_AQ_DEQ_HEAD: wire_schema.Schema = (
    ('const', bytes([TTI_RPA])),
    ('n2', 'num_bytes'),
    ('when', 'num_bytes', (*_AQ_MSG_PROPS, ('n2', 'num_recipients'))),
)


# An array operation's return: the count of messages (`_RPA_UB4`), then each
# one's properties (when present, behind a byte python-oracledb passes over),
# its recipients, the payload (when present), and its message ids -- an array
# enqueue's are every message's, concatenated -- with the extensions' length
# and the output acknowledgement.
_AQ_ARRAY_HEAD: wire_schema.Schema = (
    ('n2', 'has_props'),
    ('when', 'has_props', (('u8', 'props_byte'), *_AQ_MSG_PROPS)),
    ('n4', 'num_recipients'),
    ('n2', 'has_payload'),
)


_AQ_ARRAY_TAIL: wire_schema.Schema = (
    *_aq_string('msgid'),
    ('n2', 'extensions_length'),
    ('n2', 'ack'),
)


# A string in a request's data section, whose length a field before it gave:
# 11g reads it as it stands, and a length byte in front of the queue name made
# it read the payload a byte off, ORA-00600 [kpoaqeq: payload] (#2697); JDBC
# thin 11.2 writes the dequeue's consumer, correlation and condition so too
# (#2700). From 12.1 each is a value.
def _aq_text(name: str) -> wire_schema.Schema:
    return (
        ('when', 'texts_bare', (('bytes', name, f'{name}_length'),)),
        ('when', 'texts_counted', (('value', name),)),
    )


# The requests (#128), after their function header, the layouts of
# python-oracledb's AqEnqMessage, AqDeqMessage and AqArrayMessage. Each pointer
# says whether its value is in the data section that follows; the payload, an
# object image, OSON in its descriptor or RAW bytes, follows the enqueue's.
# The native form (#2805) is OCI 11.2's, the same to 10g and 11g: these fields
# at OCI's widths, the message version a ub2, and in place of the output
# acknowledgement's byte 12 zero bytes no field is known for. OCI 9.2 writes
# 9.2 the same at the 9i codec's widths, with 9.2's fields (_aq_pre_10_2), and
# 8.1.7 at the 8i codec's, with none after the flags (_aq_pre_9). To 11.1 OCI
# 11.2 writes it at 11.1's widths without the 12 bytes and the sender's two
# charset pointers (_aq_pre_11_2, #3027).
_AQ_ENQ: wire_schema.Schema = (
    ('ptr', 'queue_name_present'),
    ('n4', 'queue_name_length'),
    *_AQ_MSG_PROPS,
    ('ptr', 'recipients_present'),
    ('n4', 'recipients_length'),
    ('n4', 'visibility'),
    ('ptr', 'relative_msgid_present'),
    ('n4', 'relative_msgid_length'),
    ('n4', 'sequence_deviation'),
    ('ptr', 'toid_present'),
    ('n4', 'toid_length'),
    ('n2', 'message_version'),
    ('ptr', 'payload_present'),
    ('ptr', 'raw_payload_present'),
    ('n4', 'raw_payload_length'),
    ('ptr', 'msgid_present'),
    ('n4', 'msgid_length'),
    ('n4', 'enq_flags'),
    *_aq_9_only('has_enq_tail'),
    *_aq_11_2_only('has_enq_block'),
    *_aq_11_2_only('has_sender_charsets'),
    (
        'when',
        'has_enq_tail',
        (
            ('ptr', 'extensions_1_present'),
            ('n4', 'extensions_1_count'),
            ('ptr', 'extensions_2_present'),
            ('n4', 'extensions_2_count'),
            ('ptr', 'source_seq_present'),
            ('n4', 'source_seq_length'),
            ('ptr', 'max_seq_present'),
            ('n4', 'max_seq_length'),
            ('only', 'thin', (('u8', 'output_ack_length'),)),
            ('only', 'oci', (('when', 'has_enq_block', (('pad', 12),)),)),
            ('only', 'o9i', (('pad', 12),)),
        ),
    ),
    # 9.2 takes none of the sender fields (#2805), as JDBC thin 11.2 sends it.
    *_aq_10_2_only('has_sender'),
    (
        'when',
        'has_sender',
        (
            ('ptr', 'sender_correlation_present'),
            ('n4', 'sender_correlation_length'),
            ('ptr', 'sender_name_present'),
            ('n4', 'sender_name_length'),
            ('ptr', 'sender_address_present'),
            ('n4', 'sender_address_length'),
            (
                'when',
                'has_sender_charsets',
                (
                    ('ptr', 'sender_charset_present'),
                    ('ptr', 'sender_ncharset_present'),
                ),
            ),
        ),
    ),
    ('when', 'has_json_flag', (('ptr', 'json_payload'),)),
    *_aq_text('queue_name'),
    ('bytes', 'payload_toid', 16),
)


# The native form's dequeue (#2805) is OCI 11.2's: these fields at 10.2's widths
# to 10g (_OCI), and to 11g at 11.2's (_OCI_WIDE), where five of the lengths are
# ub8 and 4 bytes follow the wait and 2 the version, no field known for them.
# OCI 9.2 writes 9.2 the wide form at the 9i codec's widths, and 8.1.7 the
# narrow one at the 8i codec's, without the condition and the extensions.
_AQ_DEQ: wire_schema.Schema = (
    ('ptr', 'queue_name_present'),
    ('wn4', 'queue_name_length'),
    ('ptr', 'props_present'),
    ('ptr', 'props_length_present'),
    ('ptr', 'recipients_present'),
    ('ptr', 'recipients_length_present'),
    ('ptr', 'consumer_present'),
    ('n4', 'consumer_length'),
    ('n4', 'mode'),
    ('n4', 'navigation'),
    ('n4', 'visibility'),
    ('n4', 'wait'),
    ('derive', 'deq_wide', lambda v: v.get('deq_wide', False)),
    ('when', 'deq_wide', (('pad', 4),)),
    ('ptr', 'msgid_present'),
    ('wn4', 'msgid_length'),
    ('ptr', 'correlation_present'),
    ('wn4', 'correlation_length'),
    ('ptr', 'toid_present'),
    ('n4', 'toid_length'),
    ('n2', 'message_version'),
    ('when', 'deq_wide', (('pad', 2),)),
    ('ptr', 'payload_present'),
    ('ptr', 'out_msgid_present'),
    ('n4', 'out_msgid_length'),
    ('n4', 'deq_flags'),
    *_aq_9_only('has_deq_tail'),
    (
        'when',
        'has_deq_tail',
        (
            ('ptr', 'condition_present'),
            ('wn4', 'condition_length'),
            ('ptr', 'extensions_present'),
            ('wn4', 'extensions_count'),
        ),
    ),
    ('when', 'has_json_flag', (('ptr', 'json_payload'),)),
    ('when', 'has_shard', (('n4', 'shard'),)),
    *_aq_text('queue_name'),
    ('when', 'consumer_present', _aq_text('consumer')),
    ('when', 'msgid_present', (('bytes', 'msgid', TNS_AQ_MESSAGE_ID_LENGTH),)),
    ('when', 'correlation_present', _aq_text('correlation')),
    ('bytes', 'payload_toid', 16),
    ('when', 'condition_present', _aq_text('condition')),
)


# An array operation: its input (a dequeue's count of messages), its flags,
# output and operation, the shard from 21.1 and an enqueue's count. A
# dequeue's messages follow, each the queue, placeholder properties and the
# dequeue options; an enqueue's follow in a row header and a row per message,
# each with its payload after it, and a STATUS byte.
_AQ_ARRAY_DEQ_ITEM: wire_schema.Schema = (
    *_aq_string('queue_name'),
    *_AQ_MSG_PROPS,
    ('n4', 'num_recipients'),
    *_aq_string('consumer'),
    ('n4', 'mode'),
    ('n4', 'navigation'),
    ('n4', 'visibility'),
    ('n4', 'wait'),
    *_aq_string('msgid'),
    *_aq_string('deq_correlation'),
    *_aq_string('condition'),
    ('n4', 'num_deq_extensions'),
    ('n4', 'relative_msgid'),
    ('n4', 'sequence_deviation'),
    *_aq_string('payload_toid'),
    ('n4', 'message_version'),
    ('n4', 'payload_length'),
    ('n4', 'raw_payload_length'),
    ('n4', 'reserved'),
    ('n4', 'deq_flags'),
    ('n4', 'extensions_length'),
    ('n4', 'source_seq_length'),
)


_AQ_ARRAY_CALL: wire_schema.Schema = (
    ('ptr', 'input_present'),
    ('n4', 'input_length'),
    ('n4', 'array_flags'),
    ('ptr', 'output_present'),
    ('ptr', 'output_length_present'),
    ('n4', 'operation'),
    ('ptr', 'num_iters_present'),
    ('when', 'has_shard', (('n4', 'shard'),)),
    ('when', 'is_enq', (('n4', 'num_iters'),)),
    ('each', 'messages', 'input_length', _AQ_ARRAY_DEQ_ITEM),
)


_AQ_ARRAY_ENQ_HEAD: wire_schema.Schema = (
    ('n4', 'relative_msgid_length'),
    ('const', bytes([TTI_RXH])),
    *_aq_string('queue_name'),
    ('bytes', 'payload_toid', 16),
    ('n4', 'message_version'),
    ('n4', 'enq_flags'),
)


_AQ_ARRAY_ENQ_ITEM: wire_schema.Schema = (
    ('const', bytes([TTI_RXD])),
    ('n4', 'aqi_flags'),
    *_AQ_MSG_PROPS,
    ('n4', 'num_recipients'),
    ('n4', 'visibility'),
    ('n4', 'relative_msgid'),
    ('n4', 'sequence_deviation'),
    ('when', 'has_raw_length', (('n4', 'raw_payload_length'),)),
)
