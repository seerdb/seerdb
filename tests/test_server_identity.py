# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""The release a Mirror session introduces itself as follows its field version."""

from __future__ import annotations

from seerdb.common.tns import format_release, pack_release, release_major
from seerdb.common.tns_consts import (
    FIELD_VERSION_11_2,
    FIELD_VERSION_12_1,
    FIELD_VERSION_12_2,
    FIELD_VERSION_19_1,
    FIELD_VERSION_21_1,
    FIELD_VERSION_23_1,
    FIELD_VERSION_23_1_EXT_1,
)
from seerdb.server.identity import (
    IDENTITY_11_2,
    IDENTITY_12_2,
    IDENTITY_21,
    IDENTITY_23,
    server_identity,
)


def test_packed_versions_decode_to_the_releases_they_name() -> None:
    # The client turns AUTH_VERSION_NO into connection.version with this same
    # decoder, so this is what a client would actually report.
    assert format_release(IDENTITY_11_2.version_no) == '11.2.0.2.0'
    assert format_release(IDENTITY_12_2.version_no) == '12.2.0.1.0'
    # Measured: what python-oracledb's connection.version shows against the
    # testbeds.
    assert format_release(IDENTITY_21.version_no) == '21.3.0.0.0'
    assert format_release(IDENTITY_23.version_no) == '23.26.2.0.0'


def test_a_release_from_18c_on_decodes_by_its_own_layout() -> None:
    # From 18c the packed release is major, update, revision, increment,
    # extension; the older layout made 23ai 23.1.162.0.0 (#2097). What each
    # testbed sends, and what python-oracledb reports for it.
    assert format_release(0x0A200500) == '10.2.0.5.0'
    assert format_release(0x0B200200) == '11.2.0.2.0'
    assert format_release(0x12000000) == '18.0.0.0.0'
    assert format_release(0x15030000) == '21.3.0.0.0'
    assert format_release(0x171A2000) == '23.26.2.0.0'
    assert format_release(0) is None


def test_a_release_the_passthrough_packs_reads_back_as_the_same_release() -> None:
    # The passthrough packs its upstream's release with pack_release, and a
    # client reads it with format_release (#2917). Each release a testbed
    # reports, on both sides of 18c's change of layout.
    for text in (
        '8.1.7.0.0',
        '9.2.0.4.0',
        '10.2.0.5.0',
        '11.2.0.2.0',
        '12.1.0.2.0',
        '18.4.0.0.0',
        '21.3.0.0.0',
        '23.26.2.0.0',
    ):
        assert format_release(pack_release(text)) == text
    # Fields left out are zero.
    assert pack_release('23.0') == 0x17000000
    for identity in (IDENTITY_11_2, IDENTITY_12_2, IDENTITY_21, IDENTITY_23):
        assert pack_release(format_release(identity.version_no) or '') == (
            identity.version_no
        )


def test_the_major_release_is_the_top_byte() -> None:
    assert release_major(IDENTITY_11_2.version_no) == 11
    assert release_major(IDENTITY_21.version_no) == 21
    assert release_major(IDENTITY_23.version_no) == 23
    assert release_major(135294976) == 8
    assert release_major(0) == 0


def test_the_version_call_names_the_release_each_client_is_told() -> None:
    # An 18c or later sqlplus is told the full release and banner_full, an older
    # one the base release and the banner, as 23ai and 21c tell sqlplus 23.26
    # and 11.2 (#2024). An identity with neither keeps its login release.
    assert IDENTITY_23.version_reply(True) == (
        b'Oracle AI Database 26ai Free Release 23.26.2.0.0 - Develop, Learn, and '
        b'Run for Free\nVersion 23.26.2.0.0',
        0x171A2000,
    )
    assert IDENTITY_23.version_reply(False) == (IDENTITY_23.banner, 0x17000000)
    assert IDENTITY_21.version_reply(True)[1] == 0x15030000
    assert IDENTITY_21.version_reply(False)[1] == 0x15000000
    assert IDENTITY_11_2.version_reply(True) == (IDENTITY_11_2.banner, 0x0B200200)
    assert IDENTITY_11_2.version_reply(False) == (IDENTITY_11_2.banner, 0x0B200200)


def test_11_2_field_version_keeps_the_captured_11g_identity() -> None:
    assert server_identity(FIELD_VERSION_11_2) is IDENTITY_11_2
    assert b'11g' in IDENTITY_11_2.banner
    assert b'11.2.0.2.0' in IDENTITY_11_2.banner


def test_12_2_up_to_21c_reports_12_2() -> None:
    # 12.2 is the highest release with an identity below the 21c field version.
    assert server_identity(FIELD_VERSION_12_2) is IDENTITY_12_2
    assert server_identity(FIELD_VERSION_19_1) is IDENTITY_12_2
    assert b'12c' in IDENTITY_12_2.banner
    assert b'12.2.0.1.0' in IDENTITY_12_2.banner


def test_21c_and_23ai_field_versions_report_their_release() -> None:
    # A client gates features on the decoded release (SODA needs 18c+, for
    # one), so a session at those field versions has to say so.
    assert server_identity(FIELD_VERSION_21_1) is IDENTITY_21
    assert IDENTITY_21.version_no >> 24 == 21
    assert b'21c' in IDENTITY_21.banner
    assert server_identity(FIELD_VERSION_23_1) is IDENTITY_23
    assert server_identity(FIELD_VERSION_23_1_EXT_1) is IDENTITY_23
    assert IDENTITY_23.version_no >> 24 == 23
    assert b'26ai' in IDENTITY_23.banner  # the 23-lineage testbed's own banner


def test_12_1_still_reports_11_2() -> None:
    # There is no captured 12.1 anchor, so 12.1 keeps the 11.2 identity rather
    # than inventing a release number.
    assert server_identity(FIELD_VERSION_12_1) is IDENTITY_11_2


def test_auth_result_table_carries_the_identity_release() -> None:
    from seerdb.common.tns import _result_params

    for identity in (IDENTITY_11_2, IDENTITY_12_2):
        params = dict(_result_params(identity))
        assert params[b'AUTH_VERSION_NO'] == str(identity.version_no).encode()
        assert params[b'AUTH_VERSION_SQL'] == identity.version_sql
        assert params[b'AUTH_VERSION_STRING'] == identity.version_string
