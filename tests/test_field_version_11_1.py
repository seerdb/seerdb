# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT
"""Oracle 11.1, field version 5, from replies captured off an 11.1.0.6 server
on 32-bit Windows.

- Its PRO says `IBMPC/WIN_NT-8.1.0`, as 8i on Windows does: Oracle's Windows
  port kept that banner through 11.1. What tells 8i is its caps, which carry no
  field version; 11.1's carry 5. Taken for 8i, an 11.1 login ran 8i's O3LOGON
  and failed.
- Its describe is 10g's column (no UDS flags) followed by 11g's trailer, whose
  query key 11.1 already sends: the result cache is 11.1's.
"""

import unittest

from seerdb.client.aconnection import AsyncOracleConnect
from seerdb.client.connection import OracleConnect
from seerdb.client.dialect import O8iDialect
from seerdb.common.tns import (
    _DECODE_FIELD_VERSION,
    _DECODE_SERVER_FIELD_VERSION,
    decode_packet,
)
from seerdb.common.tns_consts import FIELD_VERSION_9_2, FIELD_VERSION_11_1

# The PRO of Oracle 11.1.0.6 on Windows, and of 8.1.7 on Windows 2000: the same
# banner, and caps 37 bytes long against 2.
PRO_11_1_WINDOWS = bytes.fromhex(
    '01060049424d50432f57494e5f4e542d382e312e30006903010a006603400301'
    '4003660301660348030148036603016603520301520366030166036103016103'
    '66030166031f03081f0366030100640000006001240f050b0c030c0c0504050d'
    '0609070805050505050f05050505050a05050505050405060708082347232308'
    '1123081141b0230083036907d003000000000000000000000000000000000000'
    '0000000000000000000000000000000000000025060101010d01010501010101'
    '0101017fff0309030301007f011fff010301013f010105000107020100011800'
    '01'
)
PRO_8I_WINDOWS = bytes.fromhex(
    '01060049424d50432f57494e5f4e542d382e312e30001f000000000064000000'
    '6001210f050b0c030c0c0504050d06090708050f0505050f05050505050a0505'
    '05050504050823472323081123081141b0230083001f001f0300000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000'
    '00020601020201'
)

# 11.1's reply to `select 'ab' as x from dual`: the describe, the row and the
# end of fetch.
DESCRIBE_11_1 = bytes.fromhex(
    '1017092933f10a01779e1a458b4a6b1322cc787e0c0818053b01020101396080'
    '0000010200000000020369010102010101010158000000010707787e0c081805'
    '3b00021fe801020102000602010100016400000007026162080106030f313400'
    '010400000000010100010b0b800000003d3c3c8000000001a300040101010401'
    '0102057b00000104011603000120000000000000000000000700010100000000'
    '194f52412d30313430333a206e6f206461746120666f756e640a'
)


class TestPro(unittest.TestCase):
    def negotiated(self, cls, pro):
        conn = cls(host='h', port=1, user='u', password='p', service_name='s')
        conn._negotiate_capabilities(pro)
        return conn

    def test_11_1_on_windows_negotiates_field_version_5(self):
        for cls in (OracleConnect, AsyncOracleConnect):
            with self.subTest(cls=cls.__name__):
                conn = self.negotiated(cls, PRO_11_1_WINDOWS)
                self.assertEqual(conn.field_version, FIELD_VERSION_11_1)
                self.assertNotIsInstance(conn._dialect, O8iDialect)

    def test_8i_on_windows_is_still_8i(self):
        for cls in (OracleConnect, AsyncOracleConnect):
            with self.subTest(cls=cls.__name__):
                conn = self.negotiated(cls, PRO_8I_WINDOWS)
                self.assertEqual(conn.field_version, FIELD_VERSION_9_2)
                self.assertIsInstance(conn._dialect, O8iDialect)

    def test_the_native_form_sends_its_type_table(self):
        # 11.1 waits for a data-type table, which the native form sends it once
        # the PRO names the release (#3027); without one the login timed out, and
        # the native form to 11.1 was refused (#3020).
        from seerdb.common.tns import _DTY_OCI111_ENTRIES, encode_dty_table

        for cls in (OracleConnect, AsyncOracleConnect):
            with self.subTest(cls=cls.__name__):
                conn = self.negotiated(cls, PRO_11_1_WINDOWS)
                conn._native11 = True
                self.assertTrue(
                    conn._native11_dty().endswith(
                        encode_dty_table(_DTY_OCI111_ENTRIES, 2)
                    )
                )


class TestDescribe(unittest.TestCase):
    def test_11_1_describe_reads_its_query_key(self):
        tokens = (
            _DECODE_FIELD_VERSION.set(FIELD_VERSION_11_1),
            _DECODE_SERVER_FIELD_VERSION.set(FIELD_VERSION_11_1),
        )
        try:
            result = decode_packet(DESCRIBE_11_1, (None, None, []))
        finally:
            _DECODE_SERVER_FIELD_VERSION.reset(tokens[1])
            _DECODE_FIELD_VERSION.reset(tokens[0])
        (_, columns) = result[3]
        self.assertEqual([c['column_name'] for c in columns], [b'X'])
        self.assertEqual(columns[0]['data_type'], 96)
        self.assertEqual(result[4], [['ab']])
        self.assertEqual(result[1], 1403)


if __name__ == '__main__':
    unittest.main()
