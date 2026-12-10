# SPDX-FileCopyrightText: 2019 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

# Offline tests for Advanced Queuing (#128): the queue/message classes, the
# enqueue encoder, the dequeue decoder (against a captured response), and the
# error extraction. RAW + object enqueue/dequeue (single + array) round-trips
# are covered live on 21c/23ai.

import unittest

from seerdb.client.aq import DeqOptions, EnqOptions, MessageProperties, Queue
from seerdb.client.connection import (
    _decode_aq_array,
    _decode_aq_deq,
    _decode_aq_enq,
)
from seerdb.common.tns import (
    _AQ_ARRAY_CALL_FROM_THIN,
    _AQ_ARRAY_ENQ_HEAD_FROM_THIN,
    _AQ_ARRAY_ENQ_ITEM_FROM_THIN,
    _AQ_DEQ_FROM_THIN,
    _AQ_ENQ_FROM_THIN,
    _DECODE_FIELD_VERSION,
    _DECODE_SERVER_FIELD_VERSION,
    decode_error_reply,
    encode_aq_array,
    encode_aq_deq,
    encode_aq_enq,
)
from seerdb.common.tns_consts import (
    FIELD_VERSION_11_2,
    FIELD_VERSION_12_1,
    FIELD_VERSION_20_1,
    FIELD_VERSION_21_1,
    FIELD_VERSION_23_1_EXT_1,
    TNS_AQ_ARRAY_DEQ,
    TNS_AQ_ARRAY_ENQ,
    TNS_AQ_DEQ_REMOVE,
    TNS_AQ_MSG_BUFFERED,
    TNS_FUNC_AQ_ENQ,
    TNS_KPD_AQ_BUFMSG,
    TTI_FUN,
    TTI_RPA,
    TTI_STA,
)


class _FakeConn:
    field_version = 16

    def _server_below_10_2(self):
        return False


class _FakeQueue:
    payload_type = None
    is_json = False
    _connection = _FakeConn()


class TestClasses(unittest.TestCase):
    def test_payload_toid(self):
        q = Queue(_FakeConn(), 'Q')  # RAW
        self.assertEqual(q.payload_toid, bytes(15) + bytes([0x17]))
        qj = Queue(_FakeConn(), 'Q', is_json=True)
        self.assertEqual(qj.payload_toid, bytes(15) + bytes([0x47]))

    def test_defaults(self):
        m = MessageProperties(payload=b'x')
        self.assertEqual((m.priority, m.delay, m.expiration), (0, 0, -1))
        self.assertEqual(DeqOptions().mode, TNS_AQ_DEQ_REMOVE)
        self.assertEqual(EnqOptions().visibility, 2)


class TestEncode(unittest.TestCase):
    def test_enq_header(self):
        q = Queue(_FakeConn(), 'MY_Q')
        out = encode_aq_enq(3, 16, q, MessageProperties(payload=b'hello'))
        self.assertEqual(out[0], TTI_FUN)
        self.assertEqual(out[1], TNS_FUNC_AQ_ENQ)  # 121
        self.assertIn(b'MY_Q', out)
        self.assertIn(b'hello', out)  # RAW payload (raw bytes)

    def test_json_payload_descriptor(self):
        # JSON enqueue (#150): the OSON image is wrapped in the AQ JSON
        # descriptor (fixed prefix + ub2 length + 22 zeros + length-prefixed
        # image), NOT a plain length-prefix. The OSON magic (ff 4a 5a) follows.
        from seerdb.common.tns import _AQ_JSON_DESCRIPTOR

        q = Queue(_FakeConn(), 'JQ', payload_type=None, is_json=True)
        out = encode_aq_enq(3, 16, q, MessageProperties(payload={'id': 7}))
        self.assertIn(_AQ_JSON_DESCRIPTOR, out)
        self.assertIn(bytes.fromhex('ff4a5a'), out)  # OSON magic

    def test_a_json_payload_past_the_compact_form(self):
        # A string past 255 bytes, or more than 255 entries, takes OSON's wide
        # form: the enqueue has no text-cast fallback to go to (#2780).
        from seerdb.common.oson import decode_oson
        from seerdb.common.tns import _AQ_JSON_DESCRIPTOR, _THIN

        q = Queue(_FakeConn(), 'JQ', payload_type=None, is_json=True)
        for value in ({'k': 'x' * 300}, {f'k{i}': i for i in range(300)}):
            out = encode_aq_enq(3, 16, q, MessageProperties(payload=value))
            at = out.index(_AQ_JSON_DESCRIPTOR) + len(_AQ_JSON_DESCRIPTOR)
            length = int.from_bytes(out[at : at + 2], 'big')
            (image, rest) = _THIN.read_value(out[at + 2 + 22 :])
            self.assertEqual((len(image), rest), (length, b''))
            self.assertEqual(decode_oson(image), value)


class TestNinePointTwoOverThinOall8(unittest.TestCase):
    # A thin OALL8 session to 9.2 (#2805) enqueues and dequeues as JDBC thin
    # 11.2 (ojdbc6) does to 9.2.0.4: the properties without the enqueue
    # transaction id and the four fields after the extensions, and the enqueue
    # without the sender fields. The session runs at 10.2; the server is 9.2.

    @staticmethod
    def _capture(name):
        import os
        import sys

        sys.path.insert(0, os.path.dirname(__file__))
        from replay import load_capture

        return bytes(load_capture(name))

    def test_the_enqueue_is_jdbc_thin_11_2s(self):
        from seerdb.common.tns_consts import FIELD_VERSION_10_2

        theirs = self._capture('jdbc6_aq_enqueue_92.hexdump')
        q = Queue(_FakeConn(), 'PYO_AQ_J6')
        props = MessageProperties(payload=b'hello AQ')
        props.priority = 7
        props.expiration = 3600
        props.correlation = 'CORR1'
        ours = encode_aq_enq(theirs[2], FIELD_VERSION_10_2, q, props, True)
        # seerdb asks for the message id back, which JDBC does not: its
        # pointer and length after the payload's (`01 01 08`), where JDBC
        # writes two zeros.
        jdbc_slot = b'\x01\x01\x08\x00\x00'
        self.assertEqual(theirs.count(jdbc_slot), 1)
        self.assertEqual(ours, theirs.replace(jdbc_slot, b'\x01\x01\x08\x01\x01\x10'))

    def test_10_2_keeps_the_fields_9_2_drops(self):
        from seerdb.common.tns_consts import FIELD_VERSION_10_2

        q = Queue(_FakeConn(), 'PYO_AQ_J6')
        props = MessageProperties(payload=b'hello AQ')
        to_92 = encode_aq_enq(1, FIELD_VERSION_10_2, q, props, True)
        to_102 = encode_aq_enq(1, FIELD_VERSION_10_2, q, props)
        # One transaction id, four property fields and eight sender fields,
        # each a single zero byte here.
        self.assertEqual(len(to_102) - len(to_92), 13)

    def test_9_2s_dequeue_reply_reads_back(self):
        from seerdb.common.tns import decode_aq_deq_reply
        from seerdb.common.tns_consts import FIELD_VERSION_10_2

        reply = self._capture('jdbc6_aq_dequeue_reply_92.hexdump')
        msg = decode_aq_deq_reply(reply, FIELD_VERSION_10_2, False, True)
        self.assertEqual(
            (msg['priority'], msg['delay'], msg['expiration'], msg['correlation']),
            (7, 0, 3600, b'CORR1'),
        )
        self.assertEqual(msg['payload'], b'hello AQ')
        # 9.2's enqueue time is a longer value; its first 7 bytes are the
        # DATE (2026-11-26 14:36:50).
        self.assertEqual(msg['enq_time'][:7], bytes.fromhex('787e0b1a0f2533'))


class _NativeConn(_FakeConn):
    # A 10g or 11g session in OCI 11.2's native form (oall8=True, or pooled).
    _native11 = True

    def _aq_form(self):
        return 'oci'

    def __init__(self, field_version):
        self.field_version = field_version


def _native_capture(name):
    import os
    import sys

    sys.path.insert(0, os.path.dirname(__file__))
    from replay import load_capture

    return bytes(load_capture(name))


class TestTheNativeForm(unittest.TestCase):
    # A native session to 10g or 11g (#2805) enqueues and dequeues as OCI 11.2
    # does: thin's messages at OCI's widths. Each difference from OCI's own
    # bytes below is one a live 10g took, OCI's replayed with it.

    def _props(self):
        props = MessageProperties(payload=b'hello AQ')
        (props.priority, props.expiration, props.correlation) = (7, 3600, 'CORR1')
        return props

    def test_the_enqueue_is_oci_11_2s(self):
        from seerdb.common.oci import OCI_INDICATOR
        from seerdb.common.tns_consts import FIELD_VERSION_10_2

        theirs = _native_capture('oci11_aq_enqueue_10g.hexdump')
        q = Queue(_NativeConn(FIELD_VERSION_10_2), 'PYO_AQ_OCI')
        ours = encode_aq_enq(
            theirs[2], FIELD_VERSION_10_2, q, self._props(), False, 'oci'
        )
        want = bytearray(theirs)
        # OCI's lengths of the queue name and the correlation are three bytes a
        # character; seerdb's are the values' own.
        self.assertEqual((want[11], want[27]), (30, 15))
        (want[11], want[27]) = (10, 5)
        # The byte ahead of the keyword pairs: OCI's 0x16, seerdb's thin 0x0E.
        self.assertEqual(want[61], 0x16)
        want[61] = 0x0E
        # OCI's user properties, a ub4 1 and a 36-byte item with 28 bytes after
        # it; seerdb's none, then the CSN, the DSN and the flags.
        at = want.index(bytes.fromhex('24000000240022020800'))
        self.assertEqual(want[at - 4 : at], b'\x01\x00\x00\x00')
        want[at - 4 : at + 41 + 28] = bytes(16)
        # OCI sets the pointer after the enqueue flags; seerdb leaves it unset.
        slot = bytes.fromhex('1000000000000000') + OCI_INDICATOR
        self.assertEqual(want.count(slot), 1)
        want[want.index(slot) + 8 : want.index(slot) + 16] = bytes(8)
        self.assertEqual(ours, bytes(want))

    def test_10g_and_11g_take_the_same_enqueue(self):
        from seerdb.common.tns_consts import FIELD_VERSION_10_2

        q = Queue(_NativeConn(FIELD_VERSION_10_2), 'Q')
        self.assertEqual(
            encode_aq_enq(1, FIELD_VERSION_10_2, q, self._props(), False, 'oci'),
            encode_aq_enq(1, FIELD_VERSION_11_2, q, self._props(), False, 'oci'),
        )

    def _dequeue(self, capture, field_version, wide):
        from seerdb.common.oci import OCI_INDICATOR

        theirs = _native_capture(capture)
        q = Queue(_NativeConn(field_version), 'PYO_AQ_OCI')
        (q.deqoptions.wait, q.deqoptions.correlation) = (5, 'CORR1')
        ours = encode_aq_deq(theirs[2], field_version, q, 'oci')
        want = bytearray(theirs)
        n = 8 if wide else 4  # 11.2's lengths here are ub8
        consumer = 3 + 8 + n + 4 * 8
        correlation = consumer + 8 + 4 * 5 + (4 if wide else 0) + 8 + n + 8
        # The lengths three bytes a character again: the queue name's, and the
        # correlation's, whose pointer is just ahead of it.
        self.assertEqual(want[11], 30)
        want[11] = 10
        self.assertEqual(want[correlation - 8 : correlation], OCI_INDICATOR)
        self.assertEqual(want[correlation], 15)
        want[correlation] = 5
        # OCI sets the consumer's pointer, with a length of 0; seerdb, with no
        # consumer, leaves it unset.
        self.assertNotEqual(want[consumer : consumer + 8], bytes(8))
        want[consumer : consumer + 8] = bytes(8)
        self.assertEqual(ours, bytes(want))

    def test_the_dequeue_is_oci_11_2s_at_10_2s_widths(self):
        from seerdb.common.tns_consts import FIELD_VERSION_10_2

        self._dequeue('oci11_aq_dequeue_10g.hexdump', FIELD_VERSION_10_2, False)

    def test_the_dequeue_is_oci_11_2s_at_11_2s_widths(self):
        self._dequeue('oci11_aq_dequeue_11g.hexdump', FIELD_VERSION_11_2, True)

    def test_a_dequeue_reply_reads_back(self):
        q = Queue(_NativeConn(FIELD_VERSION_11_2), 'PYO_AQ_OCI')
        reply = _native_capture('oci11_aq_dequeue_reply_11g.hexdump')
        got = _decode_aq_deq(reply, q)
        self.assertEqual(
            (got.priority, got.delay, got.expiration, got.correlation, got.payload),
            (7, 0, 3600, 'CORR1', b'hello AQ'),
        )
        self.assertEqual(len(got.msgid), 16)

    def test_an_expiration_of_never_reads_back_as_minus_one(self):
        # OCI writes it as its ub4 two's complement, `ff ff ff ff`.
        from seerdb.common.tns_consts import FIELD_VERSION_10_2

        q = Queue(_NativeConn(FIELD_VERSION_10_2), 'PYO_AQ_OCI')
        reply = _native_capture('oci11_aq_dequeue_reply_10g.hexdump')
        got = _decode_aq_deq(reply, q)
        self.assertEqual((got.expiration, got.payload), (-1, b'hello AQ'))
        out = encode_aq_enq(1, FIELD_VERSION_10_2, q, MessageProperties(payload=b'x'))
        native = encode_aq_enq(
            1, FIELD_VERSION_10_2, q, MessageProperties(payload=b'x'), False, 'oci'
        )
        self.assertNotIn(b'\xff\xff\xff\xff', out)
        self.assertEqual(native[23:27], b'\xff\xff\xff\xff')

    def _object_type(self):
        from seerdb.common.dbobject import DbObjectType
        from seerdb.common.tns_consts import TNS_TYPE_NUMBER, TNS_TYPE_VARCHAR

        enq = _native_capture('oci11_aq_object_enqueue_11g.hexdump')
        at = enq.index(b'PYO_AQ_OCIO') + len('PYO_AQ_OCIO')
        return (
            DbObjectType(
                'PYO',
                'PYO_AQ_OCI_O',
                enq[at : at + 16],
                1,
                [
                    {'name': 'N', 'data_type': TNS_TYPE_NUMBER},
                    {'name': 'S', 'data_type': TNS_TYPE_VARCHAR},
                ],
            ),
            enq,
            at + 16,
        )

    def test_an_object_payload_is_oci_11_2s(self):
        # The cell a native object bind carries: the constructed toid, no
        # object OID or snapshot, version 0, the image's length, the TOP_LEVEL
        # flags and the image.
        (typ, theirs, payload) = self._object_type()
        q = Queue(_NativeConn(FIELD_VERSION_11_2), 'PYO_AQ_OCIO', payload_type=typ)
        obj = typ.newobject()
        (obj.N, obj.S) = (9, 'nine')
        ours = encode_aq_enq(
            1, FIELD_VERSION_11_2, q, MessageProperties(payload=obj), False, 'oci'
        )
        self.assertTrue(ours.endswith(theirs[payload:]))

    def test_an_object_payload_reads_back(self):
        (typ, _, _) = self._object_type()
        q = Queue(_NativeConn(FIELD_VERSION_11_2), 'PYO_AQ_OCIO', payload_type=typ)
        reply = _native_capture('oci11_aq_object_dequeue_reply_11g.hexdump')
        got = _decode_aq_deq(reply, q)
        self.assertEqual((got.payload.N, got.payload.S), (9, 'nine'))

    def test_an_empty_queue_is_no_message(self):
        # The native form's status carries the error: ORA-25228, no message.
        q = Queue(_NativeConn(FIELD_VERSION_11_2), 'PYO_AQ_SEER')
        reply = _native_capture('native_aq_empty_dequeue_reply_11g.hexdump')
        self.assertIsNone(_decode_aq_deq(reply, q))
        (code, message) = decode_error_reply(reply, 'oci')
        self.assertEqual(code, 25228)
        self.assertTrue(message.startswith('ORA-25228: timeout or end-of-fetch'))


class _Native111Conn(_NativeConn):
    # A native session to 11.1 (#3027).
    def _aq_form(self):
        return 'o111'


class TestThe111Form(unittest.TestCase):
    # A native session to 11.1 (#3027) enqueues and dequeues as OCI 11.2 does to
    # 11.1.0.6: its 10g form at 11.1's widths, each pointer a byte. The enqueue
    # has neither the 12 bytes after the extensions nor the sender's two
    # charset pointers; sent with them, 11.1 closed the connection. Each other
    # difference from OCI's bytes below is one 10g and 11.2 take as well.

    def _queue(self):
        from seerdb.common.tns_consts import FIELD_VERSION_11_1

        return Queue(_Native111Conn(FIELD_VERSION_11_1), 'PYO_AQ_OCI_CAP')

    def test_a_native_session_to_11_1_takes_it(self):
        from seerdb.client._conn_logic import _ConnectionLogic
        from seerdb.common.tns_consts import FIELD_VERSION_11_1

        for field_version, form in ((FIELD_VERSION_11_1, 'o111'), (16, 'oci')):
            with self.subTest(field_version):
                conn = _NativeConn(field_version)
                self.assertEqual(_ConnectionLogic._aq_form(conn), form)

    def test_the_enqueue_is_ocis_to_11_1(self):
        from seerdb.common.tns_consts import FIELD_VERSION_11_1

        theirs = _native_capture('oci111_aq_enqueue.hexdump')
        ours = encode_aq_enq(
            theirs[2],
            FIELD_VERSION_11_1,
            self._queue(),
            MessageProperties(payload=b'hello'),
            False,
            'o111',
        )
        want = bytearray(theirs)
        # The queue name's length three bytes a character, behind its one-byte
        # pointer; seerdb's the name's own.
        self.assertEqual(want[3:5], b'\x01\x2a')
        want[4] = 14
        # The byte ahead of the keyword pairs: OCI's 0x16, seerdb's thin 0x0E.
        self.assertEqual(want[48], 0x16)
        want[48] = 0x0E
        # OCI's user properties, a ub4 1 and a 36-byte item with 28 bytes after
        # it; seerdb's none, then the CSN, the DSN and the flags.
        at = want.index(bytes.fromhex('24000000240022020800'))
        self.assertEqual(want[at - 4 : at], b'\x01\x00\x00\x00')
        want[at - 4 : at + 41 + 28] = bytes(16)
        # OCI sets the pointer after the enqueue flags; seerdb leaves it unset.
        slot = bytes.fromhex('011000000000000000') + b'\x01'
        self.assertEqual(want.count(slot), 1)
        want[want.index(slot) + 9] = 0
        self.assertEqual(ours, bytes(want))

    def test_the_dequeue_is_ocis_to_11_1(self):
        from seerdb.common.tns_consts import FIELD_VERSION_11_1

        theirs = _native_capture('oci111_aq_dequeue.hexdump')
        q = self._queue()
        q.deqoptions.wait = 0  # OCI_DEQ_NO_WAIT
        ours = encode_aq_deq(theirs[2], FIELD_VERSION_11_1, q, 'o111')
        want = bytearray(theirs)
        self.assertEqual(want[3:5], b'\x01\x2a')
        want[4] = 14
        # OCI sets the consumer's pointer, and the correlation's, with lengths
        # of 0; seerdb, with neither, leaves them unset.
        self.assertEqual((want[12], want[38]), (1, 1))
        (want[12], want[38]) = (0, 0)
        self.assertEqual(ours, bytes(want))

    def test_a_dequeue_reply_reads_back(self):
        reply = _native_capture('oci111_aq_dequeue_reply.hexdump')
        got = _decode_aq_deq(reply, self._queue())
        self.assertEqual((got.priority, got.expiration, got.payload), (0, -1, b'hello'))
        self.assertEqual(len(got.msgid), 16)


class _Oci92Conn(_FakeConn):
    # A native 9.2 session (oall8=True) or an 8i one, speaking OCI 9.2's form.
    field_version = 2

    def __init__(self, form):
        self.form = form

    def _server_below_10_2(self):
        return True

    def _aq_form(self):
        return self.form


class TestOci92sForm(unittest.TestCase):
    # A native session to 9.2 and an 8i one (#2805) enqueue and dequeue as OCI
    # 9.2 does: 9.2's fields (the thin OALL8 session's) at the 9i codec's
    # widths, and at the 8i codec's with none after the enqueue's flags and no
    # condition or extensions on the dequeue. OCI 9.2 writes a set pointer as an
    # address, where seerdb writes the indicator, and a string's length as its
    # own.

    @staticmethod
    def _pointers(want: bytearray, ours: bytes) -> bytearray:
        # OCI's addresses where seerdb writes the indicator, each one set.
        from seerdb.common.oci import OCI_INDICATOR

        at = 0
        while at + 8 <= len(ours):
            if ours[at : at + 8] == OCI_INDICATOR:
                assert want[at : at + 8] != bytes(8), at
                want[at : at + 8] = OCI_INDICATOR
                at += 8
            else:
                at += 1
        return want

    def _enqueue(self, form, capture):
        theirs = _native_capture(capture)
        q = Queue(_Oci92Conn(form), 'PYO_AQ_OCI')
        props = MessageProperties(payload=b'hello AQ')
        (props.priority, props.expiration, props.correlation) = (7, 3600, 'CORR1')
        ours = encode_aq_enq(theirs[2], 2, q, props, True, form)
        want = bytearray(theirs)
        # The byte ahead of the keyword pairs: OCI's 0x16, seerdb's thin 0x0E.
        at = want.index(b'\x04\x00\x00\x00\x16') + 4
        want[at] = 0x0E
        return (ours, want)

    def test_the_enqueue_is_oci_9_2s_to_9_2(self):
        (ours, want) = self._enqueue('o9i', 'oci92_aq_enqueue_9i.hexdump')
        self.assertEqual(ours, bytes(self._pointers(want, ours)))

    def test_the_enqueue_is_oci_9_2s_to_8_1_7(self):
        # 8i's pointers are a byte, as seerdb's.
        (ours, want) = self._enqueue('o8i', 'oci92_aq_enqueue_8i.hexdump')
        self.assertEqual(ours, bytes(want))

    def _dequeue(self, form, capture):
        theirs = _native_capture(capture)
        q = Queue(_Oci92Conn(form), 'PYO_AQ_OCI')
        (q.deqoptions.wait, q.deqoptions.correlation) = (5, 'CORR1')
        return (encode_aq_deq(theirs[2], 2, q, form), bytearray(theirs))

    def test_the_dequeue_is_oci_9_2s_to_9_2(self):
        # The wide form, as OCI 11.2's to 11g. OCI 9.2 leaves the properties'
        # and the recipients' pointers unset and sets the consumer's with a
        # length of 0, where seerdb sets the first two and not the third.
        from seerdb.common.oci import OCI_INDICATOR

        (ours, want) = self._dequeue('o9i', 'oci92_aq_dequeue_9i.hexdump')
        (props, recipients, consumer) = (19, 35, 51)
        self.assertEqual(want[props : props + 8], bytes(8))
        self.assertEqual(want[recipients : recipients + 8], bytes(8))
        want[props : props + 8] = OCI_INDICATOR
        want[recipients : recipients + 8] = OCI_INDICATOR
        want[consumer : consumer + 8] = bytes(8)
        self.assertEqual(ours, bytes(self._pointers(want, ours)))

    def test_the_dequeue_is_oci_9_2s_to_8_1_7(self):
        (ours, want) = self._dequeue('o8i', 'oci92_aq_dequeue_8i.hexdump')
        (props, recipients, consumer) = (8, 10, 12)
        self.assertEqual((want[props], want[recipients], want[consumer]), (0, 0, 1))
        (want[props], want[recipients], want[consumer]) = (1, 1, 0)
        self.assertEqual(ours, bytes(want))

    def test_8_1_7_takes_no_condition(self):
        from seerdb.common.exceptions import NotSupportedError

        q = Queue(_Oci92Conn('o8i'), 'Q')
        q.deqoptions.condition = 'tab.priority = 5'
        with self.assertRaises(NotSupportedError):
            encode_aq_deq(1, 2, q, 'o8i')
        self.assertIn(b'tab.priority = 5', encode_aq_deq(1, 2, q, 'o9i'))

    def test_a_dequeue_reply_reads_back(self):
        for form in ('o9i', 'o8i'):
            with self.subTest(form=form):
                q = Queue(_Oci92Conn(form), 'PYO_AQ_OCI')
                reply = _native_capture(f'oci92_aq_dequeue_reply_{form[1]}i.hexdump')
                got = _decode_aq_deq(reply, q)
                self.assertEqual(
                    (got.priority, got.expiration, got.correlation, got.payload),
                    (7, 3600, 'CORR1', b'hello AQ'),
                )

    def test_an_empty_queue_is_no_message(self):
        for form, capture in (
            ('o9i', 'native92_aq_empty_dequeue_reply_9i.hexdump'),
            ('o8i', 'oci92_aq_empty_dequeue_reply_8i.hexdump'),
        ):
            with self.subTest(form=form):
                q = Queue(_Oci92Conn(form), 'PYO_AQ_OCI')
                reply = _native_capture(capture)
                self.assertIsNone(_decode_aq_deq(reply, q))
                (code, message) = decode_error_reply(reply, form)
                self.assertEqual(code, 25228)
                self.assertTrue(
                    message.startswith('ORA-25228: timeout or end-of-fetch')
                )


class TestTheQueueNameBefore12c(unittest.TestCase):
    # 11g reads the queue name in the data section as it stands; a length
    # byte in front made it read the payload a byte off, ORA-00600 [kpoaqeq:
    # payload] (#2697). Measured against JDBC thin 11.2 on 11g XE.
    def _before_the_name(self, out: bytes) -> int:
        at = out.index(b'PYO_AQ_RAW' + bytes(15) + b'\x17')
        return out[at - 1]

    def test_11g_writes_the_name_without_a_length(self):
        q = Queue(_FakeConn(), 'PYO_AQ_RAW')
        enq = encode_aq_enq(1, FIELD_VERSION_11_2, q, MessageProperties(payload=b'hi'))
        self.assertEqual(self._before_the_name(enq), 0)
        self.assertEqual(
            self._before_the_name(encode_aq_deq(1, FIELD_VERSION_11_2, q)), 0
        )

    def test_12c_keeps_the_length(self):
        q = Queue(_FakeConn(), 'PYO_AQ_RAW')
        enq = encode_aq_enq(1, FIELD_VERSION_12_1, q, MessageProperties(payload=b'hi'))
        self.assertEqual(self._before_the_name(enq), 10)
        self.assertEqual(
            self._before_the_name(encode_aq_deq(1, FIELD_VERSION_12_1, q)), 10
        )


class TestTheDequeueStringsBefore12c(unittest.TestCase):
    # 11g takes each string of the dequeue's data section without a length
    # byte: consumer, correlation and condition, as JDBC thin 11.2 writes them
    # (#2700).
    def _dequeue(self, version: int) -> bytes:
        q = Queue(_FakeConn(), 'PYO_AQ_RAW')
        q.deqoptions.consumer_name = 'SUB1'
        q.deqoptions.correlation = 'corr-1'
        q.deqoptions.condition = 'tab.priority = 5'
        return encode_aq_deq(1, version, q)

    def test_11g_writes_them_as_they_stand(self):
        out = self._dequeue(FIELD_VERSION_11_2)
        self.assertIn(
            b'PYO_AQ_RAWSUB1corr-1' + bytes(15) + b'\x17tab.priority = 5', out
        )

    def test_12c_keeps_their_lengths(self):
        out = self._dequeue(FIELD_VERSION_12_1)
        self.assertIn(b'\x04SUB1\x06corr-1', out)
        self.assertTrue(out.endswith(b'\x10tab.priority = 5'))


class TestTheRequestsReadBack(unittest.TestCase):
    # Each request read back through its schema's decoder (#2773): the fields
    # the queue, the options and the properties gave, at the field versions
    # where the layout changes (11g's bare strings, 20.1's JSON flag, 21.1's
    # shard id).
    VERSIONS = (FIELD_VERSION_11_2, FIELD_VERSION_12_1, FIELD_VERSION_21_1)

    @staticmethod
    def _body(out: bytes, version: int) -> bytes:
        # Past the function header: its token number from 23ai.
        return out[4:] if version >= FIELD_VERSION_23_1_EXT_1 else out[3:]

    @staticmethod
    def _given(version: int) -> dict:
        return {
            'has_shard': version >= FIELD_VERSION_21_1,
            'has_json_flag': version >= FIELD_VERSION_20_1,
            'texts_bare': version < FIELD_VERSION_12_1,
            'texts_counted': version >= FIELD_VERSION_12_1,
        }

    def test_a_negative_priority(self):
        # Signed, as the expiration is: a negative priority raised (#2782).
        q = Queue(_FakeConn(), 'PYO_Q')
        out = encode_aq_enq(
            1, FIELD_VERSION_12_1, q, MessageProperties(payload=b'x', priority=-5)
        )
        given = self._given(FIELD_VERSION_12_1)
        (got, _) = _AQ_ENQ_FROM_THIN(self._body(out, FIELD_VERSION_12_1), given)
        self.assertEqual(got['priority'], -5)
        self.assertEqual(out[6:8], b'\x81\x05')  # after the queue name's ptr and length

    def test_an_enqueue(self):
        for version in self.VERSIONS:
            q = Queue(_FakeConn(), 'PYO_Q')
            q.enqoptions.delivery_mode = TNS_AQ_MSG_BUFFERED
            props = MessageProperties(
                payload=b'hello', correlation='corr', priority=3, recipients=['A']
            )
            out = encode_aq_enq(1, version, q, props)
            (got, rest) = _AQ_ENQ_FROM_THIN(
                self._body(out, version), self._given(version)
            )
            with self.subTest(version=version):
                self.assertEqual(rest, b'hello')
                self.assertEqual(got['queue_name'], b'PYO_Q')
                self.assertEqual((got['priority'], got['expiration']), (3, -1))
                self.assertEqual(got['correlation'], b'corr')
                self.assertEqual(got['recipients_length'], 3)
                self.assertEqual(got['raw_payload_length'], 5)
                self.assertEqual(got['enq_flags'], TNS_KPD_AQ_BUFMSG)
                self.assertEqual(got['payload_toid'], q.payload_toid)
                self.assertEqual(
                    [e['keyword'] for e in got['extensions']], [0x40, 0x41, 0x42, 0x45]
                )

    def test_a_dequeue(self):
        for version in self.VERSIONS:
            q = Queue(_FakeConn(), 'PYO_Q')
            o = q.deqoptions
            (o.consumer_name, o.condition, o.msgid) = (
                'SUB1',
                'tab.priority = 5',
                b'\x07',
            )
            out = encode_aq_deq(1, version, q)
            (got, rest) = _AQ_DEQ_FROM_THIN(
                self._body(out, version), self._given(version)
            )
            with self.subTest(version=version):
                self.assertEqual(rest, b'')
                self.assertEqual(got['consumer'], b'SUB1')
                self.assertEqual(got['condition'], b'tab.priority = 5')
                self.assertEqual(got['msgid'], b'\x07' + bytes(15))
                self.assertFalse(got['correlation_present'])
                self.assertEqual(
                    got.get('shard'), -1 if version >= FIELD_VERSION_21_1 else None
                )

    def test_an_array_dequeue(self):
        for version in self.VERSIONS:
            q = Queue(_FakeConn(), 'PYO_Q')
            q.deqoptions.condition = 'c'
            props = [MessageProperties() for _ in range(2)]
            out = encode_aq_array(1, version, q, TNS_AQ_ARRAY_DEQ, props, 2)
            given = {'has_shard': version >= FIELD_VERSION_21_1, 'is_enq': 0}
            (got, rest) = _AQ_ARRAY_CALL_FROM_THIN(self._body(out, version), given)
            with self.subTest(version=version):
                self.assertEqual(rest, b'')
                self.assertEqual(got['input_length'], 2)
                self.assertEqual(
                    [m['condition'] for m in got['messages']], [b'c', b'c']
                )
                self.assertEqual(got['messages'][0]['queue_name'], b'PYO_Q')

    def test_an_array_enqueue(self):
        for version in self.VERSIONS:
            q = Queue(_FakeConn(), 'PYO_Q')
            props = [
                MessageProperties(payload=b'p%d' % i, priority=i) for i in range(2)
            ]
            out = encode_aq_array(1, version, q, TNS_AQ_ARRAY_ENQ, props, 2)
            given = {'has_shard': version >= FIELD_VERSION_21_1, 'is_enq': 1}
            (call, rest) = _AQ_ARRAY_CALL_FROM_THIN(self._body(out, version), given)
            (head, rest) = _AQ_ARRAY_ENQ_HEAD_FROM_THIN(rest)
            rows = []
            for i in range(call['num_iters']):
                (row, rest) = _AQ_ARRAY_ENQ_ITEM_FROM_THIN(
                    rest, {'has_shard': given['has_shard'], 'has_raw_length': 1}
                )
                rows.append((row['priority'], bytes(rest[: row['raw_payload_length']])))
                rest = rest[row['raw_payload_length'] :]
            with self.subTest(version=version):
                self.assertEqual((call['num_iters'], call['messages']), (2, []))
                self.assertEqual(head['queue_name'], b'PYO_Q')
                self.assertEqual(rows, [(0, b'p0'), (1, b'p1')])
                self.assertEqual(rest, bytes([TTI_STA]))


class TestArrayJsonGate(unittest.TestCase):
    # array enqueue/dequeue of JSON is gated (server-side ORA-00600 on these
    # editions); single enqone/deqone JSON works (#150).
    def test_enqmany_gated_for_json(self):
        from seerdb.common.exceptions import NotSupportedError

        q = Queue(_FakeConn(), 'JQ', payload_type=None, is_json=True)
        with self.assertRaises(NotSupportedError):
            q.enqmany([MessageProperties(payload={'a': 1})])
        with self.assertRaises(NotSupportedError):
            q.deqmany(5)


class TestDecode(unittest.TestCase):
    # A live RAW tpc dequeue response: RPA, num_bytes flag, message properties
    # (expiration -1, empty correlation), the date, the four extension keyword
    # pairs, recipients 0, then the RAW payload image and the 16-byte msgid.
    _CTX = bytes(32) + b'g1b1' + bytes(168 - 36)
    _DEQ = bytes.fromhex(
        '08 01 01 00 00 81 01 00 00 00 00 01 01 07 78 7e 06 12 18 06 17 00 '
        '01 04 16 00 00 01 40 00 00 01 41 00 00 01 42 00 00 01 45 00 00 00 '
        '00 00 00 00 00 00 00 01 0c 02 04 01 0c 00 00 00 08 68 65 6c 6c 6f '
        '2d 61 71 54 90 35 f5 ce dc 7a f1 e0 63 c0 00 a8 c0 7e 8f 09 01 02 '
        '02 5a 6f'.replace(' ', '')
    )

    def test_decode_deq(self):
        m = _decode_aq_deq(self._DEQ, _FakeQueue())
        self.assertEqual(m.payload, b'hello-aq')
        self.assertEqual(m.expiration, -1)
        self.assertEqual(m.msgid.hex(), '549035f5cedc7af1e063c000a8c07e8f')

    def _props(self, **extra) -> dict:
        values = {
            'priority': 2,
            'delay': 0,
            'expiration': -1,
            'correlation_length': 4,
            'correlation': b'corr',
            'num_attempts': 1,
            'exceptionq_length': 0,
            'state': 0,
            'has_enq_time': 0,
            'enq_txn_id_length': 0,
            'num_extensions': 1,
            'extensions_byte': 0x16,
            'extensions': [
                {'text_length': 0, 'binary_length': 1, 'binary': b'x', 'keyword': 0x40}
            ],
            'user_properties': 0,
            'csn': 0,
            'dsn': 0,
            'flags': 0,
            'has_shard': 1,
            'shard': 0,
            # 10.2's form: the transaction id and the four fields 9.2 lacks
            # (#2805).
            'has_txn_id': 1,
            'has_props_tail': 1,
        }
        values.update(extra)
        return values

    def _image(self, payload: bytes) -> bytes:
        from seerdb.common.tns import _OBJECT_IMAGE_THIN

        image = bytes(4) + payload
        return _OBJECT_IMAGE_THIN(
            {
                'toid_length': 0,
                'oid_length': 0,
                'snapshot_length': 0,
                'version': 1,
                'image_length': len(image),
                'flags': 0,
                'image': image,
            }
        )

    def test_decode_array_deq(self):
        # Two messages: one with its properties (and an extension) and a
        # payload, one with neither.
        from seerdb.common.tns import (
            _AQ_ARRAY_HEAD_THIN,
            _AQ_ARRAY_TAIL_THIN,
            _RPA_UB4_THIN,
        )
        from seerdb.common.tns_consts import TNS_AQ_ARRAY_DEQ

        def tail(msgid: bytes) -> bytes:
            return _AQ_ARRAY_TAIL_THIN(
                {
                    'msgid_length': len(msgid),
                    'msgid': msgid,
                    'extensions_length': 0,
                    'ack': 0,
                }
            )

        first = self._props(has_props=1, props_byte=0, num_recipients=0, has_payload=1)
        second = {'has_props': 0, 'num_recipients': 0, 'has_payload': 0}
        reply = (
            _RPA_UB4_THIN({'value': 2})
            + _AQ_ARRAY_HEAD_THIN(first)
            + self._image(b'one')
            + tail(bytes(range(16)))
            + _AQ_ARRAY_HEAD_THIN(second)
            + tail(bytes(range(16, 32)))
        )
        (m1, m2) = _decode_aq_array(reply, _FakeQueue(), TNS_AQ_ARRAY_DEQ, [])
        self.assertEqual((m1.priority, m1.expiration, m1.correlation), (2, -1, 'corr'))
        self.assertEqual((m1.payload, m1.msgid), (b'one', bytes(range(16))))
        self.assertEqual(
            (m2.priority, m2.payload, m2.msgid), (0, None, bytes(range(16, 32)))
        )

    def test_decode_array_enq_msgids(self):
        # An array enqueue's ids come back concatenated, one per message sent.
        from seerdb.common.tns import (
            _AQ_ARRAY_HEAD_THIN,
            _AQ_ARRAY_TAIL_THIN,
            _RPA_UB4_THIN,
        )
        from seerdb.common.tns_consts import TNS_AQ_ARRAY_ENQ

        ids = bytes(range(32))
        reply = (
            _RPA_UB4_THIN({'value': 1})
            + _AQ_ARRAY_HEAD_THIN(
                {'has_props': 0, 'num_recipients': 0, 'has_payload': 0}
            )
            + _AQ_ARRAY_TAIL_THIN(
                {
                    'msgid_length': len(ids),
                    'msgid': ids,
                    'extensions_length': 0,
                    'ack': 0,
                }
            )
        )
        sent = [MessageProperties(), MessageProperties()]
        self.assertIs(
            _decode_aq_array(reply, _FakeQueue(), TNS_AQ_ARRAY_ENQ, sent), sent
        )
        self.assertEqual([p.msgid for p in sent], [ids[:16], ids[16:]])

    def test_a_dequeue_with_no_message(self):
        self.assertIsNone(_decode_aq_deq(bytes([TTI_RPA, 0]), _FakeQueue()))

    def test_the_shard_id_is_21cs(self):
        # Behind the flags from 21c on; a 19c reply ends at them.
        from seerdb.common.tns import _AQ_MSG_PROPS_THIN, decode_aq_message_props
        from seerdb.common.tns_consts import (
            FIELD_VERSION_19_1_EXT_1,
            FIELD_VERSION_21_1,
        )

        with_shard = _AQ_MSG_PROPS_THIN(self._props(shard=7)) + b'\x09'
        (props, rest) = decode_aq_message_props(with_shard, FIELD_VERSION_21_1)
        self.assertEqual((props['shard'], rest), (7, b'\x09'))
        without = _AQ_MSG_PROPS_THIN(self._props(has_shard=0)) + b'\x09'
        (props, rest) = decode_aq_message_props(without, FIELD_VERSION_19_1_EXT_1)
        self.assertEqual(('shard' in props, rest), (False, b'\x09'))

    def test_decode_enq_msgid(self):
        # RPA + 16-byte msgid
        pkt = bytes([TTI_RPA]) + bytes(range(16)) + b'\x00'
        self.assertEqual(_decode_aq_enq(pkt), bytes(range(16)))

    def test_error_extraction(self):
        # The code and the whole message, prefix included, as every other error
        # carries them (#2474), from 23ai's reply to an enqueue on a queue that
        # doesn't exist, captured at field version 24 (the server's is 27).
        oer = bytes.fromhex(
            '04010102224e00025dca000000000300000000000000000000000007000000000000'
            '025dca00010300364f52412d32343031303a2051554555452050594f2e50594f5f4e'
            '4f5f535543485f515545554520646f6573206e6f742065786973740a1d'
        )
        tokens = (_DECODE_FIELD_VERSION.set(24), _DECODE_SERVER_FIELD_VERSION.set(27))
        try:
            self.assertEqual(
                decode_error_reply(oer),
                (24010, 'ORA-24010: QUEUE PYO.PYO_NO_SUCH_QUEUE does not exist'),
            )
        finally:
            _DECODE_FIELD_VERSION.reset(tokens[0])
            _DECODE_SERVER_FIELD_VERSION.reset(tokens[1])


if __name__ == '__main__':
    unittest.main()
