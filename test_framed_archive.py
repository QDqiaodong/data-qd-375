"""Tests for the length-framed CBOR archive (cbor_stream.FramedArchive).

These tests exercise the behavioural contract from the task description:
streaming frame delivery, strict body validation, archive admission rules,
durable reopen, bounded memory for 8 MiB payloads and the three end-to-end
scenarios called out in the spec.
"""

import os
import random
import tempfile
import tracemalloc
import unittest
from pathlib import Path

from cbor_stream import (
    DecodeError,
    FramedArchive,
    MAX_FRAME_BODY,
    MAX_PAYLOAD_BYTES,
    MAX_RECORDS_PER_STATION,
    MAX_STATION_PAYLOAD,
)


# ---------------------------------------------------------------------------
# Hand-authored CBOR encoders (definite lengths only where the profile says so)
# ---------------------------------------------------------------------------

def cbor_uint(n):
    if n < 24:
        return bytes([n])
    if n <= 0xFF:
        return b'\x18' + bytes([n])
    if n <= 0xFFFF:
        return b'\x19' + n.to_bytes(2, 'big')
    if n <= 0xFFFFFFFF:
        return b'\x1a' + n.to_bytes(4, 'big')
    return b'\x1b' + n.to_bytes(8, 'big')


def cbor_text(value):
    raw = value.encode('ascii') if isinstance(value, str) else bytes(value)
    n = len(raw)
    if n < 24:
        head = bytes([0x60 + n])
    elif n <= 0xFF:
        head = b'\x78' + bytes([n])
    elif n <= 0xFFFF:
        head = b'\x79' + n.to_bytes(2, 'big')
    else:
        head = b'\x7a' + n.to_bytes(4, 'big')
    return head + raw


def cbor_bstr(data):
    n = len(data)
    if n < 24:
        head = bytes([0x40 + n])
    elif n <= 0xFF:
        head = b'\x58' + bytes([n])
    elif n <= 0xFFFF:
        head = b'\x59' + n.to_bytes(2, 'big')
    elif n <= 0xFFFFFFFF:
        head = b'\x5a' + n.to_bytes(4, 'big')
    else:
        head = b'\x5b' + n.to_bytes(8, 'big')
    return head + data


def cbor_indef_bstr(chunks):
    return b'\x5f' + b''.join(cbor_bstr(chunk) for chunk in chunks) + b'\xff'


def cbor_map(pairs):
    n = len(pairs)
    if n < 24:
        head = bytes([0xa0 + n])
    elif n <= 0xFF:
        head = b'\xb8' + bytes([n])
    else:
        head = b'\xb9' + n.to_bytes(2, 'big')
    return head + b''.join(key + value for key, value in pairs)


def framed(body):
    return len(body).to_bytes(4, 'big') + body


def observation(station, seq, payload, *, order=('station', 'seq', 'payload'),
                payload_encoding='definite'):
    if payload_encoding == 'definite':
        payload_value = cbor_bstr(payload)
    else:
        size = max(1, len(payload) // 7)
        chunks = [payload[i:i + size] for i in range(0, len(payload), size)]
        payload_value = cbor_indef_bstr(chunks)
    values = {
        'station': cbor_text(station),
        'seq': cbor_uint(seq),
        'payload': payload_value,
    }
    pairs = [(cbor_text(name), values[name]) for name in order]
    return framed(cbor_map(pairs))


# ---------------------------------------------------------------------------
# Streams and sinks
# ---------------------------------------------------------------------------

class ShortReadStream:
    """Non-seekable blocking-style stream returning at most ``chunk`` bytes."""

    def __init__(self, data, chunk=1, seed=None):
        self._data = bytes(data)
        self._pos = 0
        self._chunk = chunk
        self._rng = random.Random(seed) if seed is not None else None
        self.read_calls = 0

    def read(self, size=-1):
        if self._pos >= len(self._data):
            return b''
        if size is None or size < 0:
            size = len(self._data) - self._pos
        if self._rng is not None:
            limit = self._rng.randint(1, max(1, self._chunk))
        else:
            limit = self._chunk
        n = max(1, min(size, limit, len(self._data) - self._pos))
        part = self._data[self._pos:self._pos + n]
        self._pos += len(part)
        self.read_calls += 1
        return part

    def seek(self, *args):
        raise OSError('stream is not seekable')

    def tell(self):
        raise OSError('stream is not seekable')


class RecordingSink:
    def __init__(self):
        self.parts = []
        self.written = 0

    def write(self, data):
        self.parts.append(bytes(data))
        self.written += len(data)
        return len(data)

    def value(self):
        return b''.join(self.parts)


class CountingSink:
    def __init__(self):
        self.bytes_written = 0
        self.write_calls = 0

    def write(self, data):
        self.bytes_written += len(data)
        self.write_calls += 1
        return len(data)


class FramedArchiveTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / 'archive'
        self.stations = ['ST-1', 'NODE_2', 'aB3']
        self.archive = FramedArchive(self.root, self.stations)

    def tearDown(self):
        self._tmp.cleanup()

    def reopen(self, stations=None):
        return FramedArchive(self.root, self.stations if stations is None else stations)

    def ingest_bytes(self, data, chunk=16, seed=None, archive=None):
        stream = ShortReadStream(data, chunk=chunk, seed=seed)
        return list((archive or self.archive).ingest(stream))

    # -- basic delivery ----------------------------------------------------

    def test_empty_input_delivers_nothing(self):
        self.assertEqual(self.ingest_bytes(b''), [])

    def test_accept_all_key_orders_and_short_reads(self):
        payload = bytes(range(256)) * 4
        for order in (('station', 'seq', 'payload'),
                      ('payload', 'station', 'seq'),
                      ('seq', 'payload', 'station')):
            with self.subTest(order=order):
                root = Path(self._tmp.name) / ('arc_' + '_'.join(order))
                arc = FramedArchive(root, ['ST-1'])
                frame = observation('ST-1', 1000 + len(order), payload, order=order)
                results = self.ingest_bytes(frame, chunk=3, seed=1, archive=arc)
                self.assertEqual(results, [(1, 'accepted')])
                sink = RecordingSink()
                self.assertTrue(arc.copy_payload('ST-1', 1000 + len(order), sink))
                self.assertEqual(sink.value(), payload)

    def test_frame_numbers_are_1_based_and_in_order(self):
        data = b''.join([
            observation('ST-1', 1, b'a'),
            observation('ST-1', 2, b'bb'),
            observation('ST-1', 3, b'ccc'),
        ])
        results = self.ingest_bytes(data, chunk=7)
        self.assertEqual([n for n, _ in results], [1, 2, 3])
        self.assertEqual([s for _, s in results], ['accepted'] * 3)

    def test_copy_missing_returns_false_and_writes_nothing(self):
        sink = RecordingSink()
        self.assertFalse(self.archive.copy_payload('ST-1', 999, sink))
        self.assertEqual(sink.written, 0)
        self.assertEqual(sink.parts, [])
        self.assertFalse(self.archive.copy_payload('GHOST', 1, sink))
        self.assertEqual(sink.written, 0)

    def test_payload_streamed_byte_for_byte_in_chunks(self):
        payload = os.urandom(200000)
        self.assertEqual(self.ingest_bytes(
            observation('ST-1', 5, payload, payload_encoding='indefinite'),
            chunk=1, seed=2), [(1, 'accepted')])

        class ByteComparingSink:
            def __init__(self, expected):
                self.expected = expected
                self.pos = 0
            def write(self, data):
                if data != self.expected[self.pos:self.pos + len(data)]:
                    raise AssertionError('payload mismatch at offset %d' % self.pos)
                self.pos += len(data)
                return len(data)

        sink = ByteComparingSink(payload)
        self.assertTrue(self.archive.copy_payload('ST-1', 5, sink))
        self.assertEqual(sink.pos, len(payload))

    # -- admission statuses ------------------------------------------------

    def test_unknown_station(self):
        data = observation('OUTSIDE', 1, b'x')
        self.assertEqual(self.ingest_bytes(data), [(1, 'unknown_station')])
        sink = RecordingSink()
        self.assertFalse(self.archive.copy_payload('OUTSIDE', 1, sink))

    def test_duplicate_same_bytes_different_chunking(self):
        payload = b'observation-payload-' * 1000
        first = observation('ST-1', 42, payload, payload_encoding='definite')
        second = observation('ST-1', 42, payload, payload_encoding='indefinite')
        results = self.ingest_bytes(first + second, chunk=5, seed=3)
        self.assertEqual(results, [(1, 'accepted'), (2, 'duplicate')])
        sink = RecordingSink()
        self.assertTrue(self.archive.copy_payload('ST-1', 42, sink))
        self.assertEqual(sink.value(), payload)

    def test_conflict_same_length_changed_last_byte(self):
        payload = b'z' * 1000
        changed = payload[:-1] + b'y'
        data = observation('ST-1', 7, payload) + observation('ST-1', 7, changed)
        results = self.ingest_bytes(data)
        self.assertEqual(results, [(1, 'accepted'), (2, 'conflict')])
        sink = RecordingSink()
        self.assertTrue(self.archive.copy_payload('ST-1', 7, sink))
        self.assertEqual(sink.value(), payload)  # first winner kept

    def test_conflict_different_length(self):
        data = observation('ST-1', 8, b'short') + observation('ST-1', 8, b'much longer payload')
        results = self.ingest_bytes(data)
        self.assertEqual(results, [(1, 'accepted'), (2, 'conflict')])

    def test_full_by_record_count_then_duplicate_conflict_new_identity(self):
        # Fill ST-1 to the 128-record limit.  Seq 1 owns a known 4-byte payload.
        def record_payload(seq):
            return bytes([seq & 0xFF]) * 4

        frames = b''.join(observation('ST-1', i, record_payload(i))
                           for i in range(1, MAX_RECORDS_PER_STATION + 1))
        results = self.ingest_bytes(frames, chunk=64)
        self.assertEqual(results[-1], (128, 'accepted'))
        self.assertEqual(len(results), 128)

        existing = record_payload(1)
        # Existing identity (seq 1) re-sent with different legal chunking.
        dup = observation('ST-1', 1, existing, payload_encoding='indefinite')
        self.assertEqual(self.ingest_bytes(dup), [(1, 'duplicate')])
        # Same identity, last byte changed.
        changed = existing[:-1] + bytes([existing[-1] ^ 0xFF])
        conf = observation('ST-1', 1, changed)
        self.assertEqual(self.ingest_bytes(conf), [(1, 'conflict')])
        # New identity exceeds the record-count limit.
        new_id = observation('ST-1', 129, b'new')
        self.assertEqual(self.ingest_bytes(new_id), [(1, 'full')])

        sink = RecordingSink()
        self.assertTrue(self.archive.copy_payload('ST-1', 1, sink))
        self.assertEqual(sink.value(), existing)
        self.assertFalse(self.archive.copy_payload('ST-1', 129, RecordingSink()))

    def test_full_by_byte_budget_allows_exact_8m(self):
        big = b'Q' * MAX_PAYLOAD_BYTES
        results = self.ingest_bytes(observation('NODE_2', 1, big), chunk=4096)
        self.assertEqual(results, [(1, 'accepted')])
        # Station byte budget is now exhausted; a tiny new identity is full.
        self.assertEqual(self.ingest_bytes(observation('NODE_2', 2, b'x')),
                         [(1, 'full')])
        # Duplicate/conflict still judged for the existing 8 MiB identity.
        self.assertEqual(
            self.ingest_bytes(observation('NODE_2', 1, big,
                                           payload_encoding='indefinite')),
            [(1, 'duplicate')])
        changed = big[:-1] + b'R'
        self.assertEqual(self.ingest_bytes(observation('NODE_2', 1, changed)),
                         [(1, 'conflict')])

    def test_capacity_is_per_station(self):
        frames = b''.join(observation('ST-1', i, b'x')
                          for i in range(MAX_RECORDS_PER_STATION))
        self.assertEqual(self.ingest_bytes(frames)[-1], (128, 'accepted'))
        # Other registered stations still have full capacity.
        self.assertEqual(self.ingest_bytes(observation('NODE_2', 1, b'y')),
                         [(1, 'accepted')])
        self.assertEqual(self.ingest_bytes(observation('aB3', 1, b'z')),
                         [(1, 'accepted')])

    # -- invalid complete frames -------------------------------------------

    def bad_body_cases(self):
        good = observation('ST-1', 900, b'after-bad')
        cases = []

        def add(name, body):
            cases.append((name, framed(body)))

        add('top-level array', b'\x82\x01\x02')
        add('single-entry map', cbor_map([(cbor_text('x'), cbor_uint(1))]))
        add('indefinite map lead', b'\xbf')
        add('map count two', cbor_map([
            (cbor_text('station'), cbor_text('ST-1')),
            (cbor_text('seq'), cbor_uint(1)),
        ]))
        add('map count four', cbor_map([
            (cbor_text('station'), cbor_text('ST-1')),
            (cbor_text('seq'), cbor_uint(1)),
            (cbor_text('payload'), cbor_bstr(b'p')),
            (cbor_text('extra'), cbor_uint(0)),
        ]))
        add('unknown key', cbor_map([
            (cbor_text('station'), cbor_text('ST-1')),
            (cbor_text('seq'), cbor_uint(1)),
            (cbor_text('nope'), cbor_bstr(b'p')),
        ]))
        add('duplicate station key',
            bytes([0xa3]) + cbor_text('station') + cbor_text('ST-1')
            + cbor_text('station') + cbor_text('ST-2')
            + cbor_text('seq') + cbor_uint(1))
        add('station with dot', cbor_map([
            (cbor_text('station'), cbor_text('bad.id')),
            (cbor_text('seq'), cbor_uint(1)),
            (cbor_text('payload'), cbor_bstr(b'p')),
        ]))
        add('station too long', cbor_map([
            (cbor_text('station'), cbor_text('A' * 33)),
            (cbor_text('seq'), cbor_uint(1)),
            (cbor_text('payload'), cbor_bstr(b'p')),
        ]))
        add('station empty', cbor_map([
            (cbor_text('station'), cbor_text('')),
            (cbor_text('seq'), cbor_uint(1)),
            (cbor_text('payload'), cbor_bstr(b'p')),
        ]))
        add('station non-text', cbor_map([
            (cbor_text('station'), cbor_uint(7)),
            (cbor_text('seq'), cbor_uint(1)),
            (cbor_text('payload'), cbor_bstr(b'p')),
        ]))
        add('seq negative', cbor_map([
            (cbor_text('station'), cbor_text('ST-1')),
            (cbor_text('seq'), b'\x20'),
            (cbor_text('payload'), cbor_bstr(b'p')),
        ]))
        add('seq text', cbor_map([
            (cbor_text('station'), cbor_text('ST-1')),
            (cbor_text('seq'), cbor_text('1')),
            (cbor_text('payload'), cbor_bstr(b'p')),
        ]))
        add('payload is text', cbor_map([
            (cbor_text('station'), cbor_text('ST-1')),
            (cbor_text('seq'), cbor_uint(1)),
            (cbor_text('payload'), cbor_text('not-bytes')),
        ]))
        add('declared payload over 8m',
            cbor_map([
                (cbor_text('station'), cbor_text('ST-1')),
                (cbor_text('seq'), cbor_uint(1)),
                (cbor_text('payload'),
                 b'\x5b' + (MAX_PAYLOAD_BYTES + 1).to_bytes(8, 'big')),
            ]))
        add('1025 chunks', cbor_map([
            (cbor_text('station'), cbor_text('ST-1')),
            (cbor_text('seq'), cbor_uint(1)),
            (cbor_text('payload'), cbor_indef_bstr([b'x'] * 1025)),
        ]))
        add('indefinite payload without break',
            cbor_map([
                (cbor_text('station'), cbor_text('ST-1')),
                (cbor_text('seq'), cbor_uint(1)),
                (cbor_text('payload'), b'\x5f' + cbor_bstr(b'\x00')),
            ]))
        add('non-chunk inside indefinite payload',
            cbor_map([
                (cbor_text('station'), cbor_text('ST-1')),
                (cbor_text('seq'), cbor_uint(1)),
                (cbor_text('payload'), b'\x5f' + cbor_text('oops') + b'\xff'),
            ]))
        add('trailing bytes after map',
            cbor_map([
                (cbor_text('station'), cbor_text('ST-1')),
                (cbor_text('seq'), cbor_uint(1)),
                (cbor_text('payload'), cbor_bstr(b'p')),
            ]) + b'\x00')
        add('indefinite map as body', b'\xbf' + cbor_text('a') + cbor_uint(1) + b'\xff')
        return cases, good

    def test_each_invalid_complete_frame_is_reported_and_stream_continues(self):
        cases, good = self.bad_body_cases()
        data = b''.join(body for _, body in cases) + good
        results = self.ingest_bytes(data, chunk=11, seed=7)
        expected = [(i + 1, 'invalid') for i in range(len(cases))]
        expected.append((len(cases) + 1, 'accepted'))
        self.assertEqual(results, expected)
        sink = RecordingSink()
        self.assertTrue(self.archive.copy_payload('ST-1', 900, sink))
        self.assertEqual(sink.value(), b'after-bad')
        # No invalid identity leaked into the archive.
        for seq in (1, 900):
            if seq == 900:
                continue
            self.assertFalse(self.archive.copy_payload('ST-1', seq, RecordingSink()))

    def test_invalid_frame_does_not_consume_identity_even_at_tail(self):
        # 8 MiB payload encoded as an indefinite string whose terminator is
        # missing: the defect is only visible after the whole payload flows.
        big = (b'PAYLOAD-TAIL-' * (MAX_PAYLOAD_BYTES // len(b'PAYLOAD-TAIL-') + 1))
        big = big[:MAX_PAYLOAD_BYTES]
        chunks = [big[i:i + 8192] for i in range(0, len(big), 8192)]
        bad_body = cbor_map([
            (cbor_text('station'), cbor_text('BIG')),
            (cbor_text('seq'), cbor_uint(7)),
            (cbor_text('payload'), b'\x5f' + b''.join(cbor_bstr(c) for c in chunks)),
            # no 0xff break and the map is the definite outer map
        ])
        bad = framed(bad_body)
        good_payload = b'new identity content after invalid tail frame' * 100
        good = observation('BIG', 7, good_payload)
        root = Path(self._tmp.name) / 'tail-invalid'
        arc = FramedArchive(root, ['BIG'])
        results = self.ingest_bytes(bad + good, chunk=37, seed=11, archive=arc)
        self.assertEqual(results, [(1, 'invalid'), (2, 'accepted')])
        sink = RecordingSink()
        self.assertTrue(arc.copy_payload('BIG', 7, sink))
        self.assertEqual(sink.value(), good_payload)

    # -- framing errors ----------------------------------------------------

    def test_truncated_header_raises_and_keeps_prior_records(self):
        good = observation('ST-1', 1, b'kept')
        stream = ShortReadStream(good + b'\x00\x00', chunk=1)
        it = self.archive.ingest(stream)
        self.assertEqual(next(it), (1, 'accepted'))
        with self.assertRaisesRegex(DecodeError, 'header'):
            next(it)
        sink = RecordingSink()
        self.assertTrue(self.archive.copy_payload('ST-1', 1, sink))
        self.assertEqual(sink.value(), b'kept')
        reopened = self.reopen()
        sink2 = RecordingSink()
        self.assertTrue(reopened.copy_payload('ST-1', 1, sink2))
        self.assertEqual(sink2.value(), b'kept')

    def test_zero_and_oversized_length_raise_decode_error(self):
        for header, message in ((b'\x00\x00\x00\x00', 'range'),
                                ((MAX_FRAME_BODY + 1).to_bytes(4, 'big'), 'range')):
            arc = FramedArchive(Path(self._tmp.name) / ('arc_' + message + str(len(header))),
                                ['ST-1'])
            with self.assertRaisesRegex(DecodeError, message):
                list(arc.ingest(ShortReadStream(header, chunk=1)))

    def test_body_physically_truncated_raises(self):
        body = cbor_map([
            (cbor_text('station'), cbor_text('ST-1')),
            (cbor_text('seq'), cbor_uint(1)),
            (cbor_text('payload'), cbor_bstr(b'abcdefghij')),
        ])
        full = framed(body)
        truncated = full[:-3]  # frame header still declares the full length
        with self.assertRaisesRegex(DecodeError, 'truncated'):
            list(self.archive.ingest(ShortReadStream(truncated, chunk=1)))
        self.assertFalse(self.archive.copy_payload('ST-1', 1, RecordingSink()))

    def test_truncated_last_frame_records_survive_reopen(self):
        first = observation('ST-1', 1, b'first-record-payload')
        second_body = cbor_map([
            (cbor_text('station'), cbor_text('ST-1')),
            (cbor_text('seq'), cbor_uint(2)),
            (cbor_text('payload'), cbor_bstr(b'second' * 100)),
        ])
        second = framed(second_body)[:-50]
        stream = ShortReadStream(first + second, chunk=1)
        it = self.archive.ingest(stream)
        self.assertEqual(next(it), (1, 'accepted'))
        with self.assertRaises(DecodeError):
            next(it)
        # Reopen with the same roster: the accepted record is still readable.
        reopened = self.reopen()
        sink = RecordingSink()
        self.assertTrue(reopened.copy_payload('ST-1', 1, sink))
        self.assertEqual(sink.value(), b'first-record-payload')
        self.assertFalse(reopened.copy_payload('ST-1', 2, RecordingSink()))
        # Usage/capacity state was restored: a new identity still has room.
        self.assertEqual(self.ingest_bytes(
            observation('ST-1', 3, b'third'), archive=reopened), [(1, 'accepted')])

    # -- reopen / roster ---------------------------------------------------

    def test_reopen_restores_all_records_and_usage(self):
        payloads = {i: bytes([i % 256]) * (100 + i) for i in range(1, 6)}
        data = b''.join(observation('ST-1', i, p) for i, p in payloads.items())
        self.assertEqual([s for _, s in self.ingest_bytes(data)], ['accepted'] * 5)
        reopened = self.reopen()
        for seq, payload in payloads.items():
            sink = RecordingSink()
            self.assertTrue(reopened.copy_payload('ST-1', seq, sink))
            self.assertEqual(sink.value(), payload)
        # Duplicate/conflict decisions survive reopen.
        self.assertEqual(self.ingest_bytes(
            observation('ST-1', 1, payloads[1], payload_encoding='indefinite'),
            archive=reopened), [(1, 'duplicate')])
        self.assertEqual(self.ingest_bytes(
            observation('ST-1', 1, payloads[1][:-1] + b'?'),
            archive=reopened), [(1, 'conflict')])

    def test_roster_mismatch_rejected(self):
        with self.assertRaises(ValueError):
            FramedArchive(self.root, ['ST-1', 'DIFFERENT'])

    def test_too_many_stations_rejected(self):
        with self.assertRaises(ValueError):
            FramedArchive(Path(self._tmp.name) / 'many', ['S%02d' % i for i in range(33)])

    def test_invalid_station_id_rejected_at_construction(self):
        with self.assertRaises(ValueError):
            FramedArchive(Path(self._tmp.name) / 'badstation', ['bad.id'])
        with self.assertRaises(ValueError):
            FramedArchive(Path(self._tmp.name) / 'longstation', ['A' * 33])

    # -- memory bounds -----------------------------------------------------

    def test_8m_receive_and_export_peak_allocations_under_2mib(self):
        payload = bytes((i * 131 + 17) & 0xFF for i in range(MAX_PAYLOAD_BYTES))
        frame = observation('MEM', 1, payload)
        root = Path(self._tmp.name) / 'mem'
        # Archive and source are fully constructed before tracing starts.
        arc = FramedArchive(root, ['MEM'])
        source = ShortReadStream(frame, chunk=4096, seed=5)
        tracemalloc.start()
        try:
            results = list(arc.ingest(source))
            _, peak_ingest = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(results, [(1, 'accepted')])
        self.assertLessEqual(peak_ingest, 2 * 1024 * 1024,
                             'ingest peak %d bytes' % peak_ingest)

        sink = CountingSink()
        tracemalloc.start()
        try:
            ok = arc.copy_payload('MEM', 1, sink)
            _, peak_copy = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertTrue(ok)
        self.assertEqual(sink.bytes_written, MAX_PAYLOAD_BYTES)
        self.assertLessEqual(peak_copy, 2 * 1024 * 1024,
                             'copy peak %d bytes' % peak_copy)

        # Content integrity after the streaming path.
        check = RecordingSink()
        self.assertTrue(arc.copy_payload('MEM', 1, check))
        self.assertEqual(check.value(), payload)

    # -- extra contract checks ---------------------------------------------

    def test_max_indefinite_chunks_and_exact_8m_are_accepted(self):
        chunk = b'C' * 8192
        payload = chunk * 1024  # exactly 8 MiB, exactly 1024 chunks
        self.assertEqual(len(payload), MAX_PAYLOAD_BYTES)
        body = cbor_map([
            (cbor_text('station'), cbor_text('EDGE')),
            (cbor_text('seq'), cbor_uint(1)),
            (cbor_text('payload'), cbor_indef_bstr([chunk] * 1024)),
        ])
        root = Path(self._tmp.name) / 'edge'
        arc = FramedArchive(root, ['EDGE'])
        results = list(arc.ingest(ShortReadStream(framed(body), chunk=4096)))
        self.assertEqual(results, [(1, 'accepted')])
        sink = RecordingSink()
        self.assertTrue(arc.copy_payload('EDGE', 1, sink))
        self.assertEqual(sink.value(), payload)

    def test_delivery_never_reads_next_frame_bytes(self):
        first = observation('ST-1', 1, b'first')
        second = observation('ST-1', 2, b'second')
        stream = ShortReadStream(first + second, chunk=3)
        gen = self.archive.ingest(stream)
        self.assertEqual(next(gen), (1, 'accepted'))
        # Exactly the first frame's header + body has been consumed.
        self.assertEqual(stream._pos, len(first))
        self.assertEqual(next(gen), (2, 'accepted'))
        self.assertEqual(stream._pos, len(first) + len(second))

    def test_archive_remains_usable_after_decode_error(self):
        good = observation('ST-1', 1, b'ok')
        broken = framed(cbor_map([
            (cbor_text('station'), cbor_text('ST-1')),
            (cbor_text('seq'), cbor_uint(2)),
            (cbor_text('payload'), cbor_bstr(b'x' * 100)),
        ]))[:-20]
        with self.assertRaises(DecodeError):
            list(self.archive.ingest(ShortReadStream(good + broken, chunk=1)))
        # A fresh source on the same archive works and the old record remains.
        again = observation('ST-1', 3, b'after-error')
        self.assertEqual(self.ingest_bytes(again), [(1, 'accepted')])
        sink = RecordingSink()
        self.assertTrue(self.archive.copy_payload('ST-1', 1, sink))
        self.assertEqual(sink.value(), b'ok')
        sink3 = RecordingSink()
        self.assertTrue(self.archive.copy_payload('ST-1', 3, sink3))
        self.assertEqual(sink3.value(), b'after-error')

    # -- headline end-to-end scenario from the task statement --------------

    def test_headline_invalid_8m_tail_then_same_identity_accepted(self):
        station, seq = 'BIG', 42
        payload_bad = (b'01234567' * (MAX_PAYLOAD_BYTES // 8))[:MAX_PAYLOAD_BYTES]
        # Complete frame, 8 MiB payload, with the conformance fault placed at
        # the very tail: an indefinite payload that never receives its break.
        chunks = [payload_bad[i:i + 65536]
                  for i in range(0, MAX_PAYLOAD_BYTES, 65536)]
        bad_body = cbor_map([
            (cbor_text('station'), cbor_text(station)),
            (cbor_text('seq'), cbor_uint(seq)),
            (cbor_text('payload'), b'\x5f' + b''.join(cbor_bstr(c) for c in chunks)),
        ])
        bad_frame = framed(bad_body)

        new_payload = b'fresh payload for the same identity' * 5000
        good_frame = observation(station, seq, new_payload,
                                 payload_encoding='indefinite')

        root = Path(self._tmp.name) / 'headline'
        arc = FramedArchive(root, [station])
        stream = ShortReadStream(bad_frame + good_frame, chunk=64, seed=23)

        # Drive the generator one delivery at a time: the invalid frame must be
        # delivered first, and at that moment the identity must not be readable.
        deliveries = arc.ingest(stream)
        first = next(deliveries)
        self.assertEqual(first, (1, 'invalid'))
        self.assertFalse(arc.copy_payload(station, seq, RecordingSink()))

        second = next(deliveries)
        self.assertEqual(second, (2, 'accepted'))

        # The accepted frame's NEW payload is retrievable byte-for-byte.
        sink = RecordingSink()
        self.assertTrue(arc.copy_payload(station, seq, sink))
        self.assertEqual(sink.value(), new_payload)

        # And it survives reopening.
        reopened = FramedArchive(root, [station])
        sink2 = RecordingSink()
        self.assertTrue(reopened.copy_payload(station, seq, sink2))
        self.assertEqual(sink2.value(), new_payload)

    def test_headline_full_station_duplicate_conflict_full(self):
        station = 'FULL'
        root = Path(self._tmp.name) / 'full'
        arc = FramedArchive(root, [station])
        # Fill via the byte budget with one 8 MiB identity (also exercises
        # 8 MiB duplicate/conflict comparisons).
        content = b'F' * MAX_PAYLOAD_BYTES
        self.assertEqual(self.ingest_bytes(
            observation(station, 1, content), chunk=4096, archive=arc),
            [(1, 'accepted')])

        # Same content, another legal chunking.
        self.assertEqual(self.ingest_bytes(
            observation(station, 1, content, payload_encoding='indefinite'),
            chunk=4096, archive=arc), [(1, 'duplicate')])
        # Same identity, last byte changed.
        self.assertEqual(self.ingest_bytes(
            observation(station, 1, content[:-1] + b'G'),
            chunk=4096, archive=arc), [(1, 'conflict')])
        # New identity -> byte budget full.
        self.assertEqual(self.ingest_bytes(
            observation(station, 2, b'x'), archive=arc), [(1, 'full')])


if __name__ == '__main__':
    unittest.main(verbosity=2)
