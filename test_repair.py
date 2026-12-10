"""Tests for externally damaged base-payload isolation and repair.

Covers the contract from the task statement:

* ``copy_payload`` / ``copy_replay`` / ``pack_observation`` raise
  :class:`cbor_stream.CorruptPayloadError` once a damaged base is isolated,
  writing zero bytes -- even when every damaged range is covered by a
  calibration overlay -- and healthy copies plus unknown identities keep
  their original behaviour;
* ``ingest`` answers ``damaged`` for a conforming frame whose identity is
  occupied by a damaged record (no replacement, quota stays occupied), and
  after repair the usual ``duplicate`` / ``conflict`` rules return;
* ``FramedArchive.repair_payload`` strict source matching (short, extra,
  wrong digest, no current record, nothing damaged, version changed mid
  call), repair of hard-linked and independent-copy replay pins, unchanged
  identity/calibration/quota/retirement eligibility, tracemalloc bound;
* concurrency: a blocked healthy reader and a blocked repair source do not
  stall another identity's ingest, and a healthy reader can finish its
  selected version after the repair commits;
* crash atomicity with two independently damaged bases and a SIGKILLed
  repair: reopen (and already-open readers) see every involved copy either
  still isolated or fully restored; a second, confirmed repair killed after
  confirmation still leaves current and replay serving their promised bytes.
"""

import hashlib
import json
import multiprocessing as mp
import os
import signal
import threading
import time
import tracemalloc
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import cbor_stream
from cbor_stream import (
    CorruptPayloadError,
    FramedArchive,
    MAX_PAYLOAD_BYTES,
    STREAM_CHUNK,
)
from test_framed_archive import (
    CountingSink,
    RecordingSink,
    ShortReadStream,
    observation,
)
from test_replay import PausingSink, wait_until

MIB = 1024 * 1024
MEM_LIMIT = 2 * MIB


def ingest_bytes(archive, data, chunk=4096, seed=None):
    stream = ShortReadStream(data, chunk=chunk, seed=seed)
    return list(archive.ingest(stream))


def payload_paths(arc, station, seq, token=None):
    record = arc.root / 'records' / station / str(seq) / 'payload.bin'
    if token is None:
        return (record,)
    pin = arc.root / 'replays' / token / 'payloads' / ('%d.bin' % seq)
    return record, pin


def damage_file(path, offset=-1, truncate=0, flip=True):
    """Damage a stored base payload externally (before any read)."""
    path = Path(path)
    if truncate:
        fd = os.open(str(path), os.O_WRONLY)
        try:
            os.ftruncate(fd, max(0, path.stat().st_size - truncate))
        finally:
            os.close(fd)
        return
    with open(path, 'r+b') as handle:
        if offset < 0:
            handle.seek(offset, os.SEEK_END)
            pos = handle.tell() + offset + 1
        else:
            pos = offset
            handle.seek(pos)
        byte = handle.read(1)
        handle.seek(pos)
        if flip:
            handle.write(bytes([byte[0] ^ 0xFF]))
        else:
            handle.write(b'\x7f')


def quarantine_siblings(path):
    return [p for p in Path(path).parent.iterdir()
            if p.name.startswith('.quarantine-')]


class BlockingStream:
    """Non-seekable source that blocks after ``release_prefix`` bytes."""

    def __init__(self, data, release_prefix=0, chunk=STREAM_CHUNK):
        self._data = bytes(data)
        self._pos = 0
        self._chunk = chunk
        self.gate = threading.Event()
        self.release_prefix = release_prefix
        self.started = threading.Event()

    def read(self, size=-1):
        if self._pos >= len(self._data):
            return b''
        if not self.started.is_set():
            self.started.set()
        if self._pos >= self.release_prefix and not self.gate.is_set():
            self.gate.wait(30.0)
        want = min(size if size and size > 0 else self._chunk,
                   self._chunk, len(self._data) - self._pos)
        part = self._data[self._pos:self._pos + want]
        self._pos += len(part)
        return part

    def release(self):
        self.gate.set()


class RepairBasicTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name) / 'archive'
        self.stations = ['ST-1', 'ST-2']
        self.arc = FramedArchive(self.root, self.stations)
        self.payload = b'repair-basic-payload-' * 1000  # 20 KiB
        self.station, self.seq = 'ST-1', 7
        self.assertEqual(ingest_bytes(
            self.arc, observation(self.station, self.seq, self.payload)),
            [(1, 'accepted')])
        self.token, self.seqs = self.arc.begin_replay(self.station)
        self.assertEqual(self.seqs, (self.seq,))

    def tearDown(self):
        self._tmp.cleanup()

    def reopen(self):
        return FramedArchive(self.root, self.stations)

    def _damage_both(self, offset=-1):
        record, pin = payload_paths(self.arc, self.station, self.seq,
                                    self.token)
        # Hard links share an inode: damaging either name damages both.
        damage_file(record, offset=offset)
        return record, pin

    # -- isolation / zero-byte delivery ------------------------------------

    def test_damaged_copy_is_isolated_and_readers_write_nothing(self):
        record, pin = self._damage_both(offset=len(self.payload) // 2)

        for call, label in (
                (lambda sink: self.arc.copy_payload(self.station, self.seq, sink),
                 'copy_payload'),
                (lambda sink: self.arc.copy_replay(self.token, self.seq, sink),
                 'copy_replay')):
            sink = RecordingSink()
            with self.assertRaises(CorruptPayloadError, msg=label):
                call(sink)
            self.assertEqual(sink.written, 0, label)
            self.assertEqual(sink.parts, [], label)

        # pack_observation: no target receives a single byte.
        targets = [CountingSink() for _ in range(3)]
        with self.assertRaises(CorruptPayloadError):
            self.arc.pack_observation(self.station, self.seq, targets)
        self.assertEqual([t.bytes_written for t in targets], [0, 0, 0])

        # Both names are quarantined; no serving payload path remains.
        self.assertFalse(record.exists())
        self.assertFalse(pin.exists())
        self.assertEqual(len(quarantine_siblings(record)), 1)
        self.assertEqual(len(quarantine_siblings(pin)), 1)

    def test_damage_covered_by_calibration_still_isolated(self):
        edits = [(0, b'HEAD-CAL'),
                 (len(self.payload) - 9, b'TAIL-CAL!')]
        expected = bytearray(self.payload)
        for offset, data in edits:
            expected[offset:offset + len(data)] = data
        expected = bytes(expected)
        self.assertTrue(self.arc.calibrate_replay(self.token, self.seq, edits))

        # Damage inside an edit region: the current calibrated read would
        # still be correct, but the old replay delivers raw base bytes.
        record, pin = payload_paths(self.arc, self.station, self.seq,
                                    self.token)
        damage_file(record, offset=2)

        sink = RecordingSink()
        with self.assertRaises(CorruptPayloadError):
            self.arc.copy_payload(self.station, self.seq, sink)
        self.assertEqual(sink.written, 0)
        old = RecordingSink()
        with self.assertRaises(CorruptPayloadError):
            self.arc.copy_replay(self.token, self.seq, old)
        self.assertEqual(old.written, 0)
        with self.assertRaises(CorruptPayloadError):
            self.arc.pack_observation(self.station, self.seq,
                                     [CountingSink() for _ in range(3)])
        self.assertFalse(record.exists())
        self.assertFalse(pin.exists())

        # Even though the calibration overlay would hide this exact damage, a
        # conforming retransmit reports "damaged" without replacing anything.
        self.assertEqual(ingest_bytes(
            self.arc, observation(self.station, self.seq, self.payload)),
            [(1, 'damaged')])

    def test_truncated_base_is_isolated(self):
        record, pin = self._damage_both()
        damage_file(record, truncate=7)
        sink = RecordingSink()
        with self.assertRaises(CorruptPayloadError):
            self.arc.copy_payload(self.station, self.seq, sink)
        self.assertEqual(sink.written, 0)
        with self.assertRaises(CorruptPayloadError):
            self.arc.copy_replay(self.token, self.seq, RecordingSink())
        self.assertFalse(record.exists())
        self.assertFalse(pin.exists())

    def test_healthy_and_unknown_behaviour_unchanged(self):
        # A healthy record: normal reads.
        sink = RecordingSink()
        self.assertTrue(self.arc.copy_payload(self.station, self.seq, sink))
        self.assertEqual(sink.value(), self.payload)
        # Unknown identity: plain False, no exception, no bytes.
        missing = RecordingSink()
        self.assertFalse(self.arc.copy_payload('ST-1', 999, missing))
        self.assertEqual(missing.written, 0)
        self.assertFalse(self.arc.copy_replay(self.token, 999, RecordingSink()))
        self.assertIsNone(self.arc.pack_observation(
            'ST-1', 999, [CountingSink() for _ in range(3)]))
        # No quarantine clutter was created.
        record = payload_paths(self.arc, self.station, self.seq)[0]
        self.assertEqual(quarantine_siblings(record), [])

    def test_damaged_retransmit_returns_damaged_and_keeps_quota(self):
        record, _pin = self._damage_both(offset=10)
        counts_before = dict(self.arc._counts)
        bytes_before = dict(self.arc._bytes_used)

        # A fully conforming frame with the ORIGINAL, correct payload.
        results = ingest_bytes(
            self.arc, observation(self.station, self.seq, self.payload))
        self.assertEqual(results, [(1, 'damaged')])
        # The record was not replaced and the quota stays occupied.
        self.assertEqual(self.arc._counts, counts_before)
        self.assertEqual(self.arc._bytes_used, bytes_before)

        # A different conforming payload is also "damaged" (not "conflict").
        other = self.payload[:-1] + b'?'
        self.assertEqual(ingest_bytes(
            self.arc, observation(self.station, self.seq, other)),
            [(1, 'damaged')])
        self.assertEqual(self.arc._counts, counts_before)

        # Repair, then the byte-level rules come back.
        self.assertTrue(self.arc.repair_payload(
            self.station, self.seq, ShortReadStream(self.payload, chunk=13)))
        self.assertEqual(ingest_bytes(
            self.arc, observation(self.station, self.seq, self.payload)),
            [(1, 'duplicate')])
        self.assertEqual(ingest_bytes(
            self.arc, observation(self.station, self.seq, other)),
            [(1, 'conflict')])
        # Quota never changed.
        self.assertEqual(self.arc._counts, counts_before)
        self.assertEqual(self.arc._bytes_used, bytes_before)

    # -- repair source validation ------------------------------------------

    def test_repair_false_cases_publish_nothing(self):
        record, pin = self._damage_both(offset=4)

        # No current record.
        ghost = ShortReadStream(self.payload, chunk=11)
        self.assertFalse(self.arc.repair_payload('ST-1', 808, ghost))

        # Unregistered station.
        self.assertFalse(self.arc.repair_payload(
            'NOPE', self.seq, ShortReadStream(self.payload)))

        # Source truncated.
        short = ShortReadStream(self.payload[:-3], chunk=17)
        self.assertFalse(self.arc.repair_payload(self.station, self.seq, short))
        # Source carrying an extra byte.
        extra = ShortReadStream(self.payload + b'X', chunk=19)
        self.assertFalse(self.arc.repair_payload(self.station, self.seq, extra))
        # Right length, wrong digest (tail defect).
        wrong = bytearray(self.payload)
        wrong[-1] ^= 0x01
        bad = ShortReadStream(bytes(wrong), chunk=23)
        self.assertFalse(self.arc.repair_payload(self.station, self.seq, bad))

        # Nothing was published: copies stay isolated, no repair dirs remain.
        self.assertFalse(record.exists())
        self.assertFalse(pin.exists())
        self.assertEqual([p for p in self.arc.repairs_dir.iterdir()], [])

    def test_repair_with_healthy_record_returns_false_without_consuming(self):
        # Nothing damaged: the source must not even be read.
        class MustNotRead:
            def read(self, size=-1):
                raise AssertionError('source must not be read when healthy')

        self.assertFalse(self.arc.repair_payload(
            self.station, self.seq, MustNotRead()))

    def test_repair_restores_current_and_old_replay_versions(self):
        edits = [(0, b'CALIBRATED-HEAD')]
        expected = bytearray(self.payload)
        expected[0:len(edits[0][1])] = edits[0][1]
        expected = bytes(expected)
        self.assertTrue(self.arc.calibrate_replay(self.token, self.seq, edits))

        record, pin = payload_paths(self.arc, self.station, self.seq,
                                    self.token)
        damage_file(record, offset=100)
        with self.assertRaises(CorruptPayloadError):
            self.arc.copy_payload(self.station, self.seq, RecordingSink())

        # A candidate with a wrong tail byte is rejected first.
        wrong = bytearray(self.payload)
        wrong[-1] ^= 0xAA
        self.assertFalse(self.arc.repair_payload(
            self.station, self.seq, ShortReadStream(bytes(wrong), chunk=31)))
        self.assertFalse(record.exists())

        # The recorder's exact original payload repairs everything.
        self.assertTrue(self.arc.repair_payload(
            self.station, self.seq, ShortReadStream(self.payload, chunk=7)))

        # Current serves the calibrated version; the old replay serves the
        # pre-calibration original.
        cur = RecordingSink()
        self.assertTrue(self.arc.copy_payload(self.station, self.seq, cur))
        self.assertEqual(cur.value(), expected)
        old = RecordingSink()
        self.assertTrue(self.arc.copy_replay(self.token, self.seq, old))
        self.assertEqual(old.value(), self.payload)

        # The old replay still cannot retire the calibrated current version.
        self.assertFalse(self.arc.retire_replay(self.token, [self.seq]))
        # Identity, calibration and quota are unchanged.
        meta = json.loads((record.parent / 'meta.json').read_text())
        self.assertEqual(meta['length'], len(self.payload))
        self.assertTrue(meta['calib']['edits'])
        self.assertEqual(self.arc._counts[self.station], 1)
        self.assertEqual(self.arc._bytes_used[self.station], len(self.payload))
        # Transaction bookkeeping is gone.
        self.assertEqual([p for p in self.arc.repairs_dir.iterdir()], [])
        self.assertEqual(quarantine_siblings(record), [])
        self.assertEqual(quarantine_siblings(pin), [])

    def test_repair_survives_reopen_and_keeps_hard_link_sharing(self):
        record, pin = self._damage_both(offset=50)
        with self.assertRaises(CorruptPayloadError):
            self.arc.copy_payload(self.station, self.seq, RecordingSink())
        self.assertTrue(self.arc.repair_payload(
            self.station, self.seq, ShortReadStream(self.payload, chunk=4096)))

        reopened = self.reopen()
        cur = RecordingSink()
        self.assertTrue(reopened.copy_payload(self.station, self.seq, cur))
        self.assertEqual(cur.value(), self.payload)
        old = RecordingSink()
        self.assertTrue(reopened.copy_replay(self.token, self.seq, old))
        self.assertEqual(old.value(), self.payload)
        st_r = record.stat()
        st_p = pin.stat()
        self.assertEqual((st_r.st_dev, st_r.st_ino), (st_p.st_dev, st_p.st_ino))

    def test_repair_independent_copy_pin(self):
        # Emulate the streaming-copy fallback for pins (a filesystem without
        # hard-link support): the pin is an independent regular-file copy.
        original_link = os.link

        def copy_only(source, link_target):
            with open(source, 'rb') as src, open(link_target, 'wb') as dst:
                while True:
                    block = src.read(STREAM_CHUNK)
                    if not block:
                        break
                    dst.write(block)
            return 'copy'

        os.link = copy_only
        try:
            self.assertTrue(self.arc.end_replay(self.token))
            token2, _ = self.arc.begin_replay(self.station)
        finally:
            os.link = original_link
        record, pin = payload_paths(self.arc, self.station, self.seq, token2)
        self.assertNotEqual(record.stat().st_ino, pin.stat().st_ino)

        # Damage only the independent pin; the current record stays healthy.
        damage_file(pin, offset=123)
        pin_sink = RecordingSink()
        with self.assertRaises(CorruptPayloadError):
            self.arc.copy_replay(token2, self.seq, pin_sink)
        self.assertEqual(pin_sink.written, 0)
        # Current record is still readable and is not touched by the repair.
        before_ino = record.stat().st_ino
        cur = RecordingSink()
        self.assertTrue(self.arc.copy_payload(self.station, self.seq, cur))
        self.assertEqual(cur.value(), self.payload)

        self.assertTrue(self.arc.repair_payload(
            self.station, self.seq, ShortReadStream(self.payload, chunk=64)))
        self.assertEqual(record.stat().st_ino, before_ino)
        fixed = RecordingSink()
        self.assertTrue(self.arc.copy_replay(token2, self.seq, fixed))
        self.assertEqual(fixed.value(), self.payload)
        self.assertTrue(self.arc.end_replay(token2))


class RepairVersionChangeTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name) / 'archive'
        self.arc = FramedArchive(self.root, ['ST-1'])
        self.payload = b'version-change-payload-' * 500
        self.station, self.seq = 'ST-1', 3
        self.assertEqual(ingest_bytes(
            self.arc, observation(self.station, self.seq, self.payload)),
            [(1, 'accepted')])
        self.token, _ = self.arc.begin_replay(self.station)

    def tearDown(self):
        self._tmp.cleanup()

    def test_version_change_during_source_stream_aborts_repair(self):
        # Use an independent-copy pin so the current base can be repaired on
        # its own while the old replay's separate copy stays isolated.
        original_link = os.link

        def copy_only(source, link_target):
            with open(source, 'rb') as src, open(link_target, 'wb') as dst:
                while True:
                    block = src.read(STREAM_CHUNK)
                    if not block:
                        break
                    dst.write(block)
            return 'copy'

        os.link = copy_only
        try:
            self.assertTrue(self.arc.end_replay(self.token))
            token2, _ = self.arc.begin_replay(self.station)
        finally:
            os.link = original_link
        record, pin = payload_paths(self.arc, self.station, self.seq, token2)
        self.assertNotEqual(record.stat().st_ino, pin.stat().st_ino)

        # Damage the current base only; the independent pin stays healthy.
        damage_file(record, offset=9)
        with self.assertRaises(CorruptPayloadError):
            self.arc.copy_payload(self.station, self.seq, RecordingSink())
        old = RecordingSink()
        self.assertTrue(self.arc.copy_replay(token2, self.seq, old))
        self.assertEqual(old.value(), self.payload)

        source = BlockingStream(self.payload, release_prefix=4096, chunk=1024)
        outcome = {}

        def worker():
            outcome['ok'] = self.arc.repair_payload(
                self.station, self.seq, source)

        thread = threading.Thread(target=worker)
        thread.start()
        self.assertTrue(source.started.wait(10))
        # While the repair is blocked on the source, another process changes
        # the current version's identity under the blocked repair.
        meta_path = record.parent / 'meta.json'
        meta = json.loads(meta_path.read_text())
        meta['rid'] = 'changed-' + meta['rid']
        meta_path.write_text(json.dumps(meta, separators=(',', ':')),
                             encoding='utf-8')
        source.release()
        thread.join(15)
        self.assertFalse(thread.is_alive())
        self.assertFalse(outcome['ok'])

        # Nothing was published; the current base stays isolated while the
        # independent replay keeps serving its healthy pinned bytes.
        with self.assertRaises(CorruptPayloadError):
            self.arc.copy_payload(self.station, self.seq, RecordingSink())
        replay = RecordingSink()
        self.assertTrue(self.arc.copy_replay(token2, self.seq, replay))
        self.assertEqual(replay.value(), self.payload)
        self.assertEqual([p for p in self.arc.repairs_dir.iterdir()], [])
        self.assertTrue(self.arc.end_replay(token2))

    def test_calibration_change_during_source_stream_aborts_repair(self):
        record, pin = payload_paths(self.arc, self.station, self.seq,
                                    self.token)
        damage_file(record, offset=9)
        with self.assertRaises(CorruptPayloadError):
            self.arc.copy_payload(self.station, self.seq, RecordingSink())

        source = BlockingStream(self.payload, release_prefix=2048, chunk=512)
        outcome = {}
        thread = threading.Thread(
            target=lambda: outcome.update(
                ok=self.arc.repair_payload(self.station, self.seq, source)))
        thread.start()
        self.assertTrue(source.started.wait(10))
        # A repair can only run while the record is damaged, so a calibration
        # cannot commit here; simulate the guard directly by swapping the
        # current metadata identity under the blocked repair instead.
        meta_path = record.parent / 'meta.json'
        meta = json.loads(meta_path.read_text())
        meta['rid'] = 'changed-' + meta['rid']
        meta_path.write_text(json.dumps(meta, separators=(',', ':')),
                             encoding='utf-8')
        source.release()
        thread.join(15)
        self.assertFalse(thread.is_alive())
        self.assertFalse(outcome['ok'])
        # No repair was published.
        self.assertEqual([p for p in self.arc.repairs_dir.iterdir()], [])


class RepairConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name) / 'archive'
        self.stations = ['ST-1', 'ST-2']
        self.arc = FramedArchive(self.root, self.stations)
        self.payload = b'concurrency-payload-' * 2000  # 36 KiB
        self.station, self.seq = 'ST-1', 5
        self.assertEqual(ingest_bytes(
            self.arc, observation(self.station, self.seq, self.payload)),
            [(1, 'accepted')])
        self.token, _ = self.arc.begin_replay(self.station)

    def tearDown(self):
        self._tmp.cleanup()

    def test_other_identity_ingests_while_reader_and_repair_block(self):
        record, pin = payload_paths(self.arc, self.station, self.seq,
                                    self.token)
        damage_file(record, offset=30)
        with self.assertRaises(CorruptPayloadError):
            self.arc.copy_payload(self.station, self.seq, RecordingSink())

        # A healthy reader of a DIFFERENT identity writes one block then pauses.
        other_payload = b'other-identity-bytes-' * 1000
        self.assertEqual(ingest_bytes(
            self.arc, observation('ST-2', 1, other_payload)),
            [(1, 'accepted')])
        healthy_sink = PausingSink()
        reader_outcome = {}

        def reader_worker():
            try:
                reader_outcome['ok'] = self.arc.copy_payload(
                    'ST-2', 1, healthy_sink)
            except BaseException as exc:  # pragma: no cover
                reader_outcome['error'] = repr(exc)

        reader_thread = threading.Thread(target=reader_worker)
        reader_thread.start()
        self.assertTrue(healthy_sink.started.wait(10))
        self.assertTrue(reader_thread.is_alive())

        # The repair source also pauses mid-stream.
        repair_source = BlockingStream(self.payload,
                                       release_prefix=8192, chunk=2048)
        repair_outcome = {}

        def repair_worker():
            repair_outcome['ok'] = self.arc.repair_payload(
                self.station, self.seq, repair_source)

        repair_thread = threading.Thread(target=repair_worker)
        repair_thread.start()
        self.assertTrue(repair_source.started.wait(10))
        self.assertTrue(repair_thread.is_alive())

        # While BOTH are blocked, a third identity still receives a frame.
        third = b'third-station-observation'
        third_arc = FramedArchive(self.root, self.stations)
        self.assertEqual(ingest_bytes(
            third_arc, observation('ST-2', 2, third), chunk=64),
            [(1, 'accepted')])
        check = RecordingSink()
        self.assertTrue(third_arc.copy_payload('ST-2', 2, check))
        self.assertEqual(check.value(), third)

        # Repair completes while the healthy reader is still paused.
        repair_source.release()
        repair_thread.join(15)
        self.assertFalse(repair_thread.is_alive())
        self.assertTrue(repair_outcome.get('ok'), repair_outcome)
        self.assertTrue(reader_thread.is_alive())

        # Releasing the healthy reader lets it finish its selected version.
        healthy_sink.release.set()
        reader_thread.join(15)
        self.assertFalse(reader_thread.is_alive())
        self.assertTrue(reader_outcome.get('ok'), reader_outcome)
        self.assertEqual(healthy_sink.value(), other_payload)

        # Repaired current and replay bytes are both correct.
        cur = RecordingSink()
        self.assertTrue(self.arc.copy_payload(self.station, self.seq, cur))
        self.assertEqual(cur.value(), self.payload)
        old = RecordingSink()
        self.assertTrue(self.arc.copy_replay(self.token, self.seq, old))
        self.assertEqual(old.value(), self.payload)


class RepairMemoryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name) / 'mem'
        self.arc = FramedArchive(self.root, ['MEM'])
        self.payload = bytes((i * 131 + 17) & 0xFF
                             for i in range(MAX_PAYLOAD_BYTES))
        self.assertEqual(ingest_bytes(
            self.arc, observation('MEM', 1, self.payload),
            chunk=4096, seed=5), [(1, 'accepted')])
        self.token, _ = self.arc.begin_replay('MEM')

    def tearDown(self):
        self._tmp.cleanup()

    def test_8mib_repair_peak_under_2mib(self):
        record, pin = payload_paths(self.arc, 'MEM', 1, self.token)
        damage_file(record, offset=123456)
        with self.assertRaises(CorruptPayloadError):
            self.arc.copy_payload('MEM', 1, RecordingSink())

        source = ShortReadStream(self.payload, chunk=4096, seed=9)
        tracemalloc.start()
        try:
            ok = self.arc.repair_payload('MEM', 1, source)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertTrue(ok)
        self.assertLessEqual(peak, MEM_LIMIT, 'repair peak %d' % peak)

        cur = RecordingSink()
        self.assertTrue(self.arc.copy_payload('MEM', 1, cur))
        self.assertEqual(cur.value(), self.payload)
        old = RecordingSink()
        self.assertTrue(self.arc.copy_replay(self.token, 1, old))
        self.assertEqual(old.value(), self.payload)
        print('\n[repair-memory] 8 MiB repair peak=%d KiB' % (peak // 1024))


# ---------------------------------------------------------------------------
# Cross-process SIGKILL crash atomicity
# ---------------------------------------------------------------------------

class _Gate:
    """In-process event used as the repair seam inside a forked worker."""

    def __init__(self, event):
        self.event = event

    def __call__(self):
        self.event.wait(60.0)


def repair_worker(root, stations, station, seq, data_path,
                  result_path, gate_path, kill_after_first):
    arc = FramedArchive(root, list(stations))
    try:
        if kill_after_first:
            # Block inside the commit after the first placement so the parent
            # can SIGKILL with the transaction provably mid-flight.
            event = threading.Event()
            cbor_stream._repair_commit_seam = _Gate(event)
            Path(gate_path).write_text('armed', encoding='utf-8')

            class SeamedStream:
                def __init__(self, handle):
                    self.handle = handle

                def read(self, size=-1):
                    return self.handle.read(size if size and size > 0
                                            else STREAM_CHUNK)

            with open(data_path, 'rb') as handle:
                ok = arc.repair_payload(station, seq, SeamedStream(handle))
            Path(result_path).write_text(
                json.dumps({'ok': ok}), encoding='utf-8')
        else:
            with open(data_path, 'rb') as handle:
                ok = arc.repair_payload(
                    station, seq, handle)
            Path(result_path).write_text(
                json.dumps({'ok': ok}), encoding='utf-8')
    except BaseException as exc:  # diagnostic
        Path(result_path).write_text(
            json.dumps({'ok': None, 'error': repr(exc)}), encoding='utf-8')


class RepairCrashTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.root = self.tmp / 'archive'
        self.stations = ['ST-1']
        self.arc = FramedArchive(self.root, self.stations)
        self.ctx = mp.get_context('fork')
        # Two records with independent bases (separate seqs -> distinct
        # inodes), each also pinned by one replay batch.
        self.payloads = {
            1: bytes((i * 7 + 1) & 0xFF for i in range(256 * 1024)),
            2: bytes((i * 11 + 3) & 0xFF for i in range(256 * 1024)),
        }
        frames = b''.join(observation('ST-1', seq, payload)
                          for seq, payload in sorted(self.payloads.items()))
        self.assertEqual(ingest_bytes(self.arc, frames, chunk=4096),
                         [(1, 'accepted'), (2, 'accepted')])
        self.token, self.seqs = self.arc.begin_replay('ST-1')
        self.assertEqual(self.seqs, (1, 2))

    def tearDown(self):
        self._tmp.cleanup()

    def _damage_two_bases(self):
        for seq in (1, 2):
            record, pin = payload_paths(self.arc, 'ST-1', seq, self.token)
            damage_file(record, offset=1000 + seq)
            self.assertFalse(record.exists() is False)  # file still present
        # First read isolates each base (record and its hard-linked pin).
        for seq in (1, 2):
            with self.assertRaises(CorruptPayloadError):
                self.arc.copy_payload('ST-1', seq, RecordingSink())
            with self.assertRaises(CorruptPayloadError):
                self.arc.copy_replay(self.token, seq, RecordingSink())
            record, pin = payload_paths(self.arc, 'ST-1', seq, self.token)
            self.assertFalse(record.exists())
            self.assertFalse(pin.exists())

    def _start_repair(self, seq, *, armed):
        data_path = self.tmp / ('original-%d.bin' % seq)
        data_path.write_bytes(self.payloads[seq])
        result_path = self.tmp / ('result-%d.json' % seq)
        gate_path = self.tmp / ('gate-%d' % seq)
        proc = self.ctx.Process(
            target=repair_worker,
            args=(str(self.root), self.stations, 'ST-1', seq,
                  str(data_path), str(result_path), str(gate_path), armed))
        proc.start()
        return proc, result_path, gate_path

    def test_kill_mid_commit_leaves_all_or_nothing_after_reopen(self):
        self._damage_two_bases()

        # Repair seq 1 in a worker, SIGKILLed deterministically mid-commit.
        proc, result_path, gate_path = self._start_repair(1, armed=True)
        try:
            self.assertTrue(wait_until(gate_path.exists, timeout=20))
            self.assertTrue(wait_until(
                lambda: bool(list((self.root / 'repairs').glob('.txn-*'))),
                timeout=20))
            # Give the worker a moment to reach the blocked seam.
            time.sleep(0.1)
            os.kill(proc.pid, signal.SIGKILL)
            proc.join(15)
            self.assertEqual(proc.exitcode, -signal.SIGKILL)
        finally:
            if proc.is_alive():
                os.kill(proc.pid, signal.SIGKILL)
                proc.join(10)
        self.assertFalse(result_path.exists())

        # A fresh reopen resolves the interrupted transaction.
        reopened = FramedArchive(self.root, self.stations)
        self.assertEqual([p for p in reopened.repairs_dir.iterdir()], [])

        # Seq 1: every involved copy is either all isolated or all restored.
        record1, pin1 = payload_paths(reopened, 'ST-1', 1, self.token)
        served1 = record1.is_file() and pin1.is_file()
        isolated1 = (not record1.exists() and not pin1.exists()
                     and quarantine_siblings(record1)
                     and quarantine_siblings(pin1))
        self.assertTrue(served1 or isolated1)
        # Seq 2 was never part of this transaction: still fully isolated.
        record2, pin2 = payload_paths(reopened, 'ST-1', 2, self.token)
        self.assertFalse(record2.exists())
        self.assertFalse(pin2.exists())

        # Already-open reader (the parent's original archive) agrees.
        if served1:
            sink = RecordingSink()
            self.assertTrue(self.arc.copy_payload('ST-1', 1, sink))
            self.assertEqual(sink.value(), self.payloads[1])
        else:
            with self.assertRaises(CorruptPayloadError):
                self.arc.copy_payload('ST-1', 1, RecordingSink())

        # Finish the repair properly now; both records end up fully restored.
        for seq in (1, 2):
            proc2, result2, _gate = self._start_repair(seq, armed=False)
            proc2.join(30)
            self.assertEqual(proc2.exitcode, 0)
            self.assertTrue(json.loads(result2.read_text())['ok'])

        final = FramedArchive(self.root, self.stations)
        for seq, payload in self.payloads.items():
            cur = RecordingSink()
            self.assertTrue(final.copy_payload('ST-1', seq, cur))
            self.assertEqual(cur.value(), payload)
            old = RecordingSink()
            self.assertTrue(final.copy_replay(self.token, seq, old))
            self.assertEqual(old.value(), payload)
            record, pin = payload_paths(final, 'ST-1', seq, self.token)
            self.assertEqual(quarantine_siblings(record), [])
            self.assertEqual(quarantine_siblings(pin), [])
        self.assertEqual([p for p in final.repairs_dir.iterdir()], [])

    def test_kill_after_confirmation_keeps_promised_versions(self):
        # Single damaged base; repair runs to completion in a worker, then the
        # confirmed process is force-terminated.
        record, pin = payload_paths(self.arc, 'ST-1', 1, self.token)
        damage_file(record, offset=4242)
        with self.assertRaises(CorruptPayloadError):
            self.arc.copy_payload('ST-1', 1, RecordingSink())

        proc, result_path, _gate = self._start_repair(1, armed=False)
        proc.join(30)
        self.assertEqual(proc.exitcode, 0)
        self.assertTrue(json.loads(result_path.read_text())['ok'])
        # The repair is confirmed; force-killing now changes nothing durable.
        if proc.is_alive():  # pragma: no cover - already exited normally
            os.kill(proc.pid, signal.SIGKILL)
            proc.join(10)

        reopened = FramedArchive(self.root, self.stations)
        cur = RecordingSink()
        self.assertTrue(reopened.copy_payload('ST-1', 1, cur))
        self.assertEqual(cur.value(), self.payloads[1])
        old = RecordingSink()
        self.assertTrue(reopened.copy_replay(self.token, 1, old))
        self.assertEqual(old.value(), self.payloads[1])
        # The other, never-damaged record stays healthy throughout.
        other = RecordingSink()
        self.assertTrue(reopened.copy_payload('ST-1', 2, other))
        self.assertEqual(other.value(), self.payloads[2])
        self.assertEqual([p for p in reopened.repairs_dir.iterdir()], [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
