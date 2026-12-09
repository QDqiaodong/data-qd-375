"""Tests for the replay-anchored calibration extension of ``FramedArchive``.

Covers the ``calibrate_replay`` contract from the task statement:

* token/seq resolution, the ``False`` cases (invalid token, missing seq,
  retired current record, re-entry/stale pin) and ``ValueError`` for
  non-compliant edit details on a still-matching observation;
* same-length new current versions with unchanged record count / logical
  byte quota, a fresh rid that blocks retirement through the old replay,
  and the old replay keeping the pre-calibration bytes;
* ``copy_payload`` / ``pack_observation`` using the current version while a
  pack already writing targets stays pinned to its start-of-call version
  (blocked receiver concurrency, all three 2-of-3 pairs restore the old
  selected version);
* the /proc/self/io wchar budget (<= 512 KiB) and the dedup-by-inode space
  budget (<= 8 MiB + 512 KiB), including the q001-style rid-less archive;
* SIGKILL of a calibration process mid-commit: reopen shows only complete
  old or complete new, quotas/space hold, and new packs restore the
  reopened current version;
* chained calibration through a replay begun after a calibration (overlay
  pins) and ingest duplicate/conflict judged on the current bytes;
* tracemalloc peaks for calibrated copy/pack at 8 MiB.
"""

import hashlib
import json
import multiprocessing as mp
import os
import shutil
import signal
import threading
import time
import tracemalloc
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from cbor_stream import (
    FramedArchive,
    MAX_PAYLOAD_BYTES,
    restore_observation,
)
from test_framed_archive import (
    CountingSink,
    RecordingSink,
    ShortReadStream,
    observation,
)
from test_replay import directory_bytes_dedup, wait_until

MIB = 1024 * 1024
WCHAR_LIMIT = 512 * 1024
SPACE_SLACK = 512 * 1024
MEM_LIMIT = 2 * MIB


def ingest_bytes(archive, data, chunk=4096, seed=None):
    return list(archive.ingest(ShortReadStream(data, chunk=chunk, seed=seed)))


def io_wchar():
    with open('/proc/self/io', 'rb') as handle:
        for line in handle:
            if line.startswith(b'wchar:'):
                return int(line.split()[1])
    raise RuntimeError('/proc/self/io has no wchar')


def make_8mib_payload(seed=5):
    return bytes((i * 131 + 17 + seed) & 0xFF for i in range(MAX_PAYLOAD_BYTES))


def calibrated_expected(payload, edits):
    out = bytearray(payload)
    for offset, data in edits:
        out[offset:offset + len(data)] = data
    return bytes(out)


class HashSink:
    """Receiver that only accumulates a SHA-256 and byte count."""

    def __init__(self):
        self.digest = hashlib.sha256()
        self.bytes_written = 0

    def write(self, data):
        self.digest.update(data)
        self.bytes_written += len(data)
        return len(data)


# ---------------------------------------------------------------------------
# Module-level worker targets (forked multiprocessing; must be module level)
# ---------------------------------------------------------------------------

def copy_digest_worker(root, stations, station, seq, result_path):
    arc = FramedArchive(root, list(stations))
    sink = HashSink()
    ok = arc.copy_payload(station, seq, sink)
    Path(result_path).write_text(json.dumps({
        'ok': ok,
        'sha256': sink.digest.hexdigest(),
        'length': sink.bytes_written,
    }), encoding='utf-8')


def calibrate_worker(root, stations, token, seq, edits, result_path):
    arc = FramedArchive(root, list(stations))
    try:
        ok = arc.calibrate_replay(token, seq, edits)
        Path(result_path).write_text(
            json.dumps({'ok': ok, 'error': None}), encoding='utf-8')
    except BaseException as exc:  # diagnostic
        Path(result_path).write_text(
            json.dumps({'ok': None, 'error': repr(exc)}), encoding='utf-8')


class PausingVolumeSink:
    """File-backed volume receiver that blocks after its first write.

    The first ``write`` pushes the bytes to the volume file via a raw fd
    (so they are durable in the page cache before the pause) and then waits
    on ``release``; later writes pass straight through.
    """

    def __init__(self, path, hold=30.0):
        self.path = str(path)
        self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        self.started = threading.Event()
        self.release = threading.Event()
        self.write_count = 0
        self.hold = hold

    def write(self, data):
        view = memoryview(data)
        while view:
            written = os.write(self.fd, view)
            view = view[written:]
        self.write_count += 1
        if self.write_count == 1:
            self.started.set()
            if not self.release.wait(self.hold):
                raise RuntimeError('PausingVolumeSink was not released in time')
        return len(data)

    def flush(self):
        os.fsync(self.fd)

    def close(self):
        try:
            os.close(self.fd)
        except OSError:
            pass


class CalibrateApiTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name) / 'archive'
        self.stations = ['ST-1', 'OLD']
        self.arc = FramedArchive(self.root, self.stations)
        self.payload = b'calibration-api-payload-' * 1000   # ~25 KiB
        self.assertEqual(ingest_bytes(
            self.arc, observation('ST-1', 1, self.payload), chunk=200),
            [(1, 'accepted')])
        self.token, self.seqs = self.arc.begin_replay('ST-1')
        self.assertEqual(self.seqs, (1,))
        self.edits = [
            (0, b'HEAD-CAL'),
            (len(self.payload) - 8, b'TAIL-CAL'),
        ]
        self.expected = calibrated_expected(self.payload, self.edits)

    def tearDown(self):
        self._tmp.cleanup()

    def reopen(self):
        return FramedArchive(self.root, self.stations)

    def test_calibrate_publishes_same_length_version_and_preserves_replay(self):
        meta_before = json.loads(
            (self.root / 'records' / 'ST-1' / '1' / 'meta.json').read_text())
        pin_before = (self.root / 'replays' / self.token / 'payloads' / '1.bin').read_bytes()
        self.assertEqual(pin_before, self.payload)

        self.assertTrue(self.arc.calibrate_replay(self.token, 1, self.edits))

        # Current reads see the full new bytes; length and quotas unchanged.
        sink = RecordingSink()
        self.assertTrue(self.arc.copy_payload('ST-1', 1, sink))
        self.assertEqual(sink.value(), self.expected)
        self.assertEqual(sink.written, len(self.payload))
        self.assertEqual(self.arc._counts['ST-1'], 1)
        self.assertEqual(self.arc._bytes_used['ST-1'], len(self.payload))

        # The old replay still serves the exact pre-calibration bytes.
        old = RecordingSink()
        self.assertTrue(self.arc.copy_replay(self.token, 1, old))
        self.assertEqual(old.value(), self.payload)

        # The commit minted a new rid; the old replay cannot retire it.
        meta_after = json.loads(
            (self.root / 'records' / 'ST-1' / '1' / 'meta.json').read_text())
        self.assertNotEqual(meta_after['rid'], meta_before['rid'])
        self.assertEqual(meta_after['length'], len(self.payload))
        self.assertEqual(meta_after['version'], 3)
        self.assertTrue(meta_after['calib']['edits'])
        self.assertFalse(self.arc.retire_replay(self.token, [1]))
        cur = RecordingSink()
        self.assertTrue(self.arc.copy_payload('ST-1', 1, cur))
        self.assertEqual(cur.value(), self.expected)

        # Reopen from disk: everything is durable and coherent.
        reopened = self.reopen()
        rsink = RecordingSink()
        self.assertTrue(reopened.copy_payload('ST-1', 1, rsink))
        self.assertEqual(rsink.value(), self.expected)
        rsink2 = RecordingSink()
        self.assertTrue(reopened.copy_replay(self.token, 1, rsink2))
        self.assertEqual(rsink2.value(), self.payload)
        self.assertFalse(reopened.retire_replay(self.token, [1]))
        self.assertEqual(reopened._counts['ST-1'], 1)
        self.assertEqual(reopened._bytes_used['ST-1'], len(self.payload))

    def test_arbitrary_order_and_many_small_segments(self):
        edits = [(100 + i * 7, bytes([0x40 + i])) for i in range(16)]
        shuffled = list(reversed(edits))
        self.assertTrue(self.arc.calibrate_replay(self.token, 1, shuffled))
        sink = RecordingSink()
        self.assertTrue(self.arc.copy_payload('ST-1', 1, sink))
        self.assertEqual(sink.value(), calibrated_expected(self.payload, edits))

    def test_no_byte_change_returns_false_and_publishes_nothing(self):
        rid_before = self.arc._records[('ST-1', 1)]['rid']
        same_edits = [(0, self.payload[0:5]),
                      (len(self.payload) - 3, self.payload[-3:])]
        self.assertFalse(self.arc.calibrate_replay(self.token, 1, same_edits))
        self.assertEqual(self.arc._records[('ST-1', 1)]['rid'], rid_before)
        sink = RecordingSink()
        self.assertTrue(self.arc.copy_payload('ST-1', 1, sink))
        self.assertEqual(sink.value(), self.payload)
        # The token still matches and a real change afterwards succeeds.
        self.assertTrue(self.arc.calibrate_replay(self.token, 1, self.edits))

    def test_invalid_token_and_missing_or_bad_seq_return_false(self):
        bad_calls = [
            ('not-a-token', 1, self.edits),
            ('rp_' + 'z' * 32, 1, self.edits),
            (self.token, 2, self.edits),       # not in batch
            (self.token, 0, self.edits),
            (self.token, -1, self.edits),
            (self.token, '1', self.edits),
            (self.token, 1.0, self.edits),
            (self.token, True, self.edits),
            (self.token, 2 ** 64, self.edits),
        ]
        for token, seq, edits in bad_calls:
            self.assertFalse(
                self.arc.calibrate_replay(token, seq, edits),
                msg=(token, seq))
        # Ended token is rejected.
        self.assertTrue(self.arc.end_replay(self.token))
        self.assertFalse(self.arc.calibrate_replay(self.token, 1, self.edits))

    def test_retired_current_returns_false(self):
        self.assertTrue(self.arc.retire_replay(self.token, [1]))
        self.assertFalse(self.arc.calibrate_replay(self.token, 1, self.edits))
        self.assertFalse((self.root / 'records' / 'ST-1' / '1').exists())
        # Replay bytes remain available even though the current is gone.
        sink = RecordingSink()
        self.assertTrue(self.arc.copy_replay(self.token, 1, sink))
        self.assertEqual(sink.value(), self.payload)

    def test_reingested_version_is_stale_for_old_replay(self):
        self.assertTrue(self.arc.retire_replay(self.token, [1]))
        self.assertEqual(ingest_bytes(
            self.arc, observation('ST-1', 1, b'brand-new-bytes-here-' * 100),
            chunk=128), [(1, 'accepted')])
        self.assertFalse(self.arc.calibrate_replay(self.token, 1, self.edits))
        sink = RecordingSink()
        self.assertTrue(self.arc.copy_payload('ST-1', 1, sink))
        self.assertEqual(sink.value(), b'brand-new-bytes-here-' * 100)
        # The old replay still pins the original.
        old = RecordingSink()
        self.assertTrue(self.arc.copy_replay(self.token, 1, old))
        self.assertEqual(old.value(), self.payload)

    def test_calibrating_twice_with_same_replay_is_stale(self):
        self.assertTrue(self.arc.calibrate_replay(self.token, 1, self.edits))
        self.assertFalse(self.arc.calibrate_replay(
            self.token, 1, [(0, b'ANOTHER!')]))

    def test_concurrent_calibrations_have_one_winner(self):
        results = []
        errors = []
        barrier = threading.Barrier(2)

        def worker(edits):
            barrier.wait()
            try:
                results.append(self.arc.calibrate_replay(self.token, 1, edits))
            except BaseException as exc:  # pragma: no cover - diagnostics
                errors.append(exc)

        t1 = threading.Thread(target=worker, args=([(0, b'WINNER-A')],))
        t2 = threading.Thread(target=worker,
                              args=([(10, b'WINNER-BBBB')],))
        t1.start(); t2.start()
        t1.join(20); t2.join(20)
        self.assertFalse(t1.is_alive() or t2.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(sorted(results), [False, True])
        sink = RecordingSink()
        self.assertTrue(self.arc.copy_payload('ST-1', 1, sink))
        current = sink.value()
        # Exactly one edit set landed; the record is a coherent same-length
        # version and the old replay is untouched.
        self.assertEqual(len(current), len(self.payload))
        old = RecordingSink()
        self.assertTrue(self.arc.copy_replay(self.token, 1, old))
        self.assertEqual(old.value(), self.payload)

    def test_edit_compliance_errors_raise_value_error_and_change_nothing(self):
        meta_path = self.root / 'records' / 'ST-1' / '1' / 'meta.json'
        meta_bytes_before = meta_path.read_bytes()
        pin_path = self.root / 'replays' / self.token / 'payloads' / '1.bin'
        pin_bytes_before = pin_path.read_bytes()
        rid_before = self.arc._records[('ST-1', 1)]['rid']

        bad_edits = [
            [],                                  # no segments
            [(i, b'x') for i in range(17)],      # too many
            None,                                # not iterable
            'not-a-list',                        # iterable of ints
            [('0', b'x')],                       # offset is text
            [(True, b'x')],                       # offset is bool
            [(-1, b'x')],                        # negative offset
            [(0, True)],                         # data is not bytes
            [(0, b'')],                          # empty data
            [(0, 'str-data')],                   # data is str
            [(len(self.payload) - 1, b'xy')],    # past the end
            [(len(self.payload), b'x')],         # at EOF with data
            [(10, b'aa'), (11, b'bb')],          # overlapping
            [(10, b'aa'), (12, b'bb')],          # adjacent (compliant)
        ]
        for edits in bad_edits[:-1]:
            with self.subTest(edits=edits):
                with self.assertRaises(ValueError):
                    self.arc.calibrate_replay(self.token, 1, edits)

        # Every rejected call left record metadata and the replay pin untouched.
        self.assertEqual(json.loads(meta_path.read_text())['rid'], rid_before)
        self.assertEqual(pin_path.read_bytes(), pin_bytes_before)

        # The adjacent (non-overlapping) case is compliant and changes bytes.
        self.assertTrue(self.arc.calibrate_replay(
            self.token, 1, bad_edits[-1]))

        # Re-run the failing cases against a FRESH matching replay so the
        # ValueError precedence (match first, details second) is exercised
        # for every bad shape.
        self.assertTrue(self.arc.end_replay(self.token))
        token2, seqs2 = self.arc.begin_replay('ST-1')
        self.assertEqual(seqs2, (1,))
        rid_after_adjacent = json.loads(meta_path.read_text())['rid']
        for edits in bad_edits[:-1]:
            with self.subTest('fresh', edits=edits):
                with self.assertRaises(ValueError):
                    self.arc.calibrate_replay(token2, 1, edits)
        # Nothing was committed by any rejected call on the fresh replay.
        self.assertEqual(json.loads(meta_path.read_text())['rid'],
                         rid_after_adjacent)
        self.assertEqual(self.arc._records[('ST-1', 1)]['rid'],
                         rid_after_adjacent)

    def test_total_replacement_length_cap(self):
        big = b'Q' * (128 * 1024 + 1)
        with self.assertRaises(ValueError):
            self.arc.calibrate_replay(
                self.token, 1, [(0, big[:128 * 1024]), (200000, b'x')])
        # Exactly 128 KiB across segments is allowed (bounds permitting).
        payload = make_8mib_payload(seed=11)
        root = Path(self._tmp.name) / 'cap'
        arc = FramedArchive(root, ['ST-1'])
        ingest_bytes(arc, observation('ST-1', 1, payload), chunk=8192, seed=2)
        tok, _ = arc.begin_replay('ST-1')
        edits = [(0, b'A' * (64 * 1024)),
                 (MAX_PAYLOAD_BYTES - 64 * 1024, b'B' * (64 * 1024))]
        self.assertTrue(arc.calibrate_replay(tok, 1, edits))

    def test_ingest_duplicate_and_conflict_judge_current_version(self):
        self.assertTrue(self.arc.calibrate_replay(self.token, 1, self.edits))
        # Re-sending the calibrated bytes is a duplicate of the current version.
        frames = observation('ST-1', 1, self.expected)
        self.assertEqual(ingest_bytes(self.arc, frames, chunk=300),
                         [(1, 'duplicate')])
        # Re-sending the original bytes conflicts with the calibrated current.
        self.assertEqual(ingest_bytes(
            self.arc, observation('ST-1', 1, self.payload), chunk=300),
            [(1, 'conflict')])
        # A third variant also conflicts.
        variant = self.expected[:-1] + bytes([self.expected[-1] ^ 0xFF])
        self.assertEqual(ingest_bytes(
            self.arc, observation('ST-1', 1, variant), chunk=300),
            [(1, 'conflict')])
        # Quota still exactly one record of the same logical length.
        self.assertEqual(self.arc._counts['ST-1'], 1)
        self.assertEqual(self.arc._bytes_used['ST-1'], len(self.payload))


class CalibrateResourceTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name) / 'resarchive'
        self.stations = ['ST-1']
        self.arc = FramedArchive(self.root, self.stations)
        self.payload = make_8mib_payload(seed=7)
        self.assertEqual(ingest_bytes(
            self.arc, observation('ST-1', 1, self.payload),
            chunk=4096, seed=9), [(1, 'accepted')])
        self.token, self.seqs = self.arc.begin_replay('ST-1')
        pin = self.root / 'replays' / self.token / 'payloads' / '1.bin'
        st_rec = (self.root / 'records' / 'ST-1' / '1' / 'payload.bin').stat()
        st_pin = pin.stat()
        self.assertEqual((st_rec.st_dev, st_rec.st_ino),
                         (st_pin.st_dev, st_pin.st_ino),
                         'resource test requires hard-link sharing')

    def tearDown(self):
        self._tmp.cleanup()

    def _assert_space_budget(self):
        total_dedup, _naive = directory_bytes_dedup(self.root)
        self.assertLessEqual(
            total_dedup, MAX_PAYLOAD_BYTES + SPACE_SLACK,
            'dedup total %d' % total_dedup)
        return total_dedup

    def test_wchar_and_dedup_space_for_two_segment_calibration(self):
        edits = [
            (0, b'FRONT-CALIBRATION-SEGMENT' + b'\x01' * 64),
            (MAX_PAYLOAD_BYTES - 128, b'\x02' * 64 + b'BACK-CALIBRATION'),
        ]
        expected = calibrated_expected(self.payload, edits)

        w0 = io_wchar()
        self.assertTrue(self.arc.calibrate_replay(self.token, 1, edits))
        w_delta = io_wchar() - w0
        self.assertLessEqual(w_delta, WCHAR_LIMIT,
                             'calibrate wchar increment %d' % w_delta)

        total = self._assert_space_budget()
        # Replay still valid and serves the original; current serves new.
        reopened = FramedArchive(self.root, self.stations)
        old = RecordingSink()
        self.assertTrue(reopened.copy_replay(self.token, 1, old))
        self.assertEqual(old.value(), self.payload)
        cur = RecordingSink()
        self.assertTrue(reopened.copy_payload('ST-1', 1, cur))
        self.assertEqual(cur.value(), expected)
        self.assertEqual(reopened._bytes_used['ST-1'], MAX_PAYLOAD_BYTES)
        self.assertEqual(reopened._counts['ST-1'], 1)
        print('\n[resource] two-segment wchar=%d KiB, dedup=%d KiB'
              % (w_delta // 1024, total // 1024))

    def test_wchar_budget_holds_at_maximum_edit_total(self):
        edits = [(0, b'M' * (128 * 1024))]
        w0 = io_wchar()
        self.assertTrue(self.arc.calibrate_replay(self.token, 1, edits))
        w_delta = io_wchar() - w0
        self.assertLessEqual(w_delta, WCHAR_LIMIT,
                             'max-edit wchar increment %d' % w_delta)
        self._assert_space_budget()

    def test_same_rules_on_rid_less_old_format_archive(self):
        # Rewrite the record metadata in the q001 shape (no version/rid),
        # exactly as an archive produced before replay version identity.
        meta_path = self.root / 'records' / 'ST-1' / '1' / 'meta.json'
        old_meta = {
            'station': 'ST-1',
            'seq': 1,
            'length': MAX_PAYLOAD_BYTES,
            'sha256': hashlib.sha256(self.payload).hexdigest(),
        }
        meta_path.write_text(json.dumps(old_meta, separators=(',', ':')),
                             encoding='utf-8')
        # Drop the replay created by the current-format setup and rebuild it
        # from the old-format metadata through the supported migration path.
        self.assertTrue(self.arc.end_replay(self.token))
        old_arc = FramedArchive(self.root, self.stations)
        self.assertIsNone(old_arc._records[('ST-1', 1)]['rid'])
        token, seqs = old_arc.begin_replay('ST-1')
        self.assertEqual(seqs, (1,))
        self.assertIsNotNone(
            json.loads(meta_path.read_text())['rid'])

        edits = [
            (0, b'OLD-FORMAT-FRONT' + b'\xAA' * 200),
            (MAX_PAYLOAD_BYTES - 256, b'\xBB' * 200 + b'OLD-FORMAT-BACK!'),
        ]
        expected = calibrated_expected(self.payload, edits)
        w0 = io_wchar()
        self.assertTrue(old_arc.calibrate_replay(token, 1, edits))
        w_delta = io_wchar() - w0
        self.assertLessEqual(w_delta, WCHAR_LIMIT,
                             'old-format calibrate wchar %d' % w_delta)
        total = self._assert_space_budget()

        reopened = FramedArchive(self.root, self.stations)
        cur = RecordingSink()
        self.assertTrue(reopened.copy_payload('ST-1', 1, cur))
        self.assertEqual(cur.value(), expected)
        old = RecordingSink()
        self.assertTrue(reopened.copy_replay(token, 1, old))
        self.assertEqual(old.value(), self.payload)
        print('\n[resource-old] wchar=%d KiB, dedup=%d KiB'
              % (w_delta // 1024, total // 1024))


class CalibrateBlockedPackAcceptanceTests(unittest.TestCase):
    """The headline procedure: paused transport pack + mid-pause calibration."""

    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.root = self.tmp / 'accept'
        self.media = self.tmp / 'volumes'
        self.media.mkdir()
        self.stations = ['ST-1']
        self.arc = FramedArchive(self.root, self.stations)
        self.payload = make_8mib_payload(seed=21)
        self.assertEqual(ingest_bytes(
            self.arc, observation('ST-1', 1, self.payload),
            chunk=4096, seed=22), [(1, 'accepted')])
        self.token, _ = self.arc.begin_replay('ST-1')
        # Two calibration segments, one at each end of the 8 MiB observation.
        self.edits = [
            (0, b'CALIB-FRONT-SEGMENT-' + b'F' * 4096),
            (MAX_PAYLOAD_BYTES - (4096 + 20), b'B' * 4096 + b'CALIB-BACK-SEG!'),
        ]
        self.calibrated = calibrated_expected(self.payload, self.edits)
        self.ctx = mp.get_context('fork')

    def tearDown(self):
        self._tmp.cleanup()

    def test_paused_pack_keeps_old_version_all_pairs_restore_old(self):
        # Three volume targets: real files; the middle receiver pauses after
        # its first (header) write.
        paths = [self.media / ('paused-v%d.vol' % i) for i in range(3)]
        plain0 = open(paths[0], 'wb')
        pausing = PausingVolumeSink(paths[1])
        plain2 = open(paths[2], 'wb')
        targets = [plain0, pausing, plain2]
        outcome = {}

        def pack_worker():
            try:
                outcome['bid'] = self.arc.pack_observation('ST-1', 1, targets)
            except BaseException as exc:  # pragma: no cover - diagnostics
                outcome['error'] = repr(exc)

        thread = threading.Thread(target=pack_worker)
        thread.start()
        self.assertTrue(pausing.started.wait(15))
        self.assertTrue(thread.is_alive())

        # Calibration is confirmed while the transport receiver is blocked.
        t0 = time.monotonic()
        self.assertTrue(self.arc.calibrate_replay(self.token, 1, self.edits))
        self.assertLess(time.monotonic() - t0, 10.0)
        self.assertTrue(thread.is_alive(),
                        'calibration must return while the pack is blocked')

        # Another PROCESS sees the full new bytes.
        digest_path = self.tmp / 'reader-digest.json'
        reader_proc = self.ctx.Process(
            target=copy_digest_worker,
            args=(str(self.root), self.stations, 'ST-1', 1,
                  str(digest_path)))
        reader_proc.start()
        reader_proc.join(30)
        self.assertEqual(reader_proc.exitcode, 0)
        digest = json.loads(digest_path.read_text())
        self.assertTrue(digest['ok'], digest)
        self.assertEqual(digest['length'], MAX_PAYLOAD_BYTES)
        self.assertEqual(digest['sha256'],
                         hashlib.sha256(self.calibrated).hexdigest())

        # A fresh in-process reader sees the new version too.
        reader = FramedArchive(self.root, self.stations)
        cur = RecordingSink()
        self.assertTrue(reader.copy_payload('ST-1', 1, cur))
        self.assertEqual(cur.value(), self.calibrated)

        # The old replay still reads the original observation ...
        old = RecordingSink()
        self.assertTrue(self.arc.copy_replay(self.token, 1, old))
        self.assertEqual(old.value(), self.payload)
        # ... and the old replay cannot retire the new current version.
        self.assertFalse(self.arc.retire_replay(self.token, [1]))
        cur2 = RecordingSink()
        self.assertTrue(self.arc.copy_payload('ST-1', 1, cur2))
        self.assertEqual(cur2.value(), self.calibrated)

        # Release the blocked receiver; the selected old-version pack finishes.
        pausing.release.set()
        thread.join(60)
        self.assertFalse(thread.is_alive())
        self.assertNotIn('error', outcome, outcome.get('error'))
        bid = outcome['bid']
        self.assertIsInstance(bid, str) and self.assertTrue(bid)
        plain0.flush(); plain0.close()
        plain2.flush(); plain2.close()
        pausing.close()
        for path in paths:
            self.assertEqual(path.stat().st_size,
                             69 + 4 * MIB + 32, msg=str(path))

        # Every one of the three 2-of-3 groups reconstructs the ORIGINAL
        # version selected when the pack started.
        import itertools
        for i, j in itertools.combinations(range(3), 2):
            sink = RecordingSink()
            ok = restore_observation(
                bid, [str(paths[i]), str(paths[j])], sink,
                str(self.tmp / 'scratch'))
            self.assertTrue(ok, 'pair %d,%d' % (i, j))
            self.assertEqual(sink.value(), self.payload,
                             'pair %d,%d delivered a different version' % (i, j))

        # A brand-new pack from the reopened archive carries the CURRENT bytes.
        reopened = FramedArchive(self.root, self.stations)
        new_dir = self.media / 'new-after-calib'
        new_dir.mkdir()
        new_paths = [new_dir / ('cur-v%d.vol' % i) for i in range(3)]
        handles = [open(p, 'wb') for p in new_paths]
        try:
            new_bid = reopened.pack_observation('ST-1', 1, handles)
        finally:
            for handle in handles:
                handle.close()
        self.assertTrue(new_bid)
        for i, j in itertools.combinations(range(3), 2):
            sink = RecordingSink()
            self.assertTrue(restore_observation(
                new_bid, [str(new_paths[i]), str(new_paths[j])], sink,
                str(self.tmp / 'scratch2')))
            self.assertEqual(sink.value(), self.calibrated)


class CalibrateCrashTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.root = self.tmp / 'crash'
        self.stations = ['ST-1']
        self.arc = FramedArchive(self.root, self.stations)
        self.payload = make_8mib_payload(seed=31)
        self.assertEqual(ingest_bytes(
            self.arc, observation('ST-1', 1, self.payload),
            chunk=4096, seed=33), [(1, 'accepted')])
        self.token, _ = self.arc.begin_replay('ST-1')
        # A large edit widens the write window without exceeding the cap.
        self.edits = [(0, b'K' * (128 * 1024 - 64)),
                      (MAX_PAYLOAD_BYTES - 64, b'Z' * 64)]
        self.expected = calibrated_expected(self.payload, self.edits)
        self.ctx = mp.get_context('fork')

    def tearDown(self):
        self._tmp.cleanup()

    def test_killed_calibration_leaves_complete_old_or_new(self):
        result_path = self.tmp / 'calib-result.json'
        proc = self.ctx.Process(
            target=calibrate_worker,
            args=(str(self.root), self.stations, self.token, 1,
                  self.edits, str(result_path)))
        proc.start()
        try:
            # Kill as soon as the pid-tagged metadata temp exists and has
            # bytes (the commit writes the new meta there first).
            def temp_seen():
                files = list((self.root / '.tmp').glob('.meta-%d-*' % proc.pid))
                return bool(files) and files[0].stat().st_size > 0
            seen = wait_until(temp_seen, timeout=20)
            if seen:
                time.sleep(0.02)
            if proc.is_alive():
                os.kill(proc.pid, signal.SIGKILL)
            proc.join(20)
            self.assertIn(proc.exitcode, (-signal.SIGKILL, 0))
        finally:
            if proc.is_alive():
                os.kill(proc.pid, signal.SIGKILL)
                proc.join(10)

        # Reopen: dead-process temps are swept; state is complete either way.
        reopened = FramedArchive(self.root, self.stations)
        self.assertEqual(list((self.root / '.tmp').iterdir()), [])
        self.assertEqual(reopened._counts['ST-1'], 1)
        self.assertEqual(reopened._bytes_used['ST-1'], MAX_PAYLOAD_BYTES)

        sink = RecordingSink()
        self.assertTrue(reopened.copy_payload('ST-1', 1, sink))
        current = sink.value()
        if proc.exitcode == 0 and result_path.exists():
            result = json.loads(result_path.read_text())
            self.assertEqual(result.get('ok'), True, result)
            self.assertEqual(current, self.expected)
            current_is_new = True
        else:
            # Killed before confirmation: the complete old version must be
            # the only visible current bytes (a torn mix would fail equality).
            self.assertIn(current, (self.payload, self.expected))
            current_is_new = current == self.expected
        self.assertEqual(len(current), MAX_PAYLOAD_BYTES)

        total_dedup, _ = directory_bytes_dedup(self.root)
        self.assertLessEqual(total_dedup,
                             MAX_PAYLOAD_BYTES + SPACE_SLACK,
                             'post-crash dedup %d' % total_dedup)

        # The old replay is still valid and always serves pre-calibration bytes.
        old = RecordingSink()
        self.assertTrue(reopened.copy_replay(self.token, 1, old))
        self.assertEqual(old.value(), self.payload)

        # New transports packed from the reopened archive restore the current
        # version (whichever complete side the commit settled on).
        media = self.tmp / 'crash-vols'
        media.mkdir()
        paths = [media / ('c-v%d.vol' % i) for i in range(3)]
        handles = [open(p, 'wb') for p in paths]
        bid = reopened.pack_observation('ST-1', 1, handles)
        for handle in handles:
            handle.close()
        self.assertTrue(bid)
        import itertools
        for i, j in itertools.combinations(range(3), 2):
            rsink = RecordingSink()
            self.assertTrue(restore_observation(
                bid, [str(paths[i]), str(paths[j])], rsink,
                str(self.tmp / 'scratch')))
            self.assertEqual(rsink.value(), current)

    def test_dead_pid_partial_meta_temp_is_reclaimed(self):
        # Simulate a calibration killed while writing its metadata temp.
        junk = b'{"version":3,"rid":"partial","calib":{"edits":[' + b'x' * 4096
        stale = self.root / '.tmp' / ('.meta-4194300-' + 'a' * 32 + '.tmp')
        stale.write_bytes(junk)
        self.assertFalse(_pid_alive_safe(4194300))
        reopened = FramedArchive(self.root, self.stations)
        self.assertFalse(stale.exists())
        sink = RecordingSink()
        self.assertTrue(reopened.copy_payload('ST-1', 1, sink))
        self.assertEqual(sink.value(), self.payload)
        total_dedup, _ = directory_bytes_dedup(self.root)
        self.assertLessEqual(total_dedup, MAX_PAYLOAD_BYTES + SPACE_SLACK)


def _pid_alive_safe(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


class CalibrateChainedReplayTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name) / 'chain'
        self.arc = FramedArchive(self.root, ['ST-1'])
        self.payload = bytes((i * 71 + 5) & 0xFF for i in range(300000))
        self.assertEqual(ingest_bytes(
            self.arc, observation('ST-1', 1, self.payload), chunk=1000),
            [(1, 'accepted')])

    def tearDown(self):
        self._tmp.cleanup()

    def test_replay_after_calibration_pins_calibrated_version(self):
        t1, _ = self.arc.begin_replay('ST-1')
        e1 = [(0, b'FIRST-HEAD'), (len(self.payload) - 10, b'FIRST-TAIL')]
        q1 = calibrated_expected(self.payload, e1)
        self.assertTrue(self.arc.calibrate_replay(t1, 1, e1))
        old1 = RecordingSink()
        self.assertTrue(self.arc.copy_replay(t1, 1, old1))
        self.assertEqual(old1.value(), self.payload)
        self.assertTrue(self.arc.end_replay(t1))

        # A fresh replay now pins the calibrated current version via the
        # overlay pin representation.
        t2, seqs = self.arc.begin_replay('ST-1')
        self.assertEqual(seqs, (1,))
        pinned = RecordingSink()
        self.assertTrue(self.arc.copy_replay(t2, 1, pinned))
        self.assertEqual(pinned.value(), q1)

        # Calibrate again through the new replay; the second edit overlaps a
        # first-layer range and adds a new one.
        e2 = [(0, b'SECOND-HEAD'), (12345, b'NEW-MIDDLE')]
        q2 = calibrated_expected(q1, e2)
        self.assertTrue(self.arc.calibrate_replay(t2, 1, e2))
        cur = RecordingSink()
        self.assertTrue(self.arc.copy_payload('ST-1', 1, cur))
        self.assertEqual(cur.value(), q2)
        # The t2 batch remains frozen at q1.
        frozen = RecordingSink()
        self.assertTrue(self.arc.copy_replay(t2, 1, frozen))
        self.assertEqual(frozen.value(), q1)
        # t2's rid no longer matches; retirement fails and removes nothing.
        self.assertFalse(self.arc.retire_replay(t2, [1]))
        cur2 = RecordingSink()
        self.assertTrue(self.arc.copy_payload('ST-1', 1, cur2))
        self.assertEqual(cur2.value(), q2)
        self.assertEqual(self.arc._counts['ST-1'], 1)
        self.assertEqual(self.arc._bytes_used['ST-1'], len(self.payload))
        self.assertTrue(self.arc.end_replay(t2))


class CalibrateMemoryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name) / 'memcal'
        self.arc = FramedArchive(self.root, ['MEM'])
        self.payload = make_8mib_payload(seed=41)
        self.assertEqual(ingest_bytes(
            self.arc, observation('MEM', 1, self.payload),
            chunk=4096, seed=42), [(1, 'accepted')])
        token, _ = self.arc.begin_replay('MEM')
        self.edits = [
            (0, b'MEM-CAL-HEAD' + b'\x07' * (8192 - len(b'MEM-CAL-HEAD'))),
            (MAX_PAYLOAD_BYTES - 8192,
             b'\x08' * (8192 - len(b'MEM-CAL-TAIL')) + b'MEM-CAL-TAIL'),
        ]
        self.expected = calibrated_expected(self.payload, self.edits)
        self.assertTrue(self.arc.calibrate_replay(token, 1, self.edits))
        self.media = Path(self._tmp.name) / 'vols'
        self.media.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def test_calibrated_copy_and_pack_peak_under_2mib(self):
        sink = CountingSink()
        tracemalloc.start()
        try:
            self.assertTrue(self.arc.copy_payload('MEM', 1, sink))
            _, peak_copy = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(sink.bytes_written, MAX_PAYLOAD_BYTES)
        self.assertLessEqual(peak_copy, MEM_LIMIT, 'copy peak %d' % peak_copy)

        paths = [self.media / ('m-v%d.vol' % i) for i in range(3)]
        handles = [open(p, 'wb') for p in paths]
        tracemalloc.start()
        try:
            bid = self.arc.pack_observation('MEM', 1, handles)
            _, peak_pack = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        for handle in handles:
            handle.close()
        self.assertTrue(bid)
        self.assertLessEqual(peak_pack, MEM_LIMIT, 'pack peak %d' % peak_pack)
        for path in paths:
            self.assertEqual(path.stat().st_size, 69 + 4 * MIB + 32)

        import itertools
        for i, j in itertools.combinations(range(3), 2):
            check = RecordingSink()
            self.assertTrue(restore_observation(
                bid, [str(paths[i]), str(paths[j])], check,
                str(Path(self._tmp.name) / 'scratch')))
            self.assertEqual(check.value(), self.expected)


if __name__ == '__main__':
    unittest.main(verbosity=2)
