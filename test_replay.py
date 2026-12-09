"""Tests for the replay-pinning extension of ``FramedArchive``.

Covers the ``begin_replay`` / ``copy_replay`` / ``retire_replay`` /
``end_replay`` contract, the blocked-receiver concurrency requirement,
cross-process durability with SIGKILL recovery, the tracemalloc bounds and
the headline acceptance scenario from the task description.
"""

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

from cbor_stream import (
    FramedArchive,
    MAX_PAYLOAD_BYTES,
    MAX_RECORDS_PER_STATION,
    STREAM_CHUNK,
)
from test_framed_archive import (
    CountingSink,
    RecordingSink,
    ShortReadStream,
    observation,
)

MIB = 1024 * 1024

# Payloads used by the headline scenario.
X_OLD = b'X-old-record-bytes-' * 10000          # 190 KiB, seq 1 (paused copy)
X_NEW = b'X-new-content-after-retire!' * 8000  # changed content, seq 1
Y_OLD = b'Y-same-bytes-every-time-' * 6000      # 126 KiB, seq 2
Z_OLD = b'Z-untouched-original'                # seq 3


def ingest_bytes(archive, data, chunk=4096, seed=None):
    stream = ShortReadStream(data, chunk=chunk, seed=seed)
    return list(archive.ingest(stream))


def directory_bytes_dedup(root):
    """Sum regular-file sizes once per (device, inode)."""
    seen = set()
    total = 0
    naive = 0
    for path in Path(root).rglob('*'):
        try:
            st = path.stat()
        except OSError:
            continue
        if not path.is_file():
            continue
        naive += st.st_size
        ident = (st.st_dev, st.st_ino)
        if ident not in seen:
            seen.add(ident)
            total += st.st_size
    return total, naive


def wait_until(predicate, timeout=15.0, interval=0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


class PausingSink:
    """Sink whose first write blocks until ``release`` is set."""

    def __init__(self, block_on_first=True, hold=30.0):
        self.parts = []
        self.started = threading.Event()
        self.release = threading.Event()
        self.write_count = 0
        self.block_on_first = block_on_first
        self.hold = hold

    def write(self, data):
        self.parts.append(bytes(data))
        self.write_count += 1
        if self.block_on_first and self.write_count == 1:
            self.started.set()
            if not self.release.wait(self.hold):
                raise RuntimeError('PausingSink was not released in time')
        return len(data)

    def value(self):
        return b''.join(self.parts)


# ---------------------------------------------------------------------------
# Top-level worker targets (forked by multiprocessing; must be module level)
# ---------------------------------------------------------------------------

class FdStream:
    """Non-buffering blocking byte stream backed by a raw pipe fd."""

    def __init__(self, fd):
        self.fd = fd

    def read(self, size=-1):
        if size is None or size < 0:
            size = STREAM_CHUNK
        return os.read(self.fd, size)


def crash_writer_worker(root, stations, read_fd):
    arc = FramedArchive(root, list(stations))
    list(arc.ingest(FdStream(read_fd)))


def begin_worker(root, stations, station, result_path):
    arc = FramedArchive(root, list(stations))
    token, seqs = arc.begin_replay(station)
    Path(result_path).write_text(
        json.dumps({'token': token, 'seqs': list(seqs)}), encoding='utf-8')


class ReplayApiTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name) / 'archive'
        self.stations = ['ST-1', 'NODE_2']
        self.arc = FramedArchive(self.root, self.stations)

    def tearDown(self):
        self._tmp.cleanup()

    def reopen(self, stations=None):
        return FramedArchive(self.root, self.stations if stations is None else stations)

    def fill_station_count_limited(self, station='ST-1', stop=MAX_RECORDS_PER_STATION):
        frames = b''.join(
            observation(station, i, bytes([i & 0xFF]) * 4)
            for i in range(1, stop + 1))
        results = ingest_bytes(self.arc, frames, chunk=64)
        self.assertEqual(len(results), stop)
        self.assertTrue(all(status == 'accepted' for _, status in results))

    # -- begin / batch shape ------------------------------------------------

    def test_begin_returns_sorted_tuple_of_all_current_seqs(self):
        data = b''.join([
            observation('ST-1', 5, b'five'),
            observation('ST-1', 1, b'one'),
            observation('ST-1', 3, b'three'),
        ])
        self.assertEqual(ingest_bytes(self.arc, data),
                         [(1, 'accepted'), (2, 'accepted'), (3, 'accepted')])
        token, seqs = self.arc.begin_replay('ST-1')
        self.assertIsInstance(token, str)
        self.assertRegex(token, r'^rp_[0-9a-f]{32}$')
        self.assertIsInstance(seqs, tuple)
        self.assertEqual(seqs, (1, 3, 5))
        # Token is a plain saveable string and the batch doc is on disk.
        doc = json.loads((self.root / 'replays' / token / 'replay.json').read_text())
        self.assertEqual(doc['station'], 'ST-1')
        self.assertEqual(doc['seqs'], [1, 3, 5])
        self.assertEqual(sorted(doc['records'], key=int), ['1', '3', '5'])

    def test_begin_unknown_station_raises_value_error(self):
        with self.assertRaises(ValueError):
            self.arc.begin_replay('GHOST')
        with self.assertRaises(ValueError):
            self.arc.begin_replay('bad.id')

    def test_only_one_active_replay_per_station(self):
        self.fill_station_count_limited()
        token1, _ = self.arc.begin_replay('ST-1')
        with self.assertRaises(ValueError):
            self.arc.begin_replay('ST-1')
        # Another registered station is independent.
        token2, seqs2 = self.arc.begin_replay('NODE_2')
        self.assertEqual(seqs2, ())
        self.assertNotEqual(token1, token2)
        # Ending the batch allows a fresh replay of the current state.
        self.assertTrue(self.arc.end_replay(token1))
        token3, seqs3 = self.arc.begin_replay('ST-1')
        self.assertNotEqual(token3, token1)
        self.assertEqual(len(seqs3), MAX_RECORDS_PER_STATION)
        self.assertTrue(self.arc.end_replay(token3))
        self.assertTrue(self.arc.end_replay(token2))

    def test_begin_on_empty_station_pins_empty_batch(self):
        token, seqs = self.arc.begin_replay('NODE_2')
        self.assertEqual(seqs, ())
        self.assertFalse(self.arc.copy_replay(token, 1, RecordingSink()))
        self.assertFalse(self.arc.retire_replay(token, [1]))
        self.assertTrue(self.arc.end_replay(token))

    # -- copy_replay --------------------------------------------------------

    def test_copy_replay_delivers_pinned_bytes_and_false_cases_write_nothing(self):
        payloads = {1: X_OLD, 2: Y_OLD, 3: Z_OLD}
        data = b''.join(observation('ST-1', s, p) for s, p in payloads.items())
        self.assertEqual(ingest_bytes(self.arc, data, chunk=100),
                         [(i + 1, 'accepted') for i in range(3)])
        token, seqs = self.arc.begin_replay('ST-1')
        self.assertEqual(seqs, (1, 2, 3))

        for seq, payload in payloads.items():
            sink = RecordingSink()
            self.assertTrue(self.arc.copy_replay(token, seq, sink))
            self.assertEqual(sink.value(), payload)

        bad_calls = [
            ('not-a-token', 1),
            ('rp_' + 'z' * 32, 1),          # well-formed but unknown
            (token, 4),                     # not in batch
            (token, 0),                     # never stored
            (token, -1),
            (token, '1'),
            (token, 1.0),
            (token, True),
            (token, 2 ** 64),
        ]
        for bad_token, bad_seq in bad_calls:
            sink = RecordingSink()
            self.assertFalse(
                self.arc.copy_replay(bad_token, bad_seq, sink),
                msg=(bad_token, bad_seq))
            self.assertEqual(sink.written, 0, msg=(bad_token, bad_seq))

        # Ended token is rejected.
        self.assertTrue(self.arc.end_replay(token))
        sink = RecordingSink()
        self.assertFalse(self.arc.copy_replay(token, 1, sink))
        self.assertEqual(sink.written, 0)

    def test_records_ingested_after_begin_do_not_join_batch(self):
        self.assertEqual(ingest_bytes(self.arc, observation('ST-1', 1, b'old')),
                         [(1, 'accepted')])
        token, seqs = self.arc.begin_replay('ST-1')
        self.assertEqual(seqs, (1,))
        self.assertEqual(ingest_bytes(self.arc, observation('ST-1', 2, b'new')),
                         [(1, 'accepted')])
        sink = RecordingSink()
        self.assertFalse(self.arc.copy_replay(token, 2, sink))
        self.assertEqual(sink.written, 0)
        old = RecordingSink()
        self.assertTrue(self.arc.copy_replay(token, 1, old))
        self.assertEqual(old.value(), b'old')

    def test_copy_replay_works_from_reopened_archive(self):
        self.assertEqual(ingest_bytes(self.arc, observation('ST-1', 7, X_OLD)),
                         [(1, 'accepted')])
        token, _ = self.arc.begin_replay('ST-1')
        reopened = self.reopen()
        sink = RecordingSink()
        self.assertTrue(reopened.copy_replay(token, 7, sink))
        self.assertEqual(sink.value(), X_OLD)

    # -- retire validation --------------------------------------------------

    def test_retire_replay_argument_validation(self):
        self.assertEqual(ingest_bytes(self.arc, observation('ST-1', 1, b'a')),
                         [(1, 'accepted')])
        token, _ = self.arc.begin_replay('ST-1')

        invalid_batches = [
            [],
            [1, 1],
            [1, 2],                 # 2 not in batch
            [-1],
            ['1'],
            [1.5],
            [True],
            [2 ** 64],
            list(range(1, 130)),    # 129 seqs
            None,
            'not-a-list',
        ]
        for batch in invalid_batches:
            self.assertFalse(self.arc.retire_replay(token, batch), msg=batch)

        # Invalid token.
        self.assertFalse(self.arc.retire_replay('bogus', [1]))
        # Nothing changed: the record and quota are intact.
        sink = RecordingSink()
        self.assertTrue(self.arc.copy_payload('ST-1', 1, sink))
        self.assertEqual(sink.value(), b'a')
        self.assertEqual(self.arc._counts['ST-1'], 1)
        self.assertEqual(self.arc._bytes_used['ST-1'], 1)
        # The batch is still usable.
        rsink = RecordingSink()
        self.assertTrue(self.arc.copy_replay(token, 1, rsink))
        self.assertEqual(rsink.value(), b'a')

    def test_retire_is_all_or_nothing_and_frees_quota(self):
        payloads = {i: bytes([i & 0xFF]) * 8 for i in range(1, 6)}
        data = b''.join(observation('ST-1', i, p) for i, p in payloads.items())
        self.assertEqual(ingest_bytes(self.arc, data),
                         [(i + 1, 'accepted') for i in range(5)])
        token, _ = self.arc.begin_replay('ST-1')

        # Batch containing one mismatched (not-batch) seq changes nothing.
        self.assertFalse(self.arc.retire_replay(token, [1, 99]))
        for seq in range(1, 6):
            sink = RecordingSink()
            self.assertTrue(self.arc.copy_payload('ST-1', seq, sink))
            self.assertEqual(sink.value(), payloads[seq])
        self.assertEqual(self.arc._counts['ST-1'], 5)

        # Retire [2, 4] for real.
        self.assertTrue(self.arc.retire_replay(token, [2, 4]))
        self.assertEqual(self.arc._counts['ST-1'], 3)
        self.assertEqual(self.arc._bytes_used['ST-1'], 8 * 3)
        for gone in (2, 4):
            self.assertFalse(self.arc.copy_payload('ST-1', gone, RecordingSink()))
            # Replay still serves the pinned original bytes.
            rsink = RecordingSink()
            self.assertTrue(self.arc.copy_replay(token, gone, rsink))
            self.assertEqual(rsink.value(), payloads[gone])
        for kept in (1, 3, 5):
            sink = RecordingSink()
            self.assertTrue(self.arc.copy_payload('ST-1', kept, sink))
            self.assertEqual(sink.value(), payloads[kept])

        # Retiring an already-retired seq fails and leaves the rest untouched.
        self.assertFalse(self.arc.retire_replay(token, [2, 3]))
        sink3 = RecordingSink()
        self.assertTrue(self.arc.copy_payload('ST-1', 3, sink3))
        self.assertEqual(sink3.value(), payloads[3])

    def test_byte_identical_reingest_is_a_new_record_and_blocks_retire(self):
        payload = b'same-bytes-forever' * 100
        self.assertEqual(ingest_bytes(self.arc, observation('ST-1', 1, payload)),
                         [(1, 'accepted')])
        token, _ = self.arc.begin_replay('ST-1')

        # Retire the original version, then re-ingest identical bytes: the
        # new admission is accepted as a fresh record (not a duplicate).
        self.assertTrue(self.arc.retire_replay(token, [1]))
        self.assertEqual(ingest_bytes(self.arc, observation('ST-1', 1, payload)),
                         [(1, 'accepted')])
        sink = RecordingSink()
        self.assertTrue(self.arc.copy_payload('ST-1', 1, sink))
        self.assertEqual(sink.value(), payload)

        # The old batch cannot retire the new incarnation.
        self.assertFalse(self.arc.retire_replay(token, [1]))
        # Old replay bytes remain available from the pin.
        old = RecordingSink()
        self.assertTrue(self.arc.copy_replay(token, 1, old))
        self.assertEqual(old.value(), payload)
        # Ending the batch releases the pin; current record stays readable.
        self.assertTrue(self.arc.end_replay(token))
        self.assertTrue(self.arc.copy_payload('ST-1', 1, RecordingSink()))

    def test_retire_all_128_then_quota_is_reusable(self):
        self.fill_station_count_limited()
        token, seqs = self.arc.begin_replay('ST-1')
        self.assertEqual(len(seqs), 128)
        self.assertTrue(self.arc.retire_replay(token, list(seqs)))
        self.assertEqual(self.arc._counts['ST-1'], 0)
        self.assertEqual(self.arc._bytes_used['ST-1'], 0)
        # Every pinned record is still replayable.
        sink = CountingSink()
        for seq in seqs:
            self.assertTrue(self.arc.copy_replay(token, seq, sink))
        self.assertEqual(sink.bytes_written, 128 * 4)
        # Freed count quota accepts a brand-new identity at a reused seq.
        self.assertEqual(ingest_bytes(self.arc, observation('ST-1', 1, b'new')),
                         [(1, 'accepted')])
        self.assertTrue(self.arc.end_replay(token))

    def test_end_replay_unknown_and_double_end_return_false(self):
        token, _ = self.arc.begin_replay('ST-1')
        self.assertTrue(self.arc.end_replay(token))
        self.assertFalse(self.arc.end_replay(token))
        self.assertFalse(self.arc.end_replay('rp_' + '0' * 32))
        self.assertFalse(self.arc.end_replay(''))


class ReplayConcurrencyAndDurabilityTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name) / 'archive'
        self.stations = ['ST-1']
        self.arc = FramedArchive(self.root, self.stations)

    def tearDown(self):
        self._tmp.cleanup()

    def test_blocked_replay_copy_does_not_block_retire_or_ingest(self):
        data = b''.join([
            observation('ST-1', 1, X_OLD),
            observation('ST-1', 2, Y_OLD),
            observation('ST-1', 3, Z_OLD),
        ])
        self.assertEqual(ingest_bytes(self.arc, data, chunk=4096),
                         [(1, 'accepted'), (2, 'accepted'), (3, 'accepted')])
        token, _ = self.arc.begin_replay('ST-1')

        # A reader process/instance that was already open before any change
        # and keeps its archive object alive throughout the scenario.
        reader = FramedArchive(self.root, self.stations)
        before1 = RecordingSink()
        self.assertTrue(reader.copy_payload('ST-1', 1, before1))
        self.assertEqual(before1.value(), X_OLD)

        sink = PausingSink()
        outcome = {}

        def replay_worker():
            try:
                outcome['ok'] = self.arc.copy_replay(token, 1, sink)
            except BaseException as exc:  # pragma: no cover - diagnostic
                outcome['error'] = exc

        thread = threading.Thread(target=replay_worker)
        thread.start()
        self.assertTrue(sink.started.wait(10))
        self.assertTrue(thread.is_alive())

        # Retire two records while the replay stream is blocked.
        self.assertTrue(self.arc.retire_replay(token, [1, 2]))
        # Current reads reflect retirement immediately.
        self.assertFalse(self.arc.copy_payload('ST-1', 1, RecordingSink()))
        self.assertFalse(self.arc.copy_payload('ST-1', 2, RecordingSink()))
        # Re-ingest at the original seqs while the old replay is still stuck.
        self.assertEqual(
            ingest_bytes(self.arc, observation('ST-1', 1, X_NEW)),
            [(1, 'accepted')])
        self.assertEqual(
            ingest_bytes(self.arc, observation('ST-1', 2, Y_OLD)),
            [(1, 'accepted')])
        # A rejected mixed batch must not touch the unretired seq 3.
        self.assertFalse(self.arc.retire_replay(token, [2, 3]))
        z = RecordingSink()
        self.assertTrue(self.arc.copy_payload('ST-1', 3, z))
        self.assertEqual(z.value(), Z_OLD)

        # The reader that was open before the changes observes them on its
        # subsequent copy_payload calls (no reopen, no cache).
        cur1 = RecordingSink()
        self.assertTrue(reader.copy_payload('ST-1', 1, cur1))
        self.assertEqual(cur1.value(), X_NEW)
        cur2 = RecordingSink()
        self.assertTrue(reader.copy_payload('ST-1', 2, cur2))
        self.assertEqual(cur2.value(), Y_OLD)
        self.assertFalse(reader.copy_payload('ST-1', 999, RecordingSink()))

        # The blocked replay is still alive and holds no commit lock.
        self.assertTrue(thread.is_alive())
        sink.release.set()
        thread.join(15)
        self.assertFalse(thread.is_alive())
        self.assertEqual(outcome.get('ok'), True, outcome.get('error'))
        self.assertEqual(sink.value(), X_OLD)

        # Ending works after the reader finished; token is dead everywhere.
        self.assertTrue(self.arc.end_replay(token))
        self.assertFalse(reader.copy_replay(token, 1, RecordingSink()))
        self.assertTrue(self.arc.copy_payload('ST-1', 1, RecordingSink()))

    def test_replay_state_and_usage_survive_reopen_after_retire(self):
        payloads = {i: (b'p%03d-' % i) * 200 for i in range(1, 7)}
        data = b''.join(observation('ST-1', i, p) for i, p in payloads.items())
        self.assertEqual(ingest_bytes(self.arc, data),
                         [(i + 1, 'accepted') for i in range(6)])
        token, seqs = self.arc.begin_replay('ST-1')
        self.assertTrue(self.arc.retire_replay(token, [2, 5]))

        reopened = FramedArchive(self.root, self.stations)
        self.assertEqual(reopened._counts['ST-1'], 4)
        self.assertEqual(reopened._bytes_used['ST-1'],
                         sum(len(payloads[i]) for i in (1, 3, 4, 6)))
        for seq in (2, 5):
            rsink = RecordingSink()
            self.assertTrue(reopened.copy_replay(token, seq, rsink))
            self.assertEqual(rsink.value(), payloads[seq])
            self.assertFalse(reopened.copy_payload('ST-1', seq, RecordingSink()))
        for seq in (1, 3, 4, 6):
            csink = RecordingSink()
            self.assertTrue(reopened.copy_payload('ST-1', seq, csink))
            self.assertEqual(csink.value(), payloads[seq])
        # The active replay is still recognized as blocking a new begin.
        with self.assertRaises(ValueError):
            reopened.begin_replay('ST-1')
        self.assertTrue(reopened.end_replay(token))
        self.assertFalse(reopened.copy_replay(token, 1, RecordingSink()))


class CrossProcessAndCrashTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name) / 'archive'
        self.stations = ['ST-1']
        self.arc = FramedArchive(self.root, self.stations)
        self.ctx = mp.get_context('fork')

    def tearDown(self):
        self._tmp.cleanup()

    def _spawn_crash_writer(self, partial_frame_prefix):
        rfd, wfd = os.pipe()
        proc = self.ctx.Process(
            target=crash_writer_worker,
            args=(str(self.root), self.stations, rfd))
        proc.start()
        os.close(rfd)
        # Write the partial frame (pipe back-pressure paces the writer).
        # The write end stays open in the parent; the caller kills the child
        # and closes wfd after reaping.
        view = memoryview(partial_frame_prefix)
        while view:
            written = os.write(wfd, view)
            view = view[written:]
        return proc, wfd

    def test_begin_in_other_process_is_usable_after_reopen(self):
        self.assertEqual(ingest_bytes(
            self.arc, observation('ST-1', 1, X_OLD)), [(1, 'accepted')])
        result_path = Path(self._tmp.name) / 'begin-result.json'
        proc = self.ctx.Process(
            target=begin_worker,
            args=(str(self.root), self.stations, 'ST-1', str(result_path)))
        proc.start()
        proc.join(15)
        self.assertEqual(proc.exitcode, 0)
        result = json.loads(result_path.read_text())
        token = result['token']
        self.assertEqual(result['seqs'], [1])

        # The parent process, with a fresh archive object, uses the token.
        reopened = FramedArchive(self.root, self.stations)
        sink = RecordingSink()
        self.assertTrue(reopened.copy_replay(token, 1, sink))
        self.assertEqual(sink.value(), X_OLD)
        # Retire/end driven from the parent process are durable too.
        self.assertTrue(reopened.retire_replay(token, [1]))
        self.assertTrue(reopened.end_replay(token))
        self.assertFalse(reopened.copy_replay(token, 1, RecordingSink()))

    def test_killed_writer_partial_frame_is_reclaimed_and_state_matches(self):
        # Fill the station to the 128-record count limit.
        frames = b''.join(
            observation('ST-1', i, bytes([i & 0xFF]) * 4)
            for i in range(1, MAX_RECORDS_PER_STATION + 1))
        self.assertEqual(ingest_bytes(self.arc, frames, chunk=64),
                         [(i + 1, 'accepted') for i in range(128)])
        token, _ = self.arc.begin_replay('ST-1')

        # A legal frame for seq 200 with a large payload is only partly sent.
        big_payload = b'W' * (300 * 1024)
        frame = observation('ST-1', 200, big_payload)
        prefix = frame[:4 + 33 + 120 * 1024]  # header + CBOR prefix + 120 KiB
        proc, wfd = self._spawn_crash_writer(prefix)
        try:
            self.assertTrue(wait_until(
                lambda: bool(list((self.root / '.tmp').glob('.spool-%d-*' % proc.pid)))
                and (list((self.root / '.tmp').glob('.spool-%d-*' % proc.pid))[0].stat().st_size > 0),
                timeout=15))
            # Let the child spool a good chunk, then kill it hard.
            time.sleep(0.2)
            os.kill(proc.pid, signal.SIGKILL)
            proc.join(10)
            self.assertEqual(proc.exitcode, -signal.SIGKILL)
        finally:
            os.close(wfd)

        # Reopen: recovery sweeps the dead writer's spool and rebuilds state.
        reopened = FramedArchive(self.root, self.stations)
        self.assertEqual(list((self.root / '.tmp').iterdir()), [])
        self.assertFalse(reopened.copy_payload('ST-1', 200, RecordingSink()))
        self.assertFalse((self.root / 'records' / 'ST-1' / '200').exists())
        self.assertEqual(reopened._counts['ST-1'], MAX_RECORDS_PER_STATION)
        # The unfinished replay is still present and readable.
        rsink = RecordingSink()
        self.assertTrue(reopened.copy_replay(token, 1, rsink))
        self.assertEqual(rsink.value(), bytes([1]) * 4)
        self.assertTrue(reopened.end_replay(token))

        total_dedup, total_naive = directory_bytes_dedup(self.root)
        self.assertLessEqual(total_dedup, 10 * MIB,
                             'dedup total %d' % total_dedup)
        self.assertLessEqual(total_naive, 10 * MIB,
                             'naive total %d' % total_naive)

    def test_ten_mib_cap_with_eight_mib_current_and_killed_large_spool(self):
        # One 8 MiB current record exhausts the station byte budget.
        current = b'A' * MAX_PAYLOAD_BYTES
        self.assertEqual(ingest_bytes(
            self.arc, observation('ST-1', 1, current),
            chunk=4096, seed=9), [(1, 'accepted')])
        token, seqs = self.arc.begin_replay('ST-1')
        self.assertEqual(seqs, (1,))

        # Killed writer leaves a multi-MiB partial spool for another identity.
        crash_payload = b'B' * MAX_PAYLOAD_BYTES
        frame = observation('ST-1', 2, crash_payload)
        prefix = frame[:4 + 33 + 6 * MIB]
        proc, wfd = self._spawn_crash_writer(prefix)
        try:
            def spool_big():
                files = list((self.root / '.tmp').glob('.spool-%d-*' % proc.pid))
                return bool(files) and files[0].stat().st_size >= 5 * MIB
            self.assertTrue(wait_until(spool_big, timeout=30))
            os.kill(proc.pid, signal.SIGKILL)
            proc.join(10)
            self.assertEqual(proc.exitcode, -signal.SIGKILL)
        finally:
            os.close(wfd)

        # Before recovery the interrupted spool is still on disk; reopen reclaims.
        reopened = FramedArchive(self.root, self.stations)
        self.assertEqual(list((self.root / '.tmp').iterdir()), [])
        self.assertFalse(reopened.copy_payload('ST-1', 2, RecordingSink()))
        self.assertEqual(reopened._bytes_used['ST-1'], MAX_PAYLOAD_BYTES)

        # Ending the last replay releases the pinned hard link.
        self.assertTrue(self.arc.end_replay(token))
        self.assertFalse(self.arc.copy_replay(token, 1, RecordingSink()))
        sink = RecordingSink()
        self.assertTrue(self.arc.copy_payload('ST-1', 1, sink))
        self.assertEqual(sink.value(), current)

        total_dedup, total_naive = directory_bytes_dedup(self.root)
        self.assertLessEqual(total_dedup, 10 * MIB,
                             'dedup total %d' % total_dedup)
        self.assertLessEqual(total_naive, 10 * MIB,
                             'naive total %d' % total_naive)
        # Nothing replay-related remains.
        self.assertEqual(list((self.root / 'replays').iterdir()), [])


class ReplayMemoryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name) / 'memreplay'
        self.arc = FramedArchive(self.root, ['MEM'])

    def tearDown(self):
        self._tmp.cleanup()

    def test_begin_and_copy_replay_peak_allocations_under_2mib(self):
        payload = bytes((i * 131 + 17) & 0xFF for i in range(MAX_PAYLOAD_BYTES))
        results = ingest_bytes(self.arc, observation('MEM', 1, payload),
                               chunk=4096, seed=5)
        self.assertEqual(results, [(1, 'accepted')])

        tracemalloc.start()
        try:
            token, seqs = self.arc.begin_replay('MEM')
            _, peak_begin = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(seqs, (1,))
        self.assertLessEqual(peak_begin, 2 * MIB,
                             'begin_replay peak %d bytes' % peak_begin)

        sink = CountingSink()
        tracemalloc.start()
        try:
            ok = self.arc.copy_replay(token, 1, sink)
            _, peak_copy = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertTrue(ok)
        self.assertEqual(sink.bytes_written, MAX_PAYLOAD_BYTES)
        self.assertLessEqual(peak_copy, 2 * MIB,
                             'copy_replay peak %d bytes' % peak_copy)

        check = RecordingSink()
        self.assertTrue(self.arc.copy_replay(token, 1, check))
        self.assertEqual(check.value(), payload)


class HeadlineAcceptanceTests(unittest.TestCase):
    """The end-to-end scenario spelled out in the task statement."""

    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name) / 'headline'
        self.stations = ['ST-1']
        self.arc = FramedArchive(self.root, self.stations)
        self.ctx = mp.get_context('fork')

    def tearDown(self):
        self._tmp.cleanup()

    def test_full_acceptance_scenario(self):
        # 1) Fill the station to the 128-record limit.  Seq 1 carries a large
        #    payload used by the paused replay copy; seq 2 is the same-content
        #    re-receive; seq 3 is the untouched original.
        frames = [observation('ST-1', 1, X_OLD),
                  observation('ST-1', 2, Y_OLD),
                  observation('ST-1', 3, Z_OLD)]
        frames += [observation('ST-1', i, bytes([i & 0xFF]) * 4)
                   for i in range(4, MAX_RECORDS_PER_STATION + 1)]
        results = ingest_bytes(self.arc, b''.join(frames), chunk=4096)
        self.assertEqual(len(results), 128)
        self.assertTrue(all(status == 'accepted' for _, status in results))

        # 2) Begin the fixed batch.
        token, seqs = self.arc.begin_replay('ST-1')
        self.assertEqual(seqs, tuple(range(1, 129)))

        # 3) Start the old-payload replay copy and pause inside the sink.
        sink = PausingSink()
        outcome = {}

        def replay_worker():
            try:
                outcome['ok'] = self.arc.copy_replay(token, 1, sink)
            except BaseException as exc:  # pragma: no cover
                outcome['error'] = repr(exc)

        copy_thread = threading.Thread(target=replay_worker)
        copy_thread.start()
        self.assertTrue(sink.started.wait(10))
        self.assertTrue(copy_thread.is_alive())

        # 4) Retire two records while the replay write is paused.
        self.assertTrue(self.arc.retire_replay(token, [1, 2]))

        # 5) Re-receive the original seqs: one changed content, one identical.
        self.assertEqual(ingest_bytes(self.arc, observation('ST-1', 1, X_NEW)),
                         [(1, 'accepted')])
        self.assertEqual(ingest_bytes(self.arc, observation('ST-1', 2, Y_OLD)),
                         [(1, 'accepted')])

        # 6) The old replay's attempt to retire the same-content NEW record
        #    plus one not-yet-retired original must be rejected wholesale.
        self.assertFalse(self.arc.retire_replay(token, [2, 3]))
        z_sink = RecordingSink()
        self.assertTrue(self.arc.copy_payload('ST-1', 3, z_sink))
        self.assertEqual(z_sink.value(), Z_OLD)

        # 7) A separate writer process is killed while its next frame is
        #    incomplete (seq 200, partially spooled).
        crash_payload = b'C' * (256 * 1024)
        crash_frame = observation('ST-1', 200, crash_payload)
        prefix = crash_frame[:4 + 33 + 96 * 1024]
        rfd, wfd = os.pipe()
        proc = self.ctx.Process(
            target=crash_writer_worker,
            args=(str(self.root), self.stations, rfd))
        proc.start()
        os.close(rfd)
        try:
            view = memoryview(prefix)
            while view:
                written = os.write(wfd, view)
                view = view[written:]
            self.assertTrue(wait_until(
                lambda: bool(list((self.root / '.tmp').glob('.spool-%d-*' % proc.pid)))
                and (list((self.root / '.tmp').glob('.spool-%d-*' % proc.pid))[0].stat().st_size > 0),
                timeout=15))
            time.sleep(0.2)
            os.kill(proc.pid, signal.SIGKILL)
            proc.join(10)
            self.assertEqual(proc.exitcode, -signal.SIGKILL)
        finally:
            os.close(wfd)

        # 8) Reopen and verify current records, usage and the old replay.
        reopened = FramedArchive(self.root, self.stations)
        self.assertEqual(list((self.root / '.tmp').iterdir()), [])
        self.assertFalse(reopened.copy_payload('ST-1', 200, RecordingSink()))
        self.assertEqual(reopened._counts['ST-1'], 128)

        cur1 = RecordingSink()
        self.assertTrue(reopened.copy_payload('ST-1', 1, cur1))
        self.assertEqual(cur1.value(), X_NEW)
        cur2 = RecordingSink()
        self.assertTrue(reopened.copy_payload('ST-1', 2, cur2))
        self.assertEqual(cur2.value(), Y_OLD)
        cur3 = RecordingSink()
        self.assertTrue(reopened.copy_payload('ST-1', 3, cur3))
        self.assertEqual(cur3.value(), Z_OLD)
        cur128 = RecordingSink()
        self.assertTrue(reopened.copy_payload('ST-1', 128, cur128))
        self.assertEqual(cur128.value(), bytes([128 & 0xFF]) * 4)

        old1 = RecordingSink()
        self.assertTrue(reopened.copy_replay(token, 1, old1))
        self.assertEqual(old1.value(), X_OLD)
        old2 = RecordingSink()
        self.assertTrue(reopened.copy_replay(token, 2, old2))
        self.assertEqual(old2.value(), Y_OLD)
        old3 = RecordingSink()
        self.assertTrue(reopened.copy_replay(token, 3, old3))
        self.assertEqual(old3.value(), Z_OLD)

        # 9) Release the blocked receiver; the paused replay delivers the
        #    original bytes in full.
        self.assertTrue(copy_thread.is_alive())
        sink.release.set()
        copy_thread.join(15)
        self.assertFalse(copy_thread.is_alive())
        self.assertEqual(outcome.get('ok'), True, outcome.get('error'))
        self.assertEqual(sink.value(), X_OLD)

        # 10) End the replay: old token is dead, current records stay readable,
        #     and the root stays within the 10 MiB cap.
        self.assertTrue(self.arc.end_replay(token))
        self.assertFalse(self.arc.copy_replay(token, 1, RecordingSink()))
        self.assertFalse(reopened.copy_replay(token, 2, RecordingSink()))
        self.assertTrue(self.arc.copy_payload('ST-1', 1, RecordingSink()))
        self.assertTrue(reopened.copy_payload('ST-1', 2, RecordingSink()))
        self.assertEqual(list((self.root / 'replays').iterdir()), [])

        total_dedup, total_naive = directory_bytes_dedup(self.root)
        self.assertLessEqual(total_dedup, 10 * MIB,
                             'dedup total %d bytes' % total_dedup)
        self.assertLessEqual(total_naive, 10 * MIB,
                             'naive total %d bytes' % total_naive)


if __name__ == '__main__':
    unittest.main(verbosity=2)
