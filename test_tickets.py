"""Tests for the retryable per-station intake ticket extension.

Covers ``FramedArchive.ingest_ticket`` / ``confirm_tickets``: ticket
ordering and the 32-receipt pending window, source-free replays of old
tickets, ordinary frame/stream error semantics, durable receipts across
reopen and SIGKILL (receipt and observation jointly visible or jointly
absent), the blocked-source concurrency requirement, retire gating of
ticketed observations and the two ``/proc/self/io`` resource budgets.
"""

import json
import multiprocessing as mp
import os
import signal
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import cbor_stream
from cbor_stream import (
    DecodeError,
    FramedArchive,
    MAX_PAYLOAD_BYTES,
    MAX_RECORDS_PER_STATION,
    TICKET_PENDING_WINDOW,
)
from test_framed_archive import (
    RecordingSink,
    ShortReadStream,
    framed,
    observation,
)
from test_replay import ingest_bytes, wait_until

MIB = 1024 * 1024
WCHAR_BUDGET = 8 * MIB + 512 * 1024
RCHAR_BUDGET = 64 * 1024


class ExplodingStream:
    """A source whose ``read`` must never be called."""

    def read(self, size=-1):
        raise AssertionError('this ticket path must not read the source')


class PausingStream:
    """Blocking stream that pauses on its first read until released."""

    def __init__(self, data, hold=30.0):
        self.data = bytes(data)
        self.pos = 0
        self.started = threading.Event()
        self.release = threading.Event()
        self.hold = hold

    def read(self, size=-1):
        if self.pos == 0:
            self.started.set()
            if not self.release.wait(self.hold):
                raise RuntimeError('PausingStream was not released in time')
        if self.pos >= len(self.data):
            return b''
        size = size if size and size > 0 else 4096
        part = self.data[self.pos:self.pos + min(size, 4096)]
        self.pos += len(part)
        return part


def io_counter(name):
    with open('/proc/self/io', 'rb') as handle:
        for line in handle:
            if line.startswith(name.encode() + b':'):
                return int(line.split()[1])
    raise RuntimeError('/proc/self/io has no %s' % name)


class TicketApiTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name) / 'archive'
        self.stations = ['ST-1', 'NODE_2']
        self.arc = FramedArchive(self.root, self.stations)

    def tearDown(self):
        self._tmp.cleanup()

    def reopen(self):
        return FramedArchive(self.root, self.stations)

    def ticket(self, station, number, frame, chunk=257):
        return self.arc.ingest_ticket(
            station, number, ShortReadStream(frame, chunk=chunk))

    # -- basic accepted / retry semantics ----------------------------------

    def test_first_ticket_accepts_and_retry_replays_without_source(self):
        frame = observation('ST-1', 42, b'ticket-payload')
        self.assertEqual(self.ticket('ST-1', 1, frame), ('accepted', 42))
        # Repeating the pending ticket replays the original result and never
        # touches the source.
        self.assertEqual(
            self.arc.ingest_ticket('ST-1', 1, ExplodingStream()),
            ('accepted', 42))
        # The receipt and the ticket marker in the record metadata exist.
        receipt = json.loads(
            (self.root / 'tickets' / 'ST-1' / 'r-1.json').read_text())
        self.assertEqual(receipt['ticket'], 1)
        self.assertEqual(receipt['seq'], 42)
        meta = json.loads(
            (self.root / 'records' / 'ST-1' / '42' / 'meta.json').read_text())
        self.assertEqual(meta['ticket'], {'station': 'ST-1', 'n': 1})
        sink = RecordingSink()
        self.assertTrue(self.arc.copy_payload('ST-1', 42, sink))
        self.assertEqual(sink.value(), b'ticket-payload')

    def test_ticket_counter_is_independent_of_frame_seq(self):
        self.assertEqual(
            self.ticket('ST-1', 1, observation('ST-1', 999, b'a')),
            ('accepted', 999))
        self.assertEqual(
            self.ticket('ST-1', 2, observation('ST-1', 5, b'b')),
            ('accepted', 5))
        self.assertEqual(
            self.arc.ingest_ticket('ST-1', 2, ExplodingStream()),
            ('accepted', 5))

    def test_stations_have_independent_ticket_sequences(self):
        self.assertEqual(
            self.ticket('ST-1', 1, observation('ST-1', 1, b'x')),
            ('accepted', 1))
        self.assertEqual(
            self.ticket('NODE_2', 1, observation('NODE_2', 1, b'y')),
            ('accepted', 1))
        # Each station still waits on its own ticket 2; ticket 3 is a gap.
        self.assertEqual(
            self.arc.ingest_ticket('ST-1', 3, ExplodingStream()), ('gap', None))
        self.assertEqual(
            self.arc.ingest_ticket('NODE_2', 3, ExplodingStream()), ('gap', None))
        # The pending receipts replay independently per station.
        self.assertEqual(
            self.arc.ingest_ticket('ST-1', 1, ExplodingStream()),
            ('accepted', 1))
        self.assertEqual(
            self.arc.ingest_ticket('NODE_2', 1, ExplodingStream()),
            ('accepted', 1))

    # -- ordering and the pending window -----------------------------------

    def test_skipping_the_next_ticket_is_gap_and_reads_nothing(self):
        self.assertEqual(
            self.ticket('ST-1', 1, observation('ST-1', 1, b'x')),
            ('accepted', 1))
        for skipped in (3, 100, 2 ** 64 - 1):
            self.assertEqual(
                self.arc.ingest_ticket('ST-1', skipped, ExplodingStream()),
                ('gap', None))
        # The next ticket is still 2.
        self.assertEqual(
            self.ticket('ST-1', 2, observation('ST-1', 2, b'x')),
            ('accepted', 2))

    def test_window_full_after_32_pending_receipts(self):
        for number in range(1, TICKET_PENDING_WINDOW + 1):
            self.assertEqual(
                self.ticket('ST-1', number,
                           observation('ST-1', 100 + number, b'z' * number)),
                ('accepted', 100 + number))
        self.assertEqual(
            self.arc.ingest_ticket('ST-1', TICKET_PENDING_WINDOW + 1,
                                   ExplodingStream()),
            ('window_full', None))
        # Confirming one receipt opens one slot.
        self.assertTrue(self.arc.confirm_tickets('ST-1', 1))
        self.assertEqual(
            self.ticket('ST-1', 33, observation('ST-1', 200, b'freed')),
            ('accepted', 200))
        # 32 pending again (2..33).
        self.assertEqual(
            self.arc.ingest_ticket('ST-1', 34, ExplodingStream()),
            ('window_full', None))

    def test_old_tickets_and_gap_take_precedence_over_window(self):
        for number in range(1, TICKET_PENDING_WINDOW + 1):
            self.ticket('ST-1', number,
                        observation('ST-1', number, b'q'))
        # Even with a full window, old tickets and a gap are judged first and
        # still read nothing.
        self.assertEqual(
            self.arc.ingest_ticket('ST-1', 7, ExplodingStream()),
            ('accepted', 7))
        self.assertEqual(
            self.arc.ingest_ticket('ST-1', 40, ExplodingStream()),
            ('gap', None))
        self.assertEqual(
            self.arc.ingest_ticket('ST-1', 33, ExplodingStream()),
            ('window_full', None))

    # -- confirmations ------------------------------------------------------

    def test_confirm_prefix_discards_receipts_and_expires_tickets(self):
        for number in range(1, 5):
            self.ticket('ST-1', number,
                        observation('ST-1', number, b'p'))
        self.assertTrue(self.arc.confirm_tickets('ST-1', 3))
        remaining = sorted(
            int(p.name[2:-5])
            for p in (self.root / 'tickets' / 'ST-1').glob('r-*.json'))
        self.assertEqual(remaining, [4])
        for number in (1, 2, 3):
            self.assertEqual(
                self.arc.ingest_ticket('ST-1', number, ExplodingStream()),
                ('expired', None))
        # Pending ticket 4 still replays.
        self.assertEqual(
            self.arc.ingest_ticket('ST-1', 4, ExplodingStream()),
            ('accepted', 4))

    def test_confirm_is_idempotent_and_zero_is_allowed(self):
        self.ticket('ST-1', 1, observation('ST-1', 1, b'p'))
        self.assertTrue(self.arc.confirm_tickets('ST-1', 0))
        self.assertTrue(self.arc.confirm_tickets('ST-1', 1))
        self.assertTrue(self.arc.confirm_tickets('ST-1', 1))
        self.assertTrue(self.arc.confirm_tickets('ST-1', 0))
        self.assertEqual(
            self.arc.ingest_ticket('ST-1', 1, ExplodingStream()),
            ('expired', None))

    def test_confirm_beyond_last_received_returns_false_and_keeps_state(self):
        self.ticket('ST-1', 1, observation('ST-1', 1, b'p'))
        self.assertFalse(self.arc.confirm_tickets('ST-1', 2))
        self.assertFalse(self.arc.confirm_tickets('ST-1', 2 ** 64 - 1))
        # Nothing changed: the receipt survives and the ticket still replays.
        self.assertTrue(
            (self.root / 'tickets' / 'ST-1' / 'r-1.json').is_file())
        self.assertEqual(
            self.arc.ingest_ticket('ST-1', 1, ExplodingStream()),
            ('accepted', 1))

    def test_confirm_on_a_never_used_station(self):
        self.assertTrue(self.arc.confirm_tickets('NODE_2', 0))
        self.assertFalse(self.arc.confirm_tickets('NODE_2', 1))

    # -- validation errors --------------------------------------------------

    def test_invalid_station_or_ticket_raises_value_error(self):
        frame = observation('ST-1', 1, b'p')
        for bad_station in ('GHOST', 'bad.id', ''):
            with self.assertRaises(ValueError):
                self.arc.ingest_ticket(bad_station, 1,
                                       ShortReadStream(frame))
        for bad_ticket in (0, -1, 2 ** 64, 1.0, True, '1', None, 1.5):
            with self.assertRaises(ValueError):
                self.arc.ingest_ticket('ST-1', bad_ticket, ExplodingStream())
        for bad_through in (-1, 2 ** 64, 1.0, True, '1', None):
            with self.assertRaises(ValueError):
                self.arc.confirm_tickets('ST-1', bad_through)
        with self.assertRaises(ValueError):
            self.arc.confirm_tickets('GHOST', 0)

    # -- frame statuses and stream errors -----------------------------------

    def test_frame_naming_another_station_is_invalid_and_not_consumed(self):
        wrong = observation('NODE_2', 9, b'foreign')
        self.assertEqual(
            self.ticket('ST-1', 1, wrong), ('invalid', None))
        # The ticket was not consumed; a proper frame now admits.
        self.assertEqual(
            self.ticket('ST-1', 1, observation('ST-1', 9, b'proper')),
            ('accepted', 9))

    def test_malformed_body_is_invalid_and_ticket_survives(self):
        self.assertEqual(
            self.ticket('ST-1', 1, framed(b'\x00' * 12)),
            ('invalid', None))
        self.assertEqual(
            self.ticket('ST-1', 1, observation('ST-1', 3, b'ok')),
            ('accepted', 3))

    def test_missing_or_truncated_frames_raise_decode_error(self):
        with self.assertRaises(DecodeError):
            self.arc.ingest_ticket('ST-1', 1, ShortReadStream(b''))
        # Truncated four-byte header.
        with self.assertRaises(DecodeError):
            self.arc.ingest_ticket('ST-1', 1, ShortReadStream(b'\x00\x01'))
        # Out-of-range declared length.
        bad_length = (0).to_bytes(4, 'big')
        with self.assertRaises(DecodeError):
            self.arc.ingest_ticket('ST-1', 1, ShortReadStream(bad_length))
        too_big = ((10 * MIB + 1).to_bytes(4, 'big'))
        with self.assertRaises(DecodeError):
            self.arc.ingest_ticket('ST-1', 1, ShortReadStream(too_big))
        # Physically truncated body.
        full = observation('ST-1', 7, b'cut')
        with self.assertRaises(DecodeError):
            self.arc.ingest_ticket('ST-1', 1,
                                   ShortReadStream(full[:-4], chunk=3))
        # The ticket remains the next, unconsumed ticket.
        self.assertEqual(
            self.ticket('ST-1', 1, observation('ST-1', 7, b'cut')),
            ('accepted', 7))

    def test_no_read_ahead_into_following_frame(self):
        first = observation('ST-1', 1, b'one')
        second = observation('ST-1', 2, b'two')
        stream = ShortReadStream(first + second, chunk=13)
        self.assertEqual(self.arc.ingest_ticket('ST-1', 1, stream),
                         ('accepted', 1))
        # Exactly one frame consumed: the ordinary ingest sees the second.
        self.assertEqual(list(self.arc.ingest(stream)),
                         [(1, 'accepted')])

    def test_non_accepted_admissions_do_not_consume_the_ticket(self):
        # Existing identity via a ticket: duplicate/conflict, second item None.
        self.assertEqual(
            ingest_bytes(self.arc, observation('ST-1', 1, b'same')),
            [(1, 'accepted')])
        self.assertEqual(
            self.ticket('ST-1', 1, observation('ST-1', 1, b'same')),
            ('duplicate', None))
        self.assertEqual(
            self.ticket('ST-1', 1, observation('ST-1', 1, b'different')),
            ('conflict', None))
        # Full station: new identity rejected, ticket still unconsumed.
        frames = b''.join(observation('ST-1', seq, bytes([seq]) * 4)
                          for seq in range(2, MAX_RECORDS_PER_STATION + 1))
        self.assertEqual(
            len(ingest_bytes(self.arc, frames, chunk=64)),
            MAX_RECORDS_PER_STATION - 1)
        self.assertEqual(
            self.ticket('ST-1', 1, observation('ST-1', 500, b'overflow')),
            ('full', None))
        # No receipt exists and the ticket is still next, not expired.
        self.assertFalse(
            (self.root / 'tickets' / 'ST-1' / 'r-1.json').exists())
        self.assertEqual(
            self.arc.ingest_ticket('ST-1', 2, ExplodingStream()), ('gap', None))

    # -- durability ---------------------------------------------------------

    def test_receipts_and_confirmed_prefix_survive_reopen(self):
        for number in range(1, 4):
            self.ticket('ST-1', number,
                        observation('ST-1', 10 + number, b'd'))
        self.assertTrue(self.arc.confirm_tickets('ST-1', 2))
        reopened = self.reopen()
        self.assertEqual(
            reopened.ingest_ticket('ST-1', 1, ExplodingStream()),
            ('expired', None))
        self.assertEqual(
            reopened.ingest_ticket('ST-1', 2, ExplodingStream()),
            ('expired', None))
        self.assertEqual(
            reopened.ingest_ticket('ST-1', 3, ExplodingStream()),
            ('accepted', 13))
        self.assertTrue(reopened.confirm_tickets('ST-1', 3))
        again = self.reopen()
        self.assertEqual(
            again.ingest_ticket('ST-1', 3, ExplodingStream()),
            ('expired', None))


class TicketConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name) / 'archive'
        self.stations = ['ST-1']
        self.arc = FramedArchive(self.root, self.stations)
        self.ctx = mp.get_context('fork')

    def tearDown(self):
        self._tmp.cleanup()

    def test_blocked_ticket_source_lets_ordinary_ingest_finish_first(self):
        stream = PausingStream(observation('ST-1', 1, b'ticket-obs'))
        result = {}

        def ticket_call():
            result['ticket'] = self.arc.ingest_ticket('ST-1', 1, stream)

        worker = threading.Thread(target=ticket_call)
        worker.start()
        self.assertTrue(stream.started.wait(15))
        time.sleep(0.2)

        done = threading.Event()
        plain = {}

        def plain_call():
            plain['result'] = ingest_bytes(
                self.arc, observation('ST-1', 2, b'plain-obs'))
            done.set()

        other = threading.Thread(target=plain_call)
        other.start()
        self.assertTrue(done.wait(15), 'ordinary ingest stalled on ticket read')
        self.assertEqual(plain['result'], [(1, 'accepted')])

        stream.release.set()
        worker.join(15)
        self.assertEqual(result['ticket'], ('accepted', 1))


def _ticket_admit_worker(root, stations, frame_path, result_path):
    arc = FramedArchive(root, list(stations))
    with open(frame_path, 'rb') as handle:
        source = ShortReadStream(handle.read(), chunk=4096)
    try:
        result = arc.ingest_ticket('ST-1', 1, source)
        Path(result_path).write_text(json.dumps(result), encoding='utf-8')
    except BaseException as exc:  # diagnostic
        Path(result_path).write_text(repr(exc), encoding='utf-8')


class TicketCrossProcessTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.root = self.tmp / 'archive'
        self.stations = ['ST-1']
        self.arc = FramedArchive(self.root, self.stations)
        self.ctx = mp.get_context('fork')

    def tearDown(self):
        self._tmp.cleanup()

    def test_concurrent_same_ticket_admits_at_most_one_observation(self):
        frame_path = self.tmp / 'frame.bin'
        frame_path.write_bytes(observation('ST-1', 1, b'once-only'))
        procs = []
        result_paths = []
        for index in range(4):
            result_path = self.tmp / ('result-%d.json' % index)
            result_paths.append(result_path)
            proc = self.ctx.Process(
                target=_ticket_admit_worker,
                args=(str(self.root), self.stations,
                      str(frame_path), str(result_path)))
            proc.start()
            procs.append(proc)
        for proc in procs:
            proc.join(30)
            self.assertEqual(proc.exitcode, 0)
        for result_path in result_paths:
            self.assertEqual(json.loads(result_path.read_text()),
                             ['accepted', 1])
        # Exactly one observation and one receipt were committed.
        record_dirs = list((self.root / 'records' / 'ST-1').iterdir())
        self.assertEqual([p.name for p in record_dirs], ['1'])
        receipts = list((self.root / 'tickets' / 'ST-1').glob('r-*.json'))
        self.assertEqual(len(receipts), 1)
        state = json.loads(
            (self.root / 'tickets' / 'ST-1' / 'state.json').read_text())
        self.assertEqual(state, {'next': 2, 'confirmed': 0})
        # A reopened instance replays the shared receipt.
        reopened = FramedArchive(self.root, self.stations)
        self.assertEqual(
            reopened.ingest_ticket('ST-1', 1, ExplodingStream()),
            ('accepted', 1))


class _Gate:
    """In-process event blocking the ticket commit at its crash seam."""

    def __init__(self, event):
        self.event = event

    def __call__(self):
        self.event.wait(60.0)


def _killed_ticket_worker(root, stations, frame_path, gate_path, result_path,
                          seam_name):
    arc = FramedArchive(root, list(stations))
    event = threading.Event()
    gate = _Gate(event)
    if seam_name == 'receipt':
        cbor_stream._ticket_receipt_seam = gate
    else:
        cbor_stream._ticket_publish_seam = gate
    Path(gate_path).write_text('armed', encoding='utf-8')
    with open(frame_path, 'rb') as handle:
        source = ShortReadStream(handle.read(), chunk=4096)
    try:
        result = arc.ingest_ticket('ST-1', 1, source)
        Path(result_path).write_text(json.dumps(result), encoding='utf-8')
    except BaseException as exc:  # diagnostic
        Path(result_path).write_text(repr(exc), encoding='utf-8')


class TicketCrashTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.root = self.tmp / 'archive'
        self.stations = ['ST-1']
        self.arc = FramedArchive(self.root, self.stations)
        self.ctx = mp.get_context('fork')

    def tearDown(self):
        self._tmp.cleanup()

    def test_kill_mid_commit_hides_both_then_retry_admits_once(self):
        frame_path = self.tmp / 'frame.bin'
        payload = b'K' * (512 * 1024)
        frame_path.write_bytes(observation('ST-1', 7, payload))
        gate_path = self.tmp / 'gate'
        result_path = self.tmp / 'result.json'
        proc = self.ctx.Process(
            target=_killed_ticket_worker,
            args=(str(self.root), self.stations, str(frame_path),
                  str(gate_path), str(result_path), 'publish'))
        proc.start()
        try:
            self.assertTrue(wait_until(gate_path.exists, timeout=20))
            time.sleep(0.1)
            os.kill(proc.pid, signal.SIGKILL)
            proc.join(15)
            self.assertEqual(proc.exitcode, -signal.SIGKILL)
        finally:
            if proc.is_alive():
                os.kill(proc.pid, signal.SIGKILL)
                proc.join(10)
        self.assertFalse(result_path.exists())

        # The already-open reader sees neither the observation nor a receipt.
        self.assertFalse(
            self.arc.copy_payload('ST-1', 7, RecordingSink()))
        self.assertEqual(
            list((self.root / 'tickets' / 'ST-1').glob('r-*.json')), [])
        # Ticket 1 was never consumed: it remains the next ticket, so ticket 2
        # is still a gap (resolved without any source read).
        self.assertEqual(
            self.arc.ingest_ticket('ST-1', 2, ExplodingStream()),
            ('gap', None))

        # Reopen: recovery removes the orphan payload dir and the ticket is
        # usable again with its original number.
        reopened = FramedArchive(self.root, self.stations)
        record_dir = self.root / 'records' / 'ST-1' / '7'
        self.assertFalse(record_dir.exists())
        result = reopened.ingest_ticket(
            'ST-1', 1, ShortReadStream(frame_path.read_bytes(), chunk=4096))
        self.assertEqual(result, ('accepted', 7))

        # Receipt and observation are now jointly visible and durable.
        self.assertTrue((record_dir / 'meta.json').is_file())
        self.assertTrue(
            (self.root / 'tickets' / 'ST-1' / 'r-1.json').is_file())
        fresh = FramedArchive(self.root, self.stations)
        self.assertEqual(
            fresh.ingest_ticket('ST-1', 1, ExplodingStream()),
            ('accepted', 7))
        sink = RecordingSink()
        self.assertTrue(fresh.copy_payload('ST-1', 7, sink))
        self.assertEqual(sink.value(), payload)

    def test_orphan_receipt_with_reused_seq_never_replays_phantom_accept(self):
        # Kill the writer in the narrow window after the receipt rename but
        # before the record metadata rename, leaving an orphaned receipt.
        frame_path = self.tmp / 'frame.bin'
        frame_path.write_bytes(observation('ST-1', 5, b'K' * (128 * 1024)))
        gate_path = self.tmp / 'gate'
        result_path = self.tmp / 'result.json'
        proc = self.ctx.Process(
            target=_killed_ticket_worker,
            args=(str(self.root), self.stations, str(frame_path),
                  str(gate_path), str(result_path), 'receipt'))
        proc.start()
        try:
            self.assertTrue(wait_until(gate_path.exists, timeout=20))
            time.sleep(0.1)
            os.kill(proc.pid, signal.SIGKILL)
            proc.join(15)
            self.assertEqual(proc.exitcode, -signal.SIGKILL)
        finally:
            if proc.is_alive():
                os.kill(proc.pid, signal.SIGKILL)
                proc.join(10)

        ticket_dir = self.root / 'tickets' / 'ST-1'
        self.assertTrue((ticket_dir / 'r-1.json').is_file())
        self.assertFalse(
            (self.root / 'records' / 'ST-1' / '5' / 'meta.json').exists())

        # An ordinary ingest reuses seq 5 while the orphan receipt lingers.
        self.assertEqual(
            ingest_bytes(self.arc, observation('ST-1', 5, b'plain-reuse')),
            [(1, 'accepted')])

        # The already-open instance must not treat ticket 1 as an accepted
        # old ticket: the unbacked orphan triggers a rebuild that drops it,
        # so ticket 1 remains the next ticket and admits a fresh frame once.
        result = self.arc.ingest_ticket(
            'ST-1', 1, ShortReadStream(observation('ST-1', 6, b'fresh'),
                                       chunk=100))
        self.assertEqual(result, ('accepted', 6))

        # Reopen: the rebuilt receipt now names seq 6 and replays correctly.
        reopened = FramedArchive(self.root, self.stations)
        self.assertEqual(
            reopened.ingest_ticket('ST-1', 1, ExplodingStream()),
            ('accepted', 6))
        state = json.loads((ticket_dir / 'state.json').read_text())
        self.assertEqual(state, {'next': 2, 'confirmed': 0})

    def test_confirmed_prefix_survives_retirement_of_its_records(self):
        self.assertEqual(
            self.arc.ingest_ticket(
                'ST-1', 1, ShortReadStream(observation('ST-1', 1, b'one'))),
            ('accepted', 1))
        self.assertEqual(
            self.arc.ingest_ticket(
                'ST-1', 2, ShortReadStream(observation('ST-1', 2, b'two'))),
            ('accepted', 2))
        self.assertTrue(self.arc.confirm_tickets('ST-1', 2))
        token, seqs = self.arc.begin_replay('ST-1')
        self.assertEqual(seqs, (1, 2))
        self.assertTrue(self.arc.retire_replay(token, [1, 2]))
        self.assertTrue(self.arc.end_replay(token))

        reopened = FramedArchive(self.root, self.stations)
        self.assertEqual(
            reopened.ingest_ticket('ST-1', 1, ExplodingStream()),
            ('expired', None))
        self.assertEqual(
            reopened.ingest_ticket('ST-1', 2, ExplodingStream()),
            ('expired', None))
        self.assertEqual(
            reopened.ingest_ticket('ST-1', 4, ExplodingStream()),
            ('gap', None))
        state = json.loads(
            (self.root / 'tickets' / 'ST-1' / 'state.json').read_text())
        self.assertEqual(state, {'next': 3, 'confirmed': 2})

    def test_kill_after_commit_keeps_receipt_and_observation(self):
        frame_path = self.tmp / 'frame.bin'
        frame_path.write_bytes(observation('ST-1', 4, b'durable'))
        result_path = self.tmp / 'result.json'
        proc = self.ctx.Process(
            target=_ticket_admit_worker,
            args=(str(self.root), self.stations,
                  str(frame_path), str(result_path)))
        proc.start()
        proc.join(30)
        self.assertEqual(proc.exitcode, 0)
        if proc.is_alive():  # pragma: no cover
            os.kill(proc.pid, signal.SIGKILL)
            proc.join(10)
        reopened = FramedArchive(self.root, self.stations)
        self.assertEqual(
            reopened.ingest_ticket('ST-1', 1, ExplodingStream()),
            ('accepted', 4))
        sink = RecordingSink()
        self.assertTrue(reopened.copy_payload('ST-1', 4, sink))
        self.assertEqual(sink.value(), b'durable')


class TicketRetireGateTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name) / 'archive'
        self.stations = ['ST-1']
        self.arc = FramedArchive(self.root, self.stations)

    def tearDown(self):
        self._tmp.cleanup()

    def test_mixed_batch_retire_gated_until_ticket_confirmed(self):
        # Ticket observation seq 1 plus an ordinary observation seq 2.
        self.assertEqual(
            self.arc.ingest_ticket(
                'ST-1', 1,
                ShortReadStream(observation('ST-1', 1, b'ticketed'))),
            ('accepted', 1))
        self.assertEqual(
            ingest_bytes(self.arc, observation('ST-1', 2, b'plain')),
            [(1, 'accepted')])
        token, seqs = self.arc.begin_replay('ST-1')
        self.assertEqual(seqs, (1, 2))

        # The whole mixed batch fails while the receipt is unconfirmed.
        self.assertFalse(self.arc.retire_replay(token, [1, 2]))
        self.assertTrue(
            self.arc.copy_payload('ST-1', 1, RecordingSink()))
        self.assertTrue(
            self.arc.copy_payload('ST-1', 2, RecordingSink()))
        # The plain record keeps its original retirement eligibility.
        self.assertTrue(self.arc.retire_replay(token, [2]))
        # The ticketed one is still blocked.
        self.assertFalse(self.arc.retire_replay(token, [1]))

        # After confirmation the same batch path succeeds.
        self.assertTrue(self.arc.confirm_tickets('ST-1', 1))
        self.assertTrue(self.arc.retire_replay(token, [1]))
        self.assertFalse(
            self.arc.copy_payload('ST-1', 1, RecordingSink()))
        self.assertTrue(self.arc.end_replay(token))

    def test_reused_seq_keeps_old_ticket_expired_without_source_reads(self):
        self.assertEqual(
            self.arc.ingest_ticket(
                'ST-1', 1,
                ShortReadStream(observation('ST-1', 1, b'first'))),
            ('accepted', 1))
        token, _ = self.arc.begin_replay('ST-1')
        self.assertTrue(self.arc.confirm_tickets('ST-1', 1))
        self.assertTrue(self.arc.retire_replay(token, [1]))
        self.assertTrue(self.arc.end_replay(token))
        # The old ticket is permanently expired.
        self.assertEqual(
            self.arc.ingest_ticket('ST-1', 1, ExplodingStream()),
            ('expired', None))
        # Ordinary ingest legally reuses the retired seq.
        self.assertEqual(
            ingest_bytes(self.arc, observation('ST-1', 1, b'reused')),
            [(1, 'accepted')])
        # The old ticket still reads nothing and stays expired.
        self.assertEqual(
            self.arc.ingest_ticket('ST-1', 1, ExplodingStream()),
            ('expired', None))

    def test_calibration_keeps_the_ticket_gate_and_old_replay_checks(self):
        self.assertEqual(
            self.arc.ingest_ticket(
                'ST-1', 1,
                ShortReadStream(observation('ST-1', 1, b'A' * (200 * 1024)))),
            ('accepted', 1))
        token, seqs = self.arc.begin_replay('ST-1')
        self.assertEqual(seqs, (1,))
        edits = [(0, b'Z' * (128 * 1024))]
        self.assertTrue(self.arc.calibrate_replay(token, 1, edits))
        # The ticket marker survives the metadata rewrite.
        meta = json.loads(
            (self.root / 'records' / 'ST-1' / '1' / 'meta.json').read_text())
        self.assertEqual(meta['ticket'], {'station': 'ST-1', 'n': 1})
        # The old replay's rid no longer matches: retire fails for the
        # classic reason, and the unconfirmed ticket gate also still applies.
        self.assertFalse(self.arc.retire_replay(token, [1]))
        self.assertTrue(self.arc.confirm_tickets('ST-1', 1))
        # Confirmation alone does not override the rid version check.
        self.assertFalse(self.arc.retire_replay(token, [1]))
        # A replay pinned to the current (calibrated) version is now gated
        # only by confirmation, which has happened, so it can retire.
        self.assertTrue(self.arc.end_replay(token))
        token2, seqs2 = self.arc.begin_replay('ST-1')
        self.assertEqual(seqs2, (1,))
        self.assertTrue(self.arc.retire_replay(token2, [1]))
        self.assertTrue(self.arc.end_replay(token2))

    def test_plain_records_and_old_archives_keep_plain_retirement(self):
        self.assertEqual(
            ingest_bytes(self.arc, observation('ST-1', 1, b'plain')),
            [(1, 'accepted')])
        token, _ = self.arc.begin_replay('ST-1')
        # No ticket state exists for the station and the plain record retires.
        self.assertTrue(self.arc.retire_replay(token, [1]))
        self.assertTrue(self.arc.end_replay(token))


class TicketResourceTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name) / 'archive'
        self.stations = ['ST-1']
        self.arc = FramedArchive(self.root, self.stations)

    def tearDown(self):
        self._tmp.cleanup()

    def test_eight_mib_new_ticket_wchar_budget(self):
        payload = bytes((i * 131 + 17) & 0xFF
                        for i in range(MAX_PAYLOAD_BYTES))
        frame = observation('ST-1', 1, payload)
        before = io_counter('wchar')
        status, seq = self.arc.ingest_ticket(
            'ST-1', 1, ShortReadStream(frame, chunk=4096))
        delta = io_counter('wchar') - before
        self.assertEqual((status, seq), ('accepted', 1))
        self.assertLessEqual(delta, WCHAR_BUDGET,
                             '8 MiB ticket wchar increment %d' % delta)

    def test_old_ticket_retry_rchar_budget_after_other_activity(self):
        # The long-lived archive admits ticket 1 and leaves it pending.
        frame = observation('ST-1', 1, b'pending-receipt')
        self.assertEqual(
            self.arc.ingest_ticket('ST-1', 1, ShortReadStream(frame)),
            ('accepted', 1))
        # A separately opened instance ingests one observation and performs a
        # 128 KiB calibration on it.
        other = FramedArchive(self.root, self.stations)
        ingest_bytes(other, observation('ST-1', 2, b'C' * (200 * 1024)))
        token, seqs = other.begin_replay('ST-1')
        self.assertEqual(seqs, (1, 2))
        self.assertTrue(
            other.calibrate_replay(token, 2, [(0, b'Q' * (128 * 1024))]))

        # The original instance, which has never observed the calibration,
        # retries its pending ticket without reading the source.
        before = io_counter('rchar')
        result = self.arc.ingest_ticket('ST-1', 1, ExplodingStream())
        delta = io_counter('rchar') - before
        self.assertEqual(result, ('accepted', 1))
        self.assertLessEqual(delta, RCHAR_BUDGET,
                             'retry rchar increment %d' % delta)


if __name__ == '__main__':
    unittest.main()
