"""Tests for the three-volume offline bundle feature.

Covers ``FramedArchive.pack_observation`` and the independent
``cbor_stream.restore_observation`` entry point:

* missing-record semantics (``None``, zero writes);
* self-describing volumes (bundle id / volume identity / whole-volume tag)
  and the 4 MiB + 32 KiB per-volume ceiling for an 8 MiB payload;
* 2-of-3 reconstruction for every pair, every order, missing paths and
  duplicate copies;
* the headline 8 MiB two-bundle scenario: corrupt one volume tail, restore
  from the other two while a volume path is swapped to the second bundle at
  the first sink byte, verify bytes and both tracemalloc peaks;
* rejection when only one distinct bundle volume is offered, mixed with a
  foreign bundle or a duplicate copy (zero sink writes);
* odd-length payload rotation removing each volume in turn;
* archive records/quotas/copy_payload untouched by packing;
* sink write failures propagating and scratch cleanup.
"""

import os
import shutil
import tempfile
import tracemalloc
import unittest
from pathlib import Path

from cbor_stream import (
    BUNDLE_VOLUME_SIZE_LIMIT,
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

MIB = 1024 * 1024
PEAK_LIMIT = 2 * MIB
VOL_LIMIT = 4 * MIB + 32 * 1024


def ingest(archive, station, seq, payload, chunk=4096, seed=None):
    stream = ShortReadStream(observation(station, seq, payload),
                             chunk=chunk, seed=seed)
    return list(archive.ingest(stream))


def pack_files(archive, station, seq, directory, tag='v'):
    """Pack into three real files; return ``(bundle_id, [paths])``."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    paths = [directory / ('%s%d.vol' % (tag, i)) for i in range(3)]
    handles = [open(p, 'wb') for p in paths]
    try:
        bundle_id = archive.pack_observation(station, seq, handles)
    finally:
        for handle in handles:
            handle.close()
    return bundle_id, [str(p) for p in paths]


class SwapOnFirstWriteSink:
    """Forward bytes to an output file; swap one volume path on first write."""

    def __init__(self, output_path, swap_from, swap_in):
        self._out = open(output_path, 'wb')
        self._swap_from = str(swap_from)
        self._swap_in = str(swap_in)
        self.swapped = False
        self.write_calls = 0
        self.bytes_written = 0

    def write(self, data):
        self.write_calls += 1
        self.bytes_written += len(data)
        if not self.swapped:
            self.swapped = True
            # The path now names another file (the second bundle's volume).
            os.replace(self._swap_in, self._swap_from)
        return self._out.write(data)

    def close(self):
        self._out.close()


class RaisingSink:
    def __init__(self, error=RuntimeError('sink exploded')):
        self.error = error
        self.write_calls = 0

    def write(self, data):
        self.write_calls += 1
        raise self.error


class BundleBasicTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.root = self.tmp / 'archive'
        self.arc = FramedArchive(self.root, ['ST-1', 'SAME', 'ODD', 'MEM'])
        self.media = self.tmp / 'media'
        self.scratch = self.tmp / 'scratch'
        self.scratch.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def test_missing_record_returns_none_and_writes_no_target(self):
        sinks = [CountingSink() for _ in range(3)]
        self.assertIsNone(self.arc.pack_observation('ST-1', 999, sinks))
        for sink in sinks:
            self.assertEqual(sink.write_calls, 0)
            self.assertEqual(sink.bytes_written, 0)
        # Unregistered station likewise.
        sinks2 = [CountingSink() for _ in range(3)]
        self.assertIsNone(self.arc.pack_observation('GHOST', 1, sinks2))
        self.assertTrue(all(s.write_calls == 0 for s in sinks2))

    def test_requires_exactly_three_targets(self):
        ingest(self.arc, 'ST-1', 1, b'x')
        for bad in ([], [CountingSink()], [CountingSink()] * 2,
                    [CountingSink()] * 4):
            with self.subTest(n=len(bad)):
                with self.assertRaises(ValueError):
                    self.arc.pack_observation('ST-1', 1, bad)

    def test_pack_returns_unique_nonempty_ids_and_files_fit_limit(self):
        payload = b'abcdefghij' * 100
        ingest(self.arc, 'ST-1', 1, payload)
        bid1, paths1 = pack_files(self.arc, 'ST-1', 1, self.media / 'a')
        bid2, paths2 = pack_files(self.arc, 'ST-1', 1, self.media / 'b')
        self.assertIsInstance(bid1, str)
        self.assertTrue(bid1)
        self.assertNotEqual(bid1, bid2)
        for paths in (paths1, paths2):
            for path in paths:
                size = Path(path).stat().st_size
                self.assertLessEqual(size, BUNDLE_VOLUME_SIZE_LIMIT)
                self.assertLessEqual(size, VOL_LIMIT)

    def test_all_pairs_orders_and_duplicates_round_trip_small_payloads(self):
        for length in (0, 1, 2, 3, 4, 5, 9, 100, 65535, 65536, 65537, 12345):
            with self.subTest(length=length):
                payload = bytes((i * 31 + length) & 0xFF for i in range(length))
                station = 'ST-1'
                seq = 1 + length  # unique identity per length
                ingest(self.arc, station, seq, payload)
                bid, paths = pack_files(
                    self.arc, station, seq, self.media / ('len%d' % length))
                # Every pair, in both orders, plus shuffled triple and dupes.
                cases = [
                    [paths[0], paths[1]],
                    [paths[1], paths[0]],
                    [paths[0], paths[2]],
                    [paths[2], paths[0]],
                    [paths[1], paths[2]],
                    [paths[2], paths[1]],
                    [paths[2], paths[0], paths[1]],
                    [paths[0], paths[0], paths[1]],
                    [paths[1], paths[2], paths[1]],
                    [paths[0], str(self.tmp / 'missing.vol'), paths[2]],
                ]
                for volumes in cases:
                    sink = RecordingSink()
                    ok = restore_observation(bid, volumes, sink, self.scratch)
                    self.assertTrue(ok, volumes)
                    self.assertEqual(sink.value(), payload, volumes)

    def test_path_targets_are_supported(self):
        payload = b'path-targets' * 50
        ingest(self.arc, 'ST-1', 2, payload)
        d = self.media / 'pathtargets'
        d.mkdir(parents=True)
        targets = [str(d / ('t%d.vol' % i)) for i in range(3)]
        bid = self.arc.pack_observation('ST-1', 2, targets)
        self.assertTrue(bid)
        sink = RecordingSink()
        self.assertTrue(restore_observation(bid, targets, sink, self.scratch))
        self.assertEqual(sink.value(), payload)

    def test_restore_false_cases_never_call_sink(self):
        payload = b'no-quorum' * 10
        ingest(self.arc, 'ST-1', 3, payload)
        bid, paths = pack_files(self.arc, 'ST-1', 3, self.media / 'quorum')
        # Build a foreign bundle from a second record.
        ingest(self.arc, 'ST-1', 4, b'other-package-bytes' * 10)
        foreign_bid, foreign_paths = pack_files(
            self.arc, 'ST-1', 4, self.media / 'foreign')

        false_cases = [
            [],
            [str(self.tmp / 'nope.vol')],
            [paths[0]],
            [paths[0], paths[0]],
            [paths[1], paths[1], paths[1]],
            [paths[0], str(self.tmp / 'missing'), paths[0]],
            [foreign_paths[0], foreign_paths[1]],      # all foreign, wrong id
            [paths[0], foreign_paths[1]],              # one ours + one foreign
            [paths[0], paths[0], foreign_paths[2]],     # duplicate ours + foreign
        ]
        for volumes in false_cases:
            sink = CountingSink()
            ok = restore_observation(bid, volumes, sink, self.scratch)
            self.assertFalse(ok, volumes)
            self.assertEqual(sink.write_calls, 0, volumes)
            self.assertEqual(sink.bytes_written, 0, volumes)

        # Unknown bundle id against genuine volumes.
        sink = CountingSink()
        self.assertFalse(restore_observation('bdl_' + '0' * 32, paths,
                                             sink, self.scratch))
        self.assertEqual(sink.write_calls, 0)

    def test_foreign_volume_mixed_with_two_good_is_ignored(self):
        payload = b'mix-in-foreign' * 100
        ingest(self.arc, 'ST-1', 5, payload)
        bid, paths = pack_files(self.arc, 'ST-1', 5, self.media / 'mix')
        ingest(self.arc, 'ST-1', 6, b'foreign-content' * 100)
        _, foreign = pack_files(self.arc, 'ST-1', 6, self.media / 'mixf')
        sink = RecordingSink()
        self.assertTrue(restore_observation(
            bid, [paths[0], foreign[1], paths[2]], sink, self.scratch))
        self.assertEqual(sink.value(), payload)

    def test_corruption_of_any_one_volume_is_recoverable(self):
        payload = bytes((i * 17 + 3) & 0xFF for i in range(200000))
        ingest(self.arc, 'ST-1', 7, payload)
        bid, paths = pack_files(self.arc, 'ST-1', 7, self.media / 'corrupt')
        for victim in range(3):
            for mode in ('flip-tail', 'truncate-tail', 'flip-header'):
                with self.subTest(victim=victim, mode=mode):
                    # Fresh copy of the whole set per corruption mode.
                    case_dir = self.media / ('corrupt-%d-%s' % (victim, mode))
                    case_paths = []
                    for i, src in enumerate(paths):
                        dst = case_dir / ('v%d.vol' % i)
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(src, dst)
                        case_paths.append(str(dst))
                    victim_path = Path(case_paths[victim])
                    if mode == 'flip-tail':
                        with open(victim_path, 'r+b') as handle:
                            handle.seek(-9, os.SEEK_END)
                            handle.write(b'\x5A' * 9)
                    elif mode == 'truncate-tail':
                        size = victim_path.stat().st_size
                        with open(victim_path, 'r+b') as handle:
                            handle.truncate(size - 40)
                    else:
                        with open(victim_path, 'r+b') as handle:
                            handle.seek(0)
                            handle.write(b'XXXX')  # magic destroyed
                    remaining = [p for i, p in enumerate(case_paths)
                                 if i != victim]
                    sink = RecordingSink()
                    self.assertTrue(restore_observation(
                        bid, remaining, sink, self.scratch))
                    self.assertEqual(sink.value(), payload)

    def test_corrupt_occurrence_before_good_duplicate_still_restores(self):
        payload = b'corrupt-then-duplicate' * 200
        ingest(self.arc, 'ST-1', 10, payload)
        bid, paths = pack_files(self.arc, 'ST-1', 10, self.media / 'duporder')
        bad_copy = self.media / 'duporder' / 'v0-bad-copy.vol'
        good_copy = self.media / 'duporder' / 'v0-good-copy.vol'
        shutil.copyfile(paths[0], bad_copy)
        shutil.copyfile(paths[0], good_copy)
        with open(bad_copy, 'r+b') as handle:
            handle.seek(-12, os.SEEK_END)
            handle.write(b'\x00' * 12)
        # Corrupt occurrence first, then a valid separate copy of volume 0,
        # then volume 1: the good duplicate supplies index 0.
        sink = RecordingSink()
        self.assertTrue(restore_observation(
            bid, [str(bad_copy), str(good_copy), paths[1]], sink, self.scratch))
        self.assertEqual(sink.value(), payload)
        # Path objects are accepted as volume entries too.
        sink2 = RecordingSink()
        self.assertTrue(restore_observation(
            bid, [Path(paths[1]), Path(paths[2])], sink2, self.scratch))
        self.assertEqual(sink2.value(), payload)

    def test_sink_write_failure_propagates(self):
        payload = b'fail-sink' * 100
        ingest(self.arc, 'ST-1', 8, payload)
        bid, paths = pack_files(self.arc, 'ST-1', 8, self.media / 'sinkfail')
        with self.assertRaises(RuntimeError):
            restore_observation(bid, paths[:2], RaisingSink(), self.scratch)

    def test_scratch_dir_is_left_empty(self):
        payload = b'scratch-clean' * 50
        ingest(self.arc, 'ST-1', 9, payload)
        bid, paths = pack_files(self.arc, 'ST-1', 9, self.media / 'scratchok')
        sink = RecordingSink()
        self.assertTrue(restore_observation(bid, paths, sink, self.scratch))
        self.assertEqual(list(self.scratch.iterdir()), [])
        sink2 = CountingSink()
        self.assertFalse(restore_observation(
            bid, [paths[0]], sink2, self.scratch))
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_packing_does_not_change_archive_state(self):
        payload = b'archive-untouched' * 1000
        ingest(self.arc, 'SAME', 42, payload)
        before_counts = dict(self.arc._counts)
        before_bytes = dict(self.arc._bytes_used)
        record_dir = self.root / 'records' / 'SAME' / '42'
        before_files = sorted(p.relative_to(self.root)
                              for p in self.root.rglob('*') if p.is_file())
        bid, paths = pack_files(self.arc, 'SAME', 42, self.media / 'unchanged')
        self.assertTrue(bid)
        after_files = sorted(p.relative_to(self.root)
                            for p in self.root.rglob('*') if p.is_file())
        self.assertEqual(before_files, after_files)
        self.assertEqual(self.arc._counts, before_counts)
        self.assertEqual(self.arc._bytes_used, before_bytes)
        sink = RecordingSink()
        self.assertTrue(self.arc.copy_payload('SAME', 42, sink))
        self.assertEqual(sink.value(), payload)
        # No bundle artifacts were written inside the archive root.
        self.assertEqual(list(self.root.rglob('*.vol')), [])


class HeadlineAcceptanceTests(unittest.TestCase):
    """The exact end-to-end procedure from the task statement."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.root_a = self.tmp / 'archive-a'
        self.root_b = self.tmp / 'archive-b'
        self.arc_a = FramedArchive(self.root_a, ['SAME', 'ODD'])
        self.arc_b = FramedArchive(self.root_b, ['SAME'])
        self.media = self.tmp / 'media'
        self.work = self.tmp / 'work'
        self.scratch = self.tmp / 'scratch'
        self.media.mkdir()
        self.work.mkdir()
        self.scratch.mkdir()
        # Two distinct 8 MiB observations at the same station/seq in the
        # two independent archives.
        self.payload1 = bytes((i * 131 + 17) & 0xFF
                               for i in range(MAX_PAYLOAD_BYTES))
        self.payload2 = bytes((i * 73 + 201) & 0xFF
                               for i in range(MAX_PAYLOAD_BYTES))
        self.assertEqual(ingest(self.arc_a, 'SAME', 7, self.payload1,
                                chunk=4096, seed=5), [(1, 'accepted')])
        self.assertEqual(ingest(self.arc_b, 'SAME', 7, self.payload2,
                                chunk=4096, seed=9), [(1, 'accepted')])

    def tearDown(self):
        self._tmp.cleanup()

    def test_headline_corruption_swap_rejection_and_odd_rotation(self):
        # --- 1) Pack bundle 1 (8 MiB) in archive A, measure pack peak. ---
        b1_dir = self.media / 'b1'
        b1_paths = [b1_dir / ('v%d.vol' % i) for i in range(3)]
        b1_dir.mkdir(parents=True)
        targets1 = [open(p, 'wb') for p in b1_paths]
        tracemalloc.start()
        try:
            bid1 = self.arc_a.pack_observation('SAME', 7, targets1)
            _, peak_pack = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        for handle in targets1:
            handle.close()
        self.assertIsInstance(bid1, str)
        self.assertTrue(bid1)
        self.assertLessEqual(peak_pack, PEAK_LIMIT,
                             'pack peak %d' % peak_pack)

        # --- 2) Pack bundle 2 in the OTHER archive, same identity. ----------
        bid2, b2_str = pack_files(self.arc_b, 'SAME', 7, self.media / 'b2')
        b2_paths = [Path(p) for p in b2_str]
        self.assertNotEqual(bid1, bid2)

        for paths in (b1_paths, b2_paths):
            for path in paths:
                size = path.stat().st_size
                self.assertLessEqual(size, VOL_LIMIT,
                                     '%s is %d bytes' % (path, size))
                # Exact shape for an 8 MiB share: header 69 + 4 MiB + 32 tag.
                self.assertEqual(size, 69 + 4 * MIB + 32)

        # --- 3) Corrupt the tail of bundle 1's volume index 2. -------------
        victim = b1_paths[2]
        with open(victim, 'r+b') as handle:
            handle.seek(-40, os.SEEK_END)
            handle.write(b'\xC0' * 40)  # damages tag + last share bytes

        # Working copies of the two intact bundle-1 volumes are the paths
        # handed to restore; the swap replaces the first of them.
        use0 = self.work / 'use0.vol'
        use1 = self.work / 'use1.vol'
        swap_in = self.work / 'swap-in-b2-v0.vol'
        shutil.copyfile(b1_paths[0], use0)
        shutil.copyfile(b1_paths[1], use1)
        shutil.copyfile(b2_paths[0], swap_in)
        delivered = self.work / 'delivered.bin'
        swap_sink = SwapOnFirstWriteSink(delivered, use0, swap_in)

        tracemalloc.start()
        try:
            ok = restore_observation(
                bid1, [str(use0), str(use1)], swap_sink, self.scratch)
            _, peak_restore = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        swap_sink.close()

        self.assertTrue(ok)
        self.assertTrue(swap_sink.swapped)
        self.assertGreater(swap_sink.write_calls, 0)
        self.assertLessEqual(peak_restore, PEAK_LIMIT,
                             'restore peak %d' % peak_restore)
        self.assertEqual(delivered.stat().st_size, MAX_PAYLOAD_BYTES)
        self.assertEqual(delivered.read_bytes(), self.payload1)
        # The swapped path now indeed names the second bundle's volume.
        self.assertEqual(use0.stat().st_size, b2_paths[0].stat().st_size)

        # --- 4) Only one complete bundle-1 volume offered: reject mixes. --
        good_b1 = str(b1_paths[1])  # index 1 intact (v2 corrupted, v0 pristine)
        zero_sink = CountingSink()
        self.assertFalse(restore_observation(
            bid1, [good_b1, b2_str[1]], zero_sink, self.scratch))
        self.assertEqual(zero_sink.write_calls, 0)

        dup_sink = CountingSink()
        self.assertFalse(restore_observation(
            bid1, [good_b1, good_b1], dup_sink, self.scratch))
        self.assertEqual(dup_sink.write_calls, 0)

        copy_good = self.work / 'copy-b1-v1.vol'
        shutil.copyfile(b1_paths[1], copy_good)
        copy_sink = CountingSink()
        self.assertFalse(restore_observation(
            bid1, [good_b1, str(copy_good)], copy_sink, self.scratch))
        self.assertEqual(copy_sink.write_calls, 0)

        # Corrupted b1 volume plus the single good one plus foreign volume.
        mixed_sink = CountingSink()
        self.assertFalse(restore_observation(
            bid1, [good_b1, str(b1_paths[2]), b2_str[2]],
            mixed_sink, self.scratch))
        self.assertEqual(mixed_sink.write_calls, 0)

        # Positive controls: the two pristine good b1 volumes still deliver,
        # and the corrupted third cannot be substituted.
        control = RecordingSink()
        self.assertTrue(restore_observation(
            bid1, [str(b1_paths[0]), str(b1_paths[1])], control, self.scratch))
        self.assertEqual(control.value(), self.payload1)
        broken_only = CountingSink()
        self.assertFalse(restore_observation(
            bid1, [str(b1_paths[0]), str(b1_paths[2])],
            broken_only, self.scratch))
        self.assertEqual(broken_only.write_calls, 0)

        # --- 5) Odd-length payload, remove each volume in turn. -----------
        odd_payload = bytes((i * 53 + 11) & 0xFF for i in range(12345))  # odd
        self.assertEqual(ingest(self.arc_a, 'ODD', 1, odd_payload),
                         [(1, 'accepted')])
        odd_bid, odd_paths = pack_files(
            self.arc_a, 'ODD', 1, self.media / 'odd12345')
        for removed in range(3):
            remaining = [p for i, p in enumerate(odd_paths) if i != removed]
            # Arbitrary order, plus a repeated path for good measure.
            if removed == 0:
                remaining = [remaining[1], remaining[0]]
            sink = RecordingSink()
            self.assertTrue(restore_observation(
                odd_bid, remaining + [remaining[0]], sink, self.scratch),
                'removed volume %d' % removed)
            self.assertEqual(sink.value(), odd_payload,
                             'removed volume %d' % removed)

        # --- 6) Original archive export still serves the original bytes. ---
        check_a = RecordingSink()
        self.assertTrue(self.arc_a.copy_payload('SAME', 7, check_a))
        self.assertEqual(check_a.value(), self.payload1)
        check_b = RecordingSink()
        self.assertTrue(self.arc_b.copy_payload('SAME', 7, check_b))
        self.assertEqual(check_b.value(), self.payload2)
        odd_check = RecordingSink()
        self.assertTrue(self.arc_a.copy_payload('ODD', 1, odd_check))
        self.assertEqual(odd_check.value(), odd_payload)
        self.assertEqual(self.arc_a._counts['SAME'], 1)
        self.assertEqual(self.arc_a._bytes_used['SAME'], MAX_PAYLOAD_BYTES)


class BundleMemoryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.arc = FramedArchive(self.tmp / 'mem', ['MEM'])
        self.payload = bytes((i * 131 + 17) & 0xFF
                             for i in range(MAX_PAYLOAD_BYTES))
        self.assertEqual(ingest(self.arc, 'MEM', 1, self.payload,
                               chunk=4096, seed=5), [(1, 'accepted')])
        self.dir = self.tmp / 'vols'
        self.dir.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def test_8m_pack_and_restore_peaks_under_2mib(self):
        paths = [self.dir / ('v%d.vol' % i) for i in range(3)]
        targets = [open(p, 'wb') for p in paths]
        tracemalloc.start()
        try:
            bid = self.arc.pack_observation('MEM', 1, targets)
            _, peak_pack = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        for handle in targets:
            handle.close()
        self.assertTrue(bid)
        self.assertLessEqual(peak_pack, PEAK_LIMIT,
                             'pack peak %d' % peak_pack)
        for path in paths:
            self.assertLessEqual(path.stat().st_size, VOL_LIMIT)

        # Restore the XOR pair (volumes 1 and 2) so the bounded XOR path is
        # measured too; sink accumulates nothing.
        sink = CountingSink()
        tracemalloc.start()
        try:
            ok = restore_observation(
                bid, [str(paths[1]), str(paths[2])], sink,
                str(self.tmp / 'scratch'))
            _, peak_restore = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertTrue(ok)
        self.assertEqual(sink.bytes_written, MAX_PAYLOAD_BYTES)
        self.assertLessEqual(peak_restore, PEAK_LIMIT,
                             'restore peak %d' % peak_restore)

        # Every pair delivers byte-exact content (outside tracing).
        import itertools
        for pair in itertools.combinations(range(3), 2):
            check = RecordingSink()
            self.assertTrue(restore_observation(
                bid, [str(paths[i]) for i in pair], check,
                str(self.tmp / 'scratch')))
            self.assertEqual(check.value(), self.payload)


if __name__ == '__main__':
    unittest.main(verbosity=2)
