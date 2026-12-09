#!/usr/bin/env python3
"""End-to-end acceptance scenario for the three-volume bundle feature.

Runs the exact procedure from the task statement:

1. Pack one 8 MiB observation from archive A into three volumes (bundle 1).
2. Pack a different 8 MiB observation at the same station/seq from another
   archive B (bundle 2).
3. Damage the tail of one bundle-1 volume; restore bundle 1 from the other
   two volumes while a volume path is swapped to the bundle-2 counterpart
   at the sink's first write.  Verify bytes and the size/memory limits.
4. With only one complete bundle-1 volume offered, mixing in a bundle-2
   volume or a duplicate copy of the same bundle-1 volume is rejected with
   zero sink writes.
5. For one odd-length payload, remove each volume in turn and restore.
6. Confirm the original archive's copy_payload still reads the original
   bytes (packing changed nothing).

Run:  python3 -B bundle_scenario.py
"""

import os
import shutil
import tempfile
import tracemalloc
from pathlib import Path

from cbor_stream import FramedArchive, MAX_PAYLOAD_BYTES, restore_observation
from test_framed_archive import CountingSink, RecordingSink, observation, ShortReadStream

MIB = 1024 * 1024
VOL_LIMIT = 4 * MIB + 32 * 1024
MEM_LIMIT = 2 * MIB


def ingest(arc, station, seq, payload, chunk=4096, seed=None):
    stream = ShortReadStream(observation(station, seq, payload),
                             chunk=chunk, seed=seed)
    results = list(arc.ingest(stream))
    assert results == [(1, 'accepted')], results


class SwapSink:
    """File-backed sink that replaces one volume path on its first write."""

    def __init__(self, out_path, swap_from, swap_in):
        self.out = open(out_path, 'wb')
        self.swap_from = swap_from
        self.swap_in = swap_in
        self.swapped = False
        self.calls = 0

    def write(self, data):
        self.calls += 1
        if not self.swapped:
            self.swapped = True
            os.replace(self.swap_in, self.swap_from)
        return self.out.write(data)

    def close(self):
        self.out.close()


def main():
    tmp = Path(tempfile.mkdtemp(prefix='bundle-scenario-'))
    try:
        root_a = tmp / 'archive-a'
        root_b = tmp / 'archive-b'
        media = tmp / 'media'
        work = tmp / 'work'
        scratch = tmp / 'scratch'
        media.mkdir()
        work.mkdir()
        scratch.mkdir()

        arc_a = FramedArchive(root_a, ['SAME', 'ODD'])
        arc_b = FramedArchive(root_b, ['SAME'])

        payload1 = bytes((i * 131 + 17) & 0xFF for i in range(MAX_PAYLOAD_BYTES))
        payload2 = bytes((i * 73 + 201) & 0xFF for i in range(MAX_PAYLOAD_BYTES))
        print('payload1 %d bytes, payload2 %d bytes' % (len(payload1), len(payload2)))
        ingest(arc_a, 'SAME', 7, payload1, seed=5)
        ingest(arc_b, 'SAME', 7, payload2, seed=9)

        # --- Pack bundle 1 with tracemalloc around the call ----------------
        b1_dir = media / 'b1'
        b1_dir.mkdir()
        b1_paths = [b1_dir / ('v%d.vol' % i) for i in range(3)]
        targets = [open(p, 'wb') for p in b1_paths]
        tracemalloc.start()
        try:
            bid1 = arc_a.pack_observation('SAME', 7, targets)
            _, peak_pack = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        for handle in targets:
            handle.close()
        print('\n[bundle 1] id=%s' % bid1)
        print('  pack tracemalloc peak: %d bytes (%.3f MiB), limit 2 MiB -> %s'
              % (peak_pack, peak_pack / MIB, 'OK' if peak_pack <= MEM_LIMIT else 'FAIL'))

        # --- Pack bundle 2 from the other archive --------------------------
        b2_dir = media / 'b2'
        b2_dir.mkdir()
        b2_paths = [b2_dir / ('v%d.vol' % i) for i in range(3)]
        targets2 = [open(p, 'wb') for p in b2_paths]
        bid2 = arc_b.pack_observation('SAME', 7, targets2)
        for handle in targets2:
            handle.close()
        print('[bundle 2] id=%s (distinct: %s)' % (bid2, bid1 != bid2))

        all_paths = [(p, 'b1') for p in b1_paths] + [(p, 'b2') for p in b2_paths]
        for path, tag in all_paths:
            size = path.stat().st_size
            print('  %s %s: %d bytes (%.6f MiB); cap %d -> %s'
                  % (tag, path.name, size, size / MIB, VOL_LIMIT,
                     'OK' if size <= VOL_LIMIT else 'FAIL'))
            assert size <= VOL_LIMIT

        # --- Damage the tail of bundle-1 volume 2 ---------------------------
        victim = b1_paths[2]
        with open(victim, 'r+b') as handle:
            handle.seek(-40, os.SEEK_END)
            handle.write(b'\xC0' * 40)
        print('\nDamaged tail of %s (40 bytes overwritten at EOF-40)' % victim.name)

        use0 = work / 'use0.vol'
        use1 = work / 'use1.vol'
        swap_in = work / 'swap-in-b2-v0.vol'
        delivered = work / 'delivered.bin'
        shutil.copyfile(b1_paths[0], use0)
        shutil.copyfile(b1_paths[1], use1)
        shutil.copyfile(b2_paths[0], swap_in)

        sink = SwapSink(delivered, use0, swap_in)
        tracemalloc.start()
        try:
            ok = restore_observation(bid1, [str(use0), str(use1)], sink, scratch)
            _, peak_restore = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        sink.close()

        got = delivered.read_bytes()
        print('\n[swap restore] ok=%s swapped=%s sink_calls=%d'
              % (ok, sink.swapped, sink.calls))
        print('  restore tracemalloc peak: %d bytes (%.3f MiB), limit 2 MiB -> %s'
              % (peak_restore, peak_restore / MIB,
                 'OK' if peak_restore <= MEM_LIMIT else 'FAIL'))
        assert ok and sink.swapped and got == payload1
        print('  delivered %d bytes == payload1: OK' % len(got))

        # --- Rejection cases with one good bundle-1 volume ------------------
        good = str(b1_paths[1])
        for label, volumes in (
            ('one b1 volume + foreign b2 volume', [good, str(b2_paths[1])]),
            ('one b1 volume + same path duplicate', [good, good]),
            ('one b1 volume + separate identical copy',
             [good, str(work / 'copy-b1-v1.vol')]),
            ('good + corrupted b1 + foreign',
             [good, str(b1_paths[2]), str(b2_paths[2])]),
        ):
            if label.startswith('one b1 volume + separate'):
                shutil.copyfile(b1_paths[1], work / 'copy-b1-v1.vol')
            rsink = CountingSink()
            result = restore_observation(bid1, volumes, rsink, scratch)
            status = 'OK' if (result is False and rsink.write_calls == 0) else 'FAIL'
            print('[reject] %-42s -> %s, sink writes=%d [%s]'
                  % (label, result, rsink.write_calls, status))
            assert result is False and rsink.write_calls == 0

        # Positive control with the two pristine good volumes.
        control = RecordingSink()
        assert restore_observation(bid1, [str(b1_paths[0]), str(b1_paths[1])],
                                   control, scratch)
        assert control.value() == payload1
        print('[control] pristine b1 v0+v1 restore byte-exact: OK')

        # --- Odd-length payload, remove each volume -------------------------
        odd = bytes((i * 53 + 11) & 0xFF for i in range(12345))
        assert len(odd) % 2 == 1
        ingest(arc_a, 'ODD', 1, odd)
        odd_dir = media / 'odd'
        odd_dir.mkdir()
        odd_paths = []
        odd_targets = [open(odd_dir / ('v%d.vol' % i), 'wb') for i in range(3)]
        odd_bid = arc_a.pack_observation('ODD', 1, odd_targets)
        for handle in odd_targets:
            handle.close()
        odd_paths = [str(odd_dir / ('v%d.vol' % i)) for i in range(3)]
        print('\n[odd payload %d bytes] bundle=%s' % (len(odd), odd_bid))
        for removed in range(3):
            remaining = [p for i, p in enumerate(odd_paths) if i != removed]
            rsink = RecordingSink()
            ok = restore_observation(odd_bid, remaining, rsink, scratch)
            match = rsink.value() == odd
            print('  remove volume %d -> restore=%s byte-exact=%s'
                  % (removed, ok, match))
            assert ok and match

        # --- Archive export untouched --------------------------------------
        for arc, station, seq, expected in (
            (arc_a, 'SAME', 7, payload1),
            (arc_b, 'SAME', 7, payload2),
            (arc_a, 'ODD', 1, odd),
        ):
            csink = RecordingSink()
            assert arc.copy_payload(station, seq, csink)
            assert csink.value() == expected
        print('\n[archive] copy_payload reads original bytes for all records: OK')
        print('[archive] arc_a counts SAME=%d bytes=%d; ODD=%d bytes=%d'
              % (arc_a._counts['SAME'], arc_a._bytes_used['SAME'],
                 arc_a._counts['ODD'], arc_a._bytes_used['ODD']))
        assert list(scratch.iterdir()) == []
        print('[scratch] no work files left: OK')
        print('\nALL ACCEPTANCE CHECKS PASSED')
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    main()
