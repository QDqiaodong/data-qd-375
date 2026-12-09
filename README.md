# CBOR sequence intake

A recorder appends complete CBOR items to a binary stream. `cbor_stream.decode(stream)` returns validated items in order. Integers, byte strings, UTF-8 text, arrays, maps with unique text keys, booleans and null are supported. Only definite lengths are accepted. A truncated or unsupported item stops the iterator with `DecodeError`; earlier results remain available to the caller. Budgets per item are 64 KiB, 1,024 values including keys and containers, and 16 levels below the top-level item.

Use Python 3.11 standard library. The fixtures contain hand-authored, synthetic CBOR sequence bytes. Run `python3 -B -m unittest -v` and `python3 -B demo.py`. The demo reads `[1, -2, 100]` and `00ffd2`, then shows that a truncated second record does not prevent delivery of the first.

## Length-framed archive (`FramedArchive`)

`cbor_stream.FramedArchive(root, stations)` stores the new telemetry link in a caller-owned directory. `stations` is the roster of at most 32 registered station ids (`[A-Za-z0-9_-]{1,32}`); reopening the same `root` must pass the same roster (it is persisted in `roster.json` and the on-disk index is rebuilt on open).

Each `ingest(source)` call reads a non-seekable, possibly short-read blocking byte stream of frames: a 4-byte big-endian body length (legal range `1..10 MiB`) followed by exactly that many body bytes. It is a generator yielding `(frame_number_from_1, status)` in input order, one delivery per fully consumed frame with no read-ahead into the next frame:

- `accepted` — body is a conforming definite 3-key CBOR map (`station`, `seq`, `payload` once each, any order), station is registered, identity `(station, seq)` is new and the station is under its 128-record / 8 MiB limits. The payload is spooled through 64 KiB buffers straight to disk (never assembled in memory), fsynced and atomically renamed before the status is delivered, so it is immediately readable and survives reopen.
- `invalid` — a complete frame whose body violates the CBOR profile (wrong map shape/keys/types, bad station id, oversized or >1024-chunk payload, trailing bytes, …). The frame remainder is drained to the next boundary and ingestion continues.
- `unknown_station` — well-formed but unregistered station.
- `duplicate` / `conflict` — existing `(station, seq)` with byte-identical / different logical payload; both are judged before capacity, so they still apply on a full station.
- `full` — a new identity would exceed 128 records or 8 MiB logical payload for that station.

A truncated frame header, an out-of-range declared length, or an EOF before the declared body is complete raises `DecodeError`; records already `accepted` stay on disk and readable.

`copy_payload(station, seq, sink)` streams the stored logical payload to a blocking receiver and returns `True`; an unknown identity returns `False` without writing. The 8 MiB receive/export paths keep `tracemalloc` peak Python allocations well under 2 MiB.

### Replay pinning (`begin_replay` / `copy_replay` / `retire_replay` / `end_replay`)

When a station is full and a collector is still backfilling, `begin_replay(station)` pins the station's current records as one fixed, reopenable batch and returns `(token, seqs)`: `token` is a saveable `rp_<32 hex>` string and `seqs` is the ascending tuple of every stored seq at call time. Each station has at most one unfinished replay; an unregistered station or an existing active replay raises `ValueError`. The batch document and per-record pins live under `root/replays/<token>/`; pins are hard links to the current payload inodes (streaming-copy fallback where hard links are unavailable), so the batch keeps its original bytes after records are retired or re-ingested at reused seqs. Records accepted after `begin_replay` never join the batch.

Any process that reopens the same `root` with the same roster can call `copy_replay(token, seq, sink)`, which uses the same bounded 64 KiB streaming convention as `copy_payload` and returns `True`; malformed/unknown/ended tokens and seqs outside the batch return `False` without writing. Replay copies take no lock while writing to `sink`, so a blocked slow receiver never stalls `retire_replay` or a concurrent `ingest`.

`retire_replay(token, seqs)` retires 1..128 distinct valid CBOR unsigned seqs as one all-or-nothing batch. Every requested seq must still name the exact record version pinned by the replay (each admission gets a unique `rid` in `meta.json`; byte-identical re-ingestion is a new record with a new `rid`). On a full match the current record directories are removed and the station's record-count and byte quotas are released atomically enough to be durable before the call returns; current `copy_payload` reads immediately miss the records while `copy_replay` still serves the pinned bytes. Any mismatch or invalid token returns `False` with nothing changed. `end_replay(token)` deletes the batch and its pins and returns `True`; unknown or already-ended tokens return `False`.

All commit sections are serialized in-process by a per-root reentrant lock and across processes by `fcntl.flock(root/archive.lock)`; sink streaming and frame reads never hold it. Temp spool/metadata/replay-staging files are pid-tagged under `root/.tmp` and `root/replays`; opening an archive reclaims files owned by dead processes (including a writer killed mid-frame), and `end_replay` runs the same sweep. After the last replay ends with no in-flight operation, the deduplicated regular-file length under `root` stays at or below 10 MiB even when interrupted-operation leftovers were present.

The contract is exercised by `test_framed_archive.py` and `test_replay.py` (run with the same `python3 -B -m unittest -v` command; the latter includes the blocked-sink concurrency case, a SIGKILLed writer process with partial-frame recovery, the 8 MiB `tracemalloc` bounds and the full end-to-end acceptance scenario).
