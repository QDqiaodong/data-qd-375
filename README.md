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

The contract is exercised by `test_framed_archive.py` (run with the same `python3 -B -m unittest -v` command).
