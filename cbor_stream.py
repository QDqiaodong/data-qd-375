"""Decode length-bounded CBOR sequence records in a small telemetry profile."""

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

MAX_RECORD = 64 * 1024
MAX_ITEMS = 1024
MAX_DEPTH = 16


class DecodeError(ValueError):
    pass


class Record:
    def __init__(self, source):
        self.source = source
        self.remaining = MAX_RECORD
        self.items = MAX_ITEMS

    def take(self, count):
        if count > self.remaining:
            raise DecodeError('record byte limit exceeded')
        data = bytearray()
        while len(data) < count:
            part = self.source.read(count - len(data))
            if not part:
                raise DecodeError('truncated record')
            data.extend(part)
        self.remaining -= count
        return bytes(data)

    def read(self, lead, depth):
        kind, arg = lead >> 5, lead & 31
        self.items -= 1
        if self.items < 0 or depth > MAX_DEPTH:
            raise DecodeError('record nesting or item limit exceeded')
        if kind == 7 and arg in (20, 21, 22):
            return (False, True, None)[arg - 20]
        if kind > 5 or arg > 27:
            raise DecodeError('unsupported CBOR type or length')
        count = arg if arg < 24 else int.from_bytes(self.take(1 << (arg - 24)), 'big')
        if kind in (0, 1):
            return count if kind == 0 else -1 - count
        if kind in (2, 3):
            data = self.take(count)
            if kind == 2:
                return data
            try:
                return data.decode('utf-8')
            except UnicodeDecodeError as exc:
                raise DecodeError('invalid UTF-8 text') from exc
        if count * (kind - 3) > self.items:
            raise DecodeError('record item limit exceeded')
        if kind == 4:
            return [self.child(depth) for _ in range(count)]
        result = {}
        for _ in range(count):
            key = self.child(depth)
            if type(key) is not str or key in result:
                raise DecodeError('map key is not unique text')
            result[key] = self.child(depth)
        return result

    def child(self, depth):
        return self.read(self.take(1)[0], depth + 1)


def decode(source):
    """Yield complete records from a blocking binary stream until clean EOF."""
    while head := source.read(1):
        statement = Record(source)
        statement.remaining -= 1
        yield statement.read(head[0], 0)


# ---------------------------------------------------------------------------
# Length-framed CBOR observation archive
# ---------------------------------------------------------------------------

FRAME_HEADER_SIZE = 4
MAX_FRAME_BODY = 10 * 1024 * 1024          # legal declared body length: 1..10 MiB
MAX_PAYLOAD_BYTES = 8 * 1024 * 1024        # logical payload per frame
MAX_PAYLOAD_CHUNKS = 1024                  # definite chunks in an indefinite bstr
MAX_STATIONS = 32
MAX_RECORDS_PER_STATION = 128
MAX_STATION_PAYLOAD = 8 * 1024 * 1024
STREAM_CHUNK = 64 * 1024                    # bounded read/write buffer

STATUS_INVALID = 'invalid'
STATUS_UNKNOWN_STATION = 'unknown_station'
STATUS_DUPLICATE = 'duplicate'
STATUS_CONFLICT = 'conflict'
STATUS_FULL = 'full'
STATUS_ACCEPTED = 'accepted'

_KEY_STATION = b'station'
_KEY_SEQ = b'seq'
_KEY_PAYLOAD = b'payload'
_FRAME_KEYS = frozenset((_KEY_STATION, _KEY_SEQ, _KEY_PAYLOAD))
_STATION_RE = re.compile(rb'[A-Za-z0-9_-]{1,32}\Z')


class _InvalidBody(Exception):
    """Internal control signal: a complete frame body violates the profile."""


def _read_frame_header(source):
    """Read exactly four big-endian length bytes.

    Return ``None`` at a clean EOF between frames.  Raise ``DecodeError`` when
    the header itself is cut short by EOF.
    """
    first = source.read(FRAME_HEADER_SIZE)
    if not first:
        return None
    header = bytearray(first)
    while len(header) < FRAME_HEADER_SIZE:
        part = source.read(FRAME_HEADER_SIZE - len(header))
        if not part:
            raise DecodeError('frame header truncated')
        header.extend(part)
    return bytes(header)


class _BodyReader:
    """Read bytes belonging to one declared frame body.

    Every consumed byte is charged against the declared body length so a
    malformed CBOR construct can never make the parser read into the next
    frame.  A source EOF while the frame budget is non-empty means the frame
    body was physically truncated.
    """

    __slots__ = ('source', 'length', 'used')

    def __init__(self, source, length):
        self.source = source
        self.length = length
        self.used = 0

    @property
    def remaining(self):
        return self.length - self.used

    def take(self, size):
        """Read exactly ``size`` body bytes (small CBOR headers/scalars)."""
        if size > self.remaining:
            raise _InvalidBody('CBOR item exceeds the declared frame body')
        out = bytearray()
        while len(out) < size:
            part = self.source.read(size - len(out))
            if not part:
                raise DecodeError('frame body truncated')
            out.extend(part)
        self.used += size
        return bytes(out)

    def take_byte(self):
        return self.take(1)[0]

    def stream(self, size, spool):
        """Copy ``size`` logical bytes through a bounded buffer into ``spool``.

        Tiny short reads are coalesced into a bounded block so a stream that
        returns one byte per call does not pay a file/hash call per byte; the
        block never grows beyond a couple of chunk sizes.
        """
        if size > self.remaining:
            raise _InvalidBody('payload exceeds the declared frame body')
        read = self.source.read
        write = spool.write
        used = self.used
        done = 0
        block = bytearray()
        chunk = STREAM_CHUNK
        while done < size:
            todo = size - done
            want = chunk if todo > chunk else todo
            part = read(want)
            if not part:
                self.used = used
                raise DecodeError('frame body truncated')
            block.extend(part)
            used += len(part)
            done += len(part)
            if len(block) >= chunk or done == size:
                write(block)
                block = bytearray()
        self.used = used

    def drain(self):
        """Discard every remaining byte of this frame to realign the stream."""
        read = self.source.read
        used = self.used
        length = self.length
        chunk = STREAM_CHUNK
        while used < length:
            todo = length - used
            want = chunk if todo > chunk else todo
            part = read(want)
            if not part:
                self.used = used
                raise DecodeError('frame body truncated')
            used += len(part)
        self.used = used


class _Spool:
    """Temporary on-disk destination for one candidate payload.

    Payloads are never accumulated in Python memory: bytes flow from the
    source through a small buffer straight into this file while a checksum and
    the logical length are tracked.
    """

    __slots__ = ('path', '_file', '_hash', 'length', '_closed')

    def __init__(self, directory):
        fd, path = tempfile.mkstemp(prefix='.framed-payload-', dir=directory)
        self.path = path
        self._file = os.fdopen(fd, 'wb', buffering=STREAM_CHUNK)
        self._hash = hashlib.sha256()
        self.length = 0
        self._closed = False

    def write(self, data):
        self._file.write(data)
        self._hash.update(data)
        self.length += len(data)

    def digest(self):
        return self._hash.hexdigest()

    def close(self):
        if not self._closed:
            self._file.flush()
            os.fsync(self._file.fileno())
            self._file.close()
            self._closed = True

    def discard(self):
        self.close()
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass

    def adopt(self, destination):
        self.close()
        os.replace(self.path, destination)

    def cleanup(self):
        """Idempotent finalizer for exception paths."""
        if not self._closed:
            try:
                self._file.close()
            except OSError:
                pass
            self._closed = True
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass


def _definite_argument(reader, ai):
    """Decode a definite CBOR length/uint argument from additional info."""
    if ai < 24:
        return ai
    width = 1 << (ai - 24)  # ai 24/25/26/27 -> 1/2/4/8 bytes
    if width > 8:
        raise _InvalidBody('unsupported CBOR additional information')
    return int.from_bytes(reader.take(width), 'big')


def _parse_text_key(reader):
    lead = reader.take_byte()
    kind, ai = lead >> 5, lead & 31
    if kind != 3 or ai == 31:
        raise _InvalidBody('map key is not a definite-length text string')
    length = _definite_argument(reader, ai)
    return reader.take(length)


def _parse_station(reader):
    lead = reader.take_byte()
    kind, ai = lead >> 5, lead & 31
    if kind != 3 or ai == 31:
        raise _InvalidBody('station is not a definite-length text string')
    length = _definite_argument(reader, ai)
    raw = reader.take(length)
    if not _STATION_RE.fullmatch(raw):
        raise _InvalidBody('station id has an invalid shape')
    return raw.decode('ascii')


def _parse_seq(reader):
    lead = reader.take_byte()
    kind, ai = lead >> 5, lead & 31
    if kind != 0 or ai == 31:
        raise _InvalidBody('seq is not a CBOR unsigned integer')
    return _definite_argument(reader, ai)


def _parse_payload(reader, spool):
    lead = reader.take_byte()
    kind, ai = lead >> 5, lead & 31
    if kind != 2:
        raise _InvalidBody('payload is not a byte string')
    if ai != 31:
        length = _definite_argument(reader, ai)
        if length > MAX_PAYLOAD_BYTES:
            raise _InvalidBody('payload logical length exceeds 8 MiB')
        reader.stream(length, spool)
        return

    # Indefinite-length byte string: <= 1024 definite bstr chunks + break.
    chunks = 0
    total = 0
    while True:
        chunk_lead = reader.take_byte()
        if chunk_lead == 0xFF:  # CBOR break stop code
            break
        chunk_kind, chunk_ai = chunk_lead >> 5, chunk_lead & 31
        if chunk_kind != 2 or chunk_ai == 31:
            raise _InvalidBody('indefinite payload contains a non-chunk item')
        chunk_length = _definite_argument(reader, chunk_ai)
        chunks += 1
        if chunks > MAX_PAYLOAD_CHUNKS:
            raise _InvalidBody('payload has more than 1024 chunks')
        total += chunk_length
        if total > MAX_PAYLOAD_BYTES:
            raise _InvalidBody('payload logical length exceeds 8 MiB')
        reader.stream(chunk_length, spool)


def _parse_frame_body(reader, spool):
    """Validate one complete frame body and extract its identity/payload.

    Returns ``(station, seq)``; the payload has been streamed into ``spool``.
    Raises ``_InvalidBody`` for any profile violation.
    """
    lead = reader.take_byte()
    kind, ai = lead >> 5, lead & 31
    if kind != 5 or ai == 31:
        raise _InvalidBody('frame body is not a definite-length CBOR map')
    map_count = _definite_argument(reader, ai)
    if map_count != 3:
        raise _InvalidBody('frame map must contain exactly three entries')

    station = None
    seq = None
    seen = set()
    for _ in range(3):
        key = _parse_text_key(reader)
        if key not in _FRAME_KEYS or key in seen:
            raise _InvalidBody('unexpected or repeated frame map key')
        seen.add(key)
        if key == _KEY_STATION:
            station = _parse_station(reader)
        elif key == _KEY_SEQ:
            seq = _parse_seq(reader)
        else:
            _parse_payload(reader, spool)

    if station is None or seq is None:
        raise _InvalidBody('frame map is missing a required key')
    if reader.used != reader.length:
        raise _InvalidBody('trailing bytes after the frame map')
    return station, seq


def _files_equal(path_a, path_b):
    with open(path_a, 'rb') as left, open(path_b, 'rb') as right:
        while True:
            chunk_a = left.read(STREAM_CHUNK)
            chunk_b = right.read(STREAM_CHUNK)
            if chunk_a != chunk_b:
                return False
            if not chunk_a:
                return True


def _fsync_directory(path):
    flags = os.O_RDONLY
    if hasattr(os, 'O_DIRECTORY'):
        flags |= os.O_DIRECTORY
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


class FramedArchive:
    """Local directory archive of length-framed CBOR observation records.

    Parameters
    ----------
    root:
        Directory used for durable storage (created if missing).
    stations:
        At most 32 registered station ids.  Reopening the same ``root`` must
        pass the same roster.
    """

    def __init__(self, root, stations):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

        roster = tuple(stations)
        if len(roster) > MAX_STATIONS:
            raise ValueError('at most 32 stations may be registered')
        for name in roster:
            if not isinstance(name, str) or not _STATION_RE.fullmatch(name.encode('ascii')):
                raise ValueError('invalid station id: %r' % (name,))

        self._roster = roster
        self._station_set = frozenset(roster)
        self.records_dir = self.root / 'records'
        self.tmp_dir = self.root / '.tmp'
        self.records_dir.mkdir(parents=True, exist_ok=True)
        self.tmp_dir.mkdir(parents=True, exist_ok=True)

        self._roster_path = self.root / 'roster.json'
        self._load_roster(roster)

        # key: (station, seq) -> {'payload': path, 'length': int}
        self._records = {}
        self._counts = {name: 0 for name in roster}
        self._bytes_used = {name: 0 for name in roster}
        self._scan()

    # -- persistence -------------------------------------------------------

    def _load_roster(self, roster):
        if self._roster_path.exists():
            try:
                data = json.loads(self._roster_path.read_text(encoding='utf-8'))
                old = tuple(data.get('stations', ()))
            except (OSError, ValueError, AttributeError) as exc:
                raise ValueError('cannot read station roster from %s' % self._roster_path) from exc
            if frozenset(old) != frozenset(roster):
                raise ValueError('stations do not match the roster recorded for this archive')
            return
        payload = json.dumps({'version': 1, 'stations': list(roster)}, separators=(',', ':'))
        tmp_path = self._roster_path.with_name('roster.json.tmp')
        tmp_path.write_text(payload, encoding='utf-8')
        os.replace(tmp_path, self._roster_path)
        _fsync_directory(self.root)

    def _scan(self):
        """Rebuild identity/usage state from durable per-record metadata."""
        for meta_path in sorted(self.records_dir.glob('*/*/meta.json')):
            try:
                meta = json.loads(meta_path.read_text(encoding='utf-8'))
                station = meta['station']
                seq = int(meta['seq'])
                length = int(meta['length'])
            except (OSError, ValueError, KeyError, TypeError):
                continue
            payload_path = meta_path.parent / 'payload.bin'
            if not payload_path.is_file():
                continue
            self._records[(station, seq)] = {
                'payload': str(payload_path),
                'length': length,
            }
            self._counts[station] = self._counts.get(station, 0) + 1
            self._bytes_used[station] = self._bytes_used.get(station, 0) + length

    # -- ingestion ---------------------------------------------------------

    def ingest(self, source):
        """Yield ``(frame_number, status)`` for each complete input frame.

        The source is a blocking, non-rereadable byte stream that may perform
        short reads.  Frames are processed strictly in input order and a
        result is yielded only after that frame's bytes have been consumed;
        no bytes of the following frame are read first.

        Raises ``DecodeError`` for a truncated frame header, an out-of-range
        declared length, or a physically incomplete frame body.  Records
        accepted earlier remain durable and are already delivered.
        """
        frame_number = 0
        while True:
            header = _read_frame_header(source)
            if header is None:
                return
            length = int.from_bytes(header, 'big')
            if length < 1 or length > MAX_FRAME_BODY:
                raise DecodeError('frame body length out of range')

            frame_number += 1
            status = self._process_frame(source, length)
            yield frame_number, status

    def _process_frame(self, source, length):
        reader = _BodyReader(source, length)
        spool = _Spool(self.tmp_dir)
        try:
            try:
                station, seq = _parse_frame_body(reader, spool)
            except _InvalidBody:
                # The frame is complete (or its remainder is drained now);
                # resynchronize at the next four-byte header boundary.
                reader.drain()
                return STATUS_INVALID
            return self._admit(station, seq, spool)
        finally:
            spool.cleanup()

    def _admit(self, station, seq, spool):
        if station not in self._station_set:
            spool.discard()
            return STATUS_UNKNOWN_STATION

        key = (station, seq)
        existing = self._records.get(key)
        if existing is not None:
            same_payload = False
            if existing['length'] == spool.length:
                spool.close()
                same_payload = _files_equal(spool.path, existing['payload'])
            spool.discard()
            return STATUS_DUPLICATE if same_payload else STATUS_CONFLICT

        if (self._counts.get(station, 0) >= MAX_RECORDS_PER_STATION or
                self._bytes_used.get(station, 0) + spool.length > MAX_STATION_PAYLOAD):
            spool.discard()
            return STATUS_FULL

        record_dir = self.records_dir / station / str(seq)
        record_dir.mkdir(parents=True, exist_ok=True)
        payload_path = record_dir / 'payload.bin'
        spool.adopt(payload_path)

        meta = {
            'station': station,
            'seq': seq,
            'length': spool.length,
            'sha256': spool.digest(),
        }
        meta_path = record_dir / 'meta.json'
        meta_tmp = record_dir / 'meta.json.tmp'
        with open(meta_tmp, 'w', encoding='utf-8') as handle:
            json.dump(meta, handle, separators=(',', ':'))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(meta_tmp, meta_path)
        _fsync_directory(record_dir)
        _fsync_directory(self.records_dir / station)

        self._records[key] = {'payload': str(payload_path), 'length': spool.length}
        self._counts[station] = self._counts.get(station, 0) + 1
        self._bytes_used[station] = self._bytes_used.get(station, 0) + spool.length
        return STATUS_ACCEPTED

    # -- export ------------------------------------------------------------

    def copy_payload(self, station, seq, sink):
        """Write the stored logical payload to blocking receiver ``sink``.

        Returns ``True`` when the record exists and the payload was copied,
        ``False`` (without writing anything) when the identity is unknown.
        """
        record = self._records.get((station, seq))
        if record is None:
            return False
        with open(record['payload'], 'rb') as handle:
            while True:
                chunk = handle.read(STREAM_CHUNK)
                if not chunk:
                    break
                sink.write(chunk)
        return True

