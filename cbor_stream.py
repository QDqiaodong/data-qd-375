"""Decode length-bounded CBOR sequence records in a small telemetry profile."""

import contextlib
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import threading
import uuid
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

MAX_RETIRE_SEQS = 128                      # retire_replay batch size bound
UINT64_MAX = (1 << 64) - 1                 # largest CBOR unsigned integer
REPLAY_TOKEN_PREFIX = 'rp_'
REPLAY_TOKEN_RE = re.compile(r'^rp_[0-9a-f]{32}\Z')
LOCK_FILE_NAME = 'archive.lock'
REPLAYS_DIRNAME = 'replays'
STAGING_PREFIX = '.staging-'
TEMP_NAME_RE = re.compile(r'^\.(?:spool|meta)-(\d+)-[0-9a-f]{8,}\.tmp\Z')
STAGING_NAME_RE = re.compile(r'^\.staging-(\d+)-[0-9a-f]{8,}\Z')

# Process-wide serialization of archive mutations keyed by resolved root.
# The cross-process flock only coordinates separate processes; these reentrant
# locks additionally keep threads (and several FramedArchive instances pointing
# at one root inside one process) from contending on independent flock fds.
_ROOT_LOCK_GUARD = threading.Lock()
_ROOT_RLOCKS = {}


def _root_rlock(root):
    key = str(Path(root).resolve(strict=False))
    with _ROOT_LOCK_GUARD:
        rlock = _ROOT_RLOCKS.get(key)
        if rlock is None:
            rlock = threading.RLock()
            _ROOT_RLOCKS[key] = rlock
        return rlock


def _valid_uint_seq(value):
    """True for a Python int representable as a definite CBOR uint."""
    return (isinstance(value, int) and not isinstance(value, bool)
            and 0 <= value <= UINT64_MAX)


def _pid_is_alive(pid):
    """Whether a process with ``pid`` may still own on-disk temp files.

    A zombie (killed but not yet reaped) is treated as gone: its files are
    orphans and safe to reclaim.
    """
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return True
    try:
        with open('/proc/%d/stat' % pid, 'rb') as handle:
            stat_line = handle.read()
        # The process name is wrapped in parentheses and may itself contain
        # parentheses; the state byte follows the final closing paren.
        after_comm = stat_line[stat_line.rfind(b')') + 2:]
        return after_comm[:1] != b'Z'
    except OSError:
        return True


def _pid_from_temp_name(name, pattern):
    match = pattern.match(name)
    if not match:
        return None
    try:
        return int(match.group(1))
    except (TypeError, ValueError):
        return None


def _new_tagged_temp(directory, kind):
    """Create an owner-pid tagged temporary file inside ``directory``.

    The tag lets crash recovery distinguish files left by a killed writer
    (creator pid dead) from files of a still-running writer.
    """
    name = '.%s-%d-%s.tmp' % (kind, os.getpid(), uuid.uuid4().hex)
    path = os.path.join(str(directory), name)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
    return fd, path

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
        fd, path = _new_tagged_temp(directory, 'spool')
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
        self.replays_dir = self.root / REPLAYS_DIRNAME
        self.records_dir.mkdir(parents=True, exist_ok=True)
        self.tmp_dir.mkdir(parents=True, exist_ok=True)
        self.replays_dir.mkdir(parents=True, exist_ok=True)

        self._roster_path = self.root / 'roster.json'
        self._load_roster(roster)

        # key: (station, seq) -> {'payload': path, 'length': int, 'rid': str|None}
        self._records = {}
        self._counts = {name: 0 for name in roster}
        self._bytes_used = {name: 0 for name in roster}
        self._scan()
        # Reclaim artifacts left by processes killed mid-operation.  This is
        # best-effort and only removes files whose creator process is gone,
        # plus incomplete commit directories while no commit lock is held.
        self._recover_after_open()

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
                'rid': meta.get('rid'),
            }
            self._counts[station] = self._counts.get(station, 0) + 1
            self._bytes_used[station] = self._bytes_used.get(station, 0) + length

    def _refresh_station(self, station):
        """Rebuild one station's cached state directly from durable files.

        Lets a long-lived archive observe commits made by another archive
        instance or process for the same root before making an admission
        decision.
        """
        for key in [key for key in self._records if key[0] == station]:
            del self._records[key]
        count = 0
        used = 0
        station_dir = self.records_dir / station
        if station_dir.is_dir():
            for meta_path in sorted(station_dir.glob('*/meta.json')):
                try:
                    meta = json.loads(meta_path.read_text(encoding='utf-8'))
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
                    'rid': meta.get('rid'),
                }
                count += 1
                used += length
        self._counts[station] = count
        self._bytes_used[station] = used

    # -- cross-process / thread write coordination -------------------------

    @contextlib.contextmanager
    def _write_lock(self):
        """Serialize mutation commit sections across threads and processes.

        The lock is never held while streaming to a caller sink or while
        reading an ingest source, so a blocked receiver cannot stall commits.
        """
        rlock = _root_rlock(self.root)
        with rlock:
            lock_path = self.root / LOCK_FILE_NAME
            fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o644)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                os.close(fd)

    def _try_commit_lock(self):
        """Acquire the commit lock non-blockingly for open-time recovery.

        Returns an open fd (already locked) or ``None`` when a commit
        critical section is in progress in another thread/process.
        """
        lock_path = self.root / LOCK_FILE_NAME
        fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o644)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return None
        return fd

    # -- crash recovery / space reclamation --------------------------------

    def _sweep_temp_files(self):
        """Remove pid-tagged temp files owned by dead processes."""
        if not self.tmp_dir.is_dir():
            return
        changed = False
        for path in self.tmp_dir.iterdir():
            if not path.is_file():
                continue
            pid = _pid_from_temp_name(path.name, TEMP_NAME_RE)
            if pid is None or _pid_is_alive(pid):
                # Unknown naming (or a still-running owner): leave it alone.
                continue
            try:
                path.unlink()
                changed = True
            except FileNotFoundError:
                pass
        if changed:
            _fsync_directory(self.tmp_dir)

    def _sweep_staging_dirs(self):
        """Remove replay staging directories left by a killed begin."""
        if not self.replays_dir.is_dir():
            return
        for path in self.replays_dir.iterdir():
            if not path.is_dir() or not path.name.startswith(STAGING_PREFIX):
                continue
            pid = _pid_from_temp_name(path.name, STAGING_NAME_RE)
            if pid is not None and _pid_is_alive(pid):
                continue
            shutil.rmtree(path, ignore_errors=True)
        _fsync_directory(self.replays_dir)

    def _sweep_orphan_record_dirs(self):
        """Remove record directories whose commit marker (meta.json) is absent.

        Caller must hold the commit lock so no admission is between payload
        adoption and metadata publication.
        """
        if not self.records_dir.is_dir():
            return
        for station_dir in self.records_dir.iterdir():
            if not station_dir.is_dir():
                continue
            for record_dir in station_dir.iterdir():
                if not record_dir.is_dir():
                    continue
                if not (record_dir / 'meta.json').is_file():
                    shutil.rmtree(record_dir, ignore_errors=True)
            _fsync_directory(station_dir)
        _fsync_directory(self.records_dir)

    def _recover_after_open(self):
        """Reclaim interrupted-operation leftovers after (re)opening."""
        fd = self._try_commit_lock()
        if fd is None:
            # A commit is in flight elsewhere; leave every artifact alone.
            return
        try:
            self._sweep_temp_files()
            self._sweep_staging_dirs()
            self._sweep_orphan_record_dirs()
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)

    def _recover_locked(self):
        """Recovery while the caller already holds ``_write_lock``."""
        self._sweep_temp_files()
        self._sweep_staging_dirs()
        self._sweep_orphan_record_dirs()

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

        with self._write_lock():
            # Another instance/process may have retired or admitted records.
            self._refresh_station(station)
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

            rid = uuid.uuid4().hex
            meta = {
                'version': 2,
                'station': station,
                'seq': seq,
                'length': spool.length,
                'sha256': spool.digest(),
                'rid': rid,
            }
            meta_path = record_dir / 'meta.json'
            meta_tmp_name = '.meta-%d-%s.tmp' % (os.getpid(), uuid.uuid4().hex)
            meta_tmp = self.tmp_dir / meta_tmp_name
            try:
                with open(meta_tmp, 'w', encoding='utf-8') as handle:
                    json.dump(meta, handle, separators=(',', ':'))
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(meta_tmp, meta_path)
            except BaseException:
                try:
                    meta_tmp.unlink()
                except FileNotFoundError:
                    pass
                raise
            _fsync_directory(record_dir)
            _fsync_directory(self.records_dir / station)
            _fsync_directory(self.tmp_dir)

            self._records[key] = {
                'payload': str(payload_path),
                'length': spool.length,
                'rid': rid,
            }
            self._counts[station] = self._counts.get(station, 0) + 1
            self._bytes_used[station] = self._bytes_used.get(station, 0) + spool.length
            return STATUS_ACCEPTED

    # -- export ------------------------------------------------------------

    def _current_payload_path(self, station, seq):
        """Locate the durable current payload for an identity.

        Resolved from disk on every call so an archive opened before another
        process/thread retired or re-ingested a record immediately observes
        the committed state.  Returns ``None`` when the identity is absent or
        its commit is incomplete.
        """
        record_dir = self.records_dir / station / str(seq)
        meta_path = record_dir / 'meta.json'
        payload_path = record_dir / 'payload.bin'
        try:
            with open(meta_path, 'r', encoding='utf-8') as handle:
                meta = json.load(handle)
            int(meta['seq'])
            int(meta['length'])
        except (OSError, ValueError, KeyError, TypeError):
            return None
        if not payload_path.is_file():
            return None
        return payload_path

    @staticmethod
    def _stream_handle(handle, sink):
        """Copy an open binary file to a blocking sink through bounded buffers."""
        while True:
            chunk = handle.read(STREAM_CHUNK)
            if not chunk:
                break
            sink.write(chunk)

    def copy_payload(self, station, seq, sink):
        """Write the stored logical payload to blocking receiver ``sink``.

        Returns ``True`` when the record exists and the payload was copied,
        ``False`` (without writing anything) when the identity is unknown.
        """
        payload_path = self._current_payload_path(station, seq)
        if payload_path is None:
            return False
        try:
            handle = open(payload_path, 'rb')
        except OSError:
            # A concurrent retirement/removal won the race after resolution.
            return False
        with handle:
            self._stream_handle(handle, sink)
        return True

    # -- replay pinning ------------------------------------------------------

    def _replay_token_dir(self, token):
        if not isinstance(token, str) or not REPLAY_TOKEN_RE.fullmatch(token):
            return None
        return self.replays_dir / token

    def _load_replay(self, token):
        """Load a durable replay batch document; ``None`` when unusable."""
        token_dir = self._replay_token_dir(token)
        if token_dir is None:
            return None
        doc_path = token_dir / 'replay.json'
        try:
            with open(doc_path, 'r', encoding='utf-8') as handle:
                doc = json.load(handle)
        except (OSError, ValueError):
            return None
        if not isinstance(doc, dict) or doc.get('token') != token:
            return None
        if doc.get('station') not in self._station_set:
            # The roster is fixed for this root; a foreign/corrupt document
            # must never grant replay access.
            return None
        records = doc.get('records')
        seqs = doc.get('seqs')
        if not isinstance(records, dict) or not isinstance(seqs, list):
            return None
        return doc

    def _find_active_replay(self, station):
        """Return the token of the one active replay for ``station`` or None."""
        if not self.replays_dir.is_dir():
            return None
        for doc_path in sorted(self.replays_dir.glob(REPLAY_TOKEN_PREFIX + '*/replay.json')):
            try:
                with open(doc_path, 'r', encoding='utf-8') as handle:
                    doc = json.load(handle)
            except (OSError, ValueError):
                continue
            if isinstance(doc, dict) and doc.get('station') == station:
                token = doc.get('token')
                if isinstance(token, str) and REPLAY_TOKEN_RE.fullmatch(token):
                    return token
        return None

    def _ensure_record_rid(self, meta_path, meta):
        """Give a pre-replay (possibly old-format) metadata a stable version id."""
        rid = meta.get('rid')
        if isinstance(rid, str) and rid:
            return rid
        rid = uuid.uuid4().hex
        meta['rid'] = rid
        meta['version'] = 2
        record_dir = meta_path.parent
        meta_tmp = self.tmp_dir / ('.meta-%d-%s.tmp' % (os.getpid(), uuid.uuid4().hex))
        try:
            with open(meta_tmp, 'w', encoding='utf-8') as handle:
                json.dump(meta, handle, separators=(',', ':'))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(meta_tmp, meta_path)
        except BaseException:
            try:
                meta_tmp.unlink()
            except FileNotFoundError:
                pass
            raise
        _fsync_directory(record_dir)
        _fsync_directory(record_dir.parent)
        _fsync_directory(self.tmp_dir)
        return rid

    def _pin_payload(self, payload_path, pin_path):
        """Pin the exact record bytes for replay.

        A hard link shares the durable inode with the current record, so
        retiring/unlinking the current path leaves the replay bytes intact
        at no extra data cost.  A bounded streaming copy is the fallback for
        filesystems without hard-link support.
        """
        try:
            os.link(str(payload_path), str(pin_path))
            return 'link'
        except OSError:
            fd, tmp_path = _new_tagged_temp(pin_path.parent, 'pin')
            os.close(fd)
            try:
                with open(payload_path, 'rb') as src, open(tmp_path, 'wb') as dst:
                    while True:
                        chunk = src.read(STREAM_CHUNK)
                        if not chunk:
                            break
                        dst.write(chunk)
                    dst.flush()
                    os.fsync(dst.fileno())
                os.replace(tmp_path, pin_path)
            except BaseException:
                try:
                    os.unlink(tmp_path)
                except FileNotFoundError:
                    pass
                raise
            return 'copy'

    def begin_replay(self, station):
        """Pin the station's current records as a fixed, reopenable batch.

        Returns ``(token, seqs)`` where ``seqs`` is the ascending tuple of
        every stored seq for ``station`` at call time and ``token`` is a
        saveable string usable with :meth:`copy_replay` from any process that
        reopens this root with the same roster.

        Raises ``ValueError`` for an unregistered station or when the station
        already has an unfinished replay batch.
        """
        if station not in self._station_set:
            raise ValueError('station is not registered: %r' % (station,))

        with self._write_lock():
            active = self._find_active_replay(station)
            if active is not None:
                raise ValueError('station %r already has an unfinished replay %s'
                                 % (station, active))

            # Enumerate the exact current batch from durable metadata.
            batch = []  # (seq, meta_path, meta, payload_path)
            station_dir = self.records_dir / station
            if station_dir.is_dir():
                for meta_path in sorted(station_dir.glob('*/meta.json')):
                    try:
                        meta = json.loads(meta_path.read_text(encoding='utf-8'))
                        seq = int(meta['seq'])
                    except (OSError, ValueError, KeyError, TypeError):
                        continue
                    payload_path = meta_path.parent / 'payload.bin'
                    if not payload_path.is_file() or not _valid_uint_seq(seq):
                        continue
                    batch.append((seq, meta_path, meta, payload_path))
            batch.sort(key=lambda item: item[0])

            token = REPLAY_TOKEN_PREFIX + secrets.token_hex(16)
            staging_name = STAGING_PREFIX + '%d-%s' % (os.getpid(), uuid.uuid4().hex)
            staging_dir = self.replays_dir / staging_name
            payloads_dir = staging_dir / 'payloads'
            payloads_dir.mkdir(parents=True, exist_ok=False)

            records_doc = {}
            seqs = []
            try:
                for seq, meta_path, meta, payload_path in batch:
                    rid = self._ensure_record_rid(meta_path, meta)
                    pin_name = '%d.bin' % seq
                    pin_path = payloads_dir / pin_name
                    pin_kind = self._pin_payload(payload_path, pin_path)
                    records_doc[str(seq)] = {
                        'rid': rid,
                        'length': int(meta['length']),
                        'sha256': meta.get('sha256'),
                        'pin': 'payloads/' + pin_name,
                        'pin_kind': pin_kind,
                    }
                    seqs.append(seq)

                doc = {
                    'format': 'framed-replay/1',
                    'token': token,
                    'station': station,
                    'seqs': seqs,
                    'records': records_doc,
                }
                doc_path = staging_dir / 'replay.json'
                with open(doc_path, 'w', encoding='utf-8') as handle:
                    json.dump(doc, handle, separators=(',', ':'))
                    handle.flush()
                    os.fsync(handle.fileno())
                _fsync_directory(staging_dir)

                final_dir = self.replays_dir / token
                os.replace(str(staging_dir), str(final_dir))
                _fsync_directory(self.replays_dir)
            except BaseException:
                shutil.rmtree(staging_dir, ignore_errors=True)
                raise

            # Keep this instance's cache consistent with any rid enrichment.
            self._refresh_station(station)
            return token, tuple(seqs)

    def copy_replay(self, token, seq, sink):
        """Stream one pinned batch record using the ``copy_payload`` convention.

        Returns ``True`` only for a live token whose fixed batch contains
        ``seq``; invalid/ended tokens and foreign seqs return ``False``
        without writing to ``sink``.
        """
        doc = self._load_replay(token)
        if doc is None or not _valid_uint_seq(seq):
            return False
        entry = doc['records'].get(str(seq))
        if not isinstance(entry, dict):
            return False
        pin_path = self._replay_token_dir(token) / entry['pin']
        if not pin_path.is_file():
            return False
        try:
            handle = open(pin_path, 'rb')
        except OSError:
            # The batch could have been ended/removed concurrently.
            return False
        with handle:
            self._stream_handle(handle, sink)
        return True

    def retire_replay(self, token, seqs):
        """Retire a whole sub-batch of pinned records, atomically per call.

        ``seqs`` must contain 1..128 distinct valid CBOR unsigned integers
        that all still name the exact record versions pinned by this replay.
        On full match the current records are removed and their count/byte
        quota released; the replay pins remain readable.  Any mismatch or
        invalid token leaves everything unchanged and returns ``False``.
        """
        doc = self._load_replay(token)
        if doc is None:
            return False

        try:
            requested = list(seqs)
        except TypeError:
            return False
        if not (1 <= len(requested) <= MAX_RETIRE_SEQS):
            return False
        seen = set()
        for seq in requested:
            if not _valid_uint_seq(seq) or seq in seen:
                return False
            seen.add(seq)

        station = doc['station']
        batch_records = doc['records']

        with self._write_lock():
            # Re-validate the token under the lock: end_replay may have
            # removed the batch between the load and acquiring the lock.
            if self._load_replay(token) is None:
                return False

            plan = []
            for seq in requested:
                entry = batch_records.get(str(seq))
                if not isinstance(entry, dict):
                    return False  # seq was never in this fixed batch

                record_dir = self.records_dir / station / str(seq)
                meta_path = record_dir / 'meta.json'
                payload_path = record_dir / 'payload.bin'
                try:
                    with open(meta_path, 'r', encoding='utf-8') as handle:
                        current_meta = json.load(handle)
                    current_rid = current_meta.get('rid')
                    current_length = int(current_meta['length'])
                except (OSError, ValueError, KeyError, TypeError):
                    return False
                if not payload_path.is_file():
                    return False
                # Version identity is the per-admission rid, never the bytes:
                # a re-ingested record with identical payload is a new record.
                if current_rid != entry.get('rid'):
                    return False
                plan.append((record_dir, seq, current_length))

            # Every requested seq is still the pinned current version: retire
            # all of them.  No mutation happened before this point.
            for record_dir, seq, length in plan:
                shutil.rmtree(record_dir, ignore_errors=False)
                self._records.pop((station, seq), None)
                self._counts[station] = max(0, self._counts.get(station, 0) - 1)
                self._bytes_used[station] = max(
                    0, self._bytes_used.get(station, 0) - length)

            _fsync_directory(self.records_dir / station)
            _fsync_directory(self.records_dir)
            return True

    def end_replay(self, token):
        """End and delete a replay batch.

        Returns ``True`` when an active batch was ended; ``False`` for an
        unknown, malformed or already-ended token.  Pinned bytes are released
        and the token can no longer be used.
        """
        token_dir = self._replay_token_dir(token)
        if token_dir is None or not (token_dir / 'replay.json').is_file():
            return False

        with self._write_lock():
            doc = self._load_replay(token)
            if doc is None:
                return False
            # Reclaim interrupted-operation artifacts before measuring the
            # final directory footprint.
            self._recover_locked()
            shutil.rmtree(token_dir)
            _fsync_directory(self.replays_dir)
            return True

