"""Decode length-bounded CBOR sequence records in a small telemetry profile."""

import base64
import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import stat
import threading
import uuid
from bisect import bisect_left, bisect_right
from pathlib import Path

MAX_RECORD = 64 * 1024
MAX_ITEMS = 1024
MAX_DEPTH = 16


class DecodeError(ValueError):
    pass


class CorruptPayloadError(Exception):
    """A stored base payload no longer matches its committed SHA-256.

    Raised by the observation delivery paths (``copy_payload``,
    ``copy_replay`` and ``pack_observation``) once the damaged base has been
    isolated: the receiver never receives a byte of the defective copy.
    Even damage completely covered by a calibration overlay raises this,
    because an old replay pinned to the same base inode would deliver the
    wrong bytes.
    """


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
TICKETS_DIRNAME = 'tickets'
STAGING_PREFIX = '.staging-'
TEMP_NAME_RE = re.compile(
    r'^\.(?:spool|meta|trec|tstate)-(\d+)-[0-9a-f]{8,}\.tmp\Z')
STAGING_NAME_RE = re.compile(r'^\.staging-(\d+)-[0-9a-f]{8,}\Z')

# ---------------------------------------------------------------------------
# Retryable per-station intake tickets (ingest_ticket / confirm_tickets)
#
# Each registered station owns a separate, durable 1-based ticket counter that
# is independent of the frame-level ``seq``.  A ticket is consumed only when
# its frame is admitted as a brand-new observation; that same commit publishes
# a receipt naming the observation.  Repeating the ticket while the receipt is
# unconfirmed replays the original result without touching the source; once
# confirmed the receipt is discarded and the ticket is permanently expired.
# Retire gating: an observation admitted through a ticket may only leave the
# archive via retire_replay after its ticket prefix has been confirmed, so a
# recorder never releases archive quota before the receipt arrived.
# ---------------------------------------------------------------------------

TICKETS_STATE_NAME = 'state.json'
TICKET_RECEIPT_PREFIX = 'r-'
TICKET_RECEIPT_SUFFIX = '.json'
TICKET_PENDING_WINDOW = 32

# ---------------------------------------------------------------------------
# Externally damaged base payloads: isolation and all-or-nothing repair
#
# A payload.bin (or replay pin) whose bytes changed or which was truncated
# after its commit fails its metadata SHA-256 check.  The damaged copy is
# quarantined in place (the serving path replaced by a ``.quarantine-*``
# sibling) so no delivery path can ever stream it, while the record keeps
# its identity, calibration, rid and station quota.  repair_payload then
# restores every quarantined copy of one station/seq through a prepared,
# crash-atomic two-phase transaction directory under ``repairs``.
# ---------------------------------------------------------------------------

QUARANTINE_PREFIX = '.quarantine-'
REPAIRS_DIRNAME = 'repairs'
REPAIR_TXN_PREFIX = '.txn-'
REPAIR_TXN_NAME_RE = re.compile(r'^\.txn-(\d+)-[0-9a-f]{8,}\Z')
REPAIR_PLAN_NAME = 'plan.json'
REPAIR_STAGE_NAME = 'payload.bin'
REPAIR_STATE_PREPARED = 'prepared'
REPAIR_STATE_COMMITTED = 'committed'

# Calibration edits are small in-place byte ranges over an existing version:
# at most 16 segments whose replacement bytes total at most 128 KiB.  The
# calibrated current version is stored as the immutable original payload
# (shared by the replay hard link) plus this compact patch map, so a
# calibration never rewrites the 8 MiB observation and never disturbs the
# pinned pre-calibration replay bytes.
MAX_CALIBRATION_EDITS = 16
MAX_CALIBRATION_EDIT_BYTES = 128 * 1024
CALIB_FORMAT = 'framed-calibration/1'
CALIB_META_VERSION = 3

# ---------------------------------------------------------------------------
# Three-volume offline observation bundles (2-of-3 XOR reconstruction)
#
# An 8 MiB payload N is split at H = ceil(N/2): A = payload[:H],
# B = payload[H:] (length N-H, zero-padded to H when N is odd).  The three
# independently transportable volumes carry A, B||pad and A XOR B||pad.
# Any two distinct, checksum-valid volumes of one bundle reconstruct the
# exact original bytes.  Every volume is a self-describing binary file with a
# header naming the bundle and volume index plus a SHA-256 whole-volume tag.
# ---------------------------------------------------------------------------

BUNDLE_MAGIC = b'FRMBND01'                    # 8-byte volume prefix
BUNDLE_VERSION = 1
BUNDLE_VOLUME_COUNT = 3
BUNDLE_QUORUM = 2                             # any two of three suffice
BUNDLE_SCHEME_XOR23 = 1                       # A, B||pad, A xor B||pad
BUNDLE_DIGEST_SIZE = hashlib.sha256().digest_size
BUNDLE_ID_PREFIX = 'bdl_'
BUNDLE_ID_HEX_LEN = 32
BUNDLE_MAX_BID_LEN = 128
BUNDLE_MAX_HEADER_LEN = 4096
BUNDLE_HEADER_PREFIX_LEN = 13                  # magic(8)+ver(1)+hlen(2)+bidlen(2)
BUNDLE_HEADER_TAIL_LEN = 20                    # idx,cnt,scheme,flags(4)+N(8)+H(8)
BUNDLE_SHARE_CHUNK = STREAM_CHUNK
MAX_BUNDLE_SHARE_BYTES = (MAX_PAYLOAD_BYTES + 1) // 2   # 4 MiB for an 8 MiB payload
BUNDLE_VOLUME_SIZE_LIMIT = 4 * 1024 * 1024 + 32 * 1024  # 4 MiB + 32 KiB, all overhead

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


def _repair_commit_seam():
    """Test seam invoked at the narrow crash window inside a repair commit.

    Production code never overrides this; tests monkeypatch it (in a forked
    worker) to block so the parent can deliver SIGKILL with certainty.
    """
    return None


def _ticket_publish_seam():
    """Test seam invoked after a ticket record's payload is placed, before the
    receipt/metadata publication point.

    Monkeypatched only by the SIGKILL acceptance tests (inside a forked
    worker) so the parent can kill the writer with certainty while the
    observation and its receipt are guaranteed to be jointly unpublished.
    """
    return None


def _ticket_receipt_seam():
    """Test seam invoked after the receipt rename, before the record metadata
    rename (the narrow window in which only the receipt is published).

    Used by the crash-recovery tests to prove an orphaned receipt is rebuilt
    coherently and never replays a phantom acceptance.
    """
    return None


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
STATUS_DAMAGED = 'damaged'
# Ticket-only results for ingest_ticket alongside the ordinary statuses.
STATUS_GAP = 'gap'
STATUS_WINDOW_FULL = 'window_full'
STATUS_EXPIRED = 'expired'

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


# ---------------------------------------------------------------------------
# Bundle volume encoding / verification / reconstruction
# ---------------------------------------------------------------------------

class _BundleInvalid(Exception):
    """A candidate volume is structurally truncated or malformed."""


class _BundleVolume:
    """One validated volume with its still-open file handle."""

    __slots__ = ('handle', 'index', 'payload_length', 'share_length', 'header_len')

    def __init__(self, handle, index, payload_length, share_length, header_len):
        self.handle = handle
        self.index = index
        self.payload_length = payload_length
        self.share_length = share_length
        self.header_len = header_len


def _new_bundle_id():
    """A fresh, non-empty, opaque bundle identifier for one successful pack."""
    return BUNDLE_ID_PREFIX + secrets.token_hex(BUNDLE_ID_HEX_LEN // 2)


def _bundle_encode_header(bundle_id, volume_index, payload_length, share_length):
    """Encode the fixed-shape volume header (the share starts right after it)."""
    bid = bundle_id.encode('ascii')
    if len(bid) > BUNDLE_MAX_BID_LEN:
        raise ValueError('bundle id is too long')
    header_len = (BUNDLE_HEADER_PREFIX_LEN + len(bid)
                  + BUNDLE_HEADER_TAIL_LEN)
    header = bytearray()
    header += BUNDLE_MAGIC
    header.append(BUNDLE_VERSION)
    header += header_len.to_bytes(2, 'big')
    header += len(bid).to_bytes(2, 'big')
    header += bid
    header.append(volume_index)
    header.append(BUNDLE_VOLUME_COUNT)
    header.append(BUNDLE_SCHEME_XOR23)
    header.append(0)  # flags
    header += payload_length.to_bytes(8, 'big')
    header += share_length.to_bytes(8, 'big')
    return bytes(header)


def _bundle_read_exact(handle, size):
    """Read exactly ``size`` bytes, coalescing short reads; EOF is invalid."""
    pieces = []
    remaining = size
    while remaining > 0:
        part = handle.read(remaining)
        if not part:
            raise _BundleInvalid('volume truncated')
        pieces.append(part)
        remaining -= len(part)
    if len(pieces) == 1:
        return pieces[0]
    return b''.join(pieces)


def _bundle_copy_limited(source, write, hasher, limit):
    """Copy exactly ``limit`` payload bytes through bounded blocks.

    Each block is handed to ``write`` and folded into ``hasher``; no payload
    region is ever accumulated in Python memory.
    """
    remaining = limit
    while remaining > 0:
        want = BUNDLE_SHARE_CHUNK if remaining > BUNDLE_SHARE_CHUNK else remaining
        block = source.read(want)
        if not block:
            raise _BundleInvalid('observation payload shorter than its record')
        write(block)
        hasher.update(block)
        remaining -= len(block)


def _bundle_write_xor_parity(source_a, source_b, target, hasher, length):
    """Write ``A XOR Bp`` for ``length`` paired bytes into volume 2."""
    remaining = length
    while remaining > 0:
        want = BUNDLE_SHARE_CHUNK if remaining > BUNDLE_SHARE_CHUNK else remaining
        a = _bundle_read_exact(source_a, want)
        b = source_b.read(want)
        if len(b) < want:
            # The B half is N-H bytes while the paired share is H bytes: for
            # an odd payload there is one declared zero pad byte (and for a
            # 1-byte payload the whole B half is empty).  Treat the EOF
            # shortfall as that zero padding.
            b = b + b'\x00' * (want - len(b))
        # Big-integer XOR runs in C and keeps every live allocation bounded
        # to one chunk (at most 64 KiB per operand/result).
        mixed = (int.from_bytes(a, 'big') ^ int.from_bytes(b, 'big')).to_bytes(want, 'big')
        target.write(mixed)
        hasher.update(mixed)
        remaining -= want


def _inspect_bundle_volume(path, expected_bundle_id):
    """Validate one volume path against the requested bundle.

    Returns a :class:`_BundleVolume` (handle left open and positioned after
    the trailer) for a complete, digest-valid volume of
    ``expected_bundle_id``; returns ``None`` for a missing, unreadable,
    non-regular, truncated, malformed, checksum-failing or foreign-bundle
    file.  Failure paths close the handle they opened; a returned volume is
    owned by the caller and must be closed.
    """
    if not isinstance(path, (str, bytes, os.PathLike)):
        return None
    try:
        # Reject missing paths, directories, FIFOs and devices before opening
        # (opening a FIFO read-only could block waiting for a writer).
        if not stat.S_ISREG(os.stat(path).st_mode):
            return None
        handle = open(path, 'rb')
    except OSError:
        return None

    volume = None
    try:
        try:
            stat_result = os.fstat(handle.fileno())
        except OSError:
            return None
        if not stat.S_ISREG(stat_result.st_mode):
            return None

        magic = _bundle_read_exact(handle, len(BUNDLE_MAGIC))
        if magic != BUNDLE_MAGIC:
            return None
        prefix = _bundle_read_exact(handle, 5)
        version = prefix[0]
        header_len = int.from_bytes(prefix[1:3], 'big')
        bid_len = int.from_bytes(prefix[3:5], 'big')
        if version != BUNDLE_VERSION:
            return None
        if not (1 <= bid_len <= BUNDLE_MAX_BID_LEN):
            return None
        if header_len != (BUNDLE_HEADER_PREFIX_LEN + bid_len
                          + BUNDLE_HEADER_TAIL_LEN):
            return None
        if header_len > BUNDLE_MAX_HEADER_LEN:
            return None

        tail = _bundle_read_exact(handle, bid_len + BUNDLE_HEADER_TAIL_LEN)
        try:
            bundle_id = tail[:bid_len].decode('ascii')
        except UnicodeDecodeError:
            return None
        # Volumes of another package cannot participate; skip the expensive
        # whole-file checksum for them.
        if bundle_id != expected_bundle_id:
            return None

        pos = bid_len
        index = tail[pos]
        count = tail[pos + 1]
        scheme = tail[pos + 2]
        flags = tail[pos + 3]
        payload_length = int.from_bytes(tail[pos + 4:pos + 12], 'big')
        share_length = int.from_bytes(tail[pos + 12:pos + 20], 'big')

        if count != BUNDLE_VOLUME_COUNT or not (0 <= index < count):
            return None
        if scheme != BUNDLE_SCHEME_XOR23 or flags != 0:
            return None
        if payload_length > MAX_PAYLOAD_BYTES:
            return None
        if share_length != (payload_length + 1) // 2:
            return None
        if share_length > MAX_BUNDLE_SHARE_BYTES:
            return None

        expected_size = header_len + share_length + BUNDLE_DIGEST_SIZE
        if stat_result.st_size != expected_size:
            # Truncated tail, appended bytes or a replaced/shrunk file.
            return None

        # Whole-volume integrity check over every header and share byte.
        digest = hashlib.sha256()
        digest.update(BUNDLE_MAGIC)
        digest.update(prefix)
        digest.update(tail)
        remaining = share_length
        while remaining > 0:
            want = BUNDLE_SHARE_CHUNK if remaining > BUNDLE_SHARE_CHUNK else remaining
            block = handle.read(want)
            if not block:
                return None
            digest.update(block)
            remaining -= len(block)

        tag = _bundle_read_exact(handle, BUNDLE_DIGEST_SIZE)
        if not hmac.compare_digest(tag, digest.digest()):
            return None

        volume = _BundleVolume(handle, index, payload_length,
                               share_length, header_len)
        return volume
    except _BundleInvalid:
        return None
    except (OSError, ValueError):
        return None
    finally:
        if volume is None:
            try:
                handle.close()
            except OSError:
                pass


def _bundle_stream_share(volume, length, sink):
    """Stream the first ``length`` bytes of a validated volume's share."""
    handle = volume.handle
    handle.seek(volume.header_len)
    done = 0
    while done < length:
        want = BUNDLE_SHARE_CHUNK if length - done > BUNDLE_SHARE_CHUNK else length - done
        block = _bundle_read_exact(handle, want)
        sink.write(block)
        done += len(block)


def _bundle_stream_xor(volume_a, volume_b, length, sink):
    """Stream ``share_a[:length] XOR share_b[:length]`` to ``sink``."""
    handle_a = volume_a.handle
    handle_b = volume_b.handle
    handle_a.seek(volume_a.header_len)
    handle_b.seek(volume_b.header_len)
    done = 0
    while done < length:
        want = BUNDLE_SHARE_CHUNK if length - done > BUNDLE_SHARE_CHUNK else length - done
        a = _bundle_read_exact(handle_a, want)
        b = _bundle_read_exact(handle_b, want)
        mixed = (int.from_bytes(a, 'big') ^ int.from_bytes(b, 'big')).to_bytes(want, 'big')
        sink.write(mixed)
        done += want


# ---------------------------------------------------------------------------
# Calibrated current versions: immutable base payload + in-place edit map
#
# A calibration changes a few small byte ranges of an archived observation
# while keeping the same logical length.  The 8 MiB base file stays untouched
# (it is exactly the inode a pre-calibration replay pins with a hard link),
# and the edit map lives in the record metadata.  ``_LogicalPayload`` presents
# the reconstructed current bytes as an ordinary seekable binary file so
# ``copy_payload`` and the two-pass bundle packer need no payload assembly.
# ---------------------------------------------------------------------------

def _validate_calib_edits(edits, length):
    """Validate and normalize ``calibrate_replay`` edit details.

    Returns a tuple of ``(offset, data)`` sorted by offset.  Raises
    ``ValueError`` for every compliance problem (count, shape, types, empty
    data, bounds or overlapping segments).  This never touches the archive.
    """
    try:
        raw_edits = list(edits)
    except TypeError as exc:
        raise ValueError('edits must be an iterable of (offset, bytes) pairs') from exc

    if not (1 <= len(raw_edits) <= MAX_CALIBRATION_EDITS):
        raise ValueError('edits must contain between 1 and %d segments'
                         % MAX_CALIBRATION_EDITS)

    normalized = []
    intervals = []
    total_bytes = 0
    for item in raw_edits:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise ValueError('each edit must be a (byte_offset, non_empty_bytes) pair')
        offset, data = item
        # bool is a subclass of int but is not a legitimate byte offset.
        if isinstance(offset, bool) or not isinstance(offset, int):
            raise ValueError('edit offset must be a non-negative integer')
        if offset < 0:
            raise ValueError('edit offset must be non-negative')
        if not isinstance(data, bytes) or len(data) == 0:
            raise ValueError('edit data must be non-empty bytes')
        end = offset + len(data)
        if end > length:
            raise ValueError('edit segment at offset %d exceeds observation length %d'
                             % (offset, length))
        total_bytes += len(data)
        if total_bytes > MAX_CALIBRATION_EDIT_BYTES:
            raise ValueError('total replacement length exceeds %d KiB'
                             % (MAX_CALIBRATION_EDIT_BYTES // 1024))
        normalized.append((offset, data))
        intervals.append((offset, end))

    intervals.sort()
    for index in range(1, len(intervals)):
        prev_start, prev_end = intervals[index - 1]
        start, _end = intervals[index]
        if start < prev_end:
            raise ValueError('edit segments must not overlap: '
                             '[%d,%d) and [%d,...)' % (prev_start, prev_end, start))

    normalized.sort(key=lambda item: item[0])
    return tuple(normalized)


def _merge_calib_edits(base_edits, new_edits):
    """Merge a new override map onto an existing cumulative patch map.

    Both maps are sorted, non-overlapping ``(offset, data)`` ranges relative
    to the same immutable base.  New ranges override older ones wherever they
    intersect; the result is again a sorted, non-overlapping map covering the
    final logical version.  Adjacent atomic pieces are kept separate, which
    keeps this small and simple (at most a few dozen segments).
    """
    base = [(int(offset), bytes(data)) for offset, data in base_edits]
    new = [(int(offset), bytes(data)) for offset, data in new_edits]
    if not base:
        return tuple(new)
    if not new:
        return tuple(base)

    boundaries = set()
    for offset, data in base:
        boundaries.add(offset)
        boundaries.add(offset + len(data))
    for offset, data in new:
        boundaries.add(offset)
        boundaries.add(offset + len(data))
    cuts = sorted(boundaries)

    def covering(edits, pos):
        for offset, data in edits:
            if offset <= pos < offset + len(data):
                return offset, data
        return None

    merged = []
    for left, right in zip(cuts, cuts[1:]):
        length = right - left
        winner = covering(new, left)
        if winner is None:
            winner = covering(base, left)
        if winner is None:
            continue  # untouched base range; no patch interval here
        offset, data = winner
        piece = data[left - offset:right - offset]
        merged.append((left, piece))
    return tuple(merged)


def _decode_calib_edits(raw_edits):
    """Decode the JSON-ish ``[[offset, base64], ...]`` patch representation."""
    edits = []
    for item in raw_edits:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValueError('malformed calibration edit entry')
        offset = int(item[0])
        data = base64.b64decode(item[1], validate=True)
        if not data:
            raise ValueError('empty calibration edit')
        edits.append((offset, data))
    edits.sort(key=lambda item: item[0])
    return tuple(edits)


class _LogicalPayload:
    """Seekable read-only view of a logical payload with in-place edits.

    The base file is the immutable original observation (an 8 MiB regular
    file, possibly hard-linked to replay pins).  ``edits`` is a sorted,
    non-overlapping tuple of ``(offset, data)`` ranges that override the
    base at the same offsets and therefore preserve the logical length.

    Every read is bounded by the caller-requested size; untouched runs are
    served directly from the base handle and only blocks intersecting an
    edit are assembled in a small ``bytearray`` (at most one read chunk plus
    the compact edit bytes).
    """

    __slots__ = ('_base', 'length', '_edits', '_starts', 'pos')

    def __init__(self, base_path, length, edits=()):
        self._base = open(str(base_path), 'rb')
        self.length = int(length)
        self._edits = tuple(
            (int(offset), bytes(data), int(offset) + len(data))
            for offset, data in sorted(edits, key=lambda item: int(item[0])))
        self._starts = [item[0] for item in self._edits]
        self.pos = 0

    def _range_touched(self, start, end):
        """Whether ``[start, end)`` intersects any edit interval."""
        index = bisect_right(self._starts, start) - 1
        if index >= 0 and self._edits[index][2] > start:
            return True
        nxt = bisect_left(self._starts, start)
        return nxt < len(self._edits) and self._edits[nxt][0] < end

    def read(self, size=-1):
        if self.pos >= self.length:
            return b''
        if size is None or size < 0:
            size = self.length - self.pos
        want = min(int(size), self.length - self.pos)
        start = self.pos
        end = start + want

        if not self._range_touched(start, end):
            self._base.seek(start)
            chunk = self._base.read(want)
            self.pos = start + len(chunk)
            return chunk

        out = bytearray()
        cur = start
        while cur < end:
            index = bisect_right(self._starts, cur) - 1
            if index >= 0 and self._edits[index][0] <= cur < self._edits[index][2]:
                edit_start, data, edit_end = self._edits[index]
                piece_end = min(end, edit_end)
                data_start = cur - edit_start
                out.extend(data[data_start:data_start + (piece_end - cur)])
                cur = piece_end
            else:
                nxt = bisect_left(self._starts, cur)
                next_start = self._edits[nxt][0] if nxt < len(self._edits) else self.length
                run_end = min(end, next_start)
                self._base.seek(cur)
                chunk = self._base.read(run_end - cur)
                if not chunk:
                    break
                out.extend(chunk)
                cur += len(chunk)
        self.pos = cur
        return bytes(out)

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_SET:
            pos = offset
        elif whence == os.SEEK_CUR:
            pos = self.pos + offset
        elif whence == os.SEEK_END:
            pos = self.length + offset
        else:
            raise ValueError('unsupported seek whence: %r' % (whence,))
        if pos < 0:
            raise ValueError('seek before the start of the payload')
        self.pos = pos
        return pos

    def tell(self):
        return self.pos

    def close(self):
        try:
            self._base.close()
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


def _read_exact_at(reader, offset, length):
    """Read exactly ``length`` logical bytes at ``offset`` via a reader."""
    reader.seek(offset)
    pieces = []
    remaining = length
    while remaining > 0:
        chunk = reader.read(remaining)
        if not chunk:
            raise _BundleInvalid('logical payload shorter than declared length')
        pieces.append(chunk)
        remaining -= len(chunk)
    return b''.join(pieces)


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
        self.repairs_dir = self.root / REPAIRS_DIRNAME
        self.tickets_dir = self.root / TICKETS_DIRNAME
        self.records_dir.mkdir(parents=True, exist_ok=True)
        self.tmp_dir.mkdir(parents=True, exist_ok=True)
        self.replays_dir.mkdir(parents=True, exist_ok=True)
        self.repairs_dir.mkdir(parents=True, exist_ok=True)
        self.tickets_dir.mkdir(parents=True, exist_ok=True)

        self._roster_path = self.root / 'roster.json'
        self._load_roster(roster)

        # key: (station, seq) -> {'payload': path, 'length': int, 'rid': str|None}
        self._records = {}
        self._counts = {name: 0 for name in roster}
        self._bytes_used = {name: 0 for name in roster}
        # Per-instance view of each station's durable ticket state, used to
        # detect commits made by another archive instance/process without a
        # full metadata scan on the hot retry path.
        self._ticket_state_cache = {}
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
            # A record whose base is quarantined away (serving path absent)
            # keeps its identity and quota; delivery paths re-verify the hash
            # and raise CorruptPayloadError while it is isolated.
            damaged = not payload_path.is_file()
            ticket = meta.get('ticket')
            if not isinstance(ticket, dict):
                ticket = None
            entry = {
                'payload': str(payload_path),
                'length': length,
                'rid': meta.get('rid'),
                'damaged': damaged,
                'ticket': None,
            }
            if isinstance(ticket, dict) and _valid_uint_seq(ticket.get('n', 0)) \
                    and ticket.get('n', 0) >= 1 and isinstance(
                        ticket.get('station'), str):
                entry['ticket'] = {
                    'n': int(ticket['n']),
                    'station': ticket['station'],
                }
            self._records[(station, seq)] = entry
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
                damaged = not payload_path.is_file()
                ticket = meta.get('ticket')
                entry = {
                    'payload': str(payload_path),
                    'length': length,
                    'rid': meta.get('rid'),
                    'damaged': damaged,
                    'ticket': None,
                }
                if isinstance(ticket, dict) and _valid_uint_seq(ticket.get('n', 0)) \
                        and ticket.get('n', 0) >= 1 and isinstance(
                            ticket.get('station'), str):
                    entry['ticket'] = {
                        'n': int(ticket['n']),
                        'station': ticket['station'],
                    }
                self._records[(station, seq)] = entry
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
            self._recover_repair_txns_locked()
            self._sweep_temp_files()
            self._sweep_staging_dirs()
            self._sweep_orphan_record_dirs()
            self._recover_tickets_locked()
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)

    def _recover_locked(self):
        """Recovery while the caller already holds ``_write_lock``."""
        self._recover_repair_txns_locked()
        self._sweep_temp_files()
        self._sweep_staging_dirs()
        self._sweep_orphan_record_dirs()
        self._recover_tickets_locked()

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

    def _admit(self, station, seq, spool, ticket=None):
        """Admit one fully parsed frame under the commit lock.

        ``ticket`` is ``None`` for an ordinary :meth:`ingest` frame or a
        validated ``(station, ticket_number)`` pair for :meth:`ingest_ticket`.
        Only a brand-new ``accepted`` observation consumes a ticket and
        publishes its receipt, inside the very same commit section.
        """
        if station not in self._station_set:
            spool.discard()
            return STATUS_UNKNOWN_STATION

        with self._write_lock():
            return self._admit_locked(station, seq, spool, ticket)

    def _admit_locked(self, station, seq, spool, ticket=None):
        """Admission core; caller holds the commit lock."""
        # Another instance/process may have retired or admitted records.
        self._refresh_station(station)
        key = (station, seq)
        existing = self._records.get(key)
        if existing is not None:
            # An externally damaged base takes precedence over every byte
            # comparison: retransmitting a conforming frame cannot replace
            # the record, nor does it release the occupied quota.  The
            # check happens while holding the lock, so it also isolates a
            # damage observed only at check time.
            version = self._current_version(station, seq)
            if version is None or self._base_is_damaged_locked(version):
                spool.discard()
                return STATUS_DAMAGED
            same_payload = False
            if existing['length'] == spool.length:
                # Judge against the CURRENT logical version, which may be
                # a calibrated overlay over the immutable base file.
                spool.close()
                if (version is not None
                        and version['length'] == spool.length
                        and self._spool_matches_version(spool.path, version)):
                    same_payload = True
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

        ticket_dir = None
        receipt_path = None
        receipt = None
        if ticket is not None:
            ticket_station, ticket_number = ticket
            ticket_dir = self._ticket_dir(ticket_station)
            ticket_dir.mkdir(parents=True, exist_ok=True)
            receipt_path = self._receipt_path(ticket_station, ticket_number)
            receipt = {
                'format': 'framed-ticket/1',
                'station': ticket_station,
                'ticket': ticket_number,
                'seq': seq,
                'rid': rid,
                'length': spool.length,
                'sha256': spool.digest(),
            }
            meta['ticket'] = {'station': ticket_station, 'n': ticket_number}

        # Deterministic crash window for the SIGKILL acceptance test: the
        # payload is placed but neither receipt nor record metadata exists,
        # so neither observation nor receipt is yet visible anywhere.
        if ticket is not None:
            _ticket_publish_seam()

        # Ticket receipts are published first and record metadata second.
        # A receipt without its record (a process killed between the two
        # renames) is an orphan that open-time ticket recovery discards,
        # rebuilding it from the surviving record metadata instead; hence
        # existing readers and reopened readers only ever see the receipt
        # and the new observation together or neither at all.
        if receipt is not None:
            self._atomic_json_write(ticket_dir, receipt_path, receipt,
                                    temp_kind='trec')
            # Narrow crash window in which only the receipt exists; recovery
            # treats this orphan as an uncommitted ticket.
            _ticket_receipt_seam()

        meta_path = record_dir / 'meta.json'
        self._atomic_json_write(record_dir, meta_path, meta,
                                temp_kind='meta', fsync_tmp_dir=False)
        _fsync_directory(record_dir)
        _fsync_directory(self.records_dir / station)
        _fsync_directory(self.tmp_dir)

        entry = {
            'payload': str(payload_path),
            'length': spool.length,
            'rid': rid,
        }
        if ticket is not None:
            entry['ticket'] = {
                'station': ticket_station,
                'n': ticket_number,
            }
            # Advance the durable ticket counter in the same commit section.
            state = self._load_ticket_state_locked(ticket_station)
            new_state = {
                'next': max(int(state.get('next', 1)), ticket_number + 1),
                'confirmed': int(state.get('confirmed', 0)),
            }
            self._write_ticket_state_locked(ticket_station, new_state)
            self._ticket_state_cache[ticket_station] = new_state
        else:
            entry['ticket'] = None
        self._records[key] = entry
        self._counts[station] = self._counts.get(station, 0) + 1
        self._bytes_used[station] = self._bytes_used.get(station, 0) + spool.length
        return STATUS_ACCEPTED

    def _atomic_json_write(self, directory, destination, payload,
                           temp_kind='meta', fsync_tmp_dir=True):
        """Write JSON into a pid-tagged temp file, fsync it, rename atomically."""
        meta_tmp = self.tmp_dir / ('.%s-%d-%s.tmp'
                                   % (temp_kind, os.getpid(), uuid.uuid4().hex))
        try:
            with open(meta_tmp, 'w', encoding='utf-8') as handle:
                json.dump(payload, handle, separators=(',', ':'))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(meta_tmp, destination)
        except BaseException:
            try:
                meta_tmp.unlink()
            except FileNotFoundError:
                pass
            raise
        _fsync_directory(directory)
        if fsync_tmp_dir:
            _fsync_directory(self.tmp_dir)

    # -- per-station intake tickets / receipts -----------------------------

    def _ticket_dir(self, station):
        return self.tickets_dir / station

    def _ticket_state_path(self, station):
        return self._ticket_dir(station) / TICKETS_STATE_NAME

    def _receipt_path(self, station, ticket_number):
        return (self._ticket_dir(station)
                / ('%s%d%s' % (TICKET_RECEIPT_PREFIX, ticket_number,
                               TICKET_RECEIPT_SUFFIX)))

    @staticmethod
    def _valid_ticket_number(value):
        """Ticket numbers are 1-based unsigned 64-bit integers."""
        return (isinstance(value, int) and not isinstance(value, bool)
                and 1 <= value <= UINT64_MAX)

    def _load_ticket_state_locked(self, station):
        """Read one station's durable ticket state; a missing file is epoch 0.

        Caller holds the commit lock, so the view is coherent with the
        cross-process commit serialized by ``archive.lock``.
        """
        path = self._ticket_state_path(station)
        state = {'next': 1, 'confirmed': 0}
        try:
            with open(path, 'r', encoding='utf-8') as handle:
                data = json.load(handle)
            nxt = int(data['next'])
            confirmed = int(data['confirmed'])
        except (OSError, ValueError, KeyError, TypeError):
            return state
        if nxt >= 1 and 0 <= confirmed <= nxt - 1:
            state['next'] = nxt
            state['confirmed'] = confirmed
        return state

    def _write_ticket_state_locked(self, station, state):
        """Atomically replace one station's ticket state and fsync it."""
        ticket_dir = self._ticket_dir(station)
        ticket_dir.mkdir(parents=True, exist_ok=True)
        self._atomic_json_write(ticket_dir, self._ticket_state_path(station),
                                state, temp_kind='tstate')

    def _load_receipt_locked(self, station, ticket_number):
        """Return the durable receipt dict for a pending ticket, else None.

        This only validates the receipt file itself; callers deciding whether
        the receipt represents a live admission additionally use
        :meth:`_load_backed_receipt_locked` so a receipt whose observation
        never committed (or whose seq was reused by an ordinary ingest) can
        never replay a phantom acceptance.
        """
        path = self._receipt_path(station, ticket_number)
        try:
            with open(path, 'r', encoding='utf-8') as handle:
                receipt = json.load(handle)
        except (OSError, ValueError):
            return None
        if not isinstance(receipt, dict):
            return None
        if receipt.get('station') != station or receipt.get('ticket') != ticket_number:
            return None
        if not _valid_uint_seq(receipt.get('seq')) or not isinstance(
                receipt.get('rid'), str):
            return None
        return receipt

    def _receipt_record_backs_ticket_locked(self, receipt):
        """Whether the receipt's observation still carries this ticket marker.

        The bidirectional check (receipt -> record meta -> same ticket number)
        rejects a kill-time orphan receipt whose seq directory was later
        recreated by an ordinary ingest reusing the seq.
        """
        station = receipt['station']
        meta_path = (self.records_dir / station
                     / str(receipt['seq']) / 'meta.json')
        try:
            with open(meta_path, 'r', encoding='utf-8') as handle:
                meta = json.load(handle)
        except (OSError, ValueError):
            return False
        if int(meta.get('seq', -1)) != int(receipt['seq']):
            return False
        marker = meta.get('ticket')
        return (isinstance(marker, dict)
                and marker.get('station') == station
                and marker.get('n') == receipt['ticket'])

    def _load_backed_receipt_locked(self, station, ticket_number):
        """Return the receipt only when its observation really committed it."""
        receipt = self._load_receipt_locked(station, ticket_number)
        if receipt is None:
            return None
        if not self._receipt_record_backs_ticket_locked(receipt):
            return None
        return receipt

    def _pending_receipt_numbers_locked(self, station):
        """The unconfirmed receipt numbers currently published for a station."""
        ticket_dir = self._ticket_dir(station)
        numbers = []
        if not ticket_dir.is_dir():
            return numbers
        prefix_len = len(TICKET_RECEIPT_PREFIX)
        suffix_len = len(TICKET_RECEIPT_SUFFIX)
        for child in ticket_dir.iterdir():
            name = child.name
            if not (name.startswith(TICKET_RECEIPT_PREFIX)
                    and name.endswith(TICKET_RECEIPT_SUFFIX)):
                continue
            try:
                number = int(name[prefix_len:-suffix_len])
            except ValueError:
                continue
            if self._valid_ticket_number(number):
                numbers.append(number)
        return numbers

    def _recover_tickets_locked(self):
        """Rebuild ticket state/receipts for every roster station.

        Used by open-time recovery (which already scans all records) and by
        end_replay sweeps.  The hot ticket path calls the cheaper
        :meth:`_sync_ticket_station_locked` instead.  Caller holds the lock.
        """
        if not self.tickets_dir.is_dir():
            return
        for station in self._roster:
            if self._ticket_dir(station).is_dir():
                self._rebuild_ticket_station_locked(station)

    def _rebuild_ticket_station_locked(self, station):
        """Rebuild one station's ticket state from authoritative record metas.

        The record metadata is the authoritative source of consumed tickets.
        A receipt whose observation never published (the writer was killed
        between the two atomic renames) is discarded; a missing receipt for a
        surviving ticket record is republished.  The confirmed prefix is the
        maximum high-water mark still backed by the state file, capped at the
        last consumed ticket.  Caller holds the commit lock.
        """
        ticket_dir = self._ticket_dir(station)
        if not ticket_dir.is_dir():
            # A station that never used tickets stays at the epoch state.
            self._ticket_state_cache[station] = {'next': 1, 'confirmed': 0}
            return

        # Surviving ticket records: ticket number -> receipt descriptor.
        consumed = {}
        for (rec_station, seq), entry in self._records.items():
            if rec_station != station:
                continue
            ticket = entry.get('ticket')
            if not isinstance(ticket, dict):
                continue
            number = ticket.get('n')
            if not self._valid_ticket_number(number):
                continue
            version = self._current_version(station, seq)
            if version is None:
                continue
            consumed[number] = {
                'station': station,
                'ticket': number,
                'seq': seq,
                'rid': version['rid'],
                'length': version['length'],
                'sha256': version['sha256'],
            }

        last_consumed = max(consumed, default=0)
        state = self._load_ticket_state_locked(station)
        # The confirmed high-water mark is durable and monotonic.  A retired
        # ticket record does not undo a confirmation, so the mark is never
        # truncated at the surviving records; only the state file can move it.
        confirmed = int(state.get('confirmed', 0))
        next_ticket = max(int(state.get('next', 1)), last_consumed + 1)
        changed = (state.get('next') != next_ticket
                   or state.get('confirmed') != confirmed)

        on_disk = set(self._pending_receipt_numbers_locked(station))
        expected = {number for number in consumed if number > confirmed}

        # Drop orphan receipts (no matching observation) and every receipt
        # inside the confirmed prefix (confirmations discard them).
        for number in sorted(on_disk - expected):
            try:
                (self._receipt_path(station, number)).unlink()
            except FileNotFoundError:
                pass
            changed = True
        # Republish receipts whose record committed but whose receipt
        # rename did not survive the kill.
        for number in sorted(expected - on_disk):
            self._atomic_json_write(
                ticket_dir, self._receipt_path(station, number),
                consumed[number], temp_kind='trec')
            changed = True

        new_state = {'next': next_ticket, 'confirmed': confirmed}
        if changed:
            self._write_ticket_state_locked(station, new_state)
        self._ticket_state_cache[station] = new_state
        _fsync_directory(ticket_dir)

    def _sync_ticket_station_locked(self, station):
        """Return the current ticket state, reconciling cross-process commits.

        The cheap hot path reads only the small state file and directory
        entries.  A full metadata-backed rebuild happens only when the
        durable state differs from this instance's cached view (another
        process committed or confirmed tickets) or an orphaned receipt
        (writer killed mid-commit) is detected, so a plain retry of a
        pending ticket never reads observation-sized bytes.  Caller holds
        the commit lock.
        """
        state = self._load_ticket_state_locked(station)
        cached = self._ticket_state_cache.get(station)
        if cached != state:
            self._refresh_station(station)
            self._rebuild_ticket_station_locked(station)
            return self._ticket_state_cache[station]

        # Same counter view: prove every pending receipt still names a
        # surviving committed observation that carries this ticket marker.
        # A missing record or a reused seq means another process was killed
        # between the receipt and the metadata rename (or the seq was reused
        # by an ordinary ingest); a receipt at or beyond the cached counter
        # means the state-file rename did not survive a kill.  Any of those
        # rebuilds from the authoritative metas.
        next_ticket = int(state['next'])
        for number in self._pending_receipt_numbers_locked(station):
            receipt = self._load_receipt_locked(station, number)
            if receipt is None or not self._receipt_record_backs_ticket_locked(
                    receipt) or number >= next_ticket:
                self._refresh_station(station)
                self._rebuild_ticket_station_locked(station)
                return self._ticket_state_cache[station]
        return state

    def ingest_ticket(self, station, ticket, source):
        """Deliver one frame under a retryable per-station intake ticket.

        Returns ``(status, seq_or_none)``.  Ticket numbers are assigned
        per station from 1 independently of the frame ``seq``.  A ticket that
        already succeeded returns the original admission result while its
        receipt is unconfirmed (``('accepted', seq)``) and ``('expired',
        None)`` once confirmed.  Skipping the next ticket gives
        ``('gap', None)``; a next ticket while 32 receipts are already
        pending gives ``('window_full', None)``.  These cases never read
        ``source``.  Raises :class:`ValueError` for a bad station or ticket.

        The next ticket consumes exactly one existing-format frame from the
        short-reading, non-rereadable ``source`` without reading ahead.  A
        frame naming another station is ``invalid``; a missing or physically
        truncated frame raises :class:`DecodeError`.  All other admission
        rules match :meth:`ingest`; only a brand-new ``accepted`` observation
        consumes the ticket and creates a receipt.
        """
        if station not in self._station_set:
            raise ValueError('station is not registered: %r' % (station,))
        if not self._valid_ticket_number(ticket):
            raise ValueError('ticket must be an unsigned 64-bit integer >= 1')

        # Locked pre-check: old tickets and ordering take precedence and must
        # never touch the source.  The lock is released while reading so a
        # blocked ticket source cannot stall an ordinary ingest.
        with self._write_lock():
            state = self._sync_ticket_station_locked(station)
            next_ticket = int(state['next'])
            confirmed = int(state['confirmed'])
            if ticket <= confirmed:
                return STATUS_EXPIRED, None
            receipt = self._load_backed_receipt_locked(station, ticket)
            if receipt is not None:
                return STATUS_ACCEPTED, int(receipt['seq'])
            if ticket < next_ticket:
                # Consumed without a live receipt and not confirmed: it is a
                # permanently closed historical ticket.
                return STATUS_EXPIRED, None
            if ticket > next_ticket:
                return STATUS_GAP, None
            pending = [number for number
                       in self._pending_receipt_numbers_locked(station)
                       if number > confirmed]
            if len(pending) >= TICKET_PENDING_WINDOW:
                return STATUS_WINDOW_FULL, None

        # Exactly the next ticket: consume one frame without holding the lock.
        header = _read_frame_header(source)
        if header is None:
            raise DecodeError('ticket frame is missing')
        length = int.from_bytes(header, 'big')
        if length < 1 or length > MAX_FRAME_BODY:
            raise DecodeError('frame body length out of range')

        reader = _BodyReader(source, length)
        spool = _Spool(self.tmp_dir)
        try:
            try:
                frame_station, seq = _parse_frame_body(reader, spool)
            except _InvalidBody:
                reader.drain()
                return STATUS_INVALID, None
            if frame_station != station:
                # The complete frame has already been consumed; never read
                # beyond it and never charge a frame of another station to
                # this station's ticket.
                spool.discard()
                return STATUS_INVALID, None

            # Re-validate every ordering decision at commit time: another
            # thread/process sharing this root may have used the ticket,
            # confirmed a prefix or filled the pending window while the
            # source was blocked.  At most one admission can win per ticket.
            with self._write_lock():
                state = self._sync_ticket_station_locked(station)
                next_ticket = int(state['next'])
                confirmed = int(state['confirmed'])
                if ticket <= confirmed:
                    spool.discard()
                    return STATUS_EXPIRED, None
                receipt = self._load_backed_receipt_locked(station, ticket)
                if receipt is not None:
                    spool.discard()
                    return STATUS_ACCEPTED, int(receipt['seq'])
                if ticket < next_ticket:
                    spool.discard()
                    return STATUS_EXPIRED, None
                if ticket > next_ticket:
                    spool.discard()
                    return STATUS_GAP, None
                pending = [number for number
                           in self._pending_receipt_numbers_locked(station)
                           if number > confirmed]
                if len(pending) >= TICKET_PENDING_WINDOW:
                    spool.discard()
                    return STATUS_WINDOW_FULL, None

                status = self._admit_locked(
                    station, seq, spool, (station, ticket))
                if status == STATUS_ACCEPTED:
                    published = self._load_backed_receipt_locked(station, ticket)
                    if published is None:  # pragma: no cover - defensive
                        raise RuntimeError(
                            'ticket %d receipt missing after admission' % ticket)
                    return STATUS_ACCEPTED, int(published['seq'])
                return status, None
        finally:
            spool.cleanup()

    def confirm_tickets(self, station, through):
        """Acknowledge receipt of the complete ticket prefix through ``through``.

        Returns ``True`` when ``through`` does not pass the last received
        (consumed) ticket; prefix acknowledgements and repeats are idempotent.
        Returns ``False`` (with the prior state untouched) when ``through``
        names a ticket that has never been received.  ``through`` may be 0.
        Confirmed receipts are discarded and confirmed ticket numbers can
        never be admitted again.  Raises :class:`ValueError` for an
        unregistered station or an out-of-range parameter.
        """
        if station not in self._station_set:
            raise ValueError('station is not registered: %r' % (station,))
        if not (isinstance(through, int) and not isinstance(through, bool)
                and 0 <= through <= UINT64_MAX):
            raise ValueError('through must be an unsigned 64-bit integer')

        with self._write_lock():
            state = self._sync_ticket_station_locked(station)
            last_received = int(state['next']) - 1
            if through > last_received:
                return False
            if through <= int(state['confirmed']):
                # Idempotent repeat confirmation; the state is unchanged.
                return True

            for number in range(int(state['confirmed']) + 1, through + 1):
                receipt_path = self._receipt_path(station, number)
                try:
                    receipt_path.unlink()
                except FileNotFoundError:
                    pass
            new_state = {
                'next': int(state['next']),
                'confirmed': through,
            }
            self._write_ticket_state_locked(station, new_state)
            self._ticket_state_cache[station] = new_state
            _fsync_directory(self._ticket_dir(station))
            return True

    # -- export ------------------------------------------------------------

    def _current_version(self, station, seq):
        """Snapshot the durable CURRENT logical version for an identity.

        Resolved from disk on every call so an archive opened before another
        process/thread retired, re-ingested or calibrated a record immediately
        observes the committed state.  Returns a descriptor dict with the
        logical length, current ``rid``, the immutable base payload path, its
        committed original SHA-256 and the sorted in-place edit map (empty for
        an ordinary ingested record); returns ``None`` when the identity is
        absent or its commit incomplete.  The descriptor's ``damaged`` flag
        reflects a quarantined/missing base but byte-level verification is the
        job of the delivery paths.
        """
        record_dir = self.records_dir / station / str(seq)
        meta_path = record_dir / 'meta.json'
        payload_path = record_dir / 'payload.bin'
        try:
            with open(meta_path, 'r', encoding='utf-8') as handle:
                meta = json.load(handle)
            length = int(meta['length'])
        except (OSError, ValueError, KeyError, TypeError):
            return None
        edits = ()
        calib = meta.get('calib')
        if isinstance(calib, dict):
            try:
                edits = _decode_calib_edits(calib.get('edits', ()))
            except (ValueError, TypeError):
                return None
        sha256 = meta.get('sha256')
        if not isinstance(sha256, str):
            sha256 = None
        damaged = not payload_path.is_file()
        return {
            'station': station,
            'seq': seq,
            'length': length,
            'rid': meta.get('rid'),
            'sha256': sha256,
            'meta': meta,
            'record_dir': record_dir,
            'base_path': str(payload_path),
            'edits': edits,
            'damaged': damaged,
        }

    # -- externally damaged base payloads ----------------------------------

    @staticmethod
    def _has_quarantine(directory):
        """Whether ``directory`` holds an isolated damaged payload copy."""
        try:
            return any(child.name.startswith(QUARANTINE_PREFIX)
                       for child in Path(directory).iterdir())
        except OSError:
            return False

    @staticmethod
    def _quarantine_path(path):
        return path.with_name(QUARANTINE_PREFIX + uuid.uuid4().hex)

    @staticmethod
    def _file_matches_digest(path, length, digest_hex):
        """Stream-verify a regular file against its committed length/hash.

        All bytes flow through bounded 64 KiB blocks; nothing payload-sized is
        ever assembled in Python memory.
        """
        try:
            if not Path(path).is_file() or os.path.getsize(path) != length:
                return False
            if not isinstance(digest_hex, str):
                return False
            hasher = hashlib.sha256()
            with open(path, 'rb') as handle:
                while True:
                    block = handle.read(STREAM_CHUNK)
                    if not block:
                        break
                    hasher.update(block)
            return hmac.compare_digest(hasher.hexdigest(), digest_hex)
        except OSError:
            return False

    def _isolate_path_locked(self, path):
        """Move a verified-bad payload copy out of the serving path.

        Caller must hold the commit lock.  The quarantine sibling stays next
        to the record/pin it belongs to; metadata, identity and quota are
        untouched.
        """
        path = Path(path)
        quarantine = self._quarantine_path(path)
        try:
            os.replace(str(path), str(quarantine))
        except FileNotFoundError:
            # Another repair already moved/replaced it.
            return
        parent = path.parent
        _fsync_directory(parent)

    def _inode_names_locked(self, probe_path):
        """Every serving path naming ``probe_path``'s inode.

        A damaged base may be shared by the record directory and several
        active replay pin directories through hard links; isolating the bytes
        means re-pointing every one of those names.
        """
        probe = Path(probe_path)
        try:
            st = probe.stat()
        except OSError:
            return [probe]
        key = (st.st_dev, st.st_ino)
        names = [probe]
        if self.replays_dir.is_dir():
            for token_dir in sorted(self.replays_dir.iterdir()):
                if not token_dir.is_dir() or not token_dir.name.startswith(
                        REPLAY_TOKEN_PREFIX):
                    continue
                payloads = token_dir / 'payloads'
                if not payloads.is_dir():
                    continue
                for candidate in payloads.iterdir():
                    try:
                        cst = candidate.stat()
                    except OSError:
                        continue
                    if (cst.st_dev, cst.st_ino) == key:
                        names.append(candidate)
        return names

    def _isolate_inode_locked(self, probe_path):
        """Quarantine every serving name that points at one damaged inode."""
        for path in self._inode_names_locked(probe_path):
            if path.is_file():
                self._isolate_path_locked(path)

    def _has_pending_repair(self):
        """Whether an interrupted repair transaction directory is visible."""
        if not self.repairs_dir.is_dir():
            return False
        try:
            return any(
                entry.name.startswith(REPAIR_TXN_PREFIX)
                for entry in self.repairs_dir.iterdir())
        except OSError:
            return False

    def _base_is_damaged_locked(self, version):
        """Check (and isolate) a current record base; caller holds the lock."""
        if self._has_pending_repair():
            self._recover_repair_txns_locked()
        path = Path(version['base_path'])
        if not path.is_file():
            return True
        if self._file_matches_digest(path, version['length'],
                                     version['sha256']):
            return False
        self._isolate_inode_locked(path)
        return True

    def _base_is_damaged(self, version):
        """Check (and isolate) a current record base.

        The byte-level verification runs lock-free (stored bases are
        immutable files, replaced only by rename), so a healthy 8 MiB read
        never stalls an ingest; the commit lock is taken only to resolve an
        interrupted repair or to quarantine a proven-bad copy.
        """
        if self._has_pending_repair():
            with self._write_lock():
                self._recover_repair_txns_locked()
        path = Path(version['base_path'])
        if not path.is_file():
            return True
        if self._file_matches_digest(path, version['length'],
                                     version['sha256']):
            return False
        with self._write_lock():
            return self._base_is_damaged_locked(version)

    def _pin_is_damaged_locked(self, pin_path, entry):
        """Check (and isolate) a replay pin; caller holds the lock."""
        if self._has_pending_repair():
            self._recover_repair_txns_locked()
        pin_path = Path(pin_path)
        if not pin_path.is_file():
            return True
        length = entry.get('length')
        digest_hex = entry.get('sha256')
        if not isinstance(length, int):
            return True
        if self._file_matches_digest(pin_path, length, digest_hex):
            return False
        self._isolate_inode_locked(pin_path)
        return True

    def _pin_is_damaged(self, pin_path, entry):
        """Check (and isolate) a replay pin without holding the lock to read."""
        if self._has_pending_repair():
            with self._write_lock():
                self._recover_repair_txns_locked()
        pin_path = Path(pin_path)
        if not pin_path.is_file():
            return True
        length = entry.get('length')
        if not isinstance(length, int):
            return True
        if self._file_matches_digest(pin_path, length, entry.get('sha256')):
            return False
        with self._write_lock():
            return self._pin_is_damaged_locked(pin_path, entry)

    @staticmethod
    def _meta_signature(meta):
        """Version identity of a record metadata for repair-time change tests."""
        if not isinstance(meta, dict):
            return None
        calib = meta.get('calib')
        calib_sig = None
        if isinstance(calib, dict):
            edits = calib.get('edits')
            calib_sig = json.dumps(edits, sort_keys=True,
                                   separators=(',', ':'))
        return meta.get('rid'), int(meta['length']), meta.get('sha256'), calib_sig

    def _current_payload_path(self, station, seq):
        """Locate the durable base payload for an identity.

        Retained for internal/tooling use; logical reads should go through
        :meth:`_current_version` + :class:`_LogicalPayload` so calibrated
        versions are reconstructed.
        """
        version = self._current_version(station, seq)
        return version['base_path'] if version is not None else None

    @staticmethod
    def _open_version_reader(version):
        """Open a bounded, seekable reader for a version snapshot."""
        return _LogicalPayload(version['base_path'], version['length'],
                               version['edits'])

    @staticmethod
    def _spool_matches_version(spool_path, version):
        """Stream-compare a freshly spooled payload with a logical version."""
        try:
            with open(spool_path, 'rb') as incoming, \
                    FramedArchive._open_version_reader(version) as current:
                while True:
                    chunk_a = incoming.read(STREAM_CHUNK)
                    chunk_b = current.read(STREAM_CHUNK)
                    if chunk_a != chunk_b:
                        return False
                    if not chunk_a:
                        return True
        except OSError:
            return False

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

        Uses the current version at call time: an ordinary record is streamed
        from its payload file while a calibrated record is reconstructed from
        its immutable base plus its committed edit map.  Returns ``True`` when
        the record exists and the payload was copied, ``False`` (without
        writing anything) when the identity is unknown.

        When the immutable base has been externally damaged (byte changes or
        truncation, even if every damaged range is covered by the calibration
        overlay) the copy is quarantined and :class:`CorruptPayloadError` is
        raised before a single byte reaches ``sink``.
        """
        version = self._current_version(station, seq)
        if version is None:
            return False
        if self._base_is_damaged(version):
            raise CorruptPayloadError(
                'base payload for %r seq %s is damaged and isolated'
                % (station, seq))
        try:
            reader = self._open_version_reader(version)
        except OSError:
            # A concurrent retirement/removal won the race after resolution.
            return False
        with reader:
            self._stream_handle(reader, sink)
        return True

    # -- three-volume offline bundles --------------------------------------

    def pack_observation(self, station, seq, targets):
        """Pack the current observation into three independent volumes.

        ``targets`` is an iterable of exactly three distinct empty binary
        receivers (objects with a blocking ``write``; paths are accepted as
        well and opened ``wb``).  Each receiver gets one complete volume that
        names the returned ``bundle_id`` and its own volume index (0..2) and
        carries a SHA-256 tag over the whole volume.  Any two of the three
        volumes reconstruct the original payload via
        :func:`restore_observation`.

        Returns the fresh non-empty ``bundle_id`` for a successful pack; every
        call produces an independent package.  Returns ``None`` when
        ``(station, seq)`` has no current record -- in that case no target is
        written at all.  Packing is read-only with respect to the archive:
        records, quotas and replay pins are untouched.  All payload bytes
        flow through bounded buffers (two sequential passes over the stored
        payload), so an 8 MiB pack stays within the tracemalloc bound.

        The current version is snapshotted when the call resolves the record
        and both pass handles are opened from that same snapshot before any
        target byte is written; a calibration (or retire/re-ingest) that
        commits while a receiver is blocked therefore cannot change the
        version the three volumes are built from.
        """
        version = self._current_version(station, seq)
        if version is None:
            return None
        # A damaged base (even one fully masked by the calibration overlay) is
        # isolated and rejected before any of the three receivers is opened.
        if self._base_is_damaged(version):
            raise CorruptPayloadError(
                'base payload for %r seq %s is damaged and isolated'
                % (station, seq))

        try:
            target_list = list(targets)
        except TypeError as exc:
            raise ValueError('targets must be an iterable of three receivers') from exc
        if len(target_list) != BUNDLE_VOLUME_COUNT:
            raise ValueError('pack_observation requires exactly three targets')

        # Open both version readers before writing any receiver so a missing
        # or concurrently removed record leaves all three targets untouched
        # and the two passes pin the very same version/inode for the pack.
        source = None
        parity_source = None
        try:
            source = self._open_version_reader(version)
            parity_source = self._open_version_reader(version)
        except OSError:
            if source is not None:
                source.close()
            if parity_source is not None:
                parity_source.close()
            return None

        owned_targets = []
        writers = []
        try:
            payload_length = version['length']
            if payload_length > MAX_PAYLOAD_BYTES:
                raise ValueError('payload exceeds the 8 MiB bundle limit')
            share_length = (payload_length + 1) // 2
            raw_b_length = payload_length - share_length  # N - ceil(N/2)

            bundle_id = _new_bundle_id()
            headers = [
                _bundle_encode_header(bundle_id, index, payload_length, share_length)
                for index in range(BUNDLE_VOLUME_COUNT)
            ]
            hashers = [hashlib.sha256() for _ in range(BUNDLE_VOLUME_COUNT)]

            for target in target_list:
                if isinstance(target, (str, bytes, os.PathLike)):
                    owned = open(target, 'wb')
                    owned_targets.append(owned)
                    writers.append(owned)
                else:
                    writers.append(target)

            # Each volume starts with its self-describing header; the header
            # bytes are part of that volume's integrity coverage.
            for index in range(BUNDLE_VOLUME_COUNT):
                writers[index].write(headers[index])
                hashers[index].update(headers[index])

            # Pass 1, sequential over the payload:
            #   volume 0 share = A  = payload[0 : H]
            #   volume 1 share = Bp = payload[H : N] followed by zero padding
            #                          to H bytes (at most one pad byte).
            _bundle_copy_limited(source, writers[0].write,
                                 hashers[0], share_length)
            _bundle_copy_limited(source, writers[1].write,
                                 hashers[1], raw_b_length)
            padding_length = share_length - raw_b_length
            if padding_length:
                padding = b'\x00' * padding_length
                writers[1].write(padding)
                hashers[1].update(padding)

            # Pass 2: volume 2 share = A XOR Bp, pairing the two halves by
            # offset.  The second snapshot reader walks the B half from its
            # start; the first reader is rewound to the A half.  Both readers
            # were opened from the same version snapshot before any target
            # write, so a calibration committed mid-pack cannot switch them.
            source.seek(0)
            try:
                parity_source.seek(share_length)
                _bundle_write_xor_parity(
                    source, parity_source, writers[2], hashers[2], share_length)
            finally:
                parity_source.close()

            # Whole-volume integrity trailers, one per receiver.
            for index in range(BUNDLE_VOLUME_COUNT):
                writers[index].write(hashers[index].digest())

            # Push small buffered prefix/trailer bytes of caller-owned
            # buffered receivers; never close an object we did not open.
            for writer in writers:
                flush = getattr(writer, 'flush', None)
                if callable(flush):
                    flush()

            return bundle_id
        finally:
            try:
                source.close()
            except OSError:
                pass
            if parity_source is not None:
                try:
                    parity_source.close()
                except OSError:
                    pass
            for owned in owned_targets:
                try:
                    owned.close()
                except OSError:
                    pass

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

            # Verify every base before mutating anything: a damaged record
            # (even one whose bad bytes are fully covered by a calibration
            # overlay) is isolated and aborts the begin with no metadata
            # changes, no staging directory and no pins.
            for seq, _meta_path, _meta, _payload_path in batch:
                if self._base_is_damaged_locked(
                        self._current_version(station, seq)):
                    raise CorruptPayloadError(
                        'base payload for %r seq %s is damaged and isolated'
                        % (station, seq))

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
                    # The pin is always the immutable base payload inode
                    # (hard link where supported).  A calibrated current
                    # version additionally carries its compact edit map in
                    # the batch document so copy_replay reconstructs exactly
                    # the bytes that were current when begin_replay ran.
                    pin_kind = self._pin_payload(payload_path, pin_path)
                    entry = {
                        'rid': rid,
                        'length': int(meta['length']),
                        'sha256': meta.get('sha256'),
                        'pin': 'payloads/' + pin_name,
                        'pin_kind': pin_kind,
                    }
                    calib = meta.get('calib')
                    if isinstance(calib, dict) and calib.get('edits'):
                        overlay_edits = _decode_calib_edits(calib['edits'])
                        entry['overlay_edits'] = [
                            [offset, base64.b64encode(data).decode('ascii')]
                            for offset, data in overlay_edits
                        ]
                    records_doc[str(seq)] = entry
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
        without writing to ``sink``.  Plain pins stream the hard-linked/copied
        pin file directly; a pin taken after a calibration reconstructs the
        pinned calibrated version from the base pin plus the batch edit map.

        A pinned base that has been externally damaged (or truncated away) is
        quarantined and raises :class:`CorruptPayloadError` before any sink
        write, including damage completely covered by a calibration overlay.
        """
        doc = self._load_replay(token)
        if doc is None or not _valid_uint_seq(seq):
            return False
        entry = doc['records'].get(str(seq))
        if not isinstance(entry, dict):
            return False
        token_dir = self._replay_token_dir(token)
        pin_path = token_dir / entry['pin']

        # The batch document is valid and names this pin, so a missing or
        # quarantined pin file is external damage rather than an unknown token.
        if self._pin_is_damaged(pin_path, entry):
            raise CorruptPayloadError(
                'replay %s seq %s pin is damaged and isolated'
                % (token, seq))

        overlay = entry.get('overlay_edits')
        if isinstance(overlay, list) and overlay:
            try:
                length = int(entry['length'])
                edits = _decode_calib_edits(overlay)
                reader = _LogicalPayload(str(pin_path), length, edits)
            except (ValueError, TypeError, OSError):
                return False
            with reader:
                self._stream_handle(reader, sink)
            return True

        try:
            handle = open(pin_path, 'rb')
        except OSError:
            # The batch could have been ended/removed concurrently.
            return False
        with handle:
            self._stream_handle(handle, sink)
        return True

    def calibrate_replay(self, token, seq, edits):
        """Correct only the erroneous byte ranges of a pinned observation.

        ``token``/``seq`` name an observation in a still-active replay batch.
        ``edits`` is 1..16 ``(zero_based_offset, non_empty_bytes)`` pairs in
        arbitrary order; segments must be non-overlapping, lie within the
        observation's original length and total at most 128 KiB of replacement
        bytes.

        The calibration publishes a new same-length current version whose
        logical bytes are the immutable pre-calibration base (still pinned by
        the old replay via its hard link) with the edit map applied in the
        record metadata.  Record count and logical byte quota do not change,
        and the new ``rid`` means the old replay can no longer retire the
        current record.  The commit is a single atomic metadata rename, so a
        process killed before confirmation leaves either the complete old or
        the complete new version after reopen.

        Returns ``False`` for an invalid/ended token, a seq absent from the
        batch, an already retired current observation, a concurrent/re-entrant
        calibration loser, or a pinned version that is no longer current
        (retired and re-ingested at the reused seq, or already calibrated via
        this replay).  For an observation that still matches the pin,
        non-compliant ``edits`` raise :class:`ValueError` with the record and
        replay untouched.  Returns ``True`` only when at least one byte
        actually changes.
        """
        doc = self._load_replay(token)
        if doc is None or not _valid_uint_seq(seq):
            return False
        entry = doc['records'].get(str(seq))
        if not isinstance(entry, dict):
            return False
        token_dir = self._replay_token_dir(token)
        if token_dir is None or not (token_dir / entry['pin']).is_file():
            return False

        station = doc['station']
        record_dir = self.records_dir / station / str(seq)
        meta_path = record_dir / 'meta.json'
        payload_path = record_dir / 'payload.bin'

        with self._write_lock():
            # Re-validate the batch under the commit lock: end_replay or a
            # concurrent calibration may have changed the state since the
            # lock-free load above.
            live_doc = self._load_replay(token)
            if live_doc is None:
                return False
            live_entry = live_doc['records'].get(str(seq))
            if not isinstance(live_entry, dict):
                return False

            try:
                with open(meta_path, 'r', encoding='utf-8') as handle:
                    meta = json.load(handle)
                current_rid = meta.get('rid')
                length = int(meta['length'])
            except (OSError, ValueError, KeyError, TypeError):
                # Metadata unreadable or the record commit is incomplete.
                return False
            if not payload_path.is_file():
                # The current observation has been retired (record dir gone).
                return False
            version = self._current_version(station, seq)
            if version is None or version['length'] != length:
                return False
            if self._base_is_damaged_locked(version):
                # A damaged base cannot be calibrated: it is isolated and the
                # replay/record are left byte-for-byte unchanged.
                return False

            pinned_rid = live_entry.get('rid')
            if not isinstance(pinned_rid, str) or current_rid != pinned_rid:
                # Stale pin: the record was retired/re-ingested at this seq
                # (a fresh rid) or already calibrated through this same
                # replay (this commit always mints a fresh rid).  The old
                # replay must never drive or retire the new version.
                return False

            # The observation still exactly matches the pinned version.  Now
            # enforce every edit-detail rule; a ValueError here must leave
            # both the current record and the replay byte-for-byte unchanged.
            normalized = _validate_calib_edits(edits, length)

            # Report success only for an actual byte change relative to the
            # current logical version (which may already carry older patches
            # when the pin itself was taken after a prior calibration).
            changed = False
            with self._open_version_reader(version) as reader:
                for offset, data in normalized:
                    if _read_exact_at(reader, offset, len(data)) != data:
                        changed = True
                        break
            if not changed:
                return False

            merged_edits = _merge_calib_edits(version['edits'], normalized)
            new_rid = uuid.uuid4().hex
            new_meta = dict(meta)
            new_meta['version'] = CALIB_META_VERSION
            new_meta['rid'] = new_rid
            new_meta['calib'] = {
                'format': CALIB_FORMAT,
                'base': 'payload.bin',
                'edits': [
                    [offset, base64.b64encode(data).decode('ascii')]
                    for offset, data in merged_edits
                ],
            }

            # Atomic commit: fully write+fsync the new metadata in a pid-tagged
            # .tmp name (reclaimed by open-time sweep if this process is
            # killed), then atomically replace meta.json.  The embedded patch
            # is part of that one file, so the rename is the sole commit
            # point and readers never see a half-calibrated version.
            meta_tmp = self.tmp_dir / ('.meta-%d-%s.tmp'
                                       % (os.getpid(), uuid.uuid4().hex))
            try:
                with open(meta_tmp, 'w', encoding='utf-8') as handle:
                    json.dump(new_meta, handle, separators=(',', ':'))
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

            # Keep this instance's cache consistent with the new version id.
            # Count and logical byte usage are untouched: length is unchanged.
            previous = self._records.get((station, seq), {})
            self._records[(station, seq)] = {
                'payload': str(payload_path),
                'length': length,
                'rid': new_rid,
                'damaged': previous.get('damaged', False),
                # A calibration rewrites the metadata but keeps the intake
                # ticket marker, so the retire gate and crash recovery view
                # stay accurate.
                'ticket': previous.get('ticket'),
            }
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
            # Ticket-confirmed high-water mark for the batch's station.
            ticket_state = self._sync_ticket_station_locked(station)
            confirmed_through = int(ticket_state['confirmed'])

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
                # An observation admitted through an intake ticket may only be
                # retired once its receipt prefix has been confirmed, so the
                # recorder cannot release archive quota before the receipt
                # arrived.  Ordinary ingest records carry no ticket and keep
                # their original retirement eligibility.
                ticket_info = current_meta.get('ticket')
                if isinstance(ticket_info, dict) \
                        and ticket_info.get('station') == station:
                    ticket_number = ticket_info.get('n')
                    if not self._valid_ticket_number(ticket_number) \
                            or int(ticket_number) > confirmed_through:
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

    # -- damaged payload repair --------------------------------------------

    def _enumerate_repair_targets_locked(self, station, seq, length, digest_hex):
        """List every same (station, seq) base copy eligible for repair.

        The current record's immutable base plus every active replay pin whose
        batch belongs to ``station`` and carries this seq and the same
        original-payload SHA-256.  Hard links (shared inodes) are reported as
        one group carrying every path that names the inode, because repairing
        the bytes means re-pointing every one of those names; independent
        copies form their own single-path groups.  Caller holds the commit
        lock.
        """
        version = self._current_version(station, seq)
        if version is None:
            return None, []
        if version['length'] != length or version['sha256'] != digest_hex:
            return None, []

        groups = []
        by_ident = {}

        def add(path, kind, token=None):
            path = Path(path)
            quarantine = None
            try:
                st = path.stat()
            except OSError:
                # A missing serving path was isolated: its damaged inode still
                # lives in the quarantine sibling next to it.  Group every name
                # that shared that inode so the repair re-links them to one
                # fresh inode; an orphan missing name gets its own group.
                key = None
                try:
                    for sibling in path.parent.iterdir():
                        if sibling.name.startswith(QUARANTINE_PREFIX):
                            qst = sibling.stat()
                            key = ('quarantine', qst.st_dev, qst.st_ino)
                            quarantine = str(sibling)
                            break
                except OSError:
                    key = None
                if key is None:
                    key = ('missing', str(path))
            else:
                key = (st.st_dev, st.st_ino)
            member = {'path': str(path), 'kind': kind, 'token': token,
                      'quarantine': quarantine}
            if key in by_ident:
                by_ident[key]['paths'].append(member)
            else:
                group = {'paths': [member]}
                by_ident[key] = group
                groups.append(group)

        add(Path(version['base_path']), 'record')

        # Active replay batches for the same station.  Ended/removed batches
        # are simply absent from disk.
        if self.replays_dir.is_dir():
            for doc_path in sorted(
                    self.replays_dir.glob(REPLAY_TOKEN_PREFIX + '*/replay.json')):
                try:
                    with open(doc_path, 'r', encoding='utf-8') as handle:
                        doc = json.load(handle)
                except (OSError, ValueError):
                    continue
                if not isinstance(doc, dict) or doc.get('station') != station:
                    continue
                token = doc.get('token')
                records = doc.get('records')
                if not isinstance(token, str) or not isinstance(records, dict):
                    continue
                entry = records.get(str(seq))
                if not isinstance(entry, dict):
                    continue
                if entry.get('sha256') != digest_hex or entry.get('length') != length:
                    continue
                pin_rel = entry.get('pin')
                if not isinstance(pin_rel, str):
                    continue
                pin_path = self.replays_dir / token / pin_rel
                add(pin_path, 'pin', token=token)
        return version, groups

    def _group_is_damaged_locked(self, group, version, length, digest_hex):
        """Whether one inode group is damaged; quarantine bad present copies.

        A group with no surviving serving path was already isolated (its bad
        inode remains only as a quarantine sibling) and stays damaged.  A
        present serving file proves itself by hash: quarantine siblings left
        beside a repaired, valid replacement do not re-taint the group.
        """
        paths = [Path(member['path']) for member in group['paths']]
        existing = [path for path in paths if path.is_file()]
        if not existing:
            return True
        # Every present name in a group names the same inode; verify once.
        probe = existing[0]
        if self._file_matches_digest(probe, length, digest_hex):
            return False
        # Proven bad: isolate every name that still points at the bad inode.
        self._isolate_inode_locked(probe)
        return True

    def _repair_plan_state_locked(self, station, seq, length, digest_hex):
        """Resolve the current version and its damaged inode groups.

        Returns ``(version, damaged_groups)``.  Healthy groups are never part
        of the repair.  Returns ``(None, [])`` when the identity or its current
        version is unusable.
        """
        version, groups = self._enumerate_repair_targets_locked(
            station, seq, length, digest_hex)
        if version is None:
            return None, []
        damaged = []
        for group in groups:
            if self._group_is_damaged_locked(group, version, length, digest_hex):
                damaged.append(group)
        return version, damaged

    def _write_repair_plan(self, txn_dir, state, station, seq,
                           length, digest_hex, signature, groups):
        plan = {
            'state': state,
            'station': station,
            'seq': seq,
            'length': length,
            'sha256': digest_hex,
            'signature': signature,
            'groups': groups,
        }
        tmp = txn_dir / (REPAIR_PLAN_NAME + '.tmp')
        with open(tmp, 'w', encoding='utf-8') as handle:
            json.dump(plan, handle, separators=(',', ':'))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(tmp), str(txn_dir / REPAIR_PLAN_NAME))
        _fsync_directory(txn_dir)

    @staticmethod
    def _place_replacement(stage_path, dest_path):
        """Publish the staged payload at one path (hard link or bounded copy)."""
        try:
            os.link(stage_path, dest_path)
        except OSError:
            with open(stage_path, 'rb') as src, open(dest_path, 'wb') as dst:
                while True:
                    block = src.read(STREAM_CHUNK)
                    if not block:
                        break
                    dst.write(block)
                dst.flush()
                os.fsync(dst.fileno())

    def _commit_repair_locked(self, txn_dir, spool_path, station, seq,
                              length, digest_hex, signature, groups):
        """Run the all-or-nothing repair commit; caller holds the lock."""
        # Re-resolve under the lock: the current record must still be the exact
        # version seen at call time and every planned group must still be
        # damaged.  A repair committed elsewhere meanwhile leaves nothing to do.
        current_meta_path = self.records_dir / station / str(seq) / 'meta.json'
        try:
            with open(current_meta_path, 'r', encoding='utf-8') as handle:
                current_meta = json.load(handle)
        except OSError:
            return False
        if self._meta_signature(current_meta) != signature:
            return False

        plan_groups = []
        for group in groups:
            members = []
            for member in group['paths']:
                path = Path(member['path'])
                # Repaired concurrently: a present, hash-valid name is dropped
                # from this transaction; a missing or still-bad name is fixed.
                if path.is_file() and self._file_matches_digest(
                        path, length, digest_hex):
                    continue
                members.append({
                    'path': str(path),
                    'kind': member.get('kind'),
                    'token': member.get('token'),
                    'quarantine': member.get('quarantine'),
                    'placed': False,
                })
            if members:
                plan_groups.append({'paths': members})
        if not plan_groups:
            return False

        txn_dir.mkdir(parents=True, exist_ok=False)
        stage_path = txn_dir / REPAIR_STAGE_NAME
        # The verified spool becomes the transaction's staged original payload.
        try:
            os.link(spool_path, stage_path)
        except OSError:
            with open(spool_path, 'rb') as src, open(stage_path, 'wb') as dst:
                while True:
                    block = src.read(STREAM_CHUNK)
                    if not block:
                        break
                    dst.write(block)
                dst.flush()
                os.fsync(dst.fileno())
        _fsync_directory(txn_dir)

        self._write_repair_plan(txn_dir, REPAIR_STATE_PREPARED, station, seq,
                                length, digest_hex, signature, plan_groups)

        # Phase A: for every damaged group, isolate each name that still points
        # at the bad inode (rename to a quarantine sibling), then re-point the
        # name at the staged, verified payload.  Members of one group are
        # hard-linked to one fresh inode (bounded copy fallback where the
        # filesystem rejects links).  The plan records progress so a crash here
        # is recoverable as "all involved copies still isolated".
        for group in plan_groups:
            for member in group['paths']:
                path = Path(member['path'])
                if path.exists():
                    quarantine = self._quarantine_path(path)
                    os.replace(str(path), str(quarantine))
                    _fsync_directory(path.parent)
                    member['quarantine'] = str(quarantine)
                self._place_replacement(stage_path, path)
                _fsync_directory(path.parent)
                member['placed'] = True
                self._write_repair_plan(txn_dir, REPAIR_STATE_PREPARED,
                                        station, seq, length, digest_hex,
                                        signature, plan_groups)
                # Deterministic crash window used by the SIGKILL acceptance test.
                _repair_commit_seam()

        # Phase B: all copies are restored.  Publishing the ``committed``
        # marker is the single all-or-nothing commit point.
        self._write_repair_plan(txn_dir, REPAIR_STATE_COMMITTED, station, seq,
                                length, digest_hex, signature, plan_groups)

        # Phase C: the repair is committed; erase the damaged bytes it
        # replaced.  Until the marker they must remain on disk so an
        # uncommitted rollback can leave every copy isolated.
        self._discard_committed_quarantines(plan_groups)

        # Post-commit durability: every replacement and directory entry is on
        # disk before the marker's directory fsync returns.
        for group in plan_groups:
            for member in group['paths']:
                _fsync_directory(Path(member['path']).parent)
        shutil.rmtree(txn_dir, ignore_errors=True)
        _fsync_directory(self.repairs_dir)
        return True

    def _discard_committed_quarantines(self, groups):
        """Delete the damaged originals replaced by a committed repair."""
        seen = set()
        for group in groups:
            for member in group.get('paths', ()):
                quarantine = member.get('quarantine')
                if not isinstance(quarantine, str) or quarantine in seen:
                    continue
                seen.add(quarantine)
                try:
                    os.unlink(quarantine)
                    _fsync_directory(Path(quarantine).parent)
                except FileNotFoundError:
                    pass

    def _recover_repair_txns_locked(self):
        """Resolve interrupted repair transactions after a kill or reopen.

        A ``committed`` transaction always finishes its (idempotent) cleanup;
        an uncommitted one rolls back so all involved copies stay quarantined.
        Caller holds the commit lock.
        """
        if not self.repairs_dir.is_dir():
            return
        for txn_dir in sorted(self.repairs_dir.iterdir()):
            if not txn_dir.is_dir() or not txn_dir.name.startswith(REPAIR_TXN_PREFIX):
                continue
            plan_path = txn_dir / REPAIR_PLAN_NAME
            try:
                plan = json.loads(plan_path.read_text(encoding='utf-8'))
                state = plan.get('state')
                groups = plan.get('groups', ())
            except (OSError, ValueError):
                # No readable plan: nothing was published; quarantine any
                # partial placement and drop the directory.
                self._rollback_repair_dir_locked(txn_dir, ())
                continue
            if state == REPAIR_STATE_COMMITTED:
                # The commit published; make sure every replacement is present
                # (a kill between the last placement and cleanup cannot lose a
                # committed repair), erase the replaced damaged originals, then
                # remove the transaction bookkeeping.
                stage = txn_dir / REPAIR_STAGE_NAME
                for group in groups:
                    for member in group.get('paths', ()):
                        path = Path(member['path'])
                        if not path.is_file() and stage.is_file():
                            self._place_replacement(stage, path)
                            _fsync_directory(path.parent)
                self._discard_committed_quarantines(groups)
                shutil.rmtree(txn_dir, ignore_errors=True)
                _fsync_directory(self.repairs_dir)
            else:
                self._rollback_repair_dir_locked(txn_dir, groups)

    def _rollback_repair_dir_locked(self, txn_dir, groups):
        """Undo an uncommitted repair: keep all involved copies isolated.

        State is derived from disk (not the last persisted plan), because a
        forced kill can land between the replacement rename and the plan
        update that records ``placed``.  A replacement this transaction
        published exists next to the quarantine sibling holding the damaged
        original; removing the replacement restores the all-isolated state.
        A target whose serving path is still absent is already isolated.
        """
        for group in groups:
            for member in group.get('paths', ()):
                path = Path(member['path'])
                quarantine = member.get('quarantine')
                has_quarantine = (
                    isinstance(quarantine, str) and Path(quarantine).exists()
                ) or self._has_quarantine(path.parent)
                if path.is_file() and has_quarantine:
                    try:
                        path.unlink()
                        _fsync_directory(path.parent)
                    except FileNotFoundError:
                        pass
        shutil.rmtree(txn_dir, ignore_errors=True)
        _fsync_directory(self.repairs_dir)

    def repair_payload(self, station, seq, source):
        """Restore damaged base-payload copies from the recorder's original.

        ``source`` is a blocking, possibly short-reading, non-rereadable byte
        stream whose bytes are the complete original payload exactly as the
        recorder retained it.  Based on the current record at call time, the
        repair covers that record's base and every active replay pin of the
        same station/seq whose original-payload digest matches.

        The source is streamed through bounded buffers (never assembled in
        memory) and is accepted only when its length and SHA-256 strictly
        match the committed originals.  The repair is one crash-atomic
        transaction: a forced termination leaves either every involved copy
        still quarantined or every copy fully restored.  Observation identity,
        calibration, station quota and replay retirement eligibility are
        untouched.

        Returns ``True`` only when the source matched exactly, the current
        record was still the call-time version throughout, and at least one
        damaged copy was restored.  Returns ``False`` (publishing nothing)
        when the identity is absent, the source is short or carries extra
        bytes, the digest differs, the current version changed concurrently,
        or there was nothing damaged to repair.
        """
        if station not in self._station_set or not _valid_uint_seq(seq):
            return False

        # Phase 0 (lock-free pre-check): establish the current version and the
        # set of damaged copies.  Streaming the source only starts once a
        # damaged copy is known to exist.
        with self._write_lock():
            self._recover_repair_txns_locked()
            version = self._current_version(station, seq)
            if version is None:
                return False
            length = version['length']
            digest_hex = version['sha256']
            if not isinstance(digest_hex, str):
                return False
            signature = self._meta_signature(version['meta'])
            version, damaged = self._repair_plan_state_locked(
                station, seq, length, digest_hex)
            if version is None or not damaged:
                return False
            # Snapshot the planned groups (nested path dicts) for the commit.
            groups = [{'paths': [dict(member) for member in group['paths']]}
                      for group in damaged]

        # Phase 1: stream the recorder's original through a bounded spool,
        # enforcing the exact committed length and digest.  No archive byte is
        # touched while blocked on this stream, so other identities keep
        # receiving and a blocked healthy reader is never stalled.
        spool = _Spool(self.tmp_dir)
        try:
            read = source.read
            remaining = length
            while remaining > 0:
                want = STREAM_CHUNK if remaining > STREAM_CHUNK else remaining
                block = read(want)
                if not block:
                    spool.discard()
                    return False
                if len(block) > remaining:
                    spool.discard()
                    return False
                spool.write(block)
                remaining -= len(block)
            # The stream must end exactly at the original length: one more
            # read has to return EOF; any extra byte rejects the candidate.
            tail = read(1)
            if tail:
                spool.discard()
                return False
            spool.close()
            if spool.length != length or spool.digest() != digest_hex:
                spool.discard()
                return False

            txn_name = '%s%d-%s' % (REPAIR_TXN_PREFIX, os.getpid(),
                                    uuid.uuid4().hex)
            txn_dir = self.repairs_dir / txn_name
            with self._write_lock():
                # Finish any interrupted transaction before starting ours.
                self._recover_repair_txns_locked()
                try:
                    published = self._commit_repair_locked(
                        txn_dir, spool.path, station, seq, length,
                        digest_hex, signature, groups)
                except BaseException:
                    # A failure inside the commit must never leave a
                    # half-published transaction visible.
                    self._recover_repair_txns_locked()
                    raise
                if not published:
                    return False
            # Refresh cached damage flags for this identity.
            self._refresh_station(station)
            return True
        finally:
            spool.cleanup()


# ---------------------------------------------------------------------------
# Independent offline-bundle restoration entry point
# ---------------------------------------------------------------------------

def restore_observation(bundle_id, volumes, sink, scratch_dir=None):
    """Restore one packed observation from up to three local volume paths.

    ``volumes`` is an arbitrary-order iterable of at most three local file
    paths; missing paths, repeated paths and duplicate copies of the same
    volume are tolerated and the duplicate counts once.  A volume is used
    only when it is a regular file whose header names ``bundle_id`` and its
    own index (0..2), whose declared size matches, and whose SHA-256 whole
    volume tag verifies.  Truncated, checksum-failing or foreign-bundle
    volumes are ignored.

    When at least two distinct valid volumes of ``bundle_id`` are available
    the original payload is reconstructed (direct concatenation of the two
    data shares, or bounded XOR with the parity share) and streamed to the
    blocking, non-readbackable ``sink``; returns ``True``.  Otherwise returns
    ``False`` and ``sink.write`` is never called.  Every candidate volume is
    fully read and checksum-verified before the first sink write, so a tail
    defect can never cause a prefix delivery.  Verified handles stay open
    for the whole delivery: replacing a volume path (``os.replace`` of another
    file onto it) after the first sink byte cannot change the bytes being
    delivered.  A ``sink.write`` exception propagates to the caller.

    The streaming/XOR design needs no local work files; ``scratch_dir`` is
    accepted for interface compatibility and nothing is left in it (or
    anywhere) on return or exception.  All buffers are bounded at
    ``STREAM_CHUNK`` so an 8 MiB restore stays within the tracemalloc peak
    bound.
    """
    if not isinstance(bundle_id, str) or not bundle_id:
        return False
    write = getattr(sink, 'write', None)
    if not callable(write):
        raise TypeError('sink must be a binary receiver with a write(data) method')

    open_volumes = []
    by_index = {}
    try:
        for path in volumes:
            volume = _inspect_bundle_volume(path, bundle_id)
            if volume is None:
                continue
            # Keep every opened handle alive until delivery finishes (or the
            # False return closes them via the finally below).
            open_volumes.append(volume.handle)
            if volume.index not in by_index:
                # Repeated path or another byte-identical copy of the same
                # volume: same bundle identity/index, counted exactly once.
                by_index[volume.index] = volume

        if len(by_index) < BUNDLE_QUORUM:
            return False

        first = next(iter(by_index.values()))
        payload_length = first.payload_length
        share_length = first.share_length
        if any(volume.payload_length != payload_length
               or volume.share_length != share_length
               for volume in by_index.values()):
            # Genuine volumes of one pack always agree; inconsistent claims
            # cannot be safely reconstructed.
            return False

        volume0 = by_index.get(0)
        volume1 = by_index.get(1)
        volume2 = by_index.get(2)
        raw_b_length = payload_length - share_length  # N - ceil(N/2)

        if volume0 is not None and volume1 is not None:
            # The two data shares: A then the unpadded B prefix of Bp.
            _bundle_stream_share(volume0, share_length, sink)
            _bundle_stream_share(volume1, raw_b_length, sink)
        elif volume0 is not None and volume2 is not None:
            # A is direct; B = A XOR P (only the real B prefix is emitted).
            _bundle_stream_share(volume0, share_length, sink)
            _bundle_stream_xor(volume0, volume2, raw_b_length, sink)
        elif volume1 is not None and volume2 is not None:
            # A = Bp XOR P (full H, including the odd-length zero pad),
            # then the unpadded B prefix from volume 1.
            _bundle_stream_xor(volume1, volume2, share_length, sink)
            _bundle_stream_share(volume1, raw_b_length, sink)
        else:
            return False

        return True
    finally:
        for handle in open_volumes:
            try:
                handle.close()
            except OSError:
                pass


