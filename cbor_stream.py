"""Decode length-bounded CBOR sequence records in a small telemetry profile."""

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
