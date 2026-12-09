from pathlib import Path
from tempfile import TemporaryDirectory
from cbor_stream import DecodeError, decode
from sample import EXPECTED, FIRST, SECOND

with TemporaryDirectory() as tmp:
    path = Path(tmp) / 'recordings.cbseq'
    path.write_bytes(FIRST + SECOND)
    with path.open('rb') as stream:
        records = list(decode(stream))
    assert records == EXPECTED
    print(f'Validated row {records[0]["row"]} and raw bytes {records[1]["raw"].hex()}')
    path.write_bytes(FIRST + SECOND[:-1])
    with path.open('rb') as stream:
        reader = decode(stream)
        assert next(reader) == EXPECTED[0]
        try:
            next(reader)
        except DecodeError as exc:
            print(f'First record delivered; second rejected: {exc}')
        else:
            raise AssertionError('accepted a truncated record')
