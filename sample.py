"""Hand-authored CBOR bytes for two synthetic recorder messages."""

FIRST = bytes.fromhex('a263726f778301211864657265616479f5')
SECOND = bytes.fromhex('a1637261774300ffd2')
EXPECTED = [{'row': [1, -2, 100], 'ready': True}, {'raw': b'\x00\xff\xd2'}]
