from io import BytesIO
import unittest
from cbor_stream import DecodeError, decode
from sample import EXPECTED, FIRST, SECOND


class ShortReads(BytesIO):
    def read(self, count=-1):
        return super().read(min(count, 1))


class DecodeTests(unittest.TestCase):
    def test_multiple_records_with_short_reads(self):
        self.assertEqual(list(decode(ShortReads(FIRST + SECOND))), EXPECTED)
        self.assertEqual(list(decode(BytesIO(bytes.fromhex('f6f41bffffffffffffffff')))), [None, False, (1 << 64) - 1])

    def test_all_incomplete_prefixes_and_retained_prior_record(self):
        for length in range(1, len(SECOND)):
            parser = decode(BytesIO(FIRST + SECOND[:length]))
            self.assertEqual(next(parser), EXPECTED[0])
            with self.assertRaisesRegex(DecodeError, 'truncated'):
                next(parser)

    def test_unsupported_values_and_duplicate_keys(self):
        for data, message in (('a2616101616102', 'unique text'), ('61ff', 'UTF-8'),
                              ('9fff', 'unsupported'), ('bf', 'unsupported'), ('a10001', 'unique text')):
            with self.subTest(data=data), self.assertRaisesRegex(DecodeError, message):
                list(decode(BytesIO(bytes.fromhex(data))))

    def test_declared_sizes_are_checked_before_reading_payload(self):
        for data, text in (('5a7fffffff', 'byte limit'), ('9a7fffffff', 'item limit'),
                           ('81' * 17 + '00', 'nesting')):
            with self.assertRaisesRegex(DecodeError, text):
                list(decode(BytesIO(bytes.fromhex(data))))
