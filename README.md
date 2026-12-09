# CBOR sequence intake

A recorder appends complete CBOR items to a binary stream. `cbor_stream.decode(stream)` returns validated items in order. Integers, byte strings, UTF-8 text, arrays, maps with unique text keys, booleans and null are supported. Only definite lengths are accepted. A truncated or unsupported item stops the iterator with `DecodeError`; earlier results remain available to the caller. Budgets per item are 64 KiB, 1,024 values including keys and containers, and 16 levels below the top-level item.

Use Python 3.11 standard library. The fixtures contain hand-authored, synthetic CBOR sequence bytes. Run `python3 -B -m unittest -v` and `python3 -B demo.py`. The demo reads `[1, -2, 100]` and `00ffd2`, then shows that a truncated second record does not prevent delivery of the first.
