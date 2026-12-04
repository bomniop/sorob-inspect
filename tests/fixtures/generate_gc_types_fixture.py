#!/usr/bin/env python3
"""Generate gc_types.wasm — a hand-built module declaring GC composite
types, for issue #3 (composite-type detail instead of placeholders).

The module is assembled byte by byte (no toolchain): two struct types,
two array types, and two exported functions whose signatures reference
them via concrete references:

- type 0: (struct (field i32) (field (mut i64)))
- type 1: (struct (field i8) (field (mut i16)))  -- packed storage types
- type 2: (array i32)
- type 3: (array (mut funcref))
- type 4: (func (param (ref null 0)) (result))   -- exported as take_struct
- type 5: (func (param (ref null 3)) (result))   -- exported as take_array

Function bodies are valid: both take a reference parameter, use nothing,
and return nothing.

GC binary encodings used (wasmparser 0.121 parses them; validated with
`WasmFeatures::all()`):
- array type:  0x5E + fieldtype
- struct type: 0x5F + vec(fieldtype)
- fieldtype:   storage type byte + mutability byte (0x00 immutable,
  0x01 mutable); packed storage types are 0x78 (i8) and 0x77 (i16)

Run from the repo root: python3 tests/fixtures/generate_gc_types_fixture.py
"""

import hashlib
import pathlib

FIXTURES = pathlib.Path(__file__).resolve().parent
OUT = FIXTURES / "gc_types.wasm"


def u32_leb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def section(section_id: int, content: bytes) -> bytes:
    return bytes([section_id]) + u32_leb(len(content)) + content


def name(s: str) -> bytes:
    b = s.encode()
    return u32_leb(len(b)) + b


def main() -> None:
    module = bytearray(b"\x00asm\x01\x00\x00\x00")

    # Type section: 2 struct types, 2 array types, 2 function types.
    type0 = bytes([0x5F, 0x02, 0x7F, 0x00, 0x7E, 0x01])  # struct: i32, (mut i64)
    type1 = bytes([0x5F, 0x02, 0x78, 0x00, 0x77, 0x01])  # struct: i8, (mut i16)
    type2 = bytes([0x5E, 0x7F, 0x00])  # array: i32
    type3 = bytes([0x5E, 0x70, 0x01])  # array: (mut funcref)
    type4 = bytes([0x60, 0x01, 0x63, 0x00, 0x00])  # ((ref null 0)) -> ()
    type5 = bytes([0x60, 0x01, 0x63, 0x03, 0x00])  # ((ref null 3)) -> ()
    module += section(1, u32_leb(6) + type0 + type1 + type2 + type3 + type4 + type5)

    # Function section: 2 functions, type indices 4, 5.
    module += section(3, u32_leb(2) + bytes([0x04, 0x05]))

    # Export section.
    exports = b"".join(
        [
            name("take_struct") + bytes([0x00, 0x00]),
            name("take_array") + bytes([0x00, 0x01]),
        ]
    )
    module += section(7, u32_leb(2) + exports)

    # Code section: valid empty bodies (parameters unused).
    body0 = bytes([0x00, 0x0B])  # 0 locals; end
    body1 = bytes([0x00, 0x0B])  # 0 locals; end
    code = u32_leb(2) + b"".join(u32_leb(len(b)) + b for b in (body0, body1))
    module += section(10, code)

    OUT.write_bytes(bytes(module))
    digest = hashlib.sha256(bytes(module)).hexdigest()
    print(f"wrote {OUT} ({len(module)} bytes)")
    print(f"sha256: {digest}")


if __name__ == "__main__":
    main()
