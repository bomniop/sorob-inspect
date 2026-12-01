#!/usr/bin/env python3
"""Generate ref_types.wasm — a hand-built module whose function signatures
use reference types, for issue #5 (stable ValType rendering).

The module is assembled byte by byte (no toolchain): three exported
functions whose types exercise the renderer:

- take_refs:      (func (param funcref externref) (result i32))
- take_concrete:  (func (param i32 (ref null 0)) (result))
                  -- (ref null 0) is a concrete reference to type index 0
- take_nonnull:   (func (param (ref func)) (result))
                  -- non-nullable abstract reference

Function bodies are valid: take_refs returns `i32.const 0`; the other two
return nothing.

Run from the repo root: python3 tests/fixtures/generate_ref_type_fixture.py
"""

import hashlib
import pathlib

FIXTURES = pathlib.Path(__file__).resolve().parent
OUT = FIXTURES / "ref_types.wasm"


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

    # Type section: 3 function types.
    type0 = bytes([0x60, 0x02, 0x70, 0x6F, 0x01, 0x7F])  # (funcref externref) -> (i32)
    type1 = bytes([0x60, 0x02, 0x7F, 0x63, 0x00, 0x00])  # (i32 (ref null 0)) -> ()
    type2 = bytes([0x60, 0x01, 0x64, 0x70, 0x00])  # ((ref func)) -> ()
    module += section(1, u32_leb(3) + type0 + type1 + type2)

    # Function section: 3 functions, type indices 0, 1, 2.
    module += section(3, u32_leb(3) + bytes([0x00, 0x01, 0x02]))

    # Export section.
    exports = b"".join(
        [
            name("take_refs") + bytes([0x00, 0x00]),
            name("take_concrete") + bytes([0x00, 0x01]),
            name("take_nonnull") + bytes([0x00, 0x02]),
        ]
    )
    module += section(7, u32_leb(3) + exports)

    # Code section: valid bodies (take_refs returns i32.const 0).
    body0 = bytes([0x00, 0x41, 0x00, 0x0B])  # 0 locals; i32.const 0; end
    body1 = bytes([0x00, 0x0B])  # 0 locals; end
    body2 = bytes([0x00, 0x0B])  # 0 locals; end
    code = u32_leb(3) + b"".join(
        u32_leb(len(b)) + b for b in (body0, body1, body2)
    )
    module += section(10, code)

    OUT.write_bytes(bytes(module))
    digest = hashlib.sha256(bytes(module)).hexdigest()
    print(f"wrote {OUT} ({len(module)} bytes)")
    print(f"sha256: {digest}")


if __name__ == "__main__":
    main()
