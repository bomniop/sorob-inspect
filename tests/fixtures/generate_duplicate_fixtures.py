#!/usr/bin/env python3
"""Generate duplicate-section fixtures for issue #4.

- duplicate_spec.wasm: test_soroban.wasm + a second `contractspecv0`
  section whose payload is the spec from udt_contract_a.wasm. The first
  (hello) spec must win: validate must report 1 function (`hello`), not
  the UdtContract functions from the second section.
- duplicate_env_meta.wasm: test_soroban.wasm + a second
  `contractenvmetav0` section declaring protocol (first + 1). The first
  section's protocol must win.

The second section's content is never decoded (first-wins), so the
fixtures prove both the diagnostic and the unchanged first-wins behavior.

Run from the repo root: python3 tests/fixtures/generate_duplicate_fixtures.py
"""
import hashlib
import struct
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent


def read_uleb(data, pos):
    result = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7


def encode_uleb(value):
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def custom_sections(data):
    """Yield (name, payload) for every custom section in a WASM module."""
    assert data[:4] == b"\x00asm", "not a wasm module"
    pos = 8
    while pos < len(data):
        section_id = data[pos]
        pos += 1
        size, pos = read_uleb(data, pos)
        end = pos + size
        if section_id == 0:
            name_len, p = read_uleb(data, pos)
            name = data[p:p + name_len].decode()
            yield name, data[p + name_len:end]
        pos = end


def section_named(data, name):
    for n, payload in custom_sections(data):
        if n == name:
            return payload
    raise KeyError(name)


def append_custom_section(module, name, payload):
    name_b = name.encode()
    body = encode_uleb(len(name_b)) + name_b + payload
    return module + b"\x00" + encode_uleb(len(body)) + body


def env_meta_payload(protocol, pre_release):
    # int32 discriminant 0 + uint32 protocol + uint32 pre_release, big-endian.
    return struct.pack(">III", 0, protocol, pre_release)


def main():
    base = (FIXTURES / "test_soroban.wasm").read_bytes()
    base_spec = section_named(base, "contractspecv0")
    base_env = section_named(base, "contractenvmetav0")
    base_protocol = struct.unpack(">I", base_env[4:8])[0]
    print(f"test_soroban.wasm: spec {len(base_spec)} bytes, env_meta protocol {base_protocol}")

    udt_a = (FIXTURES / "udt_contract_a.wasm").read_bytes()
    udt_a_spec = section_named(udt_a, "contractspecv0")

    dup_spec = append_custom_section(base, "contractspecv0", udt_a_spec)
    dup_spec_path = FIXTURES / "duplicate_spec.wasm"
    dup_spec_path.write_bytes(dup_spec)

    second_protocol = base_protocol + 1
    dup_env = append_custom_section(
        base, "contractenvmetav0", env_meta_payload(second_protocol, 0)
    )
    dup_env_path = FIXTURES / "duplicate_env_meta.wasm"
    dup_env_path.write_bytes(dup_env)

    for path in (dup_spec_path, dup_env_path):
        data = path.read_bytes()
        print(f"{path.name}: {len(data)} bytes sha256={hashlib.sha256(data).hexdigest()}")
    print(f"first env_meta protocol {base_protocol} must win over second {second_protocol}")


if __name__ == "__main__":
    main()
