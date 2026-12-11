#!/usr/bin/env python3
"""Requires Python >= 3.8.

Run the reproducible SorobInspect upgrade-compatibility demo.

Local controlled artifacts always run offline. Unless --local-only is given,
the Reflector release pair is downloaded from the public-contract corpus manifest to a
temporary directory and rejected on size/hash mismatch.
"""

import sys

if sys.version_info < (3, 8):
    sys.exit(
        "error: scripts/run_upgrade_demo.py requires Python >= 3.8; "
        f"this interpreter is {sys.version.split()[0]} ({sys.executable})"
    )

import argparse
import hashlib
import json
import pathlib
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
ARTIFACTS = ROOT / "examples/upgrade-compatibility/artifacts"
LOCAL_PROVENANCE = (
    "controlled local source in examples/upgrade-compatibility/source; "
    "soroban-sdk =30.0.0; stellar-cli 30.0.1 "
    "(f2a7b74175c34585f3b30a1abf42a2d41cbcc390); rustc 1.100.0; "
    "wasm32v1-none; env-meta 30/0; not deployed"
)
LOCAL_HASHES = {
    "baseline.wasm": "e15885a229ac2ef62b0adba4b8725c41788bd1c712ee91b28593218920541771",
    "additive.wasm": "3a4abc034aa5cbdd398f768675c0849472f76abfd6011fe2a7691f7d448ac8eb",
    "breaking.wasm": "1cd2ef3bbe4f671b5d93f99e465e130589b866791e0be15a7c7f257f7502a602",
}
LIMITATIONS = (
    "interface/spec and structural Wasm evidence only; ABI signature, storage "
    "layout, semantics, authorization, TTL, host-import registry, and host "
    "acceptance are not proven"
)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_leb(data, offset):
    value = shift = 0
    while True:
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, offset
        shift += 7


def without_custom_section(data, wanted):
    """Return a Wasm module with one named custom section removed."""
    if data[:4] != b"\0asm":
        raise ValueError("not a Wasm module")
    out, offset, removed = bytearray(data[:8]), 8, 0
    while offset < len(data):
        start = offset
        section_id = data[offset]
        size, offset = read_leb(data, offset + 1)
        end = offset + size
        name = None
        if section_id == 0:
            length, name_offset = read_leb(data, offset)
            name = data[name_offset:name_offset + length].decode()
        if name == wanted:
            removed += 1
        else:
            out.extend(data[start:end])
        offset = end
    if removed != 1:
        raise ValueError(f"expected one {wanted} section, found {removed}")
    return bytes(out)


def run_json(binary, args):
    process = subprocess.run(
        [str(binary), *args], capture_output=True, text=True, check=False
    )
    if not process.stdout:
        raise RuntimeError(f"no JSON output: {process.stderr.strip()}")
    return process.returncode, json.loads(process.stdout)


def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def scenario(binary, name, old, new, old_label, new_label, provenance,
             expected_verdict, expected_exit):
    code, diff = run_json(binary, [
        "diff", str(old), str(new), "--json", "--target-protocol", "30",
        "--fail-on-breaking",
    ])
    _, candidate = run_json(binary, [
        "validate", str(new), "--json", "--target-protocol", "30",
    ])
    spec = diff.get("spec")
    verdict = spec["compatibility"] if spec else "unknown"
    assert verdict == expected_verdict, (name, verdict, expected_verdict)
    assert code == expected_exit, (name, code, expected_exit)

    changes = {}
    if spec:
        changes.update({k: v for k, v in spec.items()
                        if k != "compatibility" and v})
    structural = diff["structural"]
    for key in ("imports_added", "imports_removed", "exports_added",
                "exports_removed", "custom_sections_added",
                "custom_sections_removed"):
        if structural[key]:
            changes[key] = structural[key]
    if structural["structural_exports"]["changes"]:
        changes["structural_export_changes"] = structural[
            "structural_exports"]["changes"]
    env = diff["env_meta"]
    protocols = {
        side: (
            f"{env[side]['protocol']}/{env[side]['pre_release']}"
            if side in env and env[side].get("status") == "decoded"
            else "not decoded"
        )
        for side in ("old", "new")
    }
    consistency = candidate.get("consistency", {})
    not_checked = consistency.get("not_checked", [])
    if consistency.get("status") != "checked":
        not_checked = [*not_checked,
                       f"consistency:{consistency.get('status', 'absent')}"]

    print(f"[{name}]")
    print(f"baseline: {old_label} sha256={digest(old)}")
    print(f"candidate: {new_label} sha256={digest(new)}")
    print(f"provenance: {provenance}")
    print(f"protocol metadata: old={protocols['old']} new={protocols['new']} "
          f"status={env['status']} transition={env.get('transition')}")
    print(f"verdict: {verdict}; structural_exports="
          f"{structural['structural_exports']['compatibility']}; exit_code={code}")
    print(f"changes: {compact(changes) if changes else 'none'}")
    print(f"not_checked: {compact(not_checked)}; "
          f"abi_compatibility={structural['abi_compatibility']}")
    print(f"limitations: {LIMITATIONS}")
    return diff


def build_binary():
    cargo = shutil.which("cargo") or str(pathlib.Path.home() / ".cargo/bin/cargo")
    subprocess.run([cargo, "build", "--locked", "--quiet"], cwd=ROOT, check=True)
    return ROOT / "target/debug/sorob-inspect"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sorob-inspect", help="existing binary; skips cargo build")
    parser.add_argument("--local-only", action="store_true",
                        help="skip the networked Reflector release pair")
    args = parser.parse_args()
    binary = pathlib.Path(args.sorob_inspect) if args.sorob_inspect else build_binary()

    for filename, expected in LOCAL_HASHES.items():
        actual = digest(ARTIFACTS / filename)
        assert actual == expected, (filename, actual, expected)
    baseline = ARTIFACTS / "baseline.wasm"

    with tempfile.TemporaryDirectory(prefix="sorob-upgrade-demo-") as tmp:
        tmp = pathlib.Path(tmp)
        unknown = tmp / "baseline-without-contractspecv0.wasm"
        unknown.write_bytes(without_custom_section(
            baseline.read_bytes(), "contractspecv0"))

        scenario(binary, "identical", baseline, baseline,
                 "controlled baseline.wasm", "controlled baseline.wasm",
                 LOCAL_PROVENANCE, "identical", 0)
        scenario(binary, "additive", baseline, ARTIFACTS / "additive.wasm",
                 "controlled baseline.wasm", "controlled additive.wasm",
                 LOCAL_PROVENANCE, "non_breaking", 0)
        scenario(binary, "breaking", baseline, ARTIFACTS / "breaking.wasm",
                 "controlled baseline.wasm", "controlled breaking.wasm",
                 LOCAL_PROVENANCE, "breaking", 1)
        scenario(binary, "unknown", baseline, unknown,
                 "controlled baseline.wasm",
                 "baseline derived in temp with contractspecv0 removed",
                 LOCAL_PROVENANCE + "; candidate is a deterministic "
                 "section-removal derivative, not SDK-built",
                 "unknown", 1)

        if args.local_only:
            print("[reflector-public-release] NOT TESTED (--local-only)")
            return 0

        manifest = json.loads(
            (ROOT / "tests/corpus/public-contracts.json").read_text())
        items = {x["id"]: x for x in manifest["artifacts"]}
        paths = {}
        try:
            for item_id in ("reflector-pulse-v6.0.1", "reflector-pulse-v7.1.0"):
                item = items[item_id]
                with urllib.request.urlopen(item["asset_url"], timeout=30) as response:
                    data = response.read()
                # Validation failure is not a network failure: bytes that do
                # not match the manifest fail closed with a distinct exit.
                actual_hash = hashlib.sha256(data).hexdigest()
                if len(data) != item["size_bytes"] or actual_hash != item["sha256"]:
                    print(
                        f"[reflector-public-release] FAILED: {item_id} size/hash "
                        f"mismatch (size {len(data)} != {item['size_bytes']} or "
                        f"sha256 {actual_hash} != {item['sha256']}); refusing "
                        "to use unverified bytes"
                    )
                    return 3
                paths[item_id] = tmp / f"{item_id}.wasm"
                paths[item_id].write_bytes(data)
        except (OSError, urllib.error.URLError) as error:
            print(f"[reflector-public-release] NOT TESTED: download failed: {error}")
            return 2

        old = items["reflector-pulse-v6.0.1"]
        new = items["reflector-pulse-v7.1.0"]
        diff = scenario(
            binary, "reflector-public-release",
            paths[old["id"]], paths[new["id"]],
            "Reflector Pulse v6.0.1 GitHub release artifact",
            "Reflector Pulse v7.1.0 GitHub release artifact",
            f"public-contract corpus manifest; old SDK {old['toolchain']['soroban_sdk']}, "
            f"CLI {old['toolchain']['stellar_cli_metadata']}; new SDK "
            f"{new['toolchain']['soroban_sdk']}, CLI "
            f"{new['toolchain']['stellar_cli_metadata']}; release artifacts "
            "are not automatically deployed binaries; an event removal is "
            "interface-breaking evidence, not proof an upgrade automatically fails",
            "breaking", 1,
        )
        assert diff["spec"]["events_removed"] == ["UpdateEvent"]
    return 0


if __name__ == "__main__":
    sys.exit(main())
