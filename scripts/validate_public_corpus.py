#!/usr/bin/env python3
"""Manual, networked validation of the manifest-first public corpus.

Downloads release artifacts to a temporary directory, rejects size/hash
mismatches, runs SorobInspect, and optionally compares spec names with
Stellar CLI. Normal cargo tests only validate the manifest offline.
"""

import argparse
import hashlib
import json
import pathlib
import subprocess
import tempfile
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]


def run_json(args):
    return json.loads(subprocess.check_output(args, stderr=subprocess.DEVNULL))


def cli_names(stellar, wasm):
    entries = run_json(
        [stellar, "contract", "info", "interface", "--wasm", str(wasm),
         "--output", "json"]
    )
    groups = ([], [], [])
    for entry in entries:
        kind, value = next(iter(entry.items()))
        if kind == "function_v0":
            groups[0].append(value["name"])
        elif kind.startswith("udt_"):
            groups[1].append(value["name"])
        elif kind == "event_v0":
            groups[2].append(value["name"])
    return groups


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sorob-inspect", default=str(ROOT / "target/debug/sorob-inspect"))
    parser.add_argument("--stellar", help="optional Stellar CLI executable")
    args = parser.parse_args()
    manifest = json.loads((ROOT / "tests/corpus/public-contracts.json").read_text())
    with tempfile.TemporaryDirectory(prefix="sorob-corpus-") as tmp:
        paths = {}
        for item in manifest["artifacts"]:
            data = urllib.request.urlopen(item["asset_url"]).read()
            digest = hashlib.sha256(data).hexdigest()
            assert len(data) == item["size_bytes"], item["id"]
            assert digest == item["sha256"] == item["wasm_hash"], item["id"]
            wasm = pathlib.Path(tmp) / f"{item['id']}.wasm"
            wasm.write_bytes(data)
            paths[item["id"]] = wasm
            validate = run_json([args.sorob_inspect, "validate", str(wasm),
                                 "--json", "--target-protocol", "30"])
            inspect = run_json([args.sorob_inspect, "inspect", str(wasm), "--json"])
            spec = validate["spec"]
            names = (
                [x["name"] for x in spec["functions"]],
                [x["name"] for x in spec["types"]],
                [x["name"] for x in spec.get("events", [])],
            )
            expected = item["expected"]
            assert [len(x) for x in names] == [
                expected["functions"], expected["types"], expected["events"]
            ]
            assert len(inspect["imports"]) == expected["imports"]
            assert validate["env_meta"]["protocol"] == item["env_meta"]["protocol"]
            assert validate["consistency"]["unmatched_exports"] == expected["unmatched_exports"]
            if args.stellar:
                assert names == cli_names(args.stellar, wasm), item["id"]
                cli_hash = subprocess.check_output(
                    [args.stellar, "contract", "info", "hash", "--wasm", str(wasm)],
                    stderr=subprocess.DEVNULL, text=True).strip()
                assert cli_hash == digest
            print(item["id"], "P" + str(item["env_meta"]["protocol"]),
                  [len(x) for x in names], "imports", len(inspect["imports"]),
                  "not_checked", validate["consistency"]["not_checked"])
        for pair in manifest["diff_pairs"]:
            diff = run_json([args.sorob_inspect, "diff", str(paths[pair["old"]]),
                             str(paths[pair["new"]]), "--json",
                             "--target-protocol", "30"])
            assert diff["spec"]["compatibility"] == pair["expected_spec_compatibility"]
            assert diff["spec"]["events_removed"] == pair["expected_events_removed"]
            assert diff["structural"]["structural_exports"]["compatibility"] == pair["expected_structural_exports"]
            assert diff["structural"]["exports_added"] == []
            assert diff["structural"]["exports_removed"] == []
            print("diff", pair["old"], "->", pair["new"], diff["spec"]["compatibility"])


if __name__ == "__main__":
    main()
