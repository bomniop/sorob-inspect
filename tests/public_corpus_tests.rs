use std::collections::BTreeSet;
use std::io::Write;

#[test]
fn public_corpus_manifest_is_complete_and_offline() {
    let path = format!(
        "{}/tests/corpus/public-contracts.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(manifest["schema_version"], 1);
    // Offline structural checks only: no download or RPC. Byte-level
    // verification stays in scripts/validate_public_corpus.py (manual).
    assert!(manifest["observed_on"]
        .as_str()
        .is_some_and(|d| !d.is_empty()));
    let policy = manifest["policy"].as_str().unwrap();
    assert!(policy.contains("not automatically deployed"));
    assert!(policy.contains("does not prove public P29/P30"));
    let artifacts = manifest["artifacts"].as_array().unwrap();
    assert_eq!(artifacts.len(), 5);
    let mut ids = BTreeSet::new();
    let mut hashes = BTreeSet::new();
    for item in artifacts {
        for field in [
            "id",
            "project",
            "owner",
            "repository",
            "release",
            "release_url",
            "asset_url",
            "sha256",
            "wasm_hash",
            "size_bytes",
            "env_meta",
            "toolchain",
            "license",
            "provenance_confidence",
            "provenance",
            "claim_boundary",
            "expected",
        ] {
            assert!(!item[field].is_null(), "{} missing {field}", item["id"]);
        }
        assert!(ids.insert(item["id"].as_str().unwrap()));
        let hash = item["sha256"].as_str().unwrap();
        assert_eq!(hash.len(), 64);
        assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(hash, item["wasm_hash"]);
        assert!(hashes.insert(hash));
        assert!(item["asset_url"]
            .as_str()
            .unwrap()
            .starts_with("https://github.com/"));
        assert!(item["claim_boundary"]
            .as_str()
            .unwrap()
            .contains("not automatically"));
        // Hash must be lowercase hex, size positive.
        assert!(hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert!(item["size_bytes"].as_u64().is_some_and(|n| n > 0));
        // Env-meta: a real Soroban protocol, and this corpus claims no
        // public P29/P30 entry.
        let protocol = item["env_meta"]["protocol"].as_u64().unwrap();
        assert!(
            (20..=28).contains(&protocol),
            "{} protocol {protocol}",
            item["id"]
        );
        assert!(item["env_meta"]["pre_release"].as_u64().is_some());
        // URLs and provenance must be concrete and consistent.
        for field in ["repository", "release_url", "asset_url"] {
            assert!(
                item[field]
                    .as_str()
                    .unwrap()
                    .starts_with("https://github.com/"),
                "{} {field}",
                item["id"]
            );
        }
        assert!(item["release_url"]
            .as_str()
            .unwrap()
            .starts_with(item["repository"].as_str().unwrap()));
        assert!(item["asset_url"]
            .as_str()
            .unwrap()
            .contains(item["release"].as_str().unwrap()));
        assert!(!item["provenance"].as_str().unwrap().trim().is_empty());
        assert!(matches!(
            item["provenance_confidence"].as_str().unwrap(),
            "high" | "medium" | "low"
        ));
        assert!(!item["license"].as_str().unwrap().trim().is_empty());
        assert!(item["claim_boundary"]
            .as_str()
            .unwrap()
            .contains("deployed"));
        // Toolchain and expected counts recorded, not guessed at runtime.
        assert!(item["toolchain"]["rustc"].as_str().is_some());
        assert!(item["toolchain"]["soroban_sdk"].as_str().is_some());
        for field in ["functions", "types", "events", "imports"] {
            assert!(
                item["expected"][field].as_u64().is_some(),
                "{} {field}",
                item["id"]
            );
        }
        assert!(item["expected"]["functions"].as_u64().unwrap() > 0);
        assert!(item["expected"]["unmatched_exports"].is_array());
        assert!(item["optional"].is_boolean());
    }
    assert!(!ids.iter().any(|id| id.contains("upshift")));
    let pairs = manifest["diff_pairs"].as_array().unwrap();
    assert_eq!(pairs.len(), 1);
    for pair in pairs {
        for side in ["old", "new"] {
            assert!(
                ids.contains(pair[side].as_str().unwrap()),
                "diff pair {side} must reference a manifest artifact"
            );
        }
        assert_ne!(pair["old"], pair["new"]);
    }
}

fn section(id: u8, payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() < 128);
    let mut out = vec![id, payload.len() as u8];
    out.extend_from_slice(payload);
    out
}

fn module(functions: u8, exported_index: u8) -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    wasm.extend(section(1, &[1, 0x60, 0, 0])); // one () -> () type
    let mut function_section = vec![functions];
    function_section.resize(1 + functions as usize, 0);
    wasm.extend(section(3, &function_section));
    wasm.extend(section(7, &[1, 3, b'f', b'o', b'o', 0, exported_index]));
    let mut code = vec![functions];
    for _ in 0..functions {
        code.extend([2, 0, 0x0b]);
    }
    wasm.extend(section(10, &code));
    wasm
}

#[test]
fn export_index_shift_alone_is_not_added_and_removed() {
    let mut old = tempfile::NamedTempFile::new().unwrap();
    let mut new = tempfile::NamedTempFile::new().unwrap();
    old.write_all(&module(1, 0)).unwrap();
    new.write_all(&module(2, 1)).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sorob-inspect"))
        .args(["diff"])
        .arg(old.path())
        .arg(new.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["structural"]["exports_added"], serde_json::json!([]));
    assert_eq!(
        value["structural"]["exports_removed"],
        serde_json::json!([])
    );
    assert_eq!(
        value["structural"]["structural_exports"]["compatibility"],
        "identical"
    );
}
