//! Contract metadata (`contractmetav0`) integration tests (issue #1).
//!
//! The section carries the SDK toolchain version strings of the artifact
//! builder (`rsver`, `rssdkver`, ...). `validate` surfaces them as a `meta`
//! field in text and `--json` output; a module without the section reports
//! `not_applicable` with a reason, and a malformed section reports
//! `undecodable` with an error — neither is fatal.

use sorob_inspect::soroban::inspect_soroban;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test_soroban.wasm")
}

/// Minimal generic WASM module: magic + version + 1 type `() -> ()` +
/// 1 function + 1 empty body. No Soroban custom sections.
fn minimal_generic_wasm() -> Vec<u8> {
    vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type section: 1 type () -> ()
        0x03, 0x02, 0x01, 0x00, // function section: 1 function referencing type index 0
        0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // code section: 1 body (locals=0, end)
    ]
}

/// Build a module whose only custom section is `contractmetav0` with the
/// given raw payload. Uses proper LEB128 section-length encoding.
fn wasm_with_meta_payload(payload: &[u8]) -> Vec<u8> {
    let name = b"contractmetav0";
    let mut buf = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    buf.push(0x00); // custom-section id
    let section_len = 1 + name.len() + payload.len();
    let mut n = section_len as u64;
    loop {
        let mut byte = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if n == 0 {
            break;
        }
    }
    buf.push(name.len() as u8);
    buf.extend_from_slice(name);
    buf.extend_from_slice(payload);
    buf
}

fn write_input(bytes: &[u8]) -> tempfile::NamedTempFile {
    let mut f = tempfile::Builder::new()
        .suffix(".wasm")
        .tempfile()
        .expect("temp file");
    f.write_all(bytes).expect("write fixture");
    f.flush().expect("flush fixture");
    f
}

fn run_validate_json(path: &std::path::Path) -> serde_json::Value {
    let bin = env!("CARGO_BIN_EXE_sorob-inspect");
    let out = std::process::Command::new(bin)
        .arg("validate")
        .arg(path)
        .arg("--json")
        .output()
        .expect("run CLI");
    assert!(out.status.success(), "validate exited non-zero");
    serde_json::from_slice(&out.stdout).expect("json parses")
}

#[test]
fn validate_reports_contract_metadata_on_real_fixture() {
    // Ground truth: test_soroban.wasm was built with stellar-cli 28.1.0 /
    // soroban-sdk 28.0.0; its first contractmetav0 section decodes to
    // rsver 1.99.0, rssdkver 28.0.0#..., rssdk_spec_shaking 2, then
    // cliver from the CLI-appended second section.
    let wasm = fs::read(fixture_path()).expect("fixture exists");
    let report = inspect_soroban(&wasm, false).expect("fixture parses");
    assert!(report.has_contract_meta, "fixture has contractmetav0");
    assert_eq!(report.meta.status, "decoded");
    assert_eq!(report.meta.entries.len(), 4);
    assert_eq!(report.meta.entries[0].key, "rsver");
    assert_eq!(report.meta.entries[0].val, "1.99.0");
    assert_eq!(report.meta.entries[1].key, "rssdkver");
    assert!(report.meta.entries[1].val.starts_with("28.0.0#"));

    // CLI JSON exposes the same decoded entries under `meta`.
    let value = run_validate_json(&fixture_path());
    assert_eq!(value["meta"]["status"], "decoded");
    assert_eq!(value["meta"]["entries"][0]["key"], "rsver");
    assert_eq!(value["meta"]["entries"][0]["val"], "1.99.0");
    assert_eq!(value["meta"]["entries"][1]["key"], "rssdkver");
    assert_eq!(value["has_contract_meta"], true);
    // The decoded metadata is also surfaced in the human-readable summary.
    assert!(value["summary"]
        .as_str()
        .unwrap()
        .contains("Contract metadata: rsver=1.99.0"));

    // Text output lists the SDK version strings.
    let bin = env!("CARGO_BIN_EXE_sorob-inspect");
    let out = std::process::Command::new(bin)
        .arg("validate")
        .arg(fixture_path())
        .output()
        .expect("run CLI");
    assert!(out.status.success(), "validate exited non-zero");
    let text = String::from_utf8(out.stdout).expect("utf8 output");
    assert!(text.contains("soroban contract meta section: true"));
    assert!(text.contains("rsver = 1.99.0"));
    assert!(text.contains("rssdkver = 28.0.0#48d506712f964094d14176e2f0b02afcd1054567"));
}

#[test]
fn validate_reports_not_applicable_without_meta() {
    // No contractmetav0 section: not_applicable with a reason, not an error.
    let wasm = minimal_generic_wasm();
    let report = inspect_soroban(&wasm, false).expect("parses");
    assert!(!report.has_contract_meta);
    assert_eq!(report.meta.status, "not_applicable");
    assert!(report.meta.reason.is_some());

    let input = write_input(&wasm);
    let value = run_validate_json(input.path());
    assert_eq!(value["meta"]["status"], "not_applicable");
    assert!(value["meta"]["reason"].is_string());
    assert_eq!(value["has_contract_meta"], false);

    let bin = env!("CARGO_BIN_EXE_sorob-inspect");
    let out = std::process::Command::new(bin)
        .arg("validate")
        .arg(input.path())
        .output()
        .expect("run CLI");
    assert!(out.status.success(), "validate exited non-zero");
    let text = String::from_utf8(out.stdout).expect("utf8 output");
    assert!(text.contains("contract metadata: not_applicable"));
}

#[test]
fn validate_reports_undecodable_meta_not_fatal() {
    // A present-but-garbage metadata section must not abort the report.
    let wasm = wasm_with_meta_payload(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    let report = inspect_soroban(&wasm, false).expect("parses");
    assert!(report.has_contract_meta);
    assert_eq!(report.meta.status, "undecodable");
    assert!(report.meta.error.is_some());

    let input = write_input(&wasm);
    let value = run_validate_json(input.path());
    assert_eq!(value["meta"]["status"], "undecodable");
    assert!(value["meta"]["error"].is_string());
}
