//! CLI-level tests for issue #2: friendly diagnostics for non-WASM and
//! truncated input files, across all three commands (`inspect`, `validate`,
//! `diff`) and both output modes (text and `--json`).
//!
//! Input classes:
//! - text file / wrong magic / empty / short file → "not a WebAssembly module"
//! - correct magic but truncated (missing version bytes, magic only, or a
//!   section header promising more bytes than exist)
//!   → "truncated or malformed module" with the parser error kept verbatim.

use std::fs;
use std::path::Path;

const BIN: &str = env!("CARGO_BIN_EXE_sorob-inspect");

fn run_cli(args: &[&str]) -> (i32, String, String) {
    use std::process::Command;
    let out = Command::new(BIN)
        .args(args)
        .output()
        .expect("CLI should start");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn write_input(bytes: &[u8]) -> tempfile::NamedTempFile {
    let f = tempfile::Builder::new()
        .suffix(".wasm")
        .tempfile()
        .expect("temp file");
    fs::write(f.path(), bytes).expect("write input");
    f
}

fn fixture(name: &str) -> String {
    Path::new("tests/fixtures")
        .join(name)
        .to_string_lossy()
        .to_string()
}

/// Run one bad-input case and assert the diagnostic. `expected` is the
/// distinguishing phrase for this input class.
fn assert_bad_input(args: &[&str], expected: &str, json: bool) {
    let (rc, stdout, stderr) = run_cli(args);
    assert_eq!(rc, 1, "bad input must exit 1: {args:?}");
    assert!(!stderr.contains("panicked"), "must never panic: {stderr}");
    if json {
        let v: serde_json::Value =
            serde_json::from_str(&stdout).expect("stdout must be valid JSON in --json mode");
        let msg = v
            .get("error")
            .and_then(|e| e.as_str())
            .expect("JSON error object must carry an \"error\" string");
        assert!(
            msg.contains(expected),
            "JSON error must say {expected}: {msg}"
        );
        assert!(
            stderr.contains(expected),
            "stderr must carry the same message: {stderr}"
        );
    } else {
        assert!(
            stdout.is_empty(),
            "text mode must not print a report for bad input: {stdout}"
        );
        assert!(
            stderr.contains(expected),
            "stderr must say {expected}: {stderr}"
        );
    }
}

/// All command/mode combinations for one bad input: inspect, validate, and
/// diff in both argument orders, each in text and `--json` mode.
fn assert_bad_input_everywhere(bad_path: &str, expected: &str) {
    let good = fixture("udt_contract_c.wasm");
    for (args, json) in [
        (vec!["inspect", bad_path], false),
        (vec!["inspect", bad_path, "--json"], true),
        (vec!["validate", bad_path], false),
        (vec!["validate", bad_path, "--json"], true),
        (vec!["diff", bad_path, good.as_str()], false),
        (vec!["diff", bad_path, good.as_str(), "--json"], true),
        (vec!["diff", good.as_str(), bad_path], false),
        (vec!["diff", good.as_str(), bad_path, "--json"], true),
    ] {
        assert_bad_input(&args, expected, json);
    }
}

#[test]
fn text_file_is_not_a_wasm_module() {
    let f = write_input(b"hello\n");
    assert_bad_input_everywhere(&f.path().to_string_lossy(), "not a WebAssembly module");
}

#[test]
fn wrong_magic_is_not_a_wasm_module() {
    let f = write_input(&[0xff, 0xff, 0xff, 0xff]);
    assert_bad_input_everywhere(&f.path().to_string_lossy(), "not a WebAssembly module");
}

#[test]
fn empty_file_is_not_a_wasm_module() {
    let f = write_input(&[]);
    assert_bad_input_everywhere(&f.path().to_string_lossy(), "not a WebAssembly module");
}

#[test]
fn short_file_is_not_a_wasm_module() {
    // Fewer than 4 bytes: cannot even hold the magic.
    let f = write_input(b"\0as");
    assert_bad_input_everywhere(&f.path().to_string_lossy(), "not a WebAssembly module");
}

#[test]
fn truncated_version_is_truncated_or_malformed() {
    // Correct magic, 7 of the 8 header bytes: version is cut short.
    let f = write_input(&[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00]);
    assert_bad_input_everywhere(&f.path().to_string_lossy(), "truncated or malformed module");
}

#[test]
fn magic_only_is_truncated_or_malformed() {
    // Correct magic, no version at all.
    let f = write_input(&[0x00, 0x61, 0x73, 0x6d]);
    assert_bad_input_everywhere(&f.path().to_string_lossy(), "truncated or malformed module");
}

#[test]
fn truncated_section_is_truncated_or_malformed() {
    // Magic + version + a type-section header that promises 7 payload bytes
    // but only 2 follow.
    let f = write_input(&[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x07, 0x01, 0x60,
    ]);
    assert_bad_input_everywhere(&f.path().to_string_lossy(), "truncated or malformed module");
}

#[test]
fn json_error_keeps_parser_message_for_truncated_input() {
    // The truncated case must keep the underlying parser error verbatim
    // after the "truncated or malformed module" context.
    let f = write_input(&[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00]);
    let (rc, stdout, _) = run_cli(&["inspect", &f.path().to_string_lossy(), "--json"]);
    assert_eq!(rc, 1);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    let msg = v["error"].as_str().expect("error string");
    assert!(msg.contains("truncated or malformed module"), "{msg}");
    assert!(
        msg.contains("end-of-file") || msg.contains("unexpected"),
        "parser error must be kept verbatim: {msg}"
    );
}

#[test]
fn missing_file_error_is_structured_in_json_mode() {
    // A missing file is also an input-stage failure: --json must still get a
    // structured error object, not an empty stdout.
    let (rc, stdout, stderr) =
        run_cli(&["inspect", "tests/fixtures/does-not-exist.wasm", "--json"]);
    assert_eq!(rc, 1);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    let msg = v["error"].as_str().expect("error string");
    assert!(msg.contains("cannot read"), "{msg}");
    assert!(stderr.contains("cannot read"), "{stderr}");
}

#[test]
fn valid_fixture_still_works_in_both_modes() {
    // Positive control: the magic check must not reject real modules.
    let good = fixture("udt_contract_c.wasm");
    let (rc, stdout, _) = run_cli(&["inspect", &good]);
    assert_eq!(rc, 0);
    assert!(stdout.contains("file:"), "{stdout}");
    let (rc, stdout, _) = run_cli(&["inspect", &good, "--json"]);
    assert_eq!(rc, 0);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert!(v.get("size_bytes").is_some(), "report must parse: {stdout}");
}
