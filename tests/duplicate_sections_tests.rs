//! CLI-level tests for issue #4: duplicate `contractspecv0` /
//! `contractenvmetav0` sections are reported as a diagnostic, in both text
//! and `--json` output, while the first section still wins.
//!
//! Fixtures (see `tests/fixtures/README.md`):
//! - `duplicate_spec.wasm`: test_soroban.wasm + a second `contractspecv0`
//!   carrying udt_contract_a's spec. The report must show `hello` (1
//!   function), not the UdtContract functions.
//! - `duplicate_env_meta.wasm`: test_soroban.wasm + a second
//!   `contractenvmetav0` declaring protocol 29. The report must show
//!   protocol 28 (the first section).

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

fn fixture(name: &str) -> String {
    Path::new("tests/fixtures")
        .join(name)
        .to_string_lossy()
        .to_string()
}

#[test]
fn duplicate_spec_text_reports_diagnostic_and_first_wins() {
    let path = fixture("duplicate_spec.wasm");
    let (rc, stdout, stderr) = run_cli(&["validate", &path]);
    assert_eq!(rc, 0, "validate must succeed: {stderr}");
    assert!(
        stdout.contains("duplicate contract section:"),
        "text output must carry the diagnostic: {stdout}"
    );
    assert!(
        stdout.contains("Found 2 `contractspecv0` custom sections"),
        "diagnostic must state the count: {stdout}"
    );
    assert!(
        stdout.contains("the first section is used"),
        "diagnostic must confirm first-wins: {stdout}"
    );
    assert!(
        stdout.contains("spec functions: 1"),
        "first spec (hello) must win over the second: {stdout}"
    );
}

#[test]
fn duplicate_spec_json_carries_additive_field_and_first_wins() {
    let path = fixture("duplicate_spec.wasm");
    let (rc, stdout, stderr) = run_cli(&["validate", &path, "--json"]);
    assert_eq!(rc, 0, "validate --json must succeed: {stderr}");
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("stdout must be valid JSON");
    let dups = v
        .get("duplicate_sections")
        .and_then(|d| d.as_array())
        .expect("JSON must carry duplicate_sections");
    assert_eq!(dups.len(), 1);
    assert_eq!(dups[0]["code"], "duplicate_contract_section");
    assert_eq!(dups[0]["section"], "contractspecv0");
    assert_eq!(dups[0]["occurrences"], 2);
    let first_fn = v["spec"]["functions"][0]["name"]
        .as_str()
        .expect("spec function name");
    assert_eq!(first_fn, "hello", "first spec must win in JSON too");
}

#[test]
fn duplicate_env_meta_text_reports_diagnostic_and_first_wins() {
    let path = fixture("duplicate_env_meta.wasm");
    let (rc, stdout, stderr) = run_cli(&["validate", &path]);
    assert_eq!(rc, 0, "validate must succeed: {stderr}");
    assert!(
        stdout.contains("Found 2 `contractenvmetav0` custom sections"),
        "diagnostic must state the count: {stdout}"
    );
    assert!(
        stdout.contains("env interface version: protocol 28"),
        "first env-meta section (protocol 28) must win: {stdout}"
    );
    assert!(
        !stdout.contains("protocol 29"),
        "second section's protocol must not appear: {stdout}"
    );
}

#[test]
fn duplicate_env_meta_json_carries_additive_field_and_first_wins() {
    let path = fixture("duplicate_env_meta.wasm");
    let (rc, stdout, stderr) = run_cli(&["validate", &path, "--json"]);
    assert_eq!(rc, 0, "validate --json must succeed: {stderr}");
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("stdout must be valid JSON");
    let dups = v
        .get("duplicate_sections")
        .and_then(|d| d.as_array())
        .expect("JSON must carry duplicate_sections");
    assert_eq!(dups.len(), 1);
    assert_eq!(dups[0]["section"], "contractenvmetav0");
    assert_eq!(dups[0]["occurrences"], 2);
    assert_eq!(v["env_meta"]["protocol"], 28, "first section must win");
}

#[test]
fn normal_module_carries_no_duplicate_noise() {
    // One section of each name: no diagnostic in either mode, and the JSON
    // field is omitted entirely (additive-only contract).
    let path = fixture("test_soroban.wasm");
    let (rc, stdout, stderr) = run_cli(&["validate", &path]);
    assert_eq!(rc, 0, "validate must succeed: {stderr}");
    assert!(
        !stdout.contains("duplicate"),
        "normal module must not mention duplicates: {stdout}"
    );
    let (rc, stdout, stderr) = run_cli(&["validate", &path, "--json"]);
    assert_eq!(rc, 0, "validate --json must succeed: {stderr}");
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("stdout must be valid JSON");
    assert!(
        v.get("duplicate_sections").is_none(),
        "JSON must omit the field for normal modules"
    );
}
