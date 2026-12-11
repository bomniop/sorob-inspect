//! Protocol 30 compatibility evidence.
//!
//! `protocol30.wasm` is a real soroban-sdk 30.0.0 artifact built with
//! stellar-cli 30.0.1; see `tests/fixtures/README.md`. The raw XDR boundary
//! cases in this file are deliberately synthetic: they test the pinned
//! stellar-xdr decoder limits and are not claimed to be SDK-built artifacts.

use sorob_inspect::soroban::{
    assess_env_meta, decode_env_meta_raw, decode_spec_raw, inspect_soroban, EnvMetaAssessmentInputs,
};
use std::fs;
use std::path::PathBuf;

const LONG_TYPE: &str = "P30LongTypeAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const LONG_EVENT: &str = "P30LongEventAAAAAAAAAAAAAAAAAAAAA";

fn fixture(name: &str) -> Vec<u8> {
    fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap_or_else(|e| panic!("read {name}: {e}"))
}

fn u32_xdr(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn string_xdr(out: &mut Vec<u8>, value: &str) {
    u32_xdr(out, value.len() as u32);
    out.extend_from_slice(value.as_bytes());
    out.resize(out.len() + (4 - value.len() % 4) % 4, 0);
}

/// Synthetic `SCSpecEntry::UDTStructV0` with empty doc/lib/fields.
fn struct_entry(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    u32_xdr(&mut out, 1);
    string_xdr(&mut out, "");
    string_xdr(&mut out, "");
    string_xdr(&mut out, name);
    u32_xdr(&mut out, 0);
    out
}

/// Synthetic `SCSpecEntry::EventV0` with no topics/params and map data.
fn event_entry(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    u32_xdr(&mut out, 5);
    string_xdr(&mut out, "");
    string_xdr(&mut out, "");
    string_xdr(&mut out, name);
    u32_xdr(&mut out, 0);
    u32_xdr(&mut out, 0);
    u32_xdr(&mut out, 2);
    out
}

#[test]
fn real_protocol30_sdk_cli_artifact_decodes() {
    let report = inspect_soroban(&fixture("protocol30.wasm"), true).expect("P30 fixture parses");

    let env = report.env_meta.expect("env-meta");
    assert_eq!(env.status, "decoded");
    assert_eq!(env.protocol, Some(30));
    assert_eq!(env.pre_release, Some(0));
    assert_eq!(
        assess_env_meta(
            &env,
            &EnvMetaAssessmentInputs {
                curr_ledger_protocol: 30,
                host_protocol: 30,
                host_pre_release: 0,
            }
        )
        .verdict,
        "accepted"
    );
    assert_eq!(
        assess_env_meta(
            &env,
            &EnvMetaAssessmentInputs {
                curr_ledger_protocol: 29,
                host_protocol: 29,
                host_pre_release: 0,
            }
        )
        .verdict,
        "rejected"
    );

    // Metadata is still first-wins: only the SDK section is reported; the
    // CLI section (cliver) is observed in the artifact but not merged.
    assert_eq!(report.meta.status, "decoded");
    assert_eq!(report.meta.entries.len(), 2);
    assert_eq!(report.meta.entries[0].key, "rsver");
    assert_eq!(report.meta.entries[0].val, "1.100.0");
    assert_eq!(report.meta.entries[1].key, "rssdkver");
    assert!(report.meta.entries[1].val.starts_with("30.0.0#"));
    assert!(!report
        .meta
        .entries
        .iter()
        .any(|e| e.key == "rssdk_spec_shaking"));
    assert!(!report.meta.entries.iter().any(|e| e.key == "cliver"));

    let spec = report.spec.expect("spec");
    let type_names: Vec<_> = spec.types.iter().map(|t| t.name.as_str()).collect();
    assert!(type_names.contains(&"State"));
    assert!(type_names.contains(&"State2"));
    assert!(type_names.contains(&LONG_TYPE));
    assert_eq!(LONG_TYPE.len(), 61);
    assert!(spec
        .types
        .iter()
        .any(|t| t.name == "Status" && t.kind == "union"));
    let error = spec
        .types
        .iter()
        .find(|t| t.name == "P30Error")
        .expect("error enum");
    assert_eq!(error.kind, "error_enum");
    assert_eq!(error.cases[0].value, Some(1));

    assert_eq!(spec.events.len(), 1);
    assert_eq!(spec.events[0].name, LONG_EVENT);
    assert_eq!(LONG_EVENT.len(), 33);
    assert_eq!(spec.events[0].prefix_topics, ["p30_event"]);

    let inspect = spec
        .functions
        .iter()
        .find(|f| f.name == "inspect")
        .expect("inspect function");
    assert_eq!(
        inspect
            .inputs
            .iter()
            .map(|i| i.type_.as_str())
            .collect::<Vec<_>>(),
        ["State", "State2", LONG_TYPE, "MuxedAddress"]
    );
    assert_eq!(inspect.outputs, ["Result<Config, P30Error>"]);

    // Real SDK ML-DSA calls produce these imports. This proves structural
    // import reporting only, not host signature/protocol validation.
    for name in ["A", "B", "C"] {
        let import = report
            .wasm
            .imports
            .iter()
            .find(|i| i.module == "c" && i.name == name)
            .unwrap_or_else(|| panic!("missing c.{name}"));
        assert_eq!(import.kind, "function");
        assert_eq!(
            import.type_sig.as_deref(),
            Some("(i64, i64, i64, i64) -> (i64)")
        );
    }

    let consistency = report.consistency.expect("consistency");
    assert!(consistency.findings.is_empty());
    assert!(consistency
        .not_checked
        .contains(&"export_signature_abi".to_string()));
}

#[test]
fn synthetic_xdr_protocol30_name_boundaries() {
    for len in [60, 61, 1024] {
        let name = "T".repeat(len);
        let spec = decode_spec_raw(&struct_entry(&name)).expect("type name within P30 limit");
        assert_eq!(spec.types[0].name, name);
    }
    assert!(decode_spec_raw(&struct_entry(&"T".repeat(1025))).is_err());

    for len in [32, 33, 1024] {
        let name = "E".repeat(len);
        let spec = decode_spec_raw(&event_entry(&name)).expect("event name within P30 limit");
        assert_eq!(spec.events[0].name, name);
    }
    assert!(decode_spec_raw(&event_entry(&"E".repeat(1025))).is_err());
}

#[test]
fn malformed_and_unsupported_protocol30_inputs_are_not_passes() {
    let valid = struct_entry("State");
    assert!(decode_spec_raw(&valid[..valid.len() - 1]).is_err());

    let mut unknown = Vec::new();
    u32_xdr(&mut unknown, 99);
    assert!(decode_spec_raw(&unknown).is_err());

    assert_eq!(decode_env_meta_raw(&[0xff; 6]).status, "undecodable");

    let mut future = Vec::new();
    u32_xdr(&mut future, 0);
    u32_xdr(&mut future, 31);
    u32_xdr(&mut future, 0);
    let future = decode_env_meta_raw(&future);
    assert_eq!(
        assess_env_meta(
            &future,
            &EnvMetaAssessmentInputs {
                curr_ledger_protocol: 30,
                host_protocol: 30,
                host_pre_release: 0,
            }
        )
        .verdict,
        "rejected"
    );
}

#[test]
fn all_real_protocol28_fixtures_still_decode() {
    for name in [
        "test_soroban.wasm",
        "soroban_diff_b.wasm",
        "udt_contract_a.wasm",
        "udt_contract_b.wasm",
        "udt_contract_c.wasm",
        "udt_contract_d.wasm",
        "udt_contract_e.wasm",
        "udt_contract_f.wasm",
        "event_formats.wasm",
        "duplicate_spec.wasm",
        "duplicate_env_meta.wasm",
    ] {
        let report = inspect_soroban(&fixture(name), true)
            .unwrap_or_else(|e| panic!("{name} regressed: {e}"));
        assert!(report.spec.is_some(), "{name} spec");
        assert_eq!(
            report.env_meta.expect("env-meta").protocol,
            Some(28),
            "{name} first env-meta section"
        );
    }
}
