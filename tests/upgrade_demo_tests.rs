use std::process::Command;

#[test]
fn local_upgrade_demo_is_deterministic_with_expected_exit_codes() {
    let root = env!("CARGO_MANIFEST_DIR");
    let run = || {
        Command::new("python3")
            .arg(format!("{root}/scripts/run_upgrade_demo.py"))
            .args([
                "--sorob-inspect",
                env!("CARGO_BIN_EXE_sorob-inspect"),
                "--local-only",
            ])
            .output()
            .expect(
                "python3 >= 3.8 is required to run scripts/run_upgrade_demo.py; \
                 install Python 3 or see examples/upgrade-compatibility/README.md",
            )
    };
    let first = run();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let second = run();
    assert!(second.status.success());
    assert_eq!(first.stdout, second.stdout);

    let output = String::from_utf8(first.stdout).unwrap();
    for expected in [
        "[identical]",
        "verdict: identical; structural_exports=identical; exit_code=0",
        "[additive]",
        "verdict: non_breaking; structural_exports=non-breaking; exit_code=0",
        "\"functions_added\":[\"describe\"]",
        "\"types_added\":[\"Extra\"]",
        "\"events_added\":[\"Described\"]",
        "[breaking]",
        "param type changed: amount I128 -> amount U64",
        "[unknown]",
        "verdict: unknown; structural_exports=identical; exit_code=1",
        "\"custom_sections_removed\":[\"contractspecv0\"]",
        "not deployed",
        "host acceptance are not proven",
    ] {
        assert!(output.contains(expected), "missing {expected}\n{output}");
    }
    assert_eq!(output.matches("exit_code=1").count(), 2);
}
