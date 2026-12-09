//! Managed Topology v1 contract exercised through the public CLI.
use serde_json::Value;
use std::{fs, path::Path, process::Command};

const REQUIRED: &[&str] = &[
    "LICENSE",
    "NOTICE",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "SECURITY.md",
    ".github/pull_request_template.md",
    ".github/ISSUE_TEMPLATE/config.yml",
];

fn write(root: &Path, name: &str, value: &str) {
    let path = root.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, value).unwrap();
}

#[test]
fn topology_managed_positive_and_negative_contract_through_cli() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/topology-policy.json")).unwrap();
    for case in cases {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        for name in REQUIRED {
            write(root, name, "fixture\n");
        }
        write(
            root,
            "Cargo.toml",
            "[package]\nname=\"fixture\"\nlicense=\"Apache-2.0\"\n",
        );
        let policy = match case.get("policy") {
            Some(Value::String(text)) => text.clone(),
            Some(value) => value.to_string(),
            None => "{}".into(),
        };
        write(root, ".github/oss-policy.json", &policy);
        for (name, text) in case["files"].as_object().unwrap() {
            write(root, name, text.as_str().unwrap());
        }
        for args in [&["init", "--template=", "-q"][..], &["add", "--all"][..]] {
            assert!(
                Command::new("git")
                    .arg("-C")
                    .arg(root)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        if let Some(names) = case.get("remove") {
            for name in names.as_array().unwrap() {
                let path = root.join(name.as_str().unwrap());
                if path.exists() {
                    fs::remove_file(path).unwrap();
                }
            }
        }
        let output = Command::new(env!("CARGO_BIN_EXE_zixcel-repository-security"))
            .args(["check-oss-policy", "--topology-v1", "--root"])
            .arg(root)
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            case["accept"].as_bool().unwrap(),
            "case {}: {}",
            case["name"],
            String::from_utf8_lossy(&output.stderr)
        );
        if output.status.success() {
            assert_eq!(
                output.stdout,
                b"Repository community, license, and artifact policy checks passed.\n"
            );
        } else {
            assert_eq!(output.status.code(), Some(1));
            if let Some(contract) = case.get("diagnostic_contract") {
                assert!(output.stdout.is_empty());
                assert_eq!(
                    String::from_utf8(output.stderr).unwrap(),
                    contract["rust_stderr"].as_str().unwrap()
                );
            }
        }
    }
}
