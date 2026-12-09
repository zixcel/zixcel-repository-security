//! Owner-local repository community checks.
pub use crate::engine_install::{PIN, provision};
use crate::{MAX_FILE, Result, io, require, scanner};
use serde_json::json;
use std::path::Path;
pub fn oss(root: &Path) -> Result<()> {
    check_oss(root, false)
}

/// Topology v1 compatibility: exactly the managed Python policy scope.
pub fn oss_topology(root: &Path) -> Result<()> {
    check_oss(root, true)
}

fn check_oss(root: &Path, topology: bool) -> Result<()> {
    let root = if topology {
        std::fs::canonicalize(root)?
    } else {
        io::physical_root(root)?
    };
    let required = [
        "LICENSE",
        "NOTICE",
        "CONTRIBUTING.md",
        "CODE_OF_CONDUCT.md",
        "SECURITY.md",
        ".github/pull_request_template.md",
        ".github/ISSUE_TEMPLATE/config.yml",
    ];
    if topology {
        let missing = required
            .iter()
            .filter(|name| !root.join(name).is_file())
            .copied()
            .collect::<Vec<_>>();
        if !missing.is_empty() {
            return Err(format!("Missing policy files: {}", missing.join(", ")).into());
        }
    } else {
        for name in required {
            io::read_source(&root, name)?;
        }
    }
    let configuration = if topology {
        let bytes = std::fs::read(root.join(".github/oss-policy.json"))?;
        serde_json::from_slice::<serde_json::Value>(&bytes)
            .map_err(|_| "Invalid OSS policy JSON")?
    } else {
        io::load(&root.join(".github/oss-policy.json"))?
    };
    if topology && !configuration.is_object() {
        return Err("OSS policy must be an object with string keys".into());
    }
    if topology
        && let Some(value) = configuration.get("allowed_vendor_archives")
        && !value
            .as_array()
            .is_some_and(|items| items.iter().all(|item| item.is_string()))
    {
        return Err("allowed_vendor_archives must be an array of strings".into());
    }
    let allowed = configuration["allowed_vendor_archives"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    // ls-files includes deleted tracked entries; generated artifacts must never be tracked.
    let tracked = if topology {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(["ls-files", "-z"])
            .output()?;
        if !output.status.success() {
            return Err("git ls-files failed".into());
        }
        String::from_utf8(output.stdout)?
            .split('\0')
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>()
    } else {
        crate::git_inventory::tracked(&root)?.into_iter().collect()
    };
    for name in tracked {
        let parts = name.split('/').collect::<Vec<_>>();
        let first = parts[0];
        let forbidden = [
            "registration",
            "state",
            ".local",
            ".state",
            ".data",
            "secrets",
            "credentials",
            "target",
            "node_modules",
            "dist",
            "build",
            "coverage",
            ".cache",
            ".pytest_cache",
            ".ruff_cache",
            ".mypy_cache",
            ".tox",
            ".nox",
            "htmlcov",
        ]
        .contains(&first)
            || parts
                .iter()
                .any(|p| ["node_modules", "__pycache__"].contains(p))
            || ([".pyc", ".tsbuildinfo", ".tgz"]
                .iter()
                .any(|s| name.ends_with(s))
                && !allowed.contains(&json!(name)))
            || (parts.len() == 1
                && [".tar.gz", ".zip", ".whl", ".crate", ".profraw", ".profdata"]
                    .iter()
                    .any(|s| name.ends_with(s)))
            || (first.starts_with(".env")
                && ![".env.example", ".env.sample", ".env.template"].contains(&first));
        if topology && forbidden {
            return Err(
                format!("Excluded local data or generated artifact is tracked: {name}").into(),
            );
        }
        require(!forbidden)?;
    }
    if topology {
        for name in ["package.json", "Cargo.toml", "pyproject.toml"] {
            let path = root.join(name);
            if !path.is_file() {
                continue;
            }
            let text = std::fs::read_to_string(path)?;
            let document: serde_json::Value = if name == "package.json" {
                serde_json::from_str(&text).map_err(|_| "Invalid package.json")?
            } else {
                let value: toml10::Value =
                    toml10::from_str(&text).map_err(|_| "Invalid manifest TOML")?;
                serde_json::to_value(value)?
            };
            let package = if name == "package.json" {
                &document
            } else {
                document
                    .get("package")
                    .or_else(|| document.get("project"))
                    .unwrap_or(&serde_json::Value::Null)
            };
            if name != "package.json"
                && package.is_null()
                && document.get("package").is_none()
                && document.get("project").is_none()
            {
                continue;
            }
            if !package.is_object() {
                return Err(format!("{name} must be an object with string keys").into());
            }
            if name != "package.json" && package.get("name").is_none() {
                continue;
            }
            let value = &package["license"];
            let license = if name != "package.json" && value.is_object() {
                &value["text"]
            } else {
                value
            };
            if license != "Apache-2.0" {
                return Err("Manifest license disagrees with OSS policy".into());
            }
        }
    } else {
        let cargo: toml::Value = toml::from_str(std::str::from_utf8(&io::read(
            &root.join("Cargo.toml"),
            MAX_FILE,
        )?)?)?;
        require(cargo["package"]["license"].as_str() == Some("Apache-2.0"))?;
        if root.join("package.json").exists() {
            require(io::load(&root.join("package.json"))?["license"] == "Apache-2.0")?;
        }
    }
    // Check that current source inventory can be observed independently of CI.
    if !topology {
        scanner::git_files(&root)?;
    }
    Ok(())
}
