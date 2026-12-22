use std::path::PathBuf;
use std::process::Command as Shell;

pub(crate) fn workspace_root() -> anyhow::Result<PathBuf> {
    workspace_root_from_metadata(&cargo_metadata()?)
}

fn cargo_metadata() -> anyhow::Result<serde_json::Value> {
    let output = Shell::new("cargo")
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .output()?;
    if !output.status.success() {
        anyhow::bail!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn workspace_root_from_metadata(meta: &serde_json::Value) -> anyhow::Result<PathBuf> {
    let root = meta["workspace_root"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("workspace_root not found in metadata"))?;
    Ok(PathBuf::from(root))
}

pub(crate) fn cmd_structure() -> anyhow::Result<()> {
    let packages = packages_in_workspace()?;
    let mut all_pass = true;

    for (name, manifest_path) in &packages {
        let crate_dir = manifest_path.parent().ok_or_else(|| {
            anyhow::anyhow!("manifest path has no parent: {}", manifest_path.display())
        })?;

        // Check 1: directory exists
        if !crate_dir.exists() {
            println!("FAIL: {name} — directory not found at {:?}", crate_dir);
            all_pass = false;
            continue;
        }
        println!("PASS: {name} — directory exists");

        // Check 2: Cargo.toml exists
        if !manifest_path.exists() {
            println!("FAIL: {name} — Cargo.toml not found");
            all_pass = false;
            continue;
        }
        println!("PASS: {name} — Cargo.toml exists");

        // Check 3: src/ with lib.rs or main.rs
        let src_dir = crate_dir.join("src");
        if !src_dir.exists() {
            println!("FAIL: {name} — src/ directory not found");
            all_pass = false;
            continue;
        }
        let has_lib = src_dir.join("lib.rs").exists();
        let has_main = src_dir.join("main.rs").exists();
        let kind = match (has_lib, has_main) {
            (true, true) => "library + binary",
            (true, false) => "library",
            (false, true) => "binary",
            (false, false) => {
                println!("FAIL: {name} — src/ contains neither lib.rs nor main.rs");
                all_pass = false;
                continue;
            }
        };
        println!("PASS: {name} — src/ contains {kind} entry point");
    }

    if !all_pass {
        anyhow::bail!("structure check failed");
    }

    println!("\nstructure check passed");
    Ok(())
}

fn packages_in_workspace_from_metadata(
    meta: &serde_json::Value,
) -> anyhow::Result<Vec<(String, PathBuf)>> {
    let root = workspace_root_from_metadata(meta)?;
    let packages = meta["packages"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("packages not found in metadata"))?;

    let result = packages
        .iter()
        .filter_map(|pkg| {
            let name = pkg["name"].as_str()?;
            let manifest = pkg["manifest_path"].as_str()?;
            let manifest_path = PathBuf::from(manifest);
            // Only include packages under the workspace root
            if manifest_path.starts_with(&root) {
                Some((name.to_string(), manifest_path))
            } else {
                None
            }
        })
        .collect();
    Ok(result)
}

pub(crate) fn packages_in_workspace() -> anyhow::Result<Vec<(String, PathBuf)>> {
    packages_in_workspace_from_metadata(&cargo_metadata()?)
}
