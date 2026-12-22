use crate::structure::workspace_root;
use std::process::Command as Shell;

pub(crate) fn cmd_coverage(min_pct: f64) -> anyhow::Result<()> {
    let root = workspace_root()?;
    println!("=== coverage gate ===");
    println!("Minimum line coverage: {min_pct}%");
    let status = Shell::new("bash")
        .args(["scripts/coverage.sh"])
        .current_dir(&root)
        .env("MIN_LINE_COVERAGE", min_pct.to_string())
        .status()?;
    if !status.success() {
        anyhow::bail!("coverage gate failed");
    }
    println!("\ncoverage gate passed");
    Ok(())
}
