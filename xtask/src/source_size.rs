use crate::structure::packages_in_workspace;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RsLineCounts {
    product: usize,
    tests: usize,
}

pub(crate) fn is_test_rs_file(package_name: &str, path: &Path) -> bool {
    if package_name.ends_with("-tests")
        || path
            .components()
            .any(|component| component.as_os_str() == "tests")
    {
        return true;
    }

    let stem = path
        .file_stem()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    stem == "test"
        || stem == "tests"
        || stem.starts_with("test_")
        || stem.ends_with("_test")
        || stem.ends_with("_tests")
}

fn count_rs_lines(dir: &Path, package_name: &str) -> io::Result<RsLineCounts> {
    let mut counts = RsLineCounts::default();
    for entry in WalkDir::new(dir) {
        let entry = entry?;
        let path = entry.path();
        if path
            .components()
            .any(|component| component.as_os_str() == "target")
        {
            continue;
        }
        if entry.file_type().is_file() && path.extension().is_some_and(|ext| ext == "rs") {
            let content = fs::read_to_string(path)?;
            let lines = content.lines().count();
            if is_test_rs_file(package_name, path) {
                counts.tests += lines;
            } else {
                counts.product += lines;
            }
        }
    }
    Ok(counts)
}

pub(crate) fn cmd_source_size() -> anyhow::Result<()> {
    let packages = packages_in_workspace()?;
    write_source_size_report(&packages, &mut io::stdout().lock())
}

pub(crate) fn write_source_size_report(
    packages: &[(String, PathBuf)],
    output: &mut impl io::Write,
) -> anyhow::Result<()> {
    let mut total = RsLineCounts::default();
    writeln!(output, "Rust source-size measurements (report only):")?;
    writeln!(output, "{:-<88}", "")?;

    for (name, manifest_path) in packages {
        let crate_dir = manifest_path.parent().ok_or_else(|| {
            anyhow::anyhow!("manifest path has no parent: {}", manifest_path.display())
        })?;
        let counts = count_rs_lines(crate_dir, name)
            .map_err(|error| anyhow::anyhow!("cannot measure {name}: {error}"))?;
        total.product += counts.product;
        total.tests += counts.tests;
        writeln!(
            output,
            "  {name:30} {:>6} source lines; {:>6} test lines",
            counts.product, counts.tests
        )?;
    }

    writeln!(output, "{:-<88}", "")?;
    writeln!(
        output,
        "  {:30} {:>6} source lines; {:>6} test lines",
        "Total", total.product, total.tests
    )?;
    Ok(())
}
