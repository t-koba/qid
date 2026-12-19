//! Helpers shared by the RADIUS peer tests.

use std::fs;
use std::path::Path;

use super::*;

pub(super) fn write_identity(
    dir: &Path,
    name: &str,
    Identity(cert, key): &Identity,
) -> anyhow::Result<()> {
    fs::write(dir.join(format!("{name}.pem")), cert.pem())?;
    fs::write(dir.join(format!("{name}-key.pem")), key.serialize_pem())?;
    Ok(())
}
