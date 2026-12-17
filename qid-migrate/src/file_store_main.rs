use clap::Parser;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "qid-file-store-migrate")]
#[command(about = "Convert an unversioned qid file store to the current format")]
struct Args {
    /// Unversioned legacy store to read without modifying.
    #[arg(long, value_name = "PATH")]
    input: PathBuf,

    /// New output path; it must not already exist.
    #[arg(long, value_name = "PATH")]
    output: PathBuf,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    qid_storage::migrate_legacy_file_store(&args.input, &args.output)?;
    println!("file store migration complete");
    Ok(())
}
