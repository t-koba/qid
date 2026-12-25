use clap::Parser;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "qid-file-store-retire-aauth")]
#[command(
    about = "Retire only AAuth agent enrollments failing current validation from a current-version qid file store"
)]
struct Args {
    /// Current-version store to read without modifying.
    #[arg(long, value_name = "PATH")]
    input: PathBuf,

    /// New output path; it must not already exist.
    #[arg(long, value_name = "PATH")]
    output: PathBuf,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let retired = qid_storage::retire_invalid_aauth_enrollments(&args.input, &args.output)?;
    println!(
        "retired {retired} invalid AAuth enrollment(s); re-enroll affected agents after cutover"
    );
    Ok(())
}
