use std::error::Error;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use lockbox::providers::OnePasswordCli;

const USAGE: &str = "usage: cargo run --example generate -- <profile-file> <vault>";

fn main() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("Error: {error}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(error) = runtime.block_on(run()) {
        eprintln!("Error: {error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn run() -> Result<(), Box<dyn Error>> {
    let mut arguments = std::env::args_os().skip(1);
    let profile_path = arguments
        .next()
        .map(PathBuf::from)
        .ok_or_else(usage_error)?;
    let vault = arguments
        .next()
        .and_then(|value| value.into_string().ok())
        .ok_or_else(usage_error)?;
    if arguments.next().is_some() {
        return Err(usage_error().into());
    }

    let client = OnePasswordCli::default();
    let generated = client.write_credentials_file(&vault, &profile_path).await?;

    println!("Wrote {} profiles.", generated.aliases.len());
    for summary in &generated.aliases {
        println!("- {}", summary.alias);
        if summary.origins.is_empty() {
            println!("  - no website");
        }
        for origin in &summary.origins {
            println!("  - {origin}");
        }
    }
    if generated.skipped > 0 {
        println!("Skipped {} login items.", generated.skipped);
    }
    Ok(())
}

fn usage_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, USAGE)
}
