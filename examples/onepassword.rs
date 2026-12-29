use std::error::Error;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use lockbox::providers::OnePasswordCli;
use lockbox::{Lockbox, ProviderRegistry};

const USAGE: &str =
    "usage: cargo run --example onepassword -- <profile-file> <alias> [requested-url]";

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
    let alias = arguments
        .next()
        .and_then(|value| value.into_string().ok())
        .ok_or_else(usage_error)?;
    let requested_url = arguments.next().and_then(|value| value.into_string().ok());
    if arguments.next().is_some() {
        return Err(usage_error().into());
    }

    let mut providers = ProviderRegistry::new();
    providers.register(Arc::new(OnePasswordCli::default()))?;
    let lockbox = Lockbox::load(&profile_path, providers)?;
    let resolved = match requested_url.as_deref() {
        Some(url) => lockbox.resolve(&alias, url).await?,
        None => lockbox.resolve_unbound(&alias).await?,
    };

    println!("1Password resolved profile `{alias}`.");
    println!("Allowed origins:");
    if resolved.origins.is_empty() {
        println!("- no website");
    }
    for origin in &resolved.origins {
        println!("- {origin}");
    }
    println!("Resolved fields (values hidden):");
    for (name, _) in &resolved.fields {
        println!("- {name}");
    }
    Ok(())
}

fn usage_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, USAGE)
}
