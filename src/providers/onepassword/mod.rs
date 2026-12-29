use std::path::PathBuf;
use std::process::Stdio;
use std::task::Poll;
use std::time::Duration;

use async_trait::async_trait;
use secrecy::SecretString;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::{FieldName, Locator, LockboxError, ProviderId, SecretProvider};

mod generate;

pub use generate::GeneratedCredentials;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(90);
const DEFAULT_MAX_OUTPUT_BYTES: usize = 16 * 1024;
const TERMINATION_TIMEOUT: Duration = Duration::from_secs(1);
/// Placeholder value written into new Login items (not a real secret).
const PLACEHOLDER_VALUE: &str = "changeme";
const INHERITED_ENVIRONMENT: &[&str] = &[
    "PATH",
    "HOME",
    "XDG_RUNTIME_DIR",
    "OP_ACCOUNT",
    "DISPLAY",
    "WAYLAND_DISPLAY",
];

/// A 1Password provider that uses desktop-approved `op inject`.
#[derive(Clone, Debug)]
pub struct OnePasswordCli {
    binary: PathBuf,
    timeout: Duration,
    max_output_bytes: usize,
}

impl Default for OnePasswordCli {
    fn default() -> Self {
        Self {
            binary: PathBuf::from("op"),
            timeout: DEFAULT_TIMEOUT,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }
}

impl OnePasswordCli {
    #[must_use]
    pub fn new(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
            ..Self::default()
        }
    }

    /// Override the provider timeout. Primarily useful for bounded host policy and tests.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.min(DEFAULT_TIMEOUT);
        self
    }

    /// Create a Login item with placeholder field values, or reuse an existing title.
    ///
    /// Returns host-only field locators (`op://vault/title/field`). Never logs values.
    /// If the item already exists, returns the same constructed locators without error.
    pub async fn create_login_placeholders(
        &self,
        vault: &str,
        title: &str,
        fields: &[&str],
        url: &str,
    ) -> Result<Vec<(FieldName, Locator)>, LockboxError> {
        let locators = build_login_locators(vault, title, fields)?;
        match self.run_item_create(vault, title, fields, url).await {
            Ok(()) => Ok(locators),
            Err(LockboxError::ItemAlreadyExists) => Ok(locators),
            Err(error) => Err(error),
        }
    }

    async fn run_item_create(
        &self,
        vault: &str,
        title: &str,
        fields: &[&str],
        url: &str,
    ) -> Result<(), LockboxError> {
        let mut command = Command::new(&self.binary);
        command
            .arg("item")
            .arg("create")
            .arg("--category")
            .arg("Login")
            .arg("--title")
            .arg(title)
            .arg("--vault")
            .arg(vault)
            .arg("--url")
            .arg(url)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        inherit_environment(&mut command);
        for field in fields {
            command.arg(format!("{field}={PLACEHOLDER_VALUE}"));
        }

        let mut child = command
            .spawn()
            .map_err(|_| LockboxError::ProviderUnavailable)?;
        let stdout = child
            .stdout
            .take()
            .ok_or(LockboxError::ProviderUnavailable)?;
        let stderr = child
            .stderr
            .take()
            .ok_or(LockboxError::ProviderUnavailable)?;
        let max_output_bytes = self.max_output_bytes;

        let operation = async {
            let (_output, failure_text) = read_streams(stdout, stderr, max_output_bytes).await?;
            let status = child
                .wait()
                .await
                .map_err(|_| LockboxError::ProviderUnavailable)?;
            if !status.success() {
                return Err(classify_create_failure(&failure_text));
            }
            Ok(())
        };

        match tokio::time::timeout(self.timeout, operation).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => {
                terminate(&mut child).await;
                Err(error)
            }
            Err(_) => {
                terminate(&mut child).await;
                Err(LockboxError::Timeout)
            }
        }
    }

    async fn inject(&self, locator: &Locator) -> Result<SecretString, LockboxError> {
        let mut command = Command::new(&self.binary);
        command
            .arg("inject")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        inherit_environment(&mut command);

        let mut child = command
            .spawn()
            .map_err(|_| LockboxError::ProviderUnavailable)?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or(LockboxError::ProviderUnavailable)?;
        let stdout = child
            .stdout
            .take()
            .ok_or(LockboxError::ProviderUnavailable)?;
        let stderr = child
            .stderr
            .take()
            .ok_or(LockboxError::ProviderUnavailable)?;
        let template = format!("{{{{ {} }}}}", locator.as_str());
        let max_output_bytes = self.max_output_bytes;

        let operation = async {
            stdin
                .write_all(template.as_bytes())
                .await
                .map_err(|_| LockboxError::ProviderUnavailable)?;
            stdin
                .shutdown()
                .await
                .map_err(|_| LockboxError::ProviderUnavailable)?;
            drop(stdin);
            let (output, failure_text) = read_streams(stdout, stderr, max_output_bytes).await?;
            if output.len() > max_output_bytes {
                return Err(LockboxError::InvalidOutput);
            }
            let status = child
                .wait()
                .await
                .map_err(|_| LockboxError::ProviderUnavailable)?;
            if !status.success() {
                return Err(classify_provider_failure(&failure_text));
            }
            if output.is_empty() {
                return Err(LockboxError::InvalidOutput);
            }
            let value = String::from_utf8(output).map_err(|_| LockboxError::InvalidOutput)?;
            Ok(SecretString::from(value))
        };

        match tokio::time::timeout(self.timeout, operation).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(error)) => {
                terminate(&mut child).await;
                Err(error)
            }
            Err(_) => {
                terminate(&mut child).await;
                Err(LockboxError::Timeout)
            }
        }
    }
}

#[async_trait]
impl SecretProvider for OnePasswordCli {
    fn id(&self) -> ProviderId {
        ProviderId::OnePassword
    }

    fn validate_locator(&self, locator: &str) -> Result<(), LockboxError> {
        if !locator.starts_with("op://")
            || locator.len() <= "op://".len()
            || locator.len() > 4_096
            || locator.chars().any(char::is_control)
            || locator.contains("{{")
            || locator.contains("}}")
        {
            return Err(LockboxError::InvalidLocator);
        }
        Ok(())
    }

    async fn read(&self, locator: &Locator) -> Result<SecretString, LockboxError> {
        self.inject(locator).await
    }
}

/// Read both pipes together so a full stderr pipe cannot stall `op`.
async fn read_streams(
    stdout: impl AsyncRead + Unpin,
    stderr: impl AsyncRead + Unpin,
    max_output_bytes: usize,
) -> Result<(Vec<u8>, Vec<u8>), LockboxError> {
    let mut stdout = Box::pin(read_capped(stdout, max_output_bytes));
    let mut stderr = Box::pin(read_capped(stderr, max_output_bytes));
    let mut stdout_result = None;
    let mut stderr_result = None;
    std::future::poll_fn(|context| {
        if stdout_result.is_none()
            && let Poll::Ready(result) = stdout.as_mut().poll(context)
        {
            stdout_result = Some(result);
        }
        if stderr_result.is_none()
            && let Poll::Ready(result) = stderr.as_mut().poll(context)
        {
            stderr_result = Some(result);
        }
        if stdout_result.is_some() && stderr_result.is_some() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    match (stdout_result, stderr_result) {
        (Some(Ok(stdout)), Some(Ok(stderr))) => Ok((stdout, stderr)),
        (Some(Err(error)), _) | (_, Some(Err(error))) => Err(error),
        _ => Err(LockboxError::ProviderUnavailable),
    }
}

async fn read_capped(
    reader: impl AsyncRead + Unpin,
    max_output_bytes: usize,
) -> Result<Vec<u8>, LockboxError> {
    let mut output = Vec::new();
    reader
        .take((max_output_bytes + 1) as u64)
        .read_to_end(&mut output)
        .await
        .map_err(|_| LockboxError::ProviderUnavailable)?;
    Ok(output)
}

/// Map `op` failure text to a static error.
///
/// `op` 2.40 puts the vault, item, or field name in this text.
/// Match the fixed phrases, then drop the text.
fn classify_provider_failure(stderr: &[u8]) -> LockboxError {
    if stderr_contains(stderr, "isn't a field in the ")
        || stderr_contains(stderr, "could not find field")
    {
        LockboxError::FieldNotFound
    } else if stderr_contains(stderr, "isn't an item in ") {
        LockboxError::ItemNotFound
    } else if stderr_contains(stderr, "isn't a vault in this account") {
        LockboxError::VaultNotFound
    } else if stderr_contains(stderr, "invalid secret reference") {
        LockboxError::InvalidLocator
    } else {
        LockboxError::Denied
    }
}

fn classify_create_failure(stderr: &[u8]) -> LockboxError {
    if stderr_contains(stderr, "already exists")
        || stderr_contains(stderr, "More than one item matches")
    {
        LockboxError::ItemAlreadyExists
    } else {
        classify_provider_failure(stderr)
    }
}

/// Build `op://vault/title/field` locators after validating path segments.
pub fn build_login_locators(
    vault: &str,
    title: &str,
    fields: &[&str],
) -> Result<Vec<(FieldName, Locator)>, LockboxError> {
    validate_op_path_segment(vault)?;
    validate_op_path_segment(title)?;
    if fields.is_empty() || fields.len() > 8 {
        return Err(LockboxError::InvalidFieldName);
    }
    let mut out = Vec::with_capacity(fields.len());
    let mut seen = std::collections::BTreeSet::new();
    for field in fields {
        let name = FieldName::parse(field)?;
        if !seen.insert(name.as_str().to_string()) {
            return Err(LockboxError::InvalidFieldName);
        }
        validate_op_path_segment(name.as_str())?;
        let raw = format!("op://{vault}/{title}/{}", name.as_str());
        let provider = OnePasswordCli::default();
        provider.validate_locator(&raw)?;
        out.push((name, Locator::validated(raw)));
    }
    Ok(out)
}

fn validate_op_path_segment(raw: &str) -> Result<(), LockboxError> {
    if raw.is_empty()
        || raw.len() > 128
        || raw.contains('/')
        || raw.contains('\\')
        || raw.chars().any(char::is_control)
        || raw.contains("{{")
        || raw.contains("}}")
    {
        return Err(LockboxError::InvalidLocator);
    }
    Ok(())
}

fn stderr_contains(stderr: &[u8], phrase: &str) -> bool {
    let needle = phrase.as_bytes();
    stderr.windows(needle.len()).any(|window| window == needle)
}

fn inherit_environment(command: &mut Command) {
    for name in INHERITED_ENVIRONMENT {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
}

async fn terminate(child: &mut tokio::process::Child) {
    let _ = child.start_kill();
    let _ = tokio::time::timeout(TERMINATION_TIMEOUT, child.wait()).await;
}

#[cfg(test)]
mod tests;
