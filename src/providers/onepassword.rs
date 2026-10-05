use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use secrecy::SecretString;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::{Locator, LockboxError, ProviderId, SecretProvider};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(90);
const DEFAULT_MAX_OUTPUT_BYTES: usize = 16 * 1024;
const TERMINATION_TIMEOUT: Duration = Duration::from_secs(1);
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

    async fn inject(&self, locator: &Locator) -> Result<SecretString, LockboxError> {
        let mut command = Command::new(&self.binary);
        command
            .arg("inject")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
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
            let mut output = Vec::new();
            stdout
                .take((max_output_bytes + 1) as u64)
                .read_to_end(&mut output)
                .await
                .map_err(|_| LockboxError::ProviderUnavailable)?;
            if output.len() > max_output_bytes {
                return Err(LockboxError::InvalidOutput);
            }
            let status = child
                .wait()
                .await
                .map_err(|_| LockboxError::ProviderUnavailable)?;
            if !status.success() {
                return Err(LockboxError::Denied);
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
mod tests {
    use std::fs;

    use secrecy::ExposeSecret;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn locator_validation_is_provider_specific() {
        let provider = OnePasswordCli::default();
        assert!(provider.validate_locator("op://Test/Item/password").is_ok());
        assert!(provider.validate_locator("vault/item/password").is_err());
        assert!(
            provider
                .validate_locator("op://Test/{{Item}}/password")
                .is_err()
        );
        assert_eq!(
            OnePasswordCli::default()
                .with_timeout(Duration::from_secs(500))
                .timeout,
            DEFAULT_TIMEOUT
        );
    }

    #[cfg(unix)]
    fn fake_op(script: &str) -> (tempfile::TempDir, PathBuf) {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempdir().unwrap();
        let path = directory.path().join("op");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        (directory, path)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sends_locator_on_stdin_and_reads_value() {
        let (_directory, path) = fake_op(
            r#"#!/bin/sh
test "$1" = "inject" || exit 2
value="$(cat)"
test "$value" = "{{ op://Test/Item/password }}" || exit 3
printf 'marker-value'
"#,
        );
        let provider = OnePasswordCli::new(path);
        let locator = Locator::validated("op://Test/Item/password".to_string());
        let value = provider.read(&locator).await.unwrap();
        assert_eq!(value.expose_secret(), "marker-value");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn maps_failure_and_timeout_to_static_errors() {
        let missing = OnePasswordCli::new("/definitely/missing/op");
        let locator = Locator::validated("op://Test/Item/password".to_string());
        let missing_error = missing.read(&locator).await.unwrap_err();
        assert_eq!(missing_error, LockboxError::ProviderUnavailable);
        assert!(!missing_error.to_string().contains("Test"));

        let (_directory, failure) = fake_op("#!/bin/sh\nexit 7\n");
        let provider = OnePasswordCli::new(failure);
        assert_eq!(
            provider.read(&locator).await.unwrap_err(),
            LockboxError::Denied
        );

        let (_directory, slow) = fake_op("#!/bin/sh\nsleep 5\n");
        let provider = OnePasswordCli::new(slow).with_timeout(Duration::from_millis(25));
        assert_eq!(
            provider.read(&locator).await.unwrap_err(),
            LockboxError::Timeout
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rejects_oversized_and_invalid_utf8_output() {
        let (_directory, oversized) = fake_op(
            r#"#!/bin/sh
i=0
while [ "$i" -lt 17000 ]; do printf x; i=$((i + 1)); done
"#,
        );
        let provider = OnePasswordCli::new(oversized);
        let locator = Locator::validated("op://Test/Item/password".to_string());
        assert_eq!(
            provider.read(&locator).await.unwrap_err(),
            LockboxError::InvalidOutput
        );

        let (_directory, invalid) = fake_op("#!/bin/sh\nprintf '\\377'\n");
        let provider = OnePasswordCli::new(invalid);
        assert_eq!(
            provider.read(&locator).await.unwrap_err(),
            LockboxError::InvalidOutput
        );
    }
}
