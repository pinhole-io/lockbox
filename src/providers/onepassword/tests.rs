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

#[test]
fn classifies_op_failures_without_leaking_stderr() {
    let cases: &[(&[u8], LockboxError, &str)] = &[
            (
                br#""ExampleVault" isn't a vault in this account. Specify the vault with its ID or name."#,
                LockboxError::VaultNotFound,
                "ExampleVault",
            ),
            (
                br#""ExampleItem" isn't an item in the "ExampleVault" vault. Specify the item with its UUID, name, or domain."#,
                LockboxError::ItemNotFound,
                "ExampleItem",
            ),
            (
                br#""ExampleField" isn't a field in the "ExampleItem" item."#,
                LockboxError::FieldNotFound,
                "ExampleField",
            ),
            (
                b"could not find field or file ExampleField on item ExampleItem in vault ExampleVault",
                LockboxError::FieldNotFound,
                "ExampleVault",
            ),
            (
                b"invalid secret reference 'op://ExampleVault/ExampleItem/ExampleField'",
                LockboxError::InvalidLocator,
                "op://ExampleVault",
            ),
            (
                b"authorization prompt dismissed, please try again",
                LockboxError::Denied,
                "authorization prompt dismissed",
            ),
        ];
    for &(stderr, expected, marker) in cases {
        let error = classify_provider_failure(stderr);
        assert_eq!(error, expected);
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains(marker), "{rendered}");
    }
    assert_eq!(classify_provider_failure(b""), LockboxError::Denied);
}

#[cfg(unix)]
#[tokio::test]
async fn maps_item_not_found_from_op_stderr() {
    let (_directory, path) = fake_op(
        r#"#!/bin/sh
printf '%s\n' '"ExampleItem" isn'"'"'t an item in the "ExampleVault" vault.' >&2
exit 1
"#,
    );
    let provider = OnePasswordCli::new(path);
    let locator = Locator::validated("op://Test/Item/password".to_string());
    let error = provider.read(&locator).await.unwrap_err();
    assert_eq!(error, LockboxError::ItemNotFound);
    assert!(!error.to_string().contains("ExampleItem"));
    assert!(!format!("{error:?}").contains("ExampleVault"));
}

#[test]
fn build_login_locators_are_stable() {
    let fields = build_login_locators("HARN-VAULT", "github", &["username", "password"]).unwrap();
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[0].0.as_str(), "username");
    assert_eq!(format!("{:?}", fields[0].1), "Locator([REDACTED])");
}

#[cfg(unix)]
#[tokio::test]
async fn create_login_placeholders_uses_item_create() {
    let (_directory, path) = fake_op(
        r#"#!/bin/sh
test "$1" = "item" || exit 2
test "$2" = "create" || exit 3
printf 'ok'
"#,
    );
    let provider = OnePasswordCli::new(path);
    let fields = provider
        .create_login_placeholders(
            "HARN-VAULT",
            "probe",
            &["username", "password"],
            "https://example.com",
        )
        .await
        .unwrap();
    assert_eq!(fields.len(), 2);
}

#[cfg(unix)]
#[tokio::test]
async fn create_treats_already_exists_as_success() {
    let (_directory, path) = fake_op(
        r#"#!/bin/sh
printf '%s\n' 'item already exists' >&2
exit 1
"#,
    );
    let provider = OnePasswordCli::new(path);
    let fields = provider
        .create_login_placeholders("HARN-VAULT", "probe", &["username"], "https://example.com")
        .await
        .unwrap();
    assert_eq!(fields.len(), 1);
}
