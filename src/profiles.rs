use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use serde::Deserialize;

use crate::{Alias, FieldName, Locator, LockboxError, Origin, ProviderId, ProviderRegistry};

const MAX_PROFILE_FILE_BYTES: u64 = 64 * 1024;
pub(crate) const MAX_PROFILES: usize = 32;
const MAX_FIELDS: usize = 8;
pub(crate) const MAX_ORIGINS: usize = 16;

#[derive(Clone, Debug)]
pub(crate) struct Profile {
    pub alias: Alias,
    pub provider: ProviderId,
    pub origins: Vec<Origin>,
    pub fields: Vec<(FieldName, Locator)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileFile {
    profile: Vec<RawProfile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    alias: String,
    provider: ProviderId,
    origins: Vec<String>,
    fields: BTreeMap<String, String>,
}

pub(crate) fn load_profiles(
    path: &Path,
    providers: &ProviderRegistry,
) -> Result<BTreeMap<Alias, Profile>, LockboxError> {
    let mut file = File::open(path).map_err(|_| LockboxError::InvalidProfileFile)?;
    let metadata = file
        .metadata()
        .map_err(|_| LockboxError::InvalidProfileFile)?;
    if !metadata.is_file() || metadata.len() > MAX_PROFILE_FILE_BYTES {
        return Err(LockboxError::InvalidProfileFile);
    }
    check_private_mode(&metadata)?;

    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    Read::by_ref(&mut file)
        .take(MAX_PROFILE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| LockboxError::InvalidProfileFile)?;
    if bytes.len() as u64 > MAX_PROFILE_FILE_BYTES {
        return Err(LockboxError::InvalidProfileFile);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| LockboxError::InvalidProfileFile)?;
    let raw: ProfileFile = toml::from_str(text).map_err(|_| LockboxError::InvalidProfileFile)?;
    if raw.profile.is_empty() || raw.profile.len() > MAX_PROFILES {
        return Err(LockboxError::InvalidProfileFile);
    }

    let mut profiles = BTreeMap::new();
    for raw_profile in raw.profile {
        let profile = validate_profile(raw_profile, providers)?;
        if profiles.insert(profile.alias.clone(), profile).is_some() {
            return Err(LockboxError::InvalidProfileFile);
        }
    }
    Ok(profiles)
}

fn validate_profile(
    raw: RawProfile,
    providers: &ProviderRegistry,
) -> Result<Profile, LockboxError> {
    let alias = Alias::parse(&raw.alias).map_err(|_| LockboxError::InvalidProfileFile)?;
    if raw.origins.len() > MAX_ORIGINS {
        return Err(LockboxError::InvalidProfileFile);
    }
    if raw.fields.is_empty() || raw.fields.len() > MAX_FIELDS {
        return Err(LockboxError::InvalidProfileFile);
    }

    let mut origin_set = BTreeSet::new();
    for raw_origin in raw.origins {
        let origin =
            Origin::parse_exact(&raw_origin).map_err(|_| LockboxError::InvalidProfileFile)?;
        if !origin_set.insert(origin) {
            return Err(LockboxError::InvalidProfileFile);
        }
    }

    let provider = providers
        .get(raw.provider)
        .map_err(|_| LockboxError::InvalidProfileFile)?;
    let mut fields = Vec::with_capacity(raw.fields.len());
    let mut field_names = BTreeSet::new();
    for (raw_name, raw_locator) in raw.fields {
        let name = FieldName::parse(&raw_name).map_err(|_| LockboxError::InvalidProfileFile)?;
        if !field_names.insert(name.clone()) {
            return Err(LockboxError::InvalidProfileFile);
        }
        provider
            .validate_locator(&raw_locator)
            .map_err(|_| LockboxError::InvalidProfileFile)?;
        fields.push((name, Locator::validated(raw_locator)));
    }

    Ok(Profile {
        alias,
        provider: raw.provider,
        origins: origin_set.into_iter().collect(),
        fields,
    })
}

#[cfg(unix)]
fn check_private_mode(metadata: &std::fs::Metadata) -> Result<(), LockboxError> {
    use std::os::unix::fs::PermissionsExt;

    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(LockboxError::UnsafeProfilePermissions);
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private_mode(_metadata: &std::fs::Metadata) -> Result<(), LockboxError> {
    Ok(())
}

/// Append a profile to `path` when the alias is new.
///
/// Returns `true` when a profile was written, `false` when the alias already exists.
/// Locators are never logged. The file is rewritten atomically and kept mode `0600`.
pub fn upsert_profile_file(
    path: &Path,
    providers: &ProviderRegistry,
    alias: &str,
    origins: &[&str],
    fields: &[(FieldName, Locator)],
) -> Result<bool, LockboxError> {
    let alias = Alias::parse(alias)?;
    if fields.is_empty() || fields.len() > MAX_FIELDS {
        return Err(LockboxError::InvalidProfileFile);
    }
    if origins.is_empty() || origins.len() > MAX_ORIGINS {
        return Err(LockboxError::InvalidProfileFile);
    }

    let existing = load_profiles(path, providers)?;
    if existing.contains_key(&alias) {
        return Ok(false);
    }
    if existing.len() >= MAX_PROFILES {
        return Err(LockboxError::InvalidProfileFile);
    }

    let mut origin_set = BTreeSet::new();
    for raw_origin in origins {
        let origin = Origin::parse_exact(raw_origin)?;
        if !origin_set.insert(origin) {
            return Err(LockboxError::InvalidProfileFile);
        }
    }

    let provider = providers.get(ProviderId::OnePassword)?;
    for (name, locator) in fields {
        provider.validate_locator(locator.as_str())?;
        let _ = name;
    }

    let mut block = String::new();
    block.push_str("\n[[profile]]\n");
    block.push_str(&format!("alias = \"{}\"\n", alias.as_str()));
    block.push_str("provider = \"onepassword\"\n");
    block.push_str("origins = [");
    let origin_list: Vec<String> = origin_set
        .iter()
        .map(|o| format!("\"{}\"", o.as_str()))
        .collect();
    block.push_str(&origin_list.join(", "));
    block.push_str("]\n\n[profile.fields]\n");
    for (name, locator) in fields {
        // Locators are constrained; write without logging them.
        block.push_str(&format!("{} = \"{}\"\n", name.as_str(), locator.as_str()));
    }

    let mut bytes = fs::read(path).map_err(|_| LockboxError::InvalidProfileFile)?;
    if !bytes.is_empty() && !bytes.ends_with(b"\n") {
        bytes.push(b'\n');
    }
    bytes.extend_from_slice(block.as_bytes());
    if bytes.len() as u64 > MAX_PROFILE_FILE_BYTES {
        return Err(LockboxError::InvalidProfileFile);
    }

    let tmp = path.with_extension("toml.tmp");
    {
        let mut file = File::create(&tmp).map_err(|_| LockboxError::InvalidProfileFile)?;
        file.write_all(&bytes)
            .map_err(|_| LockboxError::InvalidProfileFile)?;
        file.sync_all()
            .map_err(|_| LockboxError::InvalidProfileFile)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
            .map_err(|_| LockboxError::InvalidProfileFile)?;
    }
    fs::rename(&tmp, path).map_err(|_| LockboxError::InvalidProfileFile)?;

    // Re-validate the full file (including the new profile).
    let _ = load_profiles(path, providers)?;
    Ok(true)
}

/// Replace `path` with `body` only after the new file validates.
///
/// On failure the previous file stays in place. Unix mode is `0600`.
pub(crate) fn write_validated_profile_file(
    path: &Path,
    providers: &ProviderRegistry,
    body: &str,
) -> Result<(), LockboxError> {
    if body.is_empty() || body.len() as u64 > MAX_PROFILE_FILE_BYTES {
        return Err(LockboxError::InvalidProfileFile);
    }
    let tmp = path.with_extension("toml.tmp");
    if let Err(error) = write_private_temp(&tmp, body) {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    if let Err(error) = load_profiles(&tmp, providers) {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    fs::rename(&tmp, path).map_err(|_| {
        let _ = fs::remove_file(&tmp);
        LockboxError::InvalidProfileFile
    })
}

fn write_private_temp(tmp: &Path, body: &str) -> Result<(), LockboxError> {
    let mut file = File::create(tmp).map_err(|_| LockboxError::InvalidProfileFile)?;
    file.write_all(body.as_bytes())
        .map_err(|_| LockboxError::InvalidProfileFile)?;
    file.sync_all()
        .map_err(|_| LockboxError::InvalidProfileFile)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp, fs::Permissions::from_mode(0o600))
            .map_err(|_| LockboxError::InvalidProfileFile)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;

    use tempfile::tempdir;

    use super::*;
    use crate::MemoryProvider;

    fn registry() -> ProviderRegistry {
        let mut registry = ProviderRegistry::new();
        registry.register(Arc::new(MemoryProvider::new())).unwrap();
        registry
    }

    fn write_profile(contents: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let directory = tempdir().unwrap();
        let path = directory.path().join("credentials.toml");
        fs::write(&path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        (directory, path)
    }

    #[test]
    fn loads_bounded_profile() {
        let (_directory, path) = write_profile(
            r#"
[[profile]]
alias = "github"
provider = "onepassword"
origins = ["https://github.com"]

[profile.fields]
username = "test-user"
password = "test-password"
"#,
        );
        let profiles = load_profiles(&path, &registry()).unwrap();
        let alias = Alias::parse("github").expect("alias");
        let profile = profiles.get(&alias).expect("profile");
        assert_eq!(profile.origins[0].as_str(), "https://github.com");
        assert_eq!(profile.fields.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_group_readable_file() {
        use std::os::unix::fs::PermissionsExt;

        let (_directory, path) = write_profile(
            r#"
[[profile]]
alias = "github"
provider = "onepassword"
origins = ["https://github.com"]
[profile.fields]
password = "test-password"
"#,
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            load_profiles(&path, &registry()).unwrap_err(),
            LockboxError::UnsafeProfilePermissions
        );
    }

    #[test]
    fn rejects_unknown_fields_and_duplicate_aliases() {
        let (_directory, unknown) = write_profile(
            r#"
extra = true
[[profile]]
alias = "github"
provider = "onepassword"
origins = ["https://github.com"]
[profile.fields]
password = "test-password"
"#,
        );
        assert!(load_profiles(&unknown, &registry()).is_err());

        let (_directory, duplicate) = write_profile(
            r#"
[[profile]]
alias = "github"
provider = "onepassword"
origins = ["https://github.com"]
[profile.fields]
password = "one"

[[profile]]
alias = "github"
provider = "onepassword"
origins = ["https://example.com"]
[profile.fields]
password = "two"
"#,
        );
        assert!(load_profiles(&duplicate, &registry()).is_err());
    }

    #[test]
    fn rejects_oversized_profile_file() {
        let (_directory, path) = write_profile(&"x".repeat(65 * 1024));
        assert_eq!(
            load_profiles(&path, &registry()).err(),
            Some(LockboxError::InvalidProfileFile)
        );
    }

    #[test]
    fn upsert_appends_and_is_idempotent() {
        let (_directory, path) = write_profile(
            r#"
[[profile]]
alias = "github"
provider = "onepassword"
origins = ["https://github.com"]
[profile.fields]
username = "user-ref"
password = "pass-ref"
"#,
        );
        let providers = registry();
        let fields = vec![
            (
                FieldName::parse("username").unwrap(),
                Locator::validated("user2-ref".into()),
            ),
            (
                FieldName::parse("password").unwrap(),
                Locator::validated("pass2-ref".into()),
            ),
        ];
        assert!(
            upsert_profile_file(
                &path,
                &providers,
                "example",
                &["https://example.com"],
                &fields,
            )
            .unwrap()
        );
        assert!(
            !upsert_profile_file(
                &path,
                &providers,
                "example",
                &["https://example.com"],
                &fields,
            )
            .unwrap()
        );
        let profiles = load_profiles(&path, &providers).unwrap();
        assert_eq!(profiles.len(), 2);
        assert!(profiles.contains_key(&Alias::parse("example").unwrap()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[cfg(feature = "onepassword")]
    #[test]
    fn rejects_invalid_origin_and_provider_locator() {
        use crate::providers::OnePasswordCli;

        let mut providers = ProviderRegistry::new();
        providers
            .register(Arc::new(OnePasswordCli::default()))
            .unwrap();
        let (_directory, bad_origin) = write_profile(
            r#"
[[profile]]
alias = "github"
provider = "onepassword"
origins = ["http://github.com"]
[profile.fields]
password = "op://Test/Item/password"
"#,
        );
        assert!(load_profiles(&bad_origin, &providers).is_err());

        let (_directory, bad_locator) = write_profile(
            r#"
[[profile]]
alias = "github"
provider = "onepassword"
origins = ["https://github.com"]
[profile.fields]
password = "Test/Item/password"
"#,
        );
        assert!(load_profiles(&bad_locator, &providers).is_err());
    }

    #[test]
    fn replace_keeps_the_old_file_when_the_new_body_is_invalid() {
        let (_directory, path) = write_profile(
            r#"
[[profile]]
alias = "github"
provider = "onepassword"
origins = ["https://github.com"]
[profile.fields]
password = "test-password"
"#,
        );
        let original = fs::read_to_string(&path).unwrap();
        let error = write_validated_profile_file(&path, &registry(), "not toml").unwrap_err();
        assert_eq!(error, LockboxError::InvalidProfileFile);
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        assert!(!path.with_extension("toml.tmp").exists());
    }
}
