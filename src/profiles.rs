use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde::Deserialize;

use crate::{Alias, FieldName, Locator, LockboxError, Origin, ProviderId, ProviderRegistry};

const MAX_PROFILE_FILE_BYTES: u64 = 64 * 1024;
const MAX_PROFILES: usize = 32;
const MAX_FIELDS: usize = 8;
const MAX_ORIGINS: usize = 16;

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
    file.by_ref()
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
    if raw.origins.is_empty() || raw.origins.len() > MAX_ORIGINS {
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
        let profile = profiles.get(&Alias::parse("github").unwrap()).unwrap();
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
}
