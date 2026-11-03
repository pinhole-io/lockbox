use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use secrecy::SecretString;
use tokio::task::JoinSet;

use crate::profiles::{Profile, load_profiles, upsert_profile_file};
use crate::{Alias, FieldName, Locator, LockboxError, Origin, ProviderRegistry};

const MAX_CONCURRENT_READS: usize = 4;

/// Non-secret profile metadata that a host may show to a model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AliasSummary {
    pub alias: Alias,
    pub origins: Vec<Origin>,
}

/// Resolved values for one origin-bound profile.
pub struct ResolvedProfile {
    pub origins: Vec<Origin>,
    pub fields: Vec<(FieldName, SecretString)>,
}

impl fmt::Debug for ResolvedProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let field_names = self
            .fields
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>();
        formatter
            .debug_struct("ResolvedProfile")
            .field("origins", &self.origins)
            .field("fields", &field_names)
            .finish()
    }
}

/// Validated credential profiles and their providers.
#[derive(Clone)]
pub struct Lockbox {
    profiles: BTreeMap<Alias, Profile>,
    providers: ProviderRegistry,
}

impl Lockbox {
    /// Load and validate a private profile file.
    pub fn load(path: &Path, providers: ProviderRegistry) -> Result<Self, LockboxError> {
        let profiles = load_profiles(path, &providers)?;
        Ok(Self {
            profiles,
            providers,
        })
    }

    /// Append a profile to `path` when `alias` is new. Returns `true` if written.
    ///
    /// Locators stay host-only. File mode stays `0600` after an atomic rewrite.
    pub fn upsert_profile_file(
        path: &Path,
        providers: &ProviderRegistry,
        alias: &str,
        origins: &[&str],
        fields: &[(FieldName, Locator)],
    ) -> Result<bool, LockboxError> {
        upsert_profile_file(path, providers, alias, origins, fields)
    }

    /// Whether a profile alias is already loaded.
    #[must_use]
    pub fn has_alias(&self, alias: &str) -> bool {
        Alias::parse(alias)
            .ok()
            .is_some_and(|a| self.profiles.contains_key(&a))
    }

    /// Return model-safe profile aliases and origins.
    #[must_use]
    pub fn aliases(&self) -> Vec<AliasSummary> {
        self.profiles
            .values()
            .map(|profile| AliasSummary {
                alias: profile.alias.clone(),
                origins: profile.origins.clone(),
            })
            .collect()
    }

    /// Resolve one profile after proving that `requested_url` has an allowed origin.
    pub async fn resolve(
        &self,
        alias: &str,
        requested_url: &str,
    ) -> Result<ResolvedProfile, LockboxError> {
        let alias = Alias::parse(alias)?;
        let profile = self
            .profiles
            .get(&alias)
            .cloned()
            .ok_or(LockboxError::UnknownAlias)?;
        let requested_origin = Origin::from_url(requested_url)?;
        if !profile.origins.contains(&requested_origin) {
            return Err(LockboxError::OriginNotAllowed);
        }
        self.read_profile(profile).await
    }

    /// Resolve one profile that has no website origin.
    ///
    /// A profile with origins stays URL-bound. This call returns `OriginNotAllowed` for it and does not read a secret.
    pub async fn resolve_unbound(&self, alias: &str) -> Result<ResolvedProfile, LockboxError> {
        let alias = Alias::parse(alias)?;
        let profile = self
            .profiles
            .get(&alias)
            .cloned()
            .ok_or(LockboxError::UnknownAlias)?;
        if !profile.origins.is_empty() {
            return Err(LockboxError::OriginNotAllowed);
        }
        self.read_profile(profile).await
    }

    async fn read_profile(&self, profile: Profile) -> Result<ResolvedProfile, LockboxError> {
        let provider = self.providers.get(profile.provider)?;
        let mut pending = profile.fields.into_iter().enumerate();
        let mut reads = JoinSet::new();
        for _ in 0..MAX_CONCURRENT_READS {
            let Some((index, (name, locator))) = pending.next() else {
                break;
            };
            let provider = provider.clone();
            reads.spawn(async move {
                let value = provider.read(&locator).await?;
                Ok::<_, LockboxError>((index, name, value))
            });
        }

        let mut resolved = Vec::new();
        while let Some(result) = reads.join_next().await {
            let item = match result {
                Ok(Ok(item)) => item,
                Ok(Err(error)) => {
                    reads.abort_all();
                    return Err(error);
                }
                Err(_) => {
                    reads.abort_all();
                    return Err(LockboxError::ProviderUnavailable);
                }
            };
            resolved.push(item);
            if let Some((index, (name, locator))) = pending.next() {
                let provider = provider.clone();
                reads.spawn(async move {
                    let value = provider.read(&locator).await?;
                    Ok::<_, LockboxError>((index, name, value))
                });
            }
        }
        resolved.sort_by_key(|(index, _, _)| *index);

        Ok(ResolvedProfile {
            origins: profile.origins,
            fields: resolved
                .into_iter()
                .map(|(_, name, value)| (name, value))
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;

    use secrecy::ExposeSecret;
    use tempfile::tempdir;

    use super::*;
    use crate::MemoryProvider;

    fn lockbox(provider: MemoryProvider) -> (tempfile::TempDir, Lockbox) {
        let directory = tempdir().unwrap();
        let path = directory.path().join("credentials.toml");
        fs::write(
            &path,
            r#"
[[profile]]
alias = "github"
provider = "onepassword"
origins = ["https://github.com"]
[profile.fields]
password = "password-ref"
username = "username-ref"
"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut providers = ProviderRegistry::new();
        providers.register(Arc::new(provider)).unwrap();
        let lockbox = Lockbox::load(&path, providers).unwrap();
        (directory, lockbox)
    }

    #[tokio::test]
    async fn rejects_origin_before_provider_read() {
        let provider = MemoryProvider::new();
        let (_directory, lockbox) = lockbox(provider.clone());
        let error = lockbox
            .resolve("github", "https://example.com/login")
            .await
            .unwrap_err();
        assert_eq!(error, LockboxError::OriginNotAllowed);
        let unbound = lockbox.resolve_unbound("github").await.unwrap_err();
        assert_eq!(unbound, LockboxError::OriginNotAllowed);
        assert_eq!(provider.read_count(), 0);
    }

    #[tokio::test]
    async fn resolves_fields_without_exposing_them_in_debug() {
        let provider = MemoryProvider::new();
        provider.insert("username-ref", "marker-user");
        provider.insert("password-ref", "marker-password");
        let (_directory, lockbox) = lockbox(provider);
        let resolved = lockbox
            .resolve("github", "https://github.com/login")
            .await
            .unwrap();
        let debug = format!("{resolved:?}");
        assert!(!debug.contains("marker-user"));
        assert!(!debug.contains("marker-password"));
        assert_eq!(resolved.fields[0].1.expose_secret(), "marker-password");
    }

    #[tokio::test]
    async fn unbound_profile_is_not_read_for_a_url() {
        let provider = MemoryProvider::new();
        provider.insert("password-ref", "marker-password");
        let directory = tempdir().unwrap();
        let path = directory.path().join("credentials.toml");
        fs::write(
            &path,
            r#"
[[profile]]
alias = "api"
provider = "onepassword"
origins = []
[profile.fields]
password = "password-ref"
"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut providers = ProviderRegistry::new();
        providers.register(Arc::new(provider.clone())).unwrap();
        let lockbox = Lockbox::load(&path, providers).unwrap();

        let url_error = lockbox
            .resolve("api", "https://example.com")
            .await
            .unwrap_err();
        assert_eq!(url_error, LockboxError::OriginNotAllowed);
        assert_eq!(provider.read_count(), 0);

        let resolved = lockbox.resolve_unbound("api").await.unwrap();
        assert!(resolved.origins.is_empty());
        assert_eq!(resolved.fields[0].1.expose_secret(), "marker-password");
        assert_eq!(provider.read_count(), 1);
    }
}
