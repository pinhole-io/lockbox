//! Build a private profile file from 1Password Login titles and website URLs.
//!
//! `op item get` is not used. That call returns secret values.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;

use serde::Deserialize;
use tokio::process::Command;

use super::{
    OnePasswordCli, build_login_locators, classify_provider_failure, inherit_environment,
    read_streams, terminate, validate_op_path_segment,
};
use crate::profiles::{self, MAX_ORIGINS, MAX_PROFILES};
use crate::{
    Alias, AliasSummary, FieldName, Locator, Lockbox, LockboxError, Origin, ProviderRegistry,
};

/// The list call returns metadata for the whole vault. Keep it bounded.
const LIST_MAX_OUTPUT_BYTES: usize = 256 * 1024;
/// Reject a vault listing before profile selection so a large vault cannot be scanned.
const MAX_LISTED_ITEMS: usize = 128;

/// Profiles written from one vault.
///
/// `skipped` counts Login items that did not become a profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneratedCredentials {
    /// Alias and exact origins for each written profile.
    pub aliases: Vec<AliasSummary>,
    /// Login items with no usable alias or no exact HTTPS origin.
    pub skipped: usize,
}

#[derive(Deserialize)]
struct ListedItem {
    title: String,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    urls: Vec<ListedUrl>,
}

#[derive(Deserialize)]
struct ListedUrl {
    #[serde(default)]
    href: String,
}

struct SelectedProfile {
    alias: Alias,
    origins: Vec<Origin>,
    fields: Vec<(FieldName, Locator)>,
}

enum ItemChoice {
    Skip,
    Take(SelectedProfile),
}

impl OnePasswordCli {
    /// Write a private profile file from Login items in one vault.
    ///
    /// The list includes titles and website URLs. It does not read secret values.
    /// Every Login item with a usable title becomes a profile. A website becomes an
    /// exact HTTPS origin. A Login item with no website is still written, with an
    /// empty origin list. The file is replaced only after it validates.
    /// On Unix the mode is `0600`.
    ///
    /// At most 32 profiles are written. A list longer than 128 items is rejected.
    /// Use a vault that holds only agent logins.
    pub async fn write_credentials_file(
        &self,
        vault: &str,
        path: &Path,
    ) -> Result<GeneratedCredentials, LockboxError> {
        validate_op_path_segment(vault)?;
        let stdout = self.list_login_json(vault).await?;
        let (body, skipped) = profiles_from_json(vault, &stdout)?;
        drop(stdout);

        let mut providers = ProviderRegistry::new();
        providers.register(Arc::new(self.clone()))?;
        profiles::write_validated_profile_file(path, &providers, &body)?;
        let lockbox = Lockbox::load(path, providers)?;
        Ok(GeneratedCredentials {
            aliases: lockbox.aliases(),
            skipped,
        })
    }

    async fn list_login_json(&self, vault: &str) -> Result<Vec<u8>, LockboxError> {
        let mut command = Command::new(&self.binary);
        command
            .arg("item")
            .arg("list")
            .arg("--categories")
            .arg("Login")
            .arg("--vault")
            .arg(vault)
            .arg("--format")
            .arg("json")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        inherit_environment(&mut command);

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

        let operation = async {
            let (output, failure_text) =
                read_streams(stdout, stderr, LIST_MAX_OUTPUT_BYTES).await?;
            let status = child
                .wait()
                .await
                .map_err(|_| LockboxError::ProviderUnavailable)?;
            if !status.success() {
                return Err(classify_provider_failure(&failure_text));
            }
            if output.is_empty() || output.len() > LIST_MAX_OUTPUT_BYTES {
                return Err(LockboxError::InvalidOutput);
            }
            Ok(output)
        };

        match tokio::time::timeout(self.timeout, operation).await {
            Ok(Ok(output)) => Ok(output),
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

fn profiles_from_json(vault: &str, bytes: &[u8]) -> Result<(String, usize), LockboxError> {
    let items: Vec<ListedItem> =
        serde_json::from_slice(bytes).map_err(|_| LockboxError::InvalidOutput)?;
    if items.len() > MAX_LISTED_ITEMS {
        return Err(LockboxError::TooManyProfiles);
    }

    let mut skipped = 0;
    let mut selected = Vec::new();
    let mut aliases = BTreeSet::new();
    for item in items {
        match select_item(vault, &item) {
            ItemChoice::Skip => skipped += 1,
            ItemChoice::Take(profile) => {
                if !aliases.insert(profile.alias.clone()) {
                    return Err(LockboxError::DuplicateAlias);
                }
                selected.push(profile);
            }
        }
    }
    if selected.is_empty() {
        return Err(LockboxError::NothingToGenerate);
    }
    if selected.len() > MAX_PROFILES {
        return Err(LockboxError::TooManyProfiles);
    }
    selected.sort_by(|left, right| left.alias.cmp(&right.alias));
    Ok((render_profiles(&selected)?, skipped))
}

fn select_item(vault: &str, item: &ListedItem) -> ItemChoice {
    if item
        .category
        .as_deref()
        .is_some_and(|category| !category.eq_ignore_ascii_case("login"))
    {
        return ItemChoice::Skip;
    }
    let Some(alias) = alias_from_title(&item.title) else {
        return ItemChoice::Skip;
    };
    if validate_op_path_segment(&item.title).is_err() {
        return ItemChoice::Skip;
    }

    let mut origins = BTreeSet::new();
    for url in &item.urls {
        if url.href.is_empty() {
            continue;
        }
        if let Ok(origin) = Origin::from_url(&url.href) {
            origins.insert(origin);
        }
    }
    if origins.len() > MAX_ORIGINS {
        origins = origins.into_iter().take(MAX_ORIGINS).collect();
    }

    let Ok(fields) = build_login_locators(vault, &item.title, &["username", "password"]) else {
        return ItemChoice::Skip;
    };
    ItemChoice::Take(SelectedProfile {
        alias,
        origins: origins.into_iter().collect(),
        fields,
    })
}

fn alias_from_title(title: &str) -> Option<Alias> {
    let mut alias = String::new();
    for character in title.chars() {
        if character.is_ascii_alphanumeric() {
            alias.push(character.to_ascii_lowercase());
        } else if !alias.is_empty() && !alias.ends_with('-') {
            alias.push('-');
        }
    }
    if alias.ends_with('-') {
        alias.pop();
    }
    Alias::parse(&alias).ok()
}

fn render_profiles(profiles: &[SelectedProfile]) -> Result<String, LockboxError> {
    let mut body = String::new();
    for (index, profile) in profiles.iter().enumerate() {
        if index > 0 {
            body.push('\n');
        }
        body.push_str("[[profile]]\n");
        body.push_str("alias = ");
        push_toml_string(&mut body, profile.alias.as_str())?;
        body.push('\n');
        body.push_str("provider = \"onepassword\"\n");
        body.push_str("origins = [");
        for (origin_index, origin) in profile.origins.iter().enumerate() {
            if origin_index > 0 {
                body.push_str(", ");
            }
            push_toml_string(&mut body, origin.as_str())?;
        }
        body.push_str("]\n\n[profile.fields]\n");
        for (name, locator) in &profile.fields {
            body.push_str(name.as_str());
            body.push_str(" = ");
            push_toml_string(&mut body, locator.as_str())?;
            body.push('\n');
        }
    }
    Ok(body)
}

fn push_toml_string(out: &mut String, value: &str) -> Result<(), LockboxError> {
    if value.chars().any(char::is_control) {
        return Err(LockboxError::InvalidProfileFile);
    }
    out.push('"');
    for character in value.chars() {
        if character == '\\' || character == '"' {
            out.push('\\');
        }
        out.push(character);
    }
    out.push('"');
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alias_from_title_is_lowercase_and_hyphenated() {
        assert_eq!(
            alias_from_title("GitHub.com Login").unwrap().as_str(),
            "github-com-login"
        );
        assert_eq!(alias_from_title("My Login!!").unwrap().as_str(), "my-login");
        assert!(alias_from_title("!!!").is_none());
        assert!(alias_from_title(&"a".repeat(33)).is_none());
    }

    #[test]
    fn json_builds_exact_origins_and_drops_extra_fields() {
        let json = br#"
[
  {
    "title": "GitHub",
    "category": "LOGIN",
    "additional_information": "marker-username@example.com",
    "fields": [{"value": "marker-password"}],
    "urls": [
      {"href": "https://github.com/login"},
      {"href": "https://github.com/settings?next=1"},
      {"href": "http://github.com/insecure"}
    ]
  },
  {"title": "Notes", "category": "LOGIN"},
  {"title": "Http Only", "category": "LOGIN", "urls": [{"href": "http://example.com"}]},
  {"title": "Note", "category": "SECURE_NOTE", "urls": [{"href": "https://example.com"}]}
]
"#;
        let (body, skipped) = profiles_from_json("Test", json).unwrap();
        assert_eq!(skipped, 1);
        assert!(body.contains("alias = \"github\""));
        assert!(body.contains("alias = \"notes\""));
        assert!(body.contains("origins = []"));
        assert!(body.contains("https://github.com"));
        assert!(!body.contains("/login"));
        assert!(!body.contains("http://"));
        assert!(!body.contains("marker-"));
    }

    #[test]
    fn duplicate_aliases_fail_before_a_file_exists() {
        let json = br#"
[
  {"title": "GitHub", "category": "LOGIN", "urls": [{"href": "https://github.com"}]},
  {"title": "github", "category": "LOGIN", "urls": [{"href": "https://example.com"}]}
]
"#;
        assert_eq!(
            profiles_from_json("Test", json).unwrap_err(),
            LockboxError::DuplicateAlias
        );
    }

    #[test]
    fn empty_and_oversized_lists_fail() {
        assert_eq!(
            profiles_from_json("Test", br"[]").unwrap_err(),
            LockboxError::NothingToGenerate
        );
        let (body, skipped) =
            profiles_from_json("Test", br#"[{"title":"GitHub","category":"LOGIN"}]"#).unwrap();
        assert_eq!(skipped, 0);
        assert!(body.contains("alias = \"github\""));
        assert!(body.contains("origins = []"));
        let mut items = Vec::new();
        for index in 0..33 {
            items.push(format!(
                r#"{{"title":"Item {index}","category":"LOGIN","urls":[{{"href":"https://h{index}.example"}}]}}"#
            ));
        }
        let json = format!("[{}]", items.join(","));
        assert_eq!(
            profiles_from_json("Test", json.as_bytes()).unwrap_err(),
            LockboxError::TooManyProfiles
        );
    }

    #[test]
    fn item_with_too_many_origins_keeps_the_origin_limit() {
        let mut urls = Vec::new();
        for index in 0..17 {
            urls.push(format!(r#"{{"href":"https://h{index}.example"}}"#));
        }
        let json = format!(
            r#"[{{"title":"Wide","category":"LOGIN","urls":[{}]}}]"#,
            urls.join(",")
        );
        let (body, skipped) = profiles_from_json("Test", json.as_bytes()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(body.matches("https://h").count(), MAX_ORIGINS);
    }

    #[cfg(unix)]
    fn fake_op(script: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("op");
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        (directory, path)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn writes_a_private_file_and_hides_list_metadata() {
        use std::os::unix::fs::PermissionsExt;

        let (_op_dir, op_path) = fake_op(
            r#"#!/bin/sh
test "$1" = "item" || exit 2
test "$2" = "list" || exit 3
test "$3" = "--categories" || exit 4
test "$4" = "Login" || exit 5
test "$5" = "--vault" || exit 6
test "$6" = "Test" || exit 7
test "$7" = "--format" || exit 8
test "$8" = "json" || exit 9
cat <<'EOF'
[
  {
    "title": "GitHub",
    "category": "LOGIN",
    "additional_information": "marker-username@example.com",
    "fields": [{"value": "marker-password"}],
    "urls": [{"href": "https://github.com/login"}]
  },
  {"title": "Notes", "category": "LOGIN"}
]
EOF
"#,
        );
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("credentials.toml");
        std::fs::write(&output, "keep-me\n").unwrap();
        std::fs::set_permissions(&output, std::fs::Permissions::from_mode(0o600)).unwrap();

        let generated = OnePasswordCli::new(op_path)
            .write_credentials_file("Test", &output)
            .await
            .unwrap();
        let text = std::fs::read_to_string(&output).unwrap();
        let debug = format!("{generated:?}");

        assert_eq!(generated.aliases.len(), 2);
        assert_eq!(generated.aliases[0].alias.as_str(), "github");
        assert_eq!(
            generated.aliases[0].origins[0].as_str(),
            "https://github.com"
        );
        assert_eq!(generated.aliases[1].alias.as_str(), "notes");
        assert!(generated.aliases[1].origins.is_empty());
        assert_eq!(generated.skipped, 0);
        assert!(!text.contains("keep-me"));
        assert!(!text.contains("marker-"));
        assert!(!debug.contains("op://"));
        assert!(!debug.contains("marker-"));
        let mode = std::fs::metadata(&output).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(!output.with_extension("toml.tmp").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn list_failure_keeps_the_existing_file() {
        use std::os::unix::fs::PermissionsExt;

        let (_op_dir, op_path) = fake_op(
            r#"#!/bin/sh
printf '%s\n' '"MarkerVault" isn'"'"'t a vault in this account.' >&2
exit 1
"#,
        );
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("credentials.toml");
        std::fs::write(&output, "keep-me\n").unwrap();
        std::fs::set_permissions(&output, std::fs::Permissions::from_mode(0o600)).unwrap();

        let error = OnePasswordCli::new(op_path)
            .write_credentials_file("Test", &output)
            .await
            .unwrap_err();
        assert_eq!(error, LockboxError::VaultNotFound);
        assert!(!error.to_string().contains("MarkerVault"));
        assert_eq!(std::fs::read_to_string(&output).unwrap(), "keep-me\n");
    }
}
