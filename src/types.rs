use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer};
use url::{Host, Url};

use crate::LockboxError;

const MAX_ALIAS_BYTES: usize = 32;
const MAX_FIELD_NAME_BYTES: usize = 128;
const MAX_ORIGIN_BYTES: usize = 2_048;

/// A model-visible credential profile name.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Alias(String);

impl Alias {
    pub fn parse(raw: &str) -> Result<Self, LockboxError> {
        if raw.is_empty()
            || raw.len() > MAX_ALIAS_BYTES
            || !raw
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(LockboxError::InvalidAlias);
        }
        Ok(Self(raw.to_string()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Alias {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("Alias").field(&self.0).finish()
    }
}

impl fmt::Display for Alias {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A canonical HTTPS origin.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Origin(String);

impl Origin {
    /// Parse a configured origin. Paths, queries, and fragments are rejected.
    pub fn parse_exact(raw: &str) -> Result<Self, LockboxError> {
        if raw.len() > MAX_ORIGIN_BYTES {
            return Err(LockboxError::InvalidOrigin);
        }
        let parsed = Url::parse(raw).map_err(|_| LockboxError::InvalidOrigin)?;
        if parsed.path() != "/"
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || raw.contains('?')
            || raw.contains('#')
        {
            return Err(LockboxError::InvalidOrigin);
        }
        Self::from_parsed(&parsed)
    }

    /// Extract and canonicalize the origin from a full URL.
    pub fn from_url(raw: &str) -> Result<Self, LockboxError> {
        if raw.len() > 4_096 {
            return Err(LockboxError::InvalidOrigin);
        }
        let parsed = Url::parse(raw).map_err(|_| LockboxError::InvalidOrigin)?;
        Self::from_parsed(&parsed)
    }

    fn from_parsed(parsed: &Url) -> Result<Self, LockboxError> {
        if parsed.scheme() != "https"
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(LockboxError::InvalidOrigin);
        }
        let host = parsed.host().ok_or(LockboxError::InvalidOrigin)?;
        let host = canonical_host(host)?;
        let mut value = format!("https://{host}");
        if let Some(port) = parsed.port()
            && port != 443
        {
            value.push(':');
            value.push_str(&port.to_string());
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

fn canonical_host(host: Host<&str>) -> Result<String, LockboxError> {
    match host {
        Host::Domain(domain) => {
            let canonical = domain.trim_end_matches('.').to_ascii_lowercase();
            if canonical.is_empty() || canonical.contains('*') {
                return Err(LockboxError::InvalidOrigin);
            }
            Ok(canonical)
        }
        Host::Ipv4(address) => Ok(address.to_string()),
        Host::Ipv6(address) => Ok(format!("[{address}]")),
    }
}

/// A name that Jev can select without seeing its value.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FieldName(String);

impl FieldName {
    pub fn parse(raw: &str) -> Result<Self, LockboxError> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_FIELD_NAME_BYTES
            || trimmed.chars().any(char::is_control)
        {
            return Err(LockboxError::InvalidFieldName);
        }
        Ok(Self(trimmed.to_string()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for FieldName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A registered secret-provider kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ProviderId {
    OnePassword,
}

impl ProviderId {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OnePassword => "onepassword",
        }
    }
}

impl fmt::Display for ProviderId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for ProviderId {
    type Err = LockboxError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "onepassword" => Ok(Self::OnePassword),
            _ => Err(LockboxError::ProviderUnavailable),
        }
    }
}

impl<'de> Deserialize<'de> for ProviderId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::from_str(&raw).map_err(serde::de::Error::custom)
    }
}

/// A provider-specific secret location.
///
/// Its `Debug` output is always redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct Locator(String);

impl Locator {
    pub(crate) fn validated(raw: String) -> Self {
        Self(raw)
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Locator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Locator([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alias_is_bounded_and_plain() {
        assert_eq!(
            Alias::parse("github-login").unwrap().as_str(),
            "github-login"
        );
        assert!(Alias::parse("GitHub").is_err());
        assert!(Alias::parse("").is_err());
        assert!(Alias::parse(&"a".repeat(33)).is_err());
    }

    #[test]
    fn origin_is_canonical_and_exact() {
        assert_eq!(
            Origin::parse_exact("https://EXAMPLE.com.:443")
                .unwrap()
                .as_str(),
            "https://example.com"
        );
        assert_eq!(
            Origin::from_url("https://example.com:8443/login?q=1")
                .unwrap()
                .as_str(),
            "https://example.com:8443"
        );
        assert!(Origin::parse_exact("http://example.com").is_err());
        assert!(Origin::parse_exact("https://example.com/login").is_err());
        assert!(Origin::parse_exact("https://user@example.com").is_err());
        assert!(Origin::parse_exact("https://*.example.com").is_err());
        assert_eq!(
            Origin::parse_exact("https://bücher.example")
                .unwrap()
                .as_str(),
            "https://xn--bcher-kva.example"
        );
    }

    #[test]
    fn locator_debug_is_redacted() {
        let locator = Locator::validated("marker-locator".to_string());
        let debug = format!("{locator:?}");
        assert!(!debug.contains("marker-locator"));
    }
}
