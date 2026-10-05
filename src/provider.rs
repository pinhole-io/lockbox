use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use secrecy::SecretString;

use crate::{Locator, LockboxError, ProviderId};

/// One source of secret values.
#[async_trait]
pub trait SecretProvider: Send + Sync {
    fn id(&self) -> ProviderId;

    /// Validate a provider locator before a profile can be used.
    fn validate_locator(&self, locator: &str) -> Result<(), LockboxError>;

    /// Resolve one validated locator.
    async fn read(&self, locator: &Locator) -> Result<SecretString, LockboxError>;
}

/// Providers available to one [`crate::Lockbox`].
#[derive(Clone, Default)]
pub struct ProviderRegistry {
    providers: BTreeMap<ProviderId, Arc<dyn SecretProvider>>,
}

impl ProviderRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, provider: Arc<dyn SecretProvider>) -> Result<(), LockboxError> {
        let id = provider.id();
        if self.providers.contains_key(&id) {
            return Err(LockboxError::InvalidProfileFile);
        }
        self.providers.insert(id, provider);
        Ok(())
    }

    pub(crate) fn get(
        &self,
        provider: ProviderId,
    ) -> Result<Arc<dyn SecretProvider>, LockboxError> {
        self.providers
            .get(&provider)
            .cloned()
            .ok_or(LockboxError::ProviderUnavailable)
    }
}

#[cfg(any(test, feature = "test-util"))]
pub mod test_util {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use secrecy::{ExposeSecret, SecretString};

    use super::SecretProvider;
    use crate::{Locator, LockboxError, ProviderId};

    /// An in-memory provider for host tests.
    #[derive(Clone, Default)]
    pub struct MemoryProvider {
        values: Arc<Mutex<BTreeMap<String, SecretString>>>,
        reads: Arc<AtomicUsize>,
    }

    impl MemoryProvider {
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        pub fn insert(&self, locator: impl Into<String>, value: impl Into<String>) {
            if let Ok(mut values) = self.values.lock() {
                values.insert(locator.into(), SecretString::from(value.into()));
            }
        }

        #[must_use]
        pub fn read_count(&self) -> usize {
            self.reads.load(Ordering::Acquire)
        }
    }

    #[async_trait]
    impl SecretProvider for MemoryProvider {
        fn id(&self) -> ProviderId {
            ProviderId::OnePassword
        }

        fn validate_locator(&self, locator: &str) -> Result<(), LockboxError> {
            if locator.is_empty() || locator.chars().any(char::is_control) {
                Err(LockboxError::InvalidLocator)
            } else {
                Ok(())
            }
        }

        async fn read(&self, locator: &Locator) -> Result<SecretString, LockboxError> {
            self.reads.fetch_add(1, Ordering::AcqRel);
            let values = self
                .values
                .lock()
                .map_err(|_| LockboxError::ProviderUnavailable)?;
            let value = values
                .get(locator.as_str())
                .ok_or(LockboxError::ProviderUnavailable)?;
            Ok(SecretString::from(value.expose_secret().to_string()))
        }
    }
}
