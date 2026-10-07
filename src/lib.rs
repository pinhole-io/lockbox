//! Origin-bound credential profiles with pluggable secret providers.
//!
//! Callers give models a bounded profile alias. The host resolves that alias
//! only after approval and only for an exact configured HTTPS origin.

mod error;
mod lockbox;
mod profiles;
mod provider;
mod types;

pub mod providers;

pub use error::LockboxError;
pub use lockbox::{AliasSummary, Lockbox, ResolvedProfile};
#[cfg(any(test, feature = "test-util"))]
pub use provider::test_util::MemoryProvider;
pub use provider::{ProviderRegistry, SecretProvider};
#[cfg(feature = "onepassword")]
pub use providers::build_login_locators;
pub use types::{Alias, FieldName, Locator, Origin, ProviderId};
