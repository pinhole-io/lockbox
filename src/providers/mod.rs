#[cfg(feature = "onepassword")]
mod onepassword;

#[cfg(feature = "onepassword")]
pub use onepassword::{GeneratedCredentials, OnePasswordCli, build_login_locators};
