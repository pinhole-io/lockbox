#[cfg(feature = "onepassword")]
mod onepassword;

#[cfg(feature = "onepassword")]
pub use onepassword::OnePasswordCli;
