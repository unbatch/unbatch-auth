#[cfg(feature = "local")]
pub mod local;

#[cfg(feature = "totp")]
pub mod totp;

#[cfg(feature = "oidc")]
pub mod oidc;

#[cfg(feature = "ldap")]
pub mod ldap;

#[cfg(feature = "kz")]
pub mod kz;
