/// A bounded error that never contains a credential locator or value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LockboxError {
    #[error("credential alias is invalid")]
    InvalidAlias,
    #[error("credential field name is invalid")]
    InvalidFieldName,
    #[error("credential origin is invalid")]
    InvalidOrigin,
    #[error("credential locator is invalid")]
    InvalidLocator,
    #[error("credential profile file is invalid")]
    InvalidProfileFile,
    #[error("no credential profile could be generated")]
    NothingToGenerate,
    #[error("credential aliases are not unique")]
    DuplicateAlias,
    #[error("too many credential profiles")]
    TooManyProfiles,
    #[error("credential profile file permissions are unsafe")]
    UnsafeProfilePermissions,
    #[error("credential alias is unknown")]
    UnknownAlias,
    #[error("credential origin is not allowed")]
    OriginNotAllowed,
    #[error("credential provider is unavailable")]
    ProviderUnavailable,
    #[error("credential provider denied access")]
    Denied,
    #[error("credential vault was not found")]
    VaultNotFound,
    #[error("credential item was not found")]
    ItemNotFound,
    #[error("credential item already exists")]
    ItemAlreadyExists,
    #[error("credential field was not found")]
    FieldNotFound,
    #[error("credential provider timed out")]
    Timeout,
    #[error("credential provider returned invalid output")]
    InvalidOutput,
}
