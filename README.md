# Lockbox

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust edition 2024](https://img.shields.io/badge/rust-edition%202024-orange.svg)](Cargo.toml)
[![Rust 1.100.1](https://img.shields.io/badge/rust-1.100.1-orange.svg)](Cargo.toml)

**Origin-bound credential profiles.** A host resolves a profile alias for one exact HTTPS origin. The caller sees aliases and origins. Secret locators and values stay in the host process.

[Quick start](#quick-start) · [Profile file](#profile-file) · [1Password](#1password) · [Security](#security)

Writing: [Show the model an alias. Never show it the secret.](https://blog.nyoung.dev/posts/the-model-should-never-see-the-secret/)

Release `1.0.0`.

## Contents

- [Requirements](#requirements)
- [Install](#install)
- [Quick start](#quick-start)
- [Profile file](#profile-file)
- [Generate a profile file](#generate-a-profile-file)
- [1Password](#1password)
- [Library](#library)
- [Limits](#limits)
- [Cargo features](#cargo-features)
- [Security](#security)
- [Troubleshooting](#troubleshooting)
- [Development](#development)
- [License](#license)

## Requirements

- Rust 1.100.1. `rust-toolchain.toml` pins the channel.
- The 1Password CLI, `op`, when you use the default provider.
- The 1Password desktop app, with **Settings → Developer → Integrate with 1Password CLI** enabled.

## Install

There is no crates.io package. Add the crate from git:

```toml
[dependencies]
lockbox = { git = "https://github.com/pinhole-io/lockbox" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Clone and test this repository:

```bash
git clone https://github.com/pinhole-io/lockbox.git
cd lockbox
cargo test
```

## Quick start

**Warning:** Do not commit a profile file. It holds secret locators. On Unix the file mode must be `0600`.

1. Generate a profile file, or write one by hand. See [Generate a profile file](#generate-a-profile-file).
2. Unlock the 1Password desktop app.
3. Run the example. It prints origins and field names. It does not print locators or values.

```bash
cargo run --example onepassword -- \
  ./credentials.toml \
  github \
  https://github.com/login
```

Pass a URL when the profile has a website. The URL origin must match that list. Omit the URL when the profile has no website. The desktop app can ask you to approve the `op` request.

```bash
cargo run --example onepassword -- \
  ./credentials.toml \
  github
```

## Profile file

```toml
[[profile]]
alias = "github"
provider = "onepassword"
origins = ["https://github.com"]

[profile.fields]
username = "op://Vault/Item/username"
password = "op://Vault/Item/password"
```

| Rule | Limit |
| --- | --- |
| Alias | Lowercase letters, digits, and `-`. At most 32 bytes. |
| Origin | Exact `https` origin. No user info, path, query, or fragment. |
| Provider | `onepassword` |
| Fields | 1 to 8 |
| Origins | 0 to 16. An empty list means the Login item has no website. |
| Profiles | 1 to 32 |
| File size | At most 64 KiB |

Unknown TOML fields are rejected. A group-readable file returns `UnsafeProfilePermissions` on Unix.

Write the file by hand with mode `0600`:

```bash
chmod 600 credentials.toml
```

## Generate a profile file

**Warning:** The command writes every usable Login item in the vault. Use a vault that holds only agent logins. The command replaces the profile file.

The command runs `op item list`. It reads titles and website URLs. It does not read secret values.

- The command lists every Login item in the vault.
- The item title becomes the `op://` path.
- The alias is the title in lowercase. Spaces and other characters become `-`.
- Each website URL becomes an exact `https` origin. A path, query, or fragment is dropped.
- A Login item with no website is still written. Its origin list is empty.
- Each Login item gets `username` and `password` locators.
- More than 32 profiles, or more than 128 listed items, fails. The old file stays in place.
- On Unix the new file mode is `0600`.
- List output is capped at 256 KiB.

```bash
cargo run --example generate -- \
  ./credentials.toml \
  Agents
```

The command prints aliases and origins. It also prints how many Login items were skipped.

## 1Password

`OnePasswordCli` sends each secret reference through standard input. It does not put references or values in process arguments, logs, or errors.

The provider runs `op` with a 90 second timeout. Output is capped at 16 KiB. The child environment keeps `PATH`, `HOME`, `XDG_RUNTIME_DIR`, `OP_ACCOUNT`, `DISPLAY`, and `WAYLAND_DISPLAY`.

A host can create a Login item with placeholder field values:

```rust
let fields = client
    .create_login_placeholders("Vault", "GitHub", &["username", "password"], "https://github.com")
    .await?;
```

The placeholder value is `changeme`. Locators stay in the host. `Lockbox::upsert_profile_file` appends the profile when the alias is new. The rewrite stays mode `0600`.

## Library

```rust
use std::sync::Arc;

use lockbox::providers::OnePasswordCli;
use lockbox::ProviderRegistry;
use lockbox::Lockbox;

async fn demo() -> Result<(), lockbox::LockboxError> {
    let mut providers = ProviderRegistry::new();
    providers.register(Arc::new(OnePasswordCli::default()))?;
    let lockbox = Lockbox::load("credentials.toml".as_ref(), providers)?;
    let resolved = lockbox.resolve("github", "https://github.com/login").await?;
    let _ = resolved.fields;
    Ok(())
}
```

`aliases` returns the alias and the origins. That summary is safe to show. `ResolvedProfile` debug output lists field names and hides values.

`resolve` checks the requested URL origin before it calls the provider. A mismatch returns `OriginNotAllowed`. A profile with an empty origin list is not read for a URL. `resolve_unbound` reads that profile. A profile that has origins is not read by `resolve_unbound`.

## Limits

Errors are `LockboxError`. An error string never includes a locator or a secret value.

| Error | When |
| --- | --- |
| `InvalidAlias` | The alias is empty, too long, or has another character |
| `InvalidOrigin` | The origin is not an exact HTTPS origin |
| `InvalidLocator` | The provider rejected the locator |
| `InvalidProfileFile` | The file is missing, too large, or not valid TOML |
| `UnsafeProfilePermissions` | Unix mode allows group or world access |
| `NothingToGenerate` | The vault has no usable Login item |
| `DuplicateAlias` | Two item titles make the same alias |
| `TooManyProfiles` | More than 32 profiles, or more than 128 listed items |
| `UnknownAlias` | The alias is not in the file |
| `OriginNotAllowed` | The URL origin is not on that profile |
| `ProviderUnavailable` | That provider is not registered |
| `Denied` | The provider denied the read |
| `Timeout` | The provider exceeded its time limit |

## Cargo features

| Feature | Default | Purpose |
| --- | --- | --- |
| `onepassword` | yes | `OnePasswordCli` and `op://` locators |
| `test-util` | no | `MemoryProvider` for tests. Do not enable it in a host build. |

```bash
cargo test
cargo test --features test-util
```

## Security

- Bind each profile to the smallest set of exact origins.
- Use a dedicated vault for agent credentials.
- Approve credential use for each alias and origin.
- Check the requested origin before a provider call.
- Do not pass `ResolvedProfile` values to a model or a tool result.
- Do not invoke a provider through a shell of your own. Use `OnePasswordCli`.
- Do not log a locator or a value.

A new provider implements `SecretProvider`. Keep locator checks inside that provider.

## Troubleshooting

| What you see | What to do |
| --- | --- |
| `credential profile file permissions are unsafe` | Run `chmod 600` on the profile file. |
| `no credential profile could be generated` | The vault has no Login item the command can use. |
| `credential aliases are not unique` | Rename one item. Two titles became the same alias. |
| `too many credential profiles` | Use a vault with at most 32 usable Login items. |
| `credential origin is not allowed` | The URL origin is not an exact entry in `origins`. |
| `credential provider is unavailable` | Register `OnePasswordCli` before `Lockbox::load`. |
| `op` cannot find the desktop app | Enable 1Password CLI integration and unlock the app. |
| The example prints nothing about values | That is the intended result. It prints names only. |

## Development

```bash
cargo fmt
cargo clippy --all-targets --all-features -- -D warnings
bash scripts/check-max-lines.sh
cargo test --all-features
```

Tests use `MemoryProvider` and fake executables. Do not put a real locator or a real secret in a test.

## License

The license is [MIT](LICENSE).

Keep the copyright notice and the permission notice in every copy.
