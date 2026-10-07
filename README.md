# Lockbox

`lockbox` resolves named credential profiles for exact HTTPS origins.

The caller sees profile aliases and origins. Secret locators and values stay
inside the trusted host process.

## Profile file

Create a private file:

```toml
[[profile]]
alias = "github"
provider = "onepassword"
origins = ["https://github.com"]

[profile.fields]
username = "op://Agents/GitHub/username"
password = "op://Agents/GitHub/password"
```

On Unix, set mode `0600`:

```bash
chmod 600 credentials.toml
export CHARLOTTE_CREDENTIALS_FILE="$PWD/credentials.toml"
```

## 1Password

Install the `op` CLI. Enable the desktop app integration under
**Settings → Developer → Integrate with 1Password CLI**.

`OnePasswordCli` sends each secret reference through standard input. It does
not put references or values in process arguments, logs, or errors.

## Test the integration

The example resolves one profile through the real `op` CLI. It prints only
origins and field names. It never prints secret references or values.

1. Create the private profile file shown above.
2. Unlock the 1Password desktop app.
3. Run:

```bash
cargo run --example onepassword -- \
  ./credentials.toml \
  github \
  https://github.com/login
```

The requested URL must match one configured origin. The desktop app can ask
you to approve the `op` request.

## Provision placeholders

Hosts (for example factory `ensure_credential`) can call
`OnePasswordCli::create_login_placeholders` to create a Login item with
`changeme` field values, then `Lockbox::upsert_profile_file` to append the
profile. Locators stay in the host process. Models never see them.

## Security

- Bind each profile to the smallest possible set of exact origins.
- Use a dedicated vault for agent credentials.
- Approve credential use for each alias and origin.
- Never expose `ResolvedProfile` values to a model or a tool result.
