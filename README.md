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

## Security

- Bind each profile to the smallest possible set of exact origins.
- Use a dedicated vault for agent credentials.
- Approve credential use for each alias and origin.
- Never expose `ResolvedProfile` values to a model or a tool result.
