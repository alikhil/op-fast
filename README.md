# op-fast

A local cache for 1Password CLI secret references. The first read calls `op`. Repeated reads within the TTL use the OS keyring. The default TTL is one day. The cache is available to local processes with access to that keyring, including while 1Password is locked.

## Install this fork

From the checkout, with Rust and 1Password CLI installed:

```sh
cargo install --path . --locked
op account list
```

Set `account` in `~/.config/op-fast/config.toml` to your 1Password account ID or sign-in address, or set `OP_ACCOUNT` in the environment. Without an explicit account, requests go directly to the CLI. Service-account and Connect sessions also bypass this local cache.

Use `op-fast read`, `inject`, or `run` for cached references. Other subcommands such as `item get` are forwarded to `op`. Unsupported flags on the three implemented commands may require calling `op` directly.

### read

Read a secret reference:

```bash
# Read a password
op-fast read op://app-prod/db/password

# With variable substitution
VAULT=prod op-fast read 'op://$VAULT/db/password'

# Save to file (default mode: 600)
op-fast read -o ./key.pem op://app-prod/ssh/private-key

# Custom file mode
op-fast read -o ./key.pem --file-mode 644 op://app-prod/ssh/private-key
```

### inject

Inject secrets into a config template:

```bash
# From stdin
echo 'password: {{ op://app-prod/db/password }}' | op-fast inject

# From file to file
op-fast inject -i config.yml.tpl -o config.yml

# With environment variables
echo 'db: op://$ENV/db/password' | ENV=prod op-fast inject

# Custom output file mode
op-fast inject -i config.yml.tpl -o config.yml --file-mode 600
```

Supports two secret reference syntaxes:
- `{{ op://vault/item/field }}` (enclosed)
- `op://vault/item/field` (unenclosed)

### run

Pass secrets as environment variables to a process:

```bash
# With environment variable
DB_PASSWORD='op://app-prod/db/password' op-fast run -- printenv DB_PASSWORD
# Output: <concealed by 1Password>

# With env file
echo 'DB_PASSWORD=op://app-dev/db/password' > .env
op-fast run --env-file .env -- printenv DB_PASSWORD

# Switch environments with variables
cat .env
# DB_PASSWORD=op://$APP_ENV/db/password

APP_ENV=prod op-fast run --env-file .env -- printenv DB_PASSWORD

# Show secrets without masking
DB_PASSWORD='op://app-prod/db/password' op-fast run --no-masking -- printenv DB_PASSWORD
```

### store

Manage the `op-fast` store (OS keyring + cache metadata):

```bash
# List all cached secrets
op-fast store list

# Clear a specific secret
op-fast store clear 'op://vault/item/field'

# Clear all cached secrets
op-fast store clear
```

### Passthrough

Any unrecognized command is passed through to the real `op` binary:

```bash
op-fast item list  # => op item list
op-fast vault list # => op vault list
op-fast whoami     # => op whoami
```

You can even add an alias to your shell profile:

```bash
alias op=op-fast
```

## Configuration

Configuration file: `~/.config/op-fast/config.toml`

```toml
account = "your-account-id"

# Default TTL for cached secrets (default: 1day)
default_ttl = "1day"

# Per-secret TTL patterns (glob syntax)
[ttl]
"op://prod/*" = "1hour"
"op://dev/*" = "7days"
"op://*/ssh/*" = "30days"
```

Overlapping TTL patterns are matched in lexical order. The first match wins. A zero TTL or an OTP attribute bypasses cache reads and writes. Entries from older, unscoped versions are ignored and can be removed with `op-fast store clear`. That command clears all accounts in the store. A clear with a reference applies to the selected account.

### Environment Variables

| Variable | Description |
|----------|-------------|
| `OP_ACCOUNT` | Select the CLI account and override the configured account |
| `OP_FAST_COMMAND` | Path to the original CLI binary |
| `OP_FAST_CONFIG` | Custom config file path |
| `OP_FAST_STORE_DIR` | Custom cache directory |
| `OP_FAST_DEFAULT_TTL` | Override default TTL (e.g., `12h`, `1day`) |

### TTL Format

Human-readable duration format:
- `30s` - 30 seconds
- `5m` - 5 minutes
- `1h` - 1 hour
- `1day` - 1 day
- `1w` - 1 week

## Storage and verification

LMDB stores references, account identifiers, timestamps and TTLs. The OS keyring holds the values. On a batch miss, one `op inject` call fetches all missing fields. Use `--force` when replacing an output file. New output files default to mode `0600`.

Run `cargo test --locked` for unit tests. On a machine with a working native keyring, run `python3 tests/cache_smoke.py ~/.cargo/bin/op-fast` for a cross-process check using a fake CLI and disposable credentials.

## Credits

Based on [cometkim/op-fast](https://github.com/cometkim/op-fast). Chris Herold contributed the upstream [file permissions fix](https://github.com/cometkim/op-fast/pull/17) and [batch parsing fix](https://github.com/cometkim/op-fast/pull/18).

## License

MIT
