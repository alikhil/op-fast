use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::Stdio;

use anyhow::Result;
use clap::Parser;

use crate::template;

const MASK: &str = "<concealed by 1Password>";

#[derive(Debug, Parser)]
#[clap(
    about = "Pass secrets as environment variables to a process",
    long_about = "Pass secrets as environment variables to an application or script.

Scans environment variables for secret references, loads the corresponding
secrets from 1Password, then runs the provided command with the secrets
made available as environment variables.

Precedence order (highest to lowest):
  1. Environment files (--env-file)
  2. Shell environment variables

Secrets printed to stdout and stderr are concealed by default.
Use --no-masking to disable masking.",
    after_help = "Examples:
  Run with environment variable:
    DB_PASSWORD='op://app-prod/db/password' op-fast run -- printenv DB_PASSWORD

  Use an environment file:
    echo 'DB_PASSWORD=op://app-dev/db/password' > .env
    op-fast run --env-file .env -- printenv DB_PASSWORD

  Use variables to switch environments:
    cat .env
    DB_PASSWORD=op://$APP_ENV/db/password

    APP_ENV=prod op-fast run --env-file .env -- printenv DB_PASSWORD

  Show secrets without masking:
    DB_PASSWORD='op://app-prod/db/password' op-fast run --no-masking -- printenv DB_PASSWORD

  Run a subshell to expand variables:
    MY_VAR='op://vault/item/field' op-fast run --no-masking -- sh -c 'echo \"$MY_VAR\"'
"
)]
pub struct RunArgs {
    #[clap(
        long = "env-file",
        value_name = "FILE",
        help = "Environment file to load (can be specified multiple times)"
    )]
    pub env_files: Vec<PathBuf>,

    #[clap(
        long = "no-masking",
        help = "Disable masking of secrets on stdout and stderr"
    )]
    pub no_masking: bool,

    #[clap(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        help = "Command to run (use -- to separate flags)"
    )]
    pub command: Vec<String>,
}

pub fn execute(args: RunArgs) -> Result<()> {
    if args.command.is_empty() {
        anyhow::bail!("No command specified");
    }

    let mut env_vars: HashMap<String, String> = HashMap::new();

    for (key, value) in std::env::vars() {
        env_vars.insert(key, value);
    }

    for env_file in &args.env_files {
        if env_file.exists() {
            let contents = std::fs::read_to_string(env_file)?;
            for line in contents.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some((key, value)) = line.split_once('=') {
                    let key = key.trim();
                    let value = value.trim();
                    let value = value
                        .strip_prefix('"')
                        .and_then(|v| v.strip_suffix('"'))
                        .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
                        .unwrap_or(value);
                    env_vars.insert(key.to_string(), value.to_string());
                }
            }
        }
    }

    let expand = |value: &str| {
        if value.contains("op://") {
            subst::substitute(value, &env_vars).unwrap_or_else(|_| value.to_string())
        } else {
            value.to_owned()
        }
    };
    let command_args: Vec<_> = args.command.iter().map(|arg| expand(arg)).collect();
    let env_vars: HashMap<_, _> = env_vars
        .iter()
        .map(|(key, value)| (key.clone(), expand(value)))
        .collect();
    let mut all_refs: Vec<String> = Vec::new();

    for value in env_vars.values() {
        all_refs.extend(template::extract_references(value));
    }

    for arg in &command_args {
        all_refs.extend(template::extract_references(arg));
    }

    let references: Vec<String> = all_refs
        .into_iter()
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();

    let stored_values = crate::resolve::resolve(&references, true)?;
    let resolver = |ref_str: &str| stored_values.get(ref_str).cloned();

    let mut resolved_env: HashMap<String, String> = HashMap::new();
    for (key, value) in &env_vars {
        let substituted = template::substitute_references(value, resolver);
        resolved_env.insert(key.clone(), substituted);
    }

    let command_args: Vec<String> = command_args
        .iter()
        .map(|arg| template::substitute_references(arg, resolver))
        .collect();

    let (program, cmd_args) = command_args
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("Empty command"))?;

    let secrets: Vec<String> = stored_values.into_values().collect();

    if args.no_masking || secrets.iter().all(String::is_empty) {
        let status = std::process::Command::new(program)
            .args(cmd_args)
            .envs(&resolved_env)
            .status()?;
        std::process::exit(status.code().unwrap_or(1));
    }

    let mut child = std::process::Command::new(program)
        .args(cmd_args)
        .envs(&resolved_env)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let status = std::thread::scope(|scope| -> Result<_> {
        let out = scope.spawn(|| mask_stream(stdout, io::stdout().lock(), &secrets));
        let err = scope.spawn(|| mask_stream(stderr, io::stderr().lock(), &secrets));
        let status = child.wait()?;
        out.join().expect("stdout worker panicked")?;
        err.join().expect("stderr worker panicked")?;
        Ok(status)
    })?;
    std::process::exit(status.code().unwrap_or(1));
}

fn mask_stream(
    mut reader: impl Read,
    mut writer: impl Write,
    secrets: &[String],
) -> io::Result<()> {
    let mut patterns: Vec<_> = secrets
        .iter()
        .filter(|s| !s.is_empty())
        .map(String::as_bytes)
        .collect();
    patterns.sort_by_key(|s| std::cmp::Reverse(s.len()));
    let mut chunk = [0; 8192];
    let mut pending = Vec::new();
    loop {
        let count = reader.read(&mut chunk)?;
        pending.extend_from_slice(&chunk[..count]);
        let mut output = Vec::new();
        let mut offset = 0;
        while offset < pending.len() {
            let tail = &pending[offset..];
            // Retain a possible match across reads, including a longer secret
            // that starts with another cached value.
            if count > 0
                && patterns
                    .iter()
                    .any(|p| p.len() > tail.len() && p.starts_with(tail))
            {
                break;
            }
            if let Some(pattern) = patterns.iter().find(|p| tail.starts_with(p)) {
                output.extend_from_slice(MASK.as_bytes());
                offset += pattern.len();
            } else {
                output.push(tail[0]);
                offset += 1;
            }
        }
        writer.write_all(&output)?;
        writer.flush()?;
        pending.drain(..offset);
        if count == 0 {
            return Ok(());
        }
    }
}
