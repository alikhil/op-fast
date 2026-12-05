use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Result, ensure};
use serde_json::{Value, json};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::command::{Subcommand, store::StoreSubcommand};
use crate::config::Config;

pub fn record(command: Option<&Subcommand>) {
    let path = env::var_os("OP_FAST_LOG_FILE")
        .map(PathBuf::from)
        .or_else(|| Config::current().ok()?.request_log.clone());
    if let Some(path) = path.filter(|p| !p.as_os_str().is_empty())
        && let Err(error) = append(&path, command)
    {
        eprintln!("op-fast: could not write request log: {error}");
    }
}

fn append(path: &Path, command: Option<&Subcommand>) -> Result<()> {
    ensure!(path.is_absolute(), "request log path must be absolute");
    if let Some(parent) = path.parent() {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    // These POSIX queries have no preconditions.
    let uid = unsafe { libc::geteuid() };
    let ppid = unsafe { libc::getppid() } as u32;
    ensure!(
        meta.is_file() && meta.uid() == uid && meta.mode() & 0o077 == 0 && meta.nlink() == 1,
        "request log must be a private regular file owned by the current user"
    );
    let event = json!({
        "timestamp": humantime::format_rfc3339_millis(SystemTime::now()).to_string(),
        "uid": uid, "pid": std::process::id(), "ppid": ppid,
        "cwd": env::current_dir().ok().map(|p| p.to_string_lossy().into_owned()),
        "callers": callers(ppid), "request": request(command)
    });
    let mut bytes = serde_json::to_vec(&event)?;
    bytes.push(b'\n');
    file.lock()?;
    file.write_all(&bytes)?;
    Ok(())
}

fn callers(ppid: u32) -> Vec<Value> {
    let mut chain = Vec::new();
    let Ok(mut system) = System::new() else {
        return chain;
    };
    let mut next = Some(Pid::from_u32(ppid));
    while let Some(pid) = next.filter(|p| p.as_u32() > 1 && chain.len() < 4) {
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid]),
            false,
            ProcessRefreshKind::nothing().with_cmd(UpdateKind::OnlyIfNotSet),
        );
        let Some(process) = system.process(pid) else {
            break;
        };
        chain.push(json!({
            "pid": pid.as_u32(), "process": process.name().to_string_lossy(),
            "script": interpreter_script(process.cmd()),
        }));
        next = process.parent();
    }
    chain
}

// Only the interpreter's script operand is useful for attribution. Never log
// inline shell commands, interpreter expressions, or arguments to the script.
fn interpreter_script<S: AsRef<OsStr>>(argv: &[S]) -> Option<String> {
    let (program, args) = argv.split_first()?;
    let name = Path::new(program.as_ref()).file_name()?.to_str()?;
    let python = name
        .strip_prefix("python")
        .is_some_and(|version| version.chars().all(|c| c.is_ascii_digit() || c == '.'));
    if !python
        && !matches!(
            name,
            "bash" | "sh" | "zsh" | "dash" | "fish" | "node" | "ruby" | "perl"
        )
    {
        return None;
    }
    let mut args = args.iter().map(|s| s.as_ref().to_string_lossy());
    let mut arg = args.next()?;
    // Common shell invocation: bash -eu script.sh.
    if matches!(name, "bash" | "sh" | "dash" | "zsh") {
        while arg
            .strip_prefix('-')
            .is_some_and(|flags| !flags.is_empty() && flags.chars().all(|c| "eux".contains(c)))
        {
            arg = args.next()?;
        }
    }
    if arg == "--" {
        arg = args.next()?;
    }
    (!arg.starts_with('-') && !arg.is_empty()).then(|| arg.into_owned())
}

fn display_path(path: Option<&PathBuf>) -> Option<String> {
    path.map(|p| p.to_string_lossy().into_owned())
}

fn reference(raw: &str) -> &str {
    if raw.starts_with("op://") {
        raw.split('?').next().unwrap_or(raw)
    } else {
        "<redacted>"
    }
}

fn request(command: Option<&Subcommand>) -> Value {
    match command {
        Some(Subcommand::Read(a)) => json!({
            "command": "read",
            "reference": reference(&a.reference),
            "out_file": display_path(a.out_file.as_ref()),
            "file_mode": format!("{:04o}", a.file_mode),
            "force": a.force,
            "no_newline": a.no_newline,
        }),
        Some(Subcommand::Inject(a)) => json!({
            "command": "inject",
            "in_file": display_path(a.in_file.as_ref().or(a.file.as_ref())),
            "out_file": display_path(a.out_file.as_ref()),
            "file_mode": format!("{:04o}", a.file_mode),
            "force": a.force,
        }),
        Some(Subcommand::Run(a)) => json!({
            "command": "run",
            "program": a.command.first(),
            "script": interpreter_script(&a.command),
            "argument_count": a.command.len().saturating_sub(1),
            "env_files": a.env_files.iter().map(|p| p.to_string_lossy()).collect::<Vec<_>>(),
            "no_masking": a.no_masking,
        }),
        Some(Subcommand::Store(s)) => match &s.command {
            StoreSubcommand::List => json!({"command": "store list"}),
            StoreSubcommand::Clear { reference: r } => json!({
                "command": "store clear",
                "reference": r.as_deref().map(reference),
            }),
        },
        Some(Subcommand::Other(args)) => json!({
            "command": "passthrough",
            "argv": passthrough_args(args),
        }),
        None => match env::args_os().nth(1).as_deref().and_then(OsStr::to_str) {
            Some("--version" | "-V") => json!({"command":"version"}),
            Some("--help" | "-h") => json!({"command":"help"}),
            _ => json!({"command":"help or parse error"}),
        },
    }
}

fn passthrough_args(args: &[OsString]) -> Vec<String> {
    args.iter()
        .enumerate()
        .map(|(i, arg)| {
            let word = arg.to_str().unwrap_or("");
            let flag = word.split('=').next().unwrap_or("");
            if (i == 0
                && matches!(
                    word,
                    "item"
                        | "vault"
                        | "document"
                        | "account"
                        | "group"
                        | "user"
                        | "service-account"
                        | "whoami"
                        | "signin"
                        | "signout"
                        | "connect"
                        | "events-api"
                        | "plugin"
                ))
                || (i == 1
                    && matches!(
                        word,
                        "get" | "list" | "ls" | "create" | "edit" | "delete" | "move" | "share"
                    ))
            {
                word.to_owned()
            } else if matches!(
                flag,
                "--format"
                    | "--fields"
                    | "--vault"
                    | "--account"
                    | "--session"
                    | "--reveal"
                    | "--otp"
                    | "--help"
                    | "--tags"
                    | "--title"
                    | "--template"
                    | "--category"
            ) {
                if flag == word {
                    flag.to_owned()
                } else {
                    format!("{flag}=<redacted>")
                }
            } else {
                "<redacted>".to_owned()
            }
        })
        .collect()
}
