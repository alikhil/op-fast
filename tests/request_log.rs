use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use serde_json::Value;

#[test]
fn script_calls_are_attributed_and_sensitive_arguments_are_omitted() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("caller with spaces.sh");
    let log = dir.path().join("logs/requests.jsonl");
    let config = dir.path().join("config.toml");
    fs::write(&config, format!("request_log = '{}'\n", log.display())).unwrap();
    fs::write(
        &script,
        r#"
"$OP_FAST_TEST_BINARY" item edit test-item 'password=synthetic-secret' --session=synthetic-secret
exit $?
"#,
    )
    .unwrap();

    let mut command = Command::new("/bin/sh");
    command
        .arg(&script)
        .env("OP_FAST_TEST_BINARY", env!("CARGO_BIN_EXE_op-fast"))
        .env("OP_FAST_COMMAND", "/usr/bin/true")
        .env("OP_FAST_CONFIG", &config)
        .env_remove("OP_FAST_LOG_FILE");
    // macOS ships true in /usr/bin, some Unix installations use /bin.
    if !std::path::Path::new("/usr/bin/true").exists() {
        command.env("OP_FAST_COMMAND", "/bin/true");
    }
    assert!(command.status().unwrap().success());
    let text = fs::read_to_string(&log).unwrap();
    assert!(!text.contains("synthetic-secret"));
    assert_eq!(text.lines().count(), 1);
    let entry: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(entry["request"]["argv"][1], "edit");
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    assert_eq!(entry["callers"][0]["script"], script.to_str().unwrap());
    assert_eq!(
        fs::metadata(&log).unwrap().permissions().mode() & 0o777,
        0o600
    );

    assert!(
        command
            .env("OP_FAST_LOG_FILE", "")
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(fs::read_to_string(&log).unwrap(), text);
}

#[test]
fn concurrent_requests_append_valid_records_and_leave_command_output_intact() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("log.jsonl");
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let path = log.clone();
            std::thread::spawn(move || {
                let output = Command::new(env!("CARGO_BIN_EXE_op-fast"))
                    .arg("--version")
                    .env("OP_FAST_LOG_FILE", path)
                    .output()
                    .unwrap();
                assert!(output.status.success());
                assert!(output.stdout.starts_with(b"op-fast "));
                assert!(output.stderr.is_empty());
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    let text = fs::read_to_string(log).unwrap();
    assert_eq!(text.lines().count(), 8);
    for line in text.lines() {
        let entry: Value = serde_json::from_str(line).unwrap();
        assert_eq!(entry["request"]["command"], "version");
    }
}
