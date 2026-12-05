use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use anyhow::{Context, Result};

/// Publish the completed file atomically, preserving an existing destination
/// unless the caller explicitly requests replacement.
pub fn write_secret_file(path: &Path, contents: &[u8], mode: u32, force: bool) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(contents)?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    if force {
        file.persist(path)?;
    } else {
        file.persist_noclobber(path).with_context(|| {
            format!(
                "Cannot create {} (use --force to overwrite)",
                path.display()
            )
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    fn temp_path() -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!("op-fast-output-test-{}-{}", std::process::id(), n))
    }

    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn creates_file_with_exact_mode_and_contents() {
        let path = temp_path();
        write_secret_file(&path, b"hunter2", 0o600, false).unwrap();
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(fs::read(&path).unwrap(), b"hunter2");
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn honors_custom_mode() {
        let path = temp_path();
        write_secret_file(&path, b"public", 0o644, false).unwrap();
        assert_eq!(mode_of(&path), 0o644);
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn tightens_permissions_of_pre_existing_file_before_rewriting() {
        let path = temp_path();
        fs::write(&path, b"old world-readable contents").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        assert!(write_secret_file(&path, b"new secret", 0o600, false).is_err());
        write_secret_file(&path, b"new secret", 0o600, true).unwrap();
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(fs::read(&path).unwrap(), b"new secret");
        fs::remove_file(&path).unwrap();
    }
}
