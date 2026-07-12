use std::fs::OpenOptions;

use anyhow::{Context, Result, bail};
use fs2::FileExt;

use super::paths::{AppPaths, secure_file};

pub struct OperationLock(std::fs::File);

impl OperationLock {
    pub fn acquire(paths: &AppPaths) -> Result<Self> {
        paths.ensure()?;
        let path = paths.lifecycle_lock();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("failed to open {}", path.display()))?;
        secure_file(&path, false)?;
        match file.try_lock_exclusive() {
            Ok(()) => Ok(Self(file)),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                bail!("another lifecycle operation is already in progress")
            }
            Err(error) => Err(error).context("failed to acquire lifecycle operation lock"),
        }
    }
}

impl Drop for OperationLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_operations_are_exclusive() {
        let directory = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(directory.path().join("home")).unwrap();
        let first = OperationLock::acquire(&paths).unwrap();
        assert!(OperationLock::acquire(&paths).is_err());
        drop(first);
        OperationLock::acquire(&paths).unwrap();
    }
}
