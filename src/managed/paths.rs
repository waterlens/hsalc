use std::{
    env,
    fs::OpenOptions,
    io::{self, Write},
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, bail};

const HOME_MARKER: &str = ".hsalc-home";
const HOME_MARKER_CONTENTS: &[u8] = b"hsalc managed home 1\n";

#[derive(Clone, Debug)]
pub struct AppPaths {
    home: PathBuf,
}

impl AppPaths {
    pub fn new(home: impl AsRef<Path>) -> Result<Self> {
        let home = home.as_ref();
        if home.as_os_str().is_empty() {
            bail!("application home must not be empty");
        }
        let home = absolutize_path(home)?;
        Ok(Self { home })
    }

    pub fn resolve(override_path: Option<PathBuf>) -> Result<Self> {
        resolve_home(override_path).and_then(Self::new)
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn config(&self) -> PathBuf {
        self.home.join("config.yaml")
    }

    pub fn runtime_config(&self) -> PathBuf {
        self.home.join("runtime.yaml")
    }

    pub fn runtime_dir(&self) -> PathBuf {
        self.home.join("runtime")
    }

    #[cfg(unix)]
    pub fn controller_socket(&self) -> PathBuf {
        self.runtime_dir().join("mihomo.sock")
    }

    pub fn secret(&self) -> PathBuf {
        self.home.join("controller.secret")
    }

    pub fn state(&self) -> PathBuf {
        self.home.join("runtime.json")
    }

    pub fn daemon_lock(&self) -> PathBuf {
        self.home.join("daemon.lock")
    }

    pub fn lifecycle_lock(&self) -> PathBuf {
        self.home.join("lifecycle.lock")
    }

    pub fn stop_request(&self) -> PathBuf {
        self.home.join("stop.request")
    }

    pub fn log_dir(&self) -> PathBuf {
        self.home.join("logs")
    }

    pub fn core_log(&self) -> PathBuf {
        self.log_dir().join("mihomo.log")
    }

    pub fn supervisor_log(&self) -> PathBuf {
        self.log_dir().join("supervisor.log")
    }

    pub fn core_dir(&self) -> PathBuf {
        self.home.join("cores")
    }

    pub fn core_metadata(&self) -> PathBuf {
        self.home.join("core-current.json")
    }

    pub fn settings(&self) -> PathBuf {
        self.home.join("settings.json")
    }

    pub fn system_proxy_state(&self) -> PathBuf {
        self.home.join("system-proxy.json")
    }

    pub fn system_proxy_lock(&self) -> PathBuf {
        self.home.join("system-proxy.lock")
    }

    pub fn ensure(&self) -> Result<()> {
        std::fs::create_dir_all(&self.home)
            .with_context(|| format!("failed to create {}", self.home.display()))?;
        validate_or_claim_home(&self.home)?;
        secure_directory(&self.home)?;
        for directory in [
            self.log_dir(),
            self.core_dir(),
            self.runtime_dir(),
            self.home.join("profiles"),
        ] {
            std::fs::create_dir_all(&directory)
                .with_context(|| format!("failed to create {}", directory.display()))?;
            secure_directory(&directory)?;
        }
        Ok(())
    }

    pub fn managed_home_exists(&self) -> Result<bool> {
        match std::fs::symlink_metadata(&self.home) {
            Ok(metadata) => {
                validate_home_directory(&self.home, &metadata)?;
                validate_marker(&self.home)?;
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => {
                Err(error).with_context(|| format!("failed to inspect {}", self.home.display()))
            }
        }
    }

    pub async fn remove_managed_home(&self) -> Result<bool> {
        if self.home.parent().is_none() || self.home.file_name().is_none() {
            bail!("refusing to remove a filesystem root as the managed home");
        }
        if std::env::var_os("HOME")
            .map(PathBuf::from)
            .is_some_and(|home| paths_equivalent(&home, &self.home))
        {
            bail!("refusing to remove the operating-system home directory");
        }

        let removal = self.removal_path()?;
        let mut removed = remove_validated_directory_if_present(&removal).await?;
        if !self.managed_home_exists()? {
            return Ok(removed);
        }
        tokio::fs::rename(&self.home, &removal)
            .await
            .with_context(|| {
                format!(
                    "failed to stage {} for removal at {}",
                    self.home.display(),
                    removal.display()
                )
            })?;
        removed = true;
        remove_validated_directory_if_present(&removal).await?;
        Ok(removed)
    }

    fn removal_path(&self) -> Result<PathBuf> {
        let parent = self
            .home
            .parent()
            .context("managed home has no parent directory")?;
        let mut name = self
            .home
            .file_name()
            .context("managed home has no final path component")?
            .to_os_string();
        name.push(".hsalc-removing");
        Ok(parent.join(name))
    }
}

async fn remove_validated_directory_if_present(path: &Path) -> Result<bool> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()));
        }
    };
    validate_home_directory(path, &metadata)?;
    validate_marker(path)?;
    tokio::fs::remove_dir_all(path)
        .await
        .with_context(|| format!("failed to remove {}", path.display()))?;
    Ok(true)
}

fn validate_or_claim_home(home: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(home)
        .with_context(|| format!("failed to inspect {}", home.display()))?;
    validate_home_directory(home, &metadata)?;

    let marker = home.join(HOME_MARKER);
    match std::fs::symlink_metadata(&marker) {
        Ok(metadata) => {
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                bail!("managed home marker is not a regular file");
            }
            return validate_marker(home);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", marker.display()));
        }
    }

    for entry in
        std::fs::read_dir(home).with_context(|| format!("failed to inspect {}", home.display()))?
    {
        let entry = entry.with_context(|| format!("failed to inspect {}", home.display()))?;
        if !is_managed_entry(&entry.file_name()) {
            bail!(
                "refusing to use non-empty directory as managed home: {}",
                home.display()
            );
        }
    }

    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&marker)
    {
        Ok(mut file) => {
            secure_open_file(&file, &marker, false)?;
            file.write_all(HOME_MARKER_CONTENTS)
                .with_context(|| format!("failed to write {}", marker.display()))?;
            file.sync_all()
                .with_context(|| format!("failed to sync {}", marker.display()))?;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let metadata = std::fs::symlink_metadata(&marker)
                .with_context(|| format!("failed to inspect {}", marker.display()))?;
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                bail!("managed home marker is not a regular file");
            }
            validate_marker(home)
        }
        Err(error) => Err(error).with_context(|| format!("failed to create {}", marker.display())),
    }
}

fn validate_home_directory(home: &Path, metadata: &std::fs::Metadata) -> Result<()> {
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!(
            "managed home is not a regular directory: {}",
            home.display()
        );
    }
    Ok(())
}

fn validate_marker(home: &Path) -> Result<()> {
    let marker = home.join(HOME_MARKER);
    let metadata = std::fs::symlink_metadata(&marker)
        .with_context(|| format!("failed to inspect {}", marker.display()))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        bail!("managed home marker is not a regular file");
    }
    let contents =
        std::fs::read(&marker).with_context(|| format!("failed to read {}", marker.display()))?;
    if contents != HOME_MARKER_CONTENTS {
        bail!(
            "managed home marker is invalid; refusing to remove or claim {}",
            home.display()
        );
    }
    Ok(())
}

fn is_managed_entry(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    matches!(
        name,
        HOME_MARKER
            | "config.yaml"
            | "runtime.yaml"
            | "runtime"
            | "controller.secret"
            | "runtime.json"
            | "daemon.lock"
            | "lifecycle.lock"
            | "initialize.lock"
            | "stop.request"
            | "logs"
            | "cores"
            | "core-current.json"
            | "core.lock"
            | "settings.json"
            | "system-proxy.json"
            | "system-proxy.lock"
            | "profiles"
            | "profiles.json"
            | "profiles.lock"
            | "service.json"
            | "service-task.xml"
            | "service.plist"
    ) || Path::new(name)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("yaml"))
}

pub fn resolve_home(override_path: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(path) = override_path {
        return Ok(path);
    }
    if let Some(path) = env::var_os("HSALC_HOME") {
        return Ok(PathBuf::from(path));
    }
    #[cfg(windows)]
    if let Some(path) = env::var_os("APPDATA") {
        return Ok(PathBuf::from(path).join("hsalc"));
    }
    if let Some(path) = env::var_os("XDG_CONFIG_HOME") {
        return Ok(PathBuf::from(path).join("hsalc"));
    }
    if let Some(path) = env::var_os("HOME") {
        return Ok(PathBuf::from(path).join(".config/hsalc"));
    }
    bail!("could not determine application home; set HSALC_HOME")
}

pub(crate) fn absolutize_path(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .context("failed to determine the current working directory")?
            .join(path)
    };
    Ok(normalize_lexical(&absolute))
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(
                    normalized.components().next_back(),
                    Some(Component::Normal(_))
                ) {
                    normalized.pop();
                } else if !normalized.is_absolute() {
                    normalized.push(component.as_os_str());
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

pub(crate) fn canonicalize_with_existing_ancestor(path: &Path) -> Result<PathBuf> {
    let absolute = absolutize_path(path)?;
    let mut existing = absolute.as_path();
    let mut trailing = Vec::new();
    loop {
        match existing.canonicalize() {
            Ok(mut canonical) => {
                for component in trailing.into_iter().rev() {
                    canonical.push(component);
                }
                return Ok(canonical);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let Some(name) = existing.file_name() else {
                    return Ok(absolute);
                };
                trailing.push(name.to_os_string());
                let Some(parent) = existing.parent() else {
                    return Ok(absolute);
                };
                existing = parent;
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to resolve {}", existing.display()));
            }
        }
    }
}

pub(crate) fn paths_equivalent(left: &Path, right: &Path) -> bool {
    let left = canonicalize_with_existing_ancestor(left).unwrap_or_else(|_| left.to_path_buf());
    let right = canonicalize_with_existing_ancestor(right).unwrap_or_else(|_| right.to_path_buf());
    left == right
}

pub async fn atomic_write(path: &Path, bytes: &[u8], executable: bool) -> Result<()> {
    let destination = path.to_owned();
    let contents = bytes.to_vec();
    tokio::task::spawn_blocking(move || atomic_write_blocking(&destination, &contents, executable))
        .await
        .context("atomic writer task failed")?
}

pub fn atomic_write_blocking(path: &Path, bytes: &[u8], executable: bool) -> Result<()> {
    if let Some(parent) = path.parent().filter(|path| !path.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
        secure_directory(parent)?;
    }
    let mut file = atomic_write_file::AtomicWriteFile::open(path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    secure_open_file(file.as_file(), path, executable)?;
    file.write_all(bytes)
        .with_context(|| format!("failed to write {}", path.display()))?;
    file.as_file()
        .sync_all()
        .with_context(|| format!("failed to sync {}", path.display()))?;
    file.commit()
        .with_context(|| format!("failed to commit {}", path.display()))?;
    Ok(())
}

pub async fn remove_file_if_exists(path: &Path) -> Result<()> {
    tokio::fs::remove_file(path)
        .await
        .or_else(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(error)
            }
        })
        .with_context(|| format!("failed to remove {}", path.display()))
}

pub fn remove_file_if_exists_blocking(path: &Path) -> Result<()> {
    std::fs::remove_file(path)
        .or_else(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(error)
            }
        })
        .with_context(|| format!("failed to remove {}", path.display()))
}

pub fn open_private_append(path: &Path) -> Result<std::fs::File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
        secure_directory(parent)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    secure_open_file(&file, path, false)?;
    Ok(file)
}

pub fn open_private_read_write(path: &Path) -> Result<std::fs::File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
        secure_directory(parent)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    secure_open_file(&file, path, false)?;
    Ok(file)
}

pub fn lock_is_contended(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock
        || (cfg!(windows) && matches!(error.raw_os_error(), Some(32 | 33)))
}

#[cfg(unix)]
pub fn secure_directory(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("failed to secure {}", path.display()))
}

#[cfg(not(unix))]
pub fn secure_directory(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
pub fn secure_file(path: &Path, executable: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if executable { 0o700 } else { 0o600 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("failed to secure {}", path.display()))
}

#[cfg(not(unix))]
pub fn secure_file(_path: &Path, _executable: bool) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn secure_open_file(file: &std::fs::File, path: &Path, executable: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if executable { 0o700 } else { 0o600 };
    file.set_permissions(std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("failed to secure {}", path.display()))
}

#[cfg(not(unix))]
fn secure_open_file(_file: &std::fs::File, _path: &Path, _executable: bool) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_home_wins() {
        let path = PathBuf::from("chosen-home");
        assert_eq!(resolve_home(Some(path.clone())).unwrap(), path);
    }

    #[test]
    fn existing_unrelated_directory_is_not_repurposed() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("unrelated.txt"), b"keep").unwrap();
        let paths = AppPaths::new(directory.path()).unwrap();
        assert!(paths.ensure().is_err());
        assert_eq!(
            std::fs::read(directory.path().join("unrelated.txt")).unwrap(),
            b"keep"
        );
        assert!(!directory.path().join(HOME_MARKER).exists());
    }

    #[test]
    fn empty_directory_is_claimed_once() {
        let directory = tempfile::tempdir().unwrap();
        let home = directory.path().join("home");
        let paths = AppPaths::new(home.clone()).unwrap();
        paths.ensure().unwrap();
        assert_eq!(
            std::fs::read(home.join(HOME_MARKER)).unwrap(),
            HOME_MARKER_CONTENTS
        );
        std::fs::write(home.join("operator-note.txt"), b"preserved").unwrap();
        paths.ensure().unwrap();
        assert_eq!(
            std::fs::read(home.join("operator-note.txt")).unwrap(),
            b"preserved"
        );
    }

    #[tokio::test]
    async fn marked_home_can_be_removed_safely() {
        let directory = tempfile::tempdir().unwrap();
        let home = directory.path().join("home");
        let paths = AppPaths::new(home.clone()).unwrap();
        paths.ensure().unwrap();
        std::fs::write(home.join("profiles/example.yaml"), b"mode: rule\n").unwrap();
        assert!(paths.remove_managed_home().await.unwrap());
        assert!(!home.exists());
        assert!(!paths.removal_path().unwrap().exists());
        assert!(!paths.remove_managed_home().await.unwrap());
    }

    #[tokio::test]
    async fn interrupted_removal_directory_is_cleaned_on_retry() {
        let directory = tempfile::tempdir().unwrap();
        let home = directory.path().join("home");
        let paths = AppPaths::new(home.clone()).unwrap();
        paths.ensure().unwrap();
        let removal = paths.removal_path().unwrap();
        std::fs::rename(&home, &removal).unwrap();
        assert!(!home.exists());
        assert!(removal.exists());
        assert!(paths.remove_managed_home().await.unwrap());
        assert!(!removal.exists());
    }

    #[tokio::test]
    async fn invalid_marker_prevents_recursive_removal() {
        let directory = tempfile::tempdir().unwrap();
        let home = directory.path().join("home");
        std::fs::create_dir(&home).unwrap();
        std::fs::write(home.join(HOME_MARKER), b"not a managed marker\n").unwrap();
        let paths = AppPaths::new(home.clone()).unwrap();
        assert!(paths.remove_managed_home().await.is_err());
        assert!(home.exists());
    }

    #[test]
    fn relative_home_is_absolutized_and_normalized() {
        let paths = AppPaths::new(PathBuf::from("./relative/../hsalc-home")).unwrap();
        assert!(paths.home().is_absolute());
        #[cfg(unix)]
        assert!(paths.controller_socket().is_absolute());
        assert!(paths.home().ends_with("hsalc-home"));
    }

    #[cfg(unix)]
    #[test]
    fn canonicalize_with_existing_ancestor_is_stable_across_symlinks_and_creation() {
        let directory = tempfile::tempdir().unwrap();
        let real = directory.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let target_via_link = link.join("nested/home");
        let target_via_real = real.join("nested/home");
        let before = canonicalize_with_existing_ancestor(&target_via_link).unwrap();
        assert_eq!(
            before,
            canonicalize_with_existing_ancestor(&target_via_real).unwrap()
        );
        assert!(paths_equivalent(&target_via_link, &target_via_real));

        std::fs::create_dir_all(&target_via_real).unwrap();
        let after = canonicalize_with_existing_ancestor(&target_via_link).unwrap();
        assert_eq!(before, after);
    }
}
