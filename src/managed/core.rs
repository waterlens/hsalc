use std::{
    ffi::OsStr,
    fs::{File, OpenOptions},
    io::{Cursor, Read},
    path::{Path, PathBuf},
    process::Stdio,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use flate2::read::GzDecoder;
use fs2::FileExt;
use futures_util::StreamExt;
use reqwest::{
    Client, Response, Url,
    header::{self, HeaderValue},
};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::{Child, Command},
};
use zip::ZipArchive;

use crate::failure;

use super::paths::{AppPaths, atomic_write, secure_directory, secure_file};

pub const CORE_METADATA_VERSION: u32 = 1;
pub const DEFAULT_MAX_RELEASE_BYTES: u64 = 4 * 1024 * 1024;
pub const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
pub const DEFAULT_MAX_BINARY_BYTES: u64 = 256 * 1024 * 1024;

const GITHUB_API_BASE: &str = "https://api.github.com/";
const ALPHA_TAG: &str = "Prerelease-Alpha";
const REPOSITORY_OWNER: &str = "MetaCubeX";
const REPOSITORY_NAME: &str = "mihomo";
const INSTALL_METADATA_FILE: &str = "metadata.json";
const STORE_LOCK_FILE: &str = "core.lock";
const MAX_METADATA_BYTES: u64 = 64 * 1024;
const MAX_VERSION_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_SAFE_SIZE: u64 = 1024 * 1024 * 1024;

static TEMPORARY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CoreRelease {
    StableLatest,
    Alpha,
    StableTag(String),
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoreOrigin {
    StableLatest,
    Alpha,
    StableTag,
    Import,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Platform {
    pub os: String,
    pub arch: String,
}

impl Platform {
    pub fn current() -> Result<Self> {
        let os = match std::env::consts::OS {
            "macos" => "darwin",
            "windows" => "windows",
            "linux" => "linux",
            "freebsd" => "freebsd",
            "android" => "android",
            other => bail!("Mihomo releases do not support operating system `{other}`"),
        };
        let arch = match (os, std::env::consts::ARCH) {
            (_, "x86_64") => "amd64",
            (_, "x86") => "386",
            (_, "aarch64") => "arm64",
            ("linux", "arm") => "armv7",
            (_, other) => bail!("Mihomo generic releases do not support architecture `{other}`"),
        };
        Ok(Self {
            os: os.to_owned(),
            arch: arch.to_owned(),
        })
    }

    fn validate(&self) -> Result<()> {
        if !matches!(
            self.os.as_str(),
            "darwin" | "windows" | "linux" | "freebsd" | "android"
        ) {
            bail!("core metadata contains an unsupported operating system");
        }
        if !matches!(self.arch.as_str(), "amd64" | "386" | "arm64" | "armv7") {
            bail!("core metadata contains an unsupported architecture");
        }
        if self.arch == "armv7" && self.os != "linux" {
            bail!("ARMv7 core metadata is only supported on Linux");
        }
        Ok(())
    }

    fn archive_extension(&self) -> &'static str {
        if self.os == "windows" { "zip" } else { "gz" }
    }

    fn binary_name(&self) -> &'static str {
        if self.os == "windows" {
            "mihomo.exe"
        } else {
            "mihomo"
        }
    }

    fn asset_stem(&self, origin: CoreOrigin) -> String {
        match (self.os.as_str(), self.arch.as_str(), origin) {
            ("darwin", "amd64", CoreOrigin::Alpha) => "mihomo-darwin-amd64-v1-go122".to_owned(),
            ("darwin", "amd64", _) => "mihomo-darwin-amd64-v2-go122".to_owned(),
            ("darwin", "arm64", _) => "mihomo-darwin-arm64-go122".to_owned(),
            ("linux" | "windows", "amd64", _) => {
                format!("mihomo-{}-amd64-v2", self.os)
            }
            ("android", "arm64", _) => "mihomo-android-arm64-v8".to_owned(),
            _ => format!("mihomo-{}-{}", self.os, self.arch),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CoreMetadata {
    pub schema_version: u32,
    pub install_id: String,
    pub origin: CoreOrigin,
    pub release_tag: Option<String>,
    pub asset_name: Option<String>,
    pub platform: Platform,
    pub source_sha256: String,
    pub source_size: u64,
    pub binary_sha256: String,
    pub binary_size: u64,
    pub version: String,
    pub installed_at: u64,
}

impl CoreMetadata {
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != CORE_METADATA_VERSION {
            bail!(
                "unsupported core metadata version {}; expected {CORE_METADATA_VERSION}",
                self.schema_version
            );
        }
        validate_install_id(&self.install_id)?;
        self.platform.validate()?;
        validate_sha256(&self.source_sha256, "source")?;
        validate_sha256(&self.binary_sha256, "binary")?;
        if self.source_size == 0 || self.source_size > MAX_SAFE_SIZE {
            bail!("core metadata contains an invalid source size");
        }
        if self.binary_size == 0 || self.binary_size > MAX_SAFE_SIZE {
            bail!("core metadata contains an invalid binary size");
        }
        validate_version_line(&self.version)?;
        if self.installed_at == 0 {
            bail!("core metadata contains an invalid installation time");
        }

        let version_key = match self.origin {
            CoreOrigin::Import => {
                if self.release_tag.is_some() || self.asset_name.is_some() {
                    bail!("imported core metadata must not contain release fields");
                }
                if self.source_sha256 != self.binary_sha256 || self.source_size != self.binary_size
                {
                    bail!("imported core source and binary digests must match");
                }
                imported_version_key(&self.version)?
            }
            CoreOrigin::StableLatest | CoreOrigin::StableTag => {
                let tag = self
                    .release_tag
                    .as_deref()
                    .context("stable core metadata is missing its release tag")?;
                normalize_stable_tag(tag)?;
                let asset_name = self
                    .asset_name
                    .as_deref()
                    .context("stable core metadata is missing its asset name")?;
                validate_metadata_asset(&self.platform, self.origin, tag, asset_name)?;
                normalize_stable_tag(tag)?
            }
            CoreOrigin::Alpha => {
                if self.release_tag.as_deref() != Some(ALPHA_TAG) {
                    bail!("alpha core metadata contains the wrong release tag");
                }
                let asset_name = self
                    .asset_name
                    .as_deref()
                    .context("alpha core metadata is missing its asset name")?;
                validate_metadata_asset(&self.platform, self.origin, ALPHA_TAG, asset_name)?;
                asset_version_key(&self.platform, self.origin, asset_name)?
            }
        };
        let expected_install_id = format!(
            "{}-{}",
            sanitize_version_key(&version_key)?,
            self.source_sha256
        );
        if self.origin != CoreOrigin::Import
            && !version_output_matches(&self.version, &version_key)?
        {
            bail!("core metadata version does not match its release asset");
        }
        if self.install_id != expected_install_id {
            bail!("core metadata installation ID does not match its version and digest");
        }
        Ok(())
    }

    fn same_install(&self, other: &Self) -> bool {
        self.schema_version == other.schema_version
            && self.install_id == other.install_id
            && self.origin == other.origin
            && self.release_tag == other.release_tag
            && self.asset_name == other.asset_name
            && self.platform == other.platform
            && self.source_sha256 == other.source_sha256
            && self.source_size == other.source_size
            && self.binary_sha256 == other.binary_sha256
            && self.binary_size == other.binary_size
            && self.version == other.version
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledCore {
    pub path: PathBuf,
    pub metadata: CoreMetadata,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstallStatus {
    Installed,
    Unchanged,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallResult {
    pub status: InstallStatus,
    pub core: InstalledCore,
}

#[derive(Clone)]
pub struct CoreStore {
    paths: AppPaths,
    client: Client,
    api_base: Url,
    token: Option<HeaderValue>,
    platform: Platform,
    max_release_bytes: u64,
    max_archive_bytes: u64,
    max_binary_bytes: u64,
    verify_timeout: Duration,
}

pub struct CoreStoreBuilder {
    home: PathBuf,
    api_base: String,
    token: Option<String>,
    max_release_bytes: u64,
    max_archive_bytes: u64,
    max_binary_bytes: u64,
    request_timeout: Duration,
    verify_timeout: Duration,
}

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<GithubAsset>,
}

#[derive(Clone, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    size: u64,
    digest: Option<String>,
}

struct ResolvedRelease {
    origin: CoreOrigin,
    release_tag: String,
    asset: SelectedAsset,
}

struct SelectedAsset {
    name: String,
    binary_stem: String,
    download_url: Url,
    size: u64,
    sha256: String,
    version_key: String,
}

struct PreparedBinary {
    bytes: Vec<u8>,
    source_sha256: String,
    source_size: u64,
    origin: CoreOrigin,
    release_tag: Option<String>,
    asset_name: Option<String>,
    version_key: String,
    expected_version: Option<String>,
}

struct StoreLock {
    file: File,
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

struct StagedBinary {
    directory: PathBuf,
    path: PathBuf,
}

impl Drop for StagedBinary {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

impl CoreStore {
    pub fn new(home: PathBuf) -> Result<Self> {
        Self::builder(home).build()
    }

    pub fn builder(home: PathBuf) -> CoreStoreBuilder {
        CoreStoreBuilder {
            home,
            api_base: GITHUB_API_BASE.to_owned(),
            token: None,
            max_release_bytes: DEFAULT_MAX_RELEASE_BYTES,
            max_archive_bytes: DEFAULT_MAX_ARCHIVE_BYTES,
            max_binary_bytes: DEFAULT_MAX_BINARY_BYTES,
            request_timeout: Duration::from_mins(2),
            verify_timeout: Duration::from_secs(5),
        }
    }

    #[allow(dead_code)]
    pub fn home(&self) -> &Path {
        self.paths.home()
    }

    pub async fn install(&self, release: CoreRelease, force: bool) -> Result<InstallResult> {
        self.ensure_store()?;
        let _lock = self.lock_store()?;
        let resolved = self.resolve_release(&release).await?;

        if !force && let Some(result) = self.unchanged_for_digest(&resolved.asset.sha256).await? {
            return Ok(result);
        }

        let archive = self.download_asset(&resolved.asset).await?;
        let archive_name = resolved.asset.name.clone();
        let archive_version = resolved.asset.version_key.clone();
        let archive_binary_stem = resolved.asset.binary_stem.clone();
        let max_binary_bytes = self.max_binary_bytes;
        let binary = tokio::task::spawn_blocking(move || {
            extract_binary(
                &archive_name,
                &archive_version,
                &archive_binary_stem,
                &archive,
                max_binary_bytes,
            )
        })
        .await
        .context("core extraction task failed")??;

        let expected_version = if matches!(resolved.origin, CoreOrigin::Alpha) {
            Some(resolved.asset.version_key.clone())
        } else {
            Some(resolved.release_tag.trim_start_matches('v').to_owned())
        };
        let prepared = PreparedBinary {
            bytes: binary,
            source_sha256: resolved.asset.sha256,
            source_size: resolved.asset.size,
            origin: resolved.origin,
            release_tag: Some(resolved.release_tag),
            asset_name: Some(resolved.asset.name),
            version_key: resolved.asset.version_key,
            expected_version,
        };
        self.install_prepared(prepared, InstallStatus::Installed)
            .await
    }

    #[allow(dead_code)]
    pub async fn install_stable(&self, force: bool) -> Result<InstallResult> {
        self.install(CoreRelease::StableLatest, force).await
    }

    #[allow(dead_code)]
    pub async fn install_alpha(&self, force: bool) -> Result<InstallResult> {
        self.install(CoreRelease::Alpha, force).await
    }

    #[allow(dead_code)]
    pub async fn install_version(
        &self,
        tag: impl Into<String>,
        force: bool,
    ) -> Result<InstallResult> {
        self.install(CoreRelease::StableTag(tag.into()), force)
            .await
    }

    pub async fn import_binary(
        &self,
        source: impl AsRef<Path>,
        force: bool,
    ) -> Result<InstallResult> {
        self.ensure_store()?;
        let _lock = self.lock_store()?;
        let source = source.as_ref();
        let bytes = read_regular_file_capped(source, self.max_binary_bytes).await?;
        let digest = sha256_bytes(&bytes);
        if !force && let Some(result) = self.unchanged_for_digest(&digest).await? {
            return Ok(result);
        }
        let source_size = u64::try_from(bytes.len()).context("imported core is too large")?;
        let prepared = PreparedBinary {
            bytes,
            source_sha256: digest,
            source_size,
            origin: CoreOrigin::Import,
            release_tag: None,
            asset_name: None,
            version_key: "import".to_owned(),
            expected_version: None,
        };
        self.install_prepared(prepared, InstallStatus::Installed)
            .await
    }

    pub async fn current(&self) -> Result<Option<InstalledCore>> {
        self.read_current_metadata()
            .await?
            .map(|metadata| self.installed_core(metadata))
            .transpose()
    }

    pub async fn verify_current(&self) -> Result<Option<InstalledCore>> {
        let Some(metadata) = self.read_current_metadata().await? else {
            return Ok(None);
        };
        self.verify_metadata(&metadata).await.map(Some)
    }

    pub async fn select(&self, install_id: &str) -> Result<InstalledCore> {
        self.ensure_store()?;
        let _lock = self.lock_store()?;
        validate_install_id(install_id)?;
        let metadata = self.read_manifest(install_id).await?;
        let installed = self.verify_metadata(&metadata).await?;
        self.write_current_metadata(&metadata).await?;
        Ok(installed)
    }

    #[allow(dead_code)]
    pub async fn remove(&self, install_id: &str) -> Result<bool> {
        self.ensure_store()?;
        let _lock = self.lock_store()?;
        validate_install_id(install_id)?;
        if self
            .read_current_metadata()
            .await?
            .is_some_and(|metadata| metadata.install_id == install_id)
        {
            bail!("core `{install_id}` is current; use explicit current-core removal");
        }
        self.remove_installation_files(install_id).await
    }

    pub async fn remove_current(&self, expected_install_id: &str) -> Result<bool> {
        self.ensure_store()?;
        let _lock = self.lock_store()?;
        validate_install_id(expected_install_id)?;
        let Some(metadata) = self.read_current_metadata().await? else {
            return Ok(false);
        };
        if metadata.install_id != expected_install_id {
            bail!(
                "current core is `{}`; refusing to remove `{expected_install_id}`",
                metadata.install_id
            );
        }
        let installation_exists = self
            .validate_removable_directory(expected_install_id)
            .await?;
        match tokio::fs::remove_file(self.paths.core_metadata()).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("failed to clear current core metadata"),
        }
        sync_directory(self.paths.home())?;
        if installation_exists {
            self.remove_installation_files(expected_install_id).await
        } else {
            Ok(true)
        }
    }

    async fn resolve_release(&self, requested: &CoreRelease) -> Result<ResolvedRelease> {
        let (origin, requested_tag, endpoint) = match requested {
            CoreRelease::StableLatest => (
                CoreOrigin::StableLatest,
                None,
                self.api_endpoint(&[
                    "repos",
                    REPOSITORY_OWNER,
                    REPOSITORY_NAME,
                    "releases",
                    "latest",
                ])?,
            ),
            CoreRelease::Alpha => (
                CoreOrigin::Alpha,
                Some(ALPHA_TAG.to_owned()),
                self.api_endpoint(&[
                    "repos",
                    REPOSITORY_OWNER,
                    REPOSITORY_NAME,
                    "releases",
                    "tags",
                    ALPHA_TAG,
                ])?,
            ),
            CoreRelease::StableTag(tag) => {
                let tag = normalize_stable_tag(tag)?;
                let endpoint = self.api_endpoint(&[
                    "repos",
                    REPOSITORY_OWNER,
                    REPOSITORY_NAME,
                    "releases",
                    "tags",
                    &tag,
                ])?;
                (CoreOrigin::StableTag, Some(tag), endpoint)
            }
        };
        let release = self.fetch_release(endpoint).await?;
        if release.draft {
            bail!("GitHub returned a draft Mihomo release");
        }
        match origin {
            CoreOrigin::Alpha => {
                if release.tag_name != ALPHA_TAG || !release.prerelease {
                    bail!("GitHub returned an invalid alpha release");
                }
            }
            CoreOrigin::StableLatest | CoreOrigin::StableTag => {
                let normalized = normalize_stable_tag(&release.tag_name)?;
                if normalized != release.tag_name || release.prerelease {
                    bail!("GitHub returned an invalid stable release");
                }
                if let Some(requested_tag) = requested_tag.as_deref()
                    && requested_tag != release.tag_name
                {
                    bail!("GitHub returned a different Mihomo release tag");
                }
            }
            CoreOrigin::Import => bail!("imported cores do not resolve releases"),
        }
        let asset = select_release_asset(&release, &self.platform, origin, &self.api_base)?;
        if asset.size == 0 || asset.size > self.max_archive_bytes {
            bail!("Mihomo release archive exceeds the configured size limit");
        }
        Ok(ResolvedRelease {
            origin,
            release_tag: release.tag_name,
            asset,
        })
    }

    async fn fetch_release(&self, endpoint: Url) -> Result<GithubRelease> {
        let mut request = self
            .client
            .get(endpoint)
            .header(header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(token) = &self.token {
            request = request.header(header::AUTHORIZATION, token.clone());
        }
        let response = request
            .send()
            .await
            .map_err(|error| sanitized_network_error("failed to query GitHub releases", error))?;
        if !response.status().is_success() {
            bail!(
                "GitHub release request failed with HTTP {}",
                response.status()
            );
        }
        let bytes =
            read_response_capped(response, self.max_release_bytes, "release response").await?;
        serde_json::from_slice(&bytes).context("GitHub returned invalid release metadata")
    }

    async fn download_asset(&self, asset: &SelectedAsset) -> Result<Vec<u8>> {
        let mut request = self
            .client
            .get(asset.download_url.clone())
            .header(header::ACCEPT, "application/octet-stream");
        if should_attach_token(&self.api_base, &asset.download_url)
            && let Some(token) = &self.token
        {
            request = request.header(header::AUTHORIZATION, token.clone());
        }
        let response = request
            .send()
            .await
            .map_err(|error| sanitized_network_error("failed to download Mihomo core", error))?;
        if !response.status().is_success() {
            bail!(
                "Mihomo core download failed with HTTP {}",
                response.status()
            );
        }
        if let Some(length) = response.content_length() {
            if length > self.max_archive_bytes {
                bail!("Mihomo release archive exceeds the configured size limit");
            }
            if length != asset.size {
                bail!("Mihomo release archive size differs from GitHub metadata");
            }
        }
        let bytes =
            read_response_capped(response, self.max_archive_bytes, "release archive").await?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != asset.size {
            bail!("Mihomo release archive is incomplete");
        }
        let actual = sha256_bytes(&bytes);
        if actual != asset.sha256 {
            bail!("Mihomo release archive SHA-256 does not match GitHub metadata");
        }
        Ok(bytes)
    }

    fn api_endpoint(&self, segments: &[&str]) -> Result<Url> {
        let mut url = self.api_base.clone();
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|()| anyhow!("GitHub API base cannot contain path segments"))?;
            path.pop_if_empty();
            for segment in segments {
                path.push(segment);
            }
        }
        Ok(url)
    }

    async fn unchanged_for_digest(&self, digest: &str) -> Result<Option<InstallResult>> {
        let Some(metadata) = self.read_current_metadata().await? else {
            return Ok(None);
        };
        if metadata.source_sha256 != digest {
            return Ok(None);
        }
        let core = self
            .verify_metadata(&metadata)
            .await
            .context("matching current core failed verification")?;
        Ok(Some(InstallResult {
            status: InstallStatus::Unchanged,
            core,
        }))
    }

    async fn install_prepared(
        &self,
        mut prepared: PreparedBinary,
        status: InstallStatus,
    ) -> Result<InstallResult> {
        if prepared.bytes.is_empty()
            || u64::try_from(prepared.bytes.len()).unwrap_or(u64::MAX) > self.max_binary_bytes
        {
            bail!("decompressed core exceeds the configured size limit");
        }
        let binary_sha256 = sha256_bytes(&prepared.bytes);
        let binary_size =
            u64::try_from(prepared.bytes.len()).context("core binary is too large")?;
        let staged = self.stage_binary(&prepared.bytes).await?;
        let version = run_version_check(
            &staged.path,
            prepared.expected_version.as_deref(),
            self.verify_timeout,
        )
        .await?;
        if matches!(prepared.origin, CoreOrigin::Import) {
            prepared.version_key = imported_version_key(&version)?;
        }
        let version_key = sanitize_version_key(&prepared.version_key)?;
        let install_id = format!("{version_key}-{}", prepared.source_sha256);
        let metadata = CoreMetadata {
            schema_version: CORE_METADATA_VERSION,
            install_id,
            origin: prepared.origin,
            release_tag: prepared.release_tag,
            asset_name: prepared.asset_name,
            platform: self.platform.clone(),
            source_sha256: prepared.source_sha256,
            source_size: prepared.source_size,
            binary_sha256,
            binary_size,
            version,
            installed_at: now_epoch()?,
        };
        metadata.validate()?;
        let core = self.commit_staged(staged, metadata).await?;
        Ok(InstallResult { status, core })
    }

    async fn commit_staged(
        &self,
        staged: StagedBinary,
        candidate: CoreMetadata,
    ) -> Result<InstalledCore> {
        let directory = self.installation_dir(&candidate.install_id);
        let staged_manifest = staged.directory.join(INSTALL_METADATA_FILE);
        write_metadata_file(&staged_manifest, &candidate).await?;
        sync_directory(&staged.directory)?;
        let metadata = match tokio::fs::symlink_metadata(&directory).await {
            Ok(file_type) => {
                if !file_type.is_dir() || file_type.file_type().is_symlink() {
                    bail!("core installation path is not a regular directory");
                }
                if let Some(existing) = self.read_manifest_optional(&candidate.install_id).await? {
                    if !existing.same_install(&candidate) {
                        bail!("immutable core installation conflicts with existing metadata");
                    }
                    self.verify_metadata(&existing).await?;
                    existing
                } else {
                    self.remove_installation_files(&candidate.install_id)
                        .await
                        .context("failed to remove an incomplete core installation")?;
                    self.commit_staged_directory(&staged, &directory).await?;
                    candidate
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.commit_staged_directory(&staged, &directory).await?;
                candidate
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to inspect {}", directory.display()));
            }
        };
        self.write_current_metadata(&metadata).await?;
        self.installed_core(metadata)
    }

    async fn commit_staged_directory(
        &self,
        staged: &StagedBinary,
        destination: &Path,
    ) -> Result<()> {
        tokio::fs::rename(&staged.directory, destination)
            .await
            .with_context(|| format!("failed to install {}", destination.display()))?;
        sync_directory(&self.paths.core_dir())
    }

    async fn stage_binary(&self, bytes: &[u8]) -> Result<StagedBinary> {
        self.cleanup_staging_directories().await?;
        let cores = self.paths.core_dir();
        for _ in 0..32 {
            let sequence = TEMPORARY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let directory = cores.join(format!(".staging-{}-{sequence}", std::process::id()));
            match tokio::fs::create_dir(&directory).await {
                Ok(()) => {
                    let staged = StagedBinary {
                        path: directory.join(self.platform.binary_name()),
                        directory,
                    };
                    secure_directory(&staged.directory)?;
                    let mut file = tokio::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&staged.path)
                        .await
                        .with_context(|| format!("failed to create {}", staged.path.display()))?;
                    file.write_all(bytes)
                        .await
                        .with_context(|| format!("failed to write {}", staged.path.display()))?;
                    file.sync_all()
                        .await
                        .with_context(|| format!("failed to sync {}", staged.path.display()))?;
                    drop(file);
                    secure_file(&staged.path, true)?;
                    return Ok(staged);
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("failed to create {}", directory.display()));
                }
            }
        }
        bail!("could not allocate a core staging directory")
    }

    async fn cleanup_staging_directories(&self) -> Result<()> {
        let mut entries = tokio::fs::read_dir(self.paths.core_dir())
            .await
            .context("failed to inspect the core store for incomplete staging directories")?;
        while let Some(entry) = entries
            .next_entry()
            .await
            .context("failed to inspect a core store entry")?
        {
            let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
                continue;
            };
            if !is_staging_directory_name(&name) {
                continue;
            }
            let file_type = entry
                .file_type()
                .await
                .context("failed to inspect a core staging entry")?;
            if !file_type.is_dir() || file_type.is_symlink() {
                bail!("core staging path is not a regular directory");
            }
            tokio::fs::remove_dir_all(entry.path())
                .await
                .context("failed to remove an incomplete core staging directory")?;
        }
        Ok(())
    }

    fn ensure_store(&self) -> Result<()> {
        for directory in [self.paths.home().to_path_buf(), self.paths.core_dir()] {
            std::fs::create_dir_all(&directory)
                .with_context(|| format!("failed to create {}", directory.display()))?;
            let metadata = std::fs::symlink_metadata(&directory)
                .with_context(|| format!("failed to inspect {}", directory.display()))?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                bail!("{} is not a regular directory", directory.display());
            }
            secure_directory(&directory)?;
        }
        Ok(())
    }

    fn lock_store(&self) -> Result<StoreLock> {
        let path = self.paths.home().join(STORE_LOCK_FILE);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("failed to open {}", path.display()))?;
        secure_file(&path, false)?;
        file.try_lock_exclusive()
            .context("core store is locked by another process")?;
        Ok(StoreLock { file })
    }

    fn installation_dir(&self, install_id: &str) -> PathBuf {
        self.paths.core_dir().join(install_id)
    }

    fn installed_core(&self, metadata: CoreMetadata) -> Result<InstalledCore> {
        metadata.validate()?;
        if metadata.platform != self.platform {
            bail!("installed core targets a different platform");
        }
        let path = self
            .installation_dir(&metadata.install_id)
            .join(self.platform.binary_name());
        Ok(InstalledCore { path, metadata })
    }

    async fn read_current_metadata(&self) -> Result<Option<CoreMetadata>> {
        read_metadata_file(&self.paths.core_metadata()).await
    }

    async fn read_manifest(&self, install_id: &str) -> Result<CoreMetadata> {
        self.read_manifest_optional(install_id)
            .await?
            .with_context(|| format!("core `{install_id}` has no installation metadata"))
    }

    async fn read_manifest_optional(&self, install_id: &str) -> Result<Option<CoreMetadata>> {
        validate_install_id(install_id)?;
        let path = self
            .installation_dir(install_id)
            .join(INSTALL_METADATA_FILE);
        let Some(metadata) = read_metadata_file(&path).await? else {
            return Ok(None);
        };
        if metadata.install_id != install_id {
            bail!("core installation metadata has the wrong identifier");
        }
        Ok(Some(metadata))
    }

    async fn write_current_metadata(&self, metadata: &CoreMetadata) -> Result<()> {
        write_metadata_file(&self.paths.core_metadata(), metadata).await
    }

    async fn verify_metadata(&self, metadata: &CoreMetadata) -> Result<InstalledCore> {
        metadata.validate()?;
        let manifest = self.read_manifest(&metadata.install_id).await?;
        if manifest != *metadata {
            bail!("current core metadata does not match its immutable installation");
        }
        self.verify_binary_record(metadata).await
    }

    async fn verify_binary_record(&self, metadata: &CoreMetadata) -> Result<InstalledCore> {
        let installed = self.installed_core(metadata.clone())?;
        let (size, digest) = hash_regular_file(&installed.path, self.max_binary_bytes).await?;
        if size != metadata.binary_size {
            bail!("installed core size does not match metadata");
        }
        if digest != metadata.binary_sha256 {
            bail!("installed core SHA-256 does not match metadata");
        }
        ensure_executable(&installed.path)?;
        let version = run_version_check(&installed.path, None, self.verify_timeout).await?;
        if version != metadata.version {
            bail!("installed core version output does not match metadata");
        }
        Ok(installed)
    }

    async fn validate_removable_directory(&self, install_id: &str) -> Result<bool> {
        let directory = self.installation_dir(install_id);
        let metadata = match tokio::fs::symlink_metadata(&directory).await {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error).context("failed to inspect core installation"),
        };
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            bail!("core installation path is not a regular directory");
        }
        let mut entries = tokio::fs::read_dir(&directory)
            .await
            .context("failed to inspect core installation contents")?;
        while let Some(entry) = entries
            .next_entry()
            .await
            .context("failed to inspect core installation entry")?
        {
            let name = entry.file_name();
            if name != self.platform.binary_name() && name != INSTALL_METADATA_FILE {
                bail!("core installation contains an unexpected file; refusing removal");
            }
            let file_type = entry
                .file_type()
                .await
                .context("failed to inspect core installation entry")?;
            if !file_type.is_file() || file_type.is_symlink() {
                bail!("core installation contains a non-file entry; refusing removal");
            }
        }
        Ok(true)
    }

    async fn remove_installation_files(&self, install_id: &str) -> Result<bool> {
        if !self.validate_removable_directory(install_id).await? {
            return Ok(false);
        }
        let directory = self.installation_dir(install_id);
        for name in [self.platform.binary_name(), INSTALL_METADATA_FILE] {
            let path = directory.join(name);
            match tokio::fs::remove_file(&path).await {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("failed to remove {}", path.display()));
                }
            }
        }
        tokio::fs::remove_dir(&directory)
            .await
            .with_context(|| format!("failed to remove {}", directory.display()))?;
        sync_directory(&self.paths.core_dir())?;
        Ok(true)
    }
}

#[allow(dead_code)]
impl CoreStoreBuilder {
    pub fn api_base(mut self, base: impl Into<String>) -> Self {
        self.api_base = base.into();
        self
    }

    pub fn github_token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }

    pub const fn max_release_bytes(mut self, bytes: u64) -> Self {
        self.max_release_bytes = bytes;
        self
    }

    pub const fn max_archive_bytes(mut self, bytes: u64) -> Self {
        self.max_archive_bytes = bytes;
        self
    }

    pub const fn max_binary_bytes(mut self, bytes: u64) -> Self {
        self.max_binary_bytes = bytes;
        self
    }

    pub const fn request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    pub const fn verify_timeout(mut self, timeout: Duration) -> Self {
        self.verify_timeout = timeout;
        self
    }

    pub fn build(self) -> Result<CoreStore> {
        let paths = AppPaths::new(self.home)?;
        if self.max_release_bytes == 0 || self.max_archive_bytes == 0 || self.max_binary_bytes == 0
        {
            bail!("core size limits must be greater than zero");
        }
        if self.max_release_bytes > MAX_SAFE_SIZE
            || self.max_archive_bytes > MAX_SAFE_SIZE
            || self.max_binary_bytes > MAX_SAFE_SIZE
        {
            bail!("core size limits must not exceed one GiB");
        }
        if self.request_timeout.is_zero() || self.verify_timeout.is_zero() {
            bail!("core operation timeouts must be greater than zero");
        }
        let api_base = validate_api_base(&self.api_base)?;
        let token = self
            .token
            .map(|token| {
                if token.is_empty() || token.len() > 4096 {
                    bail!("GitHub token has an invalid length");
                }
                let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
                    .context("GitHub token contains invalid header bytes")?;
                value.set_sensitive(true);
                Ok::<_, anyhow::Error>(value)
            })
            .transpose()?;
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(self.request_timeout)
            .user_agent(concat!("hsalc/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("failed to create core download client")?;
        Ok(CoreStore {
            paths,
            client,
            api_base,
            token,
            platform: Platform::current()?,
            max_release_bytes: self.max_release_bytes,
            max_archive_bytes: self.max_archive_bytes,
            max_binary_bytes: self.max_binary_bytes,
            verify_timeout: self.verify_timeout,
        })
    }
}

fn validate_api_base(base: &str) -> Result<Url> {
    let mut url = Url::parse(base).context("invalid GitHub API base URL")?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        bail!("GitHub API base must be an HTTP(S) URL with a host");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("GitHub API base must not contain credentials");
    }
    url.set_query(None);
    url.set_fragment(None);
    Ok(url)
}

fn select_release_asset(
    release: &GithubRelease,
    platform: &Platform,
    origin: CoreOrigin,
    api_base: &Url,
) -> Result<SelectedAsset> {
    let extension = platform.archive_extension();
    let binary_stem = platform.asset_stem(origin);
    let prefix = format!("{binary_stem}-");
    let mut matches: Vec<&GithubAsset> = match origin {
        CoreOrigin::StableLatest | CoreOrigin::StableTag => {
            let expected = format!("{prefix}{}.{}", release.tag_name, extension);
            release
                .assets
                .iter()
                .filter(|asset| asset.name == expected)
                .collect()
        }
        CoreOrigin::Alpha => {
            let alpha_prefix = format!("{prefix}alpha-");
            let suffix = format!(".{extension}");
            release
                .assets
                .iter()
                .filter(|asset| {
                    let Some(commit) = asset
                        .name
                        .strip_prefix(&alpha_prefix)
                        .and_then(|name| name.strip_suffix(&suffix))
                    else {
                        return false;
                    };
                    (7..=40).contains(&commit.len())
                        && commit.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
                .collect()
        }
        CoreOrigin::Import => bail!("imports do not select release assets"),
    };
    if matches.len() != 1 {
        bail!(
            "GitHub release has {} exact assets for {} {}",
            matches.len(),
            platform.os,
            platform.arch
        );
    }
    let asset = matches
        .pop()
        .context("release asset selection unexpectedly became empty")?;
    validate_asset_name(&asset.name)?;
    let sha256 = parse_github_digest(
        asset
            .digest
            .as_deref()
            .context("GitHub asset does not provide a SHA-256 digest")?,
    )?;
    let download_url = validate_download_url(&asset.browser_download_url, api_base)?;
    let suffix = format!(".{extension}");
    let version_key = asset
        .name
        .strip_prefix(&prefix)
        .and_then(|name| name.strip_suffix(&suffix))
        .context("selected asset name does not contain a version")?
        .to_owned();
    sanitize_version_key(&version_key)?;
    Ok(SelectedAsset {
        name: asset.name.clone(),
        binary_stem,
        download_url,
        size: asset.size,
        sha256,
        version_key,
    })
}

fn normalize_stable_tag(tag: &str) -> Result<String> {
    if tag.trim() != tag || tag.is_empty() {
        bail!("stable release tag must not be empty or contain surrounding whitespace");
    }
    let raw = tag.strip_prefix('v').unwrap_or(tag);
    let version =
        Version::parse(raw).context("stable release tag is not valid semantic version")?;
    if !version.pre.is_empty() || !version.build.is_empty() {
        bail!("stable release tag must not contain prerelease or build metadata");
    }
    Ok(format!("v{version}"))
}

fn parse_github_digest(digest: &str) -> Result<String> {
    let value = digest
        .strip_prefix("sha256:")
        .context("GitHub asset digest is not SHA-256")?
        .to_ascii_lowercase();
    validate_sha256(&value, "GitHub asset")?;
    Ok(value)
}

fn validate_sha256(value: &str, label: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("{label} SHA-256 digest is invalid");
    }
    Ok(())
}

fn validate_install_id(install_id: &str) -> Result<()> {
    if install_id.is_empty()
        || install_id.len() > 200
        || install_id.starts_with('.')
        || !install_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        bail!("invalid core installation identifier");
    }
    Ok(())
}

fn is_staging_directory_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(".staging-") else {
        return false;
    };
    let mut parts = rest.split('-');
    let Some(pid) = parts.next() else {
        return false;
    };
    let Some(sequence) = parts.next() else {
        return false;
    };
    parts.next().is_none()
        && !pid.is_empty()
        && !sequence.is_empty()
        && pid.bytes().all(|byte| byte.is_ascii_digit())
        && sequence.bytes().all(|byte| byte.is_ascii_digit())
}

fn sanitize_version_key(version: &str) -> Result<String> {
    if version.is_empty()
        || version.len() > 80
        || version.starts_with('.')
        || !version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        bail!("core version is not safe for an installation path");
    }
    Ok(version.to_ascii_lowercase())
}

fn validate_asset_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 240
        || name.contains(['/', '\\'])
        || name.chars().any(char::is_control)
        || !matches!(
            Path::new(name).extension(),
            Some(extension) if extension == OsStr::new("gz") || extension == OsStr::new("zip")
        )
    {
        bail!("GitHub release contains an invalid asset name");
    }
    Ok(())
}

fn validate_metadata_asset(
    platform: &Platform,
    origin: CoreOrigin,
    release_tag: &str,
    asset_name: &str,
) -> Result<()> {
    validate_asset_name(asset_name)?;
    let stem = platform.asset_stem(origin);
    let extension = platform.archive_extension();
    match origin {
        CoreOrigin::StableLatest | CoreOrigin::StableTag => {
            if asset_name != format!("{stem}-{release_tag}.{extension}") {
                bail!("core metadata contains the wrong stable release asset");
            }
        }
        CoreOrigin::Alpha => {
            let prefix = format!("{stem}-alpha-");
            let suffix = format!(".{extension}");
            let commit = asset_name
                .strip_prefix(&prefix)
                .and_then(|name| name.strip_suffix(&suffix))
                .context("core metadata contains the wrong alpha release asset")?;
            if !(7..=40).contains(&commit.len())
                || !commit.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                bail!("core metadata contains an invalid alpha release asset");
            }
        }
        CoreOrigin::Import => bail!("imported core metadata must not contain an asset"),
    }
    Ok(())
}

fn asset_version_key(platform: &Platform, origin: CoreOrigin, asset_name: &str) -> Result<String> {
    let prefix = format!("{}-", platform.asset_stem(origin));
    let suffix = format!(".{}", platform.archive_extension());
    asset_name
        .strip_prefix(&prefix)
        .and_then(|name| name.strip_suffix(&suffix))
        .map(ToOwned::to_owned)
        .context("core asset name does not contain its version")
}

fn validate_download_url(value: &str, api_base: &Url) -> Result<Url> {
    let url = Url::parse(value).context("GitHub asset has an invalid download URL")?;
    if !url.username().is_empty() || url.password().is_some() {
        bail!("GitHub asset download URL contains credentials");
    }
    let official = api_base.host_str() == Some("api.github.com");
    if official {
        if url.scheme() != "https" || url.host_str() != Some("github.com") {
            bail!("GitHub asset download URL has an unexpected origin");
        }
    } else if url.scheme() != api_base.scheme()
        || url.host_str() != api_base.host_str()
        || url.port_or_known_default() != api_base.port_or_known_default()
    {
        bail!("release asset download URL has an unexpected origin");
    }
    Ok(url)
}

fn should_attach_token(api_base: &Url, download_url: &Url) -> bool {
    if api_base.host_str() == Some("api.github.com") {
        download_url.scheme() == "https" && download_url.host_str() == Some("github.com")
    } else {
        download_url.scheme() == api_base.scheme()
            && download_url.host_str() == api_base.host_str()
            && download_url.port_or_known_default() == api_base.port_or_known_default()
    }
}

async fn read_response_capped(response: Response, cap: u64, description: &str) -> Result<Vec<u8>> {
    if response.content_length().is_some_and(|length| length > cap) {
        bail!("{description} exceeds the configured size limit");
    }
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| {
            sanitized_network_error(&format!("failed to read {description}"), error)
        })?;
        if u64::try_from(bytes.len())
            .unwrap_or(u64::MAX)
            .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX))
            > cap
        {
            bail!("{description} exceeds the configured size limit");
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn sanitized_network_error(action: &str, error: reqwest::Error) -> anyhow::Error {
    anyhow::Error::new(error.without_url()).context(action.to_owned())
}

fn extract_binary(
    asset_name: &str,
    version_key: &str,
    binary_stem: &str,
    archive: &[u8],
    cap: u64,
) -> Result<Vec<u8>> {
    sanitize_version_key(version_key)?;
    validate_asset_name(asset_name)?;
    if binary_stem.contains(['/', '\\']) || binary_stem.is_empty() {
        bail!("Mihomo archive binary stem is invalid");
    }
    let extension = Path::new(asset_name)
        .extension()
        .and_then(OsStr::to_str)
        .context("Mihomo release archive has no extension")?;
    let expected_archive = format!("{binary_stem}-{version_key}.{extension}");
    if asset_name != expected_archive {
        bail!("Mihomo release archive name does not match its selected binary");
    }
    if extension == "gz" {
        let decoder = GzDecoder::new(archive);
        return read_sync_capped(decoder, cap).context("failed to decompress Mihomo gzip asset");
    }
    if extension == "zip" {
        let expected = format!("{binary_stem}.exe");
        let mut archive =
            ZipArchive::new(Cursor::new(archive)).context("failed to open Mihomo zip asset")?;
        let mut extracted = None;
        for index in 0..archive.len() {
            let mut entry = archive
                .by_index(index)
                .context("failed to inspect Mihomo zip entry")?;
            let entry_name = entry.name();
            if !entry_name.to_ascii_lowercase().ends_with(".exe") {
                continue;
            }
            if entry_name.contains(['/', '\\']) || entry_name != expected {
                bail!("Mihomo zip asset contains an unexpected executable");
            }
            if extracted.is_some() || entry.is_dir() {
                bail!("Mihomo zip asset contains an invalid binary entry");
            }
            if entry.size() == 0 || entry.size() > cap {
                bail!("decompressed core exceeds the configured size limit");
            }
            extracted = Some(
                read_sync_capped(&mut entry, cap)
                    .context("failed to decompress Mihomo zip binary")?,
            );
        }
        return extracted.context("Mihomo zip asset does not contain the expected binary");
    }
    bail!("unsupported Mihomo release archive format")
}

fn read_sync_capped(mut reader: impl Read, cap: u64) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        if u64::try_from(output.len())
            .unwrap_or(u64::MAX)
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX))
            > cap
        {
            bail!("decompressed core exceeds the configured size limit");
        }
        output.extend_from_slice(&buffer[..count]);
    }
    if output.is_empty() {
        bail!("decompressed core is empty");
    }
    Ok(output)
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    to_hex(&digest)
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

async fn read_regular_file_capped(path: &Path, cap: u64) -> Result<Vec<u8>> {
    let metadata = tokio::fs::symlink_metadata(path)
        .await
        .with_context(|| format!("failed to inspect {}", path.display()))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        bail!("{} is not a regular file", path.display());
    }
    if metadata.len() == 0 {
        bail!("{} is empty", path.display());
    }
    if metadata.len() > cap {
        bail!("{} exceeds the configured size limit", path.display());
    }
    let mut file = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("failed to open {}", path.display()))?;
    read_async_capped(&mut file, cap)
        .await
        .with_context(|| format!("failed to read {}", path.display()))
}

async fn read_async_capped(mut reader: impl AsyncRead + Unpin, cap: u64) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            break;
        }
        if u64::try_from(output.len())
            .unwrap_or(u64::MAX)
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX))
            > cap
        {
            bail!("input exceeds the configured size limit");
        }
        output.extend_from_slice(&buffer[..count]);
    }
    Ok(output)
}

async fn hash_regular_file(path: &Path, cap: u64) -> Result<(u64, String)> {
    let metadata = tokio::fs::symlink_metadata(path)
        .await
        .with_context(|| format!("failed to inspect {}", path.display()))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        bail!("installed core is not a regular file");
    }
    if metadata.len() == 0 || metadata.len() > cap {
        bail!("installed core has an invalid size");
    }
    let mut file = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("failed to open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut total = 0_u64;
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    loop {
        let count = file
            .read(&mut buffer)
            .await
            .with_context(|| format!("failed to read {}", path.display()))?;
        if count == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        if total > cap {
            bail!("installed core exceeds the configured size limit");
        }
        hasher.update(&buffer[..count]);
    }
    Ok((total, to_hex(&hasher.finalize())))
}

async fn read_metadata_file(path: &Path) -> Result<Option<CoreMetadata>> {
    let metadata = match tokio::fs::symlink_metadata(path).await {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()));
        }
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        bail!("core metadata path is not a regular file");
    }
    if metadata.len() == 0 || metadata.len() > MAX_METADATA_BYTES {
        bail!("core metadata has an invalid size");
    }
    let bytes = tokio::fs::read(path)
        .await
        .with_context(|| format!("failed to read {}", path.display()))?;
    let metadata: CoreMetadata =
        serde_json::from_slice(&bytes).context("core metadata is invalid JSON")?;
    metadata.validate()?;
    Ok(Some(metadata))
}

async fn write_metadata_file(path: &Path, metadata: &CoreMetadata) -> Result<()> {
    metadata.validate()?;
    match tokio::fs::symlink_metadata(path).await {
        Ok(existing) if !existing.is_file() || existing.file_type().is_symlink() => {
            bail!("core metadata destination is not a regular file");
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()));
        }
    }
    let bytes = serde_json::to_vec_pretty(metadata).context("failed to serialize core metadata")?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_METADATA_BYTES {
        bail!("serialized core metadata exceeds its size limit");
    }
    atomic_write(path, &bytes, false).await?;
    let persisted = read_metadata_file(path)
        .await?
        .context("core metadata disappeared after writing")?;
    if persisted != *metadata {
        bail!("core metadata changed while being written");
    }
    Ok(())
}

fn now_epoch() -> Result<u64> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs();
    if seconds == 0 {
        bail!("system clock has an invalid value");
    }
    Ok(seconds)
}

fn validate_version_line(version: &str) -> Result<()> {
    if version.is_empty()
        || version.len() > 1024
        || version.chars().any(char::is_control)
        || !version.to_ascii_lowercase().contains("mihomo")
    {
        bail!("core version output is invalid");
    }
    Ok(())
}

fn imported_version_key(version: &str) -> Result<String> {
    for token in version.split_ascii_whitespace() {
        let token = token.trim_matches(|character: char| {
            !character.is_ascii_alphanumeric() && !matches!(character, '.' | '-' | '_')
        });
        if let Some(commit) = token.strip_prefix("alpha-")
            && (7..=40).contains(&commit.len())
            && commit.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return sanitize_version_key(token);
        }
        if token.starts_with('v') && normalize_stable_tag(token).is_ok() {
            return sanitize_version_key(token);
        }
    }
    bail!("Mihomo version output does not contain a stable or alpha version")
}

fn expected_version_key(expected: &str) -> Result<String> {
    if let Some(commit) = expected.strip_prefix("alpha-") {
        if !(7..=40).contains(&commit.len()) || !commit.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            bail!("expected alpha version is invalid");
        }
        return sanitize_version_key(expected);
    }
    sanitize_version_key(&normalize_stable_tag(expected)?)
}

fn version_output_matches(version: &str, expected: &str) -> Result<bool> {
    Ok(imported_version_key(version)? == expected_version_key(expected)?)
}

async fn run_version_check(
    path: &Path,
    expected: Option<&str>,
    timeout_duration: Duration,
) -> Result<String> {
    let mut command = Command::new(path);
    command
        .arg("-v")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = command
        .spawn()
        .with_context(|| format!("failed to execute {}", path.display()))?;
    let stdout = child
        .stdout
        .take()
        .context("failed to capture core stdout")?;
    let stderr = child
        .stderr
        .take()
        .context("failed to capture core stderr")?;
    let output_limit = u64::try_from(MAX_VERSION_OUTPUT_BYTES)
        .context("Mihomo version output limit does not fit in u64")?;
    let stdout_task = tokio::spawn(read_async_capped(stdout, output_limit));
    let stderr_task = tokio::spawn(read_async_capped(stderr, output_limit));

    let status = match tokio::time::timeout(timeout_duration, child.wait()).await {
        Ok(result) => result.context("failed to wait for Mihomo version check")?,
        Err(elapsed) => {
            let cleanup = terminate_version_child(&mut child).await;
            stdout_task.abort();
            stderr_task.abort();
            let error = anyhow::Error::new(elapsed).context("Mihomo version check timed out");
            if let Err(cleanup_error) = cleanup {
                return Err(failure::aggregate(
                    "Mihomo version check timed out, and terminating it also failed",
                    error,
                    [("terminating the version check", cleanup_error)],
                ));
            }
            return Err(error);
        }
    };
    let stdout = stdout_task
        .await
        .context("core stdout reader task failed")??;
    let stderr = stderr_task
        .await
        .context("core stderr reader task failed")??;
    if !status.success() {
        bail!("Mihomo version check exited with {status}");
    }
    let stdout = std::str::from_utf8(&stdout).context("core version output is not UTF-8")?;
    let stderr = std::str::from_utf8(&stderr).context("core version error output is not UTF-8")?;
    let version = stdout
        .lines()
        .chain(stderr.lines())
        .map(str::trim)
        .find(|line| !line.is_empty())
        .context("Mihomo version check returned no output")?
        .to_owned();
    validate_version_line(&version)?;
    if let Some(expected) = expected
        && !version_output_matches(&version, expected)?
    {
        bail!("Mihomo version output does not match the selected release");
    }
    Ok(version)
}

async fn terminate_version_child(child: &mut Child) -> Result<()> {
    let kill = child.kill().await.context("failed to kill version check");
    let wait = child.wait().await.context("failed to reap version check");
    match (kill, wait) {
        (Ok(()), Ok(_)) => Ok(()),
        (Err(error), Ok(_)) | (Ok(()), Err(error)) => Err(error),
        (Err(kill_error), Err(wait_error)) => Err(failure::aggregate(
            "killing the version check failed, and reaping it also failed",
            kill_error,
            [("reaping the version check", wait_error)],
        )),
    }
}

#[cfg(unix)]
fn ensure_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .with_context(|| format!("failed to inspect {}", path.display()))?
        .permissions()
        .mode();
    if mode & 0o100 == 0 {
        bail!("installed core is not executable by its owner");
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_executable(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)
        .with_context(|| format!("failed to open {}", path.display()))?
        .sync_all()
        .with_context(|| format!("failed to sync {}", path.display()))
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    use flate2::{Compression, write::GzEncoder};
    #[cfg(unix)]
    use serde_json::json;
    use tempfile::tempdir;
    #[cfg(unix)]
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };
    use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

    use super::*;

    const ZERO_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    fn github_asset(name: &str) -> GithubAsset {
        GithubAsset {
            name: name.to_owned(),
            browser_download_url: "http://127.0.0.1/asset".to_owned(),
            size: 123,
            digest: Some(format!("sha256:{ZERO_SHA256}")),
        }
    }

    fn test_api_base() -> Url {
        Url::parse("http://127.0.0.1/").unwrap()
    }

    #[test]
    fn stable_asset_selection_uses_exact_reference_stems() {
        let release = GithubRelease {
            tag_name: "v1.2.3".to_owned(),
            draft: false,
            prerelease: false,
            assets: vec![
                github_asset("mihomo-linux-amd64-v1.2.3.gz"),
                github_asset("mihomo-linux-amd64-v2-v1.2.3.gz"),
                github_asset("mihomo-linux-amd64-v2-go123-v1.2.3.gz"),
                github_asset("mihomo-linux-amd64-v3-v1.2.3.gz"),
            ],
        };
        let linux = Platform {
            os: "linux".to_owned(),
            arch: "amd64".to_owned(),
        };
        let selected =
            select_release_asset(&release, &linux, CoreOrigin::StableLatest, &test_api_base())
                .unwrap();
        assert_eq!(selected.name, "mihomo-linux-amd64-v2-v1.2.3.gz");

        let darwin = Platform {
            os: "darwin".to_owned(),
            arch: "amd64".to_owned(),
        };
        assert_eq!(
            darwin.asset_stem(CoreOrigin::StableLatest),
            "mihomo-darwin-amd64-v2-go122"
        );
        assert_eq!(
            darwin.asset_stem(CoreOrigin::Alpha),
            "mihomo-darwin-amd64-v1-go122"
        );
        let darwin_arm = Platform {
            os: "darwin".to_owned(),
            arch: "arm64".to_owned(),
        };
        assert_eq!(
            darwin_arm.asset_stem(CoreOrigin::StableTag),
            "mihomo-darwin-arm64-go122"
        );
        assert_eq!(
            darwin_arm.asset_stem(CoreOrigin::Alpha),
            "mihomo-darwin-arm64-go122"
        );

        let linux_armv7 = Platform {
            os: "linux".to_owned(),
            arch: "armv7".to_owned(),
        };
        assert!(linux_armv7.validate().is_ok());
        assert_eq!(
            linux_armv7.asset_stem(CoreOrigin::StableLatest),
            "mihomo-linux-armv7"
        );
        let arm_release = GithubRelease {
            tag_name: "v1.2.3".to_owned(),
            draft: false,
            prerelease: false,
            assets: vec![github_asset("mihomo-linux-armv7-v1.2.3.gz")],
        };
        let arm_selected = select_release_asset(
            &arm_release,
            &linux_armv7,
            CoreOrigin::StableLatest,
            &test_api_base(),
        )
        .unwrap();
        assert_eq!(arm_selected.name, "mihomo-linux-armv7-v1.2.3.gz");

        let windows_armv7 = Platform {
            os: "windows".to_owned(),
            arch: "armv7".to_owned(),
        };
        assert!(windows_armv7.validate().is_err());
    }

    #[test]
    fn version_matching_compares_complete_version_tokens() {
        assert!(version_output_matches("Mihomo Meta v1.19.2 linux", "1.19.2").unwrap());
        assert!(!version_output_matches("Mihomo Meta v1.19.20 linux", "1.19.2").unwrap());
        assert!(
            version_output_matches("Mihomo Meta alpha-abcdef0 linux", "alpha-abcdef0").unwrap()
        );
        assert!(
            !version_output_matches("Mihomo Meta alpha-abcdef01 linux", "alpha-abcdef0").unwrap()
        );
    }

    #[test]
    fn alpha_asset_selection_rejects_tuned_and_toolchain_variants() {
        let release = GithubRelease {
            tag_name: ALPHA_TAG.to_owned(),
            draft: false,
            prerelease: true,
            assets: vec![
                github_asset("mihomo-linux-amd64-v2-alpha-abcdef0.gz"),
                github_asset("mihomo-linux-amd64-v2-go123-alpha-abcdef0.gz"),
                github_asset("mihomo-linux-amd64-v3-alpha-abcdef0.gz"),
            ],
        };
        let platform = Platform {
            os: "linux".to_owned(),
            arch: "amd64".to_owned(),
        };
        let selected =
            select_release_asset(&release, &platform, CoreOrigin::Alpha, &test_api_base()).unwrap();
        assert_eq!(selected.name, "mihomo-linux-amd64-v2-alpha-abcdef0.gz");
        assert_eq!(selected.version_key, "alpha-abcdef0");
    }

    #[test]
    fn release_asset_without_authoritative_digest_is_rejected() {
        let mut asset = github_asset("mihomo-linux-arm64-v1.2.3.gz");
        asset.digest = None;
        let release = GithubRelease {
            tag_name: "v1.2.3".to_owned(),
            draft: false,
            prerelease: false,
            assets: vec![asset],
        };
        let platform = Platform {
            os: "linux".to_owned(),
            arch: "arm64".to_owned(),
        };
        assert!(
            select_release_asset(
                &release,
                &platform,
                CoreOrigin::StableLatest,
                &test_api_base(),
            )
            .is_err()
        );
    }

    #[test]
    fn zip_extraction_reads_only_the_exact_top_level_binary() {
        let cursor = Cursor::new(Vec::new());
        let mut writer = ZipWriter::new(cursor);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        writer.start_file("notes.txt", options).unwrap();
        writer.write_all(b"ignored").unwrap();
        writer
            .start_file("mihomo-windows-amd64-v2.exe", options)
            .unwrap();
        writer.write_all(b"expected binary").unwrap();
        let archive = writer.finish().unwrap().into_inner();

        let extracted = extract_binary(
            "mihomo-windows-amd64-v2-v1.2.3.zip",
            "v1.2.3",
            "mihomo-windows-amd64-v2",
            &archive,
            1024,
        )
        .unwrap();
        assert_eq!(extracted, b"expected binary");

        let cursor = Cursor::new(Vec::new());
        let mut writer = ZipWriter::new(cursor);
        writer.start_file("nested/other.exe", options).unwrap();
        writer.write_all(b"unexpected").unwrap();
        writer
            .start_file("mihomo-windows-amd64-v2.exe", options)
            .unwrap();
        writer.write_all(b"expected").unwrap();
        let archive = writer.finish().unwrap().into_inner();
        assert!(
            extract_binary(
                "mihomo-windows-amd64-v2-v1.2.3.zip",
                "v1.2.3",
                "mihomo-windows-amd64-v2",
                &archive,
                1024,
            )
            .is_err()
        );
    }

    #[test]
    fn gzip_extraction_enforces_the_decompressed_limit() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&vec![42_u8; 1025]).unwrap();
        let archive = encoder.finish().unwrap();
        assert!(
            extract_binary(
                "mihomo-linux-arm64-v1.2.3.gz",
                "v1.2.3",
                "mihomo-linux-arm64",
                &archive,
                1024,
            )
            .is_err()
        );
    }

    #[test]
    fn metadata_validation_rejects_path_traversal() {
        let metadata = CoreMetadata {
            schema_version: CORE_METADATA_VERSION,
            install_id: format!("../escape-{ZERO_SHA256}"),
            origin: CoreOrigin::Import,
            release_tag: None,
            asset_name: None,
            platform: Platform::current().unwrap(),
            source_sha256: ZERO_SHA256.to_owned(),
            source_size: 1,
            binary_sha256: ZERO_SHA256.to_owned(),
            binary_size: 1,
            version: "Mihomo Meta v1.2.3".to_owned(),
            installed_at: 1,
        };
        assert!(metadata.validate().is_err());
    }

    #[cfg(unix)]
    fn test_core_script(version: &str) -> Vec<u8> {
        format!("#!/bin/sh\nprintf '%s\\n' 'Mihomo Meta {version} test'\n").into_bytes()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn offline_import_is_verified_immutable_and_digest_idempotent() {
        let home = tempdir().unwrap();
        let source = home.path().join("offline-core");
        tokio::fs::write(&source, test_core_script("v9.8.7"))
            .await
            .unwrap();
        let store = CoreStore::new(home.path().join("app")).unwrap();

        let installed = store.import_binary(&source, false).await.unwrap();
        assert_eq!(installed.status, InstallStatus::Installed);
        assert!(installed.core.path.exists());
        assert!(installed.core.metadata.install_id.starts_with("v9.8.7-"));
        assert_ne!(
            std::fs::metadata(&installed.core.path)
                .unwrap()
                .permissions()
                .mode()
                & 0o100,
            0
        );

        let unchanged = store.import_binary(&source, false).await.unwrap();
        assert_eq!(unchanged.status, InstallStatus::Unchanged);
        assert_eq!(unchanged.core, installed.core);
        assert_eq!(
            store.verify_current().await.unwrap(),
            Some(installed.core.clone())
        );

        tokio::fs::write(&installed.core.path, test_core_script("v9.8.8"))
            .await
            .unwrap();
        assert!(store.verify_current().await.is_err());

        assert!(
            store
                .remove(&installed.core.metadata.install_id)
                .await
                .is_err()
        );
        assert!(
            store
                .remove_current(&installed.core.metadata.install_id)
                .await
                .unwrap()
        );
        assert!(store.current().await.unwrap().is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn import_repairs_an_incomplete_final_installation_and_stale_staging() {
        let home = tempdir().unwrap();
        let source = home.path().join("offline-core");
        let binary = test_core_script("v9.8.7");
        tokio::fs::write(&source, &binary).await.unwrap();

        let app_home = home.path().join("app");
        let store = CoreStore::new(app_home.clone()).unwrap();
        store.ensure_store().unwrap();
        let digest = sha256_bytes(&binary);
        let install_id = format!("v9.8.7-{digest}");
        let incomplete = store.installation_dir(&install_id);
        tokio::fs::create_dir(&incomplete).await.unwrap();
        tokio::fs::write(incomplete.join(store.platform.binary_name()), b"partial")
            .await
            .unwrap();

        let stale = app_home.join("cores/.staging-999-0");
        tokio::fs::create_dir(&stale).await.unwrap();
        tokio::fs::write(stale.join("partial"), b"partial")
            .await
            .unwrap();

        let installed = store.import_binary(&source, false).await.unwrap();
        assert_eq!(installed.core.metadata.install_id, install_id);
        assert!(!stale.exists());
        assert_eq!(store.verify_current().await.unwrap(), Some(installed.core));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn version_check_rejects_a_longer_version_with_the_same_prefix() {
        let home = tempdir().unwrap();
        let core = home.path().join("mihomo");
        tokio::fs::write(&core, test_core_script("v1.19.20"))
            .await
            .unwrap();
        let mut permissions = tokio::fs::metadata(&core).await.unwrap().permissions();
        permissions.set_mode(0o700);
        tokio::fs::set_permissions(&core, permissions)
            .await
            .unwrap();

        assert!(
            run_version_check(&core, Some("1.19.2"), Duration::from_secs(1))
                .await
                .is_err()
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn github_install_checks_digest_and_skips_only_without_force() {
        let server = MockServer::start().await;
        let home = tempdir().unwrap();
        let store = CoreStore::builder(home.path().to_path_buf())
            .api_base(server.uri())
            .build()
            .unwrap();
        let binary = test_core_script("v9.9.9");
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&binary).unwrap();
        let archive = encoder.finish().unwrap();
        let digest = sha256_bytes(&archive);
        let asset_name = format!(
            "{}-v9.9.9.{}",
            store.platform.asset_stem(CoreOrigin::StableLatest),
            store.platform.archive_extension()
        );
        let release = json!({
            "tag_name": "v9.9.9",
            "draft": false,
            "prerelease": false,
            "assets": [{
                "name": asset_name,
                "browser_download_url": format!("{}/asset", server.uri()),
                "size": archive.len(),
                "digest": format!("sha256:{digest}"),
            }],
        });
        Mock::given(method("GET"))
            .and(path("/repos/MetaCubeX/mihomo/releases/latest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(release))
            .expect(3)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/asset"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(archive))
            .expect(2)
            .mount(&server)
            .await;

        assert_eq!(
            store.install_stable(false).await.unwrap().status,
            InstallStatus::Installed
        );
        assert_eq!(
            store.install_stable(false).await.unwrap().status,
            InstallStatus::Unchanged
        );
        assert_eq!(
            store.install_stable(true).await.unwrap().status,
            InstallStatus::Installed
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn network_errors_do_not_expose_request_urls() {
        let home = tempdir().unwrap();
        let store = CoreStore::builder(home.path().to_path_buf())
            .api_base("http://127.0.0.1:1/private-path?token=hidden")
            .request_timeout(Duration::from_millis(250))
            .build()
            .unwrap();
        let error = store
            .install(CoreRelease::StableLatest, false)
            .await
            .unwrap_err()
            .to_string();
        assert!(!error.contains("127.0.0.1"));
        assert!(!error.contains("private-path"));
        assert!(!error.contains("token"));
    }
}
