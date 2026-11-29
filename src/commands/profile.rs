use std::{
    collections::HashSet,
    fs::OpenOptions,
    io::{self, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use fs2::FileExt;
use futures_util::StreamExt;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::{
    cli::{ProfileArgs, ProfileCommand},
    client::ApiClient,
    failure,
    managed::{
        core::CoreStore,
        paths::{AppPaths, remove_file_if_exists},
        process, runtime as managed_runtime,
    },
    output::{Output, ResourceKind},
};

const INDEX_VERSION: u32 = 1;
const MAX_PROFILE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProfileIndex {
    #[serde(default = "index_version")]
    version: u32,
    active: Option<String>,
    profiles: Vec<Profile>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Profile {
    id: String,
    name: String,
    source: String,
    source_kind: SourceKind,
    file: String,
    updated_at: u64,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum SourceKind {
    Local,
    Remote,
    Stdin,
}

const fn index_version() -> u32 {
    INDEX_VERSION
}

#[allow(clippy::too_many_lines)]
pub async fn profile(client: &ApiClient, output: &Output, args: ProfileArgs) -> Result<()> {
    let root = profile_root(args.data_dir)?;
    let store = ProfileStore::new(root);

    match args.command {
        ProfileCommand::List => {
            let index = store.read_index().await?;
            let values: Vec<Value> = index
                .profiles
                .iter()
                .map(|profile| public_profile(profile, index.active.as_deref()))
                .collect();
            output.print(ResourceKind::ProfileList, &Value::Array(values))
        }
        ProfileCommand::Add {
            source,
            name,
            force,
            activate,
            allow_invalid_cert,
        } => {
            let loaded = load_source(&source, allow_invalid_cert).await?;
            validate_profile(&loaded.bytes)?;
            let name = name
                .or_else(|| infer_name(&source, &loaded.resolved_source))
                .context("could not infer a profile name; pass --name")?;
            validate_name(&name)?;

            let _lock = store.lock()?;
            let mut index = store.read_index().await?;
            let old_index = index.clone();
            let existing = find_profile(&index, &name).cloned();
            if existing.is_some() && !force {
                bail!("profile `{name}` already exists; pass --force to replace it");
            }

            let id = existing
                .as_ref()
                .map_or_else(|| profile_id(&name), |profile| profile.id.clone());
            let file = format!("profiles/{id}.yaml");
            let entry = Profile {
                id: id.clone(),
                name: name.clone(),
                source: loaded.resolved_source,
                source_kind: loaded.kind,
                file,
                updated_at: now_epoch()?,
            };
            let path = store.document_path(&entry)?;
            let old_bytes = read_optional_document(&path).await?;
            store.write_document(&path, &loaded.bytes).await?;

            let was_active = existing
                .as_ref()
                .is_some_and(|profile| index.active.as_deref() == Some(profile.id.as_str()));
            if let Some(existing) = index.profiles.iter_mut().find(|profile| profile.id == id) {
                *existing = entry.clone();
            } else {
                index.profiles.push(entry.clone());
            }
            if activate {
                index.active = Some(id);
            }
            sort_profiles(&mut index);
            if let Err(error) = store.write_index(&index).await {
                let recovery =
                    restore_profile_state(&store, &path, old_bytes.as_deref(), &old_index).await;
                return Err(with_recovery(
                    error,
                    recovery,
                    "failed to commit profile index; previous profile state was restored",
                    "failed to commit profile index, and restoring previous profile state also failed",
                ));
            }
            let reload_error = if activate || was_active {
                reload_profile(client, &store, &path, false).await.err()
            } else {
                None
            };
            if let Some(error) = reload_error {
                let recovery =
                    restore_profile_state(&store, &path, old_bytes.as_deref(), &old_index).await;
                return Err(with_recovery(
                    error,
                    recovery,
                    "controller reload failed; previous profile state was restored",
                    "controller reload failed, and restoring previous profile state also failed",
                ));
            }
            output.success(
                "profile.add",
                Some(&public_profile(&entry, index.active.as_deref())),
            )
        }
        ProfileCommand::Get { name } => {
            let index = store.read_index().await?;
            let profile = require_profile(&index, &name)?;
            output.print(
                ResourceKind::Generic,
                &public_profile(profile, index.active.as_deref()),
            )
        }
        ProfileCommand::Activate { name, force } => {
            let _lock = store.lock()?;
            let mut index = store.read_index().await?;
            let old_index = index.clone();
            let profile = require_profile(&index, &name)?.clone();
            let path = store.document_path(&profile)?;
            index.active = Some(profile.id.clone());
            store.write_index(&index).await?;
            let payload_bytes = match reload_profile(client, &store, &path, force).await {
                Ok(payload_bytes) => payload_bytes,
                Err(error) => {
                    let recovery = store.write_index(&old_index).await;
                    return Err(with_recovery(
                        error,
                        recovery,
                        "controller reload failed; active marker was restored",
                        "controller reload failed, and restoring the active marker also failed",
                    ));
                }
            };
            output.success(
                "profile.activate",
                Some(&json!({
                    "name": profile.name,
                    "force": force,
                    "payloadBytes": payload_bytes,
                })),
            )
        }
        ProfileCommand::Update {
            name,
            allow_invalid_cert,
            force,
        } => {
            let _lock = store.lock()?;
            let mut index = store.read_index().await?;
            let position = profile_position(&index, &name)?;
            update_profile(
                client,
                &store,
                &mut index,
                position,
                allow_invalid_cert,
                force,
            )
            .await?;
            output.success(
                "profile.update",
                Some(&public_profile(
                    &index.profiles[position],
                    index.active.as_deref(),
                )),
            )?;
            Ok(())
        }
        ProfileCommand::UpdateAll {
            allow_invalid_cert,
            force,
        } => {
            let _lock = store.lock()?;
            let mut index = store.read_index().await?;
            let mut updated = Vec::new();
            let mut failed = Vec::new();
            for position in 0..index.profiles.len() {
                if matches!(index.profiles[position].source_kind, SourceKind::Stdin) {
                    continue;
                }
                let name = index.profiles[position].name.clone();
                match update_profile(
                    client,
                    &store,
                    &mut index,
                    position,
                    allow_invalid_cert,
                    force,
                )
                .await
                {
                    Ok(()) => updated.push(name),
                    Err(error) => failed.push(json!({"name": name, "error": error.to_string()})),
                }
            }
            let summary = json!({"updated": updated, "failed": failed});
            output.print(ResourceKind::Generic, &summary)?;
            if summary["failed"]
                .as_array()
                .is_some_and(|items| !items.is_empty())
            {
                bail!("one or more profiles could not be updated");
            }
            Ok(())
        }
        ProfileCommand::Remove { name, force } => {
            let _lock = store.lock()?;
            let mut index = store.read_index().await?;
            let old_index = index.clone();
            let position = profile_position(&index, &name)?;
            let profile = index.profiles[position].clone();
            let path = store.document_path(&profile)?;
            let is_active = index.active.as_deref() == Some(profile.id.as_str());
            if is_active && !force {
                bail!(
                    "profile `{}` is active; pass --force to remove it",
                    profile.name
                );
            }
            index.profiles.remove(position);
            if is_active {
                index.active = None;
            }
            let old_bytes = read_optional_document(&path).await?;
            store.write_index(&index).await?;
            if let Err(error) = remove_file_if_exists(&path).await {
                let recovery =
                    restore_profile_state(&store, &path, old_bytes.as_deref(), &old_index).await;
                return Err(with_recovery(
                    error,
                    recovery,
                    "profile removal failed; previous profile state was restored",
                    "profile removal failed, and restoring previous profile state also failed",
                ));
            }
            let paths = AppPaths::new(store.root.clone())?;
            if is_active
                && is_managed_store(client, &paths).await?
                && let Err(error) = reload_profile(client, &store, &paths.config(), false).await
            {
                let recovery = async {
                    restore_profile_state(&store, &path, old_bytes.as_deref(), &old_index).await?;
                    reload_profile(client, &store, &path, false)
                        .await
                        .map(|_| ())
                }
                .await;
                return Err(with_recovery(
                    error,
                    recovery,
                    "active profile removal failed; previous profile state was restored and reloaded",
                    "active profile removal failed, and restoring or reloading previous profile state also failed",
                ));
            }
            output.success("profile.remove", Some(&json!({"name": profile.name})))
        }
        ProfileCommand::Rename { name, new_name } => {
            validate_name(&new_name)?;
            let _lock = store.lock()?;
            let mut index = store.read_index().await?;
            let position = profile_position(&index, &name)?;
            if index
                .profiles
                .iter()
                .enumerate()
                .any(|(candidate, profile)| {
                    candidate != position && names_equal(&profile.name, &new_name)
                })
            {
                bail!("profile `{new_name}` already exists");
            }
            let old_name = index.profiles[position].name.clone();
            index.profiles[position].name.clone_from(&new_name);
            sort_profiles(&mut index);
            store.write_index(&index).await?;
            output.success(
                "profile.rename",
                Some(&json!({"oldName": old_name, "name": new_name})),
            )
        }
        ProfileCommand::Cat { name } => {
            let index = store.read_index().await?;
            let profile = require_profile(&index, &name)?;
            let bytes = tokio::fs::read(store.document_path(profile)?)
                .await
                .with_context(|| format!("failed to read profile `{}`", profile.name))?;
            write_stdout_exact(&bytes)
        }
        ProfileCommand::Export { name, destination } => {
            let index = store.read_index().await?;
            let profile = require_profile(&index, &name)?;
            let bytes = tokio::fs::read(store.document_path(profile)?)
                .await
                .with_context(|| format!("failed to read profile `{}`", profile.name))?;
            if destination == Path::new("-") {
                write_stdout_exact(&bytes)
            } else {
                atomic_write(&destination, &bytes).await?;
                output.success(
                    "profile.export",
                    Some(&json!({"name": profile.name, "destination": destination})),
                )
            }
        }
    }
}

struct ProfileStore {
    root: PathBuf,
}

impl ProfileStore {
    const fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn index_path(&self) -> PathBuf {
        self.root.join("profiles.json")
    }

    fn document_path(&self, profile: &Profile) -> Result<PathBuf> {
        validate_profile_entry(profile)?;
        Ok(self.root.join(&profile.file))
    }

    fn lock(&self) -> Result<StoreLock> {
        AppPaths::new(self.root.clone())?.ensure()?;
        let path = self.root.join("profiles.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("failed to open {}", path.display()))?;
        file.try_lock_exclusive().with_context(|| {
            format!(
                "profile store is locked by another process ({})",
                path.display()
            )
        })?;
        secure_file(&path)?;
        Ok(StoreLock(file))
    }

    async fn read_index(&self) -> Result<ProfileIndex> {
        let path = self.index_path();
        let Some(bytes) = read_optional_document(&path).await? else {
            return Ok(ProfileIndex {
                version: INDEX_VERSION,
                ..ProfileIndex::default()
            });
        };
        let index: ProfileIndex =
            serde_json::from_slice(&bytes).context("local profile index is invalid JSON")?;
        validate_index(&index)?;
        Ok(index)
    }

    async fn write_index(&self, index: &ProfileIndex) -> Result<()> {
        let bytes =
            serde_json::to_vec_pretty(index).context("failed to serialize profile index")?;
        atomic_write(&self.index_path(), &bytes).await
    }

    async fn write_document(&self, path: &Path, bytes: &[u8]) -> Result<()> {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("failed to create {}", parent.display()))?;
            secure_directory(parent)?;
        }
        atomic_write(path, bytes).await
    }
}

struct StoreLock(std::fs::File);

impl Drop for StoreLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.0);
    }
}

struct LoadedSource {
    bytes: Vec<u8>,
    resolved_source: String,
    kind: SourceKind,
}

async fn load_source(source: &str, allow_invalid_cert: bool) -> Result<LoadedSource> {
    if source == "-" {
        let bytes = read_bounded(tokio::io::stdin(), MAX_PROFILE_BYTES, "stdin").await?;
        return Ok(LoadedSource {
            bytes,
            resolved_source: "-".into(),
            kind: SourceKind::Stdin,
        });
    }

    if let Some(url) = Url::parse(source)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
    {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .danger_accept_invalid_certs(allow_invalid_cert)
            .user_agent(concat!("hsalc/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("failed to create profile download client")?;
        let response = client
            .get(url.clone())
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("failed to download profile from {}", safe_source(source)))?;
        let status = response.status();
        if !status.is_success() {
            bail!("profile source {} returned {status}", safe_source(source));
        }
        if response
            .content_length()
            .is_some_and(|size| size > MAX_PROFILE_BYTES as u64)
        {
            bail!("profile exceeds the {MAX_PROFILE_BYTES} byte limit");
        }
        let mut stream = response.bytes_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk
                .map_err(reqwest::Error::without_url)
                .context("failed to read profile download")?;
            if bytes.len().saturating_add(chunk.len()) > MAX_PROFILE_BYTES {
                bail!("profile exceeds the {MAX_PROFILE_BYTES} byte limit");
            }
            bytes.extend_from_slice(&chunk);
        }
        enforce_size(&bytes)?;
        return Ok(LoadedSource {
            bytes,
            resolved_source: url.to_string(),
            kind: SourceKind::Remote,
        });
    }

    let path = PathBuf::from(source);
    let canonical = tokio::fs::canonicalize(&path)
        .await
        .with_context(|| format!("failed to resolve {}", path.display()))?;
    let metadata = tokio::fs::metadata(&canonical)
        .await
        .with_context(|| format!("failed to inspect {}", canonical.display()))?;
    if metadata.is_file() && metadata.len() > MAX_PROFILE_BYTES as u64 {
        bail!("profile exceeds the {MAX_PROFILE_BYTES} byte limit");
    }
    let file = tokio::fs::File::open(&canonical)
        .await
        .with_context(|| format!("failed to open {}", canonical.display()))?;
    let bytes = read_bounded(file, MAX_PROFILE_BYTES, &canonical.display().to_string()).await?;
    Ok(LoadedSource {
        bytes,
        resolved_source: canonical.display().to_string(),
        kind: SourceKind::Local,
    })
}

async fn read_bounded(
    reader: impl tokio::io::AsyncRead + Unpin,
    limit: usize,
    label: &str,
) -> Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;

    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    reader
        .take(cap)
        .read_to_end(&mut bytes)
        .await
        .with_context(|| format!("failed to read {label}"))?;
    if bytes.len() > limit {
        bail!("profile exceeds the {limit} byte limit");
    }
    if bytes.is_empty() {
        bail!("profile is empty");
    }
    Ok(bytes)
}

async fn update_profile(
    client: &ApiClient,
    store: &ProfileStore,
    index: &mut ProfileIndex,
    position: usize,
    allow_invalid_cert: bool,
    force: bool,
) -> Result<()> {
    let old_index = index.clone();
    let profile = index.profiles[position].clone();
    if matches!(profile.source_kind, SourceKind::Stdin) {
        bail!(
            "profile `{}` was read from stdin and has no reusable source",
            profile.name
        );
    }
    let loaded = load_source(&profile.source, allow_invalid_cert).await?;
    validate_profile(&loaded.bytes)?;
    let updated_at = now_epoch()?;
    let path = store.document_path(&profile)?;
    let old_bytes = tokio::fs::read(&path)
        .await
        .with_context(|| format!("failed to read existing profile `{}`", profile.name))?;
    store.write_document(&path, &loaded.bytes).await?;

    index.profiles[position].updated_at = updated_at;
    index.profiles[position].source = loaded.resolved_source;
    index.profiles[position].source_kind = loaded.kind;
    if let Err(error) = store.write_index(index).await {
        *index = old_index;
        let recovery = restore_profile_state(store, &path, Some(&old_bytes), index).await;
        return Err(with_recovery(
            error,
            recovery,
            "failed to commit profile index; previous profile state was restored",
            "failed to commit profile index, and restoring previous profile state also failed",
        ));
    }

    let active = index.active.as_deref() == Some(profile.id.as_str());
    let reload_error = if active {
        reload_profile(client, store, &path, force).await.err()
    } else {
        None
    };
    if let Some(error) = reload_error {
        *index = old_index;
        let recovery = restore_profile_state(store, &path, Some(&old_bytes), index).await;
        return Err(with_recovery(
            error,
            recovery,
            "controller reload failed; previous profile state was restored",
            "controller reload failed, and restoring previous profile state also failed",
        ));
    }
    Ok(())
}

async fn reload_profile(
    client: &ApiClient,
    store: &ProfileStore,
    path: &Path,
    force: bool,
) -> Result<usize> {
    let paths = AppPaths::new(store.root.clone())?;
    let managed = is_managed_store(client, &paths).await?;
    let (materialized, bytes) = if managed {
        let prepared = managed_runtime::prepare(&paths).await?;
        let bytes = prepared.bytes.clone();
        (Some(prepared), bytes)
    } else {
        let source_bytes = tokio::fs::read(path)
            .await
            .with_context(|| format!("failed to read {}", path.display()))?;
        validate_profile(&source_bytes)?;
        (None, source_bytes)
    };
    if let Some(prepared) = &materialized {
        let core = CoreStore::new(paths.home().to_owned())?
            .verify_current()
            .await?
            .context("managed core metadata exists but no core is selected")?;
        validate_prepared_config(&core.path, &paths, &prepared.bytes).await?;
        if !process::is_running(&paths)? {
            managed_runtime::commit(prepared).await?;
            managed_runtime::cleanup_snapshots(&paths, &prepared.destination).await?;
            return Ok(bytes.len());
        }
    }
    let payload = String::from_utf8(bytes).context("profile is not valid UTF-8")?;
    let payload_bytes = payload.len();
    let body = json!({"path": "", "payload": payload});
    let old_runtime = if managed {
        read_optional_document(&paths.runtime_config()).await?
    } else {
        None
    };
    if let Some(prepared) = &materialized {
        managed_runtime::commit(prepared).await?;
    }
    if let Err(error) = client
        .mutate(
            Method::PUT,
            "/configs",
            &[("force", force.to_string())],
            Some(&body),
        )
        .await
    {
        if managed {
            let recovery = rollback_runtime(&paths.runtime_config(), old_runtime.as_deref()).await;
            return Err(with_recovery(
                error,
                recovery,
                "controller reload failed; previous runtime configuration was restored",
                "controller reload failed, and restoring the previous runtime configuration also failed",
            ));
        }
        return Err(error);
    }
    if let Some(prepared) = &materialized {
        managed_runtime::cleanup_snapshots(&paths, &prepared.destination).await?;
    }
    Ok(payload_bytes)
}

async fn is_managed_store(client: &ApiClient, paths: &AppPaths) -> Result<bool> {
    if !paths.core_metadata().exists() {
        return Ok(false);
    }
    let settings = managed_runtime::read_settings(paths).await?;
    Ok(client.matches_managed(&format!("http://{}", settings.controller_listen), paths))
}

async fn validate_prepared_config(binary: &Path, paths: &AppPaths, bytes: &[u8]) -> Result<()> {
    let check = paths
        .home()
        .join(format!(".runtime-check-{}.yaml", std::process::id()));
    crate::managed::paths::atomic_write(&check, bytes, false).await?;
    let validation = process::validate_config(binary, paths, &check).await;
    let cleanup = remove_file_if_exists(&check).await;
    match (validation, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(error), Err(cleanup_error)) => Err(failure::aggregate(
            "configuration validation failed, and its temporary file could not be removed",
            error,
            [("removing the validation file", cleanup_error)],
        )),
    }
}

async fn rollback_runtime(path: &Path, old: Option<&[u8]>) -> Result<()> {
    if let Some(bytes) = old {
        crate::managed::paths::atomic_write(path, bytes, false).await
    } else {
        remove_file_if_exists(path).await
    }
}

fn validate_profile(bytes: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(bytes).context("profile is not valid UTF-8")?;
    let document: serde_yaml::Value =
        serde_yaml::from_str(text).context("profile is not valid YAML")?;
    if !document.is_mapping() {
        bail!("profile must be a YAML mapping");
    }
    Ok(())
}

fn enforce_size(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_PROFILE_BYTES {
        bail!("profile exceeds the {MAX_PROFILE_BYTES} byte limit");
    }
    if bytes.is_empty() {
        bail!("profile is empty");
    }
    Ok(())
}

fn infer_name(source: &str, resolved: &str) -> Option<String> {
    if source == "-" {
        return None;
    }
    let candidate = Url::parse(source)
        .ok()
        .and_then(|url| {
            url.path_segments()
                .and_then(Iterator::last)
                .filter(|segment| !segment.is_empty())
                .map(ToOwned::to_owned)
        })
        .or_else(|| {
            Path::new(resolved)
                .file_name()
                .and_then(|name| name.to_str())
                .map(ToOwned::to_owned)
        })?;
    let stem = candidate
        .strip_suffix(".yaml")
        .or_else(|| candidate.strip_suffix(".yml"))
        .unwrap_or(&candidate)
        .trim();
    (!stem.is_empty()).then(|| stem.to_owned())
}

fn validate_name(name: &str) -> Result<()> {
    if name.trim().is_empty() {
        bail!("profile name must not be empty");
    }
    if name.len() > 200 {
        bail!("profile name must not exceed 200 bytes");
    }
    if name.chars().any(char::is_control) {
        bail!("profile name must not contain control characters");
    }
    Ok(())
}

fn validate_index(index: &ProfileIndex) -> Result<()> {
    if index.version != INDEX_VERSION {
        bail!(
            "unsupported profile index version {}; expected {INDEX_VERSION}",
            index.version
        );
    }
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    for profile in &index.profiles {
        validate_profile_entry(profile)?;
        if !ids.insert(profile.id.as_str()) {
            bail!(
                "profile index contains duplicate identifier `{}`",
                profile.id
            );
        }
        if !names.insert(profile.name.to_lowercase()) {
            bail!("profile index contains duplicate name `{}`", profile.name);
        }
    }
    if index
        .active
        .as_deref()
        .is_some_and(|active| !ids.contains(active))
    {
        bail!("profile index refers to a missing active profile");
    }
    Ok(())
}

fn validate_profile_entry(profile: &Profile) -> Result<()> {
    validate_name(&profile.name).context("profile index contains an invalid name")?;
    if profile.id.is_empty()
        || !profile
            .id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
    {
        bail!("profile index contains an invalid identifier");
    }
    if profile.file != format!("profiles/{}.yaml", profile.id) {
        bail!("profile index contains an invalid document path");
    }
    if profile.source.is_empty() {
        bail!("profile index contains an empty source");
    }
    Ok(())
}

fn find_profile<'a>(index: &'a ProfileIndex, name: &str) -> Option<&'a Profile> {
    index
        .profiles
        .iter()
        .find(|profile| names_equal(&profile.name, name) || profile.id == name)
}

fn require_profile<'a>(index: &'a ProfileIndex, name: &str) -> Result<&'a Profile> {
    find_profile(index, name).with_context(|| format!("profile `{name}` was not found"))
}

fn profile_position(index: &ProfileIndex, name: &str) -> Result<usize> {
    index
        .profiles
        .iter()
        .position(|profile| names_equal(&profile.name, name) || profile.id == name)
        .with_context(|| format!("profile `{name}` was not found"))
}

fn names_equal(left: &str, right: &str) -> bool {
    left.to_lowercase() == right.to_lowercase()
}

fn sort_profiles(index: &mut ProfileIndex) {
    index
        .profiles
        .sort_by_cached_key(|profile| profile.name.to_lowercase());
}

fn public_profile(profile: &Profile, active: Option<&str>) -> Value {
    json!({
        "id": profile.id,
        "name": profile.name,
        "source": safe_source(&profile.source),
        "sourceKind": profile.source_kind,
        "file": profile.file,
        "updatedAt": profile.updated_at,
        "active": active == Some(profile.id.as_str()),
    })
}

fn safe_source(source: &str) -> String {
    let Ok(mut url) = Url::parse(source) else {
        return source.to_owned();
    };
    if !matches!(url.scheme(), "http" | "https") {
        return source.to_owned();
    }
    let _ = url.set_username(if url.username().is_empty() {
        ""
    } else {
        "redacted"
    });
    let _ = url.set_password(url.password().map(|_| "redacted"));
    if url.path() != "/" && !url.path().is_empty() {
        url.set_path("/redacted");
    }
    if url.query().is_some() {
        url.set_query(Some("redacted"));
    }
    url.set_fragment(None);
    url.to_string()
}

fn profile_id(name: &str) -> String {
    let slug: String = name
        .chars()
        .flat_map(char::to_lowercase)
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '-' || character == '_' {
                character
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .chars()
        .take(40)
        .collect();
    let slug = if slug.is_empty() { "profile" } else { &slug };
    let hash = name
        .as_bytes()
        .iter()
        .fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
        });
    format!("{slug}-{hash:016x}")
}

fn profile_root(override_path: Option<PathBuf>) -> Result<PathBuf> {
    crate::managed::paths::resolve_home(override_path)
}

fn now_epoch() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")
        .map(|duration| duration.as_secs())
}

async fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let destination = path.to_owned();
    let contents = bytes.to_vec();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut file = atomic_write_file::AtomicWriteFile::open(&destination)
            .with_context(|| format!("failed to open {}", destination.display()))?;
        secure_open_file(file.as_file(), &destination)?;
        file.write_all(&contents)
            .with_context(|| format!("failed to write {}", destination.display()))?;
        file.as_file()
            .sync_all()
            .with_context(|| format!("failed to sync {}", destination.display()))?;
        file.commit()
            .with_context(|| format!("failed to commit {}", destination.display()))?;
        Ok(())
    })
    .await
    .context("atomic file writer task failed")?
}

async fn read_optional_document(path: &Path) -> Result<Option<Vec<u8>>> {
    match tokio::fs::read(path).await {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to read {}", path.display())),
    }
}

fn with_recovery(
    error: anyhow::Error,
    recovery: Result<()>,
    recovered_context: &str,
    failed_context: &str,
) -> anyhow::Error {
    match recovery {
        Ok(()) => error.context(recovered_context.to_owned()),
        Err(recovery_error) => failure::aggregate(
            failed_context,
            error,
            [("restoring the previous profile state", recovery_error)],
        ),
    }
}

async fn restore_profile_state(
    store: &ProfileStore,
    path: &Path,
    old_document: Option<&[u8]>,
    old_index: &ProfileIndex,
) -> Result<()> {
    let document_result = rollback_document(path, old_document).await;
    let index_result = store.write_index(old_index).await;
    match (document_result, index_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(document), Ok(())) => Err(document.context("document rollback failed")),
        (Ok(()), Err(index)) => Err(index.context("profile index rollback failed")),
        (Err(document), Err(index)) => Err(failure::aggregate(
            "document rollback failed, and profile index rollback also failed",
            document,
            [("restoring the profile index", index)],
        )),
    }
}

async fn rollback_document(path: &Path, old: Option<&[u8]>) -> Result<()> {
    if let Some(bytes) = old {
        atomic_write(path, bytes).await
    } else {
        remove_file_if_exists(path).await
    }
}

fn write_stdout_exact(bytes: &[u8]) -> Result<()> {
    let stdout = io::stdout();
    let mut stdout = stdout.lock();
    stdout.write_all(bytes).context("failed to write stdout")?;
    stdout.flush().context("failed to flush stdout")
}

#[cfg(unix)]
fn secure_directory(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("failed to secure {}", path.display()))
}

#[cfg(not(unix))]
fn secure_directory(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn secure_file(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed to secure {}", path.display()))
}

#[cfg(not(unix))]
fn secure_file(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn secure_open_file(file: &std::fs::File, path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed to secure {}", path.display()))
}

#[cfg(not(unix))]
fn secure_open_file(_file: &std::fs::File, _path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_safe_and_stable() {
        assert_eq!(profile_id("Japan / Main"), profile_id("Japan / Main"));
        assert!(profile_id("Japan / Main").starts_with("japan---main-"));
        assert!(!profile_id("日本").contains('/'));
    }

    #[test]
    fn source_output_redacts_credentials_and_queries() {
        let safe = safe_source("https://alice:secret@example.test/sub?token=secret");
        assert!(!safe.contains("secret"));
        assert!(safe.contains("redacted"));
    }

    #[test]
    fn profile_validation_requires_a_mapping() {
        assert!(validate_profile(b"mode: rule\n").is_ok());
        assert!(validate_profile(b"- one\n- two\n").is_err());
    }

    #[test]
    fn index_validation_rejects_document_path_traversal() {
        let index = ProfileIndex {
            version: INDEX_VERSION,
            active: None,
            profiles: vec![Profile {
                id: "../escape".into(),
                name: "unsafe".into(),
                source: "source.yaml".into(),
                source_kind: SourceKind::Local,
                file: "../../escape.yaml".into(),
                updated_at: 0,
            }],
        };
        assert!(validate_index(&index).is_err());
    }

    #[tokio::test]
    async fn read_bounded_stops_on_oversized_stream_without_exhausting_memory() {
        let error = read_bounded(tokio::io::repeat(b'a'), 1024, "stream")
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("byte limit"));
    }
}
