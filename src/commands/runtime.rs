use std::path::Path;

use anyhow::{Context, Result};
use futures_util::StreamExt;
use reqwest::Method;
use serde_json::{Value, json};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::{
    cli::{
        ApiArgs, CacheArgs, CacheCommand, CacheTarget, DebugArgs, DebugCommand, DnsArgs,
        DnsCommand, RestartArgs, StorageArgs, StorageCommand, UpdateArgs, UpdateCommand,
    },
    client::ApiClient,
    input,
    output::{Output, ResourceKind},
};

pub async fn status(client: &ApiClient, output: &Output) -> Result<()> {
    let (version, config, connections, groups, rules) = tokio::join!(
        client.json(Method::GET, "/version", &[], None),
        client.json(Method::GET, "/configs", &[], None),
        client.json(Method::GET, "/connections", &[], None),
        client.json(Method::GET, "/group", &[], None),
        client.json(Method::GET, "/rules", &[], None),
    );
    let version = version?;
    let config = config?;
    let connections = connections?;
    let groups = groups?;
    let rules = rules?;

    let selections: Vec<Value> = groups
        .get("proxies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|group| {
            Some(json!({
                "name": group.get("name")?,
                "type": group.get("type"),
                "now": group.get("now"),
                "alive": group.get("alive"),
            }))
        })
        .collect();
    let summary = json!({
        "core": version,
        "config": {
            "mode": config.get("mode"),
            "log-level": config.get("log-level"),
            "mixed-port": config.get("mixed-port"),
            "socks-port": config.get("socks-port"),
            "port": config.get("port"),
            "allow-lan": config.get("allow-lan"),
            "ipv6": config.get("ipv6"),
            "tun": config.get("tun"),
        },
        "runtime": {
            "activeConnections": connections.get("connections").and_then(Value::as_array).map_or(0, Vec::len),
            "uploadTotal": connections.get("uploadTotal"),
            "downloadTotal": connections.get("downloadTotal"),
            "memory": connections.get("memory"),
            "rules": rules.get("rules").and_then(Value::as_array).map_or(0, Vec::len),
        },
        "selections": selections,
    });
    output.print(ResourceKind::Status, &summary)
}

pub async fn version(client: &ApiClient, output: &Output) -> Result<()> {
    let value = client.json(Method::GET, "/version", &[], None).await?;
    output.print(ResourceKind::Generic, &value)
}

pub async fn dns(client: &ApiClient, output: &Output, args: DnsArgs) -> Result<()> {
    match args.command {
        DnsCommand::Query { name, r#type } => {
            let value = client
                .json(
                    Method::GET,
                    "/dns/query",
                    &[("name", name), ("type", r#type.to_ascii_uppercase())],
                    None,
                )
                .await?;
            output.print(ResourceKind::Dns, &value)
        }
    }
}

pub async fn cache(client: &ApiClient, output: &Output, args: CacheArgs) -> Result<()> {
    match args.command {
        CacheCommand::Flush { target } => {
            if matches!(target, CacheTarget::Dns | CacheTarget::All) {
                client
                    .mutate(Method::POST, "/cache/dns/flush", &[], None)
                    .await?;
            }
            if matches!(target, CacheTarget::Fakeip | CacheTarget::All) {
                client
                    .mutate(Method::POST, "/cache/fakeip/flush", &[], None)
                    .await?;
            }
            output.success(
                "cache.flush",
                Some(&json!({"target": match target {
                    CacheTarget::Dns => "dns",
                    CacheTarget::Fakeip => "fakeip",
                    CacheTarget::All => "all",
                }})),
            )
        }
    }
}

pub async fn restart(client: &ApiClient, output: &Output, args: RestartArgs) -> Result<()> {
    let details = json!({"path": args.path, "payloadBytes": args.payload.len()});
    let body = json!({"path": args.path, "payload": args.payload});
    client
        .mutate(Method::POST, "/restart", &[], Some(&body))
        .await?;
    output.success("core.restart", Some(&details))
}

pub async fn update(client: &ApiClient, output: &Output, args: UpdateArgs) -> Result<()> {
    match args.command {
        UpdateCommand::Core {
            channel,
            force,
            body,
        } => {
            let details = json!({
                "channel": channel.as_str(),
                "force": force,
                "path": body.path,
                "payloadBytes": body.payload.len(),
            });
            let body = json!({"path": body.path, "payload": body.payload});
            client
                .mutate(
                    Method::POST,
                    "/upgrade",
                    &[
                        ("channel", channel.as_str().to_owned()),
                        ("force", force.to_string()),
                    ],
                    Some(&body),
                )
                .await?;
            output.success("update.core", Some(&details))
        }
        UpdateCommand::Geo(body) => {
            let details = json!({"path": body.path, "payloadBytes": body.payload.len()});
            let body = json!({"path": body.path, "payload": body.payload});
            client
                .mutate(Method::POST, "/upgrade/geo", &[], Some(&body))
                .await?;
            output.success("update.geo", Some(&details))
        }
    }
}

pub async fn storage(client: &ApiClient, output: &Output, args: StorageArgs) -> Result<()> {
    match args.command {
        StorageCommand::Get { key } => {
            let path = format!("/storage/{}", ApiClient::segment(&key));
            let value = client.json(Method::GET, &path, &[], None).await?;
            output.print(ResourceKind::Generic, &json!({"key": key, "value": value}))
        }
        StorageCommand::Set { key, value } => {
            let value = input::data_argument(&value).await?;
            let value_type = match &value {
                Value::Null => "null",
                Value::Bool(_) => "boolean",
                Value::Number(_) => "number",
                Value::String(_) => "string",
                Value::Array(_) => "array",
                Value::Object(_) => "object",
            };
            let path = format!("/storage/{}", ApiClient::segment(&key));
            client.mutate(Method::PUT, &path, &[], Some(&value)).await?;
            output.success(
                "storage.set",
                Some(&json!({"key": key, "valueType": value_type})),
            )
        }
        StorageCommand::Delete { key } => {
            let path = format!("/storage/{}", ApiClient::segment(&key));
            client.mutate(Method::DELETE, &path, &[], None).await?;
            output.success("storage.delete", Some(&json!({"key": key})))
        }
    }
}

pub async fn debug(client: &ApiClient, output: &Output, args: DebugArgs) -> Result<()> {
    match args.command {
        DebugCommand::Gc => {
            client.mutate(Method::PUT, "/debug/gc", &[], None).await?;
            output.success("debug.gc", None)
        }
        DebugCommand::Pprof { report, raw, file } => {
            let path = format!("/debug/pprof/{}", ApiClient::segment(&report));
            let query = raw
                .then(|| ("raw", "true".to_owned()))
                .into_iter()
                .collect::<Vec<_>>();
            let response = client.stream(&path, &query).await?;
            if let Some(file) = file {
                let bytes = save_response(response, &file).await?;
                output.success(
                    "debug.pprof",
                    Some(&json!({"report": report, "file": file, "bytes": bytes})),
                )
            } else {
                let mut stdout = tokio::io::stdout();
                copy_response(response, &mut stdout).await?;
                stdout.flush().await.context("failed to flush stdout")
            }
        }
    }
}

async fn save_response(response: reqwest::Response, destination: &Path) -> Result<u64> {
    let destination = destination.to_owned();
    let atomic = tokio::task::spawn_blocking({
        let destination = destination.clone();
        move || atomic_write_file::AtomicWriteFile::open(&destination)
    })
    .await
    .context("atomic report writer task failed")?
    .with_context(|| format!("failed to open {}", destination.display()))?;
    secure_download(atomic.as_file(), &destination)?;
    let cloned = atomic
        .as_file()
        .try_clone()
        .with_context(|| format!("failed to clone {}", destination.display()))?;
    let mut file = tokio::fs::File::from_std(cloned);
    let bytes = copy_response(response, &mut file).await?;
    file.sync_all()
        .await
        .with_context(|| format!("failed to sync {}", destination.display()))?;
    drop(file);
    tokio::task::spawn_blocking(move || atomic.commit())
        .await
        .context("atomic report commit task failed")?
        .with_context(|| format!("failed to commit {}", destination.display()))?;
    Ok(bytes)
}

#[cfg(unix)]
fn secure_download(file: &std::fs::File, path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed to secure {}", path.display()))
}

#[cfg(not(unix))]
fn secure_download(_file: &std::fs::File, _path: &Path) -> Result<()> {
    Ok(())
}

async fn copy_response<W>(response: reqwest::Response, writer: &mut W) -> Result<u64>
where
    W: AsyncWrite + Unpin,
{
    let mut stream = response.bytes_stream();
    let mut written = 0_u64;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk
            .map_err(reqwest::Error::without_url)
            .context("failed to read controller response")?;
        writer
            .write_all(&chunk)
            .await
            .context("failed to write response")?;
        written = written.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
    }
    writer.flush().await.context("failed to flush response")?;
    Ok(written)
}

pub async fn api(client: &ApiClient, output: &Output, args: ApiArgs) -> Result<()> {
    let pairs = input::query_pairs(&args.query)?;
    let query: Vec<(&str, String)> = pairs
        .iter()
        .map(|(key, value)| (key.as_str(), value.clone()))
        .collect();
    let body =
        futures_util::future::OptionFuture::from(args.data.as_deref().map(input::data_argument))
            .await
            .transpose()?;
    let response = client
        .send(args.method.into(), &args.path, &query, body.as_ref())
        .await?;
    if response.bytes.is_empty() {
        return output.success(
            "api.request",
            Some(&json!({"status": response.status.as_u16()})),
        );
    }
    serde_json::from_slice::<Value>(&response.bytes).map_or_else(
        |_| output.print_raw(&response.bytes, response.content_type.as_deref()),
        |value| output.print(ResourceKind::Generic, &value),
    )
}
