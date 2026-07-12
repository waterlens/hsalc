use std::fmt::Write as _;

use anyhow::{Context, Result};
use futures_util::StreamExt;
use reqwest::{Method, Response};
use serde_json::{Value, json};

use crate::{
    cli::{
        ConnectionArgs, ConnectionCommand, ConnectionListArgs, ConnectionWatchArgs, LogsArgs,
        StreamArgs,
    },
    client::ApiClient,
    output::{Output, ResourceKind},
};

const MAX_STREAM_RECORD_BYTES: usize = 16 * 1024 * 1024;

pub async fn connection(client: &ApiClient, output: &Output, args: ConnectionArgs) -> Result<()> {
    match args.command {
        ConnectionCommand::List(args) => list_connections(client, output, args).await,
        ConnectionCommand::Watch(args) => watch_connections(client, output, args).await,
        ConnectionCommand::Close { id } => {
            let path = format!("/connections/{}", ApiClient::segment(&id));
            client.mutate(Method::DELETE, &path, &[], None).await?;
            output.success("connection.close", Some(&json!({"id": id})))
        }
        ConnectionCommand::CloseAll => {
            client
                .mutate(Method::DELETE, "/connections", &[], None)
                .await?;
            output.success("connection.close-all", None)
        }
    }
}

async fn list_connections(
    client: &ApiClient,
    output: &Output,
    args: ConnectionListArgs,
) -> Result<()> {
    let mut value = client.json(Method::GET, "/connections", &[], None).await?;
    filter_connections(&mut value, args.r#match.as_deref());
    output.print(ResourceKind::ConnectionList, &value)
}

async fn watch_connections(
    client: &ApiClient,
    output: &Output,
    args: ConnectionWatchArgs,
) -> Result<()> {
    let query = [("interval", args.interval.to_string())];
    let response = client.stream("/connections", &query).await?;
    consume_ndjson(
        response,
        output,
        ResourceKind::ConnectionList,
        args.count,
        args.r#match.as_deref(),
    )
    .await
}

pub async fn logs(client: &ApiClient, output: &Output, args: LogsArgs) -> Result<()> {
    let mut query = vec![("level", args.level.as_str().to_owned())];
    if args.structured {
        query.push(("format", "structured".to_owned()));
    }
    let response = client.stream("/logs", &query).await?;
    consume_ndjson(response, output, ResourceKind::Log, args.count, None).await
}

pub async fn traffic(client: &ApiClient, output: &Output, args: StreamArgs) -> Result<()> {
    let response = client.stream("/traffic", &[]).await?;
    consume_ndjson(response, output, ResourceKind::Traffic, args.count, None).await
}

pub async fn memory(client: &ApiClient, output: &Output, args: StreamArgs) -> Result<()> {
    let response = client.stream("/memory", &[]).await?;
    consume_ndjson(response, output, ResourceKind::Memory, args.count, None).await
}

async fn consume_ndjson(
    response: Response,
    output: &Output,
    kind: ResourceKind,
    count: usize,
    connection_filter: Option<&str>,
) -> Result<()> {
    let mut stream = response.bytes_stream();
    let mut buffer = Vec::new();
    let mut emitted = 0;

    while let Some(chunk) = stream.next().await {
        let chunk = chunk
            .map_err(reqwest::Error::without_url)
            .context("failed to read controller stream")?;
        let mut start = 0;
        for (end, byte) in chunk.iter().enumerate() {
            if *byte != b'\n' {
                continue;
            }
            append_record_bytes(&mut buffer, &chunk[start..end])?;
            if emit_record(&buffer, output, kind, connection_filter)? {
                emitted += 1;
                if count != 0 && emitted >= count {
                    return Ok(());
                }
            }
            buffer.clear();
            start = end + 1;
        }
        append_record_bytes(&mut buffer, &chunk[start..])?;
    }

    if count == 0 || emitted < count {
        emit_record(&buffer, output, kind, connection_filter)?;
    }
    Ok(())
}

fn append_record_bytes(buffer: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    if buffer.len().saturating_add(bytes.len()) > MAX_STREAM_RECORD_BYTES {
        anyhow::bail!("controller stream record exceeds the {MAX_STREAM_RECORD_BYTES} byte limit");
    }
    buffer.extend_from_slice(bytes);
    Ok(())
}

fn emit_record(
    record: &[u8],
    output: &Output,
    kind: ResourceKind,
    connection_filter: Option<&str>,
) -> Result<bool> {
    let record = trim_ascii_whitespace(record);
    if record.is_empty() {
        return Ok(false);
    }

    let mut value: Value = serde_json::from_slice(record).with_context(|| {
        format!(
            "controller stream returned invalid JSON: {}",
            safe_preview(record)
        )
    })?;
    filter_connections(&mut value, connection_filter);
    output.print_stream_item(kind, &value)?;
    Ok(true)
}

fn safe_preview(record: &[u8]) -> String {
    const PREVIEW_CHARACTERS: usize = 512;
    let text = String::from_utf8_lossy(record);
    let mut preview = String::new();
    for character in text.chars().take(PREVIEW_CHARACTERS) {
        if character.is_control() {
            let _ = write!(preview, "\\u{{{:x}}}", u32::from(character));
        } else {
            preview.push(character);
        }
    }
    if text.chars().count() > PREVIEW_CHARACTERS {
        preview.push('…');
    }
    preview
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while bytes.first().is_some_and(u8::is_ascii_whitespace) {
        bytes = &bytes[1..];
    }
    while bytes.last().is_some_and(u8::is_ascii_whitespace) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

fn filter_connections(value: &mut Value, filter: Option<&str>) {
    let Some(filter) = filter else {
        return;
    };
    let filter = filter.to_lowercase();

    if let Some(connections) = value.get_mut("connections").and_then(Value::as_array_mut) {
        connections.retain(|connection| json_contains(connection, &filter));
    } else if let Some(connections) = value.as_array_mut() {
        connections.retain(|connection| json_contains(connection, &filter));
    }
}

fn json_contains(value: &Value, filter: &str) -> bool {
    match value {
        Value::Null => "null".contains(filter),
        Value::Bool(value) => value.to_string().contains(filter),
        Value::Number(value) => value.to_string().contains(filter),
        Value::String(value) => value.to_lowercase().contains(filter),
        Value::Array(values) => values.iter().any(|value| json_contains(value, filter)),
        Value::Object(values) => values.iter().any(|(key, value)| {
            key.to_lowercase().contains(filter) || json_contains(value, filter)
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_buffer_enforces_its_limit_before_allocating() {
        let mut buffer = vec![0; MAX_STREAM_RECORD_BYTES];
        assert!(append_record_bytes(&mut buffer, &[1]).is_err());
        assert_eq!(buffer.len(), MAX_STREAM_RECORD_BYTES);
    }
}
